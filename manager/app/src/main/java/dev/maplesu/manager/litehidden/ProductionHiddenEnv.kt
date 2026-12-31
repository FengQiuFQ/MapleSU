package dev.maplesu.manager.litehidden

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import dev.maplesu.manager.recovery.RecoveryBundle
import dev.maplesu.manager.recovery.RecoveryCommandResult
import dev.maplesu.manager.recovery.RecoveryFs
import dev.maplesu.manager.recovery.RecoveryPaths
import dev.maplesu.manager.runtime.RootExec
import dev.maplesu.manager.runtime.HookRootExecutor
import dev.maplesu.manager.runtime.authorization.AndroidApplicationIdentities
import dev.maplesu.manager.runtime.authorization.ManagerAuthorizations
import dev.maplesu.manager.runtime.authorization.ManagerSuProfiles
import dev.maplesu.manager.runtime.authorization.SuperuserControl
import dev.maplesu.manager.runtime.authorization.superuserTransactionLock
import dev.maplesu.manager.runtime.withPageDeadline
import dev.maplesu.manager.runtime.ultra.UltraAuthorization
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import dev.maplesu.manager.runtime.ultra.UltraSdkCredentials
import dev.maplesu.manager.runtime.ultra.UltraSdkSession
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Base64

/**
 * 生产装配：把**既有**的 root 通道、PackageManager、Ultra `su_auth`、KSU stealth 与
 * recovery 备份接到 [ProductionHiddenModeBackend] 上。这里不做策略判定（全部在纯层），
 * 只做「不新增 su/libsu、不绕过既有授权」的胶水。
 *
 * 装配失败（缺 loader、拿不到 APK 路径/版本号）→ 返回 null，`HiddenModeBackends.current`
 * 保持 null（fail-closed，UI 得到 BACKEND_UNAVAILABLE）。
 */
object ProductionHiddenEnv {

    fun create(context: Context, isCurrent: () -> Boolean = { true }): HiddenModeBackend? = runCatching {
        val app = context.applicationContext
        val apkPath = app.applicationInfo?.sourceDir?.takeIf { it.isNotBlank() } ?: return null
        val versionCode = runCatching {
            app.packageManager.getPackageInfo(app.packageName, 0).longVersionCode
        }.getOrNull() ?: return null
        val loaderPath = File(app.applicationInfo.nativeLibraryDir.orEmpty(), ParasitePaths.LOADER_NAME)
        // 没有 loader（未打包/未解压）→ 注入必然失败，先 fail-closed，不把用户带进半隐藏。
        if (!loaderPath.isFile || loaderPath.length() <= 0L) return null

        val ultraClient = UltraSdkCredentials.client(app, isCurrent)
        val ultraSdkRoot = UltraEnvRootRunner(ultraClient)
        val routerRoot = RouterRootRunner(app)
        // Stop, activity launch and loader readiness share the same 60s budget as the SDK route.
        val hiddenHook = HookRootExecutor.production(app, timeoutMillis = 60_000)
        val rootReceipts = mutableListOf<RecoveryCommandResult>()
        val ultraRoot = HiddenRootRunner { script ->
            val receipt = if (!isCurrent()) {
                RecoveryCommandResult(-1, "", "SDK_IDENTITY_SCOPE_CHANGED", notSubmitted = true)
            } else if (hiddenHook.available()) {
                val result = hiddenHook.run(script)
                RecoveryCommandResult(result.code, result.output.ifEmpty { result.detail })
            } else ultraSdkRoot.run(script)
            if (receipt.nativeReceipt != null) rootReceipts += receipt
            receipt
        }

        // 恢复包/清单/配置都在 /data/adb（App 无法直接写），全部经**当前模式**的 root 通道。
        val modeRoot = HiddenRootRunner { script ->
            when (ModeRuntime.active) {
                WorkMode.LITE -> ultraRoot.run(script)
                WorkMode.KSU -> routerRoot.run(script)
                null -> RecoveryCommandResult(-1, "MODE_UNRESOLVED")
            }
        }
        val bundle = RecoveryBundle(RootRecoveryFs(modeRoot), directory = RecoveryPaths.DIR)

        // 「撤销授权所需身份材料」：必须是**本 App 作用域**的 androidId（daemon 进程读不到）。
        // 读不到返回 null，Ultra 激活会在卸载前回滚；恢复不依赖系统作用域 androidId。
        val identity: () -> RecoveryIdentity? = {
            val rawAndroidId = runCatching {
                android.provider.Settings.Secure.getString(
                    app.contentResolver,
                    android.provider.Settings.Secure.ANDROID_ID,
                )
            }.getOrNull()?.trim()
            val androidId = rawAndroidId?.takeIf { it.isNotEmpty() && it.all(Char::isLetterOrDigit) }
                ?: "0000000000000000"
            val uid = runCatching { android.os.Process.myUid() }.getOrNull() ?: -1
            RecoveryIdentity.of(androidId = androidId, packageName = app.packageName, uid = uid)
        }

        val ultraDeps = HiddenModeDeps(
            mode = WorkMode.LITE,
            root = ultraRoot,
            suAuth = UltraEnvSuAuth(app, isCurrent),
            state = RootFileHiddenState(ultraRoot),
            identity = identity,
        )
        val ksuDeps = HiddenModeDeps(
            mode = WorkMode.KSU,
            root = routerRoot,
            suAuth = KsuPolicySuAuth,
            state = KsuStealthHiddenState(
                stealth = { enabled -> com.maplesu.core.ui.security.Stealth.setEnabled(enabled) },
                stealthState = { com.maplesu.core.ui.security.Stealth.state() },
                file = RootFileHiddenState(routerRoot),
            ),
            identity = identity,
        )
        ProductionHiddenModeBackend(
            modeProvider = { ModeRuntime.active },
            deps = mapOf(WorkMode.LITE to ultraDeps, WorkMode.KSU to ksuDeps),
            hostFacts = AndroidHostFacts(app),
            bundle = bundle,
            probe = HttpHiddenDaemonProbe(),
            managerApkPath = apkPath,
            managerVersionCode = versionCode,
            loaderSourcePath = loaderPath.absolutePath,
            managerPackage = app.packageName,
            logger = { message -> android.util.Log.i("MapleSUHidden", message) },
            managerRemoval = HttpHiddenManagerRemoval(),
            takeRootReceipts = { rootReceipts.toList().also { rootReceipts.clear() } },
        )
    }.getOrNull()
}

/** Ultra `run_root_cmd`（uid 0，`u:r:shell:s0`）—— A 模式的**唯一** root 通道。 */
class UltraEnvRootRunner internal constructor(private val execute: (String) -> RecoveryCommandResult) : HiddenRootRunner {
    constructor(client: UltraRuntimeClient) : this({ command ->
        val receipt = client.runRootCommand(command)
        val name = receipt.sdkError.takeIf { it.matches(Regex("[A-Z0-9_]{1,96}")) } ?: "UNKNOWN"
        RecoveryCommandResult(
            if (receipt.succeeded) 0 else receipt.sdkErrorCode.takeIf { it != 0 } ?: -1,
            client.decodeText(receipt.string("result")).orEmpty(),
            if (receipt.succeeded) "" else "ULTRA_ROOT_FAILED:$name;sdkCode=${receipt.sdkErrorCode}",
            nativeReceipt = receipt.raw,
        )
    })

    override fun run(script: String): RecoveryCommandResult {
        val quoted = "'" + script.replace("'", "'\\''") + "'"
        val command = dev.maplesu.manager.runtime.UltraRootCommandReceipt(
            "/system/bin/timeout -k 5 60 /system/bin/sh -c $quoted",
        )
        val receipt = try { execute(command.command) } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return RecoveryCommandResult(-1, "", "ULTRA_ROOT_INTERRUPTED")
        } catch (_: Exception) {
            return RecoveryCommandResult(-1, "", "ULTRA_ROOT_EXCEPTION")
        }
        if (receipt.code != 0) return receipt
        val result = command.decode(receipt.output)
        return receipt.copy(code = result.code, output = result.output, detail = result.detail)
    }
}

/** 既有模式感知路由，按当前 LITE / KSU 的真实通道执行。 */
class RouterRootRunner(private val context: Context? = null) : HiddenRootRunner {
    override fun run(script: String): RecoveryCommandResult {
        val result = runCatching { RootExec.execute(context, script) }.getOrNull()
            ?: return RecoveryCommandResult(-1, "ROOT_ROUTER_UNAVAILABLE")
        if (result.ok) return RecoveryCommandResult(0, result.output)
        return RecoveryCommandResult(
            if (result.code == 0) -1 else result.code,
            result.output.ifEmpty { result.detail },
            detail = result.detail,
            notSubmitted = result.backend == dev.maplesu.manager.runtime.RootBackend.NONE &&
                result.output.isEmpty() && result.detail == "ROOT_EXECUTION_BUSY",
        )
    }
}

/**
 * `/data/adb/maplesu/recovery` 的 root 文件系统实现（[RecoveryFs]）。
 *
 * 关键安全点：[deleteRecursively] **只删恢复包自己的条目**，绝不 `rm -rf` 整个目录 ——
 * `recovery/host/<pkg>/` 里是宿主原始 so 的唯一副本，删了就没法复原。
 */
class RootRecoveryFs(private val root: HiddenRootRunner) : RecoveryFs {

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

    private fun oct(mode: Int): String = Integer.toOctalString(mode)

    private fun run(script: String): RecoveryCommandResult =
        runCatching { root.run(script) }.getOrElse { RecoveryCommandResult(-1, it.javaClass.simpleName) }

    private fun ok(script: String): Boolean {
        val result = run(script)
        return result.code == 0 && result.output.contains("RF_OK")
    }

    override fun ensureDirectory(path: String, mode: Int): Boolean =
        ok("mkdir -p ${quote(path)} && chmod ${oct(mode)} ${quote(path)} && echo RF_OK")

    override fun exists(path: String): Boolean =
        run("[ -e ${quote(path)} ] && echo RF_YES || echo RF_NO").let { it.code == 0 && it.output.contains("RF_YES") }

    override fun copy(source: String, destination: String, mode: Int): Boolean = ok(
        "mkdir -p ${quote(destination.substringBeforeLast('/'))} && " +
            "cp -f ${quote(source)} ${quote(destination)} && chmod ${oct(mode)} ${quote(destination)} && echo RF_OK",
    )

    override fun write(path: String, bytes: ByteArray, mode: Int): Boolean {
        val encoded = Base64.getEncoder().encodeToString(bytes)
        val parent = path.substringBeforeLast('/', "")
        return ok(
            "mkdir -p ${quote(parent)} 2>/dev/null; " +
                "printf '%s' '$encoded' | base64 -d > ${quote(path)} && " +
                "chmod ${oct(mode)} ${quote(path)} && echo RF_OK",
        )
    }

    override fun read(path: String): ByteArray? {
        val result = run("base64 ${quote(path)} 2>/dev/null")
        if (result.code != 0) return null
        val text = result.output.filter { !it.isWhitespace() }
        if (text.isEmpty()) return null
        return runCatching { Base64.getDecoder().decode(text) }.getOrNull()
    }

    override fun sha256(path: String): String? {
        val value = run("sha256sum ${quote(path)} 2>/dev/null | awk '{print \$1}'")
            .takeIf { it.code == 0 }?.output?.trim() ?: return null
        return value.takeIf { it.matches(Regex("^[0-9a-f]{64}$")) }
    }

    override fun size(path: String): Long? =
        run("stat -c '%s' ${quote(path)} 2>/dev/null").takeIf { it.code == 0 }?.output?.trim()?.toLongOrNull()

    override fun deleteRecursively(path: String) {
        // 保留 host/：宿主原 so 的备份是解除寄生的唯一复原材料。
        run(
            "rm -rf ${quote(path)}/manifest.json ${quote(path)}/manager.apk " +
                "${quote(path)}/webui.conf ${quote(path)}/assets ${quote(path)}/lib 2>/dev/null",
        )
    }
}

/** PackageManager 宿主事实（只读；过滤规则全在 [ParasitePolicy]）。 */
class AndroidHostFacts(private val context: Context) : HostFactsSource {
    override fun load(packageName: String): HostFactsLookup = runCatching {
        val info = context.packageManager.getApplicationInfo(packageName, 0)
        val libraryDir = info.nativeLibraryDir?.trim().orEmpty()
        val libs = if (libraryDir.isEmpty()) {
            emptyList()
        } else {
            runCatching {
                File(libraryDir).listFiles()
                    ?.asSequence()
                    ?.filter { it.isFile && it.name.endsWith(".so") }
                    ?.map { HostLibFile(it.name, it.length()) }
                    ?.toList()
                    .orEmpty()
            }.getOrDefault(emptyList())
        }
        HostFactsLookup.Ok(
            HostFacts(
                packageName = info.packageName,
                isSystem = (info.flags and (ApplicationInfo.FLAG_SYSTEM or
                    ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0,
                abis = listOfNotNull(abiOfDirectory(File(libraryDir).name)),
                nativeLibraryDir = libraryDir,
                extractNativeLibs = (info.flags and ApplicationInfo.FLAG_EXTRACT_NATIVE_LIBS) != 0,
                libFiles = libs,
                uid = info.uid,
            ),
        )
    }.getOrElse { error ->
        if (error is PackageManager.NameNotFoundException) {
            HostFactsLookup.Missing(packageName)
        } else {
            HostFactsLookup.Failed(error.javaClass.simpleName)
        }
    }

    /** 设备上目录名是 `arm64`/`arm`；归一成官方 ABI 名（与宿主页扫描一致）。 */
    private fun abiOfDirectory(name: String): String? = when (name) {
        "arm64" -> HiddenHostPolicy.ARM64
        "arm" -> "armeabi-v7a"
        "" -> null
        else -> name
    }
}

/** Ultra `su_auth` 白名单：grant/revoke 之后**回读**（不是只看进程内缓存）。 */
class UltraEnvSuAuth internal constructor(
    private val read: (String) -> Boolean?,
    private val write: (String, Boolean) -> Boolean,
) : HiddenSuAuth {
    constructor(context: Context, isCurrent: () -> Boolean = { true }) : this(
        read = { pkg ->
            check(isCurrent()) { "SDK_IDENTITY_SCOPE_CHANGED" }
            if (ManagerAuthorizations.usesManagerAuthority(context)) {
                val uid = runCatching { context.packageManager.getApplicationInfo(pkg, 0).uid }.getOrNull()
                if (uid == null) {
                    val scope = (SuperuserControl.resolve(context) as? SuperuserControl.Resolution.OwnerSdk)?.scope
                    val profiles = runCatching {
                        (scope?.client ?: UltraSdkCredentials.client(context, isCurrent)).suUidProfiles()
                    }.getOrNull()
                    if (profiles != null && profiles.ok) {
                        profiles.profiles.any { it.allow && it.packageName == pkg }
                    } else {
                        val snapshot = runCatching { UltraSdkCredentials.client(context, isCurrent).suAuthSnapshot() }.getOrNull()
                        if (snapshot != null && snapshot.receipt.succeeded && snapshot.receipt.array("packages") != null) {
                            snapshot.packages.contains(pkg)
                        } else {
                            null
                        }
                    }
                } else {
                    val identity = checkNotNull(AndroidApplicationIdentities(context).read(uid)) {
                        "PROFILE_IDENTITY_UNAVAILABLE uid=$uid"
                    }
                    val scope = (SuperuserControl.resolve(context) as? SuperuserControl.Resolution.OwnerSdk)?.scope
                    val authority = SuperuserControl.snapshotDetailed(context, scope)
                    val snapshot = checkNotNull(authority.snapshot) { "${authority.code} ${authority.detail}" }
                    val allowed = ManagerSuProfiles.read(snapshot, pkg, identity).allowSu
                    if (scope == null) {
                        if (snapshot.pendingApply()) null else allowed
                    } else {
                        val current = ManagerAuthorizations.currentDeliveryRead(scope, scope.client.suUidProfiles())
                        // A successful complete table also proves a revoked UID is absent.
                        val absentDenied = !allowed && current.isCurrent() && current.uidProfiles?.ok == true &&
                            current.uidProfiles.profiles.none { it.uid == uid }
                        check(current.confirms(uid, identity.members.keys, allowed) || absentDenied) {
                            "${current.code ?: "PROFILE_CURRENT_DELIVERY_MISMATCH"} uid=$uid allow=$allowed ${current.detail}"
                        }
                        allowed
                    }
                }
            } else if (UltraAuthorization.refresh(context)) UltraAuthorization.isGranted(pkg) else null
        },
        write = { pkg, allow ->
            check(isCurrent()) { "SDK_IDENTITY_SCOPE_CHANGED" }
            if (ManagerAuthorizations.usesManagerAuthority(context)) {
                val uid = runCatching { context.packageManager.getApplicationInfo(pkg, 0).uid }.getOrNull()
                if (allow) {
                    if (uid == null) false else {
                        SuperuserControl.grant(context, uid).requireApplied()
                        true
                    }
                } else {
                    val snapshot = checkNotNull(SuperuserControl.snapshot(context)) { "AUTHORITY_UNREADABLE" }
                    val targets = (listOfNotNull(uid) +
                        snapshot.grants.values.filter { pkg in it.members }.map { it.uid } +
                        snapshot.tombs.filter { it.packageName == pkg }.map { it.uid }).distinct()
                    val hasActiveAuthorityGrant = snapshot.grants.values.any { record ->
                        (pkg in record.members || record.uid in targets) && !snapshot.revoked(record.uid)
                    }
                    val scope = (SuperuserControl.resolve(context) as? SuperuserControl.Resolution.OwnerSdk)?.scope
                    val liveProfiles = runCatching { scope?.client?.suUidProfiles() }.getOrNull()
                    val alreadyAbsentEverywhere = !hasActiveAuthorityGrant &&
                        liveProfiles != null && liveProfiles.ok &&
                        liveProfiles.profiles.none { it.allow && (it.packageName == pkg || it.uid in targets) }
                    if (!alreadyAbsentEverywhere) {
                        targets.forEach { SuperuserControl.revoke(context, it).requireApplied() }
                        if (targets.isEmpty()) {
                            val attempt = UltraAuthorization.setGrantedExplicit(context, pkg, false)
                            check(attempt.succeeded) { attempt.diagnosticSummary }
                        }
                    }
                    true
                }
            } else {
                val attempt = UltraAuthorization.setGrantedExplicit(context, pkg, allow)
                check(attempt.succeeded) { attempt.diagnosticSummary }
                true
            }
        },
    )

    override fun grant(packageName: String): SuAuthOutcome =
        superuserTransactionLock.withPageDeadline({ SuAuthOutcome.Failed(it) }) {
        val beforeRead = runCatching { read(packageName) }
        val before = beforeRead.getOrNull()
            ?: return@withPageDeadline SuAuthOutcome.Failed(
                listOfNotNull("allowlist_before_unreadable", beforeRead.exceptionOrNull()?.toString()).joinToString("; "))
        val written = runCatching { write(packageName, true) }
        val after = runCatching { read(packageName) }
        if (!written.getOrDefault(false) || after.getOrNull() != true) {
            SuAuthOutcome.Failed(listOfNotNull("allowlist_grant_unverified", written.exceptionOrNull()?.toString(),
                after.exceptionOrNull()?.toString()).joinToString("; "), rollbackGrant = !before)
        } else if (before) SuAuthOutcome.AlreadyGranted else SuAuthOutcome.Granted
    }

    override fun revoke(packageName: String): SuAuthOutcome =
        superuserTransactionLock.withPageDeadline({ SuAuthOutcome.Failed(it) }) {
        val written = runCatching { write(packageName, false) }.onFailure {
            if (it is kotlinx.coroutines.CancellationException) throw it
            if (it is InterruptedException) { Thread.currentThread().interrupt(); throw it }
        }
        val after = runCatching { read(packageName) }.onFailure {
            if (it is kotlinx.coroutines.CancellationException) throw it
            if (it is InterruptedException) { Thread.currentThread().interrupt(); throw it }
        }
        if (!written.getOrDefault(false) || after.getOrNull() != false) SuAuthOutcome.Failed(
            listOfNotNull("allowlist_revoke_unverified", written.exceptionOrNull()?.toString(),
                after.exceptionOrNull()?.toString()).joinToString("; "))
        else SuAuthOutcome.Revoked
    }

    override fun isGranted(packageName: String): Boolean =
        checkNotNull(read(packageName)) { "allowlist_readback_unreadable" }
}

/**
 * KSU 的 su 授权不是一份可写 allowlist：内核在应用请求时按策略裁决，管理器 UI 负责交互。
 * 因此这里如实返回 [SuAuthOutcome.PolicyManaged]（不谎称「已写白名单」），也没有可回读的列表。
 */
object KsuPolicySuAuth : HiddenSuAuth {
    override fun grant(packageName: String): SuAuthOutcome = SuAuthOutcome.PolicyManaged

    override fun revoke(packageName: String): SuAuthOutcome = SuAuthOutcome.PolicyManaged

    override fun isGranted(packageName: String): Boolean = false
}

/** A：`/data/adb/maplesu/lite_hidden`（复用既有脚本生成器，写后由调用方回读）。 */
class RootFileHiddenState(
    private val root: HiddenRootRunner,
    private val pause: (Long) -> Unit = { Thread.sleep(it) },
) : HiddenStatePort {
    override fun write(on: Boolean): Boolean {
        val result = run(LiteHiddenPaths.stateScript(write = true, value = if (on) "1" else "0")) ?: return false
        return result.code == 0 && result.output.contains(ParasiteMarkers.LITE_OK)
    }

    override fun read(): Boolean? {
        val result = run(LiteHiddenPaths.stateReadScript()) ?: return null
        if (result.code != 0) return null
        return when (LiteHiddenStateReader.parse(result.output)) {
            LiteHiddenState.ON -> true
            LiteHiddenState.OFF -> false
            LiteHiddenState.UNKNOWN -> null
        }
    }

    /** Only explicit pre-submission admission failures may replay a state command. */
    private fun run(script: String): RecoveryCommandResult? {
        repeat(4) { attempt ->
            if (Thread.currentThread().isInterrupted) return null
            val result = try {
                root.run(script)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            } catch (_: Exception) {
                return null
            }
            val notSubmitted = result.code < 0 && result.notSubmitted
            if (!notSubmitted || attempt == 3) return result
            try {
                pause(150L * (attempt + 1))
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        }
        error("unreachable")
    }
}

/** B：KSU 内核 stealth（ioctl）+ `lite_hidden` 兼容位；两者都要成功才算写入。 */
class KsuStealthHiddenState(
    private val stealth: (Boolean) -> Boolean,
    private val stealthState: () -> com.maplesu.core.ui.security.Stealth.State,
    private val file: HiddenStatePort,
) : HiddenStatePort {
    override fun write(on: Boolean): Boolean {
        val stealthOk = runCatching { stealth(on) }.getOrDefault(false)
        val fileOk = file.write(on)
        return stealthOk && fileOk
    }

    override fun read(): Boolean? {
        val fileState = file.read() ?: return null
        if (!fileState) return false
        return when (runCatching { stealthState() }.getOrNull()) {
            com.maplesu.core.ui.security.Stealth.State.ON -> true
            com.maplesu.core.ui.security.Stealth.State.OFF -> false
            else -> null
        }
    }
}

/**
 * WebUI daemon 真实 HTTP 探活：`GET /x7k9f/<token>/ping`（Host 头必须是 loopback），
 * 要求 200 + 服务名。**与恢复链接同一形状** —— 链接能打开才算通道成立；
 * 只是「端口能 connect」不算成功（端口可能被别的进程占着）。
 */
class HttpHiddenDaemonProbe(
    private val connectTimeoutMs: Int = 1_500,
    private val readTimeoutMs: Int = 2_000,
) : HiddenDaemonProbe {
    override fun ping(port: Int, token: String): Boolean =
        ping(port, token, ParasitePaths.WEBUI_PATH_PREFIX)

    override fun ping(port: Int, token: String, prefix: String): Boolean = runCatching {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), connectTimeoutMs)
            socket.soTimeout = readTimeoutMs
            val request = "GET /$prefix/$token/ping HTTP/1.0\r\n" +
                "Host: 127.0.0.1\r\n\r\n"
            socket.getOutputStream().apply {
                write(request.toByteArray(Charsets.UTF_8))
                flush()
            }
            val response = socket.getInputStream().readBytes().toString(Charsets.UTF_8)
            response.startsWith("HTTP/1.1 200") && response.contains("maplesu-liteweb-daemon")
        }
    }.getOrDefault(false)
}
