package dev.maplesu.manager.liteweb.daemon

import dev.maplesu.manager.liteweb.LiteWebUnhideCodes
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import dev.maplesu.manager.runtime.ultra.NativeReceipt
import dev.maplesu.manager.runtime.ultra.authorizationDiagnosticSummary
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.CRC32
import java.util.zip.ZipFile

class UltraSdkSuAuthRevoke(
    private val shell: DaemonShell,
    private val recoveryRoot: String = "/data/adb/maplesu/recovery",
    private val managerPackage: String = "dev.maplesu.manager",
    loadSdk: (String) -> Boolean = UltraSdkLibrary::load,
) : DaemonSuAuthRevoke {
    private val access = DaemonUltraSdkAccess(shell, recoveryRoot, managerPackage, loadSdk)

    override fun revoke(hostPackage: String): DaemonRevokeResult {
        if (hostPackage.isEmpty()) {
            return DaemonRevokeResult(false, LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED, "host_missing")
        }
        val sdk = when (val opened = access.open()) {
            is DaemonUltraSdkResult.Ready -> opened
            is DaemonUltraSdkResult.Unavailable -> return DaemonRevokeResult(
                false,
                opened.code,
                opened.detail,
            )
        }
        return runCatching {
            val authority = DaemonBootSuperuserAuthority.production(shell, recoveryRoot, managerPackage, sdk.client)
            if (authority != null) {
                val revoked = authority.setAllowedDetailed(hostPackage, false)
                return@runCatching DaemonRevokeResult(
                    revoked.ok,
                    if (revoked.ok) "" else LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED,
                    "authority=${if (revoked.ok) "revoked" else "failed"};${revoked.detail}",
                )
            }
            val uidProfiles = sdk.client.suUidProfiles()
            if (uidProfiles.ok) {
                val installedUid = runCatching {
                    val pm = shell.run("/system/bin/pm list packages -U '$hostPackage' 2>/dev/null || " +
                        "/system/bin/cmd package list packages -U '$hostPackage' 2>/dev/null")
                    if (pm.code == 0) DaemonSuPackageCatalog.parse(pm.output)
                        ?.firstOrNull { it.packageName == hostPackage }?.uid
                    else null
                }.getOrNull()
                val activeUids = uidProfiles.profiles
                    .filter { it.allow && (it.packageName == hostPackage || (installedUid != null && it.uid == installedUid)) }
                    .map { it.uid }
                    .distinct()
                if (activeUids.isEmpty()) {
                    val snapshot = sdk.client.suAuthSnapshot()
                    return@runCatching SuAuthReadbackPolicy.verifyOwnerAbsence(
                        hostPackage, installedUid, uidProfiles, snapshot, sdk.source,
                    )
                }
                var lastWrite: NativeReceipt? = null
                for (uid in activeUids) {
                    val write = sdk.client.setSuUidProfile(uid, hostPackage, false)
                    lastWrite = write
                    if (!write.succeeded) {
                        return@runCatching DaemonRevokeResult(
                            false,
                            LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED,
                            "sdk_uid_remove_failed;uid=$uid;error=${write.sdkError};code=${write.sdkErrorCode};" +
                                "${write.reason.orEmpty()};${write.authorizationDiagnosticSummary()}",
                        )
                    }
                }
                val afterProfiles = sdk.client.suUidProfiles()
                val snapshot = sdk.client.suAuthSnapshot()
                return@runCatching SuAuthReadbackPolicy.verifyOwnerAbsence(
                    hostPackage, installedUid, afterProfiles, snapshot, sdk.source, lastWrite,
                )
            }
            val removed = sdk.client.removeSuAuth(hostPackage)
            val snapshot = sdk.client.suAuthSnapshot()
            SuAuthReadbackPolicy.verifyRemoval(hostPackage, removed, snapshot, sdk.source)
        }.getOrElse {
            if (it is kotlinx.coroutines.CancellationException) throw it
            if (it is InterruptedException) Thread.currentThread().interrupt()
            DaemonRevokeResult(false, LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED,
                "${it.javaClass.simpleName}: ${it.message.orEmpty()}")
        }
    }
}

sealed interface DaemonUltraSdkResult {
    data class Ready(val client: UltraRuntimeClient, val source: String) : DaemonUltraSdkResult
    data class Unavailable(val code: String, val detail: String) : DaemonUltraSdkResult
}

/** Shared keyless SDK entry. Authority is checked against the current task on every operation. */
class DaemonUltraSdkAccess(
    private val shell: DaemonShell,
    private val recoveryRoot: String = "/data/adb/maplesu/recovery",
    private val managerPackage: String = "dev.maplesu.manager",
    private val loadSdk: (String) -> Boolean = UltraSdkLibrary::load,
    private val bootId: () -> String? = {
        runCatching { File("/proc/sys/kernel/random/boot_id").readText().trim() }.getOrNull()
    },
) {
    @Volatile private var ready: DaemonUltraSdkResult.Ready? = null
    private var readyMaterial: String? = null

    @Synchronized
    fun open(): DaemonUltraSdkResult {
        val currentBoot = bootId()?.takeIf { it.isNotBlank() }
        ready?.takeIf { readyMaterial == currentBoot }?.let { return it }
        val library = ensureSdkLibrary() ?: return invalidate("sdk_library_unavailable")
        if (!runCatching { loadSdk(library) }.getOrDefault(false)) return invalidate("sdk_library_not_loadable")
        val client = UltraRuntimeClient().scoped {
            val observedBoot = bootId()?.takeIf { it.isNotBlank() }
            !Thread.currentThread().isInterrupted &&
                (currentBoot == null || observedBoot == null || observedBoot == currentBoot)
        }
        return DaemonUltraSdkResult.Ready(client, "current-task").also {
            ready = it
            readyMaterial = currentBoot
        }
    }

    private fun invalidate(detail: String): DaemonUltraSdkResult {
        ready = null
        readyMaterial = null
        return unavailable(detail)
    }

    private fun unavailable(detail: String): DaemonUltraSdkResult.Unavailable {
        System.err.println("MAPLESU_RECOVERY_UNAVAILABLE reason=$detail")
        return DaemonUltraSdkResult.Unavailable("SU_AUTH_BACKEND_UNAVAILABLE", detail)
    }

    internal fun ensureSdkLibrary(classpathApks: List<String> = currentClasspathApks()): String? {
        val dir = File(recoveryRoot, "native")
        val target = File(dir, SDK_LIBRARY)
        val apk = File(recoveryRoot, APK_NAME)
        val installedApks = installedManagerApks()
        val candidates = (classpathApks.mapNotNull { path ->
            File(path).takeIf { it.isAbsolute && it.extension == "apk" && it.isFile && it.canRead() }
        } + listOfNotNull(apk.takeIf { it.isFile && it.canRead() }) + installedApks)
            .distinctBy { it.absolutePath }
        for (candidate in candidates) {
            extractSdkLibrary(candidate, dir, target)?.let { return it }
        }
        for (installedApk in installedApks) {
            val siblingLib = File(installedApk.parentFile, "lib/arm64/$SDK_LIBRARY")
            if (siblingLib.isFile && siblingLib.length() > 0L) return siblingLib.absolutePath
        }
        return target.takeIf { it.isFile && it.length() > 0L }?.absolutePath
    }

    private fun installedManagerApks(): List<File> = runCatching {
        val out = shell.run("/system/bin/pm path '$managerPackage' 2>/dev/null")
        if (out.code != 0) emptyList()
        else out.output.lineSequence()
            .map { it.trim() }
            .filter { it.startsWith("package:") }
            .mapNotNull { line ->
                File(line.removePrefix("package:").trim()).takeIf { it.isAbsolute && it.isFile && it.canRead() }
            }
            .toList()
    }.getOrDefault(emptyList())

    private fun currentClasspathApks(): List<String> = buildList {
        DaemonClasspathApk.path()?.let { add(it) }
        addAll(System.getProperty("java.class.path").orEmpty().split(File.pathSeparatorChar))
        addAll(System.getenv("CLASSPATH").orEmpty().split(File.pathSeparatorChar))
    }

    private fun fileMatchesEntry(file: File, expectedSize: Long, expectedCrc: Long): Boolean {
        if (!file.isFile || expectedSize <= 0L || file.length() != expectedSize) return false
        if (expectedCrc < 0L) return true
        return runCatching {
            val crc = CRC32()
            file.inputStream().use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    crc.update(buf, 0, n)
                }
            }
            crc.value == expectedCrc
        }.getOrDefault(false)
    }

    private fun extractSdkLibrary(apk: File, dir: File, target: File): String? {
        if (!apk.isFile || !apk.canRead()) return null
        return runCatching {
            ZipFile(apk).use { zip ->
                val wantedNames = setOf(SDK_LIBRARY, "libc++_shared.so")
                val entries = wantedNames.mapNotNull { name -> zip.getEntry("$LIB_PREFIX$name") }
                val sdk = entries.firstOrNull { it.name == "$LIB_PREFIX$SDK_LIBRARY" } ?: return null
                if (sdk.size == 0L || sdk.size > MAX_LIB_BYTES) return null
                if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) return null
                var sdkExtracted = false
                for (entry in entries) {
                    val name = entry.name.substringAfterLast('/')
                    if (name.isEmpty() || name.contains("..") || name.contains('/')) continue
                    val declaredSize = entry.size
                    if (declaredSize == 0L || declaredSize > MAX_LIB_BYTES) continue
                    val out = File(dir, name)
                    if (declaredSize > 0L && fileMatchesEntry(out, declaredSize, entry.crc)) {
                        if (name == SDK_LIBRARY) sdkExtracted = true
                        continue
                    }
                    val temp = File(dir, "$name.tmp")
                    try {
                        var copied = 0L
                        zip.getInputStream(entry).use { input ->
                            temp.outputStream().use { output ->
                                val buffer = ByteArray(64 * 1024)
                                while (true) {
                                    val read = input.read(buffer)
                                    if (read < 0) break
                                    copied += read
                                    check(copied <= MAX_LIB_BYTES) { "sdk_library_too_large" }
                                    if (declaredSize > 0L) {
                                        check(copied <= declaredSize) { "sdk_library_size_mismatch" }
                                    }
                                    output.write(buffer, 0, read)
                                }
                                check(copied > 0L && (declaredSize < 0L || copied == declaredSize)) {
                                    "sdk_library_size_mismatch"
                                }
                            }
                        }
                        try {
                            Files.move(temp.toPath(), out.toPath(),
                                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                        } catch (_: Exception) {
                            Files.move(temp.toPath(), out.toPath(), StandardCopyOption.REPLACE_EXISTING)
                        }
                    } finally {
                        temp.delete()
                    }
                    if (name == SDK_LIBRARY) sdkExtracted = true
                    runCatching {
                        Files.setPosixFilePermissions(
                            out.toPath(),
                            PosixFilePermissions.fromString("rwx------"),
                        )
                    }
                }
                target.takeIf { sdkExtracted && it.isFile && it.length() > 0 }?.absolutePath
            }
        }.getOrNull()
    }

    private companion object {
        const val APK_NAME = "manager.apk"
        const val SDK_LIBRARY = "libmaplesu_ultra_bridge.so"
        const val LIB_PREFIX = "lib/arm64-v8a/"
        const val MAX_LIB_BYTES: Long = 128L * 1024 * 1024
    }
}

object UltraSdkLibrary {
    private const val BRIDGE_CLASS = "dev.maplesu.manager.runtime.ultra.bridge.NativeBridge"

    fun load(absolutePath: String): Boolean {
        val library = File(absolutePath)
        if (!library.isAbsolute || !library.isFile) return false
        return runCatching {
            System.load(library.absolutePath)
            System.setProperty("maplesu.ultra.boot.library", library.absolutePath)
            Class.forName(BRIDGE_CLASS, true, UltraSdkLibrary::class.java.classLoader)
            true
        }.getOrDefault(false)
    }
}

/**
 * 「撤销后回读」的判定（纯函数，主机可测）。
 *
 * <p>三条硬规则（任何一条不满足都**不得**返回成功）：
 *  1. 回执里必须有 `packages` 数组 —— 读不到列表 ≠ 已撤销；
 *  2. 宿主包名**不得**再出现在列表里；
 *  3. 成功回执的 detail 只带 `sdk=ok;remaining=<n>;id=<identity|system>`（不含 key/包名清单）。
 */
internal object SuAuthReadbackPolicy {

    const val READBACK_UNPARSABLE = "readback_unparsable"

    fun verifyRemoval(hostPackage: String, removed: NativeReceipt,
                      snapshot: UltraRuntimeClient.SuAuthSnapshot, source: String): DaemonRevokeResult {
        val readable = snapshot.receipt.succeeded && snapshot.receipt.array("packages") != null
        val alreadyAbsent = (removed.sdkError == "ERR_MODULE_SU_LIST_NOT_FOUND" ||
            removed.reason?.contains("AUTH_NOT_GRANTED") == true) &&
            readable && hostPackage !in snapshot.packages
        if (!removed.succeeded && !alreadyAbsent) {
            return DaemonRevokeResult(false, LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED,
                "sdk_remove_failed;error=${removed.sdkError};code=${removed.sdkErrorCode};" +
                    "${removed.reason.orEmpty()};${removed.authorizationDiagnosticSummary()}")
        }
        val verified = verify(hostPackage, snapshot.packages.takeIf { readable }, readable, snapshot.packages.size, source)
        return if (!verified.ok) verified.copy(detail =
            "${verified.detail};error=${snapshot.receipt.sdkError};code=${snapshot.receipt.sdkErrorCode};" +
                "${snapshot.receipt.reason.orEmpty()};${snapshot.receipt.authorizationDiagnosticSummary()}")
        else if (alreadyAbsent) verified.copy(detail =
            "${verified.detail};already_absent;error=${removed.sdkError};code=${removed.sdkErrorCode}")
        else verified
    }

    fun verifyOwnerAbsence(
        hostPackage: String,
        installedUid: Int?,
        uidProfiles: UltraRuntimeClient.SuUidProfilesSnapshot,
        snapshot: UltraRuntimeClient.SuAuthSnapshot,
        source: String,
        writeReceipt: NativeReceipt? = null,
    ): DaemonRevokeResult {
        if (!uidProfiles.ok) {
            return DaemonRevokeResult(
                false,
                LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED,
                "$READBACK_UNPARSABLE;error=${uidProfiles.receipt.sdkError};code=${uidProfiles.receipt.sdkErrorCode};" +
                    uidProfiles.receipt.authorizationDiagnosticSummary(),
            )
        }
        val stillAllowedInProfiles = uidProfiles.profiles.any {
            it.allow && (it.packageName == hostPackage || (installedUid != null && it.uid == installedUid))
        }
        if (stillAllowedInProfiles) {
            return DaemonRevokeResult(
                false,
                LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED,
                "still_listed;count=${uidProfiles.profiles.count { it.allow }}",
            )
        }
        val readable = snapshot.receipt.succeeded && snapshot.receipt.array("packages") != null
        val verified = verify(hostPackage, snapshot.packages.takeIf { readable }, readable, snapshot.packages.size, source)
        return if (!verified.ok) {
            verified.copy(
                detail = "${verified.detail};error=${snapshot.receipt.sdkError};code=${snapshot.receipt.sdkErrorCode};" +
                    "${snapshot.receipt.reason.orEmpty()};${snapshot.receipt.authorizationDiagnosticSummary()}",
            )
        } else if (writeReceipt == null) {
            verified.copy(detail = "${verified.detail};already_absent")
        } else {
            verified
        }
    }

    fun verify(
        hostPackage: String,
        packages: List<String>?,
        listReadable: Boolean,
        remaining: Int,
        source: String,
    ): DaemonRevokeResult {
        if (!listReadable || packages == null) {
            return DaemonRevokeResult(false, LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED, READBACK_UNPARSABLE)
        }
        if (packages.any { it == hostPackage }) {
            return DaemonRevokeResult(
                false,
                LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED,
                "still_listed;count=$remaining",
            )
        }
        return DaemonRevokeResult(true, detail = "sdk=ok;remaining=$remaining;id=$source")
    }
}

/** daemon 内的 root 执行（生产实现；测试用 [DaemonShell] 的 fake）。 */
object DaemonRuntimeShell : DaemonShell {
    override fun run(script: String): DaemonShellResult = RuntimeRecoveryCommandRunner.run(script).let {
        DaemonShellResult(it.code, it.output)
    }
}
