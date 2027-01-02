package com.maplesu.core.data.repository

import android.content.ComponentName
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import com.topjohnwu.superuser.Shell
import com.topjohnwu.superuser.ipc.RootService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import com.maplesu.core.BuildConfig
import com.maplesu.core.IKsuInterface
import com.maplesu.core.Natives
import com.maplesu.core.data.model.AppInfo
import com.maplesu.core.data.model.WEBVIEW_ZYGOTE_PROFILE_KEY
import com.maplesu.core.data.model.WEBVIEW_ZYGOTE_UID
import com.maplesu.core.ksuApp
import com.maplesu.core.ui.KsuService
import com.maplesu.core.ui.util.KsuCli
import dev.maplesu.manager.runtime.PageReadFailure
import dev.maplesu.manager.runtime.PageReadDeadline
import dev.maplesu.manager.runtime.readResult
import dev.maplesu.manager.runtime.authorization.AndroidApplicationIdentities
import dev.maplesu.manager.runtime.authorization.ManagerAuthorizations
import dev.maplesu.manager.runtime.authorization.SuperuserControl
import dev.maplesu.manager.runtime.HookRootExecutor
import dev.maplesu.manager.runtime.ultra.UltraAuthorization
import dev.maplesu.manager.runtime.ultra.UltraEnvironmentProbe
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.boot.ModeBootstrap
import kotlin.coroutines.resume

private class HookAuthorityReadException(message: String) : IllegalStateException(message), PageReadFailure {
    override val retryablePageRead = false
}

private class ActivationReadScope(private val activation: Any, private val inputs: Any?) {
    override fun equals(other: Any?): Boolean =
        other is ActivationReadScope && activation === other.activation && inputs == other.inputs

    override fun hashCode(): Int = 31 * System.identityHashCode(activation) + (inputs?.hashCode() ?: 0)
}

class SuperUserRepositoryImpl : SuperUserRepository {

    companion object {
        private const val TAG = "SuperUserRepository"
        private const val LABEL_CACHE_MAX_ENTRIES = 2048
        private const val LABEL_RESOLVE_WORKERS = 4
        private val appReads = dev.maplesu.manager.runtime.BoundedPageRead<Result<Pair<List<AppInfo>, List<Int>>>>()
        private val profileReads = dev.maplesu.manager.runtime.BoundedPageRead<Result<List<AppInfo>>>()

        private data class LabelCacheKey(
            val packageName: String,
            val uid: Int,
            val lastUpdateTime: Long,
            val sourceDir: String?,
            val localeTag: String,
        )

        private val labelCache = ConcurrentHashMap<LabelCacheKey, String>()
    }

    /**
     * 超管数据源按模式显式分派（主文档 §3.3；W14）：
     * - LITE → 原实现（Ultra 白名单 / KSU-lite binder / DirectPolicy 路径）逐字节不变；
     * - KSU → 只读 KSU 后端（`Natives.getAppProfile` 为 KSU JNI 分派），**不碰任何 Lite runtime**；
     * - 未判定 → 显式失败（只读空态+原因），绝不发起 root、绝不回退 Lite。
     */
    override suspend fun getAppList(): Result<Pair<List<AppInfo>, List<Int>>> {
        val requestedMode = ModeRuntime.active
        val activation = ModeRuntime.activation
        val query: suspend () -> Result<Pair<List<AppInfo>, List<Int>>> = {
            check(ModeRuntime.active == requestedMode && ModeRuntime.activation === activation) { "PAGE_QUERY_CONTEXT_CHANGED" }
            val result = withContext(Dispatchers.IO) { readAppList() }
            check(ModeRuntime.active == requestedMode && ModeRuntime.activation === activation) { "PAGE_QUERY_CONTEXT_CHANGED" }
            result
        }
        return try {
            val key = ActivationReadScope(activation, requestedMode)
            appReads.readResult(key, query)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            Result.failure(error)
        }
    }

    private suspend fun readAppList(): Result<Pair<List<AppInfo>, List<Int>>> =
        when (ModeRuntime.active) {
            WorkMode.LITE -> loadLiteAppList()
            WorkMode.KSU -> loadKsuAppList()
            null -> {
                ModeBootstrap.detectAfterRootGranted(ksuApp, delayMillis = 0L)
                Result.failure(SuperUserModeUnresolvedException())
            }
        }

    /** 已验证身份只选择只读后端；不因缓存状态添加软件前置准入门。 */
    private fun usesReadyUltraBackend(): Boolean {
        if (dev.maplesu.manager.runtime.authorization.ManagerAuthorizations.usesManagerAuthority(ksuApp)) return false
        return UltraEnvironmentProbe.usesUltraBackend(ksuApp)
    }

    /** LITE 根据已验证实现身份分流，SDK 暂时不可用时不启动旧 direct/RootService。 */
    private suspend fun loadLiteAppList(): Result<Pair<List<AppInfo>, List<Int>>> = withContext(Dispatchers.IO) {
        runCatching {
            if (dev.maplesu.manager.runtime.authorization.ManagerAuthorizations.usesManagerAuthority(ksuApp)) {
                return@runCatching loadHookAppList()
            }
            // 🟢 Ultra 环境走 [loadUltraAppList]：应用清单来自 PackageManager，授权状态来自
            //    MapleSU SDK 的 su_auth 白名单。既有的 KSU 分支需要 `KsuCli.SHELL.isRoot`
            //    与 libsu RootService（ksud binder），Ultra 内核上这两样都不存在，而且
            //    libmaplesu_runtime 那条路会重启系统 —— 所以必须在最前面就分流。
            if (usesReadyUltraBackend()) {
                return@runCatching loadUltraAppList()
            }
            // ══════════════════════════════════════════════════════════════════
            // 🟢 v2.16：**换回上游 KernelSU 的做法**（逐字对齐上游提交 7759d878）。
            //
            // 上游提交信息原文：
            //   "libsu bindOrTask() doesn't check shell uid, so app_process will crash
            //    because of loading a writable dex."
            //
            // 也就是说：`RootService.bindOrTask()` 本身**不看 shell 的 uid**。libsu 会把
            // 自带的 `main.jar` 拷进 App 的 cache（= 一个**可写 dex**），再用当前这个
            // shell 跑 `app_process`；shell 没有 root 时 app_process 就以 **App 自己的
            // uid** 加载那个可写 dex → Android 10+ 的 ART 拒绝 →
            // `Check failed: system_class_loader != nullptr` → `abort()`
            // → **signal 6 (SIGABRT), code -1 (SI_QUEUE)**，进程名
            // `com.maplesu.core:root:<userId>`。
            //
            // 上游的修法就是下面这三行：**没 root 就别去 bind**。
            // `KsuCli.SHELL.isRoot` 是 libsu 自己的结论 —— `ShellImpl` 的构造函数会
            // 同步跑一次 `echo SHELL_TEST` + `id`，输出含 `uid=0` 才把 status 置成
            // ROOT_SHELL（见 libsu 6.0.0 `ShellImpl.shellCheck()` 字节码），
            // **`build()` 返回时它已经写好**，并且进程已死会直接抛
            // `IOException("Created process has terminated")`。所以这个判据是可靠的，
            // 本项目自己的 `rootAvailable()`（KsuCli.kt）用的也正是它。
            //
            // ⚠️ v2.15 我们曾经在这里自创过一套 `RootServiceGate`（枚举 + 两个 KsuCli
            //    新 API + 自己跑 `id -u` 的 1500ms 探针），v2.16 已整段删除：
            //    它做的正是 libsu 构造期已经做过的事，而且和 `rootAvailable()` 的判据
            //    自相矛盾。**保持和上游一致，别再长回来。**
            // ══════════════════════════════════════════════════════════════════
            if (!KsuCli.SHELL.isRoot) {
                return@withContext Result.failure(
                    IllegalStateException("Root access is required")
                )
            }

            val result = connectKsuService {
                Log.w(TAG, "KsuService disconnected")
            }

            var currentBinder = result.first
            var currentConnection = result.second

            try {
                suspend fun reconnect(): IKsuInterface {
                    withContext(Dispatchers.Main) {
                        RootService.unbind(currentConnection)
                    }
                    val retry = connectKsuService { Log.w(TAG, "KsuService disconnected") }
                    currentBinder = retry.first
                    currentConnection = retry.second
                    return IKsuInterface.Stub.asInterface(currentBinder)
                }

                val pm = ksuApp.packageManager
                val start = SystemClock.elapsedRealtime()

                var iface = IKsuInterface.Stub.asInterface(currentBinder)
                val idsArray = try {
                    iface.userIds
                } catch (_: Exception) {
                    iface = reconnect()
                    iface.userIds
                }

                val slice = try {
                    iface.getPackages(0)
                } catch (_: Exception) {
                    iface = reconnect()
                    iface.getPackages(0)
                }

                val packages = slice.list
                val filteredPackages = packages.filter {
                    val ai = it.applicationInfo ?: return@filter false
                    ai.uid != WEBVIEW_ZYGOTE_UID &&
                            (ai.flags and ApplicationInfo.FLAG_HAS_CODE) != 0
                }
                val labeledPackages = resolveLabelsParallel(pm, filteredPackages, ModeRuntime.activation)
                val newApps = labeledPackages.mapNotNull { (pkg, label) ->
                    val appInfo = pkg.applicationInfo ?: return@mapNotNull null
                    val profile = Natives.getAppProfile(pkg.packageName, appInfo.uid)
                    AppInfo(
                        label = label,
                        packageInfo = pkg,
                        profile = profile,
                    )
                }.toMutableList()

                // WebView Zygote is a single system UID, not a per-user package. Reuse the system icon.
                val systemInfo = ApplicationInfo(pm.getApplicationInfo("android", 0)).apply {
                    uid = WEBVIEW_ZYGOTE_UID
                }
                val placeholder = PackageInfo().apply {
                    packageName = ""
                    applicationInfo = systemInfo
                }
                newApps += AppInfo(
                    label = "WebView Zygote",
                    packageInfo = placeholder,
                    profile = Natives.getAppProfile(WEBVIEW_ZYGOTE_PROFILE_KEY, WEBVIEW_ZYGOTE_UID),
                    profileKey = WEBVIEW_ZYGOTE_PROFILE_KEY,
                    special = true,
                )

                Log.i(TAG, "load cost: ${SystemClock.elapsedRealtime() - start}")
                Pair(newApps, idsArray.toList())
            } finally {
                withContext(Dispatchers.Main) {
                    RootService.unbind(currentConnection)
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun loadAppLabel(pm: PackageManager, info: PackageInfo, ai: ApplicationInfo): String {
        val myUserId = ksuApp.applicationInfo.uid / 100_000
        val sameUser = ai.uid / 100_000 == myUserId
        val direct = runCatching { ai.loadLabel(pm).toString() }.getOrNull()?.takeIf { it.isNotBlank() }
        if (direct != null && (sameUser || direct != info.packageName)) return direct
        val archivePath = ai.sourceDir?.takeIf { it.isNotBlank() }
        if (archivePath != null) {
            val fromArchive = runCatching {
                pm.getPackageArchiveInfo(archivePath, 0)?.applicationInfo?.apply {
                    sourceDir = archivePath
                    publicSourceDir = archivePath
                }?.loadLabel(pm)?.toString()
            }.getOrNull()?.takeIf { it.isNotBlank() }
            if (fromArchive != null) return fromArchive
        }
        return direct ?: info.packageName
    }

    private fun loadAppLabelCached(
        pm: PackageManager,
        info: PackageInfo,
        ai: ApplicationInfo,
        localeTag: String,
    ): String {
        val key = LabelCacheKey(info.packageName, ai.uid, info.lastUpdateTime, ai.sourceDir, localeTag)
        labelCache[key]?.let { return it }
        val resolved = loadAppLabel(pm, info, ai)
        if (labelCache.size >= LABEL_CACHE_MAX_ENTRIES) {
            labelCache.clear()
        }
        labelCache[key] = resolved
        return resolved
    }

    private suspend fun resolveLabelsParallel(
        pm: PackageManager,
        packages: List<PackageInfo>,
        activation: Any,
    ): List<Pair<PackageInfo, String>> {
        if (packages.isEmpty()) return emptyList()
        val localeTag = Locale.getDefault().toLanguageTag()
        val results = arrayOfNulls<Pair<PackageInfo, String>>(packages.size)
        val uncachedIndices = ArrayList<Int>(packages.size)
        for (i in packages.indices) {
            val info = packages[i]
            val ai = info.applicationInfo ?: continue
            val key = LabelCacheKey(info.packageName, ai.uid, info.lastUpdateTime, ai.sourceDir, localeTag)
            val cached = labelCache[key]
            if (cached != null) {
                results[i] = info to cached
            } else {
                uncachedIndices.add(i)
            }
        }
        if (uncachedIndices.isNotEmpty()) {
            val workerCount = minOf(LABEL_RESOLVE_WORKERS, uncachedIndices.size)
            val chunkSize = (uncachedIndices.size + workerCount - 1) / workerCount
            coroutineScope {
                val jobs = (0 until workerCount).map { worker ->
                    val start = worker * chunkSize
                    val end = minOf(start + chunkSize, uncachedIndices.size)
                    async(Dispatchers.IO) {
                        for (pos in start until end) {
                            currentCoroutineContext().ensureActive()
                            check(ModeRuntime.activation === activation) { "PAGE_QUERY_CONTEXT_CHANGED" }
                            val idx = uncachedIndices[pos]
                            val info = packages[idx]
                            val ai = info.applicationInfo ?: continue
                            results[idx] = info to loadAppLabelCached(pm, info, ai, localeTag)
                        }
                    }
                }
                jobs.awaitAll()
            }
        }
        return results.filterNotNull()
    }

    /** Hook publishes a restricted SU endpoint; application discovery uses PackageManager + cross-user snapshot. */
    private suspend fun loadHookAppList(): Pair<List<AppInfo>, List<Int>> {
        val myUserId = ksuApp.applicationInfo.uid / 100_000
        val (grants, delivery, crossUser) = PageReadDeadline.onWorker(PageReadDeadline.limitNanos(5_000L)) {
            val (g, d, scope) = readHookPageSnapshotWithScope()
            val extra = runCatching {
                SuperuserControl.readCrossUserPackages(
                    ksuApp,
                    scope,
                    hasCrossUserEntries = g.hasCrossUserEntries(myUserId),
                )
            }.getOrNull()
            Triple(g, d, extra)
        }
        val activation = ModeRuntime.activation
        val pm = ksuApp.packageManager
        val mergedPackages = LinkedHashMap<Pair<String, Int>, PackageInfo>()
        for (info in pm.getInstalledPackages(0)) {
            val ai = info.applicationInfo ?: continue
            if (ai.uid != WEBVIEW_ZYGOTE_UID && (ai.flags and ApplicationInfo.FLAG_HAS_CODE) != 0) {
                mergedPackages[info.packageName to ai.uid] = info
            }
        }
        crossUser?.second?.forEach { info ->
            val ai = info.applicationInfo ?: return@forEach
            if (ai.uid != WEBVIEW_ZYGOTE_UID && (ai.flags and ApplicationInfo.FLAG_HAS_CODE) != 0) {
                mergedPackages.putIfAbsent(info.packageName to ai.uid, info)
            }
        }
        val labeled = resolveLabelsParallel(pm, mergedPackages.values.toList(), activation)
        val apps = labeled.map { (info, label) ->
            val ai = requireNotNull(info.applicationInfo)
            AppInfo(label = label, packageInfo = info,
                profile = grants.profile(info.packageName, ai.uid),
                authorizationStale = grants.isStale(info.packageName, ai.uid), authorizationPending = grants.pendingApply)
                .apply { currentDeliveryRead = delivery }
        }.toMutableList()
        runCatching { pm.getApplicationInfo("android", 0) }.getOrNull()?.let { system ->
            val systemInfo = ApplicationInfo(system).apply { uid = WEBVIEW_ZYGOTE_UID }
            val placeholder = PackageInfo().apply {
                packageName = ""
                applicationInfo = systemInfo
            }
            apps += AppInfo(
                label = "WebView Zygote",
                packageInfo = placeholder,
                profile = Natives.Profile(WEBVIEW_ZYGOTE_PROFILE_KEY, currentUid = WEBVIEW_ZYGOTE_UID, allowSu = false),
                profileKey = WEBVIEW_ZYGOTE_PROFILE_KEY,
                special = true,
            )
        }
        val userIds = (listOf(myUserId) + crossUser?.first.orEmpty() +
            mergedPackages.values.mapNotNull { it.applicationInfo?.uid?.div(100_000) }).distinct().sorted()
        return apps to userIds
    }

    private fun readHookPageSnapshot(): Pair<HookAppListSnapshot, ManagerAuthorizations.CurrentDeliveryRead?> {
        val (grants, delivery, _) = readHookPageSnapshotWithScope()
        return grants to delivery
    }

    private fun readHookPageSnapshotWithScope(): Triple<HookAppListSnapshot, ManagerAuthorizations.CurrentDeliveryRead?, UltraAuthorization.Scope?> {
        val hookBackend = HookRootExecutor.production(ksuApp).available()
        val scope = if (hookBackend) null else UltraAuthorization.captureScope(ksuApp)
        val grants = readHookSnapshot(scope)
        val delivery = when {
            hookBackend -> null
            scope != null -> ManagerAuthorizations.currentDeliveryRead(scope, scope.client.suUidProfiles(), grants.authorityEnabled)
            else -> ManagerAuthorizations.currentDeliveryRead(ksuApp)
        }
        return Triple(grants, delivery, scope)
    }

    private fun readHookSnapshot(scope: UltraAuthorization.Scope?): HookAppListSnapshot {
        val identities = AndroidApplicationIdentities(ksuApp, scope)
        return HookAppListSnapshot.read(
            snapshot = {
                val read = SuperuserControl.snapshotDetailed(ksuApp, scope)
                read.snapshot ?: throw HookAuthorityReadException(
                    listOf(read.code ?: "HOOK_AUTHORITY_UNAVAILABLE", read.detail)
                        .filter { it.isNotEmpty() }.joinToString("\n")
                )
            },
            identityOf = identities::read,
        )
    }

    /**
     * KSU 模式：支持全用户（主空间 + 系统分身 / 应用双开 / 工作资料）枚举与授权。
     * 优先通过 KsuService RootService 枚举全部 Android user 的应用；若 RootService 不可用则回退主用户 + SuperuserTool。
     */
    private suspend fun loadKsuAppList(): Result<Pair<List<AppInfo>, List<Int>>> = runCatching {
        val ksuAvailable = runCatching { Natives.version > 0 && Natives.isManager }.getOrDefault(false)
        if (!ksuAvailable) throw SuperUserKsuBackendUnavailableException()
        val pm = ksuApp.packageManager
        val myUserId = ksuApp.applicationInfo.uid / 100_000
        val mergedPackages = LinkedHashMap<Pair<String, Int>, PackageInfo>()
        val discoveredUsers = linkedSetOf(0, myUserId)

        val serviceLoaded = if (runCatching { KsuCli.SHELL.isRoot }.getOrDefault(false)) {
            runCatching {
                val result = connectKsuService { Log.w(TAG, "KsuService disconnected") }
                var currentBinder = result.first
                var currentConnection = result.second
                try {
                    suspend fun reconnect(): IKsuInterface {
                        withContext(Dispatchers.Main) { RootService.unbind(currentConnection) }
                        val retry = connectKsuService { Log.w(TAG, "KsuService disconnected") }
                        currentBinder = retry.first
                        currentConnection = retry.second
                        return IKsuInterface.Stub.asInterface(currentBinder)
                    }
                    var iface = IKsuInterface.Stub.asInterface(currentBinder)
                    val idsArray = try {
                        iface.userIds
                    } catch (_: Exception) {
                        iface = reconnect()
                        iface.userIds
                    }
                    val slice = try {
                        iface.getPackages(0)
                    } catch (_: Exception) {
                        iface = reconnect()
                        iface.getPackages(0)
                    }
                    idsArray.forEach { if (it >= 0) discoveredUsers += it }
                    for (info in slice.list) {
                        val ai = info.applicationInfo ?: continue
                        if (ai.uid != WEBVIEW_ZYGOTE_UID && (ai.flags and ApplicationInfo.FLAG_HAS_CODE) != 0) {
                            mergedPackages[info.packageName to ai.uid] = info
                            discoveredUsers += ai.uid / 100_000
                        }
                    }
                    true
                } finally {
                    withContext(Dispatchers.Main) { RootService.unbind(currentConnection) }
                }
            }.onFailure { Log.w(TAG, "KsuService package query failed, using fallback", it) }.getOrDefault(false)
        } else false

        if (!serviceLoaded || mergedPackages.isEmpty()) {
            for (info in pm.getInstalledPackages(0)) {
                val ai = info.applicationInfo ?: continue
                if (ai.uid != WEBVIEW_ZYGOTE_UID && (ai.flags and ApplicationInfo.FLAG_HAS_CODE) != 0) {
                    mergedPackages.putIfAbsent(info.packageName to ai.uid, info)
                }
            }
            runCatching { SuperuserControl.readCrossUserPackages(ksuApp) }.getOrNull()?.let { (users, pkgs) ->
                users.forEach { if (it >= 0) discoveredUsers += it }
                for (info in pkgs) {
                    val ai = info.applicationInfo ?: continue
                    if (ai.uid != WEBVIEW_ZYGOTE_UID && (ai.flags and ApplicationInfo.FLAG_HAS_CODE) != 0) {
                        mergedPackages.putIfAbsent(info.packageName to ai.uid, info)
                        discoveredUsers += ai.uid / 100_000
                    }
                }
            }
        }

        val labeled = resolveLabelsParallel(pm, mergedPackages.values.toList(), ModeRuntime.activation)
        val apps = labeled.mapNotNull { (info, label) ->
            val ai = info.applicationInfo ?: return@mapNotNull null
            AppInfo(
                label = label,
                packageInfo = info,
                profile = Natives.getAppProfile(info.packageName, ai.uid),
            )
        }.toMutableList()

        // WebView Zygote 与 LITE/Ultra 分支保持同一特殊行（allowSu 恒 false）。
        runCatching { pm.getApplicationInfo("android", 0) }.getOrNull()?.let { system ->
            val systemInfo = ApplicationInfo(system).apply { uid = WEBVIEW_ZYGOTE_UID }
            val placeholder = PackageInfo().apply {
                packageName = ""
                applicationInfo = systemInfo
            }
            apps += AppInfo(
                label = "WebView Zygote",
                packageInfo = placeholder,
                profile = Natives.getAppProfile(WEBVIEW_ZYGOTE_PROFILE_KEY, WEBVIEW_ZYGOTE_UID),
                profileKey = WEBVIEW_ZYGOTE_PROFILE_KEY,
                special = true,
            )
        }
        Pair(apps, discoveredUsers.sorted())
    }

    /**
     * Ultra 分支：应用清单只依赖 PackageManager，授权状态来自 MapleSU SDK 的 su_auth 白名单。
     *
     * 比 KSU 分支少两样东西，而且都必须少：
     *  - 不问 `KsuCli.SHELL.isRoot`、不 bind libsu `RootService`（Ultra 内核上没有 ksud
     *    binder，且这两条最终都会落到 libmaplesu_runtime 上 —— 在 Ultra 内核会重启系统）；
     *  - 不逐包走 `DirectPolicy`（一次性 root 进程），改为读 [UltraAuthorization] 的内存缓存。
     *
     * PackageManager枚举当前Context所属Android user；授权投影使用完整UID，
     * 当前枚举不冒充已取得其他user的完整应用清单。
     */
    @Suppress("DEPRECATION")
    private suspend fun loadUltraAppList(): Pair<List<AppInfo>, List<Int>> {
        val application = ksuApp
        val pm = application.packageManager
        val start = SystemClock.elapsedRealtime()
        val scan = currentCoroutineContext()
        val activation = ModeRuntime.activation
        var delivery: ManagerAuthorizations.CurrentDeliveryRead? = null
        var crossUserUsers: List<Int> = emptyList()
        val (packages, grants) = UltraAppListSnapshot.withPackages(
            packages = {
                val installed = traceUltraListStage("pm_enumerate") {
                    val merged = LinkedHashMap<Pair<String, Int>, PackageInfo>()
                    for (info in pm.getInstalledPackages(0)) {
                        val ai = info.applicationInfo ?: continue
                        merged[info.packageName to ai.uid] = info
                    }
                    runCatching { SuperuserControl.readCrossUserPackages(application) }.getOrNull()?.let { (users, pkgs) ->
                        crossUserUsers = users
                        for (info in pkgs) {
                            val ai = info.applicationInfo ?: continue
                            merged.putIfAbsent(info.packageName to ai.uid, info)
                        }
                    }
                    merged.values.toList()
                }
                traceUltraListStage("labels") {
                    val eligible = installed.filter { info ->
                        val ai = info.applicationInfo ?: return@filter false
                        ai.uid != WEBVIEW_ZYGOTE_UID && (ai.flags and ApplicationInfo.FLAG_HAS_CODE) != 0
                    }
                    resolveLabelsParallel(pm, eligible, activation)
                }
            },
            refresh = { traceUltraListStage("sdk_refresh") { delivery = refreshUltraDelivery(); true } },
            grantedPackages = { UltraAuthorization.grantedPackages() },
            grantedUids = { UltraAuthorization.uidProfiles().filterValues { it.allow }.keys },
        )
        val newApps = traceUltraListStage("profile_projection") {
            packages.map { (info, label) ->
                val ai = requireNotNull(info.applicationInfo)
                AppInfo(
                    label = label,
                    packageInfo = info,
                    profile = Natives.Profile(info.packageName, currentUid = ai.uid,
                        allowSu = grants.isGranted(info.packageName, ai.uid)),
                ).apply { currentDeliveryRead = delivery }
            }
        }.toMutableList()

        // WebView Zygote 与 KSU 分支保持同一行（特殊行，allowSu 恒为 false）。
        runCatching { pm.getApplicationInfo("android", 0) }.getOrNull()?.let { system ->
            val systemInfo = ApplicationInfo(system).apply { uid = WEBVIEW_ZYGOTE_UID }
            val placeholder = PackageInfo().apply {
                packageName = ""
                applicationInfo = systemInfo
            }
            newApps += AppInfo(
                label = "WebView Zygote",
                packageInfo = placeholder,
                profile = Natives.Profile(WEBVIEW_ZYGOTE_PROFILE_KEY, currentUid = WEBVIEW_ZYGOTE_UID,
                    allowSu = false),
                profileKey = WEBVIEW_ZYGOTE_PROFILE_KEY,
                special = true,
            )
        }

        Log.i(TAG, "ultra load cost: ${SystemClock.elapsedRealtime() - start} apps=${newApps.size} " +
            "granted=${grants.size}")
        val allUsers = (listOf(application.applicationInfo.uid / 100_000) + crossUserUsers +
            newApps.filterNot { it.isWebViewZygote }.map { it.uid / 100_000 }).distinct().sorted()
        return newApps to allUsers
    }

    override suspend fun refreshProfiles(currentApps: List<AppInfo>): Result<List<AppInfo>> {
        val requestedMode = ModeRuntime.active
        val activation = ModeRuntime.activation
        val applications = currentApps.toList()
        return profileReads.readResult(ActivationReadScope(activation, requestedMode to applications)) {
            check(ModeRuntime.active == requestedMode && ModeRuntime.activation === activation) { "PAGE_QUERY_CONTEXT_CHANGED" }
            val result = readProfiles(applications)
            check(ModeRuntime.active == requestedMode && ModeRuntime.activation === activation) { "PAGE_QUERY_CONTEXT_CHANGED" }
            result
        }
    }

    private suspend fun readProfiles(currentApps: List<AppInfo>): Result<List<AppInfo>> = withContext(Dispatchers.IO) {
        // 未判定：只读空态 + 明确错误，不发起任何后端/profile 调用。
        if (ModeRuntime.active == null) {
            ModeBootstrap.detectAfterRootGranted(ksuApp, delayMillis = 0L)
            return@withContext Result.failure(SuperUserModeUnresolvedException())
        }
        runCatching {
            if (currentApps.isEmpty()) return@runCatching emptyList()

            if (ModeRuntime.active == WorkMode.LITE && dev.maplesu.manager.runtime.authorization.ManagerAuthorizations.usesManagerAuthority(ksuApp)) {
                val (grants, delivery) = readHookPageSnapshot()
                return@runCatching currentApps.map { app ->
                    app.copy(profile = grants.profile(app.profileKey, app.uid),
                        authorizationStale = grants.isStale(app.profileKey, app.uid), authorizationPending = grants.pendingApply)
                        .apply { currentDeliveryRead = delivery }
                }
            }

            if (ModeRuntime.active == WorkMode.LITE && usesReadyUltraBackend()) {
                var delivery: ManagerAuthorizations.CurrentDeliveryRead? = null
                val grants = traceUltraListStage("sdk_refresh_profiles") {
                    UltraAppListSnapshot.read(
                        refresh = { delivery = refreshUltraDelivery(); true },
                        grantedPackages = { UltraAuthorization.grantedPackages() },
                        grantedUids = { UltraAuthorization.uidProfiles().filterValues { it.allow }.keys },
                    )
                }
                return@runCatching traceUltraListStage("profile_projection") {
                    currentApps.map { app ->
                        app.copy(profile = Natives.Profile(app.profileKey, currentUid = app.uid,
                            allowSu = grants.isGranted(app.profileKey, app.uid)), authorizationStale = false, authorizationPending = false)
                            .apply { currentDeliveryRead = delivery }
                    }
                }
            }

            currentApps.map {
                // KSU 模式下 Natives.getAppProfile 只走 KSU JNI；LITE 下保持原实现。
                val profile = Natives.getAppProfile(it.profileKey, it.uid)
                it.copy(profile = profile, authorizationStale = false, authorizationPending = false)
            }
        }
    }

    private fun refreshUltraDelivery(): ManagerAuthorizations.CurrentDeliveryRead =
        PageReadDeadline.onWorker(PageReadDeadline.limitNanos(5_000L)) {
            val refreshed = UltraAuthorization.refreshDetailed(ksuApp)
                ?: error("SU_AUTH_SCOPE_CHANGED")
            check(refreshed.succeeded) { refreshed.diagnosticSummary }
            val snapshot = refreshed.snapshot ?: error("SU_AUTH_CURRENT_READ_MISSING")
            ManagerAuthorizations.currentDeliveryRead(refreshed.scope, snapshot)
        }

    private inline fun <T> traceUltraListStage(stage: String, block: () -> T): T {
        val start = if (BuildConfig.DEBUG) SystemClock.elapsedRealtime() else 0L
        return try {
            block()
        } finally {
            if (BuildConfig.DEBUG) Log.i("MapleSUStartup",
                "stage=superusers_$stage event=end elapsedMs=${SystemClock.elapsedRealtime() - start}")
        }
    }

    private suspend inline fun connectKsuService(
        crossinline onDisconnect: () -> Unit = {}
    ): Pair<IBinder, ServiceConnection> = withContext(Dispatchers.Main) {
        suspendCancellableCoroutine { cont ->
            val connection = object : ServiceConnection {
                override fun onServiceDisconnected(name: ComponentName?) {
                    onDisconnect()
                }

                override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
                    if (cont.isActive) {
                        cont.resume(binder as IBinder to this)
                    }
                }
            }

            cont.invokeOnCancellation {
                if (Looper.myLooper() == Looper.getMainLooper()) {
                    RootService.unbind(connection)
                } else {
                    Handler(Looper.getMainLooper()).post {
                        RootService.unbind(connection)
                    }
                }
            }

            val intent = Intent(ksuApp, KsuService::class.java)

            val task = RootService.bindOrTask(
                intent,
                Shell.EXECUTOR,
                connection,
            )
            val shell = KsuCli.SHELL
            task?.let { shell.execTask(it) }
        }
    }
}
