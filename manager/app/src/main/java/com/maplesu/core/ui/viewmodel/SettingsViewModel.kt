package com.maplesu.core.ui.viewmodel

import android.system.OsConstants
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.maplesu.core.R
import com.maplesu.core.data.repository.SettingsRepository
import com.maplesu.core.data.repository.SettingsRepositoryImpl
import com.maplesu.core.ksuApp
import com.maplesu.core.Natives
import com.maplesu.core.ui.component.OperationErrors
import com.maplesu.core.ui.screen.settings.AppearancePrefsSnapshot
import com.maplesu.core.ui.screen.settings.SettingsSnapshotCache
import com.maplesu.core.ui.screen.settings.SettingsUiState
import com.maplesu.core.ui.screen.settings.currentUltraComponentDiagnosticSnapshot
import com.maplesu.core.ui.screen.settings.ultraComponentDiagnosticObservations
import com.maplesu.core.ui.screen.settings.NormalHiddenUi
import com.maplesu.core.ui.screen.settings.NormalHiddenFailure
import com.maplesu.core.ui.security.Stealth
import com.maplesu.core.ui.theme.ColorMode
import com.maplesu.core.ui.util.NavIcons
import com.maplesu.core.ui.util.StatusDecoration
import com.maplesu.core.ui.util.ThemeLock
import com.maplesu.core.ui.util.WebAdminCli
import dev.maplesu.manager.runtime.BoundedPageRead
import dev.maplesu.manager.runtime.readResult
import dev.maplesu.manager.runtime.isTransientPageReadCode
import dev.maplesu.manager.workmode.storage.SettingsPrefsRouter
import dev.maplesu.manager.litehidden.NormalHiddenController
import dev.maplesu.manager.litehidden.NormalHiddenEnv
import dev.maplesu.manager.liteweb.RecoveryWebUiControl
import dev.maplesu.manager.liteweb.RecoveryWebUiState
import dev.maplesu.manager.workmode.ui.BFeatureCards
import dev.maplesu.manager.workmode.ui.BFeaturePolicy
import dev.maplesu.manager.workmode.ui.LiteHiddenCardUi
import dev.maplesu.manager.workmode.ui.LiteHiddenRuntimeProxy
import dev.maplesu.manager.workmode.ui.LiteHiddenStatus
import dev.maplesu.manager.workmode.ui.SettingsDataSource
import dev.maplesu.manager.workmode.ui.SettingsModePolicy
import dev.maplesu.manager.workmode.ui.SettingsSection
import dev.maplesu.manager.workmode.ui.WorkModeEntryPolicy
import dev.maplesu.manager.workmode.ui.currentWorkModeEntryPolicy
import dev.maplesu.manager.workmode.ui.currentWorkModeHiddenMask

class SettingsViewModel(
    private val repo: SettingsRepository = SettingsRepositoryImpl()
) : ViewModel() {

    private val _uiState = MutableStateFlow(firstFrameState())
    val uiState: StateFlow<SettingsUiState> = _uiState.asStateFlow()

    private var refreshJob: Job? = null
    private var lastFullRefreshElapsedMs = 0L
    private var lastFullRefreshMode: dev.maplesu.manager.workmode.WorkMode? = null
    private var lastFullRefreshActivation: dev.maplesu.manager.workmode.ModeActivation? = null
    private var startupHiddenRead = false
    private val localRevision = AtomicLong()
    private val activeToggleWrites = AtomicInteger()
    private class ToggleQueue(var committed: Boolean, val activation: Any) {
        val mutex = Mutex()
        var generation = 0L
        var pending = 0
    }
    private val toggleQueues = mutableMapOf<String, ToggleQueue>()
    private val ultraPolicyMutex = Mutex()
    private val ultraPolicyReads = BoundedPageRead<Result<dev.maplesu.manager.modules.UltraModulePolicyState>>()
    private var ultraPolicyGeneration = 0L
    private var ultraPolicyRead: Job? = null
    private var ultraPolicyPending = 0
    private var ultraPolicyCommitted = dev.maplesu.manager.modules.UltraModulePolicyRepository.peek()
    private val jailbreakSelinuxHideMutex = Mutex()
    private val jailbreakSelinuxReads = BoundedPageRead<dev.maplesu.manager.policy.SelinuxStatusHideState>()
    private var jailbreakSelinuxHideGeneration = 0L
    private var jailbreakSelinuxHideRead: Job? = null
    private var jailbreakSelinuxHidePreparedScope: Pair<String?, Any>? = null
    private var jailbreakSelinuxHidePending = 0
    private var jailbreakSelinuxHideCommitted = dev.maplesu.manager.policy.SelinuxStatusHideState()
    private val importedThemeMutex = Mutex()
    private var importedThemeCommitted: SettingsUiState? = null
    private var importedThemePending = 0
    private val importedThemeGenerations = mutableMapOf<String, Long>()
    private var normalHiddenController: NormalHiddenController? = null
    private var normalHiddenUrl: String? = null
    private var normalHiddenRevision = 0L
    private var normalHiddenPreparation: Job? = null

    init {
        // Visible screens own refresh; pager precomposition only consumes the local snapshot.
        viewModelScope.launch {
            kotlinx.coroutines.flow.combine(
                com.maplesu.core.ui.security.HiddenFactsSignal.revision,
                dev.maplesu.manager.runtime.ultra.UltraEnvironmentUpgrade.installedKernelRevision,
                dev.maplesu.manager.workmode.ui.WorkModeSwitchSession.pendingFlow,
                ultraComponentDiagnosticObservations,
            ) { _, _, _, _ -> Unit }.collectLatest {
                // 只读取内存/prefs 确认事实，不等慢 root 读取才收起模式信息。
                // 不调用 refresh()：readState() 本身会发出该信号，否则会形成 root 读取循环。
                val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
                val hiddenRevision = com.maplesu.core.ui.security.HiddenFactsSignal.revision.value
                val (masked, kernelUpdate, diagnostic) = withContext(Dispatchers.IO) {
                    Triple(mustMaskModeUi(), canOfferInstalledKernelUpdate(),
                        currentUltraComponentDiagnosticSnapshot(ksuApp))
                }
                if (masked) {
                    _uiState.update { state ->
                        if (activation !== dev.maplesu.manager.workmode.ModeRuntime.activation ||
                            hiddenRevision != com.maplesu.core.ui.security.HiddenFactsSignal.revision.value) state
                        else state.copy(hiddenMasked = true, installedKernelUpdateRequired = kernelUpdate,
                            ultraComponentDiagnostic = diagnostic,
                            workModeEntry = WorkModeEntryPolicy.NONE,
                            liteHiddenCard = LiteHiddenCardUi.HIDDEN, showWebUiSelfCheck = false)
                    }
                } else if (refreshJob != null) {
                    withContext(Dispatchers.IO) { publishKnownModeUi() }
                }
            }
        }
    }

    /**
     * 首帧只读本进程快照及模式内存事实，不在 ViewModel 创建的组合调用栈读 prefs/JNI。
     * 缓存不作为隐藏状态证明：在后台重新确认前，带模式字样的入口始终遮蔽。
     * 冷启动无快照时的完整结构预热仍需统一启动链路支持，不能用猜测的安全事实替代。
     */
    private fun firstFrameState(): SettingsUiState {
        val policy = SettingsModePolicy.forMode(dev.maplesu.manager.workmode.ModeRuntime.active)
        return SettingsSnapshotCache.initial(policy) {
            SettingsUiState(modePolicy = policy, capabilities = dev.maplesu.manager.workmode.ModeRuntime.capabilities)
        }.copy(
            hiddenMasked = true,
            installedKernelUpdateRequired = false,
            ultraComponentDiagnostic = null,
            workModeEntry = WorkModeEntryPolicy.NONE,
            showWebUiSelfCheck = false,
            liteHiddenCard = LiteHiddenCardUi.HIDDEN,
            normalHidden = NormalHiddenUi(),
            ultraModulePolicy = dev.maplesu.manager.modules.UltraModulePolicyRepository.peek(),
            jailbreakSelinuxHide = dev.maplesu.manager.policy.SelinuxStatusHideState(),
        )
    }

    /** 遮蔽优先，且不跨模式读取 Lite 隐藏事实。只能在后台调用。 */
    private fun mustMaskModeUi(): Boolean {
        val active = dev.maplesu.manager.workmode.ModeRuntime.active ?: return false
        if (active == dev.maplesu.manager.workmode.WorkMode.LITE &&
            com.maplesu.core.ui.security.HiddenStartupConfirm.current(ksuApp)
        ) return true
        return runCatching { currentWorkModeHiddenMask() }.getOrDefault(false)
    }

    /**
     * 本次开机是否由临时越狱（Hook root channel / 越狱 daemon）提供 root。
     *
     * 判据统一在 [com.maplesu.core.ui.JailbreakRuntimeFact]（首页/设置工作模式行/设置工作环境
     * 面板共用），只用于 UI 显示与入口禁用，不授予能力、不阻塞任何真实调用。
     */
    private fun readJailbreakRuntime(): Boolean = com.maplesu.core.ui.JailbreakRuntimeFact.active()

    private fun canOfferInstalledKernelUpdate(): Boolean = runCatching {
        com.maplesu.core.ui.screen.settings.installedUltraUpgradeVisible(
            mode = dev.maplesu.manager.workmode.ModeRuntime.active,
            installed = dev.maplesu.manager.runtime.ultra.UltraEnvironmentUpgrade.installedKernelKnown(ksuApp),
            updateRequired = dev.maplesu.manager.runtime.ultra.UltraEnvironmentUpgrade.installedKernelUpdateRequired(ksuApp),
            hidden = com.maplesu.core.ui.security.HiddenStartupConfirm.masking(ksuApp) ||
                com.maplesu.core.ui.security.HiddenStartupConfirm.current(ksuApp) ||
                com.maplesu.core.ui.security.HiddenStartupConfirm.isPending(ksuApp),
            pending = dev.maplesu.manager.workmode.ui.WorkModeSwitchSession.pending,
        )
    }.getOrDefault(false)

    /** Reuse confirmed startup facts before slower settings reads; no root/SDK calls here. */
    private fun publishKnownModeUi(managerValid: Boolean? = null) {
        val hiddenRevision = com.maplesu.core.ui.security.HiddenFactsSignal.revision.value
        val mode = dev.maplesu.manager.workmode.ModeRuntime.active
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        val policy = SettingsModePolicy.forMode(mode)
        val masked = mustMaskModeUi()
        val diagnostic = currentUltraComponentDiagnosticSnapshot(ksuApp)
        val entry = if (masked) WorkModeEntryPolicy.NONE else currentWorkModeEntryPolicy()
        val hiddenCard = if (!masked && policy.mayRead(SettingsDataSource.LITE_HIDDEN) &&
            com.maplesu.core.ui.security.LiteHiddenRuntime.hasRealObservation()) {
            val state = LiteHiddenRuntimeProxy.currentState()
            val status = LiteHiddenStatus.of(state)
            val hidden = status == LiteHiddenStatus.ON || LiteHiddenRuntimeProxy.isMaskingLite()
            LiteHiddenCardUi(visible = !hidden, hidden = hidden, status = status)
        } else LiteHiddenCardUi.HIDDEN
        _uiState.update { current ->
            if (hiddenRevision != com.maplesu.core.ui.security.HiddenFactsSignal.revision.value ||
                mode != dev.maplesu.manager.workmode.ModeRuntime.active ||
                activation !== dev.maplesu.manager.workmode.ModeRuntime.activation) current
            else current.copy(
                modePolicy = policy,
                capabilities = dev.maplesu.manager.workmode.ModeRuntime.capabilities,
                managerValid = managerValid ?: current.managerValid,
                hiddenMasked = masked,
                installedKernelUpdateRequired = canOfferInstalledKernelUpdate(),
                ultraComponentDiagnostic = diagnostic,
                workModeEntry = entry,
                liteHiddenCard = hiddenCard,
                // 临时越狱运行态：设置页「切换工作模式」行保留但禁用（真实原因见页面文案）。
                isLateLoadMode = readJailbreakRuntime(),
                showWebUiSelfCheck = policy.shows(SettingsSection.WEBUI_SELF_CHECK) && !masked &&
                    !hiddenCard.hidden && !current.bFeatures.stealth.enabled,
            )
        }
    }

    /** 「界面与外观」的 prefs 部分（内存读）；失败保留 [prev] 的对应值。 */
    private fun readAppearanceLocal(prev: AppearancePrefsSnapshot): AppearancePrefsSnapshot =
        runCatching {
            prev.copy(
                homeLargeCard = repo.homeLargeCard,
                snowEnabled = repo.snowEnabled,
                snowSize = repo.snowSize,
                snowSpeed = repo.snowSpeed,
                trollRainEnabled = repo.trollRainEnabled,
                trollRainSize = repo.trollRainSize,
                trollRainSpeed = repo.trollRainSpeed,
                gravityEnabled = repo.gravityEnabled,
                gravityMode = repo.gravityMode,
                translucent = repo.uiTranslucent,
                translucentAlpha = repo.uiTranslucentAlpha,
                wallpaperDim = repo.wallpaperDim,
                wallpaperBlur = repo.wallpaperBlur,
                decorationAnchor = repo.statusDecorationAnchor,
                decorationDim = repo.statusDecorationDim,
                decorationHideText = repo.statusDecorationHideText,
                decorationZoom = repo.statusDecorationZoom,
                navIconCircle = repo.navIconCircle,
                wallpaperKind = repo.wallpaperKind,
                wallpaperLandKind = repo.wallpaperLandKind,
            )
        }.getOrDefault(prev)

    /** 只在后台调用：除 prefs 外还有 [StatusDecoration] / [NavIcons] 的文件存在性判断。 */
    private fun readAppearance(prev: AppearancePrefsSnapshot): AppearancePrefsSnapshot =
        runCatching {
            readAppearanceLocal(prev).copy(
                hasDecoration = StatusDecoration.hasCustom(ksuApp),
                wallpaperBroken = com.maplesu.core.ui.util.WallpaperStore.looksBroken(
                    com.maplesu.core.ui.util.WallpaperStore.Slot.PORTRAIT),
                wallpaperLandBroken = com.maplesu.core.ui.util.WallpaperStore.looksBroken(
                    com.maplesu.core.ui.util.WallpaperStore.Slot.LANDSCAPE),
                customNavIcons = NavIcons.keys.filterTo(LinkedHashSet()) { NavIcons.has(ksuApp, it) },
            )
        }.getOrDefault(prev)

    /** 仅刷新外观与壁纸相关本地偏好/文件状态，避免外观改动触发整页 root/SDK 重读。 */
    fun refreshAppearanceOnly() {
        viewModelScope.launch(Dispatchers.IO) {
            val revision = localRevision.get()
            val prev = _uiState.value
            val appearance = readAppearance(prev.appearance)
            if (revision == localRevision.get() && activeToggleWrites.get() == 0) {
                _uiState.update { it.copy(appearance = appearance) }
            }
        }
    }

    /**
     * 后台刷新（全程 IO）。并发调用合并：模式判定与「页面变为当前页」可能前后脚触发，
     * 不需要把 root 读取跑两遍。
     */
    fun refresh(force: Boolean = true) {
        if (refreshJob?.isActive == true) return
        val now = android.os.SystemClock.elapsedRealtime()
        val activeMode = dev.maplesu.manager.workmode.ModeRuntime.active
        val activeActivation = dev.maplesu.manager.workmode.ModeRuntime.activation
        if (!force &&
            lastFullRefreshElapsedMs > 0L &&
            activeMode == lastFullRefreshMode &&
            activeActivation === lastFullRefreshActivation &&
            now - lastFullRefreshElapsedMs in 0L until 30_000L
        ) {
            refreshAppearanceOnly()
            return
        }
        refreshJailbreakSelinuxHide()
        refreshUltraModulePolicy()
        refreshJob = viewModelScope.launch(Dispatchers.IO) {
            // Read preferences and MapleSU runtime state independently so a failed query
            // retains its previous value without preventing the settings page from opening.
            val revision = localRevision.get()
            val prev = _uiState.value
            val checkUpdate = runCatching { repo.checkUpdate }.getOrDefault(prev.checkUpdate)
            val checkModuleUpdate = runCatching { repo.checkModuleUpdate }.getOrDefault(prev.checkModuleUpdate)
            val themeMode = runCatching { repo.themeMode }.getOrDefault(prev.themeMode)
            val miuixMonet = runCatching { repo.miuixMonet }.getOrDefault(prev.miuixMonet)
            val keyColor = runCatching { repo.keyColor }.getOrDefault(prev.keyColor)
            val enablePredictiveBack = runCatching { repo.enablePredictiveBack }.getOrDefault(prev.enablePredictiveBack)
            val enableSwipeDismiss = runCatching { repo.enableSwipeDismiss }.getOrDefault(prev.enableSwipeDismiss)
            val pagerInterceptionMode = runCatching { repo.pagerInterceptionMode }.getOrDefault(prev.pagerInterceptionMode)
            val enableBlur = runCatching { repo.enableBlur }.getOrDefault(prev.enableBlur)
            val enableFloatingBottomBar = runCatching { repo.enableFloatingBottomBar }.getOrDefault(prev.enableFloatingBottomBar)
            val enableFloatingBottomBarBlur = runCatching { repo.enableFloatingBottomBarBlur }.getOrDefault(prev.enableFloatingBottomBarBlur)
            val enableNavigationBadge = runCatching { repo.enableNavigationBadge }.getOrDefault(prev.enableNavigationBadge)
            val pageScale = runCatching { repo.pageScale }.getOrDefault(prev.pageScale)
            val moduleDescriptionMaxLines = runCatching { repo.moduleDescriptionMaxLines }.getOrDefault(prev.moduleDescriptionMaxLines)
            val enableWebDebugging = runCatching { repo.enableWebDebugging }.getOrDefault(prev.enableWebDebugging)
            val colorStyle = runCatching { repo.colorStyle }.getOrDefault(prev.colorStyle)
            val colorSpec = runCatching { repo.colorSpec }.getOrDefault(prev.colorSpec)

            val uiMode = runCatching { repo.uiMode }.getOrDefault(prev.uiMode)
            val useSoftReboot = runCatching { repo.useSoftReboot }.getOrDefault(prev.useSoftReboot)
            // Publish cheap local preferences before any slower root feature reads.
            val localAppearance = readAppearanceLocal(prev.appearance)
            if (revision == localRevision.get() && activeToggleWrites.get() == 0) {
                _uiState.update { it.copy(
                    uiMode = uiMode, themeMode = themeMode, miuixMonet = miuixMonet,
                    keyColor = keyColor, checkUpdate = checkUpdate, checkModuleUpdate = checkModuleUpdate,
                    enablePredictiveBack = enablePredictiveBack, enableSwipeDismiss = enableSwipeDismiss,
                    pagerInterceptionMode = pagerInterceptionMode, enableBlur = enableBlur,
                    enableFloatingBottomBar = enableFloatingBottomBar, enableFloatingBottomBarBlur = enableFloatingBottomBarBlur,
                    enableNavigationBadge = enableNavigationBadge, pageScale = pageScale,
                    moduleDescriptionMaxLines = moduleDescriptionMaxLines, enableWebDebugging = enableWebDebugging,
                    colorStyle = colorStyle, colorSpec = colorSpec, useSoftReboot = useSoftReboot,
                    appearance = localAppearance,
                ) }
            }


            // ── 2026-10-31 模式独立性：先取唯一裁决，再按许可读取 ──────────────
            // 未判定 → 只有通用项；Ultra 不读任何 KSU 数据；Normal 不读任何 Ultra/Lite 数据。
            // 这些读取会起 root shell / JNI / Ultra SDK 探测，所以不是"渲染时再隐藏"。
            dev.maplesu.manager.workmode.ModeRuntime.awaitPageMode(5_000)
            val policy = SettingsModePolicy.forMode(dev.maplesu.manager.workmode.ModeRuntime.active)
            val managerValid = runCatching { Natives.isManager }.getOrDefault(prev.managerValid)
            publishKnownModeUi(managerValid)

            val readActivation = dev.maplesu.manager.workmode.ModeRuntime.activation
            val readBoot = if (policy.mode == dev.maplesu.manager.workmode.WorkMode.KSU)
                dev.maplesu.manager.runtime.ultra.UltraEnvironmentAutoSetup.currentBootId() else null
            val readFeaturePort = if (policy.mode == dev.maplesu.manager.workmode.WorkMode.KSU)
                dev.maplesu.manager.workmode.backend.KsuBackendRegistry.featurePort() else null
            val readExecutor = if (policy.mode == dev.maplesu.manager.workmode.WorkMode.KSU)
                dev.maplesu.manager.workmode.backend.KsuBackendRegistry.rootShellExecutor() else null
            val readFeatureRevision = readFeaturePort?.readRevision
            fun currentReadScope(): Boolean = policy.mode == dev.maplesu.manager.workmode.ModeRuntime.active &&
                dev.maplesu.manager.workmode.ModeRuntime.activation === readActivation &&
                (policy.mode != dev.maplesu.manager.workmode.WorkMode.KSU || readBoot != null &&
                    dev.maplesu.manager.runtime.ultra.UltraEnvironmentAutoSetup.currentBootId() == readBoot &&
                    dev.maplesu.manager.workmode.backend.KsuBackendRegistry.featurePort() === readFeaturePort &&
                    dev.maplesu.manager.workmode.backend.KsuBackendRegistry.rootShellExecutor() === readExecutor &&
                    (readFeaturePort == null || readFeatureRevision != null && readFeaturePort.readRevision == readFeatureRevision))

            val readSuCompat = policy.mayRead(SettingsDataSource.SU_COMPAT)
            val capabilities = dev.maplesu.manager.workmode.ModeRuntime.capabilities
            val readKsuFeatures = policy.mayRead(SettingsDataSource.KSU_FEATURES) &&
                capabilities.supportsKernelUmount
            val normalSettings = if (readSuCompat || readKsuFeatures) {
                runCatching { repo.readNormalSettings(readKsuFeatures) }.getOrElse { error ->
                    if (error is kotlinx.coroutines.CancellationException) throw error
                    null
                }
            } else null
            val suCompatStatus = if (readSuCompat) normalSettings?.suCompatStatus ?: prev.suCompatStatus else ""
            val isSuEnabled = if (readSuCompat) normalSettings?.suEnabled ?: prev.isSuEnabled else false
            val suCompatMode = if (isSuEnabled) 0 else 2
            val ksuExtras: KsuSettingsExtras? = if (readKsuFeatures && normalSettings != null) {
                runCatching {
                    KsuSettingsExtras(
                        kernelUmount = normalSettings.kernelUmount ?: prev.isKernelUmountEnabled,
                        selinuxHide = normalSettings.selinuxHide ?: prev.isSelinuxHideEnabled,
                        lateLoad = Natives.isLateLoadMode,
                        sulog = normalSettings.sulog ?: prev.isSulogEnabled,
                        adbRoot = normalSettings.adbRoot ?: prev.isAdbRootEnabled,
                        shellSuAdbOnly = normalSettings.shellSuAdbOnly ?: prev.isShellSuAdbOnlyEnabled,
                        defaultUmount = repo.isDefaultUmountModules(),
                    )
                }.getOrNull()
            } else null

            // W18 三卡（Normal 专属）：只有许可位存在时才读取内核 stealth/applock 状态；
            // Ultra/未判定 ⇒ **不调** `Stealth.kernelState()` / `Natives.appLockState()`
            // （LITE 下 stealthState() 恒 -1，调用只会制造 UNKNOWN）。失败保留 prev。
            val readKsuStealth = policy.mayRead(SettingsDataSource.KSU_STEALTH)
            val readKsuAppLock = policy.mayRead(SettingsDataSource.KSU_APP_LOCK)
            val readKsuWebAdmin = policy.mayRead(SettingsDataSource.KSU_WEB_ADMIN)
            val bFeatures: BFeatureCards =
                if (readKsuStealth || readKsuAppLock) {
                    withContext(Dispatchers.IO) {
                        runCatching {
                            BFeaturePolicy.evaluate(
                                capabilities = capabilities,
                                stealthRaw = if (readKsuStealth) Stealth.kernelState() else -1,
                                appLockRaw = if (readKsuAppLock) Natives.appLockState() else -1,
                                webAdminEnabledPref = if (readKsuWebAdmin) repo.webAdminEnabled else false,
                            )
                        }.getOrNull()
                    } ?: prev.bFeatures
                } else {
                    // 非 Normal：不是"沿用上次的三卡"，而是明确无三卡。
                    BFeatureCards.NONE
                }

            // H3/H7：隐藏「设置项」（Ultra 专属；Normal 的隐藏语义是上面的 KSU stealth）。
            // Normal/未判定**不调用** LiteHiddenRuntimeProxy（不是隐藏视觉，是根本不读）。
            val liteHiddenCard = if (policy.mayRead(SettingsDataSource.LITE_HIDDEN)) {
                withContext(Dispatchers.IO) {
                    runCatching {
                        val state = if (startupHiddenRead) {
                            // Reuse in-memory LiteHiddenRuntime state on passive refreshes; explicit
                            // toggles and startup confirmation update LiteHiddenRuntime directly.
                            if (com.maplesu.core.ui.security.LiteHiddenRuntime.hasRealObservation()) {
                                LiteHiddenRuntimeProxy.currentState()
                            } else LiteHiddenRuntimeProxy.readState()
                        } else {
                            com.maplesu.core.ui.security.HiddenStartupConfirm.ensureConfirmedOnce(ksuApp)
                            startupHiddenRead = true
                            if (com.maplesu.core.ui.security.LiteHiddenRuntime.hasRealObservation()) {
                                LiteHiddenRuntimeProxy.currentState()
                            } else dev.maplesu.manager.litehidden.LiteHiddenState.UNKNOWN
                        }
                        val status = LiteHiddenStatus.of(state)
                        val hidden = status == LiteHiddenStatus.ON || LiteHiddenRuntimeProxy.isMaskingLite()
                        LiteHiddenCardUi(visible = !hidden, hidden = hidden, status = status)
                    }.getOrNull()
                } ?: prev.liteHiddenCard
            } else {
                LiteHiddenCardUi.HIDDEN
            }

            // readState() 会通知观察者；从本次真实读取完成后的修订号开始守卫，避免自触发循环。
            val hiddenRevision = com.maplesu.core.ui.security.HiddenFactsSignal.revision.value

            // Normal 专属：内核形态（LKM / 内置）只读行。Ultra/未判定不读。
            val readKernelMode = policy.mayRead(SettingsDataSource.KSU_KERNEL_MODE)
            val isLkmMode = if (readKernelMode) {
                withContext(Dispatchers.IO) { runCatching { repo.isLkmMode() }.getOrNull() }
                    ?: prev.isLkmMode
            } else {
                false
            }

            // 管理器可用性与工作模式入口（旧实现在组合期/主线程读 JNI）。
            val hiddenMasked = mustMaskModeUi()
            val diagnostic = currentUltraComponentDiagnosticSnapshot(ksuApp)
            val workModeEntry = runCatching { currentWorkModeEntryPolicy() }
                .getOrDefault(WorkModeEntryPolicy.NONE)
            // 临时越狱运行态（真实运行事实）：LITE 下也必须有值，设置页据此把
            // 「切换工作模式」行保留但置灰并显示真实原因（用户要求 2026-12-05）。
            val lateLoadRuntime = readJailbreakRuntime()
            val appearance = readAppearance(prev.appearance)
            if (hiddenRevision != com.maplesu.core.ui.security.HiddenFactsSignal.revision.value ||
                !currentReadScope()) return@launch

            _uiState.update {
                if (hiddenRevision != com.maplesu.core.ui.security.HiddenFactsSignal.revision.value ||
                    !currentReadScope()) return@update it
                val acceptPreferences = revision == localRevision.get() && activeToggleWrites.get() == 0
                it.copy(
                    modePolicy = policy,
                    capabilities = capabilities,
                    managerValid = managerValid,
                    hiddenMasked = hiddenMasked,
                    installedKernelUpdateRequired = canOfferInstalledKernelUpdate(),
                    ultraComponentDiagnostic = diagnostic,
                    workModeEntry = if (hiddenMasked) WorkModeEntryPolicy.NONE else workModeEntry,
                    appearance = if (acceptPreferences) appearance else it.appearance,
                    bFeatures = if (acceptPreferences) bFeatures else it.bFeatures,
                    liteHiddenCard = if (hiddenMasked) LiteHiddenCardUi.HIDDEN else liteHiddenCard,
                    // 隐藏生效（Ultra Lite 隐藏 / Normal KSU stealth 明确 ON）后自检入口消失。
                    showWebUiSelfCheck = policy.shows(SettingsSection.WEBUI_SELF_CHECK) && !hiddenMasked &&
                        !liteHiddenCard.hidden && !bFeatures.stealth.enabled,
                    uiMode = if (acceptPreferences) uiMode else it.uiMode,
                    checkUpdate = if (acceptPreferences) checkUpdate else it.checkUpdate,
                    checkModuleUpdate = if (acceptPreferences) checkModuleUpdate else it.checkModuleUpdate,
                    themeMode = if (acceptPreferences) themeMode else it.themeMode,
                    miuixMonet = if (acceptPreferences) miuixMonet else it.miuixMonet,
                    keyColor = if (acceptPreferences) keyColor else it.keyColor,
                    enablePredictiveBack = if (acceptPreferences) enablePredictiveBack else it.enablePredictiveBack,
                    enableSwipeDismiss = if (acceptPreferences) enableSwipeDismiss else it.enableSwipeDismiss,
                    pagerInterceptionMode = if (acceptPreferences) pagerInterceptionMode else it.pagerInterceptionMode,
                    enableBlur = if (acceptPreferences) enableBlur else it.enableBlur,
                    enableFloatingBottomBar = if (acceptPreferences) enableFloatingBottomBar else it.enableFloatingBottomBar,
                    enableFloatingBottomBarBlur = if (acceptPreferences) enableFloatingBottomBarBlur else it.enableFloatingBottomBarBlur,
                    enableNavigationBadge = if (acceptPreferences) enableNavigationBadge else it.enableNavigationBadge,
                    pageScale = if (acceptPreferences) pageScale else it.pageScale,
                    moduleDescriptionMaxLines = if (acceptPreferences) moduleDescriptionMaxLines else it.moduleDescriptionMaxLines,
                    enableWebDebugging = if (acceptPreferences) enableWebDebugging else it.enableWebDebugging,
                    colorStyle = if (acceptPreferences) colorStyle else it.colorStyle,
                    colorSpec = if (acceptPreferences) colorSpec else it.colorSpec,
                    suCompatStatus = if (acceptPreferences) suCompatStatus else it.suCompatStatus,
                    suCompatMode = if (acceptPreferences) suCompatMode else it.suCompatMode,
                    isSuEnabled = if (acceptPreferences) isSuEnabled else it.isSuEnabled,
                    useSoftReboot = if (acceptPreferences) useSoftReboot else it.useSoftReboot,
                    isKernelUmountEnabled = if (!acceptPreferences) it.isKernelUmountEnabled else if (readKsuFeatures) {
                        ksuExtras?.kernelUmount ?: prev.isKernelUmountEnabled
                    } else {
                        false
                    },
                    isSelinuxHideEnabled = if (!acceptPreferences) it.isSelinuxHideEnabled else if (readKsuFeatures) {
                        ksuExtras?.selinuxHide ?: prev.isSelinuxHideEnabled
                    } else {
                        false
                    },
                    isSulogEnabled = if (!acceptPreferences) it.isSulogEnabled else if (readKsuFeatures) {
                        ksuExtras?.sulog ?: prev.isSulogEnabled
                    } else {
                        false
                    },
                    isAdbRootEnabled = if (!acceptPreferences) it.isAdbRootEnabled else if (readKsuFeatures) {
                        ksuExtras?.adbRoot ?: prev.isAdbRootEnabled
                    } else {
                        false
                    },
                    isShellSuAdbOnlyEnabled = if (!acceptPreferences) it.isShellSuAdbOnlyEnabled else if (readKsuFeatures) {
                        ksuExtras?.shellSuAdbOnly ?: prev.isShellSuAdbOnlyEnabled
                    } else {
                        false
                    },
                    isDefaultUmountModules = if (!acceptPreferences) it.isDefaultUmountModules else if (readKsuFeatures) {
                        ksuExtras?.defaultUmount ?: prev.isDefaultUmountModules
                    } else {
                        false
                    },
                    isLkmMode = isLkmMode,
                    isLateLoadMode = lateLoadRuntime,
                )
            }
            SettingsSnapshotCache.store(_uiState.value)
            lastFullRefreshElapsedMs = android.os.SystemClock.elapsedRealtime()
            lastFullRefreshMode = policy.mode
            lastFullRefreshActivation = readActivation
        }
    }

    fun setCheckUpdate(enabled: Boolean) {
        applyLocalSetting("checkUpdate", enabled, { it.checkUpdate },
            { state, value -> state.copy(checkUpdate = value) }) { repo.checkUpdate = enabled }
    }

    private fun refreshUltraModulePolicy() {
        if (dev.maplesu.manager.workmode.ModeRuntime.active == dev.maplesu.manager.workmode.WorkMode.KSU ||
            ultraPolicyPending != 0 || ultraPolicyRead?.isActive == true) return
        val generation = ultraPolicyGeneration
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        ultraPolicyRead = viewModelScope.launch {
            ultraPolicyMutex.withLock {
                if (generation != ultraPolicyGeneration || ultraPolicyPending != 0 ||
                    activation !== dev.maplesu.manager.workmode.ModeRuntime.activation) return@withLock
                val result = ultraPolicyReads.readResult(activation to generation) {
                    withContext(Dispatchers.IO) {
                        if (generation != ultraPolicyGeneration ||
                            activation !== dev.maplesu.manager.workmode.ModeRuntime.activation)
                            throw kotlinx.coroutines.CancellationException()
                        runCatching { dev.maplesu.manager.modules.UltraModulePolicyRepository.read(ksuApp) }
                    }
                }
                result.exceptionOrNull()?.let { if (it is kotlinx.coroutines.CancellationException) throw it }
                if (generation != ultraPolicyGeneration ||
                    activation !== dev.maplesu.manager.workmode.ModeRuntime.activation ||
                    dev.maplesu.manager.workmode.ModeRuntime.active == dev.maplesu.manager.workmode.WorkMode.KSU) return@withLock
                result.onSuccess { state ->
                    ultraPolicyCommitted = state
                    _uiState.update { it.copy(ultraModulePolicy = state) }
                }.onFailure { error ->
                    android.util.Log.w("MapleSUModulePolicy", "Settings read failed", error)
                    _uiState.update { it.copy(ultraModulePolicy = it.ultraModulePolicy.copy(
                        loaded = true, error = error.message ?: "MODULE_POLICY_READ_FAILED")) }
                }
                SettingsSnapshotCache.store(_uiState.value)
            }
        }
    }

    private fun refreshJailbreakSelinuxHide() {
        if (jailbreakSelinuxHidePending != 0 || jailbreakSelinuxHideRead?.isActive == true) return
        val generation = jailbreakSelinuxHideGeneration
        val mode = dev.maplesu.manager.workmode.ModeRuntime.active
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        jailbreakSelinuxHideRead = viewModelScope.launch {
            jailbreakSelinuxHideMutex.withLock {
                if (generation != jailbreakSelinuxHideGeneration || jailbreakSelinuxHidePending != 0 ||
                    activation !== dev.maplesu.manager.workmode.ModeRuntime.activation) return@withLock
                val result = withContext(Dispatchers.IO) {
                    runCatching {
                        val scopeKey = dev.maplesu.manager.runtime.BootId.read() to activation
                        val preparation = if (jailbreakSelinuxHidePreparedScope == scopeKey) {
                            Result.success(Unit)
                        } else {
                            runCatching {
                                dev.maplesu.manager.policy.SelinuxStatusHide.prepareNormal(ksuApp)
                                dev.maplesu.manager.policy.SelinuxStatusHide.prepareHook(ksuApp)
                                jailbreakSelinuxHidePreparedScope = scopeKey
                            }
                        }
                        preparation.exceptionOrNull()?.let { if (it is kotlinx.coroutines.CancellationException) throw it }
                        val state = jailbreakSelinuxReads.read(activation to generation, retryIf = {
                            isTransientPageReadCode(it.error)
                        }) {
                            if (generation != jailbreakSelinuxHideGeneration ||
                                activation !== dev.maplesu.manager.workmode.ModeRuntime.activation)
                                throw kotlinx.coroutines.CancellationException()
                            dev.maplesu.manager.policy.SelinuxStatusHide.queryStatus(ksuApp)
                        }
                        if (state.visible && preparation.isFailure) state.copy(error =
                            preparation.exceptionOrNull()?.message ?: "JAILBREAK_SELINUX_PREPARE_FAILED")
                        else state
                    }
                }
                result.exceptionOrNull()?.let { if (it is kotlinx.coroutines.CancellationException) throw it }
                if (generation != jailbreakSelinuxHideGeneration ||
                    activation !== dev.maplesu.manager.workmode.ModeRuntime.activation ||
                    mode != dev.maplesu.manager.workmode.ModeRuntime.active) return@withLock
                result.onSuccess { state ->
                    jailbreakSelinuxHideCommitted = state
                    _uiState.update { it.copy(jailbreakSelinuxHide = state) }
                }.onFailure { error ->
                    android.util.Log.w("MapleSUModulePolicy", "Jailbreak SELinux hide read failed", error)
                }
            }
        }
    }

    fun setJailbreakSelinuxHide(enabled: Boolean) {
        if (!_uiState.value.jailbreakSelinuxHide.visible) return
        val generation = ++jailbreakSelinuxHideGeneration
        val mode = dev.maplesu.manager.workmode.ModeRuntime.active
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        if (jailbreakSelinuxHidePending == 0) jailbreakSelinuxHideCommitted = _uiState.value.jailbreakSelinuxHide
        jailbreakSelinuxHidePending++
        localRevision.incrementAndGet()
        _uiState.update { it.copy(jailbreakSelinuxHide = it.jailbreakSelinuxHide.copy(requested = enabled, error = null)) }
        viewModelScope.launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            try {
                jailbreakSelinuxHideMutex.withLock {
                    if (activation !== dev.maplesu.manager.workmode.ModeRuntime.activation ||
                        mode != dev.maplesu.manager.workmode.ModeRuntime.active) return@withLock
                    val result = withContext(Dispatchers.IO) {
                        runCatching {
                            check(activation === dev.maplesu.manager.workmode.ModeRuntime.activation)
                            dev.maplesu.manager.policy.SelinuxStatusHide.save(ksuApp, enabled)
                        }
                    }
                    result.exceptionOrNull()?.let { if (it is kotlinx.coroutines.CancellationException) throw it }
                    if (activation !== dev.maplesu.manager.workmode.ModeRuntime.activation ||
                        mode != dev.maplesu.manager.workmode.ModeRuntime.active) return@withLock
                    result.onSuccess { jailbreakSelinuxHideCommitted = it }
                    if (generation == jailbreakSelinuxHideGeneration) {
                        _uiState.update { it.copy(jailbreakSelinuxHide = jailbreakSelinuxHideCommitted) }
                        SettingsSnapshotCache.store(_uiState.value)
                    }
                    result.onFailure { reportSettingFailure("jailbreakSelinuxHide/save", it) }
                    result.getOrNull()?.error?.let { reportSettingFailure("jailbreakSelinuxHide/save", it) }
                }
            } finally {
                jailbreakSelinuxHidePending--
                localRevision.incrementAndGet()
            }
        }
    }

    fun setUltraModulePolicyLoad(enabled: Boolean) {
        val current = _uiState.value.ultraModulePolicy
        saveUltraModulePolicy(current.withLoad(enabled))
    }

    fun setUltraModulePolicyHide(enabled: Boolean, acceptUnverified: Boolean = false) {
        val current = _uiState.value.ultraModulePolicy
        if (!current.loadRequested) return
        if (enabled && current.hideNeedsRiskConfirmation && !acceptUnverified) return
        saveUltraModulePolicy(current.withHide(enabled, acceptUnverified))
    }

    private fun saveUltraModulePolicy(target: dev.maplesu.manager.modules.UltraModulePolicyState) {
        if (dev.maplesu.manager.workmode.ModeRuntime.active == dev.maplesu.manager.workmode.WorkMode.KSU ||
            (target.requested == _uiState.value.ultraModulePolicy.requested &&
                target.unverifiedHide == _uiState.value.ultraModulePolicy.unverifiedHide)) return
        val generation = ++ultraPolicyGeneration
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        if (ultraPolicyPending == 0) ultraPolicyCommitted = _uiState.value.ultraModulePolicy
        ultraPolicyPending++
        localRevision.incrementAndGet()
        _uiState.update { it.copy(ultraModulePolicy = target) }
        viewModelScope.launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            try {
                ultraPolicyMutex.withLock {
                    if (activation !== dev.maplesu.manager.workmode.ModeRuntime.activation ||
                        dev.maplesu.manager.workmode.ModeRuntime.active == dev.maplesu.manager.workmode.WorkMode.KSU) return@withLock
                    val result = withContext(Dispatchers.IO) {
                        runCatching {
                            check(activation === dev.maplesu.manager.workmode.ModeRuntime.activation &&
                                dev.maplesu.manager.workmode.ModeRuntime.active != dev.maplesu.manager.workmode.WorkMode.KSU)
                            dev.maplesu.manager.modules.UltraModulePolicyRepository.save(ksuApp, target.requested, target.unverifiedHide)
                        }
                    }
                    result.exceptionOrNull()?.let { if (it is kotlinx.coroutines.CancellationException) throw it }
                    if (activation !== dev.maplesu.manager.workmode.ModeRuntime.activation) return@withLock
                    result.onSuccess {
                        ultraPolicyCommitted = it
                    }
                    if (generation == ultraPolicyGeneration) {
                        _uiState.update { it.copy(ultraModulePolicy = ultraPolicyCommitted) }
                        SettingsSnapshotCache.store(_uiState.value)
                    }
                    result.onFailure { reportSettingFailure("modulePolicy/save", it) }
                    result.getOrNull()?.error?.let { reportSettingFailure("modulePolicy/save", it) }
                }
            } finally {
                ultraPolicyPending--
                localRevision.incrementAndGet()
            }
        }
    }

    /** Ordered per-setting writes: immediate visual target, real outcome, latest-target rollback. */
    private fun applyToggle(
        key: String,
        enabled: Boolean,
        current: (SettingsUiState) -> Boolean,
        update: (SettingsUiState, Boolean) -> SettingsUiState,
        persist: suspend () -> String?,
    ) {
        if (dev.maplesu.manager.workmode.ModeRuntime.active != dev.maplesu.manager.workmode.WorkMode.KSU) return
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        localRevision.incrementAndGet()
        val queue = toggleQueues[key]?.takeIf { it.activation === activation }
            ?: ToggleQueue(current(_uiState.value), activation).also { toggleQueues[key] = it }
        if (queue.pending == 0) queue.committed = current(_uiState.value)
        val generation = ++queue.generation
        queue.pending++
        activeToggleWrites.incrementAndGet()
        _uiState.update { update(it, enabled) }
        viewModelScope.launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            try {
                queue.mutex.withLock {
                    if (activation !== dev.maplesu.manager.workmode.ModeRuntime.activation ||
                        dev.maplesu.manager.workmode.ModeRuntime.active != dev.maplesu.manager.workmode.WorkMode.KSU) return@withLock
                    val result = withContext(Dispatchers.IO) {
                        runCatching {
                            check(activation === dev.maplesu.manager.workmode.ModeRuntime.activation &&
                                dev.maplesu.manager.workmode.ModeRuntime.active == dev.maplesu.manager.workmode.WorkMode.KSU)
                            persist()
                        }
                    }
                    result.exceptionOrNull()?.let { if (it is kotlinx.coroutines.CancellationException) throw it }
                    if (activation !== dev.maplesu.manager.workmode.ModeRuntime.activation) return@withLock
                    val failure = result.exceptionOrNull()
                    val detail = result.getOrNull()
                    if (failure == null && detail == null) queue.committed = enabled
                    else {
                        if (failure is dev.maplesu.manager.workmode.backend.KsuFeaturePersistenceFailure)
                            queue.committed = enabled // Current kernel value changed; saving config is a separate failure.
                        if (generation == queue.generation) _uiState.update { update(it, queue.committed) }
                        if (failure != null) reportSettingFailure(key, failure)
                        else reportSettingFailure(key, requireNotNull(detail))
                    }
                    SettingsSnapshotCache.store(_uiState.value)
                }
            } finally {
                queue.pending--
                val remaining = activeToggleWrites.decrementAndGet()
                localRevision.incrementAndGet()
                if (remaining == 0 && activation === dev.maplesu.manager.workmode.ModeRuntime.activation) refresh()
            }
        }
    }

    private fun reportSettingFailure(operation: String, error: Throwable) {
        val detail = if (error is dev.maplesu.manager.modules.UltraModulePolicyException) error.receipt.raw
            else error.message ?: error.javaClass.simpleName
        reportSettingFailure(operation, detail)
    }

    private fun settingOperationLabel(operation: String): String = when (operation) {
        "modulePolicy/read" -> "设置 · 读取模块策略"
        "modulePolicy/save" -> "设置 · 保存模块策略"
        "modulePolicy/boot" -> "设置 · 模块策略启动状态"
        "jailbreakSelinuxHide/read" -> "设置 · 读取越狱状态隐藏"
        "jailbreakSelinuxHide/save" -> "设置 · 保存越狱状态隐藏"
        "normalHidden/configuredPort" -> "设置 · 读取隐藏模式端口"
        "normalHidden/prepare" -> "设置 · 准备隐藏模式"
        "normalHidden/copyLink" -> "设置 · 复制恢复链接"
        "normalHidden/openLink" -> "设置 · 打开网页管理入口"
        "normalHidden/activate" -> "设置 · 启用隐藏模式"
        "webAdmin/url" -> "设置 · 获取网页管理地址"
        "webAdmin/copyUrl" -> "设置 · 复制网页管理地址"
        "webAdmin/openUrl" -> "设置 · 打开网页管理地址"
        else -> if (operation.startsWith("theme/")) "设置 · 主题外观" else "设置 · $operation"
    }

    private fun reportSettingFailure(operation: String, detail: String) {
        val safe = detail.replace(Regex("(/[a-z0-9]{4,32}/)[0-9a-fA-F]{16,}"), "$1<REDACTED-TOKEN>")
        OperationErrors.report(settingOperationLabel(operation), dev.maplesu.manager.runtime.ultra.UltraSdkLogging.redact(safe))
    }

    private fun <T> applyLocalSetting(
        key: String,
        target: T,
        current: (SettingsUiState) -> T,
        update: (SettingsUiState, T) -> SettingsUiState,
        persist: () -> Unit,
    ) {
        val previous = current(_uiState.value)
        localRevision.incrementAndGet()
        _uiState.update { update(it, target) }
        try {
            persist()
        } catch (error: Exception) {
            _uiState.update { update(it, previous) }
            reportSettingFailure(key, error)
        } finally {
            localRevision.incrementAndGet()
        }
    }

    fun setStealthEnabled(enabled: Boolean) {
        if (enabled) {
            openNormalHidden()
            return
        }
        if (_uiState.value.normalHidden.busy) return
        val cards = _uiState.value.bFeatures
        if (!cards.stealth.show || !cards.stealth.operable) return
        applyToggle("stealth", enabled, { it.bFeatures.stealth.enabled }, { state, value ->
            state.copy(bFeatures = state.bFeatures.copy(stealth = state.bFeatures.stealth.copy(enabled = value)))
        }) { Stealth.setEnabledReporting(false) }
    }

    fun openNormalHidden() {
        val state = _uiState.value
        val card = state.bFeatures.stealth
        if (dev.maplesu.manager.workmode.ModeRuntime.active != dev.maplesu.manager.workmode.WorkMode.KSU ||
            !card.show || !card.operable || card.enabled || state.normalHidden.visible) return
        val revision = ++normalHiddenRevision
        val previousPreparation = normalHiddenPreparation
        _uiState.update { it.copy(normalHidden = NormalHiddenUi(visible = true, checkingWebUi = true,
            portText = state.normalHidden.portText)) }
        normalHiddenPreparation = viewModelScope.launch {
            try {
                previousPreparation?.join()
                if (revision != normalHiddenRevision || !_uiState.value.normalHidden.visible) return@launch
                val port = withContext(Dispatchers.IO) { NormalHiddenEnv.configuredPort() }
                if (revision != normalHiddenRevision || !_uiState.value.normalHidden.visible) return@launch
                _uiState.update { it.copy(normalHidden = it.normalHidden.copy(
                    checkingWebUi = false,
                    portText = port?.toString() ?: it.normalHidden.portText)) }
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                android.util.Log.w("NormalHidden", "Configured-port probe failed", error)
                if (revision == normalHiddenRevision && _uiState.value.normalHidden.visible)
                    reportSettingFailure("normalHidden/configuredPort", error)
            } finally {
                if (revision == normalHiddenRevision) _uiState.update {
                    it.copy(normalHidden = it.normalHidden.copy(checkingWebUi = false))
                }
            }
        }
    }

    fun setNormalHiddenPort(raw: String) {
        val current = _uiState.value.normalHidden
        val updated = current.withPort(raw)
        if (current == updated) return
        normalHiddenRevision++
        normalHiddenController?.cancel()
        normalHiddenUrl = null
        _uiState.update { it.copy(normalHidden = updated) }
    }

    fun prepareNormalHidden() {
        val ui = _uiState.value.normalHidden
        if (!ui.canPrepare || !ui.portValid ||
            dev.maplesu.manager.workmode.ModeRuntime.active != dev.maplesu.manager.workmode.WorkMode.KSU) return
        val revision = ++normalHiddenRevision
        val previousPreparation = normalHiddenPreparation
        normalHiddenUrl = null
        _uiState.update { it.copy(normalHidden = NormalHiddenUi(visible = true, preparing = true,
            webUiState = ui.webUiState, portText = ui.portText)) }
        normalHiddenPreparation = viewModelScope.launch {
            try {
                // Cancellation invalidates the session but does not interrupt root preparation mid-write.
                previousPreparation?.join()
                if (revision != normalHiddenRevision || !_uiState.value.normalHidden.visible) return@launch
                val controller = normalHiddenController ?: withContext(Dispatchers.IO) { NormalHiddenEnv.create(ksuApp) }
                if (revision != normalHiddenRevision || !_uiState.value.normalHidden.visible) {
                    controller?.cancel()
                    return@launch
                }
                normalHiddenController = controller
                val (result, webUiState) = withContext(Dispatchers.IO) {
                    val prepared = controller?.prepare(ui.portText.toInt())
                    prepared to if (prepared?.ok == true) RecoveryWebUiState.RUNNING else RecoveryWebUiControl().status().state
                }
                if (revision != normalHiddenRevision || !_uiState.value.normalHidden.visible) {
                    controller?.cancel()
                    return@launch
                }
                val ready = result?.ok == true && !result.recoveryUrl.isBlank() &&
                    dev.maplesu.manager.workmode.ModeRuntime.active == dev.maplesu.manager.workmode.WorkMode.KSU
                normalHiddenUrl = result?.recoveryUrl?.takeIf { ready }
                if (!ready) {
                    controller?.cancel()
                    android.util.Log.w("NormalHidden", "Preparation rejected: ${result?.code ?: "NORMAL_RECOVERY_UNAVAILABLE"}")
                    reportSettingFailure("normalHidden/prepare", result?.code ?: "NORMAL_RECOVERY_UNAVAILABLE")
                }
                _uiState.update { it.copy(normalHidden = NormalHiddenUi(visible = true,
                    portText = ui.portText,
                    linkAvailable = ready,
                    webUiState = webUiState,
                    failure = if (ready) null else NormalHiddenFailure.PREPARE)) }
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                android.util.Log.w("NormalHidden", "Preparation failed", error)
                if (revision == normalHiddenRevision && _uiState.value.normalHidden.visible) {
                    normalHiddenController?.cancel()
                    normalHiddenUrl = null
                    reportSettingFailure("normalHidden/prepare", error)
                }
            } finally {
                if (revision == normalHiddenRevision && _uiState.value.normalHidden.preparing) {
                    _uiState.update { it.copy(normalHidden = it.normalHidden.copy(
                        preparing = false, failure = NormalHiddenFailure.PREPARE)) }
                }
            }
        }
    }

    fun dismissNormalHidden() {
        if (_uiState.value.normalHidden.activating) return
        normalHiddenRevision++
        normalHiddenController?.cancel()
        normalHiddenUrl = null
        _uiState.update { it.copy(normalHidden = NormalHiddenUi(portText = it.normalHidden.portText)) }
    }

    fun copyNormalHiddenLink() {
        val ui = _uiState.value.normalHidden
        val url = normalHiddenUrl
        if (!ui.visible || ui.busy || ui.completed || !ui.linkAvailable || url.isNullOrBlank()) return
        val copied = WebAdminCli.copyUrl(ksuApp, url)
        _uiState.update { it.copy(normalHidden = it.normalHidden.copy(
            linkAccessed = it.normalHidden.linkAccessed || copied,
            failure = if (copied) null else NormalHiddenFailure.COPY)) }
        if (!copied) reportSettingFailure("normalHidden/copyLink", ksuApp.getString(R.string.work_mode_webadmin_copy_failed))
    }

    fun openNormalHiddenLink() {
        val ui = _uiState.value.normalHidden
        val url = normalHiddenUrl
        if (!ui.visible || ui.busy || ui.completed || !ui.linkAvailable || url.isNullOrBlank()) return
        val error = WebAdminCli.openInBrowser(ksuApp, url)
        val opened = error == null
        _uiState.update { it.copy(normalHidden = it.normalHidden.copy(
            linkAccessed = it.normalHidden.linkAccessed || opened,
            failure = if (opened) null else NormalHiddenFailure.OPEN)) }
        if (error != null) reportSettingFailure("normalHidden/openLink", error)
    }

    fun saveNormalHiddenLink() {
        if (!_uiState.value.normalHidden.canSaveLink) return
        _uiState.update { it.copy(normalHidden = it.normalHidden.copy(linkSaved = true, failure = null)) }
    }

    fun confirmNormalHidden() {
        val controller = normalHiddenController ?: return
        if (!_uiState.value.normalHidden.canConfirm || normalHiddenUrl.isNullOrBlank() ||
            dev.maplesu.manager.workmode.ModeRuntime.active != dev.maplesu.manager.workmode.WorkMode.KSU) return
        val revision = ++normalHiddenRevision
        localRevision.incrementAndGet()
        activeToggleWrites.incrementAndGet()
        _uiState.update { it.copy(normalHidden = it.normalHidden.copy(activating = true, failure = null)) }
        viewModelScope.launch {
            val result = try {
                withContext(Dispatchers.IO) { controller.activate() }
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                if (revision == normalHiddenRevision && _uiState.value.normalHidden.visible)
                    reportSettingFailure("normalHidden/activate", error)
                null
            } finally {
                activeToggleWrites.decrementAndGet()
                localRevision.incrementAndGet()
            }
            if (revision != normalHiddenRevision) return@launch
            normalHiddenUrl = null
            if (result?.ok == true) {
                _uiState.update { it.copy(normalHidden = NormalHiddenUi(visible = true, completed = true,
                    portText = it.normalHidden.portText),
                    hiddenMasked = true, workModeEntry = WorkModeEntryPolicy.NONE,
                    showWebUiSelfCheck = false, bFeatures = it.bFeatures.copy(
                        stealth = it.bFeatures.stealth.copy(enabled = true))) }
            } else {
                controller.cancel()
                result?.let { reportSettingFailure("normalHidden/activate", it.code) }
                _uiState.update { it.copy(normalHidden = NormalHiddenUi(visible = true,
                    portText = it.normalHidden.portText,
                    failure = NormalHiddenFailure.ACTIVATE)) }
            }
        }
    }

    override fun onCleared() {
        normalHiddenRevision++
        normalHiddenController?.cancel()
        normalHiddenUrl = null
        super.onCleared()
    }

    fun setWebAdminEnabled(enabled: Boolean) {
        val cards = _uiState.value.bFeatures
        if (!cards.webAdmin.show || !cards.webAdmin.operable) return
        applyToggle("webAdmin", enabled, { it.bFeatures.webAdmin.enabled }, { state, value ->
            state.copy(bFeatures = state.bFeatures.copy(webAdmin = state.bFeatures.webAdmin.copy(enabled = value)))
        }) {
            if (WebAdminCli.setEnabled(enabled)) {
                repo.webAdminEnabled = enabled
                null
            } else ksuApp.getString(R.string.work_mode_webadmin_failed)
        }
    }

    /** 复制网页管理器访问地址（含一次性 key，只走内存，不进 state/日志）。 */
    fun copyWebAdminUrl() {
        viewModelScope.launch {
            try {
                val url = withContext(Dispatchers.IO) { WebAdminCli.url() }
                if (url.isBlank()) reportSettingFailure("webAdmin/url", ksuApp.getString(R.string.work_mode_webadmin_failed))
                else if (!WebAdminCli.copyUrl(ksuApp, url))
                    reportSettingFailure("webAdmin/copyUrl", ksuApp.getString(R.string.work_mode_webadmin_copy_failed))
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                reportSettingFailure("webAdmin/copyUrl", error)
            }
        }
    }

    /** 用浏览器打开网页管理器（地址含 key）。 */
    fun openWebAdminUrl() {
        viewModelScope.launch {
            try {
                val url = withContext(Dispatchers.IO) { WebAdminCli.url() }
                if (url.isBlank()) {
                    reportSettingFailure("webAdmin/url", ksuApp.getString(R.string.work_mode_webadmin_failed))
                    return@launch
                }
                WebAdminCli.openInBrowser(ksuApp, url)?.let { reportSettingFailure("webAdmin/openUrl", it) }
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                reportSettingFailure("webAdmin/openUrl", error)
            }
        }
    }

    fun setUiMode(mode: String) {
        val oldMode = repo.uiMode
        val currentThemeMode = repo.themeMode

        // 主题锁定:界面风格(miuix/material)可以切,但颜色模式固定不动
        val newThemeMode = if (com.maplesu.core.ui.util.AppearancePreferences.prefs(com.maplesu.core.ksuApp).contains("theme_document")) {
            currentThemeMode
        } else if (ThemeLock.ENABLED) {
            ThemeLock.THEME_MODE
        } else when (oldMode) {
            "material" if mode == "miuix" -> {
                val colorMode = ColorMode.fromValue(currentThemeMode)
                val baseMode = if (colorMode == ColorMode.DARK_AMOLED) 2 else currentThemeMode
                if (repo.miuixMonet && !colorMode.isMonet) {
                    ColorMode.fromValue(baseMode).toMonetMode()
                } else if (!repo.miuixMonet && colorMode.isMonet) {
                    ColorMode.fromValue(baseMode).toNonMonetMode()
                } else baseMode
            }

            "miuix" if mode == "material" -> {
                val colorMode = ColorMode.fromValue(currentThemeMode)
                if (colorMode.isMonet) {
                    colorMode.toNonMonetMode()
                } else currentThemeMode
            }

            else -> currentThemeMode
        }

        applyLocalSetting("uiMode", mode to newThemeMode, { it.uiMode to it.themeMode },
            { state, value -> state.copy(uiMode = value.first, themeMode = value.second) }) {
            repo.uiMode = mode
            repo.themeMode = newThemeMode
            _uiState.update { it.copy(
                enablePredictiveBack = repo.enablePredictiveBack,
                enableBlur = repo.enableBlur,
                enableFloatingBottomBar = repo.enableFloatingBottomBar,
                enableFloatingBottomBarBlur = repo.enableFloatingBottomBarBlur,
            ) }
        }
    }

    fun setCheckModuleUpdate(enabled: Boolean) {
        applyLocalSetting("checkModuleUpdate", enabled, { it.checkModuleUpdate },
            { state, value -> state.copy(checkModuleUpdate = value) }) { repo.checkModuleUpdate = enabled }
    }

    fun setThemeMode(mode: Int) {
        // 主题锁定:忽略
        if (ThemeLock.ENABLED) return
        val currentUiMode = repo.uiMode
        val effectiveMode = if (currentUiMode == "miuix" && _uiState.value.miuixMonet) {
            mode + 3
        } else {
            mode
        }
        val current: (SettingsUiState) -> Int = { it.themeMode }
        val update: (SettingsUiState, Int) -> SettingsUiState = { state, value -> state.copy(themeMode = value) }
        if (editImportedThemeColors("themeMode", effectiveMode, current, update,
                mapOf("nightModeFollowSys" to (mode == 0), "nightModeEnabled" to (mode == 2), "maplesu.amoled" to false))) return
        applyLocalSetting("themeMode", effectiveMode, current, update) { repo.themeMode = effectiveMode }
    }

    fun setHomeLargeCard(enabled: Boolean) {
        applyLocalSetting("homeLargeCard", enabled, { it.appearance.homeLargeCard },
            { state, value -> state.copy(appearance = state.appearance.copy(homeLargeCard = value)) }) {
            repo.homeLargeCard = enabled
        }
    }

    fun applyComicPreset() {
        val appearance = _uiState.value.appearance.copy(homeLargeCard = true, snowEnabled = true,
            trollRainEnabled = false, decorationAnchor = 0, decorationZoom = 1f, decorationDim = 0.35f,
            decorationHideText = false)
        applyLocalSetting("comicPreset", appearance to Triple(true, true, true),
            { it.appearance to Triple(it.enableBlur, it.enableFloatingBottomBar, it.enableFloatingBottomBarBlur) },
            { state, value -> state.copy(appearance = value.first, enableBlur = value.second.first,
                enableFloatingBottomBar = value.second.second, enableFloatingBottomBarBlur = value.second.third) }) {
            repo.applyComicPreset(true)
            _uiState.update { it.copy(appearance = readAppearanceLocal(it.appearance)) }
        }
    }

    fun setColorMode(mode: ColorMode) {
        // 主题锁定:忽略
        if (ThemeLock.ENABLED) return
        val current: (SettingsUiState) -> Int = { it.themeMode }
        val update: (SettingsUiState, Int) -> SettingsUiState = { state, value -> state.copy(themeMode = value) }
        if (editImportedThemeColors("themeMode", mode.value, current, update,
                mapOf("nightModeFollowSys" to mode.isSystem, "nightModeEnabled" to mode.isDark, "maplesu.amoled" to mode.isAmoled))) return
        applyLocalSetting("themeMode", mode.value, current, update) { repo.themeMode = mode.value }
    }

    fun setMiuixMonet(enabled: Boolean) {
        // 主题锁定:忽略
        if (ThemeLock.ENABLED) return
        if (editImportedThemeColors("miuixMonet", enabled, { it.miuixMonet },
                { state, value -> state.copy(miuixMonet = value) }, mapOf("useSystemDynamicColor" to enabled))) return
        val currentThemeMode = repo.themeMode
        val colorMode = ColorMode.fromValue(currentThemeMode)
        val newThemeMode = if (enabled) {
            if (!colorMode.isMonet) colorMode.toMonetMode() else currentThemeMode
        } else {
            if (colorMode.isMonet) colorMode.toNonMonetMode() else currentThemeMode
        }
        val current: (SettingsUiState) -> Pair<Boolean, Int> = { it.miuixMonet to it.themeMode }
        val update: (SettingsUiState, Pair<Boolean, Int>) -> SettingsUiState = { state, value ->
            state.copy(miuixMonet = value.first, themeMode = value.second) }
        applyLocalSetting("miuixMonet", enabled to newThemeMode, current, update) {
            repo.miuixMonet = enabled
            repo.themeMode = newThemeMode
        }
    }

    fun setKeyColor(color: Int) {
        val current: (SettingsUiState) -> Int = { it.keyColor }
        val update: (SettingsUiState, Int) -> SettingsUiState = { state, value -> state.copy(keyColor = value) }
        if (editImportedThemeColors("keyColor", color, current, update,
                mapOf("useSystemDynamicColor" to (color == 0), "finasu_keyColor" to color))) return
        applyLocalSetting("keyColor", color, current, update) { repo.keyColor = color }
    }

    fun setColorStyle(style: String) {
        val current: (SettingsUiState) -> String = { it.colorStyle }
        val update: (SettingsUiState, String) -> SettingsUiState = { state, value -> state.copy(colorStyle = value) }
        if (editImportedThemeColors("colorStyle", style, current, update,
                mapOf("colorStyle" to style.replace(Regex("([a-z])([A-Z])"), "$1_$2").uppercase()))) return
        applyLocalSetting("colorStyle", style, current, update) { repo.colorStyle = style }
    }

    fun setColorSpec(spec: String) {
        val current: (SettingsUiState) -> String = { it.colorSpec }
        val update: (SettingsUiState, String) -> SettingsUiState = { state, value -> state.copy(colorSpec = value) }
        if (editImportedThemeColors("colorSpec", spec, current, update,
                mapOf("colorStandard" to if (spec == "SPEC_2021") "MD3_2021" else "M3E_2025"))) return
        applyLocalSetting("colorSpec", spec, current, update) { repo.colorSpec = spec }
    }

    /** Theme edits share the import mutex and publish document/preferences as one snapshot. */
    private fun <T> editImportedThemeColors(
        key: String,
        target: T,
        current: (SettingsUiState) -> T,
        update: (SettingsUiState, T) -> SettingsUiState,
        changes: Map<String, Any>,
    ): Boolean {
        if (!com.maplesu.core.ui.util.AppearancePreferences.prefs(ksuApp).contains("theme_document")) return false
        if (importedThemePending == 0) importedThemeCommitted = _uiState.value
        val generation = (importedThemeGenerations[key] ?: 0L) + 1L
        importedThemeGenerations[key] = generation
        importedThemePending++
        activeToggleWrites.incrementAndGet()
        localRevision.incrementAndGet()
        _uiState.update { update(it, target) }
        viewModelScope.launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            try {
                importedThemeMutex.withLock {
                    try {
                        com.maplesu.core.theme.ThemeRepository(ksuApp).edit(changes)
                        importedThemeCommitted = update(requireNotNull(importedThemeCommitted), target)
                    } catch (cancelled: kotlinx.coroutines.CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        if (generation == importedThemeGenerations[key]) {
                            val committed = current(requireNotNull(importedThemeCommitted))
                            _uiState.update { update(it, committed) }
                        }
                        reportSettingFailure("theme/$key", error)
                    }
                }
            } finally {
                importedThemePending--
                activeToggleWrites.decrementAndGet()
                localRevision.incrementAndGet()
                if (importedThemePending == 0) refresh()
            }
        }
        return true
    }

    fun setEnablePredictiveBack(enabled: Boolean) {
        applyLocalSetting("predictiveBack", enabled, { it.enablePredictiveBack },
            { state, value -> state.copy(enablePredictiveBack = value) }) { repo.enablePredictiveBack = enabled }
    }

    fun setEnableSwipeDismiss(enabled: Boolean) {
        applyLocalSetting("swipeDismiss", enabled, { it.enableSwipeDismiss },
            { state, value -> state.copy(enableSwipeDismiss = value) }) { repo.enableSwipeDismiss = enabled }
    }

    fun setPagerInterceptionMode(mode: Int) {
        applyLocalSetting("pagerInterception", mode.coerceIn(0, 2), { it.pagerInterceptionMode },
            { state, value -> state.copy(pagerInterceptionMode = value) }) { repo.pagerInterceptionMode = mode }
    }

    fun setEnableBlur(enabled: Boolean) {
        // 主题锁定:忽略
        if (ThemeLock.ENABLED) return
        applyLocalSetting("blur", enabled, { it.enableBlur },
            { state, value -> state.copy(enableBlur = value) }) { repo.enableBlur = enabled }
    }

    fun setEnableFloatingBottomBar(enabled: Boolean) {
        // 主题锁定:忽略
        if (ThemeLock.ENABLED) return
        applyLocalSetting("floatingBottomBar", enabled, { it.enableFloatingBottomBar },
            { state, value -> state.copy(enableFloatingBottomBar = value) }) { repo.enableFloatingBottomBar = enabled }
    }

    fun setEnableFloatingBottomBarBlur(enabled: Boolean) {
        // 主题锁定:忽略
        if (ThemeLock.ENABLED) return
        applyLocalSetting("floatingBottomBarBlur", enabled, { it.enableFloatingBottomBarBlur },
            { state, value -> state.copy(enableFloatingBottomBarBlur = value) }) { repo.enableFloatingBottomBarBlur = enabled }
    }

    fun setEnableNavigationBadge(enabled: Boolean) {
        // 主题锁定:忽略
        if (ThemeLock.ENABLED) return
        applyLocalSetting("navigationBadge", enabled, { it.enableNavigationBadge },
            { state, value -> state.copy(enableNavigationBadge = value) }) { repo.enableNavigationBadge = enabled }
    }

    fun setPageScale(scale: Float) {
        applyLocalSetting("pageScale", scale, { it.pageScale },
            { state, value -> state.copy(pageScale = value) }) { repo.pageScale = scale }
    }

    fun setModuleDescriptionMaxLines(lines: Int) {
        applyLocalSetting("moduleDescriptionMaxLines", lines, { it.moduleDescriptionMaxLines },
            { state, value -> state.copy(moduleDescriptionMaxLines = value) }) { repo.moduleDescriptionMaxLines = lines }
    }

    fun setEnableWebDebugging(enabled: Boolean) {
        applyLocalSetting("webDebugging", enabled, { it.enableWebDebugging },
            { state, value -> state.copy(enableWebDebugging = value) }) { repo.enableWebDebugging = enabled }
    }

    fun setSuCompatMode(mode: Int) {
        if (mode != 0 && mode != 2) return
        val enabled = mode == 0
        applyToggle("suCompat", enabled, { it.isSuEnabled }, { state, value ->
            state.copy(isSuEnabled = value, suCompatMode = if (value) 0 else 2)
        }) {
            if (repo.setSuEnabled(enabled)) {
                repo.setSuCompatModePref(mode)
                null
            } else ksuApp.getString(R.string.ui_polish_setting_failed)
        }
    }

    fun setKernelUmountEnabled(enabled: Boolean) = applyToggle("kernelUmount", enabled,
        { it.isKernelUmountEnabled }, { state, value -> state.copy(isKernelUmountEnabled = value) }) {
        if (repo.setKernelUmountEnabled(enabled)) { repo.execKsudFeatureSave(); null }
        else ksuApp.getString(R.string.ui_polish_setting_failed)
    }

    fun setSelinuxHideEnabled(enabled: Boolean) = applyToggle("selinuxHide", enabled,
        { it.isSelinuxHideEnabled }, { state, value -> state.copy(isSelinuxHideEnabled = value) }) {
        when (val result = repo.setSelinuxHideEnabled(enabled)) {
            0, -OsConstants.EAGAIN -> {
                repo.execKsudFeatureSave()
                null
            }
            else -> "SET_SELINUX_HIDE_FAILED:result=$result"
        }
    }

    fun setAutoJailbreak(enabled: Boolean) {
        applyLocalSetting("autoJailbreak", enabled, { it.autoJailbreak },
            { state, value -> state.copy(autoJailbreak = value) }) { repo.autoJailbreak = enabled }
    }

    fun setUseSoftReboot(enabled: Boolean) {
        applyLocalSetting("softReboot", enabled, { it.useSoftReboot },
            { state, value -> state.copy(useSoftReboot = value) }) { repo.useSoftReboot = enabled }
    }

    fun setSulogEnabled(enabled: Boolean) = applyToggle("sulog", enabled,
        { it.isSulogEnabled }, { state, value -> state.copy(isSulogEnabled = value) }) {
        if (repo.setSulogEnabled(enabled)) { repo.execKsudFeatureSave(); null }
        else ksuApp.getString(R.string.ui_polish_setting_failed)
    }

    fun setShellSuAdbOnlyEnabled(enabled: Boolean) = applyToggle("shellSuAdbOnly", enabled,
        { it.isShellSuAdbOnlyEnabled }, { state, value -> state.copy(isShellSuAdbOnlyEnabled = value) }) {
        if (repo.setShellSuAdbOnlyEnabled(enabled)) { repo.execKsudFeatureSave(); null }
        else ksuApp.getString(R.string.ui_polish_setting_failed)
    }

    fun setAdbRootEnabled(enabled: Boolean) = applyToggle("adbRoot", enabled,
        { it.isAdbRootEnabled }, { state, value -> state.copy(isAdbRootEnabled = value) }) {
        if (repo.setAdbRootEnabled(enabled)) { repo.execKsudFeatureSave(); null }
        else ksuApp.getString(R.string.ui_polish_setting_failed)
    }

    fun setDefaultUmountModules(enabled: Boolean) = applyToggle("defaultUmount", enabled,
        { it.isDefaultUmountModules }, { state, value -> state.copy(isDefaultUmountModules = value) }) {
        if (repo.setDefaultUmountModules(enabled)) null else ksuApp.getString(R.string.ui_polish_setting_failed)
    }

}


/**
 * W15 六项 KSU 设置行的聚合读取结果（04-ui-contract §3.4）。
 * 只在 B（能力位 `supportsKernelUmount` 等为 true）时构造；A 下为 null ⇒ 零新增 IO。
 */
private data class KsuSettingsExtras(
    val kernelUmount: Boolean,
    val selinuxHide: Boolean,
    val lateLoad: Boolean,
    val sulog: Boolean,
    val adbRoot: Boolean,
    val shellSuAdbOnly: Boolean,
    val defaultUmount: Boolean,
)
