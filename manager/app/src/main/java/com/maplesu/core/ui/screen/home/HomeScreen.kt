package com.maplesu.core.ui.screen.home

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.maplesu.core.ui.component.maple.*
import com.maplesu.core.ui.LocalUiMode
import com.maplesu.core.ui.UiMode
import com.maplesu.core.R
import com.maplesu.core.ui.component.OperationErrors
import com.maplesu.core.ui.screen.settings.rememberUltraEnvironmentInstallPanel
import com.maplesu.core.ui.screen.settings.rememberUltraEnvironmentPanel
import com.maplesu.core.ui.screen.settings.UltraComponentDiagnosticRequests
import com.maplesu.core.ui.navigation3.Navigator
import com.maplesu.core.ui.navigation3.Route
import com.maplesu.core.ui.viewmodel.HomeViewModel
import dev.maplesu.manager.jailbreak.JailbreakSelectionDialog
import dev.maplesu.manager.workmode.ui.WorkModeSwitchSheet
import dev.maplesu.manager.runtime.ultra.UltraSdkUpgradeRequirement

@Composable
fun HomePager(
    viewModel: HomeViewModel,
    navigator: Navigator,
    bottomInnerPadding: Dp,
    isCurrentPage: Boolean = true,
    authorizedCount: Int? = null,
    moduleEnabledCount: Int? = null,
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val sdkUpgradeState by UltraSdkUpgradeRequirement.state.collectAsStateWithLifecycle()
    val requiredSdkUpgrade = sdkUpgradeState?.takeIf { it === UltraSdkUpgradeRequirement.current() }
    val uriHandler = LocalUriHandler.current
    val context = LocalContext.current
    val latestIsCurrentPage by rememberUpdatedState(isCurrentPage)
    val initialResumeHandled = rememberSaveable { mutableStateOf(false) }
    var initialPageEntryHandled by rememberSaveable { mutableStateOf(false) }
    var showJailbreakSelection by rememberSaveable { mutableStateOf(false) }

    // A（Lite 隐藏）生效或真实事务期间走「未安装」伪装；普通未知仅保留历史显示。
    // 管理入口由同一份隐藏事实决定，不从显示缓存获得能力。
    //
    // 组合期不读 JNI / prefs / 文件：事实全部来自 HomeViewModel.entryFacts。隐藏事实一变就由
    // HiddenFactsSignal 推过来，不等切页/回前台，否则隐藏刚生效那几帧仍会露出入口（真机实测）。
    val entryFacts by viewModel.entryFacts.collectAsStateWithLifecycle()
    val liteHiddenMasking = entryFacts.hidden.masking
    // 事务确认信号可能先于整页刷新到达；不能在这段间隙继续显示旧的“正在运行”。
    val hiddenConfirming = entryFacts.hidden.confirming
    val displayState = remember(uiState, entryFacts.hidden) {
        uiState.withHiddenFacts(entryFacts.hidden)
    }
    HomeEnvironmentErrors(displayState, isCurrentPage)

    LaunchedEffect(isCurrentPage) {
        if (isCurrentPage) {
            if (initialPageEntryHandled) viewModel.refreshOnForeground()
            viewModel.refreshEntryFacts()
            initialPageEntryHandled = true
        }
    }

    LifecycleResumeEffect(Unit) {
        if (initialResumeHandled.value && latestIsCurrentPage) {
            viewModel.refreshOnForeground()
        }
        // 回前台：模式/隐藏可能已在后台变化。
        viewModel.refreshEntryFacts()
        initialResumeHandled.value = true
        onPauseOrDispose { }
    }

    // 隐藏生效/隐藏确认窗口内：**任何**管理器专属入口都不许出现（不只是状态卡）。
    val suppressEntries = entryFacts.hidden.suppressEntries
    val workModeEntry = if (suppressEntries || requiredSdkUpgrade != null) {
        dev.maplesu.manager.workmode.ui.WorkModeEntryPolicy.NONE
    } else {
        entryFacts.workModeEntry
    }
    val workModeSwitch = if (suppressEntries || requiredSdkUpgrade != null) {
        HomeWorkModeSwitchState.HIDDEN
    } else {
        entryFacts.workModeSwitch
    }

    val brandFacts = UltraBrandFacts(
        active = displayState.displayEnvironmentMode,
        installed = if (displayState.showInstalledStatus) HomeInstallSignal.INSTALLED else HomeInstallSignal.UNKNOWN,
        liteHidden = HomeHiddenSignal.of(liteHiddenMasking),
        ksuStealth = HomeHiddenSignal.of(workModeSwitch.blocked == HomeWorkModeSwitchBlock.STEALTH_MASKED),
        hiddenConfirming = hiddenConfirming,
    )
    val aboutShowsModes = !suppressEntries && !hidesModeInfo(brandFacts)
    val ultraVisible = shouldShowUltraBrand(brandFacts)
    // 主卡与顶部字样复用同一个结果；不修改原检测，也不把安装事实当成 root 能力。
    val statusState = remember(displayState, ultraVisible) {
        displayState.copy(ultraBrandVisible = ultraVisible)
    }
    LaunchedEffect(statusState.environmentChecking, statusState.showEnvironmentReady) {
        if (!statusState.environmentChecking && statusState.showEnvironmentReady) {
            UltraComponentDiagnosticRequests.clear()
        }
    }
    // 环境版本与「发现 Ultra 环境更新」：同一份 §2.1 裁决，不可见时不读任何事实。
    val ultraEnvironment = rememberUltraEnvironmentPanel(
        visible = !suppressEntries && displayState.environmentMode != dev.maplesu.manager.workmode.WorkMode.KSU,
        upgradeAllowed = workModeSwitch.blocked == HomeWorkModeSwitchBlock.NONE,
        foreground = isCurrentPage,
    )
    val sdkInstallation = rememberUltraEnvironmentInstallPanel(displayState.environmentMode)
    val sdkNotice = rememberHomeSdkNotice(
        panel = ultraEnvironment,
        installation = sdkInstallation,
        visible = !suppressEntries && displayState.environmentMode != dev.maplesu.manager.workmode.WorkMode.KSU,
        required = requiredSdkUpgrade,
    )
    val onRequiredSdkUpgrade: () -> Unit = { sdkNotice?.takeIf { it.enabled }?.onClick?.invoke() }
    val ultra = rememberUltraWordmarkState(
        visible = ultraVisible,
        foreground = isCurrentPage && navigator.current() in listOf(Route.Main, Route.Home),
    )

    // 唯一落点：工作模式选择框（WorkModeNavigation.Destination.SWITCH_SHEET）。
    var showWorkModeSheet by rememberSaveable { mutableStateOf(false) }
    // 入口（大卡 / 工作模式行）只负责打开唯一落点；当前模式与真实阻断原因由选择框展示。
    // 越狱模式下切换被真实阻断（ModeSwitchPreflight S0-08 / SWITCH_JAILBREAK_ACTIVE），
    // 选择框必须打开并把该真实原因显示出来，不得静默隐藏入口、也不得伪造可切换。
    // 大卡在临时越狱运行中是真入口：即使入口事实尚未发布（known-mode 快照滞后），也允许打开。
    val workModeEntryOpenable = !suppressEntries &&
        (workModeSwitch.visible || displayState.jailbreakRuntimeActive)
    val latestSdkNotice by rememberUpdatedState(sdkNotice)
    val latestWorkModeEntryOpenable by rememberUpdatedState(workModeEntryOpenable)
    val latestUltraEnvironment by rememberUpdatedState(ultraEnvironment)
    val latestDiagnostic by rememberUpdatedState(displayState.ultraComponentDiagnostic)
    val onOpenWorkMode: () -> Unit = remember(navigator) {
        {
            if (UltraSdkUpgradeRequirement.current() != null) {
                latestSdkNotice?.takeIf { it.enabled }?.onClick?.invoke()
            } else if (latestWorkModeEntryOpenable) {
                showWorkModeSheet = true
            }
        }
    }

    val actions = remember(navigator, uriHandler, viewModel, context, onOpenWorkMode) {
        HomeActions(
            onInstallClick = { navigator.push(Route.Install) },
            onOpenUrl = uriHandler::openUri,
            onJailbreakClick = {
                if (UltraSdkUpgradeRequirement.current() != null) {
                    latestSdkNotice?.takeIf { it.enabled }?.onClick?.invoke()
                } else {
                    showJailbreakSelection = true
                }
            },
            onEnvironmentRetry = {
                viewModel.refresh()
                latestUltraEnvironment.refresh()
            },
            onOpenEnvironmentSettings = {
                if (UltraSdkUpgradeRequirement.current() != null) {
                    latestSdkNotice?.takeIf { it.enabled }?.onClick?.invoke()
                } else {
                    UltraComponentDiagnosticRequests.open(latestDiagnostic)
                    if (Route.Settings in navigator.backStack) navigator.popUntil { it == Route.Settings }
                    else navigator.push(Route.Settings)
                }
            },
            onManageModules = {
                if (UltraSdkUpgradeRequirement.current() != null) {
                    latestSdkNotice?.takeIf { it.enabled }?.onClick?.invoke()
                } else {
                    navigator.push(Route.Module)
                }
            },
            onFeedbackClick = { openFeedbackInBrowser(context) },
            onOpenWorkMode = onOpenWorkMode,
        )
    }

    // W20/W21 外部 Root 迁移入口：有 root、未识别本机模式且非安全模式时显示；
    // 隐身时 HomeUiState 已被 asStealthKernelNotReady 归一化 ⇒ 条件自然为 false（00 §3.8 隐身互斥）。

    if (showJailbreakSelection && requiredSdkUpgrade == null) {
        JailbreakSelectionDialog(onDismiss = { showJailbreakSelection = false },
            onActivated = viewModel::refreshAfterJailbreak)
    }

    // 隐藏一旦生效，选择框随入口一起收起，不留下任何模式信息。
    // 只要入口可见就允许打开（含被真实阻断的越狱状态）：原因在选择框内展示，而非静默禁用。
    WorkModeSwitchSheet(
        show = showWorkModeSheet && workModeEntryOpenable,
        onDismiss = { showWorkModeSheet = false },
        jailbreakActive = workModeSwitch.jailbreak || displayState.jailbreakRuntimeActive,
    )

    CompositionLocalProvider(
        com.maplesu.core.theme.LocalThemeHomeForeground provides isCurrentPage,
        LocalThemeHomeCounts provides ThemeHomeCounts(authorizedCount,moduleEnabledCount),
    ) {
    when (LocalUiMode.current) {
        UiMode.Miuix -> HomePagerMiuix(
            state = statusState,
            ultra = ultra,
            aboutShowsModes = aboutShowsModes,
            ultraEnvironment = ultraEnvironment.takeIf { ultraVisible },
            sdkNotice = sdkNotice,
            actions = actions,
            bottomInnerPadding = bottomInnerPadding,
            workModeEntry = workModeEntry,
            onOpenWorkMode = onOpenWorkMode,
            workModeSwitch = workModeSwitch,
        )

        UiMode.Material -> HomePagerMaterial(
            state = statusState,
            ultra = ultra,
            aboutShowsModes = aboutShowsModes,
            ultraEnvironment = ultraEnvironment.takeIf { ultraVisible },
            sdkNotice = sdkNotice,
            actions = actions,
            bottomInnerPadding = bottomInnerPadding,
            workModeEntry = workModeEntry,
            onOpenWorkMode = onOpenWorkMode,
            workModeSwitch = workModeSwitch,
        )
    }
    }
}

@Composable
private fun HomeEnvironmentErrors(state: HomeUiState, foreground: Boolean) {
    val manualFailure = state.manualEnvironmentFailure.takeIf {
        !state.environmentChecking && !state.manualEnvironmentChecking &&
            it != HomeEnvironmentFailure.UNCONFIRMED && it != HomeEnvironmentFailure.BUSY
    }
    val observedFailure = state.ultraObservationFailure.takeIf {
        !state.environmentChecking && state.showUltraObservationFailure &&
            it != HomeEnvironmentFailure.UNCONFIRMED && it != HomeEnvironmentFailure.BUSY
    }
    val rootFailure = HomeEnvironmentFailure.ROOT_FAILED.takeIf {
        !state.environmentChecking && (state.showRootWarning || state.showLiteRootFailure)
    }
    val failure = manualFailure ?: observedFailure ?: rootFailure
    val operation = stringResource(if (failure == HomeEnvironmentFailure.ROOT_FAILED) {
        R.string.home_environment_root_location
    } else {
        R.string.home_environment_refresh_location
    })
    val fallback = stringResource(if (failure == HomeEnvironmentFailure.ROOT_FAILED) {
        R.string.grant_root_failed
    } else {
        R.string.home_environment_refresh_error
    })
    val detail = buildString {
        val rawCode = state.ultraObservationCode?.takeIf(String::isNotBlank)
        val rawDetail = state.ultraObservationDetail?.takeIf(String::isNotBlank)
        if (observedFailure != null || manualFailure != null) {
            val parts = listOfNotNull(
                rawCode?.takeUnless { rawDetail?.contains(it) == true },
                rawDetail,
            ).distinct()
            if (parts.isNotEmpty()) {
                append(parts.joinToString("\n"))
            } else {
                append(fallback).append(" (").append(failure?.name).append(')')
            }
        } else {
            append(fallback)
        }
    }
    var reported by remember { mutableStateOf<Pair<String, String>?>(null) }
    LaunchedEffect(foreground, failure, operation, detail) {
        if (failure == null) {
            reported = null
            return@LaunchedEffect
        }
        if (!foreground) return@LaunchedEffect
        val error = operation to detail
        if (reported == error) return@LaunchedEffect
        OperationErrors.report(operation, dev.maplesu.manager.runtime.ultra.UltraSdkLogging.redact(detail))
        reported = error
    }
}
