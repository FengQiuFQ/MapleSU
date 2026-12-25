package com.maplesu.core.ui.screen.flash

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.add
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.captionBar
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.key
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.maplesu.core.R
import com.maplesu.core.ui.component.InstallActionButton
import com.maplesu.core.ui.component.KeyEventBlocker
import com.maplesu.core.ui.theme.LocalEnableBlur
import com.maplesu.core.ui.util.BlurredBar
import com.maplesu.core.ui.util.miuixBarColor
import com.maplesu.core.ui.util.rememberBlurBackdrop
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.SmallTopAppBar
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.blur.LayerBackdrop
import top.yukonga.miuix.kmp.blur.layerBackdrop
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Back
import top.yukonga.miuix.kmp.icon.extended.Share
import top.yukonga.miuix.kmp.theme.MiuixTheme.colorScheme
import top.yukonga.miuix.kmp.utils.scrollEndHaptic

/**
 * @author weishu
 * @date 2023/1/1.
 */
@Composable
fun FlashScreenMiuix(
    state: FlashUiState,
    actions: FlashScreenActions,
) {
    val enableBlur = LocalEnableBlur.current
    val scrollState = rememberScrollState()
    var logExpanded by rememberSaveable { mutableStateOf(state.installFlow == null && !state.directInstall) }
    val backdrop = rememberBlurBackdrop(enableBlur)
    val blurActive = backdrop != null
    val barColor = miuixBarColor(blurActive)

    if (state.showJailbreakWarning) {
        JailbreakFlashWarningDialog(
            onConfirm = actions.onConfirmJailbreakWarning,
            onDismiss = actions.onDismissJailbreakWarning,
        )
    }

    Scaffold(
        topBar = {
            TopBar(
                titleRes = state.titleRes,
                onBack = actions.onBack,
                onSave = actions.onSaveLog,
                showSave = state.showLog,
                backdrop = backdrop,
                barColor = barColor,
            )
        },
        popupHost = { },
        contentWindowInsets = WindowInsets.systemBars.add(WindowInsets.displayCutout).only(WindowInsetsSides.Horizontal)
    ) { innerPadding ->
        val layoutDirection = LocalLayoutDirection.current
        KeyEventBlocker {
            it.key == Key.VolumeDown || it.key == Key.VolumeUp
        }

        Box(modifier = if (backdrop != null) Modifier.layerBackdrop(backdrop) else Modifier) {
            Column(
                modifier = Modifier
                    .fillMaxSize(1f)
                    .scrollEndHaptic()
                    .padding(
                        start = innerPadding.calculateStartPadding(layoutDirection),
                        end = innerPadding.calculateEndPadding(layoutDirection),
                    )
                    .verticalScroll(scrollState),
            ) {
                LaunchedEffect(state.text, logExpanded) {
                    if (state.showLog && logExpanded) scrollState.animateScrollTo(scrollState.maxValue)
                }
                Spacer(Modifier.height(innerPadding.calculateTopPadding()))
                FlashStatusBanner(state)
                FlashProgressSection(state)
                FlashLogSection(state, logExpanded) { logExpanded = !logExpanded }
                FlashResultActions(state, actions)
                Spacer(
                    Modifier.height(
                        (if (state.directInstall && state.displayStatus == FlashingStatus.SUCCESS) 136.dp else 12.dp) + WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding() +
                                WindowInsets.captionBar.asPaddingValues().calculateBottomPadding()
                    )
                )
            }
            if (state.directInstall && state.displayStatus == FlashingStatus.SUCCESS) {
                DirectInstallActions(state, actions, Modifier.align(Alignment.BottomCenter))
            }
        }
    }
}

@Composable
private fun DirectInstallActions(state: FlashUiState, actions: FlashScreenActions, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier.fillMaxWidth().padding(
            start = 16.dp, end = 16.dp,
            bottom = 16.dp + WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding() +
                WindowInsets.captionBar.asPaddingValues().calculateBottomPadding(),
        ),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        if (state.canSaveBoot) {
            InstallActionButton(stringResource(R.string.install_boot_action_save), actions.onSaveBoot)
        }
        if (state.showRebootAction || state.showCloseAction) {
            InstallActionButton(
                text = stringResource(if (state.showRebootAction) state.rebootLabelRes else R.string.close),
                onClick = { if (state.showRebootAction) actions.onReboot() else actions.onClose() },
                primary = true,
                busy = state.actionInProgress,
            )
        }
    }
}

@Composable
private fun FlashResultActions(state: FlashUiState, actions: FlashScreenActions) {
    if (state.displayStatus == FlashingStatus.FLASHING) return
    if (state.directInstall && state.displayStatus == FlashingStatus.SUCCESS) return
    state.recoveryMessage?.takeUnless { state.displayStatus == FlashingStatus.PENDING }?.let {
        Text(com.maplesu.core.ui.util.OperationErrorText.localize(it), modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
    }
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (state.canQuery) {
            InstallActionButton(
                text = stringResource(if (state.querying) R.string.installer_recovery_querying else R.string.installer_recovery_query),
                onClick = actions.onQueryOriginalTask,
                enabled = !state.querying,
                busy = state.querying,
            )
        }
        // Only observe the original operation while its result is pending.
        if (state.displayStatus == FlashingStatus.PENDING) return@Column
        if (state.canReturnToPreparation && state.displayStatus == FlashingStatus.FAILED) {
            InstallActionButton(stringResource(R.string.installer_recovery_return), actions.onReturnToPreparation)
        }
        if (state.canRestore) {
            InstallActionButton(text = stringResource(R.string.flash_restore_pre_install), onClick = actions.onRestore)
        }
        if (!state.canSaveBoot && !state.showRebootAction && !state.showCloseAction) return@Column
        if (state.canSaveBoot) {
            InstallActionButton(stringResource(R.string.install_boot_action_save), actions.onSaveBoot, primary = true)
        }
        if (state.showRebootAction || state.showCloseAction) {
            InstallActionButton(
                text = stringResource(if (state.showCloseAction) R.string.close
                    else if (state.showLog) state.rebootLabelRes else R.string.install_boot_action_flash),
                onClick = { if (state.showRebootAction) actions.onReboot() else actions.onClose() },
                primary = true,
                busy = state.actionInProgress,
            )
        }
    }
}

@Composable
private fun TopBar(
    @androidx.annotation.StringRes titleRes: Int,
    onBack: () -> Unit = {},
    onSave: () -> Unit = {},
    showSave: Boolean,
    backdrop: LayerBackdrop?,
    barColor: Color,
) {
    BlurredBar(backdrop) {
        SmallTopAppBar(
            title = stringResource(titleRes),
            color = barColor,
            navigationIcon = {
                IconButton(
                    onClick = onBack
                ) {
                    val layoutDirection = LocalLayoutDirection.current
                    Icon(
                        modifier = Modifier.graphicsLayer {
                            if (layoutDirection == LayoutDirection.Rtl) scaleX = -1f
                        },
                        imageVector = MiuixIcons.Back,
                        contentDescription = null,
                        tint = colorScheme.onBackground
                    )
                }
            },
            actions = {
                if (showSave) {
                    IconButton(
                        onClick = onSave
                    ) {
                        Icon(
                            imageVector = MiuixIcons.Share,
                            contentDescription = stringResource(id = R.string.save_log),
                            tint = colorScheme.onBackground
                        )
                    }
                }
            },
        )
    }
}
