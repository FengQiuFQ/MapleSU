package com.maplesu.core.ui.screen.flash

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Save
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.key
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.maplesu.core.R
import com.maplesu.core.ui.component.InstallActionButton
import com.maplesu.core.ui.component.KeyEventBlocker
import com.maplesu.core.ui.component.material.ExpressiveScaffold
import com.maplesu.core.ui.component.material.SnackBarHost
import com.maplesu.core.ui.component.material.TopBarBackButton
import com.maplesu.core.ui.component.material.expressiveTopAppBarColors

@Composable
fun FlashScreenMaterial(
    state: FlashUiState,
    actions: FlashScreenActions,
    snackBarHost: SnackbarHostState,
) {
    val scrollState = rememberScrollState()
    var logExpanded by rememberSaveable { mutableStateOf(state.installFlow == null && !state.directInstall) }
    if (state.showJailbreakWarning) {
        JailbreakFlashWarningDialog(
            onConfirm = actions.onConfirmJailbreakWarning,
            onDismiss = actions.onDismissJailbreakWarning,
        )
    }

    ExpressiveScaffold(
        snackbarHost = {
            SnackBarHost(
                hostState = snackBarHost,
                modifier = Modifier.let { if (state.showRebootAction) it else it.safeDrawingPadding() })
        },
        topBar = {
            TopAppBar(
                title = {
                    Text(stringResource(state.titleRes))
                },
                colors = expressiveTopAppBarColors(),
                navigationIcon = {
                    TopBarBackButton(onClick = actions.onBack)
                },
                actions = {
                    if (state.showLog) {
                        IconButton(onClick = actions.onSaveLog) {
                            Icon(Icons.Filled.Save, stringResource(R.string.save_log))
                        }
                    }
                }
            )
        },
        contentWindowInsets = WindowInsets.systemBars.add(WindowInsets.displayCutout).only(WindowInsetsSides.Horizontal)
    ) { innerPadding ->
        val layoutDirection = LocalLayoutDirection.current
        val navBars = WindowInsets.navigationBars.asPaddingValues()
        val captionBar = WindowInsets.captionBar.asPaddingValues()
        KeyEventBlocker {
            it.key == Key.VolumeDown || it.key == Key.VolumeUp
        }

        Box(Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(
                        start = innerPadding.calculateStartPadding(layoutDirection),
                        end = innerPadding.calculateEndPadding(layoutDirection),
                    )
                    .verticalScroll(scrollState)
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
                        (if (state.directInstall && state.displayStatus == FlashingStatus.SUCCESS) 136.dp else 16.dp) +
                            navBars.calculateBottomPadding() + captionBar.calculateBottomPadding()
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
