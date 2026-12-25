package com.maplesu.core.ui.screen.flash

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.maplesu.core.R
import com.maplesu.core.ui.LocalUiMode
import com.maplesu.core.ui.UiMode
import com.maplesu.core.ui.util.InstallStage
import com.maplesu.core.ui.util.OperationErrorText
import top.yukonga.miuix.kmp.theme.MiuixTheme

/** Shared result feedback; raw receipts and provenance stay in the log. */
@Composable
internal fun FlashStatusBanner(state: FlashUiState, modifier: Modifier = Modifier) {
    // 分阶段入口由进度卡展示当前阶段。
    val stageText: String? = if (state.displayStatus == FlashingStatus.FLASHING && state.installFlow == null) {
        when (state.stage) {
            InstallStage.UPGRADING_ENVIRONMENT -> stringResource(R.string.ultra_env_update_running)
            InstallStage.PATCHING -> stringResource(R.string.install_boot_stage_patching)
            InstallStage.EXPORTING -> stringResource(R.string.install_progress_step_export)
            InstallStage.WRITING -> stringResource(R.string.install_boot_stage_writing)
            InstallStage.AWAITING_REBOOT -> stringResource(R.string.install_boot_stage_awaiting_reboot)
            null -> null
        }
    } else null
    val pending = state.displayStatus == FlashingStatus.PENDING
    val outcomeText = state.outcomeRes?.let { stringResource(it) }
    // 失败原因与结果行可能重复（RESTORED / RECOVERY_REQUIRED 的 err 就是同一句），只说一次。
    val messageText: String? = state.message?.takeIf { !pending && it.isNotBlank() && it != outcomeText }?.let {
        if (state.displayStatus == FlashingStatus.FAILED && !state.errorCode.isNullOrBlank() &&
            state.errorCode.toIntOrNull() == null && !state.errorCode.startsWith("ULTRA_KERNEL_GENERATE_"))
            OperationErrorText.summary(state.errorCode, it) else OperationErrorText.localize(it)
    }
    val codeText: String? = state.errorCode?.takeIf { !pending && it.isNotBlank() }
        ?.let { stringResource(R.string.install_boot_error_code, it) }
    val positive = state.positive
    val failure = state.displayStatus == FlashingStatus.FAILED
    if (stageText == null && outcomeText == null && messageText == null && codeText == null) return

    when (LocalUiMode.current) {
        UiMode.Material -> Column(modifier = modifier.fillMaxWidth()) {
            stageText?.let {
                androidx.compose.material3.Text(
                    text = it,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
            outcomeText?.let {
                androidx.compose.material3.Text(
                    text = it,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    color = when {
                        pending || state.displayStatus == FlashingStatus.PARTIAL -> MaterialTheme.colorScheme.onSurfaceVariant
                        positive -> MaterialTheme.colorScheme.primary
                        else -> MaterialTheme.colorScheme.error
                    },
                )
            }
            messageText?.let {
                androidx.compose.material3.Text(
                    text = it,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.bodySmall,
                    color = if (failure) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
            }
            codeText?.let {
                androidx.compose.material3.Text(
                    text = it,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        UiMode.Miuix -> Column(modifier = modifier.fillMaxWidth()) {
            stageText?.let {
                top.yukonga.miuix.kmp.basic.Text(
                    text = it,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    fontSize = 14.sp,
                    color = MiuixTheme.colorScheme.primary,
                )
            }
            outcomeText?.let {
                top.yukonga.miuix.kmp.basic.Text(
                    text = it,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    fontSize = 14.sp,
                    color = when {
                        pending || state.displayStatus == FlashingStatus.PARTIAL -> MiuixTheme.colorScheme.onSurfaceVariantSummary
                        positive -> MiuixTheme.colorScheme.primary
                        else -> MiuixTheme.colorScheme.error
                    },
                )
            }
            messageText?.let {
                top.yukonga.miuix.kmp.basic.Text(
                    text = it,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    fontSize = 12.sp,
                    color = if (failure) MiuixTheme.colorScheme.error else MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
            }
            codeText?.let {
                top.yukonga.miuix.kmp.basic.Text(
                    text = it,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp),
                    fontSize = 12.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
            }
        }
    }
}
