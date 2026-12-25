package com.maplesu.core.ui.screen.flash

import androidx.annotation.StringRes
import androidx.compose.runtime.Immutable
import com.maplesu.core.R
import com.maplesu.core.ui.util.FlashOutcome
import com.maplesu.core.ui.util.InstallStage

@Immutable
data class FlashUiState(
    /** 直接安装及模块操作的等宽日志；选文件结果页只显示输出路径。 */
    val text: String = "",
    /** 文件修补成功仅显示结论；失败保留日志及导出入口。 */
    val showLog: Boolean = true,
    val showRebootAction: Boolean,
    val flashingStatus: FlashingStatus,
    val showJailbreakWarning: Boolean,
    @param:StringRes val rebootLabelRes: Int,
    /**
     * S5：当前粗粒度阶段（修补中 / 写入中 / 待重启）。`null` = 该入口不报阶段（模块/还原）。
     */
    val stage: InstallStage? = null,
    /**
     * S6：结果态。`null` = 旧入口没上报，页面按 [FlashingStatus] 兜底。
     * 只有 [FlashOutcome.WRITTEN] 允许显示"已写入 boot 分区"。
     */
    val outcome: FlashOutcome? = null,
    /** 失败时那一句可读原因（已本地化；不含日志）。 */
    val message: String? = null,
    /** 失败时的稳定码（`ULTRA_KERNEL_*` / `INSTALLER_*` / 退出码），单独一行小字。 */
    val errorCode: String? = null,
    /** 本次直装成功，且提交候选的尺寸和摘要仍相符时提供「保存 boot」。 */
    val canSaveBoot: Boolean = false,
    /** Provenance is retained in the operation record, not repeated as result-page advice. */
    val generatedOnDevice: Boolean = false,
    /** 后台确认存在安装前副本时，结果页允许发起恢复。 */
    val canRestore: Boolean = false,
    /** 成功后只保留固定在底部的保存 Boot 与重启动作。 */
    val directInstall: Boolean = false,
    /** 分阶段进度的入口；模块、还原和下载保持原有反馈。 */
    val installFlow: FlashInstallFlow? = null,
    val showCloseAction: Boolean = false,
    val actionInProgress: Boolean = false,
    /** Recovery always queries the original task; it does not submit another installation. */
    val canQuery: Boolean = false,
    val querying: Boolean = false,
    val resultConfirmed: Boolean = false,
    val canReturnToPreparation: Boolean = false,
    val recoveryMessage: String? = null,
)

@Immutable
data class FlashScreenActions(
    val onBack: () -> Unit,
    /** 直接安装及模块/还原的日志导出；文件修补结果页隐藏此入口。 */
    val onSaveLog: () -> Unit = {},
    /** 已完成分区写入，重启使其生效。 */
    val onReboot: () -> Unit,
    /** 步骤 ④ 的「保存 boot」：把修补后的 boot.img 导出到下载目录。 */
    val onSaveBoot: () -> Unit,
    val onConfirmJailbreakWarning: () -> Unit,
    val onDismissJailbreakWarning: () -> Unit,
    val onRestore: () -> Unit = {},
    val onClose: () -> Unit = {},
    val onQueryOriginalTask: () -> Unit = {},
    val onReturnToPreparation: () -> Unit = {},
)

/** One display conclusion for both themes; the original receipt remains in the state/log. */
internal val FlashUiState.displayStatus: FlashingStatus
    get() = if (querying || canQuery && !resultConfirmed) FlashingStatus.PENDING else flashingStatus

internal val FlashUiState.positive: Boolean
    get() = displayStatus == FlashingStatus.SUCCESS

@get:StringRes
internal val FlashUiState.outcomeRes: Int?
    get() = when (displayStatus) {
        FlashingStatus.PENDING -> if (querying || canQuery) null else R.string.module_install_pending_message
        FlashingStatus.FLASHING -> null
        FlashingStatus.PARTIAL -> null
        FlashingStatus.WAITING_INPUT -> R.string.work_mode_images_title
        else -> when (outcome) {
            FlashOutcome.ENVIRONMENT_UPDATED -> R.string.ultra_env_update_complete
            FlashOutcome.WRITTEN -> R.string.install_boot_outcome_written
            FlashOutcome.SAVED_ONLY -> null // The output path is the sole supporting line.
            FlashOutcome.ALREADY_PATCHED -> R.string.install_boot_outcome_already_patched
            FlashOutcome.RESTORED -> if (positive) R.string.install_boot_outcome_restore_complete
                else R.string.install_boot_outcome_restored
            FlashOutcome.RECOVERY_REQUIRED -> R.string.install_boot_outcome_recovery_required
            FlashOutcome.IMAGES_REQUIRED -> R.string.work_mode_images_title
            FlashOutcome.FAILED, null -> null
        }
    }

@get:StringRes
internal val FlashUiState.titleRes: Int
    get() = when (displayStatus) {
        FlashingStatus.PARTIAL -> R.string.module_batch_partial_title
        FlashingStatus.WAITING_INPUT -> R.string.work_mode_images_title
        FlashingStatus.PENDING -> if (querying) R.string.installer_recovery_querying
            else if (canQuery) R.string.installer_recovery_awaiting_query else R.string.module_install_pending_title
        FlashingStatus.FLASHING -> when {
            stage == InstallStage.UPGRADING_ENVIRONMENT -> R.string.ultra_env_update_running
            showLog -> R.string.flashing
            else -> R.string.install_step4_patching
        }
        FlashingStatus.SUCCESS ->
            if (outcome == FlashOutcome.ENVIRONMENT_UPDATED) R.string.ultra_env_update_complete
            else if (showLog) R.string.flash_success else R.string.install_step4_success
        FlashingStatus.FAILED -> when {
            stage == InstallStage.UPGRADING_ENVIRONMENT -> R.string.ultra_env_update_failed
            showLog && installFlow != FlashInstallFlow.PATCH -> R.string.flash_failed
            else -> R.string.install_step4_failed
        }
    }
