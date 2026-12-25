package com.maplesu.core.ui.screen.flash

import androidx.annotation.StringRes
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearWavyProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.maplesu.core.R
import com.maplesu.core.ui.LocalUiMode
import com.maplesu.core.ui.UiMode
import com.maplesu.core.ui.util.FlashOutcome
import com.maplesu.core.ui.util.InstallStage
import top.yukonga.miuix.kmp.basic.Card as MiuixCard
import top.yukonga.miuix.kmp.basic.Icon as MiuixIcon
import top.yukonga.miuix.kmp.basic.LinearProgressIndicator as MiuixLinearProgressIndicator
import top.yukonga.miuix.kmp.basic.Text as MiuixText
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Ok
import top.yukonga.miuix.kmp.theme.MiuixTheme

/**
 * 直装 / 选文件修补这两条流程在步骤 ④ 的分阶段进度。
 *
 * 阶段只来自执行链**已经**上报的 `InstallStage`（以及最终结果态），页面不解析日志文本，
 * 也不自行推算字节百分比：每个相位对应一个真实可观测的边界，条只在相位切换时前进。
 */
enum class FlashInstallFlow {
    /** 直接安装：准备（Root / 分区 / 原始镜像）→ 修补 → 写入 → 待重启。 */
    DIRECT,

    /** 选文件修补并导出：读取镜像 → 修补 → 导出。 */
    PATCH,
}

internal enum class ProgressPhaseStatus { DONE, ACTIVE, PENDING, FAILED }

internal data class ProgressPhaseUi(
    @param:StringRes val titleRes: Int,
    @param:StringRes val hintRes: Int,
    val status: ProgressPhaseStatus,
)

internal data class InstallProgressUi(
    val phases: List<ProgressPhaseUi>,
    /** 已到达的阶段边界占比，不表示字节进度；待重启保持未完成。 */
    val fraction: Float,
    @param:StringRes val headerTitleRes: Int,
    @param:StringRes val headerHintRes: Int,
    val currentStep: Int,
    val totalSteps: Int,
    val failed: Boolean,
)

private data class PhaseSpec(
    @param:StringRes val titleRes: Int,
    @param:StringRes val hintRes: Int,
)

private val directPhases = listOf(
    PhaseSpec(R.string.install_progress_step_prepare, R.string.install_progress_hint_prepare_direct),
    PhaseSpec(R.string.install_progress_step_patch, R.string.install_progress_hint_patch),
    PhaseSpec(R.string.install_progress_step_write, R.string.install_progress_hint_write),
    PhaseSpec(R.string.install_progress_step_reboot, R.string.install_progress_hint_reboot),
)

private val patchPhases = listOf(
    PhaseSpec(R.string.install_progress_step_read, R.string.install_progress_hint_read),
    PhaseSpec(R.string.install_progress_step_patch, R.string.install_progress_hint_patch),
    PhaseSpec(R.string.install_progress_step_export, R.string.install_progress_hint_export),
)

private fun activePhaseIndex(flow: FlashInstallFlow, state: FlashUiState): Int = when (flow) {
    FlashInstallFlow.PATCH -> when (state.stage) {
        InstallStage.EXPORTING -> 2
        InstallStage.PATCHING, InstallStage.WRITING, InstallStage.AWAITING_REBOOT -> 1
        else -> 0
    }

    FlashInstallFlow.DIRECT -> when (state.stage) {
        null, InstallStage.UPGRADING_ENVIRONMENT -> 0
        InstallStage.PATCHING -> 1
        InstallStage.EXPORTING -> 2
        InstallStage.WRITING -> 2
        InstallStage.AWAITING_REBOOT -> 3
    }
}

internal fun installProgressUi(state: FlashUiState): InstallProgressUi? {
    val flow = state.installFlow ?: return null
    if (state.displayStatus == FlashingStatus.SUCCESS && state.outcome == FlashOutcome.RESTORED) return null
    val environmentStep = when (state.outcome) {
        FlashOutcome.ENVIRONMENT_UPDATED -> true
        FlashOutcome.WRITTEN, FlashOutcome.SAVED_ONLY, FlashOutcome.ALREADY_PATCHED -> false
        else -> state.stage == InstallStage.UPGRADING_ENVIRONMENT
    }
    val alreadyPatched = state.outcome == FlashOutcome.ALREADY_PATCHED
    val savedOnly = state.outcome == FlashOutcome.SAVED_ONLY
    val phases = when {
        environmentStep -> listOf(PhaseSpec(R.string.install_progress_step_environment,
            R.string.install_progress_hint_prepare_environment))
        alreadyPatched -> listOf(PhaseSpec(R.string.install_progress_step_existing,
            R.string.install_boot_outcome_already_patched))
        flow == FlashInstallFlow.DIRECT && (state.stage == InstallStage.EXPORTING || savedOnly) ->
            directPhases.take(2) + patchPhases.last()
        flow == FlashInstallFlow.DIRECT || state.outcome == FlashOutcome.WRITTEN -> directPhases
        else -> patchPhases
    }
    // code=0 alone never proves partition writing, exporting, or environment installation.
    val awaitingResult = state.displayStatus == FlashingStatus.PENDING
    val complete = state.displayStatus == FlashingStatus.SUCCESS && !awaitingResult &&
        (state.outcome == FlashOutcome.ENVIRONMENT_UPDATED || savedOnly || alreadyPatched)
    val failed = state.displayStatus == FlashingStatus.FAILED && !awaitingResult
    val active = when {
        complete -> phases.lastIndex
        environmentStep || alreadyPatched -> 0
        state.outcome == FlashOutcome.WRITTEN -> phases.lastIndex
        else -> activePhaseIndex(flow, state).coerceIn(0, phases.lastIndex)
    }

    val rows = phases.mapIndexed { index, phase ->
        val status = when {
            complete || index < active -> ProgressPhaseStatus.DONE
            index == active && failed -> ProgressPhaseStatus.FAILED
            index == active -> ProgressPhaseStatus.ACTIVE
            else -> ProgressPhaseStatus.PENDING
        }
        ProgressPhaseUi(
            titleRes = phase.titleRes,
            hintRes = phase.hintRes,
            status = status,
        )
    }

    val headerHintRes = when {
        awaitingResult -> R.string.install_progress_hint_pending
        failed -> R.string.install_progress_hint_failed
        state.displayStatus == FlashingStatus.WAITING_INPUT -> R.string.install_progress_hint_waiting
        complete && environmentStep -> R.string.ultra_env_update_complete
        complete && alreadyPatched -> R.string.install_boot_outcome_already_patched
        complete -> R.string.install_progress_hint_complete
        else -> rows[active].hintRes
    }
    return InstallProgressUi(
        phases = rows,
        fraction = if (complete) 1f else active.toFloat() / phases.size,
        headerTitleRes = rows[active].titleRes,
        headerHintRes = headerHintRes,
        currentStep = active + 1,
        totalSteps = phases.size,
        failed = failed,
    )
}

/** 步骤 ④ 的分阶段进度卡；模块安装 / 还原等入口没有分阶段进度，不渲染。 */
@Composable
internal fun FlashProgressSection(state: FlashUiState, modifier: Modifier = Modifier) {
    val progress = installProgressUi(state) ?: return
    when (LocalUiMode.current) {
        UiMode.Material -> MaterialProgressCard(progress, modifier)
        UiMode.Miuix -> MiuixProgressCard(progress, modifier)
    }
}

@Composable
private fun MaterialProgressCard(progress: InstallProgressUi, modifier: Modifier = Modifier) {
    val fraction by animateFloatAsState(
        targetValue = progress.fraction.coerceIn(0f, 1f),
        animationSpec = tween(durationMillis = 550, easing = FastOutSlowInEasing),
        label = "installProgressFraction",
    )
    val accent = if (progress.failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
    Card(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
    ) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = stringResource(progress.headerTitleRes),
                    style = MaterialTheme.typography.titleSmall,
                    color = if (progress.failed) accent else MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = stringResource(
                        R.string.install_progress_step_counter,
                        progress.currentStep,
                        progress.totalSteps,
                    ),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            LinearWavyProgressIndicator(
                progress = { fraction },
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 10.dp),
                color = accent,
                trackColor = MaterialTheme.colorScheme.surfaceVariant,
            )
            Text(
                text = stringResource(progress.headerHintRes),
                style = MaterialTheme.typography.bodySmall,
                color = if (progress.failed) accent else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 8.dp),
            )
            Column(Modifier.padding(top = 8.dp)) {
                progress.phases.forEach { phase ->
                    MaterialPhaseRow(phase)
                }
            }
        }
    }
}

@Composable
private fun MaterialPhaseRow(phase: ProgressPhaseUi) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier.padding(vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val markerSize = 18.dp
        when (phase.status) {
            ProgressPhaseStatus.DONE -> Box(
                modifier = Modifier
                    .size(markerSize)
                    .background(scheme.primary, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Filled.Check,
                    contentDescription = null,
                    modifier = Modifier.size(12.dp),
                    tint = scheme.onPrimary,
                )
            }

            ProgressPhaseStatus.FAILED -> Box(
                modifier = Modifier
                    .size(markerSize)
                    .background(scheme.error, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Filled.Close,
                    contentDescription = null,
                    modifier = Modifier.size(12.dp),
                    tint = scheme.onError,
                )
            }

            ProgressPhaseStatus.ACTIVE -> Box(
                modifier = Modifier
                    .size(markerSize)
                    .border(1.5.dp, scheme.primary, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Box(Modifier.size(7.dp).background(scheme.primary, CircleShape))
            }

            ProgressPhaseStatus.PENDING -> Box(
                modifier = Modifier
                    .size(markerSize)
                    .border(1.5.dp, scheme.outlineVariant, CircleShape),
            )
        }
        Spacer(Modifier.width(10.dp))
        Text(
            text = stringResource(phase.titleRes),
            style = MaterialTheme.typography.bodyMedium,
            color = when (phase.status) {
                ProgressPhaseStatus.ACTIVE -> scheme.onSurface
                ProgressPhaseStatus.FAILED -> scheme.error
                ProgressPhaseStatus.DONE -> scheme.onSurfaceVariant
                ProgressPhaseStatus.PENDING -> scheme.onSurfaceVariant.copy(alpha = 0.6f)
            },
            fontWeight = if (phase.status == ProgressPhaseStatus.ACTIVE) FontWeight.Medium else FontWeight.Normal,
        )
    }
}

@Composable
private fun MiuixProgressCard(progress: InstallProgressUi, modifier: Modifier = Modifier) {
    val fraction by animateFloatAsState(
        targetValue = progress.fraction.coerceIn(0f, 1f),
        animationSpec = tween(durationMillis = 550, easing = FastOutSlowInEasing),
        label = "installProgressFraction",
    )
    val scheme = MiuixTheme.colorScheme
    val accent = if (progress.failed) scheme.error else scheme.primary
    MiuixCard(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
    ) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                MiuixText(
                    text = stringResource(progress.headerTitleRes),
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Medium,
                    color = if (progress.failed) accent else scheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                MiuixText(
                    text = stringResource(
                        R.string.install_progress_step_counter,
                        progress.currentStep,
                        progress.totalSteps,
                    ),
                    fontSize = 12.sp,
                    color = scheme.onSurfaceVariantSummary,
                )
            }
            MiuixLinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 10.dp),
                progress = fraction,
                height = 4.dp,
            )
            MiuixText(
                text = stringResource(progress.headerHintRes),
                fontSize = 12.sp,
                color = if (progress.failed) accent else scheme.onSurfaceVariantSummary,
                modifier = Modifier.padding(top = 8.dp),
            )
            Column(Modifier.padding(top = 8.dp)) {
                progress.phases.forEach { phase ->
                    MiuixPhaseRow(phase)
                }
            }
        }
    }
}

@Composable
private fun MiuixPhaseRow(phase: ProgressPhaseUi) {
    val scheme = MiuixTheme.colorScheme
    Row(
        modifier = Modifier.padding(vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val markerSize = 18.dp
        when (phase.status) {
            ProgressPhaseStatus.DONE -> Box(
                modifier = Modifier
                    .size(markerSize)
                    .background(scheme.primary, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                MiuixIcon(
                    imageVector = MiuixIcons.Ok,
                    contentDescription = null,
                    modifier = Modifier.size(12.dp),
                    tint = scheme.onPrimary,
                )
            }

            ProgressPhaseStatus.FAILED -> Box(
                modifier = Modifier
                    .size(markerSize)
                    .background(scheme.error, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Box(Modifier.size(8.dp).background(scheme.onError, CircleShape))
            }

            ProgressPhaseStatus.ACTIVE -> Box(
                modifier = Modifier
                    .size(markerSize)
                    .border(1.5.dp, scheme.primary, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Box(Modifier.size(7.dp).background(scheme.primary, CircleShape))
            }

            ProgressPhaseStatus.PENDING -> Box(
                modifier = Modifier
                    .size(markerSize)
                    .border(1.5.dp, scheme.surfaceVariant, CircleShape),
            )
        }
        Spacer(Modifier.width(10.dp))
        MiuixText(
            text = stringResource(phase.titleRes),
            fontSize = 14.sp,
            fontWeight = if (phase.status == ProgressPhaseStatus.ACTIVE) FontWeight.Medium else FontWeight.Normal,
            color = when (phase.status) {
                ProgressPhaseStatus.ACTIVE -> scheme.onSurface
                ProgressPhaseStatus.FAILED -> scheme.error
                ProgressPhaseStatus.DONE -> scheme.onSurfaceVariantSummary
                ProgressPhaseStatus.PENDING -> scheme.onSurfaceVariantSummary.copy(alpha = 0.6f)
            },
        )
    }
}
