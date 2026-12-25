package dev.maplesu.manager.workmode.switch

import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.detect.UltraState

/**
 * P0：Ultra 环境 × 双模式切换互操作策略（host 纯函数）。
 *
 * 背景：Ultra 环境 Running 时，模式 A 的活跃能力（Ultra 服务/模块/su_auth/`/data/<deployment>/`）
 * 若在切到 B 后继续存活，会违反"两模式互不干扰"；B→A 时又必须保证 Ultra 环境可恢复。
 *
 * 判定（P0-1 第 2 项，2026-11-01 改：**Ultra 环境不再前置阻断切换**）：
 * - A(LITE)→B(KSU)：RUNNING / FAULT / UNKNOWN / NOT_INSTALLED 一律 `Allowed`。
 *   RUNNING 只需 `ULTRA_STOP_VIA_STOCK_BOOT`：commit 写回 stock boot，重启即没有 Ultra 内核，
 *   不需要一个"先暂停 Ultra 环境"的用户动作；FAULT/UNKNOWN 不猜也不挡（UNKNOWN 是探针缓存的
 *   默认值，`UltraEnvironmentProbe.kt:45-46`，正是过去"莫名其妙 blocker"的来源），交给
 *   preflight / 实际执行（回读校验）用真实失败报错。
 * - B(KSU)→A(LITE)：缺 Ultra 资产同样不阻断，改为「走安装/修补流程」的决策
 *   （`PREPARE_ULTRA_RESTORE_BEFORE_SWITCH` + `RESTORE_ULTRA_AFTER_VERIFY`，见 `Allowed.actions`）。
 * - 旧 `NO_KEY` 观测按未知处理；实际根通道由 preflight 和重启后验证核实。
 * - 同模式 → `ULTRA_INPUT_INVALID`（输入错误，不是环境限制）。
 *
 * 最小 diff：`MustSuspendUltraFirst` / `MustPrepareUltraRestore` 两个类型**保留**（编译面 0 破坏，
 * 见 `ModeSwitchFacade` 的 when 分支）；`evaluate` 不再产出它们，
 * `UltraEnvSwitchCoordinator.beforeSwitch` 的对应分支成为不可达分支，P2 再清。
 */
sealed interface UltraSwitchDecision {
    data class Allowed(val actions: List<UltraSwitchAction>) : UltraSwitchDecision

    data class MustSuspendUltraFirst(val blocker: UltraSwitchBlocker) : UltraSwitchDecision

    data class MustPrepareUltraRestore(val blocker: UltraSwitchBlocker) : UltraSwitchDecision

    data class Block(val blocker: UltraSwitchBlocker) : UltraSwitchDecision
}

enum class UltraSwitchAction {
    /** A→B 前：暂停/停用 Ultra 环境并确认其写者静默（P0-1 后不再需要：见 [ULTRA_STOP_VIA_STOCK_BOOT]）。 */
    SUSPEND_ULTRA_BEFORE_COMMIT,

    /**
     * A→B：不单独停 Ultra；commit 写回 stock boot，下次启动即无 Ultra 内核（纯说明性 action，
     * `Allowed.actions` 目前没有消费者，见 `ModeSwitchFacade.kt:185`）。
     */
    ULTRA_STOP_VIA_STOCK_BOOT,

    /** B→A 前：确认 Ultra 环境可恢复（Running 或可 installEnvironment(Boot)）。 */
    PREPARE_ULTRA_RESTORE_BEFORE_SWITCH,

    /** B→A 后：恢复 Ultra 环境（或提示 UI 安装/激活）。 */
    RESTORE_ULTRA_AFTER_VERIFY,
}

data class UltraSwitchBlocker(val code: String, val detail: String)

object UltraSwitchCodes {
    const val ULTRA_ENV_MUST_SUSPEND = "ULTRA_ENV_MUST_SUSPEND"
    const val ULTRA_ENV_MUST_PREPARE_RESTORE = "ULTRA_ENV_MUST_PREPARE_RESTORE"
    const val ULTRA_ENV_STATE_UNKNOWN = "ULTRA_ENV_STATE_UNKNOWN"
    const val ULTRA_ENV_NO_KEY = "ULTRA_ENV_NO_KEY"
    const val ULTRA_ENV_FAULT = "ULTRA_ENV_FAULT"
    const val ULTRA_ENV_RUNTIME_UNAVAILABLE = "ULTRA_ENV_RUNTIME_UNAVAILABLE"
    const val ULTRA_SUSPEND_FAILED = "ULTRA_SUSPEND_FAILED"
    const val ULTRA_RESTORE_FAILED = "ULTRA_RESTORE_FAILED"
    const val ULTRA_RESTORE_UNSUPPORTED = "ULTRA_RESTORE_UNSUPPORTED"
    const val ULTRA_SUSPEND_UNSUPPORTED = "ULTRA_SUSPEND_UNSUPPORTED"
    const val ULTRA_INPUT_INVALID = "ULTRA_INPUT_INVALID"
}

object UltraEnvSwitchPolicy {

    fun evaluate(fromMode: WorkMode, toMode: WorkMode, ultraState: UltraState): UltraSwitchDecision {
        if (fromMode == toMode) {
            return UltraSwitchDecision.Block(UltraSwitchBlocker(UltraSwitchCodes.ULTRA_INPUT_INVALID, "same mode"))
        }
        return when (fromMode) {
            WorkMode.LITE -> when (ultraState) {
                // 写回 stock boot 即停 Ultra 内核（commit 写的是下次启动用的分区），无需独立 suspend。
                UltraState.RUNNING -> UltraSwitchDecision.Allowed(
                    listOf(UltraSwitchAction.ULTRA_STOP_VIA_STOCK_BOOT),
                )
                // FAULT/UNKNOWN 不猜也不挡（UNKNOWN = 探针缓存默认值，是假阻断的真凶）；
                // 真正的失败交给 preflight / 实际执行回读暴露。
                UltraState.FAULT, UltraState.UNKNOWN, UltraState.NOT_INSTALLED ->
                    UltraSwitchDecision.Allowed(emptyList())
                // Retired observations are unknown; preflight checks the real Root route.
                UltraState.NO_KEY -> UltraSwitchDecision.Allowed(emptyList())
            }
            WorkMode.KSU -> when (ultraState) {
                UltraState.RUNNING -> UltraSwitchDecision.Allowed(
                    listOf(UltraSwitchAction.RESTORE_ULTRA_AFTER_VERIFY),
                )
                // 缺资产不弹阻断：走「安装/修补 Ultra 环境」流程（actions 纯说明性）。
                UltraState.NOT_INSTALLED, UltraState.FAULT, UltraState.UNKNOWN, UltraState.NO_KEY -> UltraSwitchDecision.Allowed(
                    listOf(
                        UltraSwitchAction.PREPARE_ULTRA_RESTORE_BEFORE_SWITCH,
                        UltraSwitchAction.RESTORE_ULTRA_AFTER_VERIFY,
                    ),
                )
            }
        }
    }

}

data class UltraSwitchResult(
    val ok: Boolean,
    val code: String = "",
    val detail: String = "",
    /** 执行期失败是否需要人工恢复（暂停/恢复 Ultra 环境不是可静默重试的分区写）。 */
    val recoveryRequired: Boolean = false,
) {
    companion object {
        val OK = UltraSwitchResult(true)
        fun failed(code: String, detail: String, recoveryRequired: Boolean = false) =
            UltraSwitchResult(false, code, detail, recoveryRequired)
    }
}

/** Ultra 环境能力端口；具体实现由 Ultra runtime owner 提供，不可用必须显式失败。 */
interface UltraEnvironmentPort {
    fun state(): UltraState

    /** Current boot and live credential proof; cached ownership alone is insufficient. */
    fun kernelRootVerified(): Boolean = false

    /** Confirmed component failure from one scoped observation; unresolved identity stays unknown. */
    fun componentFailure(): HookResult? = null

    /** A→B 前暂停/停用 Ultra 环境（含写者静默）；不可用 → 返回明确错误。 */
    fun suspend(): HookResult

    /** B→A 后恢复 Ultra 环境（Running 或提示 UI 安装激活）；不可用 → 返回明确错误。 */
    fun restore(): HookResult
}

/**
 * 执行器：把 [UltraEnvSwitchPolicy] 落到生命周期动作。
 *
 * P0-1 第 2 项后：
 * - `beforeSwitch`：`evaluate` 只可能返回 `Allowed` / 输入错误的 `Block`，所以**不再调用
 *   `port.suspend()`**。`Must*` 两个分支保留但不可达（生产 `suspend()` 恒失败，
 *   `ProductionUltraEnvironmentPort.kt:37-40`）。
 * - `afterVerified`：模式已由真实 client/consumer 回读并提交，继续后续 SDK 授权同步。
 */
class UltraEnvSwitchCoordinator(
    private val port: UltraEnvironmentPort,
    /** 保留调用方兼容面；SDK 动作入口不再额外读取环境探针。 */
    @Suppress("UNUSED_PARAMETER") freshProbe: (() -> UltraState)? = null,
) {

    fun evaluate(fromMode: WorkMode, toMode: WorkMode): UltraSwitchDecision =
        UltraEnvSwitchPolicy.evaluate(fromMode, toMode, port.state())

    fun beforeSwitch(fromMode: WorkMode, toMode: WorkMode): UltraSwitchResult {
        return when (val decision = evaluate(fromMode, toMode)) {
            is UltraSwitchDecision.Block -> UltraSwitchResult.failed(decision.blocker.code, decision.blocker.detail)
            // 不可达（evaluate 不再产出）：保留以维持 sealed when 穷尽性，P2 清理。
            is UltraSwitchDecision.MustSuspendUltraFirst -> {
                val suspended = runCatching { port.suspend() }.getOrElse { error ->
                    HookResult.failed(UltraSwitchCodes.ULTRA_SUSPEND_FAILED, error.javaClass.simpleName)
                }
                if (!suspended.ok) {
                    UltraSwitchResult.failed(
                        suspended.code.ifEmpty { UltraSwitchCodes.ULTRA_SUSPEND_FAILED },
                        suspended.detail, recoveryRequired = true,
                    )
                } else {
                    UltraSwitchResult.OK
                }
            }
            // 不可达（同上）：B→A 缺资产已改为 Allowed + 走安装/修补流程。
            is UltraSwitchDecision.MustPrepareUltraRestore ->
                UltraSwitchResult.failed(decision.blocker.code, decision.blocker.detail)
            is UltraSwitchDecision.Allowed -> UltraSwitchResult.OK
        }
    }

    /**
     * client/consumer 已完成真实模式验证和提交；SDK 授权同步由后续 reconcileAfterBoot 执行，
     * 由其保留实际 SDK 成败，缓存环境状态不再截断该入口。
     */
    fun afterVerified(@Suppress("UNUSED_PARAMETER") toMode: WorkMode): UltraSwitchResult = UltraSwitchResult.OK
}
