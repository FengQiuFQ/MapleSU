package com.maplesu.core.ui

import com.maplesu.core.Natives
import com.maplesu.core.ksuApp
import com.maplesu.core.ui.security.HiddenStartupConfirm
import dev.maplesu.manager.runtime.HookRootExecutor
import dev.maplesu.manager.runtime.TrustedRuntime
import dev.maplesu.manager.runtime.ultra.UltraSdkCredentials
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode

/**
 * 「本次开机由临时越狱（Hook root channel / 越狱 daemon）提供 root」的**唯一**运行时事实。
 *
 * 首页大卡/工作模式入口、设置页「切换工作模式」行与设置页「工作环境」面板必须共用这一处，
 * 不允许各自再写一遍判据（否则三处显示迟早分叉，2026-12-05 真机即出现首页已修正而设置页仍
 * 显示「状态未知」）。
 *
 * 判据是**分层的真实运行时事实**（只影响显示，不参与任何能力裁决，也不改变
 * `UltraSdkCredentials.hookWithoutSdk` 的 SU 路由语义）：
 *  1. [HiddenStartupConfirm.masking]：隐藏/隐身生效时任何模式信息都不得露出 → false（最高优先）；
 *  2. [Natives.isLateLoadMode]：LITE 下 = 未选 Ultra 后端且可信运行时 origin 是越狱；
 *     KSU 下是内核 late-load 语义；
 *  3. `TrustedRuntime.origin == JAILBREAK`：既有可信运行时判定；
 *  4. **临时越狱 + 已采纳 boot-gateway SDK 凭据**：本次开机 Hook root channel 已 armed
 *     （[HookRootExecutor.available]，内部要求 `JailbreakStatus` 为本次开机 `DAEMON_READY` +
 *     `BACKEND_HOOK` 且 SuGate 与本 boot/attempt 绑定），并且没有被暂停。此时
 *     `UltraSdkCredentials.hookWithoutSdk()` 会是 false（SDK 会话已存在），但 root 仍来自
 *     临时越狱 —— 只靠 (2)(3) 会漏判，必须由本分支补上。
 *
 * 读失败按保守值处理（隐藏读失败按隐藏、可用性读失败按不可用），不据此伪造状态、不阻塞入口。
 */
object JailbreakRuntimeFact {

    @Volatile
    private var lastKnown: Boolean = false

    /** 读取当前运行事实；会做少量文件读取，只应在 IO/后台线程调用。 */
    fun active(): Boolean {
        val app = ksuApp
        val hidden = runCatching { HiddenStartupConfirm.masking(app) }.getOrDefault(false)
        val mode = runCatching { ModeRuntime.active }.getOrNull()
        val lateLoad = runCatching { Natives.isLateLoadMode }.getOrDefault(false)
        val trustedJailbreakOrigin = runCatching {
            TrustedRuntime.origin(app) == TrustedRuntime.Origin.JAILBREAK
        }.getOrDefault(false)
        // 只在 LITE 且尚无明确结论时才探测 Hook root channel（避免 KSU/已确定越狱时多做 IO）。
        val probeHook = !hidden && !lateLoad && !trustedJailbreakOrigin
        val hookRootAvailable = if (probeHook) {
            runCatching { HookRootExecutor.production(app).available() }.getOrDefault(false)
        } else {
            false
        }
        val sdkSuspended = if (probeHook) {
            runCatching { UltraSdkCredentials.suspended(app) }.getOrDefault(true)
        } else {
            false
        }
        val value = jailbreakRuntimeActive(
            mode = mode,
            lateLoad = lateLoad,
            trustedJailbreakOrigin = trustedJailbreakOrigin,
            hookRootAvailable = hookRootAvailable,
            sdkSuspended = sdkSuspended,
            hidden = hidden,
        )
        lastKnown = value
        return value
    }

    /**
     * 上次 [active] 的观测值；进程内尚未观测过时为 `false`。
     *
     * 只用于组合期首帧的显示种子（避免 UI 在组合线程做文件读取），不参与任何能力裁决。
     */
    fun lastObserved(): Boolean = lastKnown

    /**
     * 显示事实的唯一纯裁决（主机可测）。参数全部来自真实运行时读取：
     *
     * @param mode 当前工作模式；未判定为 null。
     * @param lateLoad `Natives.isLateLoadMode`（LITE late-load / KSU 内核 late-load）。
     * @param trustedJailbreakOrigin `TrustedRuntime.origin == JAILBREAK`。
     * @param hookRootAvailable 本次开机 Hook root channel 已 armed（其内部已绑定本 boot/attempt 的
     *   `JailbreakStatus.DAEMON_READY` + `BACKEND_HOOK` + SuGate，不只是"Hook 类存在"）。
     * @param sdkSuspended Ultra SDK 本地已暂停（用户显式暂停 Root 键）→ 不按越狱运行时展示。
     * @param hidden 隐藏/隐身生效 → 任何模式信息都不得露出。
     */
    internal fun jailbreakRuntimeActive(
        mode: WorkMode?,
        lateLoad: Boolean,
        trustedJailbreakOrigin: Boolean,
        hookRootAvailable: Boolean,
        sdkSuspended: Boolean,
        hidden: Boolean,
    ): Boolean = when {
        hidden -> false
        lateLoad || trustedJailbreakOrigin -> true
        mode != WorkMode.LITE -> false
        // 临时越狱 + 已采纳 boot-gateway SDK 凭据（hookWithoutSdk=false）的形态。
        else -> hookRootAvailable && !sdkSuspended
    }
}
