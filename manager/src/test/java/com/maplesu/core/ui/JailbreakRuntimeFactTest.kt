package com.maplesu.core.ui

import dev.maplesu.manager.workmode.WorkMode
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 「临时越狱运行时」共享显示事实的纯裁决（纯 JVM）。
 *
 * 真机 2026-12-05：设备是临时 93260 越狱（Hook root channel armed、SuGate ARMED、provider
 * session bound），但因为已采纳 boot-gateway SDK 凭据，`UltraSdkCredentials.hookWithoutSdk()`
 * 为 false；只靠 `Natives.isLateLoadMode || TrustedRuntime.origin == JAILBREAK` 漏判，
 * 设置页「工作环境」仍显示「状态未知」。本测试锁定扩展后的判据。
 */
class JailbreakRuntimeFactTest {

    private fun decide(
        mode: WorkMode? = WorkMode.LITE,
        lateLoad: Boolean = false,
        trustedJailbreakOrigin: Boolean = false,
        hookRootAvailable: Boolean = false,
        sdkSuspended: Boolean = false,
        hidden: Boolean = false,
    ): Boolean = JailbreakRuntimeFact.jailbreakRuntimeActive(
        mode = mode,
        lateLoad = lateLoad,
        trustedJailbreakOrigin = trustedJailbreakOrigin,
        hookRootAvailable = hookRootAvailable,
        sdkSuspended = sdkSuspended,
        hidden = hidden,
    )

    @Test
    fun adoptedBootGatewayCredentialStillMeansJailbreakRuntime() {
        // 本次真机形态：LITE + Hook root armed + SDK 会话已采纳（hookWithoutSdk=false）+ 未暂停。
        assertTrue(decide(mode = WorkMode.LITE, hookRootAvailable = true))
        // 与 hookWithoutSdk 无关：该判据不被本事实改写（本事实只做显示）。
        assertTrue(decide(mode = WorkMode.LITE, hookRootAvailable = true, sdkSuspended = false))
    }

    @Test
    fun nonJailbreakLiteEnvironmentIsNotJailbreakRuntime() {
        assertFalse("普通 Ultra 启动（无 Hook root channel）不是越狱模式", decide(mode = WorkMode.LITE))
        assertFalse("未判定模式不按越狱展示", decide(mode = null, hookRootAvailable = true))
        assertFalse("KSU（Normal）模式不按 LITE 越狱运行时展示",
            decide(mode = WorkMode.KSU, hookRootAvailable = true))
    }

    @Test
    fun suspendedSdkStopsTheHookDerivedDisplay() {
        assertFalse(
            "Ultra SDK 已暂停（用户显式暂停 Root 键）时不按越狱运行时展示",
            decide(mode = WorkMode.LITE, hookRootAvailable = true, sdkSuspended = true),
        )
    }

    @Test
    fun hiddenAlwaysWins() {
        assertFalse("隐藏/隐身生效时不得露出任何模式信息",
            decide(mode = WorkMode.LITE, hookRootAvailable = true, hidden = true))
        assertFalse("隐藏优先于既有 late-load 事实",
            decide(mode = WorkMode.LITE, lateLoad = true, hidden = true))
        assertFalse("隐藏优先于可信运行时越狱 origin",
            decide(mode = WorkMode.LITE, trustedJailbreakOrigin = true, hidden = true))
    }

    @Test
    fun existingLateLoadAndTrustedOriginFactsStillWin() {
        assertTrue("既有 late-load 事实保留（KSU 内核 late-load 也要标注）",
            decide(mode = WorkMode.KSU, lateLoad = true))
        assertTrue("可信运行时 origin 明确为越狱时保留",
            decide(mode = WorkMode.LITE, trustedJailbreakOrigin = true))
        // 既有事实不需要 Hook root channel 探测即可成立。
        assertTrue(decide(mode = null, trustedJailbreakOrigin = true))
    }
}
