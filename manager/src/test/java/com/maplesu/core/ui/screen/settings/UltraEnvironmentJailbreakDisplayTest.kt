package com.maplesu.core.ui.screen.settings

import dev.maplesu.manager.runtime.ultra.UltraEnvironmentProbe
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 「设置 → 工作环境」卡片在临时越狱运行中的显示裁决（纯 JVM，无 Android/Compose）。
 *
 * 用户实测 2026-12-05：设备在临时越狱（late-load hook）下运行时，设置页工作环境显示
 * 「状态未知」并持续"状态未知"；5.2.0 行为是显示「越狱模式」。
 *
 * 规则：只有"临时越狱运行 + SDK 环境没有被真实观测到（Unknown/NoKey）+ 没有真实版本"
 * 才用「越狱模式」替代未知态；真实 Running/NotInstalled/Fault 与真实版本必须原样保留
 * （不伪装成功、不隐藏故障）。
 */
class UltraEnvironmentJailbreakDisplayTest {

    @Test
    fun jailbreakRuntimeAndUnknownStateShowsJailbreakMode() {
        for (state in listOf(UltraEnvironmentProbe.State.Unknown, UltraEnvironmentProbe.State.NoKey)) {
            assertTrue(
                "$state in jailbreak runtime must display 越狱模式",
                jailbreakEnvironmentDisplay(state, jailbreakRuntime = true, versionObserved = false),
            )
            assertEquals(
                EnvironmentStateLabel.JAILBREAK,
                environmentStateLabel(state, jailbreakRuntime = true, versionObserved = false),
            )
        }
    }

    @Test
    fun realEnvironmentReceiptsKeepTheirOwnStates() {
        val real = listOf(
            UltraEnvironmentProbe.State.Running to EnvironmentStateLabel.RUNNING,
            UltraEnvironmentProbe.State.NotInstalled to EnvironmentStateLabel.NOT_INSTALLED,
            UltraEnvironmentProbe.State.Fault to EnvironmentStateLabel.FAULT,
        )
        for ((state, expected) in real) {
            assertFalse(
                "$state is a real receipt and must not be replaced",
                jailbreakEnvironmentDisplay(state, jailbreakRuntime = true, versionObserved = false),
            )
            assertEquals(expected, environmentStateLabel(state, jailbreakRuntime = true, versionObserved = false))
        }
    }

    @Test
    fun observedVersionKeepsTheRealVersionDisplay() {
        // 本次读取真实观测到版本 ⇒ 环境确实被观测到，不得用「越狱模式」掩盖真实版本摘要。
        assertFalse(jailbreakEnvironmentDisplay(
            UltraEnvironmentProbe.State.Unknown, jailbreakRuntime = true, versionObserved = true))
        assertEquals(
            EnvironmentStateLabel.UNKNOWN,
            environmentStateLabel(UltraEnvironmentProbe.State.Unknown, jailbreakRuntime = true, versionObserved = true),
        )
    }

    @Test
    fun cachedVersionIsNotACurrentObservation() {
        // 缓存版本（上轮保留、本次未读到）不算"确实可用"：越狱 + Unknown 仍显示越狱模式。
        assertTrue(jailbreakEnvironmentDisplay(
            UltraEnvironmentProbe.State.Unknown, jailbreakRuntime = true, versionObserved = false))
        assertTrue(jailbreakEnvironmentDisplay(
            UltraEnvironmentProbe.State.NoKey, jailbreakRuntime = true, versionObserved = false))
    }

    @Test
    fun withoutJailbreakRuntimeTheExistingMappingIsUnchanged() {
        val expected = mapOf(
            UltraEnvironmentProbe.State.Running to EnvironmentStateLabel.RUNNING,
            UltraEnvironmentProbe.State.NotInstalled to EnvironmentStateLabel.NOT_INSTALLED,
            UltraEnvironmentProbe.State.Fault to EnvironmentStateLabel.FAULT,
            UltraEnvironmentProbe.State.Unknown to EnvironmentStateLabel.UNKNOWN,
            UltraEnvironmentProbe.State.NoKey to EnvironmentStateLabel.UNKNOWN,
        )
        for ((state, label) in expected) {
            assertFalse(state.name, jailbreakEnvironmentDisplay(state, jailbreakRuntime = false, versionObserved = false))
            assertEquals(state.name, label, environmentStateLabel(state, jailbreakRuntime = false, versionObserved = false))
            assertEquals(state.name, label, environmentStateLabel(state, jailbreakRuntime = false, versionObserved = true))
        }
    }

    @Test
    fun summaryShowsJailbreakOnlyForJailbreakSurfaces() {
        assertTrue("hook environment keeps showing 越狱模式",
            environmentSummaryIsJailbreak(hookEnvironment = true, showsJailbreakMode = false))
        assertTrue("late-load unknown state shows 越狱模式",
            environmentSummaryIsJailbreak(hookEnvironment = false, showsJailbreakMode = true))
        assertFalse("ordinary installed environment keeps the version summary",
            environmentSummaryIsJailbreak(hookEnvironment = false, showsJailbreakMode = false))
    }
}
