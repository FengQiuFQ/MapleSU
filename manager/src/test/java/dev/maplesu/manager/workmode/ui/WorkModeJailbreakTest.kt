package dev.maplesu.manager.workmode.ui

import dev.maplesu.manager.workmode.ModeCapabilities
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.detect.ModeState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 临时越狱运行中的工作模式 UI 语义（纯 JVM）。
 *
 * 用户实测 2026-12-05：临时越狱（Hook root channel）下切换工作模式被真实预检阻断
 * （S0-08 `SWITCH_JAILBREAK_ACTIVE`），但 UI 不能因此隐藏入口或静默；选择框必须打开、
 * 显示当前模式与真实原因，且绝不能开始一次真实切换。
 */
class WorkModeJailbreakTest {

    private val readyLite = WorkModeUiState().reduce(
        WorkModeEvent.Detected(
            state = ModeState.MODE_A_ACTIVE,
            capabilities = ModeCapabilities.forMode(WorkMode.LITE),
            current = WorkMode.LITE,
            masked = false,
            switchSupported = true,
        ),
    )

    private fun readyJailbreak(): WorkModeUiState = WorkModeUiState().reduce(
        WorkModeEvent.Detected(
            state = ModeState.MODE_A_ACTIVE,
            capabilities = ModeCapabilities.forMode(WorkMode.LITE),
            current = WorkMode.LITE,
            masked = false,
            switchSupported = true,
            jailbreakActive = true,
        ),
    )

    @Test
    fun jailbreakDetectionKeepsCurrentModeButDisablesStartingASwitch() {
        val state = readyJailbreak()
        assertEquals(WorkMode.LITE, state.current)
        assertTrue(state.jailbreakActive)
        assertFalse("越狱下不得开始切换", state.canStartSwitch)
        assertFalse(state.switchable)
        assertEquals(WorkMode.KSU, state.switchTarget)
    }

    @Test
    fun startSwitchIsRejectedUnderJailbreakAndKeepsTheRealState() {
        val state = readyJailbreak().reduce(WorkModeEvent.StartSwitch(WorkMode.KSU))
        assertEquals("没有真实切换入口时状态机不得进入 RUNNING", WorkModePhase.READY, state.phase)
        assertNull(state.target)
        assertNull(state.runningSwitchId)
    }

    @Test
    fun otherModeCtaIsDisabledWithTheRealReason() {
        val state = readyJailbreak()
        assertEquals(
            WorkModeSheetCta.SwitchTo(WorkMode.KSU, enabled = false),
            workModeSheetCta(WorkMode.KSU, state),
        )
        assertEquals(WorkModeSheetNotice.JailbreakActive, workModeSheetNotice(WorkMode.KSU, state))
        // 当前模式仍然是「当前模式」，不是可切换目标。
        assertEquals(WorkModeSheetCta.CurrentMode, workModeSheetCta(WorkMode.LITE, state))
        assertNull(workModeSheetNotice(WorkMode.LITE, state))
        // 选择框仍可关闭（不是进行态）。
        assertTrue(workModeSheetDismissible(state))
    }

    @Test
    fun withoutJailbreakSwitchingStaysEnabled() {
        assertEquals(
            WorkModeSheetCta.SwitchTo(WorkMode.KSU, enabled = true),
            workModeSheetCta(WorkMode.KSU, readyLite),
        )
        assertNull(workModeSheetNotice(WorkMode.KSU, readyLite))
        assertTrue(readyLite.canStartSwitch)
    }

    @Test
    fun resumedJailbreakRefreshCarriesTheFact() {
        // 选择框每次打开都会重新 refresh：Detected 必须继续带上越狱事实（含从非越狱切换过来）。
        val fromPlain = readyLite.reduce(
            WorkModeEvent.Detected(
                state = ModeState.MODE_A_ACTIVE,
                capabilities = ModeCapabilities.forMode(WorkMode.LITE),
                current = WorkMode.LITE,
                masked = false,
                switchSupported = true,
                jailbreakActive = true,
            ),
        )
        assertFalse(fromPlain.canStartSwitch)
        assertEquals(WorkModeSheetNotice.JailbreakActive, workModeSheetNotice(WorkMode.KSU, fromPlain))
    }

    @Test
    fun maskingStillWinsOverJailbreak() {
        val masked = readyJailbreak().reduce(
            WorkModeEvent.Detected(
                state = ModeState.MODE_A_ACTIVE,
                capabilities = ModeCapabilities.forMode(WorkMode.LITE),
                current = WorkMode.LITE,
                masked = true,
                switchSupported = true,
                jailbreakActive = true,
            ),
        )
        assertEquals(WorkModeSheetCta.NoSelection, workModeSheetCta(WorkMode.KSU, masked))
    }
}
