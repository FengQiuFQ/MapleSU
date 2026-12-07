package com.maplesu.core.ui.screen.home

import com.maplesu.core.KernelVersion
import com.maplesu.core.ui.util.module.LatestVersionInfo
import dev.maplesu.manager.workmode.WorkMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * 首页大卡点击路由（纯 JVM）。
 *
 * 用户实测 2026-12-05：临时越狱下大卡可点但"点不进去"（旧实现 late-load 直接 no-op，
 * 或落到安装页）。现在越狱运行态必须进入工作模式选择框（当前模式 + 真实阻断原因）；
 * 其它状态保持 5.2.0 的既有行为（安全模式 → 模块；否则 → 安装页）。
 */
class HomeStatusCardActionTest {

    private fun state(
        mode: WorkMode? = WorkMode.LITE,
        lateLoad: Boolean = false,
        jailbreakRuntime: Boolean = false,
        installed: Boolean = true,
        safeMode: Boolean = false,
    ): HomeUiState = HomeUiState(
        kernelVersion = KernelVersion(6, 6, 0),
        ksuVersion = null,
        managerUAPIVersion = 0,
        kernelUAPIVersion = null,
        lkmMode = null,
        isLkmBundled = false,
        isManager = installed,
        isManagerPrBuild = false,
        isKernelPrBuild = false,
        requiresNewKernel = false,
        requiresNewManager = false,
        isRootAvailable = installed,
        isSafeMode = safeMode,
        isLateLoadMode = lateLoad,
        jailbreakRuntimeActive = jailbreakRuntime,
        checkUpdateEnabled = false,
        latestVersionInfo = LatestVersionInfo(),
        currentManagerVersionCode = 0,
        systemInfo = SystemInfo("", "", "", "", "", -1),
        environmentMode = mode,
    )

    @Test
    fun jailbreakRuntimeOpensTheWorkModeEntryInsteadOfDoingNothing() {
        for (lateLoad in listOf(true, false)) {
            val card = state(lateLoad = lateLoad, jailbreakRuntime = true)
            assertEquals(
                "临时越狱（即使 isLateLoadMode 为 false）必须打开工作模式入口",
                HomeStatusCardAction.OPEN_WORK_MODE,
                homeStatusCardAction(card),
            )
        }
    }

    @Test
    fun safeModeKeepsTheExistingModulesRouteWhenInstalled() {
        assertEquals(
            HomeStatusCardAction.MANAGE_MODULES,
            homeStatusCardAction(state(installed = true, safeMode = true)),
        )
    }

    @Test
    fun ordinaryInstalledCardKeepsTheInstallRoute() {
        assertEquals(HomeStatusCardAction.OPEN_INSTALL, homeStatusCardAction(state()))
        assertEquals(
            HomeStatusCardAction.OPEN_INSTALL,
            homeStatusCardAction(state(mode = WorkMode.KSU)),
        )
        assertEquals(
            HomeStatusCardAction.OPEN_INSTALL,
            homeStatusCardAction(state(mode = null, installed = false)),
        )
    }

    @Test
    fun hiddenNormalizationDropsTheJailbreakDisplayFact() {
        val normalized = state(lateLoad = true, jailbreakRuntime = true).asStealthKernelNotReady()
        assertFalse("伪装未安装时不得残留越狱显示事实", normalized.jailbreakRuntimeActive)
        assertEquals(HomeStatusCardAction.OPEN_INSTALL, homeStatusCardAction(normalized))
    }

    @Test
    fun actionsDispatchToTheMatchingCallback() {
        val called = mutableListOf<String>()
        val actions = HomeActions(
            onInstallClick = { called += "install" },
            onOpenUrl = {},
            onManageModules = { called += "modules" },
            onOpenWorkMode = { called += "work-mode" },
        )
        actions.dispatchStatusCard(state(jailbreakRuntime = true))
        actions.dispatchStatusCard(state(safeMode = true, installed = true))
        actions.dispatchStatusCard(state())
        assertEquals(listOf("work-mode", "modules", "install"), called)
    }
}
