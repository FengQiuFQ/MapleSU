package dev.maplesu.manager.modules

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/** Guard the real service and startup call sites, not a parallel test dispatcher. */
class JailbreakModuleWiringTest {
    private fun source(path: String) = File("src/main/java/$path.kt").readText()

    @Test fun moduleWorkerUsesTheLiveRootRouterInsteadOfPairedOnlyCredentials() {
        val service = source("dev/maplesu/manager/modules/LiteModuleBootService")
        assertFalse("Hook has no paired credential", service.contains("MapleSuRuntime.refresh"))
        assertTrue(service.contains("RootExec.execute(this, \"/system/bin/id -u\")"))
    }

    @Test fun moduleReceiptsDistinguishFrameworkRestartsFromKernelBoots() {
        val backend = source("dev/maplesu/manager/modules/LiteScriptModuleBackend")
        assertTrue("Soft reboot must advance module epochs", backend.contains("LiteModuleBootEpoch.read(context)"))
    }

    @Test fun moduleInventoryAndShellIdentityUseTheCurrentSdkOwner() {
        val shell = source("dev/maplesu/manager/modules/ModuleRootShell")
        assertTrue(shell.contains("val nextKey = UltraSdkCredentials.read(app)"))
        assertTrue(shell.contains("val client = UltraSdkCredentials.client(app)"))
        assertFalse(shell.contains("UltraRootKeyStore.read(app)"))
    }

    @Test fun hookOnlyModuleListsSkipTheSdkCatalogAndKeepSdkFailuresVisible() {
        val list = source("com/maplesu/core/ui/util/KsuCli")
            .substringAfter("fun listModules(): String {").substringBefore("fun getModuleCount()")
        val sdk = list.substringAfter("val ultraItems = if (").substringBefore("val merged =")
        assertTrue("Only explicit Hook script routing skips native module rows",
            sdk.startsWith("!dev.maplesu.manager.runtime.ultra.UltraSdkCredentials.hookWithoutSdk(ksuApp))"))
        assertTrue("A selected SDK backend must preserve real list failures", sdk.contains(".listItems(required = true)"))
        assertTrue("Hook-only lists use the independently verified script tree", sdk.contains("else null"))
        assertFalse("A safety flag does not establish SDK ownership", sdk.contains("Natives.isSafeMode"))
    }

    @Test fun hookInventoryBypassesTheStreamingShellMonitor() {
        val snapshot = source("dev/maplesu/manager/modules/ModuleRootShell")
            .substringAfter("override fun readSnapshot(script: String)").substringBefore("private fun isQuiescing()")
        assertTrue("Mode switches still pause inventory reads", snapshot.contains("if (isQuiescing())"))
        assertTrue("Normal retains its own route", snapshot.contains("if (ModeRuntime.active == WorkMode.KSU) return run(script)"))
        assertTrue("Hook inventories must not call the synchronized streaming run method",
            snapshot.contains("if (!UltraEnvironmentProbe.usesUltraBackend(app)) return RootExecModuleScriptRunner.run(app, script)"))
    }

    @Test fun installedModulePolicyAndWebUiUseTheCurrentSdkOwner() {
        for (name in listOf("UltraModulePolicyRepository", "ModuleWebUiLauncher")) {
            val entry = source("dev/maplesu/manager/modules/$name")
            assertTrue(entry.contains("UltraSdkCredentials.client("))
            assertFalse(entry.contains("UltraRootKeyStore.read("))
        }
    }

    @Test fun temporarySdkOwnershipBlocksPermanentPairingAndQueuedMaintenance() {
        val recovery = source("dev/maplesu/manager/runtime/ultra/UltraIdentityRecovery")
        val blocked = recovery.substringAfter("internal fun blocked(context: Context)")
            .substringBefore("private data class Candidate")
        assertTrue(blocked.contains("UltraSdkSession.current(context) != null"))
        assertTrue(blocked.contains("HookRootExecutor.production(context).available()"))
        val pairing = source("dev/maplesu/manager/runtime/ultra/UltraAutoPair")
        assertTrue(pairing.substringBefore("UltraIdentityRecovery.recover(appContext)")
            .contains("if (UltraIdentityRecovery.blocked(appContext))"))
        assertTrue(pairing.substringAfter("current = {").substringBefore("alreadyPaired = {")
            .contains("!UltraIdentityRecovery.blocked(appContext)"))
        val maintenance = source("dev/maplesu/manager/runtime/ultra/UltraPairingMaintenance")
            .substringAfter("private fun allowed(").substringBefore("fun request(")
        assertTrue(maintenance.contains("!UltraIdentityRecovery.blocked(context)"))
    }

    @Test fun hookCompletionPreparesTheSdkBeforeSchedulingModuleDetection() {
        val controller = source("dev/maplesu/manager/jailbreak/JailbreakController")
            .substringAfter("private fun completed(").substringBefore("fun cancel(")
        val preparation = controller.substringAfter("prepare = {")
        assertTrue(preparation.contains("HookRootExecutor.production(context).available()"))
        assertTrue(preparation.contains("UltraEnvironmentAutoSetup.ensure(context)"))
        assertFalse(preparation.contains("UltraRootKeyStore"))
    }

    @Test fun resolvedUltraModeSchedulesPendingModules() {
        val bootstrap = source("dev/maplesu/manager/workmode/boot/ModeBootstrap")
        assertTrue(bootstrap.contains("LiteModuleBootService.request(appContext)"))
    }

    @Test fun hookReproofRestoresModuleComponentsDisabledByNormal() {
        val enabled = mutableListOf<String>()
        dev.maplesu.manager.runtime.enableHookComponents(dev.maplesu.manager.workmode.WorkMode.LITE, enabled::add)
        assertTrue(enabled.contains("dev.maplesu.manager.modules.LiteModuleBootReceiver"))
        assertTrue(enabled.contains("dev.maplesu.manager.modules.LiteModuleBootService"))
    }

    @Test fun bothSkinsShowJailbreakModeAndKeepTheBlockedEntryTappable() {
        for (skin in listOf("Material", "Miuix")) {
            val entry = source("com/maplesu/core/ui/screen/home/HomeWorkModeSwitch$skin")
            // 越狱运行中：入口显示「越狱模式」（真实运行事实），切换仍被真实阻断。
            assertTrue(entry.contains("showsJailbreakLabel"))
            assertTrue(entry.contains("R.string.jailbreak_mode"))
            assertTrue(entry.contains("HomeWorkModeSwitchBlock.JAILBREAK_ACTIVE"))
            // 灰卡仍可点：点开唯一落点，由选择框展示真实阻断原因（不是静默禁用）。
            assertTrue(entry.contains("matchParentSize().clickable"))
            assertTrue(entry.contains("enabled = state.enabled"))
        }
        val home = source("com/maplesu/core/ui/screen/home/HomeScreen")
        assertFalse("不再用一次性说明弹窗替代工作模式入口", home.contains("jailbreakModeDialog.show"))
        assertTrue("入口可见即允许打开选择框（真实原因在选择框内）", home.contains("workModeSwitch.visible"))
        assertTrue("越狱运行事实必须传给选择框", home.contains("jailbreakActive = workModeSwitch.jailbreak"))
        // 大卡在越狱运行中是真入口：路由走唯一裁决函数。
        for (skin in listOf("Material", "Miuix", "ThemeLayouts")) {
            assertTrue("${skin}StatusCard 必须可点到工作模式入口",
                source("com/maplesu/core/ui/screen/home/Home$skin").contains("actions.dispatchStatusCard(state)"))
        }
    }

    /**
     * 「临时越狱运行事实」只能有一个来源：首页大卡/工作模式入口、设置工作模式行、
     * 设置工作环境面板（以及工作环境读数）全部使用 core/ui 的 JailbreakRuntimeFact，
     * 不允许各处再写一遍判据（2026-12-05 真机：首页修正后设置工作环境仍显示「状态未知」）。
     */
    @Test fun jailbreakRuntimeFactIsSharedByHomeAndEverySettingsSurface() {
        for (path in listOf(
            "com/maplesu/core/ui/screen/home/HomeWorkModeSwitchRuntime",
            "com/maplesu/core/ui/viewmodel/HomeViewModel",
            "com/maplesu/core/ui/viewmodel/SettingsViewModel",
            "com/maplesu/core/ui/screen/settings/UltraEnvironmentSettings",
        )) {
            assertTrue("$path must use the shared jailbreak runtime fact", source(path).contains("JailbreakRuntimeFact"))
        }
        val fact = source("com/maplesu/core/ui/JailbreakRuntimeFact")
        assertTrue(fact.contains("Natives.isLateLoadMode"))
        assertTrue(fact.contains("TrustedRuntime.Origin.JAILBREAK"))
        // 临时越狱已采纳 boot-gateway SDK 凭据（hookWithoutSdk=false）时仍须判为越狱运行时：
        // 事实必须包含 Hook root channel armed 判据与暂停/隐藏排除，而不是只看既有两路。
        assertTrue("hook runtime with adopted SDK session must count",
            fact.contains("HookRootExecutor.production(app).available()"))
        assertTrue(fact.contains("UltraSdkCredentials.suspended(app)"))
        assertTrue(fact.contains("jailbreakRuntimeActive("))
        assertTrue(fact.contains("hookRootAvailable && !sdkSuspended"))
        // 只做显示：不得改写 hookWithoutSdk 语义。
        assertFalse(fact.contains("fun hookWithoutSdk") || fact.contains("hookWithoutSdk ="))
        // 设置工作环境：越狱运行 + 未观测状态显示越狱模式，而不是状态未知。
        val panel = source("com/maplesu/core/ui/screen/settings/UltraEnvironmentSettings")
        assertTrue(panel.contains("jailbreakEnvironmentDisplay"))
        assertTrue(panel.contains("R.string.jailbreak_mode"))
        // 缓存版本不能证明"当前环境确实可用"：显示规则必须看本次读取是否观测到版本。
        assertTrue(panel.contains("versionObservedNow"))
    }

    /**
     * 用户要求（follow-up 4）：设置页「卸载」行与「工作模式」行同样在临时越狱下
     * 保留可见但置灰不可点，真实原因由同一 helper/字符串给出，不得隐藏或伪造移除。
     */
    @Test fun uninstallRowIsDisabledByTheSameJailbreakVerdict() {
        val helper = source("dev/maplesu/manager/workmode/ui/SettingsModePolicy")
        assertTrue("共享行状态 helper 必须唯一",
            helper.contains("data class SettingsRowState") && helper.contains("fun jailbreakRowEnabled"))
        assertTrue(helper.contains("fun settingsUninstallRowState"))
        assertTrue("工作模式行与卸载行必须共用同一裁决",
            helper.contains("jailbreakRowEnabled(jailbreakActive)"))

        val panel = source("com/maplesu/core/ui/screen/settings/UltraEnvironmentSettings")
        assertTrue("LITE 卸载行（两皮肤）必须按越狱事实禁用",
            panel.contains("settingsUninstallRowState") &&
                panel.contains("uninstall_jailbreak_blocked") &&
                panel.contains("enabled = !panel.busy && uninstallRow.enabled"))
        // 两个皮肤各自的 LITE 卸载行都要接上同一 helper。
        assertEquals(2, Regex(Regex.escape("settingsUninstallRowState(visible = true")).findAll(panel).count())

        for (skin in listOf("Material", "Miuix")) {
            val screen = source("com/maplesu/core/ui/screen/settings/Settings$skin")
            assertTrue("$skin KSU 卸载行也必须接同一 helper",
                screen.contains("settingsUninstallRowState"))
            assertTrue("$skin 必须显示真实原因",
                screen.contains("uninstall_jailbreak_blocked"))
        }

        for (locale in listOf("values", "values-zh-rCN", "values-zh-rTW")) {
            val strings = File("src/main/res/$locale/jailbreak_workmode.xml")
            assumeTrue("$locale 字符串文件不存在（工作目录不是 :manager？）", strings.isFile)
            assertTrue("$locale 缺少 uninstall_jailbreak_blocked",
                strings.readText().contains("uninstall_jailbreak_blocked"))
        }
    }
}
