package com.maplesu.core.ui.screen.settings

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.test.platform.app.InstrumentationRegistry
import com.materialkolor.PaletteStyle
import com.materialkolor.dynamiccolor.ColorSpec
import com.maplesu.core.R
import com.maplesu.core.data.repository.SettingsRepository
import com.maplesu.core.ui.LocalUiMode
import com.maplesu.core.ui.UiMode
import com.maplesu.core.ui.navigation3.LocalNavigator
import com.maplesu.core.ui.navigation3.Route
import com.maplesu.core.ui.navigation3.rememberNavigator
import com.maplesu.core.ui.security.HiddenFactsSignal
import com.maplesu.core.ui.security.HiddenStartupConfirm
import com.maplesu.core.ui.security.LiteHiddenRuntime
import com.maplesu.core.ui.theme.AppSettings
import com.maplesu.core.ui.theme.ColorMode
import com.maplesu.core.ui.theme.KernelSUTheme
import com.maplesu.core.ui.theme.LocalColorMode
import com.maplesu.core.ui.viewmodel.SettingsViewModel
import com.maplesu.core.ui.screen.home.HomeUltraComponentDiagnostic
import dev.maplesu.manager.compat.ultraPreferences
import dev.maplesu.manager.litehidden.LiteHiddenState
import dev.maplesu.manager.runtime.ultra.UltraEnvironmentProbe
import dev.maplesu.manager.runtime.ultra.UltraEnvironmentAutoSetup
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import dev.maplesu.manager.workmode.ModeActivation
import dev.maplesu.manager.workmode.ModeCapabilities
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.detect.EnvironmentSnapshot
import dev.maplesu.manager.workmode.detect.probes.EnvironmentCheckProduction
import dev.maplesu.manager.workmode.storage.ModePaths
import dev.maplesu.manager.workmode.superuser.LiteImplantQuiesceGate
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import java.io.File
import java.lang.reflect.Modifier
import java.lang.reflect.Proxy
import kotlinx.coroutines.Job
import kotlinx.coroutines.runBlocking

/** Real ViewModel publication and complete Settings skins; no production root bootstrap. */
@RunWith(Parameterized::class)
class SettingsOwnerlessDiagnosticDeviceTest(private val skin: UiMode) {
    @get:Rule val compose = createComposeRule()
    private lateinit var context: Context
    private lateinit var preferencesBefore: Map<String, Map<String, *>>
    private lateinit var hiddenBefore: Map<java.lang.reflect.Field, Any?>
    private var model: SettingsViewModel? = null
    private val showPage = mutableStateOf(true)
    private var contentRendered = false
    private var actionsInvoked = 0
    private val activationBefore = ModeRuntime.activation
    private var quiesceEntered = false
    private val rawFailure = "SDK:POLICY_BACKEND_PREPARATION_FAILED; key=${"A1".repeat(24)}\n" +
        "stage=pipe-read;code=-19914;receipt=ERR_READ_CHILD_ERRCODE;errno=13"
    private val visibleFailure = "lastFailure=SDK:POLICY_BACKEND_PREPARATION_FAILED; key=<REDACTED-KEY>\n" +
        "stage=pipe-read;code=-19914;receipt=ERR_READ_CHILD_ERRCODE;errno=13"

    @Before fun prepareIsolatedApplication() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue("presentation fixture must use an isolated app", context.packageName.endsWith(".themetest"))
        assertFalse(LiteImplantQuiesceGate.isBlocked())
        preferencesBefore = preferenceNames().associateWith { name ->
            prefs(name).all.mapValues { (_, value) -> if (value is Set<*>) value.toSet() else value }
        }
        hiddenBefore = (LiteHiddenRuntime::class.java.declaredFields.toList() +
            HiddenStartupConfirm::class.java.declaredFields.toList())
            .filter { Modifier.isStatic(it.modifiers) && !Modifier.isFinal(it.modifiers) }
            .associateWith { it.isAccessible = true; it.get(null) }
        ModeRuntime.overrideForTest(ModeActivation.Unresolved)
        UltraComponentDiagnosticRequests.clear()
        HiddenStartupConfirm.setPending(context, false)
        LiteHiddenRuntime.update(LiteHiddenState.OFF)
        EnvironmentCheckProduction.store(context).clear()
        context.ultraPreferences("maplesu-ultra", Context.MODE_PRIVATE).edit()
            .remove("environmentRemoval").commit()
        context.ultraPreferences("ultra-env-upgrade", Context.MODE_PRIVATE).edit()
            .putString("lastFailure", rawFailure).commit()
    }

    @After fun restoreIsolatedApplication() {
        if (contentRendered) {
            compose.runOnIdle { showPage.value = false }
            compose.waitForIdle()
        }
        val viewModelJob = model?.viewModelScope?.coroutineContext?.get(Job)
        compose.runOnUiThread {
            model?.let { androidx.lifecycle.ViewModelStore().apply { put("settings-fixture", it); clear() } }
        }
        runBlocking { viewModelJob?.join() }
        UltraComponentDiagnosticRequests.clear()
        if (quiesceEntered) LiteImplantQuiesceGate.leave()
        if (::hiddenBefore.isInitialized) hiddenBefore.forEach { (field, value) -> field.set(null, value) }
        if (::preferencesBefore.isInitialized) {
            preferenceNames().filter { it !in preferencesBefore }.forEach(context::deleteSharedPreferences)
            preferencesBefore.forEach { (name, saved) -> restore(prefs(name), saved) }
        }
        ModeRuntime.overrideForTest(activationBefore)
        HiddenFactsSignal.notifyChanged()
    }

    @Test fun unknownOwnerlessViewModelStillShowsItsReadOnlySavedFailure() {
        publishAndRender()
        compose.onNodeWithText(visibleFailure, useUnmergedTree = true).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(rawFailure, useUnmergedTree = true).assertDoesNotExist()
        assertNoMutationCapabilities()
    }

    @Test fun actualUltraHidingKeepsSavedFailurePrivate() {
        LiteHiddenRuntime.update(LiteHiddenState.ON)
        publishAndRender()
        assertFailureAbsent()
    }

    @Test fun clickedHomeFailureIsReadableWithoutOwnerAndClosesOnPrivacyChanges() {
        val detail = "stage=client-connect;code=17;receipt=ROOT_BINDER_OWNER_MISSING"
        val expected = "code=MANAGER_SU_UNVERIFIED\n$detail"
        UltraComponentDiagnosticRequests.open(HomeUltraComponentDiagnostic(
            ModeRuntime.activation, ModeRuntime.detectionRevision.value,
            checkNotNull(UltraEnvironmentAutoSetup.currentBootId()), null, null,
            "MANAGER_SU_UNVERIFIED", detail))
        publishAndRender()
        compose.onNodeWithText(expected, useUnmergedTree = true).performScrollTo().assertIsDisplayed()
        LiteHiddenRuntime.update(LiteHiddenState.ON)
        compose.waitForIdle()
        compose.onNodeWithText(expected, useUnmergedTree = true).assertDoesNotExist()
        LiteHiddenRuntime.update(LiteHiddenState.OFF)
        compose.waitForIdle()
        compose.onNodeWithText(expected, useUnmergedTree = true).performScrollTo().assertIsDisplayed()
        HiddenStartupConfirm.setPending(context, true)
        compose.waitForIdle()
        compose.onNodeWithText(expected, useUnmergedTree = true).assertDoesNotExist()
        assertNoMutationCapabilities()
    }

    @Test fun aPreviousOwnerDiagnosticClosesBeforeTheNextViewModelPublication() {
        val original = "stage=owner-observation;code=-11;receipt=INSTALLATION_READ_EAGAIN"
        // Hold the previously published frame while current privacy facts change. This is a
        // presentation fixture, not a current Owner or an installation/capability proof.
        val previousFrame = UltraEnvironmentProbe.Snapshot(detail = original,
            managerOwnerIdentity = UltraRuntimeClient.ManagerOwnerIdentity(
                android.os.Process.myUid(), 7L, "presentation-owner"))
        publishAndRender(previousFrame)
        compose.onNodeWithText(original, substring = true, useUnmergedTree = true)
            .performScrollTo().assertIsDisplayed()
        LiteHiddenRuntime.update(LiteHiddenState.ON)
        compose.waitForIdle()
        compose.onNodeWithText(original, substring = true, useUnmergedTree = true).assertDoesNotExist()
        LiteHiddenRuntime.update(LiteHiddenState.OFF)
        compose.waitForIdle()
        compose.onNodeWithText(original, substring = true, useUnmergedTree = true)
            .performScrollTo().assertIsDisplayed()
        HiddenStartupConfirm.setPending(context, true)
        compose.waitForIdle()
        compose.onNodeWithText(original, substring = true, useUnmergedTree = true).assertDoesNotExist()
        assertNoMutationCapabilities()
    }

    @Test fun cachedNormalStealthKeepsSavedFailurePrivateWhileModeIsUnknown() {
        EnvironmentCheckProduction.store(context).save(EnvironmentSnapshot(
            WorkMode.KSU, true, null, "presentation-history", 1L))
        HiddenStartupConfirm.rememberNormalState(context, 1)
        publishAndRender()
        assertFailureAbsent()
    }

    @Test fun cachedVisibleNormalDoesNotOverrideCurrentUltraHiding() {
        EnvironmentCheckProduction.store(context).save(EnvironmentSnapshot(
            WorkMode.KSU, true, null, "presentation-history", 1L))
        HiddenStartupConfirm.rememberNormalState(context, 0)
        LiteHiddenRuntime.update(LiteHiddenState.ON)
        publishAndRender()
        assertFailureAbsent()
    }

    @Test fun pendingHiddenTransitionKeepsSavedFailurePrivate() {
        HiddenStartupConfirm.setPending(context, true)
        publishAndRender()
        assertFailureAbsent()
    }

    @Test fun suspendedEnvironmentKeepsSavedFailurePrivate() {
        context.ultraPreferences("maplesu-ultra", Context.MODE_PRIVATE).edit()
            .putString("environmentRemoval", "temporary").commit()
        publishAndRender()
        assertFailureAbsent()
    }

    @Test fun quiescingEnvironmentKeepsSavedFailurePrivate() {
        quiesceEntered = LiteImplantQuiesceGate.tryEnter("settings-presentation-fixture")
        assertTrue(quiesceEntered)
        publishAndRender()
        assertFailureAbsent()
    }

    private fun publishAndRender(previousFrame: UltraEnvironmentProbe.Snapshot? = null) {
        val repository = Proxy.newProxyInstance(SettingsRepository::class.java.classLoader,
            arrayOf(SettingsRepository::class.java)) { _, method, _ ->
            error("read-only initial publication called repository ${method.name}")
        } as SettingsRepository
        compose.runOnUiThread { model = SettingsViewModel(repository) }
        // Exercise the production publication, retaining its identity mask and all capability gates.
        SettingsViewModel::class.java.getDeclaredMethod("publishKnownModeUi", java.lang.Boolean::class.java)
            .apply { isAccessible = true }.invoke(model, null)
        assertNull(ModeRuntime.active)
        assertNull(UltraEnvironmentProbe.currentSnapshot(context).managerOwnerIdentity)
        assertNoMutationCapabilities()
        contentRendered = true
        compose.setContent {
            if (!showPage.value) return@setContent
            val state by model!!.uiState.collectAsStateWithLifecycle()
            val renderedState = previousFrame?.let { state.copy(ultraComponentDiagnostic = it) } ?: state
            CompositionLocalProvider(LocalUiMode provides skin,
                LocalColorMode provides ColorMode.LIGHT.value,
                LocalNavigator provides rememberNavigator(Route.Settings)) {
                KernelSUTheme(AppSettings(ColorMode.LIGHT, 0xff6750a4.toInt(),
                    PaletteStyle.TonalSpot, ColorSpec.SpecVersion.SPEC_2025), skin) {
                    when (skin) {
                        UiMode.Material -> SettingPagerMaterial(renderedState, actions(), 80.dp,
                            scrollState = rememberScrollState(),
                            topBarState = androidx.compose.material3.rememberTopAppBarState())
                        UiMode.Miuix -> SettingPagerMiuix(renderedState, actions(), 80.dp,
                            listState = rememberLazyListState(),
                            topBarState = top.yukonga.miuix.kmp.basic.rememberTopAppBarState())
                    }
                }
            }
        }
        compose.waitForIdle()
        for (res in listOf(R.string.ui_d_env_repair_action, R.string.ui_d_env_restore_action)) {
            compose.onNodeWithText(context.getString(res)).assertDoesNotExist()
        }
    }

    private fun assertFailureAbsent() {
        compose.onNodeWithText(visibleFailure, useUnmergedTree = true).assertDoesNotExist()
        assertNoMutationCapabilities()
    }

    private fun assertNoMutationCapabilities() {
        val state = model!!.uiState.value
        assertNull(state.modePolicy.mode)
        assertTrue(state.hiddenMasked)
        assertEquals(ModeCapabilities.NONE, state.capabilities)
        assertNull(state.ultraComponentDiagnostic)
        assertFalse(state.installedKernelUpdateRequired)
        assertFalse(state.workModeEntry.showSettingsRow)
        assertEquals(0, actionsInvoked)
    }

    private fun actions() = SettingsScreenActions(
        onSetCheckUpdate = { actionsInvoked++ }, onSetCheckModuleUpdate = { actionsInvoked++ },
        onOpenTheme = { actionsInvoked++ }, onOpenAppearance = { actionsInvoked++ },
        onOpenImages = { actionsInvoked++ }, onSetUiModeIndex = { actionsInvoked++ },
        onOpenProfileTemplate = { actionsInvoked++ }, onSetSuCompatMode = { actionsInvoked++ },
        onSetKernelUmountEnabled = { actionsInvoked++ }, onSetSelinuxHideEnabled = { actionsInvoked++ },
        onSetSulogEnabled = { actionsInvoked++ }, onSetAdbRootEnabled = { actionsInvoked++ },
        onSetShellSuAdbOnlyEnabled = { actionsInvoked++ }, onSetDefaultUmountModules = { actionsInvoked++ },
        onSetEnableWebDebugging = { actionsInvoked++ }, onSetAutoJailbreak = { actionsInvoked++ },
        onSetUseSoftReboot = { actionsInvoked++ }, onOpenAbout = { actionsInvoked++ },
    )

    private fun prefs(name: String) = context.getSharedPreferences(name, Context.MODE_PRIVATE)
    private fun preferenceNames() = File(context.applicationInfo.dataDir, "shared_prefs")
        .listFiles().orEmpty().mapNotNull {
            when {
                it.name.endsWith(".xml") -> it.name.removeSuffix(".xml")
                it.name.endsWith(".xml.bak") -> it.name.removeSuffix(".xml.bak")
                else -> null
            }
        }.toSet()

    private fun restore(preferences: SharedPreferences, saved: Map<String, *>) {
        val editor = preferences.edit().clear()
        saved.forEach { (key, value) -> when (value) {
            is String -> editor.putString(key, value)
            is Boolean -> editor.putBoolean(key, value)
            is Int -> editor.putInt(key, value)
            is Long -> editor.putLong(key, value)
            is Float -> editor.putFloat(key, value)
            is Set<*> -> editor.putStringSet(key, value.map { it as String }.toSet())
        } }
        assertTrue(editor.commit())
    }

    companion object {
        @JvmStatic @Parameterized.Parameters(name = "{0}") fun modes() = listOf(
            arrayOf<Any>(UiMode.Material), arrayOf<Any>(UiMode.Miuix))
    }
}
