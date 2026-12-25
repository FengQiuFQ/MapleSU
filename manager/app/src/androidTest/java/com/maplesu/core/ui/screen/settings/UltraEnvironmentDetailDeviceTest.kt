package com.maplesu.core.ui.screen.settings

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.maplesu.core.ui.LocalUiMode
import com.maplesu.core.ui.PresentationTestRunner
import com.maplesu.core.ui.UiMode
import com.maplesu.core.ui.theme.AppSettings
import com.maplesu.core.ui.theme.ColorMode
import com.maplesu.core.ui.theme.KernelSUTheme
import com.maplesu.core.ui.theme.LocalColorMode
import com.materialkolor.PaletteStyle
import com.materialkolor.dynamiccolor.ColorSpec
import dev.maplesu.manager.compat.ultraPreferences
import dev.maplesu.manager.runtime.ultra.UltraEnvironmentProbe
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import java.io.File

/** Real diagnostic consumers in an isolated scrolling page; no SDK reads or root bootstrap. */
@RunWith(Parameterized::class)
class UltraEnvironmentDetailDeviceTest(private val skin: UiMode, private val consumer: Consumer) {
    enum class Consumer { Home, SavedFailure, Environment }

    @get:Rule val compose = createComposeRule()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private lateinit var context: Context
    private var preferencesBefore: Map<String, Map<String, *>>? = null

    @Before fun requireIsolatedPresentationRunner() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        context = instrumentation.targetContext
        assertTrue(context.packageName.endsWith(".themetest"))
        assertTrue(instrumentation is PresentationTestRunner)
        preferencesBefore = preferenceNames().associateWith { name ->
            prefs(name).all.mapValues { (_, value) -> if (value is Set<*>) value.toSet() else value }
        }
        if (consumer == Consumer.Environment) {
            // This production accessor may migrate legacy inputs before clearing the fixture's history.
            assertTrue(context.ultraPreferences("ultra-env-upgrade", Context.MODE_PRIVATE).edit()
                .remove("lastFailure").commit())
        }
    }

    @After fun releaseFixture() {
        scope.cancel()
        val saved = preferencesBefore ?: return
        val names = saved.keys + preferenceNames()
        names.forEach { name ->
            val values = saved[name]
            if (values != null) restore(prefs(name), values)
            else {
                assertTrue(prefs(name).edit().clear().commit())
                assertTrue(context.deleteSharedPreferences(name))
            }
        }
        assertEquals("The fixture must restore the original preference files", saved.keys, preferenceNames())
        saved.forEach { (name, values) ->
            assertTrue("The fixture must restore the original typed preferences", prefs(name).all == values)
        }
    }

    @Test fun completeDetailHasItsOwnBoundedScrollAndItsLastLineIsReachable() {
        val detail = (1..80).joinToString("\n") { "stage=fixture; line=$it; code=-11; errno=11" } + "\nDETAIL_END"
        val panel = if (consumer == Consumer.Environment) UltraEnvironmentPanel(
            context, scope, UltraEnvironmentProbe.Snapshot(detail = detail), diagnosticsOnly = true,
        ) else null
        val renderedDetail = panel?.detail ?: detail
        assertTrue("The production panel retains the complete input", renderedDetail.contains(detail))

        compose.setContent {
            CompositionLocalProvider(LocalUiMode provides skin, LocalColorMode provides ColorMode.LIGHT.value) {
                KernelSUTheme(AppSettings(ColorMode.LIGHT, 0xff6750a4.toInt(), PaletteStyle.TonalSpot,
                    ColorSpec.SpecVersion.SPEC_2025), skin) {
                    Column(Modifier.widthIn(max = 360.dp).fillMaxWidth().height(480.dp)
                        .testTag(PARENT).verticalScroll(rememberScrollState())) {
                        Spacer(Modifier.height(64.dp))
                        when (consumer) {
                            Consumer.Home -> if (skin == UiMode.Miuix) HomeUltraComponentDiagnosticMiuix(detail)
                                else HomeUltraComponentDiagnosticMaterial(detail)
                            Consumer.SavedFailure -> if (skin == UiMode.Miuix) SavedUltraInstallFailureDiagnosticMiuix(detail)
                                else SavedUltraInstallFailureDiagnosticMaterial(detail)
                            Consumer.Environment -> if (skin == UiMode.Miuix) UltraEnvironmentSectionMiuix(requireNotNull(panel))
                                else UltraEnvironmentRowMaterial(requireNotNull(panel))
                        }
                        Spacer(Modifier.height(240.dp))
                    }
                }
            }
        }

        val detailText = hasText("stage=fixture; line=1; code=-11; errno=11", substring = true) and
            hasText("DETAIL_END", substring = true) and
            SemanticsMatcher.keyIsDefined(SemanticsActions.GetTextLayoutResult)
        val scroll = compose.onNode(
            SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollBy) and
                SemanticsMatcher.keyIsDefined(SemanticsProperties.VerticalScrollAxisRange) and
                hasAnyDescendant(detailText) and !hasTestTag(PARENT),
            useUnmergedTree = true,
        )
        scroll.performScrollTo().assertIsDisplayed()
        val viewport = scroll.getUnclippedBoundsInRoot()
        val viewportHeight = viewport.bottom - viewport.top
        assertTrue("The detail viewport must be bounded independently of the page",
            viewportHeight > 0.dp && viewportHeight <= 281.dp)
        val axis = scroll.fetchSemanticsNode().config[SemanticsProperties.VerticalScrollAxisRange]
        val parentAxis = compose.onNodeWithTag(PARENT, useUnmergedTree = true)
            .fetchSemanticsNode().config[SemanticsProperties.VerticalScrollAxisRange]
        val parentBefore = compose.runOnIdle { parentAxis.value() }
        val remaining = compose.runOnIdle {
            assertTrue("The fixture page must itself be scrollable", parentAxis.maxValue() > 0f)
            assertTrue("The complete receipt must require inner scrolling", axis.maxValue() > 0f)
            axis.maxValue() - axis.value()
        }
        assertTrue("The detail initially has content below", remaining > 0f)
        scroll.performSemanticsAction(SemanticsActions.ScrollBy) { action ->
            assertTrue("The real detail scroll action must accept the request", action(0f, remaining))
        }
        compose.waitForIdle()
        compose.runOnIdle {
            assertEquals("The inner scroll must reach its end", axis.maxValue(), axis.value(), 1f)
            assertEquals("Scrolling the detail must preserve the page position", parentBefore, parentAxis.value(), 1f)
        }

        val text = compose.onNode(detailText, useUnmergedTree = true)
        val layouts = mutableListOf<TextLayoutResult>()
        text.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { action ->
            assertTrue("The real detail text layout must be available", action(layouts))
        }
        val layout = layouts.single()
        assertTrue("The Text semantics must retain the complete receipt", renderedDetail == layout.layoutInput.text.text)
        assertTrue("The receipt must not be truncated", !layout.hasVisualOverflow)
        repeat(layout.lineCount) { assertTrue("Receipt lines must not be ellipsized", !layout.isLineEllipsized(it)) }
        assertEquals("The last layout line must retain the final character", renderedDetail.length,
            layout.getLineEnd(layout.lineCount - 1))
        val finalViewport = scroll.fetchSemanticsNode().boundsInRoot
        val textBounds = text.getUnclippedBoundsInRoot()
        with(layout.layoutInput.density) {
            assertTrue("The detail viewport must be visible", finalViewport.height > 0f)
            assertTrue("The fixture must exceed the viewport", layout.size.height > finalViewport.height)
            val lastLineTop = textBounds.top.toPx() + layout.getLineTop(layout.lineCount - 1)
            val lastLineBottom = textBounds.top.toPx() + layout.getLineBottom(layout.lineCount - 1)
            assertTrue("The final line must enter the visible detail viewport",
                lastLineTop >= finalViewport.top - 1.dp.toPx() &&
                    lastLineBottom <= finalViewport.bottom + 1.dp.toPx())
        }
    }

    private fun prefs(name: String) = context.getSharedPreferences(name, Context.MODE_PRIVATE)

    private fun preferenceNames() = File(context.applicationInfo.dataDir, "shared_prefs")
        .listFiles().orEmpty().filter { it.name.endsWith(".xml") || it.name.endsWith(".xml.bak") }
        .map { it.name.removeSuffix(".bak").removeSuffix(".xml") }.toSet()

    private fun restore(preferences: SharedPreferences, saved: Map<String, *>) {
        val editor = preferences.edit().clear()
        saved.forEach { (key, value) -> when (value) {
            is String -> editor.putString(key, value)
            is Boolean -> editor.putBoolean(key, value)
            is Int -> editor.putInt(key, value)
            is Long -> editor.putLong(key, value)
            is Float -> editor.putFloat(key, value)
            is Set<*> -> editor.putStringSet(key, value.map { it as String }.toSet())
            null -> editor.remove(key)
            else -> error("Unexpected fixture preference type")
        } }
        assertTrue(editor.commit())
    }

    companion object {
        private const val PARENT = "detail-test-parent"

        @JvmStatic @Parameterized.Parameters(name = "{0}-{1}")
        fun consumers() = UiMode.entries.flatMap { skin -> Consumer.entries.map { arrayOf<Any>(skin, it) } }
    }
}
