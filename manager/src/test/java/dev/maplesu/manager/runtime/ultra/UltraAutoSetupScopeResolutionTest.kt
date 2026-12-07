package dev.maplesu.manager.runtime.ultra

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Host regression for the post-HotLoad authorization-scope handling.
 *
 * A transient scope-capture failure right after the install pass must not mask a
 * genuinely Running environment (the retry completes to Running and the reason
 * names the exact failed check), while a not-ready environment keeps the original
 * identity-scope refusal.
 */
class UltraAutoSetupScopeResolutionTest {

    @Test fun runningEnvironmentIsNotMaskedByAScopeFailure() {
        val resolution = UltraEnvironmentAutoSetup.authorizationScopeResolution(
            environmentReady = true, reCaptured = false, failure = "INSTALLATION_MARKER")
        assertFalse(resolution.scopeCaptured)
        assertTrue(resolution.installed)
        assertEquals("AUTHORIZATION_SCOPE_UNAVAILABLE:INSTALLATION_MARKER", resolution.reason)
    }

    @Test fun missingFailureDiagnosticIsExplicitlyUnknown() {
        val resolution = UltraEnvironmentAutoSetup.authorizationScopeResolution(
            environmentReady = true, reCaptured = false, failure = null)
        assertEquals("AUTHORIZATION_SCOPE_UNAVAILABLE:UNKNOWN", resolution.reason)
    }

    @Test fun oneBoundedReCaptureRestoresNormalImportFlow() {
        val resolution = UltraEnvironmentAutoSetup.authorizationScopeResolution(
            environmentReady = true, reCaptured = true, failure = "SESSION_MARKER")
        assertTrue(resolution.scopeCaptured)
        assertTrue(resolution.installed)
        assertEquals("", resolution.reason)
    }

    @Test fun notReadyEnvironmentKeepsTheIdentityScopeRefusal() {
        for (ready in listOf(false)) {
            val resolution = UltraEnvironmentAutoSetup.authorizationScopeResolution(
                environmentReady = ready, reCaptured = false, failure = "BOOT_CHANGED")
            assertFalse(resolution.scopeCaptured)
            assertFalse(resolution.installed)
            assertEquals("SDK_IDENTITY_SCOPE_CHANGED", resolution.reason)
        }
    }

    @Test fun failureTokensAreDistinctAndSelfDescribing() {
        val tokens = listOf("EXPECTED_CURRENT", "BOOT_ID_UNAVAILABLE", "BOOT_CHANGED", "INTERRUPTED",
            "ACTIVATION_CHANGED", "SESSION_MARKER", "INSTALLATION_MARKER", "EXCEPTION:IllegalStateException")
        for (token in tokens) {
            val resolution = UltraEnvironmentAutoSetup.authorizationScopeResolution(
                environmentReady = true, reCaptured = false, failure = token)
            assertEquals("AUTHORIZATION_SCOPE_UNAVAILABLE:$token", resolution.reason)
        }
        assertEquals(tokens.size, tokens.distinct().size)
    }
}
