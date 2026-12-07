package dev.maplesu.manager.runtime.ultra

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class UltraAuthorizationNativeDiagnosticTest {
    private fun diagnostic() = JSONObject()
        .put("schemaVersion", 1).put("available", true).put("actionStage", 1)
        .put("actionCode", "-19997").put("actionErrno", 116).put("authMode", 1)
        .put("syncAttemptCount", 2).put("syncCode", "-19997").put("syncErrno", 116)
        .put("managementStatus", -116).put("managementEffects", 3)
        .put("managementResult", "18446744073709551615").put("managementCommand", 30)
        .put("managementCompleted", true).put("managementHasHandle", false)
        .put("closeCode", "0").put("closeErrno", 0).put("closeCompleted", true)

    private fun receipt(diagnostic: Any? = null, success: Boolean = false): NativeReceipt {
        val code = if (success) "0" else "-19997"
        val result = JSONObject().put("schemaVersion", 1).put("operationResultAvailable", true)
            .put("operation", 4).put("resultCode", code).put("primaryErrorCode", code)
            .put("primaryPhase", if (success) 0 else 42).put("diagnosticsComplete", true)
            .put("commitState", if (success) 2 else 0).put("restoreState", 2)
            .put("deliveryState", if (success) 2 else 1)
            .put("recoveryCount", 0).put("recoveryTotal", 0).put("recovery", JSONArray())
            .put("transport", JSONObject().put("status", 1).put("errno", 0)
                .put("childWaitStatus", 0).put("valid", true))
        if (diagnostic != null) result.put("nativeDiagnostic", diagnostic)
        return requireNotNull(NativeReceipt.parse(JSONObject().put("schemaVersion", 1)
            .put("backend", "maplesu_ultra").put("operation", "set_su_uid_profile")
            .put("ok", success).put("sdkError", if (success) "OK" else "ERR_MODULE_ROOT_KEY")
            .put("sdkErrorCode", code.toInt()).put("data", JSONObject().put("authorizationResult", result))
            .toString()))
    }

    private fun facts(value: NativeReceipt): List<Any?> {
        val result = requireNotNull(value.authorizationResult)
        val attempt = UltraAuthorizationAttempt.from(value)
        return listOf(value.succeeded, value.sdkError, value.sdkErrorCode,
            result.operationResultAvailable, result.operation, result.resultCode, result.primaryErrorCode,
            result.primaryPhase, result.recovery, result.recoveryTotal, result.diagnosticsComplete,
            result.commitState, result.restoreState, result.deliveryState, result.transport,
            result.deliveryConfirmed, attempt.succeeded, attempt.decisionCommitted, attempt.commitUnknown)
    }

    @Test fun syncScalarsRemainSeparateFromTransportErrno() {
        val value = receipt(diagnostic())
        val summary = value.authorizationDiagnosticSummary()
        for (expected in listOf("nativeDiagnostic=true", "actionStage=1", "actionCode=-19997",
            "actionErrno=116", "authMode=1", "syncAttemptCount=2", "syncCode=-19997", "syncErrno=116",
            "managementStatus=-116", "managementEffects=3", "managementCommand=30",
            "managementCompleted=true", "managementHasHandle=false", "closeCode=0", "closeErrno=0",
            "closeCompleted=true", "transport=1 errno=0")) assertTrue(expected, summary.contains(expected))
        assertEquals(facts(receipt()), facts(value))
    }

    @Test fun verifyFailureRetainsItsOwnStageCodeAndErrno() {
        val summary = receipt(diagnostic().put("actionStage", 2).put("actionCode", "-21001")
            .put("actionErrno", 22).put("syncCode", "0").put("syncErrno", 0))
            .authorizationDiagnosticSummary()
        for (expected in listOf("actionStage=2", "actionCode=-21001", "actionErrno=22",
            "syncCode=0", "syncErrno=0")) assertTrue(expected, summary.contains(expected))
    }

    @Test fun unsignedManagementResultRetainsAllSixtyFourBits() {
        assertTrue(receipt(diagnostic()).authorizationDiagnosticSummary()
            .contains("managementResult=18446744073709551615"))
    }

    @Test fun legacyReceiptWithoutDiagnosticKeepsItsOriginalFacts() {
        val value = receipt()
        assertNotNull(value.authorizationResult)
        assertFalse(value.authorizationDiagnosticSummary().contains("nativeDiagnostic="))
        assertFalse(value.succeeded)
        assertTrue(UltraAuthorizationAttempt.from(value).commitUnknown)
    }

    @Test fun everyMissingOptionalDiagnosticFieldOnlyDropsTheDiagnostic() {
        val expected = facts(receipt())
        for (field in diagnostic().keys().asSequence().toList()) {
            val diagnostic = diagnostic().apply { remove(field) }
            val value = receipt(diagnostic)
            assertEquals(field, expected, facts(value))
            assertFalse(field, value.authorizationDiagnosticSummary().contains("nativeDiagnostic="))
        }
    }

    @Test fun malformedOptionalDiagnosticNeverInvalidatesTheAuthorizationResult() {
        val invalid = mapOf<String, Any>("schemaVersion" to 2, "available" to "true",
            "actionStage" to 3, "actionCode" to "-01", "actionErrno" to 2147483648L,
            "authMode" to 4, "syncAttemptCount" to -1, "syncCode" to 0,
            "syncErrno" to 1.5, "managementStatus" to "-116", "managementEffects" to 4294967296L,
            "managementResult" to "18446744073709551616", "managementCommand" to -1,
            "managementCompleted" to 1, "managementHasHandle" to "false", "closeCode" to "+0",
            "closeErrno" to JSONObject.NULL, "closeCompleted" to 1)
        val expected = facts(receipt())
        for ((field, malformed) in invalid) {
            val value = receipt(diagnostic().put(field, malformed))
            assertEquals(field, expected, facts(value))
            assertFalse(field, value.authorizationDiagnosticSummary().contains("nativeDiagnostic="))
        }
        for (malformed in listOf(JSONObject.NULL, "diagnostic", JSONArray(),
            JSONObject().put("schemaVersion", 1).put("available", false))) {
            val value = receipt(malformed)
            assertEquals(expected, facts(value))
            assertFalse(value.authorizationDiagnosticSummary().contains("nativeDiagnostic="))
        }
    }

    @Test fun canonicalIntegerBoundariesStayExact() {
        val summary = receipt(diagnostic().put("actionCode", Long.MIN_VALUE.toString())
            .put("syncCode", Long.MAX_VALUE.toString()).put("closeCode", Long.MIN_VALUE.toString())
            .put("actionErrno", Int.MIN_VALUE).put("syncErrno", Int.MAX_VALUE)
            .put("managementStatus", Int.MIN_VALUE).put("closeErrno", Int.MAX_VALUE)
            .put("syncAttemptCount", 4294967295L).put("managementEffects", 4294967295L)
            .put("managementCommand", 4294967295L).put("authMode", 3))
            .authorizationDiagnosticSummary()
        for (expected in listOf("actionCode=-9223372036854775808", "syncCode=9223372036854775807",
            "closeCode=-9223372036854775808", "actionErrno=-2147483648", "syncErrno=2147483647",
            "syncAttemptCount=4294967295", "managementEffects=4294967295",
            "managementCommand=4294967295")) assertTrue(expected, summary.contains(expected))
    }

    @Test fun summaryProjectsScalarsWithoutPrivatePayloads() {
        val privateValues = listOf("PRIVATE_REASON_42", "SECRET_TOKEN_42", "HANDLE_VALUE_42", "COMMAND_TEXT_42")
        val value = receipt(diagnostic().put("reason", privateValues[0]).put("token", privateValues[1])
            .put("handle", privateValues[2]).put("commandText", privateValues[3]))
        val raw = JSONObject(value.raw).put("reason", privateValues[0])
        val summary = requireNotNull(NativeReceipt.parse(raw.toString())).authorizationDiagnosticSummary()
        assertTrue(summary.contains("nativeDiagnostic=true"))
        for (privateValue in privateValues) assertFalse(privateValue, summary.contains(privateValue))
    }

    @Test fun successfulIndependentReadDoesNotAcknowledgeFailedWrite() {
        val write = receipt(diagnostic())
        val read = requireNotNull(NativeReceipt.parse("""{"schemaVersion":1,"backend":"maplesu_ultra","operation":"get_su_uid_profiles","ok":true,"sdkError":"OK","sdkErrorCode":0}"""))
        val attempt = UltraAuthorizationAttempt.from(write).withReadReceipt(read).withReadback(true)
        assertFalse(attempt.succeeded)
        assertFalse(attempt.decisionCommitted)
        assertTrue(attempt.commitUnknown)
        assertTrue(attempt.decisionVerified)
        assertSame(write, attempt.receipt)
        assertSame(read, attempt.readReceipt)
        assertTrue(attempt.diagnosticSummary.contains("nativeDiagnostic=true"))
    }

    @Test fun diagnosticErrorsDoNotOverrideSuccessfulBusinessReceipt() {
        val value = receipt(diagnostic(), success = true)
        assertEquals(facts(receipt(success = true)), facts(value))
        assertTrue(value.succeeded)
        assertTrue(requireNotNull(value.authorizationResult).deliveryConfirmed)
        assertTrue(value.authorizationDiagnosticSummary().contains("actionCode=-19997"))
    }

    @Test fun typedDiagnosticRetainsTheCompleteNativeSnapshot() {
        val native = requireNotNull(receipt(diagnostic()).authorizationResult?.nativeDiagnostic)
        assertEquals(UltraAuthorizationResult.NativeDiagnostic(1, "-19997", 116, 1, 2, "-19997", 116,
            -116, 3, "18446744073709551615", 30, true, false, "0", 0, true), native)
        assertNull(receipt().authorizationResult?.nativeDiagnostic)
        assertNull(receipt(diagnostic().put("schemaVersion", 2)).authorizationResult?.nativeDiagnostic)
    }

    @Test fun diagnosticBooleansAndModesRemainEvidenceWithoutExtraAdmissionChecks() {
        for (mode in 0..3) {
            val value = receipt(diagnostic().put("authMode", mode).put("syncAttemptCount", 0)
                .put("managementCompleted", false).put("managementHasHandle", true).put("closeCompleted", false))
            val native = requireNotNull(value.authorizationResult?.nativeDiagnostic)
            assertEquals(mode.toLong(), native.authMode)
            assertEquals(0L, native.syncAttemptCount)
            assertFalse(native.managementCompleted)
            assertTrue(native.managementHasHandle)
            assertFalse(native.closeCompleted)
            assertEquals(facts(receipt()), facts(value))
        }
    }
}
