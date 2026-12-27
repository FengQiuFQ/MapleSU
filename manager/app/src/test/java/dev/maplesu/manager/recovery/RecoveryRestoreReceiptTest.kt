package dev.maplesu.manager.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class RecoveryRestoreReceiptTest {
    private fun verifyStageFailure(stage: String, expectedCode: String) {
        val dir = Files.createTempDirectory("maplesu-restore-stage-").toFile()
        try {
            val runner = RecoveryCommandRunner { script ->
                when {
                    script.contains("MAPLESU_APK_PRESENT") -> RecoveryCommandResult(0,
                        if (stage in listOf("stage", "install")) "MAPLESU_APK_PRESENT" else "MAPLESU_APK_MISSING")
                    script.startsWith("cp -f ") -> if (stage == "stage") RecoveryCommandResult(5, "errno=5")
                        else RecoveryCommandResult(0, "LITE_OK")
                    script.contains("pm install ") -> RecoveryCommandResult(5, "Failure [INSTALL_FAILED] errno=5")
                    script.startsWith("pm path ") -> RecoveryCommandResult(0, "package:/data/app/manager/base.apk")
                    script.contains("MAPLESU_RESTORE_LAUNCHER_OK") -> if (stage == "launcher") RecoveryCommandResult(5, "errno=5")
                        else RecoveryCommandResult(0, "MAPLESU_RESTORE_LAUNCHER_OK")
                    script.contains("MAPLESU_RESTORE_DATA_OK") -> if (stage == "data") RecoveryCommandResult(5, "errno=5")
                        else RecoveryCommandResult(0, "MAPLESU_RESTORE_DATA_OK")
                    script.contains("MAPLESU_RESTORE_HIDDEN_OFF_OK") -> RecoveryCommandResult(0, "MAPLESU_RESTORE_HIDDEN_OFF_OK")
                    else -> RecoveryCommandResult(0, "")
                }
            }
            val report = RecoveryRestoreService(
                bundle = RecoveryBundle(LocalRecoveryFs(), dir.absolutePath, locationPolicy = { true }),
                runner = runner,
                finalizeRestoration = {
                    if (stage == "finalize") RecoveryCleanupResult(false, "ARCHIVE_FAILED", detail = "errno=5")
                    else RecoveryCleanupResult(true)
                },
            ).restoreFull()

            assertFalse("stage=$stage $report", report.ok)
            assertFalse(report.completed)
            assertEquals(expectedCode, report.code)
            assertTrue("stage=$stage ${report.detail}", report.detail.contains("errno=5"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun apkStageFailureIsNotHiddenByAnInstalledManager() = verifyStageFailure("stage", RestoreCodes.APK_STAGE_FAILED)
    @Test fun installFailureIsNotHiddenByAnInstalledManager() = verifyStageFailure("install", RestoreCodes.APK_INSTALL_FAILED)
    @Test fun launcherFailureIsNotReportedAsEnabled() = verifyStageFailure("launcher", RestoreCodes.LAUNCHER_FAILED)
    @Test fun dataRepairFailureIsNotReportedAsVerified() = verifyStageFailure("data", RestoreCodes.DATA_VERIFY_FAILED)
    @Test fun finalizationFailureIsNotReportedAsCompleted() = verifyStageFailure("finalize", "ARCHIVE_FAILED")

    @Test
    fun cleanupFailurePreservesReceiptAndRecoveryWithoutReportingCompletion() {
        val dir = Files.createTempDirectory("maplesu-restore-receipt-").toFile()
        try {
            var cleanupCalls = 0
            var finalizationCalls = 0
            var hiddenWrites = 0
            val runner = RecoveryCommandRunner { script ->
                when {
                    script.contains("MAPLESU_APK_PRESENT") -> RecoveryCommandResult(0, "MAPLESU_APK_MISSING\n")
                    script.startsWith("pm path ") -> RecoveryCommandResult(0, "package:/data/app/manager/base.apk\n")
                    script.contains("MAPLESU_RESTORE_DATA_OK") -> RecoveryCommandResult(0, "MAPLESU_RESTORE_DATA_OK\n")
                    script.contains("MAPLESU_RESTORE_HIDDEN_OFF_OK") -> {
                        hiddenWrites++
                        RecoveryCommandResult(0, "MAPLESU_RESTORE_HIDDEN_OFF_OK\n")
                    }
                    else -> RecoveryCommandResult(0, "MAPLESU_RESTORE_LAUNCHER_OK\n")
                }
            }
            val report = RecoveryRestoreService(
                bundle = RecoveryBundle(LocalRecoveryFs(), dir.absolutePath, locationPolicy = { true }),
                runner = runner,
                cleanup = {
                    cleanupCalls++
                    RecoveryCleanupResult(false, "SU_AUTH_REVOKE_FAILED", listOf("revoke_su_auth:failed(errno=5)"))
                },
                finalizeRestoration = {
                    finalizationCalls++
                    RecoveryCleanupResult(true)
                },
            ).restoreFull()

            assertEquals(1, cleanupCalls)
            assertFalse(report.toString(), report.ok)
            assertFalse(report.completed)
            assertEquals("SU_AUTH_REVOKE_FAILED", report.code)
            assertTrue(report.steps.contains("revoke_su_auth:failed(errno=5)"))
            assertEquals(0, finalizationCalls)
            assertEquals(0, hiddenWrites)
        } finally {
            dir.deleteRecursively()
        }
    }
}
