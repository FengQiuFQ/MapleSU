package dev.maplesu.manager.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.Assume.assumeTrue
import java.io.File
import java.nio.file.Files

class RecoveryRestoreReceiptTest {
    private fun restoreWithShellFailure(command: String): RecoveryRestoreReport {
        val dir = Files.createTempDirectory("maplesu-restore-shell-").toFile()
        try {
            val shell = if (System.getProperty("os.name").orEmpty().startsWith("Windows")) {
                File(System.getenv("ProgramFiles"), "Git/bin/sh.exe")
            } else File("/bin/sh")
            assumeTrue("POSIX shell fixture is required", shell.isFile)
            val recovery = File(dir, "recovery").apply { mkdirs() }
            val ticket = File(recovery, "manager-restore.ticket").apply { writeText("pending:fixture") }
            val runner = RecoveryCommandRunner { script ->
                when {
                    script.contains("MAPLESU_APK_PRESENT") -> RecoveryCommandResult(0, "MAPLESU_APK_MISSING")
                    script.startsWith("pm path ") -> RecoveryCommandResult(0, "package:/data/app/manager/base.apk")
                    script.contains("MAPLESU_RESTORE_LAUNCHER_OK") -> RecoveryCommandResult(0, "MAPLESU_RESTORE_LAUNCHER_OK")
                    script.contains("MAPLESU_RESTORE_DATA_OK") -> RecoveryCommandResult(0, "MAPLESU_RESTORE_DATA_OK")
                    script.contains("MAPLESU_RESTORE_HIDDEN_OFF_OK") || script.startsWith("am start ") -> {
                        val mapped = script.replace("/data/adb/maplesu/recovery", recovery.invariantSeparatorsPath)
                        val scriptFile = File(dir, "command.sh").apply {
                            writeText("$command() { printf 'errno=13\\n' >&2; return 13; }\n$mapped")
                        }
                        val process = ProcessBuilder(shell.absolutePath, scriptFile.invariantSeparatorsPath)
                            .redirectErrorStream(true).start()
                        val output = process.inputStream.bufferedReader().use { it.readText() }
                        RecoveryCommandResult(process.waitFor(), output)
                    }
                    else -> RecoveryCommandResult(0, "")
                }
            }
            val report = RecoveryRestoreService(
                bundle = RecoveryBundle(LocalRecoveryFs(), dir.absolutePath, locationPolicy = { true }),
                runner = runner,
                hiddenStatePath = File(dir, "lite_hidden").invariantSeparatorsPath,
            ).restoreFull()
            if (command == "rm") assertEquals("pending:fixture", ticket.readText())
            return report
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun optionalManagerLaunchFailureIsRecordedWithoutUndoingCompletedRestoration() {
        val report = restoreWithShellFailure("am")
        assertTrue(report.toString(), report.ok)
        assertTrue(report.completed)
        assertTrue(report.steps.contains("launch_manager:failed"))
        assertTrue(report.detail.contains("code=13"))
        assertTrue(report.detail.contains("errno=13"))
    }

    @Test
    fun recoveryMetadataRemovalFailureDoesNotReportHiddenFinalizationSuccess() {
        val report = restoreWithShellFailure("rm")
        assertFalse(report.toString(), report.ok)
        assertFalse(report.completed)
        assertEquals(RestoreCodes.HIDDEN_OFF_FAILED, report.code)
        assertTrue(report.detail.contains("code=13"))
        assertTrue(report.detail.contains("errno=13"))
    }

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

    @Test
    fun diagnosticLinePreservesNativeErrorAndErrnoWithoutLeakingSecretsOrPaths() {
        val report = RecoveryRestoreReport(
            ok = false,
            code = "HIDDEN_SU_AUTH_REVOKE_FAILED",
            steps = listOf("restore_host_so:ok", "remove_loader:ok", "revoke_su_auth:failed(HIDDEN_SU_AUTH_REVOKE_FAILED)"),
            detail = "revoke_su_auth: authority=failed;uid=10123;sdk=ERR_MODULE_TEST_CHANNEL;code=-19999;errno=95;" +
                "token=0123456789abcdef0123456789abcdef;nonce=01234567-89ab-cdef-0123-456789abcdef;path=/data/secret1234567890",
            awaitingConfirmation = true,
        )
        val line = report.diagnosticLine(confirmation = true)
        assertTrue(line, line.contains("phase=confirm ok=false awaiting=true code=HIDDEN_SU_AUTH_REVOKE_FAILED"))
        assertTrue(line, line.contains("diag=authority=failed,uid=10123,sdk=ERR_MODULE_TEST_CHANNEL,code=-19999,errno=95"))
        assertFalse(line, line.contains("token="))
        assertFalse(line, line.contains("nonce="))
        assertFalse(line, line.contains("/data/"))
    }
}
