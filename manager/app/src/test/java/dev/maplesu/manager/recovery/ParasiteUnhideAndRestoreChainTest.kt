package dev.maplesu.manager.recovery

import dev.maplesu.manager.litehidden.ParasiteMarkers
import dev.maplesu.manager.litehidden.ParasiteScripts
import dev.maplesu.manager.liteweb.LiteHiddenPort
import dev.maplesu.manager.liteweb.LiteWebUnhideSteps
import dev.maplesu.manager.liteweb.daemon.DaemonLiteHiddenPort
import dev.maplesu.manager.liteweb.daemon.DaemonManagerUninstall
import dev.maplesu.manager.liteweb.daemon.DaemonParasiteUnhide
import dev.maplesu.manager.liteweb.daemon.DaemonShell
import dev.maplesu.manager.liteweb.daemon.DaemonShellResult
import dev.maplesu.manager.liteweb.daemon.UltraSdkSuAuthRevoke
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class ParasiteUnhideAndRestoreChainTest {

    @Test
    fun unavailableSdkDoesNotReportHostAuthorizationRevoked() {
        val dir = Files.createTempDirectory("maplesu-revoke-unavailable-").toFile()
        try {
            val result = UltraSdkSuAuthRevoke(
                shell = DaemonShell { DaemonShellResult(0, "") },
                recoveryRoot = File(dir, "missing-recovery").absolutePath,
                loadSdk = { false },
            ).revoke("com.example.host")

            assertFalse(result.toString(), result.ok)
            assertEquals("SU_AUTH_BACKEND_UNAVAILABLE", result.code)
            assertEquals("sdk_library_unavailable", result.detail)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun daemonRestoresUpdatedHostButRetainsRecoveryWhenRevocationIsUnavailable() {
        val dir = Files.createTempDirectory("maplesu-unhide-chain-").toFile()
        try {
            val hiddenFile = File(dir, "lite_hidden").apply { writeText("1\n") }
            val hiddenPort: LiteHiddenPort = DaemonLiteHiddenPort(hiddenFile.absolutePath)
            var selfStopped = false
            val shell = DaemonShell { script ->
                when {
                    script.contains(ParasiteMarkers.BACKUP_FACT) -> DaemonShellResult(
                        0,
                        // Partial directory (manifestBytes>0, origFiles < manifestEntries) + empty stale directory:
                        // must never abort inspectBackups() with original_backup_incomplete!
                        "${ParasiteMarkers.BACKUP_FACT}com.example.host|0|128|3|1\n" +
                            "${ParasiteMarkers.BACKUP_FACT}com.example.stale|0|0|0|0\n",
                    )
                    script.contains(ParasiteMarkers.RESTORE_OK) -> DaemonShellResult(
                        0,
                        "${ParasiteMarkers.RESTORE_OK} count=0\n",
                    )
                    script.contains(ParasiteMarkers.LOADER_GONE) -> DaemonShellResult(
                        0,
                        "${ParasiteMarkers.LOADER_GONE}\n",
                    )
                    script.contains(ParasiteMarkers.QUARANTINED) -> DaemonShellResult(
                        0,
                        "${ParasiteMarkers.QUARANTINED} n=2;dir=/data/adb/maplesu/recovery/host-quarantine\n",
                    )
                    script.contains("libdir.txt") -> DaemonShellResult(0, "")
                    script.contains("loader.txt") -> DaemonShellResult(1, "")
                    script.contains("host.manifest") -> DaemonShellResult(
                        0,
                        // Incremental manifest lacking loader_sha (HostManifestCodec.decode == null)
                        "schema=1\npackage=com.example.host\nlibdir=/data/app/~~old/com.example.host-1/lib/arm64\n",
                    )
                    script.contains("label.txt") -> DaemonShellResult(1, "")
                    else -> DaemonShellResult(0, "${ParasiteMarkers.IDENTITY_GONE}\nLITE_OK\n")
                }
            }
            val revoke = UltraSdkSuAuthRevoke(
                shell = shell,
                recoveryRoot = File(dir, "missing-recovery").absolutePath,
                loadSdk = { false },
            )
            val unhide = DaemonParasiteUnhide(
                shell = shell,
                hiddenState = hiddenPort,
                revokeSuAuth = revoke,
                selfStop = {
                    selfStopped = true
                    true
                },
                recoveryRoot = dir.absolutePath,
            )

            val steps = unhide.deactivate()
            assertTrue(steps.any { it.name == LiteWebUnhideSteps.RESTORE_HOST_SO && it.ok })
            assertTrue(steps.any { it.name == LiteWebUnhideSteps.REMOVE_LOADER && it.ok })
            assertTrue(steps.any { it.name == LiteWebUnhideSteps.REVOKE_SU_AUTH && !it.ok })
            assertFalse(steps.any { it.name == LiteWebUnhideSteps.STOP_DAEMON })
            assertFalse(selfStopped)
            assertEquals(true, hiddenPort.currentHidden())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun recoveryRestoreServiceCompletesOnePhaseEvenWithoutBackupBundleWhenManagerInstalled() {
        val dir = Files.createTempDirectory("maplesu-restore-onephase-").toFile()
        try {
            val bundle = RecoveryBundle(LocalRecoveryFs(), directory = dir.absolutePath, locationPolicy = { true })
            val hiddenStatePath = File(dir, "lite_hidden").apply { writeText("1\n") }.absolutePath
            var cleanupRan = false
            var finalizedRan = false
            val runner = RecoveryCommandRunner { script ->
                when {
                    script.contains("MAPLESU_APK_PRESENT") -> RecoveryCommandResult(0, "MAPLESU_APK_MISSING\n")
                    script.startsWith("pm path ") -> RecoveryCommandResult(
                        0,
                        "package:/data/app/~~coloros16/dev.maplesu.manager-abc/base.apk\n",
                    )
                    script.contains("MAPLESU_RESTORE_LAUNCHER_OK") -> RecoveryCommandResult(
                        0,
                        "MAPLESU_RESTORE_LAUNCHER_OK\n",
                    )
                    script.contains("MAPLESU_RESTORE_DATA_OK") -> RecoveryCommandResult(
                        0,
                        "MAPLESU_RESTORE_UID_CHANGED\nMAPLESU_RESTORE_DATA_OK\n",
                    )
                    script.contains("MAPLESU_RESTORE_HIDDEN_OFF_OK") -> {
                        File(hiddenStatePath).writeText("0")
                        RecoveryCommandResult(0, "MAPLESU_RESTORE_HIDDEN_OFF_OK\n")
                    }
                    else -> RecoveryCommandResult(0, "")
                }
            }

            val corruptReceipt = File(dir, "manager-uninstall.receipt").apply { writeText("corrupt-receipt") }
            assertNull(DaemonManagerUninstall.retainedUid(corruptReceipt.absolutePath))

            val service = RecoveryRestoreService(
                bundle = bundle,
                runner = runner,
                apkPath = File(dir, "manager.apk").absolutePath,
                hiddenStatePath = hiddenStatePath,
                cleanup = {
                    cleanupRan = true
                    RecoveryCleanupResult(true, steps = listOf("restore_host_so:ok", "stop_daemon:ok"))
                },
                retainedUid = { DaemonManagerUninstall.retainedUid(corruptReceipt.absolutePath) },
                finalizeRestoration = {
                    finalizedRan = true
                    RecoveryCleanupResult(true, steps = listOf("archive_host_backup:ok"))
                },
                prepareHandover = null,
            )

            val report = service.restoreFull()
            assertTrue(report.toString(), report.ok)
            assertFalse(report.awaitingConfirmation)
            assertTrue(report.completed)
            assertTrue(cleanupRan)
            assertTrue(finalizedRan)
            assertEquals("0", File(hiddenStatePath).readText().trim())
            assertTrue(report.steps.contains("pm_path:ok"))
            assertTrue(report.steps.contains("launcher:ok"))
            assertTrue(report.steps.contains("data_uid:ok"))
            assertTrue(report.steps.contains("data:ok"))
            assertTrue(report.steps.contains("hidden_off:ok"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun restoreAndDataScriptsAvoidBrittleCpPreserveChconFailAndTarGates() {
        val restoreScript = ParasiteScripts.restore(
            packageName = "com.example.host",
            libraryDir = "/data/app/~~abc/com.example.host-1/lib/arm64",
            label = "u:object_r:apk_data_file:s0",
        )
        assertFalse("restore must use cp -f, not brittle cp -p", restoreScript.contains("cp -p "))
        assertTrue(restoreScript.contains("cp -f "))
        assertFalse("restore must not hard-fail on chcon", restoreScript.contains("code=RESTORE_LABEL"))
        assertFalse("restore must not abort on missing manifest/marker", restoreScript.contains("RESTORE_INCOMPLETE_BACKUP"))
        assertTrue("restore must dynamically query current pm path", restoreScript.contains("pm path "))

        val guardScript = ParasiteScripts.backupGuard("com.example.host")
        assertFalse(
            "stale cleanup checkpoint must be deleted, not block activation",
            guardScript.contains("if [ -e '/data/adb/maplesu/recovery/parasite-cleanup' ]"),
        )

        val dataScript = managerDataVerificationScript("dev.maplesu.manager", retainedUid = null, backupGeneration = 0L)
        assertFalse("data repair must not fail with DATA_PACKAGE_UID_MISMATCH", dataScript.contains("DATA_PACKAGE_UID_MISMATCH"))
        assertFalse("data repair must not block on tar snapshot pre-gate", dataScript.contains("DATA_BACKUP_FAILED"))
        assertTrue("data repair must tolerate multi-user UID lists", dataScript.contains("CANDIDATE=\${CANDIDATE%%,*}"))
    }

    @Test
    fun managerUninstallRemovesArtProfileDirectoriesAndHasNoDefensiveDataDirPreGates() {
        val daemonScript = DaemonManagerUninstall.script("/data/adb/maplesu/recovery/manager-uninstall.receipt")
        assertTrue(daemonScript.contains("pm uninstall -k 'dev.maplesu.manager'"))
        assertFalse("must never abort when /data/user/0/dev.maplesu.manager is hidden by mount namespace",
            daemonScript.contains("STAGE=manager_data"))
        assertTrue(daemonScript.contains("/data_mirror/data_ce/null/0/dev.maplesu.manager"))
        val profileCleanup = "rm -rf /data/misc/profiles/cur/*/'dev.maplesu.manager' /data/misc/profiles/ref/'dev.maplesu.manager'"
        assertTrue(
            "uninstall script must purge ART profiles",
            daemonScript.contains(profileCleanup),
        )

        val dir = Files.createTempDirectory("maplesu-uninstall-nopregate-").toFile()
        try {
            val bundle = RecoveryBundle(LocalRecoveryFs(), directory = dir.absolutePath, locationPolicy = { true })
            val uninstall = DaemonManagerUninstall(
                bundle = bundle,
                runner = { RecoveryCommandResult(0, "Success\nMAPLESU_MANAGER_UNINSTALL ABSENT uid=0 data=retained\n") },
                hidden = { false },
                receiptPath = "/data/adb/maplesu/recovery/manager-uninstall.receipt",
                recoveryReady = { false },
            )
            val json = uninstall.uninstall()
            assertEquals("""{"ok":true,"state":"absent","data":"retained"}""", json)
        } finally {
            dir.deleteRecursively()
        }

        val commands = mutableListOf<String>()
        val step = UltraEnvBackend(root = { cmd ->
            commands += cmd
            RecoveryCommandResult(0, "Success\n")
        }).uninstallManager()
        assertTrue(step.ok)
        assertEquals(1, commands.size)
        assertTrue(commands.single().contains("pm uninstall -k dev.maplesu.manager"))
        assertTrue(commands.single().contains("/data/misc/profiles/cur/*/dev.maplesu.manager"))
        assertTrue(commands.single().contains("/data/misc/profiles/ref/dev.maplesu.manager"))
    }
}
