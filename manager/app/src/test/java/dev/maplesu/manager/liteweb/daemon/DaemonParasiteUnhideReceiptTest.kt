package dev.maplesu.manager.liteweb.daemon

import dev.maplesu.manager.litehidden.ParasiteMarkers
import dev.maplesu.manager.liteweb.LiteHiddenPort
import dev.maplesu.manager.liteweb.LiteHiddenResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlinx.coroutines.CancellationException

class DaemonParasiteUnhideReceiptTest {
    private class Hidden : LiteHiddenPort {
        var value: Boolean? = true
        var failWrite = false
        var writes = 0
        override fun currentHidden() = value
        override fun setHidden(hidden: Boolean, level: String?): LiteHiddenResult {
            writes++
            if (failWrite) return LiteHiddenResult.Failed("WRITE_UNKNOWN", "errno=5;effects=unknown")
            value = hidden
            return LiteHiddenResult.Ok(hidden)
        }
    }

    @Test
    fun identityCleanupFailureRetainsOriginalExitCodeAndDoesNotScheduleExit() {
        var stopped = false
        val steps = DaemonParasiteUnhide(
            shell = DaemonShell { script ->
                if (script.contains(ParasiteMarkers.IDENTITY_GONE)) DaemonShellResult(86, "errno=13")
                else DaemonShellResult(0, "")
            },
            hiddenState = Hidden(),
            revokeSuAuth = DaemonSuAuthRevoke { DaemonRevokeResult(true) },
            selfStop = { stopped = true; true },
        ).deactivate()
        assertFalse(steps.last().ok)
        assertTrue(steps.last().detail.contains("86"))
        assertTrue(steps.last().detail.contains("errno=13"))
        assertFalse(stopped)
    }

    @Test(expected = CancellationException::class)
    fun cancelledBackupReadStopsTheSameOperation() {
        DaemonParasiteUnhide(
            shell = DaemonShell { throw CancellationException("operation cancelled") },
            hiddenState = Hidden(),
            revokeSuAuth = DaemonSuAuthRevoke { error("cancelled") },
            selfStop = { error("cancelled") },
        ).deactivate()
    }

    @Test
    fun backupReadFailureDoesNotBecomeAnEmptySuccessfulUnhide() {
        var stopped = false
        val steps = DaemonParasiteUnhide(
            shell = DaemonShell { DaemonShellResult(13, "permission denied") },
            hiddenState = Hidden(),
            revokeSuAuth = DaemonSuAuthRevoke { error("no host was read") },
            selfStop = { stopped = true; true },
        ).deactivate()

        assertFalse(steps.toString(), steps.first().ok)
        assertEquals("restore_host_so", steps.first().name)
        assertTrue(steps.first().detail.contains("13"))
        assertFalse(stopped)
    }

    @Test
    fun archiveFailureDoesNotDeleteBackupOrReportSuccess() {
        val scripts = mutableListOf<String>()
        val result = DaemonParasiteUnhide(
            shell = DaemonShell { script ->
                scripts += script
                if (script.contains(ParasiteMarkers.BACKUP_FACT)) {
                    DaemonShellResult(0, "${ParasiteMarkers.BACKUP_FACT}com.example.host|1|128|1|1\n")
                } else DaemonShellResult(5, "I/O error")
            },
            hiddenState = Hidden(),
            revokeSuAuth = DaemonSuAuthRevoke { DaemonRevokeResult(true) },
            selfStop = { true },
        ).archiveRestoredBackups()

        assertFalse(result.toString(), result.ok)
        assertTrue(result.detail.contains("5"))
        assertFalse(scripts.any { it.contains("rm -rf") })
    }

    @Test
    fun unknownHiddenWriteIsNotReplayedThroughAnotherShellCommand() {
        val hidden = Hidden().apply { failWrite = true }
        var stopped = false
        val scripts = mutableListOf<String>()
        val steps = DaemonParasiteUnhide(
            shell = DaemonShell { script -> scripts += script; DaemonShellResult(0, "LITE_OK") },
            hiddenState = hidden,
            revokeSuAuth = DaemonSuAuthRevoke { DaemonRevokeResult(true) },
            selfStop = { stopped = true; true },
        ).deactivate()

        assertFalse(steps.toString(), steps.last().ok)
        assertTrue(steps.last().detail.contains("effects=unknown"))
        assertEquals(1, hidden.writes)
        assertFalse(scripts.any { it.contains("printf '0'") })
        assertFalse(stopped)
    }
}
