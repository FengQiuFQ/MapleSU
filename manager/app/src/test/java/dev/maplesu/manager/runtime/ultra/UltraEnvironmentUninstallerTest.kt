package dev.maplesu.manager.runtime.ultra

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UltraEnvironmentUninstallerTest {

    private fun receipt(ok: Boolean, sdkError: String, code: Int, completed: Boolean) = NativeReceipt(
        schemaVersion = 1,
        backend = "maplesu_ultra",
        bridgeVersion = 1,
        operation = "uninstall_maplesu_environment",
        ok = ok,
        sdkError = sdkError,
        sdkErrorCode = code,
        reason = null,
        data = null,
        raw = "{}",
        operationCompleted = completed,
    )

    @Test
    fun permanentUninstall_restoresStockAndRebootsWithoutSdkTeardownWhenBackupAvailable() {
        var persisted = 0
        var rolledBack = 0
        var sdkRemoved = 0
        var rebooted = 0
        val outcome = UltraEnvironmentUninstaller.uninstall(
            permanent = true,
            restoreStock = { UltraEnvironmentUninstaller.Restoration(completed = true, stockRestored = true) },
            persistRemoval = { persisted++ },
            removeSdk = { sdkRemoved++; receipt(true, "OK", 0, true) },
            rebootStock = { rebooted++; true },
            rollbackRemoval = { rolledBack++ },
        )
        assertTrue(outcome.ok)
        assertTrue(outcome.stockRestored)
        assertTrue(outcome.restorationCompleted)
        assertEquals(1, persisted)
        assertEquals(1, rebooted)
        assertEquals(0, sdkRemoved)
        assertEquals(0, rolledBack)
    }

    @Test
    fun permanentUninstall_fallsBackToPermanentSdkRemovalWhenStockBackupUnavailable() {
        var persisted = 0
        var rolledBack = 0
        var sdkRemoved = 0
        val outcome = UltraEnvironmentUninstaller.uninstall(
            permanent = true,
            restoreStock = { error("INSTALLER_STOCK_BACKUP_UNAVAILABLE") },
            persistRemoval = { persisted++ },
            removeSdk = { sdkRemoved++; receipt(true, "OK", 0, true) },
            rebootStock = { false },
            rollbackRemoval = { rolledBack++ },
        )
        assertTrue(outcome.ok)
        assertFalse(outcome.stockRestored)
        assertFalse(outcome.restorationCompleted)
        assertEquals("OK", outcome.sdkError)
        assertEquals(1, persisted)
        assertEquals(1, sdkRemoved)
        assertEquals(0, rolledBack)
    }

    @Test
    fun uninstall_rollsBackSuspensionMarkerOnCompletedNegativeSdkReceipt() {
        var persisted = 0
        var rolledBack = 0
        val outcome = UltraEnvironmentUninstaller.uninstall(
            permanent = false,
            restoreStock = { UltraEnvironmentUninstaller.Restoration(false, false) },
            persistRemoval = { persisted++ },
            removeSdk = { receipt(false, "ERR_MODULE_DEL_FILE", -19931, completed = true) },
            rollbackRemoval = { rolledBack++ },
        )
        assertFalse(outcome.ok)
        assertEquals("ERR_MODULE_DEL_FILE", outcome.sdkError)
        assertEquals(1, persisted)
        assertEquals(1, rolledBack)
    }

    @Test
    fun uninstall_retainsSuspensionMarkerWhenSdkCompletionIsUnknown() {
        var persisted = 0
        var rolledBack = 0
        val outcome = UltraEnvironmentUninstaller.uninstall(
            permanent = true,
            restoreStock = { UltraEnvironmentUninstaller.Restoration(false, false) },
            persistRemoval = { persisted++ },
            removeSdk = { receipt(false, "MAPLESU_SDK_DEADLINE_EXCEEDED", -1007, completed = false) },
            rollbackRemoval = { rolledBack++ },
        )
        assertFalse(outcome.ok)
        assertEquals(1, persisted)
        assertEquals(0, rolledBack)
    }
}
