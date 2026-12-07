package dev.maplesu.manager.runtime.ultra

import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Host regression for environment-absence classification.
 *
 * Only explicit storage/environment absence receipts establish absence. Generic
 * file/directory open errors keep their failure classification and original
 * receipt; they do not establish an uninstalled environment.
 */
class UltraEnvironmentAbsenceClassificationTest {

    private fun receipt(operation: String, error: String, code: Int): NativeReceipt =
        requireNotNull(NativeReceipt.parse(JSONObject()
            .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
            .put("operation", operation).put("ok", false)
            .put("sdkError", error).put("sdkErrorCode", code).toString()))

    @Test fun environmentAbsenceCodesAreClassifiedAsStorageAbsent() {
        assertTrue(receipt("set_su_uid_profile", "ERR_MODULE_STORAGE_NOT_FOUND", -19964).environmentStorageAbsent)
        assertTrue(receipt("get_installed_maplesu_environment_version",
            "ERR_MAPLESU_ENV_UNPREPARED", -19916).environmentStorageAbsent)
        // Legacy receipts may carry the SDK's alternate absence name.
        assertTrue(receipt("get_installed_maplesu_environment_version",
            "ERR_MAPLESU_ENV_UNPREPARED", -1001).environmentStorageAbsent)
    }

    @Test fun realErrorsAreNotAbsence() {
        assertFalse(receipt("get_su_uid_profiles", "ERR_MODULE_OPEN_FILE", -19934).environmentStorageAbsent)
        assertFalse(receipt("get_all_modules_list", "ERR_MODULE_OPEN_DIR", -19930).environmentStorageAbsent)
        assertFalse(receipt("set_su_uid_profile", "ERR_MODULE_DEL_FILE", -19931).environmentStorageAbsent)
        assertFalse(receipt("set_su_uid_profile", "ERR_SET_FILE_SELINUX", -19915).environmentStorageAbsent)
        assertFalse(receipt("get_su_uid_profiles", "ERR_MODULE_OPEN_FILE_REAL", -19933).environmentStorageAbsent)
        assertFalse(receipt("get_su_uid_profiles", "MAPLESU_SDK_PROCESS_ERROR", -1006).environmentStorageAbsent)
    }

    @Test fun authorizationWriteDefersForAllAbsenceCodes() {
        for (code in listOf(-19964, -19916)) {
            val attempt = UltraAuthorizationAttempt.from(receipt("set_su_uid_profile", "ERR", code))
            assertTrue("code=$code", attempt.storageUnavailable)
        }
        for (code in listOf(-19934, -19930, -19933)) {
            assertFalse(UltraAuthorizationAttempt.from(
                receipt("set_su_uid_profile", "ERR_MODULE_OPEN_OR_WRITE", code)).storageUnavailable)
        }
    }

    @Test fun moduleListAbsenceIsRetryableButRealFailureIsNot() {
        val absent = receipt("get_all_modules_list", "ERR_MODULE_STORAGE_NOT_FOUND", -19964)
        assertTrue(dev.maplesu.manager.modules.retryableModuleListReceipt(absent))
        val realFailure = receipt("get_all_modules_list", "ERR_MODULE_READ_FILE", -19932)
        assertFalse(dev.maplesu.manager.modules.retryableModuleListReceipt(realFailure))
    }

    @Test fun deliveryReadTreatsAbsentStorageAsNoRecordedProfile() {
        val absent = receipt("get_su_uid_profiles", "ERR_MODULE_STORAGE_NOT_FOUND", -19964)
        val snapshot = UltraRuntimeClient.SuUidProfilesSnapshot(absent, emptyList())
        val read = dev.maplesu.manager.runtime.authorization.ManagerAuthorizations.CurrentDeliveryRead(
            snapshot, current = { true })
        assertTrue(read.storageAbsent)
        assertNull(read.code)
        assertTrue(read.detail.isEmpty())

        val real = receipt("get_su_uid_profiles", "ERR_MODULE_OPEN_FILE", -19934)
        val failed = dev.maplesu.manager.runtime.authorization.ManagerAuthorizations.CurrentDeliveryRead(
            UltraRuntimeClient.SuUidProfilesSnapshot(real, emptyList()), current = { true })
        assertFalse(failed.storageAbsent)
        org.junit.Assert.assertEquals("ERR_MODULE_OPEN_FILE", failed.code)
    }

    @Test fun versionFactsTreatsNotInstalledAsAbsenceNotFailure() {
        // UltraEnvironmentUpgrade.versionFacts already classifies the SDK's explicit
        // absence reception (-19916) as "installation missing", not a read failure.
        val installed = receipt("get_installed_maplesu_environment_version",
            "ERR_MAPLESU_ENV_UNPREPARED", -19916)
        val facts = UltraEnvironmentUpgrade.versionFacts(
            state = "Unknown", installed = installed,
            bundled = receipt("get_sdk_version", "OK", 0), kernelRootVerified = false)
        assertTrue(facts.installationMissing)
    }
}
