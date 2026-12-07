package dev.maplesu.manager.runtime.authorization

import dev.maplesu.manager.runtime.ultra.NativeReceipt
import dev.maplesu.manager.runtime.ultra.SuUidProfile
import dev.maplesu.manager.runtime.ultra.UltraAuthorizationAttempt
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Device regression for the live temporary-jailbreak/hook boot where the Ultra environment
 * is **not installed** (boot `80a4723e`, final APK `0046527c`):
 *
 * ```
 * MapleSUUltraAuth: su_auth uid=10580 allow=false sdkReceipt=true ok=false
 *   sdk=ERR_MODULE_STORAGE_NOT_FOUND code=-19964 ... operation=2 result=-19964
 *   primary=-19964 phase=13 recovery=[]
 * ```
 *
 * `set_su_uid_profile` cannot write because the SDK's durable su_auth storage (the
 * environment's file dir) does not exist yet. Reads map that state to "nothing recorded",
 * so the same boot answers `get_su_uid_profiles` with code 0. The Manager authority already
 * holds the decision, and on the hook route it is what `HookSuEndpoint` enforces, so the
 * mirror must be classified as DEFERRED/pending - never applied, never a hard failure -
 * while real mirror errors keep their failure semantics.
 */
class UltraAllowlistStorageUnavailableTest {
    private val uid = 10580
    private val packageName = "com.example.target"

    private fun identity(): ApplicationIdentity = ApplicationIdentity(
        uid, packageName, listOf(packageName), setOf("a".repeat(64)),
        1_000L, 2_000L, "/data/app/target/base.apk",
    )

    private fun grantSnapshot(): AuthorizationSnapshot = AuthorizationSnapshot(
        enabled = true, grants = mapOf(uid to identity()), rev = 4, uidRev = mapOf(uid to 4L),
    )

    private fun revokeSnapshot(): AuthorizationSnapshot = grantSnapshot().copy(
        grants = emptyMap(), rev = 5, tombs = listOf(SuperuserTomb(uid, packageName, 5, 3_000L)),
    )

    /** The real SDK receipt shape: the write never committed, the durable storage is absent. */
    private fun storageWriteReceipt(allow: Boolean): NativeReceipt = NativeReceipt.parse(JSONObject()
        .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
        .put("operation", "set_su_uid_profile").put("ok", false)
        .put("sdkError", "ERR_MODULE_STORAGE_NOT_FOUND").put("sdkErrorCode", -19964)
        .put("reason", "ModuleBaseDiskStorage storage does not exist")
        .put("data", JSONObject().put("authorizationResult", JSONObject()
            .put("schemaVersion", 1).put("operationResultAvailable", true)
            .put("operation", if (allow) 1 else 2)
            .put("resultCode", "-19964").put("primaryErrorCode", "-19964").put("primaryPhase", 13)
            .put("recoveryCount", 0).put("recoveryTotal", 0).put("recovery", JSONArray())
            .put("diagnosticsComplete", true)
            .put("commitState", 0).put("restoreState", 0).put("deliveryState", 0)
            .put("transport", JSONObject().put("status", 1).put("errno", 0)
                .put("childWaitStatus", 0).put("valid", true))))
        .toString())!!

    /** A failing read keeps the original receipt; `clientPort` maps -19964 to an empty list. */
    private fun storageReadReceipt(): NativeReceipt = NativeReceipt.parse(JSONObject()
        .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
        .put("operation", "get_su_uid_profiles").put("ok", false)
        .put("sdkError", "ERR_MODULE_STORAGE_NOT_FOUND").put("sdkErrorCode", -19964)
        .put("reason", "ModuleBaseDiskStorage storage does not exist")
        .toString())!!

    private fun realWriteFailureReceipt(): NativeReceipt = NativeReceipt.parse(JSONObject()
        .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
        .put("operation", "set_su_uid_profile").put("ok", false)
        .put("sdkError", "ERR_READ_CHILD_ERRCODE").put("sdkErrorCode", -19914)
        .put("data", JSONObject().put("authorizationResult", JSONObject()
            .put("schemaVersion", 1).put("operationResultAvailable", false)
            .put("operation", 1).put("resultCode", "-19914").put("diagnosticsComplete", false)
            .put("commitState", 0).put("restoreState", 0).put("deliveryState", 0)
            .put("transport", JSONObject().put("status", 4).put("errno", 110)
                .put("childWaitStatus", 0).put("valid", false))))
        .toString())!!

    private fun okReadReceipt(): NativeReceipt = NativeReceipt.parse(JSONObject()
        .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
        .put("operation", "get_su_uid_profiles").put("ok", true)
        .put("sdkError", "OK").put("sdkErrorCode", 0)
        .put("data", JSONObject().put("profiles", JSONArray()).put("count", 0)
            .put("encoding", "url").put("decisionsVerified", true))
        .toString())!!

    private class StoragePort(
        var profiles: Map<Int, SuUidProfile> = emptyMap(),
        var readReceipt: NativeReceipt?,
        var identity: ApplicationIdentity? = null,
        var write: (Int, String, Boolean) -> UltraAuthorizationAttempt,
    ) : UltraAllowlistPort {
        override val supportsUidProfiles = true
        val writes = mutableListOf<SuUidProfile>()
        override fun beginIdentityRead(revision: Long) = revision >= 1L
        override fun uidProfilesRead(): UltraAllowlistUidRead = UltraAllowlistUidRead(profiles, readReceipt)
        override fun uidProfiles(): Map<Int, SuUidProfile>? = profiles
        override fun identity(uid: Int): ApplicationIdentity? = identity?.takeIf { it.uid == uid }
        override fun setAllowed(uid: Int, packageName: String, allowed: Boolean): UltraAuthorizationAttempt {
            writes += SuUidProfile(uid, allowed, packageName)
            return write(uid, packageName, allowed)
        }
        override fun packages(): Set<String>? = error("Unexpected legacy package projection")
        override fun setAllowed(packageName: String, allowed: Boolean): UltraAuthorizationAttempt =
            error("Unexpected legacy package write")
    }

    private fun storageUnavailablePort(): StoragePort =
        StoragePort(readReceipt = okReadReceipt(), identity = identity()) { _, _, allow ->
            UltraAuthorizationAttempt.from(storageWriteReceipt(allow))
        }

    @Test fun grantOnAnUninstalledEnvironmentIsDeferredNotFailed() {
        val port = storageUnavailablePort()
        val outcome = UltraAllowlistMirror(port, targetUid = uid).apply(grantSnapshot())
        assertFalse("A deferred mirror is not an applied mirror", outcome.ok)
        assertTrue("Environment storage absent must be classified as deferred", outcome.deferred)
        assertFalse("A deferred mirror never claims the global watermark", outcome.globalApplied)
        assertTrue(outcome.detail, outcome.detail.startsWith("SDK_UID_APPLY_DEFERRED:$uid"))
        assertTrue(outcome.detail, outcome.detail.contains("sdk=ERR_MODULE_STORAGE_NOT_FOUND"))
        assertTrue(outcome.detail, outcome.detail.contains("code=-19964"))
        assertTrue(outcome.detail, outcome.detail.contains("result=-19964"))
        assertTrue(outcome.detail, outcome.detail.contains("phase=13"))
        assertTrue(outcome.detail, outcome.detail.contains("storageUnavailable=true"))
        assertEquals(listOf(SuUidProfile(uid, true, packageName)), port.writes)
    }

    @Test fun revokeOnAnUninstalledEnvironmentIsDeferredNotFailed() {
        val port = storageUnavailablePort()
        val outcome = UltraAllowlistMirror(port, targetUid = uid).apply(revokeSnapshot())
        assertFalse(outcome.ok)
        assertTrue(outcome.deferred)
        assertTrue(outcome.detail, outcome.detail.startsWith("SDK_UID_APPLY_DEFERRED:$uid"))
        assertTrue(outcome.detail, outcome.detail.contains("sdk=ERR_MODULE_STORAGE_NOT_FOUND"))
        assertEquals(listOf(SuUidProfile(uid, false, packageName)), port.writes)
    }

    @Test fun aStorageReadFailureIsDeferredBeforeAnyWrite() {
        val port = StoragePort(readReceipt = storageReadReceipt()) { _, _, _ ->
            error("No write may be attempted when the storage read already proved it absent")
        }
        val outcome = UltraAllowlistMirror(port, targetUid = uid).apply(grantSnapshot())
        assertFalse(outcome.ok)
        assertTrue(outcome.deferred)
        assertTrue(outcome.detail, outcome.detail.startsWith("SDK_UID_LIST_DEFERRED"))
        assertTrue(outcome.detail, outcome.detail.contains("sdk=ERR_MODULE_STORAGE_NOT_FOUND"))
        assertTrue(port.writes.isEmpty())
    }

    @Test fun realMirrorWriteFailureStaysAFailure() {
        val port = StoragePort(readReceipt = okReadReceipt()) { _, _, _ ->
            UltraAuthorizationAttempt.from(realWriteFailureReceipt())
        }
        val outcome = UltraAllowlistMirror(port, targetUid = uid).apply(grantSnapshot())
        assertFalse(outcome.ok)
        assertFalse("Only a missing durable storage is deferred", outcome.deferred)
        assertTrue(outcome.detail, outcome.detail.startsWith("SDK_UID_APPLY_FAILED:$uid"))
        assertTrue(outcome.detail, outcome.detail.contains("sdk=ERR_READ_CHILD_ERRCODE code=-19914"))
    }

    @Test fun storageWriteErrorsOtherThanMissingStorageStayFailures() {
        // -19963 = ERR_MODULE_STORAGE_WRITE: the storage exists but the write failed.
        val storageWriteError = NativeReceipt.parse(JSONObject()
            .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
            .put("operation", "set_su_uid_profile").put("ok", false)
            .put("sdkError", "ERR_MODULE_STORAGE_WRITE").put("sdkErrorCode", -19963)
            .toString())!!
        val port = StoragePort(readReceipt = okReadReceipt(), identity = identity()) { _, _, _ ->
            UltraAuthorizationAttempt.from(storageWriteError)
        }
        val outcome = UltraAllowlistMirror(port, targetUid = uid).apply(grantSnapshot())
        assertFalse(outcome.ok)
        assertFalse("A storage write error is a real failure, not deferral", outcome.deferred)
        assertTrue(outcome.detail, outcome.detail.startsWith("SDK_UID_APPLY_FAILED:$uid"))
        assertTrue(outcome.detail, outcome.detail.contains("ERR_MODULE_STORAGE_WRITE"))
    }

    @Test fun aSuccessfulWriteWithMismatchedReadbackStaysPendingNotDeferred() {
        val port = StoragePort(readReceipt = okReadReceipt(), identity = identity()) { _, _, _ ->
            UltraAuthorizationAttempt.local().withReadback(true)
        }
        val outcome = UltraAllowlistMirror(port, targetUid = uid).apply(grantSnapshot())
        assertFalse(outcome.ok)
        assertFalse("A readback mismatch is a real mismatch, not an absent environment", outcome.deferred)
        assertTrue(outcome.detail, outcome.detail.startsWith("SDK_UID_READBACK_MISMATCH"))
    }

    @Test fun theReceiptClassificationIsTheDevicesOwnCode() {
        val attempt = UltraAuthorizationAttempt.from(storageWriteReceipt(allow = true))
        assertTrue(attempt.storageUnavailable)
        assertFalse(UltraAuthorizationAttempt.from(realWriteFailureReceipt()).storageUnavailable)
    }
}
