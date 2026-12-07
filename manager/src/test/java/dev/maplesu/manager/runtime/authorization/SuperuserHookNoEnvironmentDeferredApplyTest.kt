package dev.maplesu.manager.runtime.authorization

import dev.maplesu.manager.runtime.ultra.NativeReceipt
import dev.maplesu.manager.runtime.ultra.SuUidProfile
import dev.maplesu.manager.runtime.ultra.UltraAuthorizationAttempt
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.TreeSet
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Hook/late-load runtime with the Ultra environment NOT installed: authorization and
 * revocation must remain usable.
 *
 * <p>The Manager authority store is authoritative for `HookSuEndpoint`; the SDK `su_auth`
 * mirror is a copy for standard-su consumers. On a boot without an installed environment the
 * mirror's `set_su_uid_profile` answers -19964 (`ERR_MODULE_STORAGE_NOT_FOUND`), so the
 * transaction keeps the decision in force, records the real receipt as a pending applied
 * watermark, and a later `applyPending()` (the boot reconcile) applies the mirror once the
 * environment's storage exists. Every decision is read back through
 * [ManagerSuperuserPolicy.decide] - exactly the function `HookSuEndpoint` uses.
 */
class SuperuserHookNoEnvironmentDeferredApplyTest {
    @Rule
    @JvmField
    val folder = TemporaryFolder()

    private val uid = 10580
    private val packageName = "com.example.target"

    private var hostPublication: ((java.nio.file.Path, java.nio.file.Path) -> Unit)? = null

    /**
     * The android.jar available to JVM unit tests is a serialization stub, so the
     * journal's on-device durability barrier (`android.system.Os`) cannot run here.
     * Production is unchanged: the seam is null in the app and the same ordering
     * (journal -> bin -> mirror -> applied) is asserted through the real transaction.
     */
    @Before
    fun installHostPublication() {
        hostPublication = SuperuserJournalStore.jvmTestPublication
        SuperuserJournalStore.jvmTestPublication = { temporary, target ->
            Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    @After
    fun restoreHostPublication() {
        SuperuserJournalStore.jvmTestPublication = hostPublication
    }

    private fun identity(): ApplicationIdentity = ApplicationIdentity(
        uid, packageName, listOf(packageName), TreeSet(setOf("a".repeat(64))),
        1_000L, 2_000L, "/data/app/target/base.apk",
    )

    private class FakeStore(
        var state: SuperuserStoreState,
        var failSave: Boolean = false,
    ) : SuperuserStorePort {
        var saves = 0
        override fun isAbsent(): Boolean = false
        override fun load(): SuperuserStoreState {
            if (failSave) throw IOException("AUTH_STORE_READ_FAILED")
            return state
        }

        override fun save(state: SuperuserStoreState) {
            if (failSave) throw IOException("AUTH_STORE_WRITE_FAILED")
            this.state = state
            saves++
        }
    }

    /** The device's -19964 write receipt; also used for the "environment absent" read. */
    private fun storageWriteReceipt(allow: Boolean): NativeReceipt = NativeReceipt.parse(JSONObject()
        .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
        .put("operation", "set_su_uid_profile").put("ok", false)
        .put("sdkError", "ERR_MODULE_STORAGE_NOT_FOUND").put("sdkErrorCode", -19964)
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

    private fun okReadReceipt(): NativeReceipt = NativeReceipt.parse(JSONObject()
        .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
        .put("operation", "get_su_uid_profiles").put("ok", true)
        .put("sdkError", "OK").put("sdkErrorCode", 0)
        .put("data", JSONObject().put("profiles", JSONArray()).put("count", 0)
            .put("encoding", "url").put("decisionsVerified", true))
        .toString())!!

    private fun realFailureReceipt(): NativeReceipt = NativeReceipt.parse(JSONObject()
        .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
        .put("operation", "set_su_uid_profile").put("ok", false)
        .put("sdkError", "ERR_READ_CHILD_ERRCODE").put("sdkErrorCode", -19914)
        .toString())!!

    /**
     * A uid-profile port whose durable SDK storage exists only after [storageAvailable].
     * On an installed environment the same calls succeed (unchanged path).
     */
    private class StoragePort(private val managedIdentity: ApplicationIdentity) : UltraAllowlistPort {
        override val supportsUidProfiles = true
        var storageAvailable: Boolean = false
        var realFailure: Boolean = false
        var profiles: MutableMap<Int, SuUidProfile> = linkedMapOf()
        val writes = mutableListOf<SuUidProfile>()

        var writeReceipt: (Boolean) -> NativeReceipt = { error("not configured") }

        override fun beginIdentityRead(revision: Long) = true
        override fun uidProfilesRead(): UltraAllowlistUidRead =
            UltraAllowlistUidRead(profiles.toMap(), if (storageAvailable) ok() else null)
        override fun uidProfiles(): Map<Int, SuUidProfile>? = profiles.toMap()
        override fun identity(uid: Int): ApplicationIdentity? = managedIdentity.takeIf { it.uid == uid }
        override fun setAllowed(uid: Int, packageName: String, allowed: Boolean): UltraAuthorizationAttempt {
            val profile = SuUidProfile(uid, allowed, packageName)
            writes += profile
            if (realFailure) return UltraAuthorizationAttempt.from(realReceipt())
            if (!storageAvailable) return UltraAuthorizationAttempt.from(writeReceipt(allowed))
            profiles[uid] = profile
            return UltraAuthorizationAttempt.local().withReadback(true)
        }
        override fun packages(): Set<String>? = error("Unexpected legacy package projection")
        override fun setAllowed(packageName: String, allowed: Boolean): UltraAuthorizationAttempt =
            error("Unexpected legacy package write")

        private fun ok(): NativeReceipt = NativeReceipt.parse(JSONObject()
            .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
            .put("operation", "get_su_uid_profiles").put("ok", true)
            .put("sdkError", "OK").put("sdkErrorCode", 0)
            .toString())!!
        private fun realReceipt(): NativeReceipt = NativeReceipt.parse(JSONObject()
            .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
            .put("operation", "set_su_uid_profile").put("ok", false)
            .put("sdkError", "ERR_READ_CHILD_ERRCODE").put("sdkErrorCode", -19914)
            .toString())!!
    }

    private fun journal(dir: File): File = File(dir, SuperuserJournalStore.FILE)

    private fun transaction(dir: File, store: SuperuserStorePort, mirror: SuperuserMirror) =
        SuperuserTransaction(dir, store, journal(dir), mirror, { 1_000L })

    private fun snapshot(store: FakeStore, dir: File): AuthorizationSnapshot =
        AuthorizationsSnapshot.from(store.state.enabled, store.state.grants,
            SuperuserJournalStore.read(journal(dir)) ?: SuperuserJournal.fresh(), store.state.profiles)

    /** The exact decision `HookSuEndpoint` makes from the same store/journal pair. */
    private fun hookDecision(store: FakeStore, dir: File): Decision =
        ManagerSuperuserPolicy.decide(snapshot(store, dir), uid, identity())

    private fun deferredMirror(port: StoragePort): SuperuserMirror {
        port.writeReceipt = { allow -> storageWriteReceipt(allow) }
        return UltraAllowlistMirror(port, targetUid = uid)
    }

    @Test fun grantSurvivesAnUninstalledEnvironmentAndIsAppliedByTheBootRetry() {
        val dir = folder.newFolder("grant-deferred")
        val store = FakeStore(SuperuserStoreState(true, emptyMap()))
        val port = StoragePort(identity())
        val mirror = deferredMirror(port)

        val granted = transaction(dir, store, mirror).grant(identity(), origin = "manager")
        assertTrue(granted.code ?: "grant failed", granted.ok)
        assertTrue("The mirror is pending, never reported applied", granted.pendingApply)
        assertEquals(identity(), store.state.grants[uid])
        assertTrue("HookSuEndpoint must allow the committed grant", hookDecision(store, dir).allowed)

        val mark = SuperuserJournalStore.read(journal(dir))!!.applied.last()
        assertFalse("The durable applied watermark keeps the real failure", mark.ok)
        assertTrue(mark.detail, mark.detail.startsWith("SDK_UID_APPLY_DEFERRED:$uid"))
        assertTrue(mark.detail, mark.detail.contains("sdk=ERR_MODULE_STORAGE_NOT_FOUND code=-19964"))
        assertEquals(granted.rev, SuperuserJournalStore.read(journal(dir))!!.pendingApplyRev!!)
        assertTrue(snapshot(store, dir).pendingApply())

        // The environment becomes Running: its durable su_auth storage now exists.
        port.storageAvailable = true
        val retried = transaction(dir, store, mirror).applyPending()
        assertTrue(retried.detail, retried.ok)
        assertFalse("The retried mirror applied at the same decision revision", retried.pendingApply)
        assertEquals(SuUidProfile(uid, true, packageName), port.profiles[uid])
        val after = SuperuserJournalStore.read(journal(dir))!!
        assertTrue(after.applied.last().ok)
        assertNull(after.pendingApplyRev)
        assertFalse(snapshot(store, dir).pendingApply())
        assertTrue("The decision still allows after the mirror caught up", hookDecision(store, dir).allowed)
    }

    @Test fun revokeIsImmediatelyEffectiveWhileTheMirrorIsDeferred() {
        val dir = folder.newFolder("revoke-deferred")
        val store = FakeStore(SuperuserStoreState(true, emptyMap()))
        val port = StoragePort(identity())
        val mirror = deferredMirror(port)

        // Establish a real grant first (installed environment), then remove the storage.
        port.storageAvailable = true
        assertTrue(transaction(dir, store, mirror).grant(identity()).ok)
        assertTrue("Precondition: the mirrored grant is visible", hookDecision(store, dir).allowed)

        port.storageAvailable = false
        val revoked = transaction(dir, store, mirror).revoke(uid, packageName, origin = "manager")
        assertTrue(revoked.ok)
        assertTrue(revoked.pendingApply)
        assertTrue("The tombstone is committed", store.state.grants[uid] == null)
        val decision = hookDecision(store, dir)
        assertFalse("Revocation is effective on the hook route while the mirror is deferred", decision.allowed)
        assertEquals(SuCodes.AUTH_NOT_GRANTED, decision.reason)
        val deferredMark = SuperuserJournalStore.read(journal(dir))!!.applied.last()
        assertFalse(deferredMark.ok)
        assertTrue(deferredMark.detail, deferredMark.detail.startsWith("SDK_UID_APPLY_DEFERRED:$uid"))

        port.storageAvailable = true
        assertTrue("The deferred mirror applies after the environment appears",
            transaction(dir, store, mirror).applyPending().ok)
        assertEquals(SuUidProfile(uid, false, packageName), port.profiles[uid])
        assertFalse("Revocation never resurrects after the mirror retry", hookDecision(store, dir).allowed)
    }

    @Test fun realMirrorFailureStaysAPendingFailureAcrossTheEnvironmentChange() {
        val dir = folder.newFolder("real-failure")
        val store = FakeStore(SuperuserStoreState(true, emptyMap()))
        val port = StoragePort(identity()).apply { realFailure = true }
        val mirror = UltraAllowlistMirror(port, targetUid = uid)

        val granted = transaction(dir, store, mirror).grant(identity())
        assertTrue(granted.code ?: "decision committed", granted.ok)
        assertTrue(granted.pendingApply)
        val mark = SuperuserJournalStore.read(journal(dir))!!.applied.last()
        assertFalse(mark.ok)
        assertTrue(mark.detail, mark.detail.startsWith("SDK_UID_APPLY_FAILED:$uid"))
        assertTrue(mark.detail, mark.detail.contains("sdk=ERR_READ_CHILD_ERRCODE code=-19914"))
        assertFalse("A real mirror error is not a deferral", mark.detail.contains("DEFERRED"))

        // The SDK still cannot write (a real error): the pending watermark is never cleared
        // by the retry and no mirror success is invented, although the committed decision
        // keeps deciding on the hook route.
        port.storageAvailable = true
        val retried = transaction(dir, store, mirror).applyPending()
        assertFalse(retried.ok)
        assertTrue(retried.pendingApply)
        assertFalse(SuperuserJournalStore.read(journal(dir))!!.applied.last().ok)
        assertTrue(hookDecision(store, dir).allowed)
    }

    @Test fun installedEnvironmentPathIsUnchangedAndAppliesImmediately() {
        val dir = folder.newFolder("installed")
        val store = FakeStore(SuperuserStoreState(true, emptyMap()))
        val port = StoragePort(identity()).apply { storageAvailable = true }
        val mirror = UltraAllowlistMirror(port, targetUid = uid)
        val granted = transaction(dir, store, mirror).grant(identity())
        assertTrue(granted.ok)
        assertFalse("A successful mirror apply has no pending watermark", granted.pendingApply)
        assertTrue(SuperuserJournalStore.read(journal(dir))!!.applied.last().ok)
        assertEquals(SuUidProfile(uid, true, packageName), port.profiles[uid])
        assertTrue(hookDecision(store, dir).allowed)
    }

    @Test fun deferredMirrorNeverClaimsSuccessAtTheTransactionLevel() {
        val dir = folder.newFolder("never-fake-success")
        val store = FakeStore(SuperuserStoreState(true, emptyMap()))
        val outcome = transaction(dir, store, deferredMirror(StoragePort(identity()))).grant(identity())
        // The transaction's own receipt stays pending; only the hook-runtime layer decides
        // that the Manager authority - not the mirror - delivered this decision.
        assertTrue(outcome.pendingApply)
        assertFalse(SuperuserJournalStore.read(journal(dir))!!.applied.last().ok)
        assertTrue(snapshot(store, dir).pendingApply())
    }
}
