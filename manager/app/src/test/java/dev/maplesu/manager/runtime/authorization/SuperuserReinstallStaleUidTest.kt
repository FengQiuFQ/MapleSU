package dev.maplesu.manager.runtime.authorization

import com.maplesu.core.data.repository.HookAppListSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.TreeSet

class SuperuserReinstallStaleUidTest {
    @get:Rule val temporary = TemporaryFolder()

    private fun appIdentity(
        uid: Int,
        pkg: String = "com.example.demo",
        installedAt: Long = 1_000L,
        certHex: String = "a".repeat(64),
    ) = ApplicationIdentity(
        uid,
        pkg,
        listOf(pkg),
        TreeSet(setOf(certHex)),
        installedAt,
        installedAt + 500L,
        "/data/app/$pkg-$uid/base.apk",
    )

    @Test
    fun `ManagerSuProfiles returns editable default ungranted profile when saved identity mismatches`() {
        val uid = 10_240
        val oldId = appIdentity(uid, installedAt = 1_000L, certHex = "a".repeat(64))
        val newId = appIdentity(uid, installedAt = 9_000L, certHex = "b".repeat(64))
        val storedProfile = StoredSuProfile(
            oldId,
            SuProfile.legacy(oldId.packageName, uid, true).frozen(),
        )
        val snapshot = AuthorizationSnapshot(
            enabled = true,
            grants = mapOf(uid to oldId),
            profiles = mapOf(uid to storedProfile),
            rev = 3L,
            uidRev = mapOf(uid to 3L),
            profileRev = mapOf(uid to 3L),
        )

        val profile = ManagerSuProfiles.read(snapshot, newId.packageName, newId)
        assertEquals(uid, profile.currentUid)
        assertFalse("reinstalled app with changed identity must default to allowSu=false instead of throwing", profile.allowSu)
    }

    @Test
    fun `HookAppListSnapshot hides grants for uninstalled and reinstalled UIDs`() {
        val uninstalledUid = 10_301
        val reinstalledUid = 10_302
        val oldUninstalled = appIdentity(uninstalledUid, "com.example.gone", installedAt = 1_000L)
        val oldReinstalled = appIdentity(reinstalledUid, "com.example.reinstalled", installedAt = 1_000L)
        val liveReinstalled = appIdentity(reinstalledUid, "com.example.reinstalled", installedAt = 5_000L)

        val snapshot = AuthorizationSnapshot(
            enabled = true,
            grants = mapOf(uninstalledUid to oldUninstalled, reinstalledUid to oldReinstalled),
            profiles = mapOf(
                uninstalledUid to StoredSuProfile(
                    oldUninstalled,
                    SuProfile.legacy("com.example.gone", uninstalledUid, true).frozen(),
                ),
                reinstalledUid to StoredSuProfile(
                    oldReinstalled,
                    SuProfile.legacy("com.example.reinstalled", reinstalledUid, true).frozen(),
                ),
            ),
            rev = 5L,
            uidRev = mapOf(uninstalledUid to 5L, reinstalledUid to 5L),
            profileRev = mapOf(uninstalledUid to 5L, reinstalledUid to 5L),
        )

        val listSnapshot = HookAppListSnapshot.read(
            snapshot = { snapshot },
            identityOf = { uid -> if (uid == reinstalledUid) liveReinstalled else null },
        )

        assertFalse(listSnapshot.isGranted("com.example.gone", uninstalledUid))
        assertFalse(listSnapshot.profile("com.example.gone", uninstalledUid).allowSu)
        assertFalse(listSnapshot.isGranted("com.example.reinstalled", reinstalledUid))
        assertFalse(listSnapshot.profile("com.example.reinstalled", reinstalledUid).allowSu)
        assertTrue(listSnapshot.isStale("com.example.reinstalled", reinstalledUid))
    }

    @Test
    fun `SuperuserTransaction prunes orphaned old UID on reinstall grant and clears profile on revoke`() {
        val dir = temporary.newFolder("su-auth")
        val storeFile = File(dir, "authorizations.bin").toPath()
        val journalFile = File(dir, "journal.json")
        val store = FileSuperuserStorePort(storeFile)
        val tx = SuperuserTransaction(dir, store, journalFile, NoSuperuserMirror, now = { 10_000L })

        val oldUid = 10_410
        val newUid = 10_411
        val oldId = appIdentity(oldUid, "com.example.app", installedAt = 1_000L)
        val newId = appIdentity(newUid, "com.example.app", installedAt = 2_000L)

        assertTrue(tx.saveProfile(oldId, SuProfile.legacy("com.example.app", oldUid, true)).ok)
        assertTrue(oldUid in store.load().grants)
        assertTrue(oldUid in store.load().profiles)

        // Reinstalled under newUid: granting newUid must automatically prune & tombstone orphaned oldUid.
        assertTrue(tx.grant(newId).ok)
        val afterReinstallGrant = store.load()
        assertFalse("orphaned old UID grant must be pruned", oldUid in afterReinstallGrant.grants)
        assertFalse("orphaned old UID profile must be pruned", oldUid in afterReinstallGrant.profiles)
        assertEquals(newId, afterReinstallGrant.grants[newUid])

        // Plain revoke(newUid) must clear both grants[newUid] and any saved profile[newUid].
        assertTrue(tx.saveProfile(newId, SuProfile.legacy("com.example.app", newUid, true)).ok)
        assertTrue(newUid in store.load().profiles)
        assertTrue(tx.revoke(newUid, "com.example.app").ok)
        val afterRevoke = store.load()
        assertNull(afterRevoke.grants[newUid])
        assertNull(afterRevoke.profiles[newUid])
    }
}
