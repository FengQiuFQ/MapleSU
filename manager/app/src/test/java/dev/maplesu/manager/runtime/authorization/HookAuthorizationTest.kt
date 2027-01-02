package dev.maplesu.manager.runtime.authorization

import dev.maplesu.manager.runtime.HookSuCompat
import dev.maplesu.manager.runtime.HookSuCompatCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class HookAuthorizationTest {
    private val uid = 10_042
    private fun member(name: String) = ApplicationIdentity.Installation(
        name, setOf("a".repeat(64)), 100, 100, "/data/app/$name/base.apk",
    )
    private val app = ApplicationIdentity(uid, listOf(member("example.app")))
    private val granted = AuthorizationSnapshot(true, mapOf(uid to app), rev = 1, uidRev = mapOf(uid to 1L))

    @Test
    fun activeGrantedUidsExcludesTombstonedDisabledAndSwitchPendingSnapshots() {
        assertEquals(listOf(uid), HookSuCompat.activeGrantedUids(granted))
        val revoked = granted.copy(rev = 2, tombs = listOf(SuperuserTomb(uid, app.packageName, 2, 10)))
        assertEquals(emptyList<Int>(), HookSuCompat.activeGrantedUids(revoked))
        assertEquals(emptyList<Int>(), HookSuCompat.activeGrantedUids(granted.copy(enabled = false)))
        assertEquals(emptyList<Int>(), HookSuCompat.activeGrantedUids(granted.copy(switchPending = true)))
    }

    @Test
    fun replaceKernelListAppliesResetAndCommitAndSurfacesKernelErrors() {
        val actions = mutableListOf<Int>()
        assertNull(HookSuCompat.replaceKernelList(emptyList()) { bytes ->
            actions += HookSuCompatCodec.decode(bytes).action
            0
        })
        assertEquals(listOf(HookSuCompatCodec.ACTION_RESET, HookSuCompatCodec.ACTION_COMMIT), actions)

        val err = HookSuCompat.replaceKernelList(emptyList()) { bytes ->
            if (HookSuCompatCodec.decode(bytes).action == HookSuCompatCodec.ACTION_COMMIT) -5 else 0
        }
        assertEquals("HOOK_SU_COMPAT_SYNC_FAILED:-5", err)
    }
}
