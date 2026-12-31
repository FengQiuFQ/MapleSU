package dev.maplesu.manager.liteweb.daemon

import dev.maplesu.manager.runtime.authorization.AuthorizationSnapshot
import dev.maplesu.manager.runtime.authorization.MirrorOutcome
import dev.maplesu.manager.runtime.authorization.NoSuperuserMirror
import dev.maplesu.manager.runtime.authorization.SuperuserWire
import dev.maplesu.manager.runtime.ultra.NativeReceipt
import dev.maplesu.manager.runtime.ultra.SuUidProfile
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SuAuthRevokeReceiptTest {
    private fun snapshot(data: String, packages: List<String> = emptyList()) = UltraRuntimeClient.SuAuthSnapshot(
        NativeReceipt(1, UltraRuntimeClient.BACKEND, 1, "su_auth_list", true, "OK", 0, null, JSONObject(data), data),
        packages,
    )

    private fun uidSnapshot(profiles: List<SuUidProfile>, ok: Boolean = true) = UltraRuntimeClient.SuUidProfilesSnapshot(
        NativeReceipt(
            1, UltraRuntimeClient.BACKEND, 1, "get_su_uid_profiles", ok,
            if (ok) "OK" else "ERR_MODULE_TEST_CHANNEL", if (ok) 0 else -19999, null, JSONObject("{}"), "{}",
        ),
        if (ok) profiles else emptyList(),
    )

    @Test
    fun emptyReadbackDoesNotTurnAnUnknownRemoveFailureIntoSuccess() {
        val removed = NativeReceipt.bridgeFailure("remove_su_auth", "ERR_BUSY", "errno=5;effects=unknown", -123)
        val result = SuAuthReadbackPolicy.verifyRemoval("com.example.host", removed, snapshot("{\"packages\":[]}"), "fixture")
        assertFalse(result.toString(), result.ok)
        assertTrue(result.detail.contains("code=-123"))
        assertTrue(result.detail.contains("effects=unknown"))
        assertTrue(result.detail.contains("sdkReceipt=true"))
    }

    @Test
    fun onlyTheExplicitAlreadyAbsentReceiptAndReadableAbsenceAreIdempotent() {
        val removed = NativeReceipt.bridgeFailure("remove_su_auth", "ERR_MODULE_SU_LIST_NOT_FOUND", null, -21001)
        assertTrue(SuAuthReadbackPolicy.verifyRemoval("com.example.host", removed, snapshot("{\"packages\":[]}"), "fixture").ok)
        assertFalse(SuAuthReadbackPolicy.verifyRemoval("com.example.host", removed, snapshot("{}"), "fixture").ok)
        assertFalse(SuAuthReadbackPolicy.verifyRemoval("com.example.host", removed,
            snapshot("{\"packages\":[\"com.example.host\"]}", listOf("com.example.host")), "fixture").ok)
    }

    @Test
    fun authorityRevokeTreatsAlreadyAbsentGrantIdempotentlyWithoutRedundantMutation() {
        var mutations = 0
        val emptySnapshotWire = SuperuserWire.encode(AuthorizationSnapshot(enabled = true, grants = emptyMap(), rev = 7))
        val authority = DaemonBootSuperuserAuthority(
            execute = { op, _ ->
                if (op != "snapshot") mutations++
                "wire=$emptySnapshotWire"
            },
            identityOf = { null },
            uidOfPackage = { 10379 },
            mirror = NoSuperuserMirror,
            liveUidProfiles = { uidSnapshot(listOf(SuUidProfile(10363, true, "dev.maplesu.manager"))) },
        )
        val outcome: MirrorOutcome = authority.setAllowedDetailed("com.auvfun", false)
        assertTrue(outcome.toString(), outcome.ok)
        assertEquals(0, mutations)
        assertTrue(outcome.detail.contains("already_absent"))
    }
}
