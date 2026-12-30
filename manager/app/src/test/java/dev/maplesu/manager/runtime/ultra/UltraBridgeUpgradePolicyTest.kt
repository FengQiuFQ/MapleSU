// SPDX-License-Identifier: GPL-3.0-or-later
package dev.maplesu.manager.runtime.ultra

import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UltraBridgeUpgradePolicyTest {

    @Test
    fun loadedBridgeProbeNeverTouchesSysModuleOrFlagsMissingKobjectAsOutdated() {
        val fakeClient = UltraRuntimeClient { _ ->
            error("root fallback must never probe /sys/module")
        }
        UltraBridgeBuildIdProbe.invalidate()
        assertNull(UltraBridgeBuildIdProbe.readLoadedBuildId(fakeClient))
    }

    @Test
    fun extractsGnuBuildIdFromElfNote() {
        val buildId = ByteArray(20) { (0x10 + it).toByte() }
        val note = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN).apply {
            position(8)
            putInt(4)
            putInt(20)
            putInt(3)
            put("GNU\u0000".toByteArray(Charsets.US_ASCII))
            put(buildId)
        }.array()
        assertEquals(
            "101112131415161718191a1b1c1d1e1f20212223",
            UltraBridgeBuildIdProbe.extractGnuBuildId(note),
        )
        assertNull(UltraBridgeBuildIdProbe.extractGnuBuildId(ByteArray(32)))
    }

    @Test
    fun outdatedLoadedBridgeTriggersUpgradeEvenWhenHelperShaMatches() {
        val sha = "a".repeat(64)
        val upToDate = UltraEnvFacts(
            running = true,
            installedVersion = "5.2.1",
            bundledVersion = "5.2.1",
            identityKnown = true,
            installedHelperSha256 = sha,
            bundledHelperSha256 = sha,
            installedBridgeOutdated = false,
        )
        assertEquals(UltraEnvUpgrade.None, UltraEnvUpgradePolicy.decide(upToDate))

        val bridgeOutdated = upToDate.copy(installedBridgeOutdated = true)
        val decision = UltraEnvUpgradePolicy.decide(bridgeOutdated)
        assertTrue("Expected Available upgrade when bridge.ko is outdated, got $decision",
            decision is UltraEnvUpgrade.Available)
        assertEquals(UltraEnvUpgrade.Available("5.2.1", "5.2.1"), decision)
    }
}
