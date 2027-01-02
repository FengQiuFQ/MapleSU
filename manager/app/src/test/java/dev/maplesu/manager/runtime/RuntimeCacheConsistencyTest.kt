package dev.maplesu.manager.runtime

import dev.maplesu.manager.jailbreak.JailbreakStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class RuntimeCacheConsistencyTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun jailbreakStatusParseCacheIsolatesDerivedAndInvalidatesOnWriteAndDelete() {
        val statusFile = File(temp.root, "status.json")
        val first = JailbreakStatus(
            method = "98260",
            stage = JailbreakStatus.STAGE_DAEMON_READY,
            message = "ready",
            startedAtMillis = 100L,
            updatedAtMillis = 200L,
            bootId = "11111111-2222-3333-4444-555555555555",
            attemptId = "attempt-1",
            ownerPid = 1234,
            rootBackend = "hook",
            revision = 1L,
        )
        assertTrue(JailbreakStatus.writeFile(statusFile, first).isSuccess)

        val readA = JailbreakStatus.readFile(
            file = statusFile,
            currentBootId = "11111111-2222-3333-4444-555555555555",
            ownerAlive = { true },
            carrierLive = { true },
        )
        val readB = JailbreakStatus.readFile(
            file = statusFile,
            currentBootId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            ownerAlive = { false },
            carrierLive = { false },
        )
        assertNotNull(readA)
        assertNotNull(readB)
        assertNotSame(readA, readB)
        assertFalse(readA!!.derived!!.bootChanged)
        assertEquals(true, readA.derived!!.ownerAlive)
        assertTrue(readB!!.derived!!.bootChanged)
        assertEquals(false, readB.derived!!.ownerAlive)

        val second = first.copy(
            stage = JailbreakStatus.STAGE_CANCELLED,
            message = "cancelled",
            revision = 2L,
        )
        assertTrue(JailbreakStatus.writeFile(statusFile, second).isSuccess)
        val readAfterWrite = JailbreakStatus.readFile(
            file = statusFile,
            currentBootId = "11111111-2222-3333-4444-555555555555",
            ownerAlive = { false },
        )
        assertEquals(JailbreakStatus.STAGE_CANCELLED, readAfterWrite?.stage)
        assertEquals(2L, readAfterWrite?.revision)

        assertTrue(statusFile.delete())
        assertNull(JailbreakStatus.readFile(statusFile, "11111111-2222-3333-4444-555555555555"))
    }
}
