package dev.maplesu.manager.workmode.storage

import dev.maplesu.manager.workmode.WorkMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ModeSwitchDataPathsTest {
    @Test
    fun normalizesSuClientPublishedSubdirectoryToPrivateRootAndDeduplicates() {
        val paths = ModeSwitchDataPaths.fromLocal(
            ultraDirectory = "/data/AbCdEf0123456789",
            previousPublication = "/data/AbCdEf0123456789/su-client",
            runtimeDirectory = "/data/1122334455667788/",
        )
        val litePaths = paths.entries(WorkMode.LITE).map { it.livePath }
        assertEquals(listOf("/data/AbCdEf0123456789", "/data/1122334455667788"), litePaths)
        assertEquals(emptyList<String>(), paths.entries(WorkMode.KSU).map { it.livePath })
    }

    @Test
    fun invalidPublishedPathLogsRedactedShapeWithoutExposingPrivateDirectoryName() {
        val error = runCatching {
            ModeSwitchDataPaths.fromLocal(previousPublication = "/data/AbCdEf0123456789/unexpected-subdir")
        }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
        val message = error?.message.orEmpty()
        assertTrue(message, message.startsWith("MOVE_PUBLISHED_PATH_INVALID:"))
        assertTrue(message, message.contains("/data/<private>/unexpected-subdir"))
        assertFalse(message, message.contains("AbCdEf0123456789"))
    }
}
