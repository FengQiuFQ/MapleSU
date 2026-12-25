package com.maplesu.core.ui.viewmodel

import dev.maplesu.manager.workmode.WorkMode
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class SuperuserStartupLoaderTest {
    @Test fun resolvedModesLoadTheirActualBackend() = runBlocking {
        for (mode in WorkMode.entries) {
            var loaded: WorkMode? = null
            val loader = SuperuserStartupLoader { mode }
            assertTrue(loader.load { loaded = it })
            assertEquals(mode, loaded)
        }
    }

    @Test fun anUnknownModeImmediatelyReachesTheBackendWithoutInventingAMode() = runBlocking {
        var reads = 0
        val loader = SuperuserStartupLoader { null }
        assertTrue(loader.load { mode -> reads++; assertNull(mode) })
        assertEquals(1, reads)
    }

    @Test fun eachExplicitRequestReadsTheCurrentModeOnce() = runBlocking {
        var mode: WorkMode? = null
        var modeReads = 0
        val received = mutableListOf<WorkMode?>()
        val loader = SuperuserStartupLoader { modeReads++; mode }
        assertTrue(loader.load { received += it })
        mode = WorkMode.KSU
        assertTrue(loader.load { received += it })
        assertEquals(listOf(null, WorkMode.KSU), received)
        assertEquals(2, modeReads)
    }

    @Test fun laterActivationDoesNotReplayAnAlreadyCompletedRequest() = runBlocking {
        var mode: WorkMode? = null
        var calls = 0
        val loader = SuperuserStartupLoader { mode }
        assertTrue(loader.load { calls++ })
        mode = WorkMode.LITE
        assertEquals(1, calls)
    }

    @Test fun cancellingAnUnknownModeReadStopsItsLaterStages() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        var laterStages = 0
        val loader = SuperuserStartupLoader { null }
        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            loader.load {
                entered.complete(Unit)
                awaitCancellation()
                @Suppress("UNREACHABLE_CODE")
                laterStages++
            }
        }
        entered.await()
        job.cancelAndJoin()
        assertTrue(job.isCancelled)
        assertEquals(0, laterStages)
    }

    @Test fun backendFailureIsPreservedForResolvedAndUnknownModes() = runBlocking {
        for (mode in listOf(null, WorkMode.LITE, WorkMode.KSU)) {
            val expected = IllegalStateException("SDK_BACKEND_REJECTED:-19999")
            val failure = runCatching { SuperuserStartupLoader { mode }.load { throw expected } }.exceptionOrNull()
            assertSame(expected, failure)
        }
    }
}
