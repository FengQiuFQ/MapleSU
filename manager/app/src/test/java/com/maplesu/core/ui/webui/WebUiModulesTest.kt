package com.maplesu.core.ui.webui

import com.maplesu.core.data.model.Module
import com.maplesu.core.data.model.ModuleUpdateInfo
import com.maplesu.core.data.repository.ModuleRepository
import dev.maplesu.manager.modules.ModuleBackendPorts
import dev.maplesu.manager.workmode.ActivationSource
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.TestFixtures
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.detect.ModeState
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class WebUiModulesTest {
    @Before fun before() {
        ModeRuntime.resetForTest()
        ModuleBackendPorts.resetForTest()
        ModeRuntime.installBootIdProviderForTest { "webui-boot" }
    }

    @After fun after() {
        ModeRuntime.resetForTest()
        ModuleBackendPorts.resetForTest()
    }

    private fun activate(mode: WorkMode) {
        ModeRuntime.recordDetection(TestFixtures.detection(
            if (mode == WorkMode.KSU) ModeState.MODE_B_ACTIVE else ModeState.MODE_A_ACTIVE))
        assertTrue(ModeRuntime.activate(mode, "webui-boot", ActivationSource.BOOT_DETECTION))
    }

    private class Repository(
        private val read: suspend () -> Result<List<Module>> = { Result.success(emptyList()) },
    ) : ModuleRepository {
        var reads = 0
        override suspend fun getModules(): Result<List<Module>> {
            reads++
            return read()
        }
        override suspend fun checkUpdate(module: Module) = Result.success(ModuleUpdateInfo.Empty)
    }

    @Test fun unknownModeReadsModulesImmediatelyWithoutWaitingForActivation() = runBlocking {
        val repository = Repository()
        assertTrue(withTimeout(1_000) { loadWebUiModules(repository) }.isSuccess)
        assertEquals(1, repository.reads)
        assertNull(ModeRuntime.active)
    }

    @Test fun knownUltraModeReadsImmediatelyWithoutWaitingForNormal() = runBlocking {
        activate(WorkMode.LITE)
        val repository = Repository()
        assertTrue(loadWebUiModules(repository).isSuccess)
        assertEquals(1, repository.reads)
    }

    @Test fun failedNormalWiringStillCallsTheRepositoryAndPreservesItsRealFailure() = runBlocking {
        activate(WorkMode.KSU)
        ModuleBackendPorts.markWiringFailed("TEST_WIRING_FAILED")
        val expected = IllegalStateException("SDK_REJECTED:-19999")
        val repository = Repository { Result.failure(expected) }
        val result = withTimeout(1_000) { loadWebUiModules(repository) }
        assertSame(expected, result.exceptionOrNull())
        assertEquals(1, repository.reads)
    }

    @Test fun closingTheWebUiCancelsTheActualRepositoryReadAndRunsItsCleanup() = runBlocking {
        var cleaned = false
        val repository = Repository {
            try { awaitCancellation() } finally { cleaned = true }
        }
        val pending = async(start = CoroutineStart.UNDISPATCHED) { loadWebUiModules(repository) }
        assertEquals(1, repository.reads)
        pending.cancelAndJoin()
        assertTrue(pending.isCancelled)
        assertTrue(cleaned)
        assertNull(ModeRuntime.active)
    }
}
