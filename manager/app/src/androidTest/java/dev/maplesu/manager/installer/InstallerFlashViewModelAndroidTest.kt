package dev.maplesu.manager.installer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.maplesu.core.ui.util.FlashOutcome
import com.maplesu.core.ui.util.FlashResult
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class InstallerFlashViewModelAndroidTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun completed(model: InstallerFlashViewModel): InstallerFlashViewModel.State = runBlocking {
        withTimeout(5_000) { model.state.first { it.result != null && !it.querying } }
    }

    private fun assertPreparationOnly(state: InstallerFlashViewModel.State) {
        assertTrue(state.canReturnToPreparation)
        assertFalse(state.canRestore)
        assertFalse(state.canQuery)
        assertNull(state.recoveryMessage)
    }

    @Test fun selectedImagePatchFailureKeepsItsErrorWithoutPartitionRecovery() {
        val model = InstallerFlashViewModel()
        val failure = FlashResult(78, "ULTRA_KERNEL_MANAGER_CLAIM_MATERIALIZER_IDENTITY", false,
            FlashOutcome.FAILED)
        model.attach(context, UUID.randomUUID().toString(), false, false, false) { failure }
        val state = completed(model)
        assertEquals(failure, state.result)
        assertPreparationOnly(state)
    }

    @Test fun selectedImageExportExceptionKeepsItsErrorWithoutPartitionRecovery() {
        val model = InstallerFlashViewModel()
        model.attach(context, UUID.randomUUID().toString(), false, false, false) {
            throw IllegalStateException("CANDIDATE_EXPORT_WRITE_FAILED")
        }
        val state = completed(model)
        assertEquals("CANDIDATE_EXPORT_WRITE_FAILED", state.result?.err)
        assertEquals(1, state.result?.code)
        assertPreparationOnly(state)
    }

    @Test fun selectedImageExportDoesNotOfferPartitionActions() {
        val model = InstallerFlashViewModel()
        val path = "/storage/emulated/0/Download/maplesu-patched.img"
        model.attach(context, UUID.randomUUID().toString(), false, false, false) {
            FlashResult(0, "", false, FlashOutcome.SAVED_ONLY, outputPath = path)
        }
        val state = completed(model)
        assertEquals(path, state.result?.outputPath)
        assertEquals(FlashOutcome.SAVED_ONLY, state.result?.outcome)
        assertFalse(state.result?.showReboot ?: true)
        assertPreparationOnly(state)
    }

    @Test fun directFailureBeforePrepareKeepsItsErrorWithoutQueryingAnUnsubmittedTask() {
        val model = InstallerFlashViewModel()
        model.attach(context, UUID.randomUUID().toString(), false, false, true) {
            FlashResult(13, "INSTALLER_ROOT_REQUIRED", false, FlashOutcome.RECOVERY_REQUIRED,
                installationSubmitted = false)
        }
        val state = completed(model)
        assertEquals(13, state.result?.code)
        assertEquals("INSTALLER_ROOT_REQUIRED", state.result?.err)
        assertEquals(FlashOutcome.FAILED, state.result?.outcome)
        assertPreparationOnly(state)
    }

    @Test fun selectedImageCancellationReturnsToPreparationWithoutPartitionRecovery() {
        val model = InstallerFlashViewModel()
        model.attach(context, UUID.randomUUID().toString(), false, false, false) {
            throw CancellationException("cancel selected image")
        }
        val state = completed(model)
        assertEquals(FlashOutcome.FAILED, state.result?.outcome)
        assertPreparationOnly(state)
    }

    @Test fun reattachingSelectedImageDoesNotRunThePatchTwice() {
        val model = InstallerFlashViewModel()
        val taskId = UUID.randomUUID().toString()
        val calls = AtomicInteger()
        val execute: suspend ((String) -> Unit) -> FlashResult = {
            calls.incrementAndGet()
            FlashResult(78, "ULTRA_KERNEL_PATCH_FAILED", false, FlashOutcome.FAILED)
        }
        model.attach(context, taskId, false, false, false, execute)
        completed(model)
        model.attach(context, taskId, false, false, false, execute)
        assertEquals(1, calls.get())
    }
}
