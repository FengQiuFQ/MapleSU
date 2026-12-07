package dev.maplesu.manager.runtime

import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.superuser.W19RootScriptTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths

/**
 * KSU 对齐回归：固定 KernelSU 基线没有投递前备份，投递也不覆盖真实外来文件。
 *
 * <p>Device lesson (boot with APK built from the first attempt): a root-free
 * app-process probe cannot classify the target — the path lives in another app's
 * `/data/app/.../lib/arm64`, where a stat may be denied, and a dangling symlink is
 * indistinguishable from a missing file. The classification therefore has to happen
 * in the delivery root script; these tests pin its matrix and the script guard.
 */
class SuDeliveryKsuAlignmentTest {

    private class FakeExecutor(
        override val backend: RootBackend,
        var available: Boolean = true,
        var result: RootExecResult? = null,
    ) : RootExecutor {
        var calls = 0
        override fun available(): Boolean = available
        override fun run(script: String): RootExecResult {
            calls++
            return result ?: RootExecResult(backend, 0, "out:$script")
        }
    }

    @After
    fun tearDown() {
        RootExec.resetForTest()
    }

    // --- classification matrix (what the root script enforces) ---------------

    @Test
    fun theClassificationMatrixKeepsSymlinksReplaceableAndForeignEntriesRefused() {
        // exists = [ -e path ] (follows links), symlink = [ -L path ]
        assertEquals(DeliveryTargetKind.ABSENT, deliveryTargetKind(exists = false, symlink = false))
        assertEquals(DeliveryTargetKind.SYMLINK, deliveryTargetKind(exists = false, symlink = true)) // dangling
        assertEquals(DeliveryTargetKind.SYMLINK, deliveryTargetKind(exists = true, symlink = true)) // resolving
        assertEquals(DeliveryTargetKind.FOREIGN, deliveryTargetKind(exists = true, symlink = false)) // real file
    }

    @Test
    fun realFileSystemStatesMapToTheSameClassification() {
        val root = Files.createTempDirectory("su-delivery-kind-").toFile()
        try {
            val missing = File(root, "su").toPath()
            assertEquals(
                DeliveryTargetKind.ABSENT,
                deliveryTargetKind(Files.exists(missing), Files.isSymbolicLink(missing)),
            )

            val regular = File(root, "regular-su").apply { writeText("foreign") }.toPath()
            assertEquals(
                DeliveryTargetKind.FOREIGN,
                deliveryTargetKind(Files.exists(regular), Files.isSymbolicLink(regular)),
            )

            val directory = File(root, "su-dir").apply { mkdirs() }.toPath()
            assertEquals(
                DeliveryTargetKind.FOREIGN,
                deliveryTargetKind(Files.exists(directory), Files.isSymbolicLink(directory)),
            )

            val dangling = File(root, "dangling-su").toPath()
            val resolving = File(root, "resolving-su").toPath()
            val oldClient = File(root, "old-client").apply { writeText("old") }
            val createdDangling = runCatching { Files.createSymbolicLink(dangling, Paths.get(root.absolutePath, "gone")) }.isSuccess
            val createdResolving = runCatching { Files.createSymbolicLink(resolving, oldClient.toPath()) }.isSuccess
            assumeTrue("host cannot create symlinks without privileges", createdDangling && createdResolving)
            // Device reproduction: the target is a dangling symlink to the previous
            // Manager install; -e says false, -L says true.
            assertEquals(
                DeliveryTargetKind.SYMLINK,
                deliveryTargetKind(Files.exists(dangling), Files.isSymbolicLink(dangling)),
            )
            assertEquals(
                DeliveryTargetKind.SYMLINK,
                deliveryTargetKind(Files.exists(resolving), Files.isSymbolicLink(resolving)),
            )
        } finally {
            root.deleteRecursively()
        }
    }

    // --- the root delivery script -------------------------------------------

    @Test
    fun theDeliveryScriptRefusesARealForeignEntryAndAllowsSymlinkReplacement() {
        val root = Files.createTempDirectory("su-delivery-script-").toFile()
        try {
            val source = File(root, "libmaplesu_su.so").apply { writeText("client") }
            val directory = File(root, "lib/arm64")
            val target = File(directory, "su").absolutePath
            val script = SuDelivery.deliveryScript(
                source = source,
                directory = directory,
                target = target,
                pending = "$target.maplesu-new",
                uid = 10_678,
            )
            // One guard for both the initial state and a late appearance; a symlink is
            // replaceable, a non-symlink entry is refused without a backup.
            assertTrue(script.contains("stage=target-present"))
            assertTrue(script.contains("if [ -e '$target' ] && [ ! -L '$target' ]"))
            assertTrue(script.contains("exit 9"))
            assertFalse(script.contains("stage=target-appeared"))
            // The real publication still follows the guard.
            assertTrue(script.contains("stage=staging-link"))
            assertTrue(script.contains("stage=publish-link"))
            assertTrue(script.contains("/system/bin/mv -f"))
            assertTrue(script.contains("DELIVERED:"))
            // No backup/restore work in the delivery path.
            assertFalse(script.contains("ORIGINAL:"))
            assertFalse(script.contains("cp -f"))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun theDeliveryPathNeverRunsAPreDeliveryBackupOrGatesOnAnAppProcessProbe() {
        val root = repoRoot()
        val source = File(root, "manager/src/main/java/dev/maplesu/manager/runtime/SuDelivery.kt")
        assertTrue("missing ${source.path}", source.isFile)
        val text = source.readText(Charsets.UTF_8)
        // No pre-delivery backup call and no app-process target-state probe.
        assertFalse(text.contains("recorder.beforeDelivery("))
        assertFalse(text.contains("prepareImplantRecord"))
        assertFalse(text.contains("deliveryTargetState"))
        assertFalse(text.contains("Files.readAttributes"))
        // The W19 booking runs after the confirmed receipt and is non-gating.
        assertTrue(text.contains("recordConfirmedDelivery"))
        assertTrue(
            "the booking must be attempted only after the DELIVERED receipt",
            text.indexOf("recordDeliveredImplant(") > text.indexOf("startsWith(\"DELIVERED:\")"),
        )
        // The safety decision lives in the root script.
        assertTrue(text.contains("stage=target-present"))
    }

    private fun repoRoot(): File = sequenceOf(File("."), File(".."), File("../.."))
        .map { it.absoluteFile.normalize() }
        .firstOrNull { File(it, "manager/src/main/java").isDirectory }
        ?: error("cannot locate the repository root from " + File(".").absolutePath)

    // --- W19 backup/revert transport (still used by wiring + reverter) ------

    @Test
    fun theArmedHookGateIsTheW19BackupTransport() {
        val hook = FakeExecutor(RootBackend.HOOK, result = RootExecResult(RootBackend.HOOK, 0, "hook-out"))
        val ultra = FakeExecutor(RootBackend.ULTRA_ENV)
        RootExec.installForTest(RootExecutionRouter(ultra, modeProvider = { WorkMode.LITE }, hook = hook))
        val result = W19RootScriptTransport.runWith(null, hookArmed = true, "backup-script")
        assertEquals(RootBackend.HOOK, result.backend)
        assertEquals(0, result.code)
        assertEquals(1, hook.calls)
        assertEquals(0, ultra.calls)
    }

    @Test
    fun withoutAnArmedHookTheExistingModeAwareRouteIsKept() {
        val ultra = FakeExecutor(RootBackend.ULTRA_ENV, result = RootExecResult(RootBackend.ULTRA_ENV, 0, "ultra-out"))
        RootExec.installForTest(RootExecutionRouter(ultra, modeProvider = { WorkMode.LITE }, hook = null))
        val result = W19RootScriptTransport.runWith(null, hookArmed = false, "backup-script")
        assertEquals(RootBackend.ULTRA_ENV, result.backend)
        assertEquals(0, result.code)
        assertEquals(1, ultra.calls)
    }

    @Test
    fun aHookBackupFailureIsNotReplayedOnAnotherBackend() {
        val hook = FakeExecutor(RootBackend.HOOK, result = RootExecResult(RootBackend.HOOK, 13, "", "HOOK_FAILED"))
        val ultra = FakeExecutor(RootBackend.ULTRA_ENV)
        RootExec.installForTest(RootExecutionRouter(ultra, modeProvider = { WorkMode.LITE }, hook = hook))
        val result = W19RootScriptTransport.runWith(null, hookArmed = true, "backup-script")
        assertEquals(13, result.code)
        assertEquals(1, hook.calls)
        assertEquals(0, ultra.calls)
    }
}
