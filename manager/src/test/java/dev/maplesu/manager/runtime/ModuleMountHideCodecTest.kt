package dev.maplesu.manager.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Host tests for the module-mount hide wire contract and publisher.
 *
 * <p>The codec is pure data: these tests pin the exact bytes the device path
 * sends and the cross-language ABI identity with `boot_sdk_abi.h`. The publisher
 * decision matrix is driven through its injected transport seam, so no Android
 * runtime, kernel or root shell participates.
 */
class ModuleMountHideCodecTest {

    private val header = File("../jailbreak-providers/root-loader/boot_sdk_abi.h").readText()

    private fun macro(name: String): Int {
        val match = Regex("#define\\s+$name\\s+(\\d+)u").find(header)
        assertNotNull("ABI header carries $name", match)
        return match!!.groupValues[1].toInt()
    }

    @Test
    fun abiConstantsMatchTheKernelHeader() {
        assertEquals(ModuleMountHideCodec.RECORD_VERSION,
            macro("MSU_BOOT_SDK_UMOUNT_VERSION"))
        assertEquals(ModuleMountHideCodec.ACTION_RESET,
            macro("MSU_BOOT_SDK_UMOUNT_ACTION_RESET"))
        assertEquals(ModuleMountHideCodec.ACTION_ADD,
            macro("MSU_BOOT_SDK_UMOUNT_ACTION_ADD"))
        assertEquals(ModuleMountHideCodec.ACTION_COMMIT,
            macro("MSU_BOOT_SDK_UMOUNT_ACTION_COMMIT"))
        assertEquals(ModuleMountHideCodec.MAX_ENTRIES,
            macro("MSU_BOOT_SDK_UMOUNT_MAX_ENTRIES"))
        assertEquals(ModuleMountHideCodec.MAX_BATCH, macro("MSU_BOOT_SDK_UMOUNT_MAX_BATCH"))
        assertEquals(ModuleMountHideCodec.PATH_BYTES, macro("MSU_BOOT_SDK_UMOUNT_PATH_BYTES"))
        assertEquals(4, ModuleMountHideCodec.COMMAND_MODULE_UMOUNT)
        assertTrue("the command enum adds MODULE_UMOUNT after SU_COMPAT",
            header.contains("MSU_BOOT_SDK_SU_COMPAT, MSU_BOOT_SDK_MODULE_UMOUNT"))
        assertTrue("the capability bit is the ABI's 16",
            Regex("#define\\s+MSU_BOOT_SDK_CAP_MODULE_UMOUNT\\s+16u").containsMatchIn(header))
    }

    @Test
    fun recordAndRequestSizes() {
        assertEquals(88, ModuleMountHideCodec.REQUEST_BYTES)
        assertEquals(260, ModuleMountHideCodec.ENTRY_BYTES)
        assertEquals(16 + 8 * 260, ModuleMountHideCodec.RECORD_BYTES)
        assertEquals(88 + 2096, ModuleMountHideCodec.RECORD_OFFSET + ModuleMountHideCodec.RECORD_BYTES)
    }

    @Test
    fun pathValidationMatchesTheKernelRule() {
        for (path in listOf(
            "/system/etc",
            "/vendor",
            "/data/adb/maplesu/module-mounts/views/merged-TNJn2c",
            "/system_ext/priv-app",
        )) assertTrue("$path is accepted", ModuleMountHideCodec.validPath(path))
        for (path in listOf(
            "",
            "system/etc",
            "/",
            "/abc",             // < 5 bytes is the kernel's floor
            "/system//etc",     // empty component
            "/system/./etc",    // dot component
            "/system/../etc",   // parent component
            "/system/etc\n",    // control byte
        )) assertFalse("$path is refused", ModuleMountHideCodec.validPath(path))
        assertFalse("256 bytes is the refused bound",
            ModuleMountHideCodec.validPath("/" + "a".repeat(255)))
        assertTrue("255 bytes is the accepted bound",
            ModuleMountHideCodec.validPath("/" + "a".repeat(254)))
    }

    @Test
    fun projectionReceiptIsCompleteOrRefused() {
        assertNotNull(ModuleMountHideCodec.parseProjection(emptyList()))
        assertEquals(0, ModuleMountHideCodec.parseProjection(emptyList())!!.count)
        val parsed = ModuleMountHideCodec.parseProjection(listOf(
            "MAPLESU_MOUNT_RESULT:reqable-magisk:0",
            "MAPLESU_MOUNT_HIDE:/system/etc",
            "unrelated line",
            "MAPLESU_MOUNT_HIDE:/vendor",
            "MAPLESU_MOUNT_HIDE:/system/etc", // duplicate collapses
        ))
        assertEquals(3, parsed!!.lines)
        assertEquals(listOf("/system/etc", "/vendor"), parsed.paths)
        assertNull("a malformed path refuses the whole receipt",
            ModuleMountHideCodec.parseProjection(listOf(
                "MAPLESU_MOUNT_HIDE:/system/etc",
                "MAPLESU_MOUNT_HIDE:relative",
            )))
        val overflow = (0 until 65).map { "MAPLESU_MOUNT_HIDE:/system/p$it" }
        assertNull("more than 64 entries refuses the receipt",
            ModuleMountHideCodec.parseProjection(overflow))
    }

    @Test
    fun replacementSequenceIsResetAddsThenCommit() {
        val empty = ModuleMountHideCodec.replace(emptyList())!!
        assertEquals(2, empty.size)
        assertEquals(ModuleMountHideCodec.ACTION_RESET, ModuleMountHideCodec.decode(empty[0]).action)
        assertEquals(ModuleMountHideCodec.ACTION_COMMIT, ModuleMountHideCodec.decode(empty[1]).action)

        val eight = (0 until 8).map { "/system/p$it" }
        val oneBatch = ModuleMountHideCodec.replace(eight)!!
        assertEquals(3, oneBatch.size)
        assertEquals(8, ModuleMountHideCodec.decode(oneBatch[1]).count)

        val nine = (0 until 9).map { "/system/p$it" }
        val twoBatches = ModuleMountHideCodec.replace(nine)!!
        assertEquals(4, twoBatches.size)
        assertEquals(8, ModuleMountHideCodec.decode(twoBatches[1]).count)
        assertEquals(1, ModuleMountHideCodec.decode(twoBatches[2]).count)

        val full = (0 until 64).map { "/system/p$it" }
        assertEquals(10, ModuleMountHideCodec.replace(full)!!.size)
        assertNull("65 entries cannot be represented",
            ModuleMountHideCodec.replace((0 until 65).map { "/system/p$it" }))
        assertNull("duplicates are refused",
            ModuleMountHideCodec.replace(listOf("/system/etc", "/system/etc")))
        assertNull("invalid path is refused",
            ModuleMountHideCodec.replace(listOf("relative")))
    }

    @Test
    fun requestRoundTrip() {
        val paths = listOf("/system/etc", "/data/adb/maplesu/module-mounts/views/merged-TNJn2c")
        val request = ModuleMountHideCodec.request(ModuleMountHideCodec.ACTION_ADD, paths)
        assertEquals(ModuleMountHideCodec.REQUEST_BYTES + ModuleMountHideCodec.RECORD_BYTES,
            request.size)
        val decoded = ModuleMountHideCodec.decode(request)
        assertEquals(1, decoded.version)
        assertEquals(4, decoded.command)
        assertEquals(ModuleMountHideCodec.RECORD_VERSION, decoded.recordVersion)
        assertEquals(ModuleMountHideCodec.ACTION_ADD, decoded.action)
        assertEquals(paths, decoded.entries)
    }
}

/**
 * Publisher decision matrix over the injected transport seam: every kernel
 * answer keeps its own meaning and nothing is turned into success.
 */
class ModuleMountHidePublisherTest {

    private val list = listOf("/system/etc", "/vendor")

    @Test
    fun publishedIsTheKernelsZeroForEveryRequest() {
        val seen = ArrayList<Int>()
        val result = ModuleMountHide.publish(list) { request ->
            seen += ModuleMountHideCodec.decode(request).action
            0
        }
        assertEquals(ModuleMountHide.Result.Published(2), result)
        assertEquals(listOf(1, 2, 3), seen) // RESET, ADD, COMMIT
        assertEquals(2, ModuleMountHideCodec.decode(
            ModuleMountHideCodec.request(ModuleMountHideCodec.ACTION_ADD, list)).entries.size)
    }

    @Test
    fun unsupportedKeepsItsOwnCode() {
        assertEquals(ModuleMountHide.Result.Unsupported(-22),
            ModuleMountHide.publish(list) { -22 })
    }

    @Test
    fun missingTokenIsNotAFailureToPublish() {
        assertEquals(ModuleMountHide.Result.NoToken,
            ModuleMountHide.publish(list) { L3ControlChannel.NO_TOKEN })
    }

    @Test
    fun refusalStopsTheSequenceAndKeepsTheCode() {
        val seen = ArrayList<Int>()
        val result = ModuleMountHide.publish(list) { request ->
            seen += ModuleMountHideCodec.decode(request).action
            if (seen.size == 2) -13 else 0
        }
        assertEquals(ModuleMountHide.Result.Failed(-13), result)
        assertEquals(listOf(1, 2), seen)
    }

    @Test
    fun invalidReceiptNeverReachesTheTransport() {
        var calls = 0
        val result = ModuleMountHide.publish(listOf("relative")) { calls++; 0 }
        assertTrue(result is ModuleMountHide.Result.Invalid)
        assertEquals(0, calls)
    }

    @Test
    fun stateChangedSemantics() {
        assertTrue(ModuleMountHide.stateChangedResult(ModuleMountHide.Result.Published(1)))
        assertTrue(ModuleMountHide.stateChangedResult(ModuleMountHide.Result.Unsupported(-22)))
        assertFalse(ModuleMountHide.stateChangedResult(ModuleMountHide.Result.Failed(-13)))
        assertFalse(ModuleMountHide.stateChangedResult(ModuleMountHide.Result.NoToken))
        assertFalse(ModuleMountHide.stateChangedResult(ModuleMountHide.Result.Invalid("x")))
    }

    @Test
    fun receiptTextCarriesNoPaths() {
        val text = ModuleMountHide.describe(ModuleMountHide.Result.Published(3)) +
            ModuleMountHide.describe(ModuleMountHide.Result.Failed(-5))
        assertFalse(text.contains("/system"))
        assertFalse(text.contains("/data"))
    }
}

/**
 * Source-level contracts the device path depends on. These read the committed
 * files exactly like the existing lifecycle regression tests do, so a refactor
 * that drops the real mount/hide path fails here instead of silently shipping a
 * button that only flips a marker.
 */
class ModuleMountHideSourceTest {

    private fun source(path: String) = File(path).readText()

    private val backend = source("src/main/java/dev/maplesu/manager/modules/LiteScriptModuleBackend.kt")
    private val toggle = source("src/main/java/com/maplesu/core/ui/util/KsuCli.kt")
    private val hide = source("src/main/java/dev/maplesu/manager/runtime/ModuleMountHide.kt")
    private val kernel = File("../jailbreak-providers/root-loader/module/maplesu_boot_sdk.c").readText()
    private val mountScript = File("src/main/assets/maplesu/modules/mount.sh").readText()

    @Test
    fun moduleToggleRebuildsTheProjectionAndReportsItsReceipt() {
        val setEnabled = backend.substringAfter("fun setEnabled(")
            .substringBefore("fun markRemove(")
        assertTrue(setEnabled.contains("reprojectModuleMounts(boot"))
        assertTrue("the returned result is the real projection result",
            setEnabled.contains("mountsOk && stealthOk"))
        assertTrue(backend.contains("private fun reprojectModuleMounts("))
        assertTrue("the removed module's projection is unwound in the same boot",
            backend.substringAfter("private fun removeInstalled(").contains("reprojectModuleMounts("))
        assertTrue(backend.contains("ModuleMountHideCodec.parseProjection(result.out)"))
    }

    @Test
    fun sdkModuleToggleFallsBackToTheScriptPath() {
        assertTrue(toggle.contains("MODULE_TOGGLE_FALLBACK"))
        assertTrue(toggle.contains("MODULE_UNINSTALL_FALLBACK"))
        assertTrue(toggle.contains("LiteScriptModuleBackend.get(ksuApp).setEnabled(id32, enable)"))
    }

    @Test
    fun publisherKeepsTheKernelAnswerAndHasNoSdkHealthGate() {
        assertFalse("no SDK environment probe may gate the publication",
            hide.contains("UltraEnvironmentProbe"))
        assertFalse(hide.contains("isRunning"))
        assertTrue(hide.contains("L3ControlChannel.apply(context, request)"))
        assertTrue(hide.contains("UNSUPPORTED_CODE = -22"))
    }

    @Test
    fun kernelCarriesTheSetresuidHookAndItsCapability() {
        assertTrue(kernel.contains("MSU_MODULE_UMOUNT_BLOCK_START"))
        assertTrue(kernel.contains("MSU_MODULE_UMOUNT_BLOCK_END"))
        assertTrue(kernel.contains("\"__arm64_sys_setresuid\""))
        assertTrue(kernel.contains("MSU_BOOT_SDK_CAP_MODULE_UMOUNT"))
        assertTrue(kernel.contains("msu_module_umount_after_setresuid"))
        assertTrue("the worker is only entered after a successful syscall",
            kernel.contains("if (result == 0) msu_module_umount_after_setresuid();"))
        assertTrue("the initial namespace is never unmounted",
            kernel.contains("return mnt_ns != msu_umount_ops.init_mnt_ns;"))
        assertTrue("MNT_DETACH is the only unmount flag",
            kernel.contains("#define MSU_UMOUNT_MNT_DETACH 2"))
    }

    @Test
    fun kprobePreHandlerDoesNoSleepableWork() {
        val definition = "int msu_boot_sdk_pre(struct kprobe *p, struct pt_regs *regs)\n{"
        assertTrue(kernel.contains(definition))
        val pre = kernel.substringAfter(definition)
            .substringBefore("#ifdef MAPLESU_L3_LEGACY_PROVIDER")
        for (forbidden in listOf("kern_path(", "path_umount(", "copy_in(", "copy_out(",
            "prepare_kernel_cred", "override_creds")) {
            assertFalse("pre-handler must not call $forbidden", pre.contains(forbidden))
        }
        assertTrue("the pre-handler only redirects the PC",
            pre.contains("frame[MSU_BS_REGS_PC / sizeof(uptr)]"))
    }

    @Test
    fun mountScriptOwnsTheHideReceiptAndThePropertyCleanup() {
        assertTrue(mountScript.contains("MAPLESU_MOUNT_HIDE:"))
        assertTrue(mountScript.contains("record_umount"))
        assertTrue(mountScript.contains("hide_list_max=64"))
        assertTrue(mountScript.contains("cleanup_mount_props"))
        assertTrue("init's dev.mnt properties for the projection must be deleted",
            mountScript.contains("dev\\.mnt\\.") && mountScript.contains("maplesu"))
        assertTrue("only the exact projection prefix is deleted",
            mountScript.contains("dev\\.mnt\\.(blk|dev|rootdisk)\\.data\\.adb\\.maplesu\\.module-mounts"))
        assertTrue("resetprop delete is the Magisk-compatible primitive",
            mountScript.contains("-d \"\$name\""))
        assertTrue("the hide receipt is only emitted for a fully successful run",
            mountScript.contains("if [ \"\$overall\" -eq 0 ]"))
    }
}
