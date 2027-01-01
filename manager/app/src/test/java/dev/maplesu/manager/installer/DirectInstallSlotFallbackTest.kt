package dev.maplesu.manager.installer

import dev.maplesu.image.BootImageInspector
import dev.maplesu.image.BootImageRebuilder
import dev.maplesu.manager.ultrakernel.UltraKernelMemoryAssets
import dev.maplesu.manager.ultrakernel.UltraKernelSpec
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CancellationException
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class DirectInstallSlotFallbackTest {
    @get:Rule val temporary = TemporaryFolder()

    private fun image(marker: Boolean, partition: String = "boot", ramdisk: ByteArray = byteArrayOf()): File {
        val bytes = ByteArray(16_384)
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).apply {
            put("ANDROID!".toByteArray()); putInt(8, if (partition == "boot") 8192 else 0)
            putInt(12, ramdisk.size); putInt(20, 1584); putInt(40, 4)
        }
        val offset = if (partition == "boot") {
            "ARMd".toByteArray().copyInto(bytes, 4096 + 56)
            "Linux version 6.6.89-android15-fixture".toByteArray().copyInto(bytes, 4096 + 128)
            12_288
        } else 4096
        ramdisk.copyInto(bytes, offset)
        if (marker) "MSURREG\u0000".toByteArray().copyInto(bytes,
            if (ramdisk.isEmpty()) offset else ((offset + ramdisk.size + 4095) / 4096) * 4096)
        return File(temporary.newFolder(), partition + ".img").apply { writeBytes(bytes) }
    }

    private fun snapshot(current: File, partition: String = "boot", slot: String = "_a") =
        InstallerSnapshot("6.6.89-android15-fixture", "firmware", slot, "Enforcing", mapOf(
            partition to BootPartitionSnapshot(partition, "", "", current.length(), UltraKernelSpec.sha256(current))))

    private fun select(current: File, other: File?, partition: String = "boot", slot: String = "_a") =
        StockOriginalResolver(null, null, alternate = {
            other?.let { AlternateSlotImages(if (slot == "_a") "_b" else "_a", mapOf(partition to it)) }
        }).resolveForInstall(snapshot(current, partition, slot), mapOf(partition to current), temporary.newFolder(), partition)

    private fun cpio(vararg names: String): ByteArray {
        val output = java.io.ByteArrayOutputStream()
        for (name in names.toList() + "TRAILER!!!") {
            val path = (name + "\u0000").toByteArray()
            val fields = intArrayOf(0, 0x81ed, 0, 0, 1, 0, 0, 0, 0, 0, 0, path.size, 0)
            output.write(("070701" + fields.joinToString("") { "%08x".format(it) }).toByteArray())
            output.write(path)
            while (output.size() % 4 != 0) output.write(0)
        }
        return output.toByteArray()
    }

    @Test fun sdkRamdiskMarkersInBothSlotsAlsoFallBackToCurrent() {
        val ramdisk = cpio(".maplesu_ultra/bridge.ko", ".maplesu_ultra/deployment")
        val current = image(false, "init_boot", ramdisk)
        val other = image(false, "init_boot", ramdisk)
        val result = select(current, other, "init_boot")
        assertEquals("_a", result.sourceSlot)
        assertArrayEquals(current.readBytes(), result.originals.getValue("init_boot").readBytes())
    }

    @Test fun normalKsuMarkersAndSimilarNamesDoNotCountAsSdkMarkers() {
        val current = image(false, ramdisk = cpio("init.real", "kernelsu.ko", "maplesu_id",
            "stock_image.sha1", ".maplesu_ultra_fixture/bridge.ko"))
        val result = StockOriginalResolver(null, null, alternate = { error("ordinary KSU is not an SDK marker") })
            .resolveForInstall(snapshot(current), mapOf("boot" to current), temporary.newFolder(), "boot")
        assertEquals("_a", result.sourceSlot)
        assertArrayEquals(current.readBytes(), result.originals.getValue("boot").readBytes())
    }

    @Test fun aMarkerStringInsideTheKernelIsNotAnOwnedRecoveryRegion() {
        val current = image(false)
        java.io.RandomAccessFile(current, "rw").use {
            it.seek(4096 + 2048); it.write("MSURREG\u0000".toByteArray())
        }
        val result = StockOriginalResolver(null, null, alternate = { error("marker string is not a recovery region") })
            .resolveForInstall(snapshot(current), mapOf("boot" to current), temporary.newFolder(), "boot")
        assertArrayEquals(current.readBytes(), result.originals.getValue("boot").readBytes())
    }

    @Test fun anUnusableAlternateDoesNotPreventTheCurrentSlotFallback() {
        val current = image(true)
        val other = image(false).apply { writeBytes(ByteArray(4096)) }
        val result = select(current, other)
        assertEquals("_a", result.sourceSlot)
        assertArrayEquals(current.readBytes(), result.originals.getValue("boot").readBytes())
    }

    @Test fun bothMarkedBootSlotsSelectTheExactCurrentBytes() {
        val current = image(true); val other = image(true)
        val before = UltraKernelSpec.sha256(current)
        val result = select(current, other)
        assertEquals("_a", result.sourceSlot)
        assertEquals(setOf("boot"), result.originals.keys)
        assertArrayEquals(current.readBytes(), result.originals.getValue("boot").readBytes())
        assertEquals(before, UltraKernelSpec.sha256(current))
    }

    @Test fun bothMarkedInitBootSlotsSelectTheExactCurrentBytes() {
        val current = image(true, "init_boot"); val other = image(true, "init_boot")
        val result = select(current, other, "init_boot", "_b")
        assertEquals("_b", result.sourceSlot)
        assertArrayEquals(current.readBytes(), result.originals.getValue("init_boot").readBytes())
    }

    @Test fun markedCurrentWithoutAnAlternateStillReachesTheProducer() {
        val current = image(true)
        val source = select(current, null).originals.getValue("boot")
        assertArrayEquals(current.readBytes(), source.readBytes())
        val kernel = File(temporary.newFolder(), "kernel.raw").apply { writeBytes(ByteArray(8192)) }
        val error = assertThrows(IOException::class.java) {
            BootImageRebuilder.rebuild(source, kernel, File(temporary.newFolder(), "candidate.img"))
        }
        assertTrue(error.message.orEmpty(), error.message.orEmpty().contains("RECOVERY_REGION_HEADER"))
    }

    @Test fun aCleanAlternateIsPreferredOverAMarkedCurrent() {
        val current = image(true); val other = image(false)
        val result = select(current, other)
        assertEquals("_b", result.sourceSlot)
        assertArrayEquals(other.readBytes(), result.originals.getValue("boot").readBytes())
    }

    @Test fun aCleanCurrentDoesNotReadAnotherSlotOrLoadSdkAssets() {
        val current = image(false)
        val assets = UltraKernelMemoryAssets(mapOf(
            "ultra-kernels/releases/6.6.89-android15-fixture/meta.json" to "{invalid".toByteArray()))
        val result = StockOriginalResolver(assets, null, alternate = { error("unneeded alternate") })
            .resolveForInstall(snapshot(current), mapOf("boot" to current), temporary.newFolder(), "boot")
        assertArrayEquals(current.readBytes(), result.originals.getValue("boot").readBytes())
    }

    @Test fun unknownRamdiskContentIsForwardedToTheRealPatcher() {
        val current = image(false, ramdisk = "not-a-cpio-archive".toByteArray())
        val result = select(current, null)
        assertArrayEquals(current.readBytes(), result.originals.getValue("boot").readBytes())
        assertFalse(BootImageInspector.inspect(result.originals.getValue("boot")).kernelSize == 0L)
    }

    @Test fun slotlessMarkedCurrentUsesCurrentWithoutInventingAnotherSlot() {
        val current = image(true)
        val result = StockOriginalResolver(null, null, alternate = { error("invented alternate") })
            .resolveForInstall(snapshot(current, slot = ""), mapOf("boot" to current), temporary.newFolder(), "boot")
        assertEquals("", result.sourceSlot)
        assertArrayEquals(current.readBytes(), result.originals.getValue("boot").readBytes())
    }

    @Test fun changedCurrentBytesStillKeepTheRealTransportFailure() {
        val current = image(true); val expected = snapshot(current)
        java.io.RandomAccessFile(current, "rw").use { it.seek(4096 + 2048); it.write(1) }
        val error = assertThrows(IllegalStateException::class.java) {
            StockOriginalResolver(null, null).resolveForInstall(expected, mapOf("boot" to current), temporary.newFolder(), "boot")
        }
        assertEquals("INSTALLER_IMAGE_CHANGED", error.message)
    }

    @Test fun cancellationRethrowsWhileAlternateIoFailureFallsBackToCurrentSlot() {
        var cancelReads = 0
        val current = image(true)
        val cancel = CancellationException("cancel")
        val error = assertThrows(CancellationException::class.java) {
            StockOriginalResolver(null, null, alternate = { cancelReads++; throw cancel })
                .resolveForInstall(snapshot(current), mapOf("boot" to current), temporary.newFolder(), "boot")
        }
        assertSame(cancel, error)
        assertEquals(1, cancelReads)

        var ioReads = 0
        val fallback = StockOriginalResolver(null, null, alternate = { ioReads++; throw IOException("read errno=5") })
            .resolveForInstall(snapshot(current), mapOf("boot" to current), temporary.newFolder(), "boot")
        assertEquals(1, ioReads)
        assertEquals("_a", fallback.sourceSlot)
        assertArrayEquals(current.readBytes(), fallback.originals.getValue("boot").readBytes())
    }

    @Test fun olderPreOtaKernelInAlternateSlotIsIgnoredInFavorOfCurrentSlot() {
        val current = image(true)
        val preOtaOther = image(false).also { file ->
            val bytes = file.readBytes()
            "Linux version 6.6.50-android15-old-ota".toByteArray().copyInto(bytes, 4096 + 128)
            file.writeBytes(bytes)
        }
        val result = select(current, preOtaOther)
        assertEquals("_a", result.sourceSlot)
        assertArrayEquals(current.readBytes(), result.originals.getValue("boot").readBytes())
    }

    @Test fun restoreResolvesCleanAlternateSlotWithoutVbmetaOrLocalBackup() {
        val dirtyCurrent = image(true, "init_boot", cpio(".maplesu_ultra/bridge.ko"))
        val cleanOther = image(false, "init_boot", cpio("dev"))
        val boot = image(false, "boot")
        val snap = InstallerSnapshot(
            "6.6.89-android15-fixture", "firmware", "_a", "Enforcing",
            mapOf(
                "boot" to BootPartitionSnapshot("boot", "", "", boot.length(), UltraKernelSpec.sha256(boot)),
                "init_boot" to BootPartitionSnapshot("init_boot", "", "", dirtyCurrent.length(), UltraKernelSpec.sha256(dirtyCurrent)),
            ),
        )
        val resolved = StockOriginalResolver(
            null, null,
            alternate = { AlternateSlotImages("_b", mapOf("boot" to boot, "init_boot" to cleanOther)) },
        ).resolve(snap, mapOf("init_boot" to dirtyCurrent), temporary.newFolder(), restoreTargets = setOf("init_boot"))
        assertEquals("alternate-slot", resolved.family)
        assertEquals("_b", resolved.sourceSlot)
        assertArrayEquals(cleanOther.readBytes(), resolved.originals.getValue("init_boot").readBytes())
    }

    @Test fun anInterruptedCurrentReadKeepsTheInterruptAndStopsBeforeAnotherSlot() {
        val current = image(true)
        val expected = snapshot(current)
        try {
            Thread.currentThread().interrupt()
            assertThrows(IOException::class.java) {
                StockOriginalResolver(null, null, alternate = { error("cancelled read") })
                    .resolveForInstall(expected, mapOf("boot" to current), temporary.newFolder(), "boot")
            }
            assertTrue(Thread.currentThread().isInterrupted)
        } finally { Thread.interrupted() }
    }

    @Test fun missingOrInvalidCurrentInputReportsTheActualSourceFailure() {
        val current = image(false).apply { writeBytes(ByteArray(16_384)) }
        val error = assertThrows(IllegalStateException::class.java) { select(current, null) }
        assertEquals("INSTALLER_SOURCE_INVALID", error.message)
    }

    @Test fun bothForeignOrMalformedSlotsDirectlySelectCurrentSlotForForcePatching() {
        val dirtyCurrent = image(false, "init_boot", cpio("init", ".backup/.magisk", "init.magisk.rc"))
        val dirtyOther = image(false, "init_boot", cpio("init", "kpimg", ".apatch/patch"))
        val resolved = select(dirtyCurrent, dirtyOther, "init_boot")
        assertEquals("_a", resolved.sourceSlot)
        assertArrayEquals(dirtyCurrent.readBytes(), resolved.originals.getValue("init_boot").readBytes())
    }

    @Test fun forceFallbackPatchesDirtyTrailerAndForeignInitRealWithoutKernelsuKo() {
        val foreignRamdisk = run {
            val out = java.io.ByteArrayOutputStream()
            fun writeEntry(name: String, mode: Int, data: ByteArray) {
                val path = (name + "\u0000").toByteArray()
                val fields = intArrayOf(1, mode, 1000, 1000, 2, 0, data.size, 0, 0, 0, 0, path.size, 0)
                out.write(("070701" + fields.joinToString("") { "%08x".format(it) }).toByteArray())
                out.write(path)
                while (out.size() % 4 != 0) out.write(0)
                out.write(data)
                while (out.size() % 4 != 0) out.write(0)
            }
            writeEntry("init", 0x81ed, "foreign-shim-init".toByteArray())
            writeEntry("init.real", 0x81ed, "real-android-init".toByteArray())
            writeEntry("TRAILER!!!", 0, ByteArray(0))
            out.toByteArray()
        }
        val dirty = image(false, "init_boot", foreignRamdisk).also { file ->
            // Write leftover non-zero flash garbage into the post-component trailer.
            java.io.RandomAccessFile(file, "rw").use { raf ->
                raf.seek(8192)
                raf.write("LEFTOVER_FASTBOOT_GARBAGE_BYTES".toByteArray())
            }
        }
        val assetsRoot = listOf(
            File("src/main/assets"),
            File("app/src/main/assets"),
            File("manager/app/src/main/assets"),
        ).first { File(it, "ultra-init-bridge/catalog-kmi.json").isFile }
        val baseArtifact = requireNotNull(
            dev.maplesu.manager.ultrakernel.UltraInitBootCatalog.resolveKmi(
                temporary.newFolder(),
                { path -> File(assetsRoot, path).inputStream() },
                "android16-6.12",
            )
        )
        val ns = dev.maplesu.manager.ultrakernel.UltraKernelDeploymentNamespace.create()
        val artifact = baseArtifact.withDeploymentNamespace(ns.record())
        val out = File(temporary.newFolder(), "force-patched.img")
        val report = dev.maplesu.image.UltraInitBootProducer.produceWithForceFallback(dirty, out, artifact)
        assertTrue(out.isFile && out.length() > 0)
        assertEquals(BootImageInspector.inspect(dirty).sha256, report.sourceSha256)
        assertTrue(dev.maplesu.image.UltraInitBootProducer.recognizes(out))
    }

    @Test fun normalOtaPolicyAllowsDirectInactiveSlotInstallAndRejectsFileOta() {
        val allowed = dev.maplesu.manager.ksu.KsuInstallPolicy.evaluate(
            bootUriPresent = false, kmi = "android16-6.12", lkmIsUri = false, ota = true,
            partition = "init_boot", allowShell = false, enableAdb = false, forceBackup = false,
            blockModules = "", directInstall = true,
        )
        assertTrue("expected Allowed for direct OTA install, got $allowed",
            allowed is dev.maplesu.manager.ksu.KsuInstallDecision.Allowed)

        val rejected = dev.maplesu.manager.ksu.KsuInstallPolicy.evaluate(
            bootUriPresent = true, kmi = "android16-6.12", lkmIsUri = false, ota = true,
            partition = "init_boot", allowShell = false, enableAdb = false, forceBackup = false,
            blockModules = "", directInstall = false,
        )
        assertTrue("expected Rejected for file+OTA, got $rejected",
            rejected is dev.maplesu.manager.ksu.KsuInstallDecision.Rejected)
    }

    @Test fun installedMapleSuInitBootRestoresPristineStockInputBeforeUpgradePatch() {
        val stockInitBoot = image(false, "init_boot", cpio("init", "dev")).also { file ->
            java.io.RandomAccessFile(file, "rw").use { it.setLength(16L * 1024 * 1024) }
        }
        val assetsRoot = listOf(
            File("src/main/assets"),
            File("app/src/main/assets"),
            File("manager/app/src/main/assets"),
        ).first { File(it, "ultra-init-bridge/catalog-kmi.json").isFile }
        val baseArtifact = requireNotNull(
            dev.maplesu.manager.ultrakernel.UltraInitBootCatalog.resolveKmi(
                temporary.newFolder(),
                { path -> File(assetsRoot, path).inputStream() },
                "android16-6.12",
            )
        )
        val artifact = baseArtifact.withDeploymentNamespace(
            dev.maplesu.manager.ultrakernel.UltraKernelDeploymentNamespace.create().record()
        )
        val patchedInitBoot = File(temporary.newFolder(), "patched-init_boot.img")
        dev.maplesu.image.UltraInitBootProducer.produceWithForceFallback(stockInitBoot, patchedInitBoot, artifact)
        java.io.RandomAccessFile(patchedInitBoot, "rw").use { it.setLength(stockInitBoot.length()) }
        assertFalse(stockInitBoot.readBytes().contentEquals(patchedInitBoot.readBytes()))

        val resolved = StockOriginalResolver(
            dev.maplesu.manager.ultrakernel.UltraKernelFileAssets(assetsRoot),
            null,
            alternate = { error("owned current-slot recovery should not need alternate slot") },
        ).resolveForInstall(
            snapshot(patchedInitBoot, "init_boot", "_a"),
            mapOf("init_boot" to patchedInitBoot),
            temporary.newFolder(),
            "init_boot",
        )
        assertEquals("_a", resolved.sourceSlot)
        assertEquals("maplesu-owned", resolved.family)
        assertArrayEquals(stockInitBoot.readBytes(), resolved.originals.getValue("init_boot").readBytes())
    }

    @Test fun installedMapleSuBootRestoresPristineKernelInputWhenAlternateSlotHasOldOtaRelease() {
        val stockBoot = image(false, "boot").also { file ->
            java.io.RandomAccessFile(file, "rw").use { it.setLength(256L * 1024) }
        }
        val stockKernel = dev.maplesu.manager.ultrakernel.UltraKernelPlan.readKernel(stockBoot)
        val patchedKernel = stockKernel.copyOf()
        val hookOffset = 256
        val originalHookBytes = stockKernel.copyOfRange(hookOffset, hookOffset + 16)
        val replacementHookBytes = "PATCHED_EXECVEAT".toByteArray()
        replacementHookBytes.copyInto(patchedKernel, hookOffset)

        val work = temporary.newFolder()
        val policy = dev.maplesu.image.BootImageRebuilder.OutputPolicy.DISCARD_INVALID_AVB_IF_ZERO_TAIL
        val patchedKernelFile = File(work, "patched-kernel.raw").apply { writeBytes(patchedKernel) }
        val snapshotFile = File(work, "boot-recovery.snap")
        dev.maplesu.image.BootImageRecovery.capture(
            stockBoot,
            dev.maplesu.image.BootImageRecovery.Component.KERNEL,
            snapshotFile,
            policy,
        )
        val plan = dev.maplesu.manager.ultrakernel.UltraKernelPlan.fromRecords(
            "6.6.89-android15-fixture",
            listOf(
                dev.maplesu.manager.ultrakernel.UltraKernelPlan.PatchRecord(
                    "hook:do_execveat_common",
                    hookOffset.toLong(),
                    originalHookBytes,
                    replacementHookBytes,
                )
            ),
        )
        val inverse = dev.maplesu.manager.ultrakernel.UltraKernelRecoveryRecord.fromPlan(
            plan,
            stockKernel.size,
            0,
            0,
        ).encode()
        val envelope = dev.maplesu.manager.ultrakernel.UltraKernelRecoveryEnvelope.write(
            inverse,
            snapshotFile,
            null,
            work,
        )
        val patchedBoot = File(work, "patched-boot.img")
        dev.maplesu.image.BootImageRebuilder.rebuildWithRecoveryFile(
            stockBoot,
            patchedKernelFile,
            patchedBoot,
            envelope,
            policy,
            stockBoot.length(),
        )
        java.io.RandomAccessFile(patchedBoot, "rw").use { it.setLength(stockBoot.length()) }

        val preOtaOther = image(false, "boot").also { file ->
            val bytes = file.readBytes()
            "Linux version 6.6.50-android15-old-ota".toByteArray().copyInto(bytes, 4096 + 128)
            file.writeBytes(bytes)
            java.io.RandomAccessFile(file, "rw").use { it.setLength(stockBoot.length()) }
        }
        val resolved = StockOriginalResolver(
            dev.maplesu.manager.ultrakernel.UltraKernelMemoryAssets(emptyMap()),
            null,
            alternate = { AlternateSlotImages("_b", mapOf("boot" to preOtaOther)) },
        ).resolveForInstall(
            snapshot(patchedBoot, "boot", "_a"),
            mapOf("boot" to patchedBoot),
            temporary.newFolder(),
            "boot",
        )
        assertEquals("_a", resolved.sourceSlot)
        assertEquals("maplesu-owned", resolved.family)
        assertArrayEquals(stockBoot.readBytes(), resolved.originals.getValue("boot").readBytes())
    }
}
