package dev.maplesu.manager.ultrakernel

import dev.maplesu.image.BootImageInspector
import dev.maplesu.image.UltraInitBootProducer
import java.io.File
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class UltraKernelEmptyRamdiskTest {
    @get:Rule val temporary = TemporaryFolder()

    @Test fun kernelOnlyBootProducesAndRestoresWithoutChangingTheKernel() {
        val (source, artifact) = fixture(kernel = true, ramdisk = false)
        val before = source.readBytes()
        val kernel = UltraKernelPlan.readKernel(source)
        assertEquals(0L, BootImageInspector.inspect(source).ramdiskSize)

        val candidate = UltraKernelBuilder(temporary.newFolder()).generateInitBoot(source, artifact)

        assertEquals("boot", candidate.partition)
        assertEquals("android15-6.6", candidate.componentKmi)
        assertArrayEquals(kernel, UltraKernelPlan.readKernel(candidate.image))
        assertTrue(BootImageInspector.inspect(candidate.image).ramdiskSize > 0L)
        val restored = File(temporary.newFolder(), "restored.img")
        UltraInitBootProducer.restore(candidate.image, restored)
        assertArrayEquals(before, restored.readBytes())
        assertArrayEquals(before, source.readBytes())
    }

    @Test fun initBootWithRamdiskStillProducesAndRestores() {
        val (source, artifact) = fixture(kernel = false, ramdisk = true)
        val before = source.readBytes()

        val candidate = UltraKernelBuilder(temporary.newFolder()).generateInitBoot(source, artifact)

        assertEquals("init_boot", candidate.partition)
        assertEquals(0L, BootImageInspector.inspect(candidate.image).kernelSize)
        val restored = File(temporary.newFolder(), "restored.img")
        UltraInitBootProducer.restore(candidate.image, restored)
        assertArrayEquals(before, restored.readBytes())
        assertArrayEquals(before, source.readBytes())
    }

    @Test fun emptyContainerKeepsTheOriginalErrorAndProducesNoCandidate() {
        val (source, artifact) = fixture(kernel = false, ramdisk = false)
        val before = source.readBytes()
        val workspace = temporary.newFolder()

        val error = runCatching { UltraKernelBuilder(workspace).generateInitBoot(source, artifact) }
            .exceptionOrNull()

        assertEquals("ULTRA_KERNEL_INIT_BOOT_CONTAINER", error?.message)
        assertTrue(workspace.listFiles().orEmpty().isEmpty())
        assertArrayEquals(before, source.readBytes())
    }

    @Suppress("UNCHECKED_CAST")
    private fun fixture(kernel: Boolean, ramdisk: Boolean): Pair<File, UltraInitBootProducer.Artifact> {
        val helpers = Class.forName("dev.maplesu.image.UltraInitBootProducerTest")
        val files = helpers.getDeclaredMethod("kmiBundle").apply { isAccessible = true }
            .invoke(null) as Map<String, ByteArray>
        val directory = temporary.newFolder()
        files.forEach { (path, bytes) -> File(directory, path).writeBytes(bytes) }
        val artifact = UltraInitBootProducer.readArtifact(File(directory, "manifest.json"))
            .withDeploymentNamespace(UltraKernelDeploymentNamespace.create().record())
        val kernelBytes = if (kernel) {
            (helpers.getDeclaredMethod("kernel").apply { isAccessible = true }.invoke(null) as ByteArray)
                .also {
                    java.util.Arrays.fill(it, 128, 512, 0.toByte())
                    "Linux version 6.6.1-android15-1-fixture (fixture)\n".toByteArray().copyInto(it, 128)
                }
        } else ByteArray(0)
        val ramdiskBytes = if (ramdisk) helpers.getDeclaredMethod("stock", java.lang.Boolean.TYPE,
            java.lang.Boolean.TYPE).apply { isAccessible = true }.invoke(null, false, false) as ByteArray
            else ByteArray(0)
        val image = helpers.getDeclaredMethod("image", ByteArray::class.java, ByteArray::class.java)
            .apply { isAccessible = true }.invoke(null, kernelBytes, ramdiskBytes) as ByteArray
        return File(directory, "source.img").also { it.writeBytes(image) } to artifact
    }
}
