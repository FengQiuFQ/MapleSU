package dev.maplesu.manager.ultrakernel

import dev.maplesu.image.BootImageInspector
import dev.maplesu.image.KernelCompression
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile
import java.lang.ref.Reference
import java.lang.reflect.InvocationTargetException
import java.net.URLClassLoader
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.concurrent.TimeUnit

class UltraKernelMemoryContractTest {
    @Test fun rawBuilderFitsDeviceSizedHeapWithRetainedManagerLoad() = child("builder", 256)

    @Test fun legacyBuilderAndExactRecoveryFitDeviceSizedHeapWithRetainedManagerLoad() =
        child("builder-legacy", 256)

    @Test fun rawPlanReadAvoidsAnExtraKernelSizedArray() = child("read", 160)

    @Test fun publicRawCodecResultsRemainIndependent() {
        val original = byteArrayOf(1, 2, 3, 4)
        val results = listOf(
            KernelCompression.decode(original, "RAW_ARM64", original.size),
            KernelCompression.encode(original, "RAW_ARM64"),
            KernelCompression.encodeKernelComponent(original, original, "RAW_ARM64"),
        )
        results.forEach { result ->
            assertNotSame(original, result)
            assertArrayEquals(original, result)
            result[0] = 9
            assertEquals(1, original[0].toInt())
        }
    }

    @Test fun streamedReadbackChecksEveryByteAndReturnsItsIndependentHash() = temporary { work ->
        val base = fixture(work, 128 * 1024 + 17)
        val report = BootImageInspector.inspect(base)
        val expected = UltraKernelPlan.readKernel(base)
        val builder = UltraKernelBuilder(File(work, "out"))
        val verify = UltraKernelBuilder::class.java.getDeclaredMethod(
            "verifyKernelComponent", File::class.java, BootImageInspector.Report::class.java, ByteArray::class.java,
        ).apply { isAccessible = true }
        assertEquals(UltraKernelSpec.sha256(expected), verify.invoke(builder, base, report, expected))
        for (offset in listOf(0, 64 * 1024, expected.lastIndex)) {
            RandomAccessFile(base, "rw").use { it.seek(report.kernelOffset + offset); it.write(expected[offset].toInt() xor 1) }
            try {
                verify.invoke(builder, base, report, expected)
                fail("accepted changed component byte at " + offset)
            } catch (error: InvocationTargetException) {
                assertEquals("ULTRA_KERNEL_COMPONENT_READBACK_MISMATCH", error.cause?.message)
            } finally {
                RandomAccessFile(base, "rw").use { it.seek(report.kernelOffset + offset); it.write(expected[offset].toInt()) }
            }
        }
        RandomAccessFile(base, "rw").use { it.setLength(report.kernelOffset + expected.size - 1) }
        try {
            verify.invoke(builder, base, report, expected)
            fail("accepted truncated component")
        } catch (error: InvocationTargetException) {
            assertTrue(error.cause is java.io.EOFException)
        }
    }

    @Test fun builderStillRejectsChangedComponentFormat() = temporary { work ->
        val base = fixture(work, 128 * 1024)
        val spec = UltraKernelSpec.parse("#kernel=6.6.89-memory-fixture\n56|41524d64|00000000\n")
        try {
            UltraKernelBuilder(File(work, "out")).generate(base, asset(base), spec)
            fail("accepted changed component format")
        } catch (error: IllegalStateException) {
            assertEquals("ULTRA_KERNEL_OUTPUT_COMPRESSION", error.message)
        }
    }

    private fun child(mode: String, heapMiB: Int) = temporary { work ->
        val paths = linkedSetOf<String>()
        paths.addAll(System.getProperty("java.class.path").orEmpty().split(File.pathSeparator))
        var loader: ClassLoader? = javaClass.classLoader
        while (loader != null) {
            if (loader is URLClassLoader) loader.urLs.filter { it.protocol == "file" }
                .forEach { paths += File(it.toURI()).path }
            loader = loader.parent
        }
        val process = ProcessBuilder(
            File(System.getProperty("java.home"), "bin/java").path,
            "-Xms" + heapMiB + "m", "-Xmx" + heapMiB + "m", "-XX:+UseSerialGC",
            // ART can use the full device heap for these large arrays. Reserve a small young
            // generation so desktop SerialGC does not impose a separate ~170 MiB old-gen cap.
            "-XX:NewRatio=15",
            // Retain the complete Builder frame while codecs/hashers can JIT. This also covers
            // runtimes that retain local references longer than an optimizing desktop JIT.
            "-XX:CompileCommand=exclude,dev.maplesu.manager.ultrakernel.UltraKernelBuilder::generate",
            "-cp", paths.joinToString(File.pathSeparator), javaClass.name, mode, work.path,
        ).redirectErrorStream(true).start()
        try {
            assertTrue("memory probe timed out", process.waitFor(60, TimeUnit.SECONDS))
            val output = process.inputStream.bufferedReader().readText()
            assertEquals(output, 0, process.exitValue())
            assertTrue(output, output.contains(if (mode.startsWith("builder")) "BUILDER_OK" else "READ_OK"))
            println(output.trim())
        } finally { process.destroyForcibly() }
    }

    private fun temporary(block: (File) -> Unit) {
        val work = Files.createTempDirectory("maplesu-kernel-memory-").toFile()
        try { block(work) } finally { work.deleteRecursively() }
    }

    companion object {
        private const val KERNEL_BYTES = 36661760

        @JvmStatic fun main(args: Array<String>) {
            val legacy = args[0] == "builder-legacy"
            val base = fixture(File(args[1]), KERNEL_BYTES, legacy)
            // Fixture/plan preparation precedes the measured operation. No decoded kernel is
            // handed to Builder or retained by this frame while the Manager load is alive.
            val generated = if (legacy) generatedAsset(base) else null
            // The measured device heap also holds Manager/UI state. Keep this load reachable
            // through the production operation rather than relying on an allocation counter.
            val pressure = Array(96) { ByteArray(1024 * 1024).also { it[0] = 1 } }
            try {
                when (args[0]) {
                    "builder" -> {
                        val spec = UltraKernelSpec.parse("#kernel=6.6.89-memory-fixture\n8192|00000000|01020304\n")
                        val candidate = UltraKernelBuilder(File(base.parentFile, "out")).generate(base, asset(base), spec)
                        val report = BootImageInspector.inspect(candidate.image)
                        check(candidate.differingBytes == 4 && report.kernelSize == KERNEL_BYTES.toLong())
                        check(candidate.baseBootSha256 == UltraKernelSpec.sha256(base))
                        check(File(candidate.image.parentFile, "candidate-memory.json").isFile)
                        println("BUILDER_OK kernelBytes=" + report.kernelSize + " bootSha=" + candidate.bootSha256)
                    }
                    "builder-legacy" -> {
                        val asset = requireNotNull(generated)
                        val inputSha = UltraKernelSpec.sha256(base)
                        val out = File(base.parentFile, "out")
                        val spec = UltraKernelSpec.parse(asset.plan.specText())
                        val candidate = UltraKernelBuilder(out).generate(base, asset, spec)
                        check(candidate.differingBytes == asset.generated!!.changedBytes)
                        check(candidate.kernelSha256 == asset.expectedKernelSha256)
                        check(candidate.baseBootSha256 == inputSha && UltraKernelSpec.sha256(base) == inputSha)
                        verifyLegacyOutput(candidate.image, asset.expectedKernelSha256)
                        val receipt = File(out, "candidate-${asset.id}.json")
                        check(receipt.isFile)
                        check(Json.parseToJsonElement(receipt.readText()).jsonObject
                            .getValue("readbackVerified").jsonPrimitive.boolean)
                        val recovered = requireNotNull(UltraKernelOriginalRecovery(UltraKernelMemoryAssets(emptyMap()))
                            .recover(candidate.image, out, emptyList(), File(base.parentFile, "recovery"), generatedOnly = true))
                        check(recovered.source == UltraKernelOriginalRecovery.Source.IMAGE_BOUND_EXACT_INPUT)
                        check(recovered.image.length() == base.length() && UltraKernelSpec.sha256(recovered.image) == inputSha)
                        check(UltraKernelSpec.sha256(base) == inputSha)
                        println("BUILDER_OK format=LZ4_LEGACY rawBytes=$KERNEL_BYTES retainedMiB=96" +
                            " maxHeap=" + Runtime.getRuntime().maxMemory() + " kernelSha=" + candidate.kernelSha256 +
                            " recoverySha=" + inputSha + " inputUnchanged=true")
                    }
                    "read" -> {
                        val raw = UltraKernelPlan.readKernel(base)
                        check(raw.size == KERNEL_BYTES && raw[56] == 'A'.code.toByte())
                        println("READ_OK kernelBytes=" + raw.size)
                    }
                    else -> error("UNKNOWN_MODE")
                }
            } finally { Reference.reachabilityFence(pressure) }
        }

        private fun generatedAsset(base: File): UltraKernelGeneratedAsset {
            val raw = UltraKernelPlan.readKernel(base)
            val credential = UltraKernelCredential.of("Aa1".repeat(16))
            val plan = UltraKernelPlan.fromRecords("6.6.89-memory-fixture",
                listOf(UltraKernelPlan.PatchRecord("fixture", 8192, ByteArray(48), "Aa1".repeat(16).toByteArray()),
                    UltraKernelPlan.PatchRecord("path", 16384, ByteArray(UltraKernelCredential.INIT_PATH_FIELD),
                        credential.initPathField(UltraKernelCredential.INIT_PATH_FIELD))),
                credential, baseKernelSha256 = UltraKernelSpec.sha256(raw))
                .let { it.withDerived(it.apply(raw).derived) }
            return UltraKernelGeneratedAsset.of(plan, base.length(), BootImageInspector.inspect(base).ramdiskSize,
                plan.specText())
        }

        private fun verifyLegacyOutput(image: File, expectedSha: String) {
            val report = BootImageInspector.inspect(image)
            check(report.compression == "LZ4_LEGACY")
            val raw = UltraKernelPlan.readKernel(image)
            check(raw.size == KERNEL_BYTES && UltraKernelSpec.sha256(raw) == expectedSha)
            check(raw.copyOfRange(8192, 8192 + 48).contentEquals("Aa1".repeat(16).toByteArray()))
        }

        private fun fixture(work: File, kernelBytes: Int, legacy: Boolean = false): File {
            work.mkdirs()
            return File(work, "base.img").also { file ->
                val header = ByteBuffer.allocate(4096).order(ByteOrder.LITTLE_ENDIAN)
                header.put("ANDROID!".toByteArray(Charsets.US_ASCII))
                val rawHeader = ByteArray(4096)
                byteArrayOf(65, 82, 77, 100).copyInto(rawHeader, 56)
                "Linux version 6.6.89-memory-fixture\n".toByteArray(Charsets.US_ASCII).copyInto(rawHeader, 512)
                val component = if (legacy) KernelCompression.encode(ByteArray(kernelBytes).apply {
                    rawHeader.copyInto(this)
                }, "LZ4_LEGACY") else null
                val componentBytes = component?.size ?: kernelBytes
                // The Legacy case also exercises the normal recovery entry, so give it a valid
                // kernel-only AOSP container instead of this read-only fixture's dummy ramdisk.
                val ramdisk = if (legacy) ByteArray(0) else ByteArray(71) { 0x72 }
                header.putInt(8, componentBytes).putInt(12, ramdisk.size).putInt(20, 1584).putInt(40, 4)
                RandomAccessFile(file, "rw").use { output ->
                    output.setLength(0)
                    output.write(header.array())
                    output.write(component ?: rawHeader)
                    output.seek(4096L + (componentBytes.toLong() + 4095) / 4096 * 4096)
                    output.write(ramdisk)
                    output.setLength(if (kernelBytes == KERNEL_BYTES) 100663296 else output.filePointer.let { (it + 4095) / 4096 * 4096 })
                }
            }
        }

        private fun asset(base: File) = UltraKernelVariant(
            id = "memory", label = "memory", summary = "", status = "ready", reason = "",
            debugOnly = false, debugReason = "", default = true, specAsset = "", specSha256 = "", patches = 1,
            kernelRelease = "6.6.89-memory-fixture", baseKernelSha256 = "", expectedKernelSha256 = "",
            knownBaseImageSha256 = "", knownBaseImageBootSha256 = "", imageSizeBytes = base.length(), ramdiskSize = 71,
        )
    }
}

