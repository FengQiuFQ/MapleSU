package dev.maplesu.manager.ultrakernel

import java.io.ByteArrayInputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Random
import java.util.zip.CRC32
import org.junit.Assert.*
import org.junit.Test
import org.tukaani.xz.XZInputStream

class UltraKernelManagerClaimSourceFragmentsTest {
    private class Symbols(override val imageSize: Int) : UltraKernelSymbols {
        override fun offsetOf(name: String) = when (name) {
            "_stext" -> 1024
            "_etext" -> imageSize - 4
            else -> null
        }
        override fun isSymbolStart(value: Int) = value == 1024 || value == imageSize - 4
        override fun nextOffset(offset: Int) = if (offset < imageSize - 4) imageSize - 4 else null
        override fun hasSymbolIn(start: Int, end: Int) = start <= 1024 && 1024 < end
        override val summary = "fragmented source fixture"
    }

    private fun kernel(fragments: Int = 2200) = ByteArray(18000 + fragments * 68) { 0x55 }.apply {
        fill(0, 1028, 17412)
        repeat(fragments) { fill(0, 18000 + it * 68, 18064 + it * 68) }
    }

    private fun payload(bytes: Int): Pair<ByteArray, ByteArray> {
        val text = ByteArray(bytes).also { Random(35).nextBytes(it) }
        val names = "\u0000.text\u0000.shstrtab\u0000".toByteArray()
        val nameAt = 64 + bytes
        val tableAt = (nameAt + names.size + 7) and -8
        val elf = ByteArray(tableAt + 3 * 64)
        val b = ByteBuffer.wrap(elf).order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(0, 0x464c457f); elf[4] = 2; elf[5] = 1; elf[6] = 1
        b.putShort(16, 3); b.putShort(18, 183); b.putInt(20, 1)
        b.putLong(40, tableAt.toLong()); b.putShort(52, 64)
        b.putShort(58, 64); b.putShort(60, 3); b.putShort(62, 2)
        b.putInt(tableAt + 64, 1); b.putInt(tableAt + 68, 1)
        b.putLong(tableAt + 72, 6); b.putLong(tableAt + 88, 64)
        b.putLong(tableAt + 96, bytes.toLong())
        b.putInt(tableAt + 128, 7); b.putInt(tableAt + 132, 3)
        b.putLong(tableAt + 152, nameAt.toLong()); b.putLong(tableAt + 160, names.size.toLong())
        text.copyInto(elf, 64); names.copyInto(elf, nameAt)
        return elf to text
    }

    private fun plan(image: ByteArray, elf: ByteArray, compressed: Boolean = true) =
        UltraKernelManagerClaimCarrier.plan(image, Symbols(image.size), emptyList(), elf,
            ByteArray(64), ByteArray(1964),
            deploymentRecord = if (compressed)
                UltraKernelDeploymentNamespace.fromDirectoryName("ABCDEFGHIJKLMNOP").record() else null,
            sourceSupport = if (compressed) UltraKernelManagerClaimPayload.SourceSupport(
                0, 0, 5, 96, 56, 88, 24, 4, 56, 52, 8) else null)

    @Test fun denseTextPlacesSupportAcrossPermanentCavesAndReservesAdaptersFirst() {
        val image = kernel(4).apply {
            fill(0x55, 1028, 17412)
            repeat(10) { fill(0, 1028 + it * 1400, 2228 + it * 1400) }
        }
        val before = image.copyOf()
        fun code(bytes: Int) = ByteArray(bytes).apply {
            for (at in indices step 4) UltraKernelA64.writeLe32(this, at, UltraKernelA64.NOP.toLong())
            UltraKernelA64.writeLe32(this, size - 4, UltraKernelA64.RET.toLong())
        }
        val result = UltraKernelManagerClaimCarrier.plan(image, Symbols(image.size), emptyList(), payload(1024).first,
            code(3212), code(2440), permissions = ByteArray(884), continuation = ByteArray(500),
            deploymentRecord = UltraKernelDeploymentNamespace.fromDirectoryName("ABCDEFGHIJKLMNOP").record(),
            sourceSupport = UltraKernelManagerClaimPayload.SourceSupport(0, 0, 5, 96, 56, 88, 24, 4, 56, 52, 8))
        assertArrayEquals(before, image)
        assertTrue(result.records.count { it.role.startsWith("manager_claim:bootstrap:") } > 1)
        assertTrue(result.records.count { it.role.startsWith("manager_claim:materializer:") } > 1)
        assertEquals(884, result.records.single { it.role == "manager_claim:permissions" }.length)
        val sorted = result.records.sortedBy { it.offset }
        sorted.zipWithNext().forEach { (left, right) -> assertTrue(left.offset + left.length <= right.offset) }
    }

    @Test fun fittingTheTwoLargestBlobsMustNotStarveTheOtherExecutableAdapters() {
        // Both support blobs fit separately, but consuming both large holes first
        // leaves no 884-byte permission block. A fragmented plan still fits.
        val image = ByteArray(30000) { 0x55 }.apply {
            fill(0, 1028, 4240)
            fill(0, 5000, 7440)
            repeat(50) { fill(0, 10000 + it * 320, 10256 + it * 320) }
        }
        val before = image.copyOf()
        fun code(bytes: Int) = ByteArray(bytes).apply {
            for (at in indices step 4) UltraKernelA64.writeLe32(this, at, UltraKernelA64.NOP.toLong())
            UltraKernelA64.writeLe32(this, size - 4, UltraKernelA64.RET.toLong())
        }
        val result = UltraKernelManagerClaimCarrier.plan(image, Symbols(image.size), emptyList(), payload(1024).first,
            code(3212), code(2440), permissions = ByteArray(884), continuation = ByteArray(500),
            deploymentRecord = UltraKernelDeploymentNamespace.fromDirectoryName("ABCDEFGHIJKLMNOP").record(),
            sourceSupport = UltraKernelManagerClaimPayload.SourceSupport(0, 0, 5, 96, 56, 88, 24, 4, 56, 52, 8))
        assertArrayEquals(before, image)
        assertTrue(result.records.any { it.role.startsWith("manager_claim:bootstrap:") })
        assertEquals(884, result.records.single { it.role == "manager_claim:permissions" }.length)
        assertEquals(500, result.records.single { it.role == "manager_claim:continuation" }.length)
    }

    private fun word(bytes: ByteArray, at: Int) =
        ByteBuffer.wrap(bytes, at, 4).order(ByteOrder.LITTLE_ENDIAN).int

    private fun verifyFragments(bytes: Int, minimum: Int, maximum: Int) {
        val image = kernel()
        val before = image.copyOf()
        val (elf, text) = payload(bytes)
        val beforeElf = elf.copyOf()
        val result = plan(image, elf)
        assertArrayEquals(before, image)
        assertArrayEquals(beforeElf, elf)
        assertTrue("sourceChunkCount=${result.sourceChunkCount}", result.sourceChunkCount in minimum..maximum)
        assertEquals(1, result.chunkCount)
        val patched = image.copyOf().apply {
            result.records.forEach { it.replacement.copyInto(this, it.offset.toInt()) }
        }
        val table = requireNotNull(result.sourceTableOffset)
        val encoded = java.io.ByteArrayOutputStream()
        repeat(result.sourceChunkCount) { index ->
            val at = word(patched, table + index * 8)
            val length = word(patched, table + index * 8 + 4)
            assertTrue(length > 0 && at >= 0 && at + length <= image.size)
            encoded.write(patched, at, length)
        }
        assertEquals(result.sourceEncodedBytes, encoded.size())
        val decoded = XZInputStream(ByteArrayInputStream(encoded.toByteArray())).use { it.readBytes() }
        for (at in decoded.indices step 4) {
            val value = word(decoded, at)
            if (value and 0xfc000000.toInt() == 0x94000000.toInt())
                ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN).putInt(at,
                    0x94000000.toInt() or (((value and 0x03ffffff) - at / 4) and 0x03ffffff))
        }
        assertArrayEquals(text, decoded)
        assertEquals(4, word(patched, result.descriptorOffset + 4))
        assertEquals(1, word(patched, result.descriptorOffset + 28))
        val crc = CRC32().apply {
            update(patched, result.descriptorOffset, result.descriptorBytes)
            update(patched, result.chunkTableOffset, result.chunkCount * 8)
        }.value
        assertEquals(result.descriptorCrc, crc)
        val sorted = result.records.sortedBy { it.offset }
        sorted.zipWithNext().forEach { (left, right) ->
            assertTrue(left.offset + left.length <= right.offset)
        }
        val api = UltraKernelCompressedSource.Api(0x22000, 0x23000, 0x24000, 0x25000,
            0x26000, 0x27000, 0x28000)
        val code = UltraKernelCompressedSource.bootStart(0x10000, 0x20000, 0x21000,
            0x7000, 0x8000, result.sourceChunkCount, encoded.size(), decoded.size, 12, api)
        System.getProperty("maplesu.source.fragments.out")?.let { base ->
            val out = File(base, bytes.toString()).apply { mkdirs() }
            File(out, "encoded.xz").writeBytes(encoded.toByteArray())
            File(out, "original.bin").writeBytes(text)
            File(out, "boot-start.bin").writeBytes(code)
            File(out, "FIXTURE.json").writeText("{\"encodedBytes\":${encoded.size()}," +
                "\"sourceBytes\":${decoded.size},\"chunks\":${result.sourceChunkCount}," +
                "\"codeBytes\":${code.size}}\n")
        }
        println("SOURCE_FRAGMENTS_PASS sourceChunks=${result.sourceChunkCount} descriptorChunks=${result.chunkCount} encodedBytes=${encoded.size()}")
    }

    @Test fun compressedSourceAbove256ReconstructsWithoutChangingDescriptorAbi() =
        verifyFragments(32768, 257, 1024)

    @Test fun compressedSourceAbove1024UsesActualAvailableBytes() =
        verifyFragments(98304, 1025, 2200)

    @Test fun insufficientPaddingKeepsTheRealAllocationFailureAndInputBytes() {
        val image = kernel(32)
        val original = image.copyOf()
        val (elf, _) = payload(32768)
        val error = assertThrows(UltraKernelGenerateException::class.java) { plan(image, elf) }
        assertEquals(UltraKernelGenerateCodes.CAVE_UNAVAILABLE, error.code)
        assertTrue(error.detail, error.detail.startsWith("MANAGER_CLAIM:need="))
        assertArrayEquals(original, image)
    }

    @Test fun uncompressedDescriptorStillMatchesNative256Limit() {
        val image = kernel()
        val original = image.copyOf()
        val (elf, _) = payload(32768)
        val error = assertThrows(UltraKernelGenerateException::class.java) { plan(image, elf, false) }
        assertEquals(UltraKernelGenerateCodes.CAVE_UNAVAILABLE, error.code)
        assertTrue(error.detail, error.detail.startsWith("MANAGER_CLAIM:chunks="))
        assertArrayEquals(original, image)
    }

    @Test fun bootSourceCountKeepsFixedWidthCodeAndRejectsZero() {
        val api = UltraKernelCompressedSource.Api(0x22000, 0x23000, 0x24000, 0x25000,
            0x26000, 0x27000, 0x28000)
        val sizes = listOf(1, 256, 257, 280, 1024, 1025, 65536).map {
            UltraKernelCompressedSource.bootStart(0x10000, 0x20000, 0x21000, 0x7000,
                0x8000, it, 262144, 1048576, 12, api).size
        }
        assertEquals(1, sizes.distinct().size)
        assertThrows(IllegalArgumentException::class.java) {
            UltraKernelCompressedSource.bootStart(0x10000, 0x20000, 0x21000, 0x7000,
                0x8000, 0, 1, 4, 12, api)
        }
    }
}
