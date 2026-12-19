package dev.maplesu.manager.ultrakernel

import org.junit.Assert.*
import org.junit.Test

class UltraKernelFragmentedCodeTest {
    private fun word(bytes: ByteArray, at: Int, value: Int) = UltraKernelA64.writeLe32(bytes, at, value.toLong())

    @Test fun farFragmentsRewriteShortBranchesAndPreserveLiteralObjects() {
        val binary = ByteArray(512)
        for (at in 0 until 400 step 4) word(binary, at, UltraKernelA64.NOP)
        word(binary, 0, UltraKernelA64.encodeAdr(0, 452, 9))
        word(binary, 4, UltraKernelA64.encodeBCond(0, 4, 396))
        word(binary, 8, UltraKernelA64.encodeCbz(0, 8, 396, true, true))
        word(binary, 396, UltraKernelA64.RET)
        for (at in 400 until binary.size) binary[at] = (at and 255).toByte()
        val original = binary.copyOf()
        var cursor = 0x200000
        val result = UltraKernelFragmentedCode.place(binary, setOf(0)) {
            cursor.also { cursor += 0x200000 } to minOf(it, 128)
        }
        assertArrayEquals(original, binary)
        assertTrue(result.fragments.size > 2)
        assertEquals(result.address(400) + 111, result.address(511))
        fun placed(old: Int): Int {
            val address = result.address(old)
            val part = result.fragments.single { address >= it.offset && address + 4 <= it.offset + it.bytes.size }
            return UltraKernelA64.le32Bits(part.bytes, address - part.offset)
        }
        assertTrue(UltraKernelA64.isAdrp(placed(0)))
        assertEquals(1, placed(4) and 15) // EQ is inverted; the following B has full range.
        assertEquals(UltraKernelA64.encodeB((result.address(4) + 4).toLong(), result.address(396).toLong()),
            result.fragments.single { result.address(4) in it.offset until it.offset + it.bytes.size }.let {
                UltraKernelA64.le32Bits(it.bytes, result.address(4) - it.offset + 4)
            })
        assertEquals(0x34000000, placed(8) and 0x7f000000)
    }

    @Test fun alwaysAndNvBranchesKeepTheirArchitecturalAlwaysTakenSemantics() {
        for (condition in 14..15) {
            val bytes = ByteArray(16)
            word(bytes, 0, UltraKernelA64.encodeBCond(condition, 0, 12))
            word(bytes, 12, UltraKernelA64.RET)
            val result = UltraKernelFragmentedCode.place(bytes, setOf(0)) { 0x1f0000 to it }
            assertEquals(UltraKernelA64.encodeB(result.address(0).toLong(), result.address(12).toLong()),
                UltraKernelA64.le32Bits(result.fragments.single().bytes, 0))
        }
    }

    @Test fun unsupportedLiteralLoadsAndExternalBranchesRemainRealFailures() {
        for (first in listOf(0x58000000, 0xd69f03e0.toInt(), 0x54000010, UltraKernelA64.encodeB(0, 0x10000))) {
            val bytes = ByteArray(8).also { word(it, 0, first); word(it, 4, UltraKernelA64.RET) }
            assertThrows(IllegalStateException::class.java) {
                UltraKernelFragmentedCode.place(bytes, setOf(0)) { 0x10000 to it }
            }
        }
    }

    @Test fun unlistedAddressTakenFunctionsAreNotTreatedAsLiteralData() {
        val bytes = ByteArray(16)
        word(bytes, 0, UltraKernelA64.encodeAdr(0, 8, 0)); word(bytes, 4, UltraKernelA64.RET)
        word(bytes, 8, 0xd503245f.toInt()); word(bytes, 12, UltraKernelA64.RET)
        assertThrows(IllegalArgumentException::class.java) {
            UltraKernelFragmentedCode.place(bytes, setOf(0)) { 0x10000 to it }
        }
    }
}

class UltraKernelInitTextPaddingTest {
    private class Symbols(val values: Map<String, Int> = mapOf("__init_begin" to 0x10000,
        "__pi___eh_frame_start" to 0x11000, "__pi___eh_frame_end" to 0x1e000,
        "__inittext_end" to 0x20000, "__initdata_begin" to 0x20000)) : UltraKernelSymbols {
        override val imageSize = 0x30000
        override val summary = "init-unwind-alignment"
        override fun offsetOf(name: String) = values[name]
        override fun isSymbolStart(value: Int) = value in values.values
        override fun nextOffset(offset: Int) = values.values.filter { it > offset }.minOrNull()
        override fun hasSymbolIn(start: Int, end: Int) = values.values.any { it in start until end }
    }

    @Test fun onlyTheWholeZeroLinkerTailBeforeInitDataIsEligible() {
        val image = ByteArray(0x30000)
        assertEquals(0x1e000 until 0x20000, UltraKernelCompressedSource.initTextPadding(image, Symbols()))
        image[0x1e004] = 1
        assertNull(UltraKernelCompressedSource.initTextPadding(image, Symbols()))
        image[0x1e004] = 0
        val valid = Symbols().values
        for (values in listOf(valid - "__pi___eh_frame_end", valid + ("live_object" to 0x1f000),
            valid + ("__initdata_begin" to 0x21000), valid + ("__eh_frame_end" to 0x1e004),
            valid + ("__init_begin" to 0x12000), valid + ("__pi___eh_frame_end" to 0x10000)))
            assertNull(UltraKernelCompressedSource.initTextPadding(image, Symbols(values)))
    }
}
