package dev.maplesu.manager.ultrakernel

import org.junit.Assert.*
import org.junit.Test

class UltraKernelHeaderRetentionTest {
    private class Symbols : UltraKernelSymbols {
        private val values = mapOf("_text" to 0, "_stext" to 0x10000, "_etext" to 0x18000,
            "_end" to 0x30000, "map_kernel" to 0x20000, "map_kernel_end" to 0x20040,
            "map_kernel_segment" to 0x21000, "segment_end" to 0x21004,
            "arm64_memblock_init" to 0x22000, "memblock_init_end" to 0x22040,
            "memblock_reserve" to 0x23000, "reserve_end" to 0x23004, "kimage_voffset" to 0x28000)
        override val imageSize = 0x40000
        override val summary = "header-retention"
        override fun offsetOf(name: String) = values[name]
        override fun isSymbolStart(value: Int) = value in values.values
        override fun nextOffset(offset: Int) = values.values.filter { it > offset }.minOrNull()
        override fun nameAt(offset: Int) = values.entries.firstOrNull { it.value == offset }?.key
        override fun nameBefore(offset: Int) = values.entries.filter { it.value < offset }.maxByOrNull { it.value }?.key
        override fun hasSymbolIn(start: Int, end: Int) = values.values.any { it in start until end }
    }

    private fun image() = ByteArray(0x40000).apply {
        fun word(at: Int, value: Int) = UltraKernelA64.writeLe32(this, at, value.toLong())
        fun address(at: Int, register: Int, target: Int) {
            word(at, UltraKernelA64.encodeAdrp(at.toLong(), target.toLong(), register))
            word(at + 4, UltraKernelA64.addImm(register, register, target and 4095))
        }
        address(0x20000, 21, 0x10000)
        address(0x20008, 2, 0x18000)
        word(0x20010, UltraKernelA64.movReg(1, 21))
        word(0x20014, UltraKernelA64.encodeBl(0x20014, 0x21000))
        word(0x20018, UltraKernelA64.movReg(3, 21)) // The native linear mapping reuses _stext.
        word(0x2001c, UltraKernelA64.RET)
        address(0x22000, 22, 0x30000)
        address(0x22008, 23, 0x28000)
        word(0x22010, 0xf94002e8.toInt()) // ldr x8, [x23]
        address(0x22014, 9, 0x10000)
        word(0x2201c, UltraKernelA64.addReg(1, 22, 9, sub = true))
        word(0x22020, UltraKernelA64.addReg(0, 9, 8, sub = true))
        word(0x22024, UltraKernelA64.encodeBl(0x22024, 0x23000))
        word(0x22028, UltraKernelA64.RET)
    }

    @Test fun expandingTheImageMappingPreservesTheCachedNativeLinearMappingStart() {
        val image = image()
        val records = UltraKernelHeaderRetention.plan(image, Symbols(), emptyList(), 0x10000)
        val mapping = records.single { it.role == "manager_claim:header_mapping" }
        assertEquals(0x20010L, mapping.offset)
        assertEquals(4, mapping.length)
        assertEquals(0xd14042a1.toInt(), UltraKernelA64.le32Bits(mapping.replacement, 0))
        assertTrue(records.none { it.offset < 0x20008 && 0x20000 < it.offset + it.length })
        assertEquals(1, records.count { it.role == "manager_claim:header_reservation" })
    }

    @Test fun theFinalArgumentAdjustmentMustNotOverwriteAnExistingPatch() {
        val image = image()
        val occupied = UltraKernelPlan.PatchRecord("existing", 0x20010,
            image.copyOfRange(0x20010, 0x20014), ByteArray(4))
        assertThrows(UltraKernelGenerateException::class.java) {
            UltraKernelHeaderRetention.plan(image, Symbols(), listOf(occupied), 0x10000)
        }
    }
}
