package dev.maplesu.manager.ultrakernel

import org.tukaani.xz.LZMA2Options
import org.tukaani.xz.XZ
import org.tukaani.xz.XZOutputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Boot-owned source for the existing v4 materializer. Only the decoded source is temporary. */
internal object UltraKernelCompressedSource {
    data class Image(val encoded: ByteArray, val bytes: Int, val offsets: List<Int>)
    data class Api(val allocate: Int, val release: Int, val initialize: Int, val run: Int, val end: Int,
                   val readOnly: Int, val readWrite: Int)

    fun encode(sections: List<ByteArray>): Image {
        val source = ByteArrayOutputStream()
        val offsets = sections.map { bytes ->
            val offset = source.size()
            source.write(bytes)
            while (source.size() % 4 != 0) source.write(0)
            offset
        }
        val transformed = source.toByteArray()
        require(transformed.isNotEmpty() && transformed.size <= 1048576) {
            "ULTRA_KERNEL_COMPRESSED_SOURCE_SIZE"
        }
        // A reversible BL transform improves LZMA without requiring a target BCJ decoder.
        for (at in transformed.indices step 4) {
            val word = UltraKernelA64.le32Bits(transformed, at)
            if (word and 0xfc000000.toInt() == 0x94000000.toInt())
                UltraKernelA64.writeLe32(transformed, at,
                    (0x94000000L or (((word and 0x03ffffff) + at / 4) and 0x03ffffff).toLong()))
        }
        val output = ByteArrayOutputStream()
        val options = LZMA2Options(6).apply { dictSize = 1048576; setLcLp(2, 2) }
        XZOutputStream(output, options, XZ.CHECK_CRC32).use { it.write(transformed) }
        return Image(output.toByteArray(), transformed.size, offsets)
    }

    fun api(kernel: ByteArray, symbols: UltraKernelSymbols): Api {
        val allocator = if (symbols.offsetOf("vmalloc") != null) "vmalloc" else "vmalloc_noprof"
        val expected = mapOf(
            allocator to "f*v(i8:64;)", "vfree" to "fv(*v;)",
            "xz_dec_init" to "f*sxz_dec(e4u{XZ_SINGLE=0;XZ_PREALLOC=1;XZ_DYNALLOC=2;};i4:32;)",
            "xz_dec_run" to "fe4u{XZ_OK=0;XZ_STREAM_END=1;XZ_UNSUPPORTED_CHECK=2;XZ_MEM_ERROR=3;XZ_MEMLIMIT_ERROR=4;XZ_FORMAT_ERROR=5;XZ_OPTIONS_ERROR=6;XZ_DATA_ERROR=7;XZ_BUF_ERROR=8;}(*sxz_dec;*sxz_buf;)",
            "xz_dec_end" to "fv(*sxz_dec;)",
            "set_memory_ro" to "fi4:16777248(i8:64;i4:16777248;)",
            "set_memory_rw" to "fi4:16777248(i8:64;i4:16777248;)",
        )
        require(UltraKernelBtf.signatures(kernel, symbols, expected.keys, emptySet()) == expected) {
            "ULTRA_KERNEL_COMPRESSED_SOURCE_ABI"
        }
        val members = listOf("in", "in_pos", "in_size", "out", "out_pos", "out_size")
        val layout = UltraKernelBtf.selectedStructure(kernel, symbols, "xz_buf", members.toSet())
        require(layout != null && layout.bytes == 48 && layout.members.keys == members.toSet() &&
            members.withIndex().all { (index, name) ->
                val member = layout.members.getValue(name)
                member.offset == index * 8 && member.bytes == 8 &&
                    member.signature == if (name in setOf("in", "out")) "*i1:8" else "i8:64"
            }) { "ULTRA_KERNEL_COMPRESSED_SOURCE_BUFFER_ABI" }
        fun offset(name: String) = symbols.offsetOf(name)
            ?: error("ULTRA_KERNEL_COMPRESSED_SOURCE_IMPORT:$name")
        return Api(offset(allocator), offset("vfree"), offset("xz_dec_init"), offset("xz_dec_run"),
            offset("xz_dec_end"), offset("set_memory_ro"), offset("set_memory_rw"))
    }

    /** Only the unused tail of a static EFI header qualifies; it is data, never executable code. */
    fun headerPadding(kernel: ByteArray, symbols: UltraKernelSymbols): IntRange? {
        val stop = symbols.offsetOf("_stext") ?: return null
        if (stop < 512 || stop > kernel.size || stop % 4096 != 0 ||
            symbols.offsetOf("_text") != 0 || kernel.size < 64) return null
        val b = ByteBuffer.wrap(kernel).order(ByteOrder.LITTLE_ENDIAN)
        fun u16(at: Int) = b.getShort(at).toInt() and 65535
        if (u16(0) != 0x5a4d || b.getInt(56) != 0x644d5241) return null
        val pe = b.getInt(60)
        if (pe < 64 || pe > stop - 24 || b.getInt(pe) != 0x4550 || u16(pe + 4) != 0xaa64 ||
            b.getInt(pe + 12) != 0 || b.getInt(pe + 16) != 0) return null
        val count = u16(pe + 6)
        val optionalBytes = u16(pe + 20)
        val optional = pe + 24
        if (count !in 1..16 || optionalBytes < 112 || optionalBytes > stop - optional ||
            u16(optional) != 0x20b || b.getInt(optional + 60) != stop ||
            b.getInt(optional + 16) !in stop until kernel.size) return null
        val directories = b.getInt(optional + 108)
        if (directories < 0 || directories > (optionalBytes - 112) / 8) return null
        // Nonempty directories may refer to header data. Leave that unfamiliar layout intact.
        for (i in 0 until directories)
            if (b.getLong(optional + 112 + i * 8) != 0L) return null
        val table = optional + optionalBytes
        if (count > (stop - table) / 40) return null
        for (i in 0 until count) {
            val at = table + i * 40
            val rva = b.getInt(at + 12)
            val bytes = b.getInt(at + 16)
            val raw = b.getInt(at + 20)
            if (rva < stop || raw < stop || bytes < 0 || raw.toLong() + bytes > kernel.size ||
                b.getInt(at + 24) != 0 || b.getInt(at + 28) != 0 ||
                u16(at + 32) != 0 || u16(at + 34) != 0) return null
        }
        val start = (table + count * 40 + 3) and -4
        if (start >= stop || symbols.hasSymbolIn(start, stop)) return null
        for (at in start until stop step 4) {
            val word = UltraKernelA64.le32Bits(kernel, at)
            if (word != 0 && word != UltraKernelA64.NOP) return null
        }
        return start until stop
    }

    /** Linker alignment after the complete init unwind table; source data only, before free_initmem. */
    fun initTextPadding(kernel: ByteArray, symbols: UltraKernelSymbols): IntRange? {
        fun boundary(vararg names: String) = names.flatMap(symbols::offsetsOf).distinct().singleOrNull()
        val begin = boundary("__init_begin") ?: return null
        val frameBegin = boundary("__eh_frame_start", "__pi___eh_frame_start") ?: return null
        val start = boundary("__eh_frame_end", "__pi___eh_frame_end") ?: return null
        val stop = boundary("__inittext_end", "__pi___inittext_end") ?: return null
        if (boundary("__initdata_begin", "__pi___initdata_begin") != stop ||
            begin < 0 || begin > frameBegin || frameBegin >= start || start >= stop || stop > kernel.size ||
            start % 4 != 0 || stop % 65536 != 0 || stop - start >= 65536 ||
            symbols.hasSymbolIn(start + 1, stop)) return null
        for (at in start until stop) if (kernel[at] != 0.toByte()) return null
        return start until stop
    }

    /** Linker alignment after the last relocation table, live until free_initmem after our boot call. */
    fun initDataPadding(kernel: ByteArray, symbols: UltraKernelSymbols): IntRange? {
        fun boundary(vararg names: String) = names.flatMap(symbols::offsetsOf).distinct().singleOrNull()
        val begin = boundary("__initdata_begin") ?: return null
        val relaStart = boundary("__rela_start", "__pi_rela_start") ?: return null
        val relaEnd = boundary("__rela_end", "__pi_rela_end") ?: return null
        val relrStart = boundary("__relr_start", "__pi_relr_start") ?: return null
        val relrEnd = boundary("__relr_end", "__pi_relr_end") ?: return null
        val stop = boundary("__init_end") ?: return null
        if (boundary("__initdata_end") != stop || boundary("_data") != stop) return null
        if (begin < 0 || begin > relaStart || relaStart > relaEnd || relaEnd > relrStart ||
            relrStart > relrEnd || relrEnd >= stop || stop > kernel.size ||
            relrEnd % 4 != 0 || stop % 65536 != 0 || stop - relrEnd >= 65536 ||
            symbols.hasSymbolIn(relrEnd + 1, stop)) return null
        for (at in relrEnd until stop) if (kernel[at] != 0.toByte()) return null
        return relrEnd until stop
    }

    /** Invoked once after kernel_init_freeable. Calls are direct and use the target's verified ABI. */
    fun bootStart(at: Int, native: Int, start: Int, anchor: Int, table: Int, chunks: Int,
                  encodedBytes: Int, sourceBytes: Int, pageShift: Int, api: Api): ByteArray {
        require(chunks > 0 && encodedBytes > 0 && sourceBytes in 4..1048576 && sourceBytes % 4 == 0 &&
            pageShift in setOf(12, 14, 16)) { "ULTRA_KERNEL_COMPRESSED_SOURCE_BOOT_ARGUMENTS" }
        val a = UltraKernelAsm(at)
        // Fixed-width immediates keep reservation size independent of the final placement.
        fun immediate(register: Int, value: Int) {
            a.emit(UltraKernelA64.movz(register, value and 65535, sf = 0))
            a.emit(UltraKernelA64.movk(register, value ushr 16, 16, sf = 0))
        }
        fun address(register: Int, value: Int) {
            a.emit(UltraKernelA64.encodeAdrp(a.here().toLong(), value.toLong(), register))
            a.emit(UltraKernelA64.addImm(register, register, value and 4095))
        }
        fun move(to: Int, from: Int) = a.emit(UltraKernelA64.movReg(to, from))
        fun stack(op: String, register: Int, offset: Int) = a.emit(UltraKernelA64.ldAuto(op, register, 31, offset, 8))
        val page = 1 shl pageShift
        val pages = (sourceBytes + page - 1) / page
        a.emit(UltraKernelA64.stpPre(29, 30, 31, -18)) // 144 bytes, SP remains 16-byte aligned.
        for ((offset, pair) in listOf(2 to (19 to 20), 4 to (21 to 22), 6 to (23 to 24)))
            a.emit(UltraKernelA64.pair("stp", pair.first, pair.second, 31, offset, true, 2))
        a.blAbs(native)
        a.emit(UltraKernelA64.pair("stp", 0, 1, 31, 8, true, 2))
        immediate(0, (encodedBytes + page - 1) and -page)
        a.blAbs(api.allocate)
        move(19, 0)
        a.cbz(19, "done")
        immediate(0, pages * page)
        a.blAbs(api.allocate)
        move(20, 0)
        a.cbz(20, "free-input")
        address(22, table)
        address(24, 0)
        immediate(23, chunks)
        move(9, 19)
        a.mark("chunk")
        a.emit(UltraKernelA64.pair("ldp", 10, 11, 22, 0, false, 2))
        a.emit(UltraKernelA64.addReg(10, 24, 10))
        a.mark("copy")
        a.emit(UltraKernelA64.ldImm9("ldrb", 12, 10, 1, 1, 1))
        a.emit(UltraKernelA64.ldImm9("strb", 12, 9, 1, 1, 1))
        a.emit(UltraKernelA64.addImm(11, 11, 1, sf = 0, sub = true, setFlags = true))
        a.bCond(UltraKernelA64.NE, "copy")
        a.emit(UltraKernelA64.addImm(22, 22, 8))
        a.emit(UltraKernelA64.addImm(23, 23, 1, sf = 0, sub = true, setFlags = true))
        a.bCond(UltraKernelA64.NE, "chunk")
        immediate(0, 0) // XZ_SINGLE: the complete output buffer is the dictionary.
        immediate(1, 0)
        a.blAbs(api.initialize)
        move(21, 0)
        a.cbz(21, "free-output")
        stack("str", 19, 80)
        stack("str", 31, 88)
        immediate(9, encodedBytes); stack("str", 9, 96)
        stack("str", 20, 104)
        stack("str", 31, 112)
        immediate(9, sourceBytes); stack("str", 9, 120)
        a.emit(UltraKernelA64.addImm(1, 31, 80))
        a.blAbs(api.run)
        move(23, 0)
        move(0, 21)
        a.blAbs(api.end)
        a.emit(UltraKernelA64.cmpImm(23, 1, sf = 0)) // XZ_STREAM_END, not a partial decode.
        a.bCond(UltraKernelA64.NE, "free-output")
        for ((offset, size) in listOf(88 to encodedBytes, 112 to sourceBytes)) {
            stack("ldr", 9, offset); immediate(10, size)
            a.emit(UltraKernelA64.cmpReg(9, 10))
            a.bCond(UltraKernelA64.NE, "free-output")
        }
        move(9, 20)
        immediate(10, 0)
        immediate(11, sourceBytes / 4)
        a.mark("unfilter")
        a.emit(UltraKernelA64.ldAuto("ldr", 12, 9, 0, 4))
        a.emit(UltraKernelA64.ubfx(13, 12, 26, 6, sf = 0))
        a.emit(UltraKernelA64.cmpImm(13, 0x25, sf = 0))
        a.bCond(UltraKernelA64.NE, "next-word")
        a.emit(UltraKernelA64.ubfx(13, 12, 0, 26, sf = 0))
        a.emit(UltraKernelA64.addReg(13, 13, 10, sf = 0, sub = true))
        a.emit(UltraKernelA64.ubfx(13, 13, 0, 26, sf = 0))
        immediate(14, 0x94000000.toInt())
        a.emit(UltraKernelA64.orrReg(12, 13, 14, sf = 0))
        a.emit(UltraKernelA64.ldAuto("str", 12, 9, 0, 4))
        a.mark("next-word")
        a.emit(UltraKernelA64.addImm(9, 9, 4))
        a.emit(UltraKernelA64.addImm(10, 10, 1, sf = 0))
        a.emit(UltraKernelA64.cmpReg(10, 11, sf = 0))
        a.bCond(UltraKernelA64.CC, "unfilter")
        move(0, 20); immediate(1, pages)
        a.blAbs(api.readOnly)
        a.cbnz(0, "restore-output", sf = false)
        address(0, anchor); move(1, 20); immediate(2, sourceBytes)
        a.blAbs(start)
        a.mark("restore-output")
        move(0, 20); immediate(1, pages)
        a.blAbs(api.readWrite)
        // A failed permission rollback leaves the allocation retained; never free uncertain pages.
        a.cbnz(0, "free-input", sf = false)
        a.mark("free-output")
        move(0, 20); a.blAbs(api.release)
        a.mark("free-input")
        move(0, 19); a.blAbs(api.release)
        a.mark("done")
        a.emit(UltraKernelA64.pair("ldp", 0, 1, 31, 8, true, 2))
        for ((offset, pair) in listOf(2 to (19 to 20), 4 to (21 to 22), 6 to (23 to 24)))
            a.emit(UltraKernelA64.pair("ldp", pair.first, pair.second, 31, offset, true, 2))
        a.emit(UltraKernelA64.ldpPost(29, 30, 31, 18))
        a.emit(UltraKernelA64.RET)
        return a.finish()
    }
}
