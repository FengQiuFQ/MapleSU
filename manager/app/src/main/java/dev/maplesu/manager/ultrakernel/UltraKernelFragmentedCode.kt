package dev.maplesu.manager.ultrakernel

/** Relocate build-owned tiny-model A64 support without executing data or splitting its objects. */
internal object UltraKernelFragmentedCode {
    data class Fragment(val offset: Int, val bytes: ByteArray)
    data class Placed(val addresses: IntArray, val fragments: List<Fragment>) {
        fun address(offset: Int): Int = addresses[offset]
        val first get() = fragments.minOf { it.offset }
        val end get() = fragments.maxOf { it.offset + it.bytes.size }
    }
    private data class Unit(val start: Int, val bytes: Int, val outputBytes: Int, val code: Boolean)
    private data class Block(val offset: Int, val bytes: Int, val units: List<Unit>)

    fun place(binary: ByteArray, entries: Set<Int>, reserve: (Int) -> Pair<Int, Int>): Placed {
        fun fail(): Nothing = error("ULTRA_KERNEL_SUPPORT_FRAGMENT_INSTRUCTION")
        require(binary.isNotEmpty() && binary.size % 4 == 0 && entries.isNotEmpty()) {
            "ULTRA_KERNEL_SUPPORT_FRAGMENT_INPUT"
        }
        fun word(at: Int) = UltraKernelA64.le32Bits(binary, at)
        fun displacement(w: Int, bits: Int, shift: Int = 5) =
            (UltraKernelA64.signExtend((w ushr shift).toLong() and ((1L shl bits) - 1), bits) * 4).toInt()
        fun branch(w: Int) = w and 0x7c000000 == 0x14000000
        fun conditional(w: Int) = w and 0xff000010.toInt() == 0x54000000
        fun compare(w: Int) = w and 0x7e000000 == 0x34000000
        fun test(w: Int) = w and 0x7e000000 == 0x36000000
        fun address(at: Int, w: Int) = at + UltraKernelA64.signExtend(
            (((w ushr 5) and 0x7ffff).toLong() shl 2) or ((w ushr 29) and 3).toLong(), 21).toInt()
        val code = sortedSetOf<Int>()
        val pending = ArrayDeque<Int>().apply { addAll(entries) }
        while (pending.isNotEmpty()) {
            val at = pending.removeFirst()
            if (at < 0 || at % 4 != 0 || at > binary.size - 4) fail()
            if (!code.add(at)) continue
            val w = word(at)
            if (UltraKernelA64.isAdrp(w) || w and 0x3b000000 == 0x18000000 ||
                w and 0xff000010.toInt() == 0x54000010) fail()
            // Do not infer fallthrough for unfamiliar authenticated branches or exception returns.
            if (w and 0xfe000000.toInt() == 0xd6000000.toInt() &&
                w and 0xfffffc1f.toInt() !in setOf(0xd61f0000.toInt(), 0xd63f0000.toInt(), 0xd65f0000.toInt()) &&
                w != 0xd65f0bff.toInt() && w != 0xd65f0fff.toInt()) fail()
            when {
                branch(w) -> {
                    pending.add(at + displacement(w, 26, 0))
                    if (UltraKernelA64.isBl(w)) pending.add(at + 4)
                }
                conditional(w) || compare(w) || test(w) -> {
                    pending.add(at + displacement(w, if (test(w)) 14 else 19))
                    if (!conditional(w) || w and 15 < 14) pending.add(at + 4)
                }
                w and 0xfffffc1f.toInt() == 0xd65f0000.toInt() || // RET
                    w == 0xd65f0bff.toInt() || w == 0xd65f0fff.toInt() || // RETAA/RETAB
                    w and 0xfffffc1f.toInt() == 0xd61f0000.toInt() || // BR
                    w and 0xffe0001f.toInt() == 0xd4200000.toInt() -> {}
                else -> pending.add(at + 4)
            }
        }
        // ADR references are either existing entry points or contiguous literal objects.
        for (at in code) if (UltraKernelA64.isAdr(word(at))) {
            val target = address(at, word(at))
            require(target in binary.indices && (target !in code || target in entries)) {
                "ULTRA_KERNEL_SUPPORT_FRAGMENT_ADDRESS"
            }
            require(target % 4 != 0 || target > binary.size - 4 || word(target) != 0xd503245f.toInt() || target in code) {
                "ULTRA_KERNEL_SUPPORT_FRAGMENT_UNLISTED_ENTRY"
            }
        }
        val units = ArrayList<Unit>()
        var cursor = 0
        while (cursor < binary.size) {
            if (cursor in code) {
                val w = word(cursor)
                units += Unit(cursor, 4, if (conditional(w) || compare(w) || test(w) || UltraKernelA64.isAdr(w)) 8 else 4, true)
                cursor += 4
            } else {
                val end = code.firstOrNull { it > cursor } ?: binary.size
                units += Unit(cursor, end - cursor, end - cursor, false); cursor = end
            }
        }
        // Keep every externally callable entry adjacent to its original KCFI type prefix.
        val groups = ArrayList<MutableList<Unit>>()
        for (unit in units) {
            if (unit.start in entries && unit.start != 0) groups.last().add(unit)
            else groups += mutableListOf(unit)
        }
        val addresses = IntArray(binary.size) { -1 }
        val blocks = ArrayList<Block>()
        var index = 0
        while (index < groups.size) {
            val remaining = groups.drop(index).sumOf { group -> group.sumOf { it.outputBytes } }
            val (offset, capacity) = reserve(minOf(1024, remaining + 4))
            require(offset >= 0 && offset % 4 == 0 && capacity >= 12 && capacity % 4 == 0) {
                "ULTRA_KERNEL_SUPPORT_FRAGMENT_CAPACITY"
            }
            val selected = ArrayList<Unit>()
            var used = 0
            while (index < groups.size) {
                val group = groups[index]
                val size = group.sumOf { it.outputBytes }
                if (size > capacity - 4 - used) break
                for (unit in group) {
                    repeat(unit.bytes) { addresses[unit.start + it] = offset + used + it }
                    selected += unit; used += unit.outputBytes
                }
                index++
            }
            require(selected.isNotEmpty()) { "ULTRA_KERNEL_SUPPORT_FRAGMENT_OBJECT_SIZE:at=${groups[index].first().start}:need=${groups[index].sumOf { it.outputBytes }}:capacity=$capacity" }
            blocks += Block(offset, capacity, selected)
        }
        fun mapped(old: Int): Int {
            require(old in addresses.indices && addresses[old] >= 0) { "ULTRA_KERNEL_SUPPORT_FRAGMENT_TARGET" }
            return addresses[old]
        }
        val fragments = blocks.mapIndexed { blockIndex, block ->
            val output = ByteArray(block.bytes)
            fun put(at: Int, w: Int) = UltraKernelA64.writeLe32(output, at - block.offset, w.toLong())
            var end = block.offset
            for (unit in block.units) {
                val at = mapped(unit.start)
                if (!unit.code) binary.copyInto(output, at - block.offset, unit.start, unit.start + unit.bytes)
                else {
                    val w = word(unit.start)
                    when {
                        branch(w) -> put(at, if (UltraKernelA64.isBl(w)) UltraKernelA64.encodeBl(at.toLong(),
                            mapped(unit.start + displacement(w, 26, 0)).toLong()) else UltraKernelA64.encodeB(at.toLong(),
                            mapped(unit.start + displacement(w, 26, 0)).toLong()))
                        conditional(w) && w and 15 >= 14 -> {
                            // AL and NV both mean always in A64 conditional branches.
                            put(at, UltraKernelA64.encodeB(at.toLong(), mapped(unit.start + displacement(w, 19)).toLong()))
                            put(at + 4, UltraKernelA64.NOP)
                        }
                        conditional(w) || compare(w) || test(w) -> {
                            val inverted = if (conditional(w)) (w xor 1) and 0xff00001f.toInt() or (2 shl 5)
                                else (w xor (1 shl 24)) and (if (test(w)) 0xfff8001f.toInt() else 0xff00001f.toInt()) or (2 shl 5)
                            put(at, inverted)
                            put(at + 4, UltraKernelA64.encodeB((at + 4).toLong(),
                                mapped(unit.start + displacement(w, if (test(w)) 14 else 19)).toLong()))
                        }
                        UltraKernelA64.isAdr(w) -> {
                            val target = mapped(address(unit.start, w)); val register = w and 31
                            put(at, UltraKernelA64.encodeAdrp(at.toLong(), target.toLong(), register))
                            put(at + 4, UltraKernelA64.addImm(register, register, target and 4095))
                        }
                        else -> put(at, w)
                    }
                }
                end = at + unit.outputBytes
            }
            if (blockIndex < blocks.lastIndex) put(end, UltraKernelA64.encodeB(end.toLong(), blocks[blockIndex + 1].offset.toLong()))
            Fragment(block.offset, output)
        }
        for (entry in entries) if (entry > 0) require(mapped(entry) - mapped(entry - 4) == 4) {
            "ULTRA_KERNEL_SUPPORT_FRAGMENT_CFI_PREFIX"
        }
        return Placed(addresses, fragments)
    }
}
