package dev.maplesu.manager.ultrakernel

/** The EFI tail is usable at late boot only when the Image mapping and reservation retain it. */
internal object UltraKernelHeaderRetention {
    private data class Address(val at: Int, val bytes: Int, val register: Int, val value: Int)

    fun plan(kernel: ByteArray, symbols: UltraKernelSymbols,
             occupied: List<UltraKernelPlan.PatchRecord>, headerEnd: Int): List<UltraKernelPlan.PatchRecord> {
        fun fail(detail: String): Nothing = throw UltraKernelGenerateException(
            UltraKernelGenerateCodes.CAVE_UNAVAILABLE, "MANAGER_CLAIM:header_retention:$detail")
        fun symbol(name: String) = symbols.memoryOffsetOf(name) ?: fail("symbol=$name")
        val text = symbol("_text")
        val start = symbol("_stext")
        val end = symbol("_end")
        if (text != 0 || start != headerEnd || start <= text || start % 4096 != 0)
            fail("range=$text..$start:$headerEnd")
        fun body(name: String): IntRange {
            val first = symbols.offsetsOf(name).singleOrNull() ?: fail("function=$name")
            val last = symbols.nextOffset(first) ?: fail("function_end=$name")
            if (first < 0 || first % 4 != 0 || last % 4 != 0 || last <= first ||
                last > kernel.size || last - first > 65536) fail("function_range=$name")
            return first until last
        }
        fun word(at: Int) = UltraKernelA64.le32Bits(kernel, at)
        fun call(at: Int, target: Int) = UltraKernelA64.isBl(word(at)) &&
            at.toLong() + UltraKernelA64.signExtend((word(at) and 0x03ffffff).toLong(), 26) * 4 == target.toLong()
        fun addresses(range: IntRange, stop: Int) = (range.first until stop step 4).mapNotNull { at ->
            address(kernel, at, minOf(stop, range.last + 1))
        }
        val flows = hashMapOf<IntRange, Map<Int, List<Int>>>()
        fun reference(range: IntRange, stop: Int, register: Int, values: Set<Int>): Address? {
            val incoming = flows.getOrPut(range) { predecessors(kernel, range) }
            return addresses(range, stop).filter { origin ->
                origin.value in values && source(kernel, range.first, incoming, stop, register, origin)
            }.singleOrNull()
        }

        val mappingCopies = hashMapOf<Int, Int>()
        val mappingStarts = if (symbols.offsetOf("map_kernel_segment") == null &&
            symbols.offsetOf("__pi_map_kernel") != null) {
            val mapping = body("__pi_map_kernel")
            val mapper = symbol("__pi_map_range")
            val mapCall = (mapping step 4).firstOrNull { call(it, mapper) } ?: fail("pi_map_call")
            val first = reference(mapping, mapCall, 3, setOf(text, start)) ?: fail("pi_map_start")
            val last = addresses(mapping, mapCall).filter {
                it.value == if (first.value == text) start else symbol("_etext")
            }.singleOrNull()
                ?: fail("pi_map_end")
            // PI either maps the header separately or starts with the text range.
            // Both virtual bounds must share the relocation and virtual-index mask.
            data class Bound(val relocation: Int, val mask: Int, val register: Int, val at: Int)
            fun bound(origin: Address, argument: Int): Bound {
                val add = (origin.at + origin.bytes until mapCall step 4).filter { at ->
                    val w = word(at)
                    w and 0xffe0fc00.toInt() == 0x8b000000.toInt() &&
                        ((w ushr 16) and 31) == origin.register &&
                        held(kernel, origin.register, origin.at + origin.bytes, at) &&
                        dominates(kernel, mapping, origin.at, at)
                }.singleOrNull() ?: fail("pi_map_add=$argument")
                val value = word(add) and 31
                val relocation = (word(add) ushr 5) and 31
                val mask = (add + 4 until mapCall step 4).filter { at ->
                    val w = word(at)
                    // AND Xarg, Xvalue, #(2^VA_BITS-1), VA_BITS 39..52.
                    w and 0xffc00000.toInt() == 0x92400000.toInt() &&
                        ((w ushr 16) and 63) == 0 && ((w ushr 10) and 63) in 38..51 &&
                        (w and 31) == argument && ((w ushr 5) and 31) == value &&
                        held(kernel, value, add + 4, at) && held(kernel, argument, at + 4, mapCall) &&
                        dominates(kernel, mapping, add, at) && dominates(kernel, mapping, at, mapCall)
                }.singleOrNull() ?: fail("pi_map_mask=$argument")
                return Bound(relocation, word(mask) and 0xfffffc00.toInt(), value, add)
            }
            val firstBound = bound(first, 1)
            val lastBound = bound(last, 2)
            if (firstBound.relocation != lastBound.relocation || firstBound.mask != lastBound.mask ||
                !held(kernel, firstBound.relocation, minOf(first.at, last.at), mapCall)) fail("pi_map_relocation")
            if (first.value == text) emptyList() else {
                fun sharedBound(stop: Int, argument: Int, bound: Bound) =
                    (mapCall + 4 until stop step 4).any { at ->
                        val w = word(at)
                        w and 0xfffffc00.toInt() == bound.mask && (w and 31) == argument &&
                            ((w ushr 5) and 31) == bound.register &&
                            held(kernel, bound.register, bound.at + 4, at) &&
                            held(kernel, argument, at + 4, stop) &&
                            dominates(kernel, mapping, bound.at, at) && dominates(kernel, mapping, at, stop)
                    }
                // Later text clear/remap calls reuse the virtual bounds. Their separately
                // constructed physical start must move with those bounds to avoid aliasing.
                val remaps = (mapCall + 4 until mapping.last + 1 step 4).mapNotNull { at ->
                    if (!call(at, mapper)) return@mapNotNull null
                    val sameStart = sharedBound(at, 1, firstBound)
                    val physical = reference(mapping, at, 3, setOf(start))
                    if (!sameStart && physical == null) return@mapNotNull null
                    if (!sameStart || physical == null) fail("pi_remap_start=${at.toString(16)}")
                    if (!sharedBound(at, 2, lastBound)) fail("pi_remap_end=${at.toString(16)}")
                    "mapping_remap_${at.toString(16)}" to physical
                }
                (listOf("mapping" to first) + remaps).distinctBy { it.second.at }
            }
        } else {
            val mapping = body(if (symbols.offsetOf("map_kernel") != null) "map_kernel" else "paging_init")
            val segment = symbol("map_kernel_segment")
            val mapCall = (mapping step 4).firstOrNull { call(it, segment) } ?: fail("map_call")
            val mapStart = reference(mapping, mapCall, 1, setOf(text, start)) ?: fail("map_start")
            reference(mapping, mapCall, 2, setOf(symbol("_etext"))) ?: fail("map_end")
            if ((mapStart.at + mapStart.bytes until mapCall step 4).any { branches(word(it)) })
                fail("map_control_flow")
            if (mapStart.value != text && mapStart.register != 1) {
                // The cached _stext can also feed an inlined map_mem. Widen only
                // this call's argument; changing the cache corrupts later aliases.
                val copy = (mapStart.at + mapStart.bytes until mapCall step 4).filter { at ->
                    word(at) == UltraKernelA64.movReg(1, mapStart.register) &&
                        held(kernel, mapStart.register, mapStart.at + mapStart.bytes, at) &&
                        held(kernel, 1, at + 4, mapCall)
                }.singleOrNull() ?: fail("map_argument_copy")
                mappingCopies[mapStart.at] = copy
            }
            listOf("mapping" to mapStart)
        }

        val reservation = body("arm64_memblock_init")
        val reserve = symbol("memblock_reserve")
        val voffset = symbol("kimage_voffset")
        val reserveStarts = (reservation step 4).filter { call(it, reserve) }.mapNotNull { at ->
            if (at < reservation.first + 12) return@mapNotNull null
            val size = word(at - 8)
            val physical = word(at - 4)
            // Existing arguments must be (base-kimage_voffset, _end-base), base = _text or _stext.
            if (size and 0xffe0fc1f.toInt() != 0xcb000001.toInt() ||
                physical and 0xffe0fc1f.toInt() != 0xcb000000.toInt()) return@mapNotNull null
            val baseRegister = (size ushr 16) and 31
            if (((physical ushr 5) and 31) != baseRegister) return@mapNotNull null
            val base = reference(reservation, at - 8, baseRegister, setOf(text, start))
                ?: return@mapNotNull null
            val endRegister = (size ushr 5) and 31
            if (endRegister !in 19..28 || reference(reservation, at - 8, endRegister, setOf(end)) == null)
                return@mapNotNull null
            val loadAt = if (base.at + base.bytes == at - 8) base.at - 4 else at - 12
            if (loadAt < reservation.first) return@mapNotNull null
            val load = word(loadAt)
            if (load and 0xffc00000.toInt() != 0xf9400000.toInt() ||
                (load and 31) != ((physical ushr 16) and 31)) return@mapNotNull null
            val pageRegister = (load ushr 5) and 31
            val displacement = ((load ushr 10) and 4095) * 8
            reference(reservation, loadAt, pageRegister, setOf(voffset - displacement))
                ?: return@mapNotNull null
            base
        }
        val reserveStart = reserveStarts.singleOrNull() ?: fail("kernel_reservation")
        return (mappingStarts + ("reservation" to reserveStart)).mapNotNull { (role, old) ->
            if (old.value == text) return@mapNotNull null
            val at = mappingCopies[old.at] ?: old.at
            val bytes = if (at == old.at) old.bytes else 4
            if (occupied.any { it.offset < at + bytes && at < it.offset + it.length })
                fail("occupied=$role")
            val replacement = kernel.copyOfRange(at, at + bytes)
            val instruction = if (at != old.at) {
                val delta = old.value - text
                val shifted = delta > 4095 && delta % 4096 == 0
                val immediate = if (shifted) delta / 4096 else delta
                if (immediate !in 0..4095) fail("map_argument_delta")
                UltraKernelA64.addImm(1, old.register, immediate, sub = true) or
                    (if (shifted) 1 shl 22 else 0)
            } else if (old.bytes == 8)
                UltraKernelA64.encodeAdrp(old.at.toLong(), text.toLong(), old.register)
            else UltraKernelA64.encodeAdr(old.at.toLong(), text.toLong(), old.register)
            UltraKernelA64.writeLe32(replacement, 0, instruction.toLong())
            if (at == old.at && old.bytes == 8) UltraKernelA64.writeLe32(replacement, 4,
                UltraKernelA64.addImm(old.register, old.register, text and 4095).toLong())
            UltraKernelPlan.PatchRecord("manager_claim:header_$role", at.toLong(),
                kernel.copyOfRange(at, at + bytes), replacement)
        }
    }

    private fun address(kernel: ByteArray, at: Int, stop: Int): Address? {
        val word = UltraKernelA64.le32Bits(kernel, at)
        if (!UltraKernelA64.isAdr(word) && !UltraKernelA64.isAdrp(word)) return null
        val immediate = (((word ushr 5) and 0x7ffff).toLong() shl 2) or ((word ushr 29) and 3).toLong()
        val delta = UltraKernelA64.signExtend(immediate, 21)
        val register = word and 31
        if (UltraKernelA64.isAdr(word)) return Address(at, 4, register, Math.toIntExact(at + delta))
        var value = (at.toLong() and -4096L) + (delta shl 12)
        var bytes = 4
        if (at + 8 <= stop) {
            val add = UltraKernelA64.le32Bits(kernel, at + 4)
            if (add and 0xffc003ff.toInt() == (0x91000000.toInt() or (register shl 5) or register)) {
                value += (add ushr 10) and 4095
                bytes = 8
            }
        }
        // A lone ADRP is a page address; an ADRP+ADD is the complete Image address.
        return Address(at, bytes, register, Math.toIntExact(value))
    }

    private fun branches(word: Int): Boolean = word and 0x7c000000 == 0x14000000 ||
        word and 0xff000010.toInt() == 0x54000000 || word and 0x7e000000 == 0x34000000 ||
        word and 0x7e000000 == 0x36000000 || word and 0xfe000000.toInt() == 0xd6000000.toInt()

    /** Only live instruction paths contribute; RET, BR and BRK end the current path. */
    private fun predecessors(kernel: ByteArray, range: IntRange): Map<Int, List<Int>> {
        val incoming = hashMapOf<Int, MutableList<Int>>()
        val outgoing = hashMapOf<Int, MutableList<Int>>()
        fun edge(from: Int, target: Int) {
            if (target in range && target % 4 == 0) {
                incoming.getOrPut(target) { arrayListOf() }.add(from)
                outgoing.getOrPut(from) { arrayListOf() }.add(target)
            }
        }
        for (at in range step 4) {
            val w = UltraKernelA64.le32Bits(kernel, at)
            when {
                w and 0xfc000000.toInt() == 0x14000000 ->
                    edge(at, at + ((w shl 6) shr 4))
                w and 0xff000010.toInt() == 0x54000000 || w and 0x7e000000 == 0x34000000 -> {
                    edge(at, at + (((w ushr 5 and 0x7ffff) shl 13) shr 11))
                    edge(at, at + 4)
                }
                w and 0x7e000000 == 0x36000000 -> {
                    edge(at, at + (((w ushr 5 and 0x3fff) shl 18) shr 16))
                    edge(at, at + 4)
                }
                w and 0xfffffc1f.toInt() == 0xd65f0000.toInt() ||
                    w and 0xfffffc1f.toInt() == 0xd61f0000.toInt() ||
                    w and 0xffe0001f.toInt() == 0xd4200000.toInt() -> Unit
                else -> edge(at, at + 4)
            }
        }
        val reachable = hashSetOf<Int>()
        val pending = java.util.ArrayDeque<Int>()
        pending.add(range.first)
        while (pending.isNotEmpty()) {
            val at = pending.removeFirst()
            if (!reachable.add(at)) continue
            outgoing[at].orEmpty().forEach { pending.add(it) }
        }
        return reachable.associateWith { at -> incoming[at].orEmpty().filter { it in reachable } }
    }

    /** Every live predecessor must pass the construction, including out-of-line cold blocks. */
    private fun dominates(kernel: ByteArray, range: IntRange, origin: Int, stop: Int): Boolean {
        val incoming = predecessors(kernel, range)
        if (origin !in incoming || stop !in incoming) return false
        val pending = java.util.ArrayDeque<Int>()
        val visited = hashSetOf<Int>()
        var reached = false
        pending.add(stop)
        while (pending.isNotEmpty()) {
            val at = pending.removeFirst()
            if (!visited.add(at)) continue
            if (at == origin) { reached = true; continue }
            val previous = incoming[at].orEmpty()
            if (at == range.first || previous.isEmpty()) return false
            previous.forEach { pending.add(it) }
        }
        return reached
    }

    /** Trace exact MOV save/restore chains on every live path to the same address construction. */
    private fun source(kernel: ByteArray, entry: Int, incoming: Map<Int, List<Int>>, stop: Int,
                       register: Int, origin: Address): Boolean {
        if (register == 31 || stop !in incoming) return false
        val last = origin.at + origin.bytes - 4
        if (origin.bytes == 8 && incoming[last] != listOf(origin.at)) return false
        val pending = java.util.ArrayDeque<Pair<Int, Int>>()
        val visited = hashSetOf<Pair<Int, Int>>()
        var reached = false
        pending.add(stop to register)
        while (pending.isNotEmpty()) {
            val state = pending.removeFirst()
            if (!visited.add(state)) continue
            if (visited.size > 65536 || state.first == entry) return false
            val previous = incoming[state.first].orEmpty()
            if (previous.isEmpty()) return false
            for (at in previous) {
                if (at == last && state.second == origin.register) { reached = true; continue }
                val w = UltraKernelA64.le32Bits(kernel, at)
                val value = if (w and 0xffe0ffe0.toInt() == 0xaa0003e0.toInt() &&
                    w and 31 == state.second) w ushr 16 and 31 else {
                    if (!held(kernel, state.second, at, at + 4)) return false
                    state.second
                }
                if (value == 31) return false
                pending.add(at to value)
            }
        }
        return reached
    }

    /** Calls preserve the existing callee-saved address registers; all other writes must classify. */
    private fun held(kernel: ByteArray, register: Int, from: Int, stop: Int): Boolean {
        for (at in from until stop step 4) {
            val w = UltraKernelA64.le32Bits(kernel, at)
            val rd = w and 31
            val rn = (w ushr 5) and 31
            when {
                UltraKernelA64.isBl(w) -> if (register !in 19..28) return false
                // A compiler-scheduled ADD Xr, Xr, #0 preserves the page address.
                w and 0xfffffc00.toInt() == 0x91000000.toInt() && rd == rn -> Unit
                branches(w) || w and 0xfffff01f.toInt() == 0xd503201f.toInt() ||
                    w and 0xfffff01f.toInt() == 0xd503301f.toInt() ||
                    w and 0xfff80000.toInt() == 0xd5080000.toInt() ||
                    w and 0xffe0001f.toInt() == 0xd4200000.toInt() -> Unit
                w and 0x3a000000 == 0x28000000 -> {
                    if (w and (1 shl 22) != 0 && (rd == register || ((w ushr 10) and 31) == register)) return false
                    if (((w ushr 23) and 3) in setOf(1, 3) && rn == register) return false
                }
                w and 0x3b000000 == 0x39000000 -> if (w and (3 shl 22) != 0 && rd == register) return false
                w and 0x3b200c00 == 0x38200800 -> if (w and (3 shl 22) != 0 && rd == register) return false
                w and 0x3b200000 == 0x38000000 -> {
                    if (w and (3 shl 22) != 0 && rd == register) return false
                    if (((w ushr 10) and 3) in setOf(1, 3) && rn == register) return false
                }
                UltraKernelA64.isAdr(w) || UltraKernelA64.isAdrp(w) ||
                    w and 0x1c000000 == 0x10000000 || w and 0x0e000000 == 0x0a000000 ||
                    w and 0xfff00000.toInt() == 0xd5300000.toInt() -> if (rd == register) return false
                else -> return false
            }
        }
        return true
    }
}
