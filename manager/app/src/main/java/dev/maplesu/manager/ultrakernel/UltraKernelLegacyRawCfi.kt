package dev.maplesu.manager.ultrakernel

import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlinx.serialization.json.*

/** Linked cross-DSO membership and old native task caller facts, bound to their bytes. */
internal object UltraKernelLegacyRawCfi {
    data class CanonicalEntry(
        val symbol: String,
        val bodySymbol: String,
        val canonicalSymbol: String,
        val offset: Long,
        val branchOffset: Long,
        val branchWord: Int,
        val bodyDestination: Long,
        val bodyBytes: Long,
    ) {
        fun toJson(): JsonObject = buildJsonObject {
            put("symbol", canonicalSymbol)
            put("offset", offset)
            put("branchOffset", branchOffset)
            put("branchWord", branchWord.toLong() and 0xffffffffL)
            put("bodyDestination", bodyDestination)
        }
    }

    data class Member(
        val symbol: String,
        val canonical: CanonicalEntry,
        val typeIdHex: String,
        val targetCallsites: List<UltraKernelLegacyCfi.SlowpathCallsite>,
    ) {
        fun toJson(): JsonObject = buildJsonObject {
            put("symbol", symbol)
            put("canonical", canonical.toJson())
            put("typeIdHex", typeIdHex)
            put("targetCallsites", JsonArray(targetCallsites.map(::callsiteJson)))
            put("proof", "actual-linked-flat-ELF-checker-path")
            put("targetMachineRoleQualified", false)
            put("fullSemanticAbiQualified", false)
            put("runtimeOwnerQualified", false)
        }
    }

    class SharedChecker(elfBytes: ByteArray) {
        private val elf = LinkedElf(elfBytes.copyOf())
        val elfSha256: String = UltraKernelSpec.sha256(elf.bytes)
        val checkerOffset: Long = elf.symbol("__cfi_check").value
        val checkerBytes: Long = elf.symbol("__cfi_check").size

        init {
            require(checkerBytes in 4..Int.MAX_VALUE.toLong()) { "LEGACY_CFI_CHECKER_SIZE" }
            elf.offset(checkerOffset, checkerBytes.toInt(), true)
        }

        fun read(address: Long, size: Int): ByteArray = elf.read(address, size)

        fun canonical(logical: String): CanonicalEntry {
            val pattern = Regex(Regex.escape(logical) + """(?:\$[0-9a-f]{32})?""")
            val body = elf.symbols.filter { pattern.matches(it.name) && it.type == 2 &&
                it.section in 1 until elf.sections.size }.singleOrNull()
                ?: error("LEGACY_SHARED_BODY:$logical")
            require(body.size in 1..Int.MAX_VALUE.toLong()) { "LEGACY_SHARED_BODY_RANGE:$logical" }
            elf.offset(body.value, body.size.toInt(), true)
            val entry = elf.symbol(body.name + ".cfi_jt")
            elf.offset(entry.value, 4, true)
            require(entry.value and 3L == 0L) { "LEGACY_SHARED_CANONICAL_RANGE:$logical" }
            var branch = entry.value
            var instruction = elf.word(branch)
            if (instruction == 0xd503245f.toInt() || instruction == 0xd50324df.toInt()) {
                branch += 4
                instruction = elf.word(branch)
            }
            require(instruction and 0xfc000000.toInt() == 0x14000000) {
                "LEGACY_SHARED_CANONICAL_BRANCH:$logical"
            }
            val destination = branch + (instruction shl 6 shr 4).toLong()
            require(destination == body.value) { "LEGACY_SHARED_CANONICAL_BODY:$logical" }
            return CanonicalEntry(logical, body.name, entry.name, entry.value, branch,
                instruction, destination, body.size)
        }

        fun member(logical: String,
                   callsites: List<UltraKernelLegacyCfi.SlowpathCallsite>): Member {
            val canonical = canonical(logical)
            val ids = callsites.map { it.typeIdHex }.distinct().sorted()
            val accepted = ids.filter { accepts(typeId(it), canonical.offset) }.singleOrNull()
                ?: error("LEGACY_SHARED_TYPE_MEMBERSHIP:$logical")
            return Member(logical, canonical, accepted, callsites.filter { it.typeIdHex == accepted })
        }

        fun accepts(typeIdHex: String, target: Long): Boolean = accepts(typeId(typeIdHex), target)

        /** Follow the concrete native checker path; unsupported code retains its real failure. */
        fun accepts(typeId: Long, target: Long): Boolean {
            val registers = LongArray(31)
            registers[0] = typeId
            registers[1] = target
            var stack = 0x7000000000L
            var n = false
            var z = false
            var c = false
            var v = false
            fun get(index: Int, width: Int = 64, sp: Boolean = false): Long =
                (if (index == 31) if (sp) stack else 0L else registers[index]) and mask(width)
            fun put(index: Int, value: Long, width: Int = 64, sp: Boolean = false) {
                if (index == 31) { if (sp) stack = value and mask(width) }
                else registers[index] = value and mask(width)
            }
            fun flags(a: Long, b: Long, result: Long, width: Int, subtract: Boolean) {
                val sign = 1L shl (width - 1)
                z = result == 0L
                n = result and sign != 0L
                c = if (subtract) java.lang.Long.compareUnsigned(a, b) >= 0
                    else java.lang.Long.compareUnsigned(result, a) < 0
                v = (if (subtract) (a xor b) and (a xor result)
                    else (a xor b).inv() and (a xor result)) and sign != 0L
            }
            fun condition(code: Int): Boolean = when (code) {
                0 -> z; 1 -> !z; 2 -> c; 3 -> !c; 4 -> n; 5 -> !n; 6 -> v; 7 -> !v
                8 -> c && !z; 9 -> !c || z; 10 -> n == v; 11 -> n != v
                12 -> !z && n == v; 13 -> z || n != v; 14 -> true
                else -> error("LEGACY_CFI_CHECKER_CONDITION:$code")
            }
            var pc = checkerOffset
            val end = checkerOffset + checkerBytes
            repeat(4096) {
                if (pc < checkerOffset || pc >= end) return false
                val word = elf.word(pc)
                val rd = word and 31
                val rn = (word ushr 5) and 31
                val rm = (word ushr 16) and 31
                val width = if (word < 0) 64 else 32
                var following = pc + 4
                when {
                    word in checkerHints -> Unit
                    word and 0xfffffc1f.toInt() == 0xd65f0000.toInt() ||
                        word == 0xd65f0bff.toInt() || word == 0xd65f0fff.toInt() -> return true
                    word and 0xfc000000.toInt() == 0x14000000 ->
                        following = pc + (word shl 6 shr 4).toLong()
                    word and 0xfc000000.toInt() == 0x94000000.toInt() ||
                        word and 0xfffffc1f.toInt() == 0xd61f0000.toInt() ||
                        word and 0xfffffc1f.toInt() == 0xd63f0000.toInt() -> return false
                    word and 0xff000010.toInt() == 0x54000000 ->
                        if (condition(word and 15)) following = pc + sign((word ushr 5) and 0x7ffff, 19) * 4
                    word and 0x7e000000 == 0x34000000 -> {
                        val nonzero = word and 0x01000000 != 0
                        if ((get(rd, width) != 0L) == nonzero)
                            following = pc + sign((word ushr 5) and 0x7ffff, 19) * 4
                    }
                    word and 0x7e000000 == 0x36000000 -> {
                        val bit = ((word ushr 19) and 31) or ((word ushr 31) shl 5)
                        if ((get(rd) and (1L shl bit) != 0L) == (word and 0x01000000 != 0))
                            following = pc + sign((word ushr 5) and 0x3fff, 14) * 4
                    }
                    word and 0x9f000000.toInt() == 0x10000000 ||
                        word and 0x9f000000.toInt() == 0x90000000.toInt() -> {
                        val immediate = sign((((word ushr 5) and 0x7ffff) shl 2) or
                            ((word ushr 29) and 3), 21)
                        put(rd, if (word < 0) (pc and -4096L) + (immediate shl 12) else pc + immediate)
                    }
                    word and 0x1f800000 == 0x12800000 -> {
                        val shift = ((word ushr 21) and 3) * 16
                        require(shift < width) { "LEGACY_CFI_CHECKER_MOVE_WIDTH" }
                        val immediate = ((word ushr 5) and 0xffff).toLong() shl shift
                        val value = when ((word ushr 29) and 3) {
                            0 -> immediate.inv()
                            2 -> immediate
                            3 -> (get(rd, width) and (0xffffL shl shift).inv()) or immediate
                            else -> error("LEGACY_CFI_CHECKER_MOVE_OPCODE")
                        }
                        put(rd, value, width)
                    }
                    word and 0x1f000000 == 0x11000000 ||
                        word and 0x1f200000 == 0x0b000000 -> {
                        val immediate = word and 0x1f000000 == 0x11000000
                        val update = word and 0x20000000 != 0
                        val subtract = word and 0x40000000 != 0
                        val a = get(rn, width, immediate)
                        val b = if (immediate) ((word ushr 10) and 0xfff).toLong() shl
                            (if (word and 0x00400000 != 0) 12 else 0)
                        else shifted(get(rm, width), (word ushr 10) and 63,
                            (word ushr 22) and 3, width)
                        val value = (if (subtract) a - b else a + b) and mask(width)
                        if (update) flags(a, b, value, width, subtract)
                        put(rd, value, width, immediate && !update)
                    }
                    word and 0x1f000000 == 0x0a000000 ||
                        word and 0x1f800000 == 0x12000000 -> {
                        val a = get(rn, width)
                        val immediate = word and 0x1f800000 == 0x12000000
                        var b = if (immediate) bitMask(word, width).first
                            else shifted(get(rm, width), (word ushr 10) and 63,
                                (word ushr 22) and 3, width)
                        if (!immediate && word and 0x00200000 != 0) b = b.inv() and mask(width)
                        val opcode = (word ushr 29) and 3
                        val value = when (opcode) {
                            0, 3 -> a and b
                            1 -> a or b
                            else -> a xor b
                        }
                        if (opcode == 3) {
                            z = value == 0L; n = value and (1L shl (width - 1)) != 0L
                            c = false; v = false
                        }
                        put(rd, value, width)
                    }
                    word and 0x7f800000 == 0x13800000 -> {
                        val amount = (word ushr 10) and 63
                        require(amount < width && ((word ushr 22) and 1) == (word ushr 31)) {
                            "LEGACY_CFI_CHECKER_EXTRACT_WIDTH"
                        }
                        put(rd, if (amount == 0) get(rm, width) else
                            (get(rm, width) ushr amount) or (get(rn, width) shl (width - amount)), width)
                    }
                    word and 0x1f800000 == 0x13000000 -> {
                        val (writeMask, topMask) = bitMask(word, width, false)
                        val rotated = rotate(get(rn, width), (word ushr 16) and 63, width)
                        val bottom = rotated and writeMask
                        val value = when ((word ushr 29) and 3) {
                            0 -> (if (get(rn, width) and (1L shl ((word ushr 10) and 63)) != 0L)
                                topMask.inv() else 0L) or (bottom and topMask)
                            1 -> (get(rd, width) and topMask.inv()) or
                                (((get(rd, width) and writeMask.inv()) or bottom) and topMask)
                            2 -> bottom and topMask
                            else -> error("LEGACY_CFI_CHECKER_BITFIELD_OPCODE")
                        }
                        put(rd, value, width)
                    }
                    word and 0x7fe0f000 == 0x1ac02000 -> {
                        val kind = (word ushr 10) and 3
                        put(rd, shifted(get(rn, width), (get(rm, width) and (width - 1).toLong()).toInt(),
                            kind, width), width)
                    }
                    word and 0x3b000000 == 0x18000000 -> {
                        val size = when ((word ushr 30) and 3) {
                            0 -> 4; 1 -> 8; 2 -> 4
                            else -> error("LEGACY_CFI_CHECKER_LITERAL_OPCODE")
                        }
                        val address = pc + sign((word ushr 5) and 0x7ffff, 19) * 4
                        val value = elf.unsigned(address, size)
                        put(rd, if ((word ushr 30) and 3 == 2) value.toInt().toLong() else value,
                            if ((word ushr 30) and 3 == 0) 32 else 64)
                    }
                    word and 0x3b000000 == 0x39000000 && word and 0x00400000 != 0 -> {
                        val size = 1 shl ((word ushr 30) and 3)
                        require(size in setOf(4, 8) && (word ushr 22) and 3 == 1) {
                            "LEGACY_CFI_CHECKER_MEMORY_WIDTH"
                        }
                        put(rd, elf.unsigned(get(rn, sp = true) +
                            ((word ushr 10) and 0xfff).toLong() * size, size), size * 8)
                    }
                    word and 0x3a000000 == 0x28000000 -> {
                        require(rn == 31 && (word and 0x00400000 == 0 ||
                            setOf(rd, (word ushr 10) and 31).all { it in setOf(29, 30) })) {
                            "LEGACY_CFI_CHECKER_RESTORE"
                        }
                    }
                    word and 0x3b200000 == 0x38000000 -> {
                        require(rn == 31 && (word and 0x00400000 == 0 || rd in setOf(29, 30))) {
                            "LEGACY_CFI_CHECKER_MEMORY"
                        }
                    }
                    word and 0x3b000000 == 0x39000000 && word and 0x00400000 == 0 ->
                        require(rn == 31) { "LEGACY_CFI_CHECKER_MEMORY" }
                    else -> error("LEGACY_CFI_CHECKER_INSTRUCTION:${word.toUInt().toString(16)}:$pc")
                }
                pc = following
            }
            error("LEGACY_CFI_CHECKER_STEP_BOUND")
        }
    }

    /** Same old-native role facts as the producer, with the actual suffixed callers. */
    fun olderTaskFacts(kernel: ByteArray,
                       symbols: UltraKernelSymbols = UltraKernelKallsymsTable.decode(kernel)): JsonObject {
        require(kernel.size == symbols.imageSize) { "LEGACY_CFI_IMAGE_IDENTITY" }
        val strict = StrictSymbols(symbols)
        val roles = linkedMapOf("msu_task_profile_sys_enter" to ("syscall_trace_enter" to "sys_enter"),
            "msu_task_profile_marker_entry" to ("pre_handler_kretprobe" to "marker_entry"),
            "msu_task_profile_marker_return" to ("trampoline_probe_handler" to "marker_return"))
        val facts = roles.mapValues { (_, caller) -> oldTaskCallsite(kernel, strict,
            actualBody(strict, caller.first), caller.second) }
        return buildJsonObject {
            put("taskProfileCallerFamily", "older-native-task")
            put("taskProfileCallsites", buildJsonObject {
                facts.forEach { (name, fact) -> put(name, JsonArray(listOf(fact))) }
            })
            put("taskProfileCallerTypeSets", buildJsonObject {
                facts.values.sortedBy { it.getValue("caller").jsonPrimitive.content }.forEach { fact ->
                    put(fact.getValue("caller").jsonPrimitive.content,
                        JsonArray(listOf(fact.getValue("typeIdHex"))))
                }
            })
        }
    }

    private fun oldTaskCallsite(kernel: ByteArray, symbols: UltraKernelSymbols,
                                caller: String, role: String): JsonObject {
        fun fail(label: String): Nothing = error("LEGACY_CFI_OLD_TASK:$role:$label")
        fun <T> only(rows: List<T>, label: String): T = rows.singleOrNull() ?: fail(label)
        val start = only(symbols.offsetsOf(caller).distinct(), "CALLER")
        val end = symbols.nextOffset(start) ?: kernel.size
        require(start >= 0 && start and 3 == 0 && end <= kernel.size && end > start &&
            end - start <= 256 * 1024) { "LEGACY_CFI_OLD_TASK:$role:BOUNDS" }
        val rows = (start until end step 4).map { NativeInsn(it, word(kernel, it)) }
        val by = rows.associateBy { it.at }
        fun saved(source: Int, destination: Int, use: Int) {
            val origin = only(rows.filter { it.at < use && it.move() == (destination to source) },
                "ARGUMENT_SAVE:x$source")
            if (destination !in 19..28) fail("ARGUMENT_REGISTER")
            if (rows.any { it.at > origin.at && it.at < use && destination in it.writes() })
                fail("ARGUMENT_CLOBBER")
        }
        val fact = only(UltraKernelLegacyCfi.slowpathCallsites(kernel, symbols, caller), "CALLSITE_COUNT")
        val checkIndex = rows.indexOfFirst { it.at == fact.callOffset }
        val packet = rows.subList(maxOf(0, checkIndex - 16), checkIndex).asReversed()
            .takeWhile { !it.controlFlow() }.asReversed()
        val argument = only(packet.filter { it.move()?.first == 1 }, "CHECK_ARGUMENT")
        val callback = argument.move()!!.second
        if (callback !in 0..28) fail("CHECK_REGISTER")
        val stores = packet.mapNotNull { ins -> ins.memory()?.takeIf { !it.load }?.let {
            (it.base to it.displacement) to ins.rd } }.toMap()
        val restored = mutableSetOf<Int>()
        val continuation = mutableListOf<Int>()
        var at = fact.callOffset + 4
        while (at in by && at !in continuation && continuation.size < 32) {
            val ins = by.getValue(at)
            continuation += at
            if (ins.blr() != null) {
                if (ins.blr() != callback) fail("INDIRECT_REGISTER")
                break
            }
            val branch = ins.branch()
            if (branch != null) { at = branch; continue }
            if (ins.controlFlow()) fail("CONTINUATION")
            val memory = ins.memory()
            if (callback in ins.writes()) {
                if (memory == null || !memory.load || stores[memory.base to memory.displacement] != callback)
                    fail("CALLBACK_RESTORE")
                restored += callback
            }
            if (memory != null && memory.load && stores[memory.base to memory.displacement] == ins.rd)
                restored += ins.rd
            at += 4
        }
        val call = continuation.lastOrNull()?.let { by[it] } ?: fail("CONTINUATION")
        if (call.blr() != callback) fail("CONTINUATION")
        if (callback < 19 && callback !in restored) fail("CALLBACK_SPILL")
        val args = listOfNotNull(by[call.at - 8], by[call.at - 4])
        if (args.size != 2) fail("CALL_ARGUMENTS")
        val extra = linkedMapOf<String, JsonElement>()
        if (role != "sys_enter") {
            if (args.map { it.move()?.first } != listOf(0, 1)) fail("CALL_ARGUMENTS")
            val instance = args[0].move()!!.second
            val regs = args[1].move()!!.second
            saved(if (role == "marker_entry") 1 else 0, regs, call.at)
            val load = only(rows.take(checkIndex).filter { it.rd == callback &&
                it.memory()?.let { memory -> memory.load && memory.bytes == 8 } == true }, "CALLBACK_FIELD")
            val memory = load.memory()!!
            val owner = memory.base
            val link = if (role == "marker_entry") {
                saved(0, owner, load.at)
                only(rows.filter { it.at < load.at && it.rd == owner && it.memory()?.let { mem ->
                    !mem.load && mem.bytes == 8 && mem.base == instance } == true }, "INSTANCE_OWNER")
            } else {
                val previous = rows.filter { it.at < load.at && owner in it.writes() }.lastOrNull()
                    ?: fail("INSTANCE_OWNER")
                if (previous.memory()?.let { it.load && it.bytes == 8 && it.base == instance } != true)
                    fail("INSTANCE_OWNER")
                previous
            }
            extra["callbackFieldOffset"] = JsonPrimitive(memory.displacement)
            extra["instanceOwnerFieldOffset"] = JsonPrimitive(link.memory()!!.displacement)
            extra["argumentSources"] = strings(listOf("kretprobe-instance", "caller-pt-regs"))
            extra["roleOffsets"] = ints(listOf(link.at, load.at) + args.map { it.at })
        } else {
            if (args.map { it.move()?.first } != listOf(1, 2)) fail("TRACE_ARGUMENTS")
            val regs = args[0].move()!!.second
            val number = args[1].move()!!.second
            saved(0, regs, call.at)
            val numberLoad = only(rows.filter { it.at < call.at && it.rd == number &&
                it.memory()?.let { mem -> mem.load && mem.signedWord && mem.base == regs } == true },
                "SYSCALL_NUMBER")
            val next = by[call.at + 4] ?: fail("TRACE_NEXT")
            val nextMemory = next.memory() ?: fail("TRACE_NEXT")
            val loop = by[call.at + 8] ?: fail("TRACE_LOOP")
            val stride = nextMemory.postIndex ?: fail("TRACE_NEXT")
            if (!nextMemory.load || nextMemory.bytes != 8 || next.rd != callback ||
                nextMemory.displacement != 0 || stride < 16 || stride % 8 != 0 ||
                loop.cbNonzero() != callback) fail("TRACE_LOOP")
            val data = by[loop.conditionalTarget() ?: fail("TRACE_DATA")] ?: fail("TRACE_DATA")
            val dataMemory = data.memory() ?: fail("TRACE_DATA")
            if (!dataMemory.load || dataMemory.bytes != 8 || data.rd != 0 ||
                dataMemory.base != nextMemory.base || dataMemory.displacement != 8 - stride)
                fail("TRACE_DATA")
            val first = only(rows.filter { it.at < data.at && it.value == next.value }, "TRACE_FIRST")
            val source = only(rows.filter { it.at < first.at && it.rd == nextMemory.base &&
                it.memory()?.let { mem -> mem.load && mem.bytes == 8 } == true }, "TRACE_FUNCS")
            val sourceMemory = source.memory()!!
            val page = only(rows.filter { it.at < source.at && it.rd == sourceMemory.base &&
                it.adrp() != null }, "TRACE_FUNCS_PAGE")
            val funcs = page.adrp()!! + sourceMemory.displacement
            val point = only(symbols.offsetsOf("__tracepoint_sys_enter"), "TRACEPOINT")
            val pointEnd = symbols.nextOffset(point) ?: kernel.size
            if (funcs < point || funcs > pointEnd - 8) fail("TRACE_FUNCS_OBJECT")
            val js = only(symbols.offsetsOf("__start___jump_table"), "JUMP_START")
            val je = only(symbols.offsetsOf("__stop___jump_table"), "JUMP_END")
            if (js < 0 || je < js || je > kernel.size || (je - js) % 16 != 0) fail("JUMP_BOUNDS")
            val jumps = (js until je step 16).mapNotNull { entry ->
                val code = entry.toLong() + word(kernel, entry)
                val target = entry.toLong() + 4 + word(kernel, entry + 4)
                val key = (entry.toLong() + 8 + wide(kernel, entry + 8)) and -4L
                if (key != point + 8L || code < start || code >= target || target > page.at ||
                    code > end - 8 || word(kernel, code.toInt()) != 0xd503201f.toInt()) null
                else {
                    val following = by[code.toInt() + 4]?.branch()
                    if (following == null || following <= call.at) null
                    else buildJsonObject {
                        put("entryOffset", entry); put("codeOffset", code)
                        put("targetOffset", target); put("keyOffset", key)
                    }
                }
            }
            extra["jumpEntry"] = only(jumps, "TRACE_STATIC_KEY")
            if (0 !in restored) fail("TRACE_DATA_RESTORE")
            extra["tracepointOffset"] = JsonPrimitive(point)
            extra["funcsPointerOffset"] = JsonPrimitive(funcs)
            extra["recordBytes"] = JsonPrimitive(stride)
            extra["funcOffset"] = JsonPrimitive(0)
            extra["dataOffset"] = JsonPrimitive(8)
            extra["syscallNumberOffset"] = JsonPrimitive(numberLoad.memory()!!.displacement)
            extra["argumentSources"] = strings(listOf("record-data", "caller-pt-regs", "regs-syscall-number"))
            extra["roleOffsets"] = ints(listOf(numberLoad.at, page.at, source.at, first.at,
                data.at, next.at, loop.at) + args.map { it.at })
        }
        return buildJsonObject {
            callsiteJson(fact).forEach { (key, value) -> put(key, value) }
            put("start", start); put("bytes", end - start)
            put("sha256", UltraKernelSpec.sha256(kernel.copyOfRange(start, end)))
            put("continuationOffsets", ints(continuation))
            put("indirectCallOffset", call.at); put("indirectCallRegister", "x$callback")
            put("callbackMachineAbi", buildJsonObject {
                put("pcs", "aapcs64")
                put("argumentRegisters", strings(if (role == "sys_enter") listOf("x0", "x1", "x2") else listOf("x0", "x1")))
                put("argumentBytes", ints(if (role == "sys_enter") listOf(8, 8, 8) else listOf(8, 8)))
            })
            put("proof", "actual-old-native-callback-role-and-cfi-continuation")
            extra.forEach { (key, value) -> put(key, value) }
            put("callerFamily", "older-native-task"); put("role", role)
            put("machineRoleQualified", true); put("fullSemanticAbiQualified", false)
            put("runtimeOwnerQualified", false); put("deviceQualified", false)
        }
    }

    private class StrictSymbols(private val base: UltraKernelSymbols) : UltraKernelSymbols by base {
        override fun offsetsOf(name: String): List<Int> {
            val canonical = name.endsWith(".cfi_jt")
            val logical = if (canonical) name.removeSuffix(".cfi_jt") else name
            val names = base.bodySymbolNames(logical).distinct()
            if (names.isEmpty()) return emptyList()
            val full = names.singleOrNull() ?: error("LEGACY_CFI_BODY_NAME_AMBIGUOUS:$logical")
            val body = base.offsetsOf(full).distinct()
            require(body.size == 1) { "LEGACY_CFI_BODY_NAME_AMBIGUOUS:$logical" }
            return if (canonical) base.offsetsOf("$full.cfi_jt").distinct() else body
        }
        override fun offsetOf(name: String): Int? = offsetsOf(name).singleOrNull()
    }

    private fun actualBody(symbols: UltraKernelSymbols, logical: String): String {
        val pattern = Regex(Regex.escape(logical) + """(?:\$[0-9a-f]{32})?""")
        val full = symbols.bodySymbolNames(logical).distinct().filter { pattern.matches(it) }.singleOrNull()
            ?: error("LEGACY_CFI_BODY_NAME_AMBIGUOUS:$logical")
        require(symbols.offsetsOf(full).distinct().size == 1) { "LEGACY_CFI_BODY_NAME_AMBIGUOUS:$logical" }
        return full
    }

    private data class Memory(val base: Int, val displacement: Int, val load: Boolean,
                              val bytes: Int, val signedWord: Boolean = false,
                              val postIndex: Int? = null)

    private data class NativeInsn(val at: Int, val value: Int) {
        val rd get() = value and 31
        val rn get() = (value ushr 5) and 31
        fun move(): Pair<Int, Int>? = if (value and 0xffe0ffe0.toInt() == 0xaa0003e0.toInt())
            rd to ((value ushr 16) and 31) else null
        fun branch(): Int? = if (value and 0xfc000000.toInt() == 0x14000000)
            at + (value shl 6 shr 4) else null
        fun blr(): Int? = if (value and 0xfffffc1f.toInt() == 0xd63f0000.toInt()) rn else null
        fun cbNonzero(): Int? = if (value and 0x7f000000 == 0x35000000) rd else null
        fun conditionalTarget(): Int? = if (value and 0x7e000000 == 0x34000000)
            at + (sign((value ushr 5) and 0x7ffff, 19) * 4).toInt() else null
        fun adrp(): Long? = if (value and 0x9f000000.toInt() == 0x90000000.toInt())
            (at.toLong() and -4096L) + (sign((((value ushr 5) and 0x7ffff) shl 2) or
                ((value ushr 29) and 3), 21) shl 12) else null
        fun controlFlow(): Boolean = value and 0x7c000000 == 0x14000000 ||
            value and 0xff000010.toInt() == 0x54000000 ||
            value and 0x7e000000 == 0x34000000 || value and 0x7e000000 == 0x36000000 ||
            value and 0xfe000000.toInt() == 0xd6000000.toInt()
        fun memory(): Memory? {
            val size = 1 shl ((value ushr 30) and 3)
            val opcode = (value ushr 22) and 3
            if (value and 0x3b000000 == 0x39000000)
                return Memory(rn, ((value ushr 10) and 0xfff) * size, opcode != 0,
                    size, size == 4 && opcode == 2)
            if (value and 0x3b200000 != 0x38000000) return null
            val displacement = sign((value ushr 12) and 0x1ff, 9).toInt()
            val mode = (value ushr 10) and 3
            if (mode == 2) return null
            return Memory(rn, if (mode == 1) 0 else displacement, opcode != 0, size,
                size == 4 && opcode == 2, if (mode == 1) displacement else null)
        }
        fun writes(): Set<Int> {
            if (controlFlow()) return emptySet()
            if (value and 0xfffff01f.toInt() == 0xd503201f.toInt()) return emptySet()
            if (value and 0xfff00000.toInt() == 0xd5300000.toInt()) return setOf(rd)
            val group = (value ushr 25) and 15
            if (group in setOf(8, 9, 5, 13)) return if (rd == 31) emptySet() else setOf(rd)
            if (value and 0x3a000000 == 0x28000000) {
                val loaded = if (value and 0x00400000 != 0) setOf(rd, (value ushr 10) and 31) else emptySet()
                val mode = (value ushr 23) and 3
                return loaded + if (mode == 1 || mode == 3) setOf(rn) else emptySet()
            }
            if (value and 0x3b000000 == 0x18000000) return setOf(rd)
            if (value and 0x3b000000 == 0x39000000 || value and 0x3b000000 == 0x38000000) {
                val loaded = if ((value ushr 22) and 3 != 0) setOf(rd) else emptySet()
                val mode = (value ushr 10) and 3
                val writeback = value and 0x3b200000 == 0x38000000 && mode in setOf(1, 3)
                return loaded + if (writeback) setOf(rn) else emptySet()
            }
            error("LEGACY_CFI_OLD_TASK_REGISTER_EFFECT:${value.toUInt().toString(16)}:$at")
        }
    }

    private data class Section(val name: String, val type: Int, val flags: Long,
                               val address: Long, val offset: Int, val size: Int,
                               val link: Int, val entry: Long)
    private data class Segment(val flags: Int, val address: Long, val offset: Int,
                               val fileBytes: Int, val memoryBytes: Long)
    private data class Symbol(val name: String, val section: Int, val type: Int,
                              val value: Long, val size: Long)

    private class LinkedElf(val bytes: ByteArray) {
        private val view = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val sections: List<Section>
        val symbols: List<Symbol>
        private val loads: List<Segment>
        init {
            require(bytes.size >= 64 && bytes.copyOfRange(0, 7).contentEquals(byteArrayOf(127, 69, 76, 70, 2, 1, 1)) &&
                half(16) == 3 && half(18) == 183) { "LEGACY_SHARED_ELF" }
            val count = half(60)
            val namesIndex = half(62)
            require(half(58) == 64 && count > 0 && namesIndex in 0 until count) { "LEGACY_SHARED_SECTIONS" }
            val table = file(view.getLong(40), count.toLong() * 64)
            val stringsHeader = table + namesIndex * 64
            val stringsSize = view.getLong(stringsHeader + 32)
            val strings = file(view.getLong(stringsHeader + 24), stringsSize)
            sections = (0 until count).map { index ->
                val at = table + index * 64
                val size = view.getLong(at + 32)
                val type = view.getInt(at + 4)
                val address = view.getLong(at + 16)
                require(size in 0..Int.MAX_VALUE.toLong() && address >= 0 && address <= Long.MAX_VALUE - size) {
                    "LEGACY_SHARED_SECTION_RANGE"
                }
                Section(cstring(strings, stringsSize.toInt(), view.getInt(at)), type, view.getLong(at + 8),
                    address, if (type == 8) 0 else file(view.getLong(at + 24), size), size.toInt(),
                    view.getInt(at + 40), view.getLong(at + 56))
            }
            val programCount = half(56)
            require(half(54) == 56 && programCount > 0) { "LEGACY_SHARED_SEGMENTS" }
            val programs = file(view.getLong(32), programCount.toLong() * 56)
            loads = (0 until programCount).mapNotNull { index ->
                val at = programs + index * 56
                if (view.getInt(at) != 1) null else {
                    val length = view.getLong(at + 32)
                    val memory = view.getLong(at + 40)
                    val address = view.getLong(at + 16)
                    require(length in 0..Int.MAX_VALUE.toLong() && memory >= length && address >= 0 &&
                        address <= Long.MAX_VALUE - memory) { "LEGACY_SHARED_SEGMENT_RANGE" }
                    Segment(view.getInt(at + 4), address, file(view.getLong(at + 8), length),
                        length.toInt(), memory)
                }
            }
            val symbolsSection = sections.filter { it.name == ".symtab" }.singleOrNull()
                ?: error("LEGACY_SHARED_SYMBOLS")
            require(symbolsSection.type == 2 && symbolsSection.entry == 24L && symbolsSection.size % 24 == 0 &&
                symbolsSection.link in sections.indices) { "LEGACY_SHARED_SYMBOLS" }
            val stringsSection = sections[symbolsSection.link]
            require(stringsSection.type == 3) { "LEGACY_SHARED_SYMBOL_STRINGS" }
            symbols = (0 until symbolsSection.size / 24).map { index ->
                val at = symbolsSection.offset + index * 24
                Symbol(cstring(stringsSection.offset, stringsSection.size, view.getInt(at)), half(at + 6),
                    bytes[at + 4].toInt() and 15, view.getLong(at + 8), view.getLong(at + 16))
            }
        }
        private fun half(at: Int): Int = view.getShort(at).toInt() and 65535
        private fun file(at: Long, size: Long): Int {
            require(at >= 0 && size >= 0 && at <= bytes.size && size <= bytes.size - at) {
                "LEGACY_SHARED_FILE_RANGE"
            }
            return at.toInt()
        }
        private fun cstring(table: Int, size: Int, index: Int): String {
            require(index >= 0 && index < size) { "LEGACY_SHARED_STRING_RANGE" }
            var end = table + index
            while (end < table + size && bytes[end] != 0.toByte()) end++
            require(end < table + size) { "LEGACY_SHARED_STRING_END" }
            return bytes.copyOfRange(table + index, end).toString(Charsets.UTF_8)
        }
        fun symbol(name: String): Symbol = symbols.filter { it.name == name }.singleOrNull()?.also {
            require(it.section in 1 until sections.size) { "LEGACY_SHARED_SYMBOL:$name" }
        } ?: error("LEGACY_SHARED_SYMBOL:$name")
        fun offset(address: Long, size: Int, executable: Boolean = false): Int {
            require(address >= 0 && size > 0) { "LEGACY_SHARED_ADDRESS" }
            val section = sections.filter { it.flags and 2L != 0L && it.type != 8 && address >= it.address &&
                address - it.address <= it.size.toLong() - size }.singleOrNull()
                ?: error("LEGACY_SHARED_ADDRESS:$address:$size")
            val segment = loads.filter { address >= it.address && address - it.address <= it.fileBytes.toLong() - size }
                .singleOrNull() ?: error("LEGACY_SHARED_LOAD_ADDRESS:$address:$size")
            val result = section.offset + (address - section.address).toInt()
            require(segment.flags and 4 != 0 && result.toLong() == segment.offset + address - segment.address &&
                (!executable || section.flags and 4L != 0L && segment.flags and 1 != 0)) {
                "LEGACY_SHARED_LOAD_MAPPING:$address"
            }
            return result
        }
        fun read(address: Long, size: Int): ByteArray {
            val at = offset(address, size)
            return bytes.copyOfRange(at, at + size)
        }
        fun word(address: Long): Int = view.getInt(offset(address, 4, true))
        fun unsigned(address: Long, size: Int): Long {
            val at = offset(address, size)
            return when (size) { 4 -> view.getInt(at).toLong() and 0xffffffffL
                8 -> view.getLong(at)
                else -> error("LEGACY_SHARED_READ_SIZE") }
        }
    }

    private val checkerHints = setOf(0xd503201f.toInt(), 0xd503245f.toInt(),
        0xd50324df.toInt(), 0xd503233f.toInt(), 0xd503237f.toInt(),
        0xd50323bf.toInt(), 0xd50323ff.toInt())
    private fun callsiteJson(fact: UltraKernelLegacyCfi.SlowpathCallsite): JsonObject = buildJsonObject {
        put("caller", fact.caller); put("callOffset", fact.callOffset); put("slowpathOffset", fact.slowpathOffset)
        put("typeIdHex", fact.typeIdHex); put("materializationOffsets", ints(fact.materializationOffsets))
    }
    private fun ints(values: List<Int>): JsonArray = JsonArray(values.map { JsonPrimitive(it) })
    private fun strings(values: List<String>): JsonArray = JsonArray(values.map { JsonPrimitive(it) })
    private fun typeId(hex: String): Long {
        require(hex.matches(Regex("[0-9a-f]{16}"))) { "LEGACY_CFI_TYPE64" }
        return java.lang.Long.parseUnsignedLong(hex, 16)
    }
    private fun sign(value: Int, bits: Int): Long = (value.toLong() shl (64 - bits)) shr (64 - bits)
    private fun mask(width: Int): Long = if (width == 64) -1L else (1L shl width) - 1
    private fun rotate(value: Long, amount: Int, width: Int): Long {
        val shift = amount and (width - 1)
        return if (shift == 0) value and mask(width) else
            ((value and mask(width)) ushr shift or (value shl (width - shift))) and mask(width)
    }
    private fun shifted(value: Long, amount: Int, kind: Int, width: Int): Long {
        require(amount in 0 until width) { "LEGACY_CFI_CHECKER_SHIFT" }
        return when (kind) { 0 -> value shl amount; 1 -> value ushr amount
            2 -> (if (width == 32) value.toInt().toLong() else value) shr amount
            3 -> rotate(value, amount, width)
            else -> error("LEGACY_CFI_CHECKER_SHIFT") } and mask(width)
    }
    private fun bitMask(word: Int, width: Int, immediate: Boolean = true): Pair<Long, Long> {
        val imms = (word ushr 10) and 63
        val immr = (word ushr 16) and 63
        val n = (word ushr 22) and 1
        val length = 31 - Integer.numberOfLeadingZeros((n shl 6) or (imms xor 63))
        require(length in 1..6 && (1 shl length) <= width) { "LEGACY_CFI_CHECKER_BITMASK" }
        val size = 1 shl length
        val levels = size - 1
        val s = imms and levels
        val r = immr and levels
        require(!immediate || s != levels) { "LEGACY_CFI_CHECKER_BITMASK_RESERVED" }
        val element = rotate(mask(s + 1), r, size)
        val top = mask(((s - r) and levels) + 1)
        var writeMask = 0L
        var topMask = 0L
        for (at in 0 until width step size) {
            writeMask = writeMask or (element shl at)
            topMask = topMask or (top shl at)
        }
        return writeMask and mask(width) to (topMask and mask(width))
    }
    private fun word(bytes: ByteArray, at: Int): Int {
        require(at >= 0 && at and 3 == 0 && at <= bytes.size - 4) { "LEGACY_CFI_INSTRUCTION_BOUNDS" }
        return (bytes[at].toInt() and 255) or ((bytes[at + 1].toInt() and 255) shl 8) or
            ((bytes[at + 2].toInt() and 255) shl 16) or ((bytes[at + 3].toInt() and 255) shl 24)
    }
    private fun wide(bytes: ByteArray, at: Int): Long =
        (word(bytes, at).toLong() and 0xffffffffL) or (word(bytes, at + 4).toLong() shl 32)
}
