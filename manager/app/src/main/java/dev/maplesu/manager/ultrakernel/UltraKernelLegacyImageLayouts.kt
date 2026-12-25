package dev.maplesu.manager.ultrakernel

import kotlinx.serialization.json.*

/** Selected machine fields from the current Image; no synthetic C/BTF root type. */
internal object UltraKernelLegacyImageLayouts {
    private const val SCHEMA = "maplesu-image-selected-physical-layout/1"
    class Facts internal constructor(private val record: JsonObject) {
        fun selected(typeName: String, members: Collection<String>): JsonObject {
            if (typeName != "pt_regs") error("LEGACY_IMAGE_LAYOUT_UNSUPPORTED:$typeName")
            val fields = record.getValue("members").jsonObject
            val names = members.toSortedSet()
            need(names.isNotEmpty() && names.all(fields::containsKey), "MEMBERS:$typeName")
            return JsonObject(record.toMutableMap().apply {
                put("members", JsonObject(names.associateWith(fields::getValue)))
            })
        }
    }
    private fun need(value: Boolean, code: String) {
        require(value) { "LEGACY_IMAGE_LAYOUT:$code" }
    }
    private fun signed(value: Long, bits: Int) = if (value and (1L shl (bits - 1)) != 0L)
        value - (1L shl bits) else value
    private data class Op(val at: Int, val word: Long)
    private class Image(val kernel: ByteArray, val symbols: UltraKernelSymbols) {
        val used = sortedMapOf<Int, Long>()
        init { need(kernel.size == symbols.imageSize, "IMAGE_IDENTITY") }
        fun word(at: Int, retain: Boolean = true): Long {
            need(at >= 0 && at % 4 == 0 && at <= kernel.size - 4, "WORD_BOUNDS")
            val value = UltraKernelA64.le32Bits(kernel, at).toLong() and 0xffffffffL
            if (retain) used[at] = value
            return value
        }
        fun symbol(name: String) = symbols.offsetsOf(name).distinct().singleOrNull()
            ?: error("LEGACY_IMAGE_LAYOUT:SYMBOL:$name")
        fun window(start: Int, stop: Int): List<Op> {
            need(start >= 0 && start < stop && stop <= kernel.size && start % 4 == 0 && stop % 4 == 0 &&
                stop - start <= 256 * 1024, "WINDOW")
            return (start until stop step 4).map { Op(it, word(it, false)) }
        }
        fun function(name: String): List<Op> {
            val start = symbol(name)
            val stop = symbols.nextOffset(start) ?: error("LEGACY_IMAGE_LAYOUT:FUNCTION_END:$name")
            return window(start, stop)
        }
        fun exact(at: Int, expected: Long, code: String): Int {
            need(word(at) == expected, code)
            return at
        }
        fun one(rows: List<Op>, code: String, predicate: (Long) -> Boolean): Op {
            val found = rows.filter { predicate(it.word) }.singleOrNull()
                ?: error("LEGACY_IMAGE_LAYOUT:$code")
            word(found.at)
            return found
        }
        fun pair(rows: List<Op>, load: Boolean, left: Int, right: Int, code: String): Pair<Int, Int> {
            val prefix = (if (load) 0xa9400000L else 0xa9000000L) or
                (right.toLong() shl 10) or (31L shl 5) or left.toLong()
            val result = one(rows, code) { it and 0xffc07fffL == prefix }
            return result.at to (signed((result.word ushr 15) and 127L, 7) * 8).toInt()
        }
        fun system(rows: List<Op>, opcode: Long, code: String): Pair<Int, Int> =
            one(rows, code) { it and 0xffffffe0L == opcode }.let { it.at to (it.word and 31L).toInt() }
        fun noClobber(rows: List<Op>, register: Int, start: Int, stop: Int, code: String) {
            for ((at, value) in rows) {
                if (at <= start || at >= stop) continue
                word(at)
                val writes = mutableSetOf<Int>()
                if (value and 0x7c000000L == 0x14000000L) {
                    if (value and 0x80000000L != 0L) need(register == 31 || register in 19..29, "$code:CALL")
                    continue
                }
                if (value and 0xff000010L == 0x54000000L ||
                    value and 0x7e000000L in setOf(0x34000000L, 0x36000000L) ||
                    value and 0xfe000000L == 0xd6000000L) continue
                if (value and 0x3a000000L == 0x28000000L) {
                    if (value and (1L shl 22) != 0L) {
                        writes += (value and 31L).toInt()
                        writes += ((value ushr 10) and 31L).toInt()
                    }
                    if ((value ushr 23) and 3L in setOf(1L, 3L)) writes += ((value ushr 5) and 31L).toInt()
                } else if (value and 0x3b000000L == 0x39000000L) {
                    if ((value ushr 22) and 3L != 0L) writes += (value and 31L).toInt()
                } else if (value and 0x3b000000L == 0x38000000L) {
                    if ((value ushr 22) and 3L != 0L) writes += (value and 31L).toInt()
                    if ((value ushr 10) and 3L in setOf(1L, 3L) && value and (1L shl 21) == 0L)
                        writes += ((value ushr 5) and 31L).toInt()
                } else if (value and 0xfff00000L == 0xd5100000L) {
                    continue
                } else if (register == 31) {
                    if (value and 0x1f000000L in setOf(0x11000000L, 0x0b000000L) && value and (1L shl 29) == 0L)
                        writes += (value and 31L).toInt()
                } else writes += (value and 31L).toInt()
                need(register !in writes, "$code:0x${at.toString(16)}")
            }
        }
    }

    fun derive(kernel: ByteArray, symbols: UltraKernelSymbols): Facts {
        val view = Image(kernel, symbols)
        val vectors = view.symbol("vectors"); val entry = view.symbol("el0_sync")
        val returned = view.symbol("ret_to_user"); val svc = view.symbol("el0_svc")
        val vector = vectors + 0x400
        val allocation = view.word(vector + 8)
        need(allocation and 0xffc003ffL == 0xd10003ffL, "VECTOR_FRAME_ALLOCATION")
        val frame = ((allocation ushr 10) and 4095L).toInt()
        need(frame > 0 && frame % 16 == 0, "VECTOR_FRAME_ALIGNMENT")
        for ((at, word) in listOf(vector + 12 to 0x8b2063ffL, vector + 16 to 0xcb2063e0L,
            vector + 24 to 0xcb2063e0L, vector + 28 to 0xcb2063ffL))
            view.exact(at, word, "VECTOR_SP_X0_CONSERVATION")
        need(view.word(vector + 20) and 0xfff8001fL == 0x37700000L, "VECTOR_STACK_TEST")
        fun branch(at: Int, target: Int, call: Boolean = false) =
            (if (call) 0x94000000L else 0x14000000L) or (((target - at).toLong() / 4) and 0x3ffffffL)
        view.exact(vector + 32, branch(vector + 32, entry), "VECTOR_ENTRY")
        val entered = view.window(entry, view.symbol("el0_sync_compat"))
        for (index in 0 until 15) view.exact(entry + index * 4,
            0xa9000000L or ((index * 2).toLong() shl 15) or ((index * 2 + 1).toLong() shl 10) or
                (31L shl 5) or (index * 2).toLong(), "GPR_SAVE:$index")
        val (spAt, spReg) = view.system(entered, 0xd5384100L, "SP_SOURCE")
        val (pcAt, pcReg) = view.system(entered, 0xd5384020L, "PC_SOURCE")
        val (stateAt, stateReg) = view.system(entered, 0xd5384000L, "PSTATE_SOURCE")
        val (lrSave, lrOffset) = view.pair(entered, false, 30, spReg, "LR_SP_SAVE")
        val (pcSave, pcOffset) = view.pair(entered.filter { it.at > stateAt }, false, pcReg, stateReg, "PC_PSTATE_SAVE")
        need(lrOffset == 30 * 8 && pcOffset == lrOffset + 16, "STATE_CONTIGUITY")
        view.noClobber(entered, spReg, spAt, lrSave, "SP_SOURCE_CLOBBER")
        view.noClobber(entered, pcReg, pcAt, pcSave, "PC_SOURCE_CLOBBER")
        view.noClobber(entered, stateReg, stateAt, pcSave, "PSTATE_SOURCE_CLOBBER")
        val (_, tailOffset) = view.pair(entered, false, 31, 31, "FRAME_TAIL")
        need(tailOffset + 16 == frame && pcOffset + 16 <= tailOffset, "FRAME_EXTENT")
        val (esr, esrReg) = view.system(entered, 0xd5385200L, "EXCEPTION_CLASS_SOURCE")
        val shift = view.word(esr + 4)
        need(shift and 0xffffffe0L == (0xd35afc00L or (esrReg.toLong() shl 5)), "EXCEPTION_CLASS_SHIFT")
        val classReg = shift and 31L
        view.exact(esr + 8, 0xf100001fL or (0x15L shl 10) or (classReg shl 5), "SVC_CLASS")
        view.exact(esr + 12, 0x54000000L or ((((svc - esr - 12).toLong() / 4) and 0x7ffffL) shl 5), "SVC_DISPATCH")
        view.noClobber(entered, 31, entry - 4, esr, "ENTRY_FRAME_BASE")
        view.exact(svc, 0x910003e0L, "C_FRAME_HANDOFF")
        val handler = view.symbol("el0_svc_handler")
        view.exact(svc + 4, branch(svc + 4, handler, true), "C_HANDLER")
        view.exact(svc + 8, branch(svc + 8, returned), "C_RETURN")
        val exitRows = view.window(returned, svc)
        val (pcWrite, pcReturn) = view.system(exitRows, 0xd5184020L, "PC_RETURN")
        val (stateWrite, stateReturn) = view.system(exitRows, 0xd5184000L, "PSTATE_RETURN")
        val (restored, restoredOffset) = view.pair(exitRows, true, pcReturn, stateReturn, "PC_STATE_RESTORE")
        need(restoredOffset == pcOffset, "PSTATE_OFFSET")
        val (spWrite, spReturn) = view.system(exitRows, 0xd5184100L, "SP_RETURN")
        val spLoad = view.one(exitRows, "SP_RESTORE") { it and 0xffc003ffL == (0xf9400000L or (31L shl 5) or spReturn.toLong()) }
        val spOffset = (((spLoad.word ushr 10) and 4095L) * 8).toInt()
        need(spOffset == lrOffset + 8, "SP_OFFSET")
        view.noClobber(exitRows, pcReturn, restored, pcWrite, "PC_RETURN_CLOBBER")
        view.noClobber(exitRows, stateReturn, restored, stateWrite, "PSTATE_RETURN_CLOBBER")
        view.noClobber(exitRows, spReturn, spLoad.at, spWrite, "SP_RETURN_CLOBBER")
        val calls = exitRows.filter { it.at > restored && it.at < stateWrite && it.word and 0xfc000000L == 0x94000000L }
        need(calls.size == 1, "RETURN_HELPER_CALL")
        val call = calls.single()
        val helper = call.at + (signed(call.word and 0x3ffffffL, 26) * 4).toInt()
        need(helper == view.symbol("post_ttbr_update_workaround"), "RETURN_HELPER_IDENTITY")
        view.word(call.at)
        for (index in 0 until 3) view.exact(helper + index * 4, 0xd503201fL, "RETURN_HELPER_NOPS")
        view.exact(helper + 12, 0xd65f03c0L, "RETURN_HELPER_RET")
        var firstRestore: Int? = null
        for (index in 0 until 15) {
            val (at, offset) = view.pair(exitRows, true, index * 2, index * 2 + 1, "GPR_RESTORE:$index")
            need(offset == index * 16 && (firstRestore == null || at == firstRestore + index * 4), "GPR_RESTORE_LAYOUT")
            if (firstRestore == null) firstRestore = at
        }
        val first = requireNotNull(firstRestore)
        val lrLoad = first + 60
        view.exact(lrLoad, 0xf9400000L or ((lrOffset / 8).toLong() shl 10) or (31L shl 5) or 30L, "LR_RESTORE")
        view.exact(lrLoad + 4, 0x910003ffL or (frame.toLong() shl 10), "FRAME_RELEASE")
        view.exact(lrLoad + 8, 0xd69f03e0L, "EXCEPTION_RETURN")
        view.noClobber(exitRows, 31, restored - 4, lrLoad + 4, "RETURN_FRAME_BASE")
        need(first > stateWrite && spWrite < first, "RETURN_STATE_BEFORE_GPRS")
        val handlerRows = view.function("el0_svc_handler")
        val argument = view.one(handlerRows, "SVC_NUMBER_ARGUMENT") { it and 0xffc003ffL == 0xb9400001L }
        need(((argument.word ushr 10) and 4095L) * 4 == 8L * 8, "SVC_X8_ARGUMENT")
        val common = view.symbol("el0_svc_common")
        val commonCalls = handlerRows.filter { it.word and 0xfc000000L == 0x94000000L &&
            it.at + signed(it.word and 0x3ffffffL, 26) * 4 == common.toLong() }
        need(commonCalls.size == 1 && argument.at < commonCalls.single().at, "SVC_COMMON_CALL")
        val commonCall = commonCalls.single().at
        view.word(commonCall)
        view.noClobber(handlerRows, 0, handler - 4, commonCall, "HANDLER_FRAME")
        view.noClobber(handlerRows, 1, argument.at, commonCall, "HANDLER_NUMBER")
        val commonRows = view.function("el0_svc_common")
        val numberStore = view.one(commonRows, "SYSCALLNO_STORE") { it and 0xffc003ffL == 0xb9000001L }
        val numberOffset = (((numberStore.word ushr 10) and 4095L) * 4).toInt()
        view.noClobber(commonRows, 0, common - 4, numberStore.at, "COMMON_FRAME")
        view.noClobber(commonRows, 1, common - 4, numberStore.at, "COMMON_NUMBER")
        val trace = view.function("syscall_trace_enter")
        val frameMove = view.one(trace, "TRACE_FRAME_MOVE") { it and 0xffffffe0L == 0xaa0003e0L }
        val traceBase = frameMove.word and 31L
        val signedLoads = trace.filter { it.word and 0xffc003e0L == (0xb9800000L or (traceBase shl 5)) }
        need(signedLoads.size == 1, "SYSCALLNO_SIGNED_LOAD")
        val numberRead = signedLoads.single()
        need(((numberRead.word ushr 10) and 4095L) * 4 == numberOffset.toLong() && frameMove.at < numberRead.at &&
            numberOffset >= pcOffset + 16 && numberOffset + 4 <= tailOffset, "SYSCALLNO_OFFSET")
        view.word(numberRead.at)
        view.noClobber(trace, traceBase.toInt(), frameMove.at, numberRead.at, "TRACE_FRAME")
        fun member(offset: Int, bytes: Int, encoding: String) = buildJsonObject {
            put("offset", offset); put("bytes", bytes); put("semanticEncoding", encoding)
        }
        val members = mapOf(
            "regs" to member(0, 31 * 8, "aarch64-x0-x30-bits"),
            "sp" to member(spOffset, 8, "aarch64-sp-el0-bits"),
            "pstate" to member(pcOffset + 8, 8, "aarch64-spsr-el1-bits"),
            "syscallno" to member(numberOffset, 4, "aarch64-syscallno-signed32"))
        return Facts(buildJsonObject {
            put("schema", SCHEMA); put("origin", "input-image-machine-code"); put("structure", "pt_regs")
            put("kernelSha256", UltraKernelSpec.sha256(kernel))
            put("physicalExtent", buildJsonObject { put("bytes", frame); put("kind", "exception-frame-allocation")
                put("completeCType", false); put("alignment", 16) })
            put("members", JsonObject(members))
            put("decisiveInstructions", buildJsonArray { view.used.forEach { (at, word) ->
                add(buildJsonObject { put("offset", at); put("word", word) })
            } })
        })
    }
}
