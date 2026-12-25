package dev.maplesu.manager.ultrakernel

import kotlinx.serialization.json.*

/** Original namespace pointers; next-symbol bounds do not declare complete C types. */
internal object UltraKernelLegacyOpaqueData {
    const val SCHEMA = "maplesu-image-opaque-data/1"
    private val names = setOf("init_cred", "init_pid_ns", "mntns_operations")
    private fun need(value: Boolean, code: String) {
        require(value) { "LEGACY_IMAGE_OPAQUE_DATA:$code" }
    }
    private fun signed(value: Long, bits: Int) =
        if (value and (1L shl (bits - 1)) != 0L) value - (1L shl bits) else value
    private fun hex(value: Long) = "0x" + java.lang.Long.toUnsignedString(value, 16)
    private fun bytesHex(value: ByteArray) = value.joinToString("") { "%02x".format(it.toInt() and 255) }
    private data class Relative(val record: Int, val slot: Long, val addend: Long, val target: Long)

    class Facts internal constructor(private val kernel: ByteArray, private val symbols: UltraKernelSymbols) {
        private val records = mutableMapOf<String, JsonObject>()
        private val kernelSha256 = UltraKernelSpec.sha256(kernel)
        private val tableStart: Int
        private val tableBytes: Int
        private val linkBase: Long
        private val table: JsonObject
        private val routine: JsonObject
        private fun word(at: Int): Long {
            need(at >= 0 && at % 4 == 0 && at <= kernel.size - 4, "WORD_BOUNDS")
            return UltraKernelA64.le32Bits(kernel, at).toLong() and 0xffffffffL
        }
        private fun u64(at: Int): Long {
            need(at >= 0 && at.toLong() + 8 <= kernel.size, "U64_BOUNDS")
            return (0 until 8).fold(0L) { value, index ->
                value or ((kernel[at + index].toLong() and 255) shl (index * 8)) }
        }
        private fun symbol(name: String) = symbols.offsetsOf(name).distinct().singleOrNull()
            ?: error("LEGACY_IMAGE_OPAQUE_DATA:SYMBOL:$name")
        private fun relative(): Sequence<Relative> = sequence {
            for (at in tableStart until tableStart + tableBytes step 24) {
                if (u64(at + 8) != 1027L) continue
                val addend = u64(at + 16)
                yield(Relative(at, u64(at) - linkBase, addend, addend - linkBase))
            }
        }
        init {
            need(kernel.size == symbols.imageSize && kernel.size >= 64 &&
                kernel.copyOfRange(56, 60).contentEquals(byteArrayOf(65, 82, 77, 100)), "IMAGE_HEADER")
            val textOffset = u64(8)
            val start = symbol("__relocate_kernel")
            val stop = symbols.nextOffset(start)
            need(stop != null && start >= 0 && stop <= kernel.size && stop - start == 18 * 4,
                "RELOCATE_ROUTINE_EXTENT")
            val words = (0 until 18).map { word(start + it * 4) }
            val literals = arrayListOf<JsonObject>()
            fun literal(index: Int, register: Int): Long {
                val instruction = words[index]
                need(instruction and 0xff00001fL == (0x18000000L or register.toLong()), "RELOCATE_LITERAL")
                val address = start.toLong() + index * 4 + signed((instruction ushr 5) and 0x7ffffL, 19) * 4
                need(address in 0..Int.MAX_VALUE.toLong(), "RELOCATE_LITERAL_BOUNDS")
                val value = word(address.toInt())
                literals += buildJsonObject { put("offset", address); put("value", value) }
                return value
            }
            val tableOffset = literal(0, 9)
            val length = literal(1, 10)
            val constants = mutableMapOf<Int, Long>()
            for (instruction in words.subList(2, 5)) {
                val register = (instruction and 31L).toInt()
                val shift = (((instruction ushr 21) and 3L) * 16).toInt()
                val immediate = ((instruction ushr 5) and 0xffffL) shl shift
                when {
                    instruction and 0xff800000L == 0x92800000L -> constants[register] = immediate.inv()
                    instruction and 0xff800000L == 0xf2800000L && register in constants ->
                        constants[register] = (constants.getValue(register) and (0xffffL shl shift).inv()) or immediate
                    else -> need(false, "RELOCATE_LINK_BASE_CONSTANT")
                }
            }
            need(constants.keys == setOf(11), "RELOCATE_LINK_BASE_REGISTER")
            val expected = listOf(0x8b17016bL, 0x8b0b0129L, 0x8b0a012aL, 0xeb0a013fL,
                0x54000102L, 0xa8c1b52cL, 0xf85f812eL, 0x71100dbfL, 0x54ffff61L,
                0x8b1701ceL, 0xf837698eL, 0x17fffff8L, 0xd65f03c0L)
            expected.forEachIndexed { index, value ->
                need(words[index + 5] == value, "RELOCATE_ACTUAL_LOOP:${index + 5}") }
            linkBase = constants.getValue(11) + textOffset
            val tableAt = tableOffset - textOffset
            need(textOffset >= 0 && tableAt >= 0 && length > 0 && length % 24 == 0L &&
                tableAt <= kernel.size && length <= kernel.size - tableAt, "RELOCATION_TABLE_BOUNDS")
            tableStart = tableAt.toInt(); tableBytes = length.toInt()
            table = buildJsonObject {
                put("fileOffset", tableStart); put("bytes", tableBytes); put("entryBytes", 24)
                put("relativeRecords", relative().count())
                put("sha256", UltraKernelSpec.sha256(kernel.copyOfRange(tableStart, tableStart + tableBytes)))
                put("textOffset", textOffset); put("linkedTextAddress", hex(linkBase))
                put("kimageAddress", hex(constants.getValue(11)))
            }
            routine = buildJsonObject {
                put("fileOffset", start)
                put("decisiveInstructions", buildJsonArray { words.forEachIndexed { index, value ->
                    add(buildJsonObject { put("offset", start + index * 4); put("word", value) }) } })
                put("literals", JsonArray(literals))
            }
        }
        private fun region(name: String, start: Int, end: Int): JsonObject {
            val textEnd = symbol("_etext"); val roStart = symbol("__start_rodata")
            val roEnd = symbol("__end_rodata"); val dataStart = symbol("_sdata")
            need(textEnd > 0 && textEnd <= roStart && roStart < roEnd && roEnd <= dataStart &&
                dataStart < kernel.size, "DATA_BOUNDARIES")
            return if (name == "mntns_operations") {
                need(roStart <= start && start < end && end <= roEnd, "RODATA_SYMBOL_RANGE")
                buildJsonObject { put("kind", "read-only-data"); put("beginSymbol", "__start_rodata")
                    put("beginOffset", roStart); put("endOffset", roEnd); put("endSource", "__end_rodata") }
            } else {
                need(dataStart <= start && start < end && end <= kernel.size, "DATA_SYMBOL_RANGE")
                buildJsonObject { put("kind", "loaded-post-init-data"); put("beginSymbol", "_sdata")
                    put("beginOffset", dataStart); put("endOffset", kernel.size); put("endSource", "input-file-boundary") }
            }
        }
        private fun callbacks(): Map<Int, JsonObject> {
            val textStart = symbol("_stext"); val textEnd = symbol("_etext")
            val result = linkedMapOf<Int, JsonObject>()
            for (logical in listOf("mntns_get", "mntns_put", "mntns_install", "mntns_owner")) {
                val bodyName = symbols.bodySymbolNames(logical).distinct().singleOrNull()
                    ?: error("LEGACY_IMAGE_OPAQUE_DATA:CALLBACK_BODY_NAME:$logical")
                val body = symbol(bodyName); val canonical = symbol("$bodyName.cfi_jt")
                val instruction = word(canonical)
                need(body in textStart until textEnd && canonical in textStart until textEnd &&
                    instruction and 0xfc000000L == 0x14000000L &&
                    canonical.toLong() + signed(instruction and 0x3ffffffL, 26) * 4 == body.toLong(),
                    "CALLBACK_CANONICAL_BRANCH:$logical")
                need(canonical !in result, "CALLBACK_CANONICAL_ALIAS")
                result[canonical] = buildJsonObject {
                    put("logicalName", logical); put("canonicalName", "$bodyName.cfi_jt")
                    put("canonicalOffset", canonical); put("canonicalJumpWord", instruction)
                    put("bodyName", bodyName); put("bodyOffset", body)
                }
            }
            return result
        }
        fun selected(name: String): JsonObject {
            need(name in names, "UNSUPPORTED_SYMBOL:$name")
            records[name]?.let { return it }
            val start = symbol(name)
            val end = symbols.nextOffset(start) ?: error("LEGACY_IMAGE_OPAQUE_DATA:DATA_SYMBOL_BOUNDARY:$name")
            need(start >= 0 && start < end && end <= kernel.size && start % 8 == 0, "DATA_SYMBOL_BOUNDARY:$name")
            val dataRegion = region(name, start, end)
            val callbacks = if (name == "mntns_operations") callbacks() else emptyMap()
            val targetNames = when (name) {
                "init_pid_ns" -> listOf("init_task", "init_user_ns")
                "init_cred" -> listOf("root_user", "init_user_ns", "init_groups")
                else -> emptyList()
            }
            val dataTargets = targetNames.mapNotNull { target ->
                symbols.offsetsOf(target).distinct().singleOrNull()?.let { it.toLong() to target } }.toMap()
            val slots = mutableSetOf<Long>(); val boundCallbacks = mutableSetOf<Int>()
            val relocations = arrayListOf<JsonObject>()
            for (item in relative()) {
                if (item.slot < start || item.slot >= end) continue
                need(item.slot % 8 == 0L && item.slot + 8 <= end && slots.add(item.slot), "DATA_RELOCATION_SLOT")
                relocations += buildJsonObject {
                    put("recordOffset", item.record); put("targetOffset", item.slot)
                    put("slotOffset", item.slot - start); put("info", 1027)
                    put("linkedTargetAddress", hex(linkBase + item.slot)); put("linkedAddendAddress", hex(item.addend))
                    put("addendOffset", item.target); put("raw", bytesHex(kernel.copyOfRange(item.record, item.record + 24)))
                    val callback = if (item.target in 0..Int.MAX_VALUE.toLong()) callbacks[item.target.toInt()] else null
                    when {
                        callback != null -> { put("callback", callback); boundCallbacks += item.target.toInt() }
                        item.target in dataTargets -> put("targetSymbol", dataTargets.getValue(item.target))
                        name == "mntns_operations" && item.slot == start.toLong() -> {
                            need(item.target >= 0 && item.target < kernel.size, "DATA_NAME_BOUNDS")
                            val at = item.target.toInt()
                            val stop = (at until minOf(kernel.size.toLong(), item.target + 64).toInt())
                                .firstOrNull { kernel[it] == 0.toByte() }
                                ?: error("LEGACY_IMAGE_OPAQUE_DATA:DATA_NAME_STRING")
                            need((at until stop).all { (kernel[it].toInt() and 255) in 32..126 }, "DATA_NAME_STRING")
                            put("targetText", String(kernel, at, stop - at, Charsets.US_ASCII))
                        }
                    }
                }
            }
            need(relocations.isNotEmpty(), "DATA_RELOCATIONS:$name")
            need(callbacks.isEmpty() || boundCallbacks == callbacks.keys, "DATA_CALLBACK_BINDINGS")
            val source = kernel.copyOfRange(start, end)
            return buildJsonObject {
                put("schema", SCHEMA); put("origin", "input-image-relocations"); put("name", name)
                put("consumption", "borrow-original-target-pointer"); put("kernelBytes", kernel.size)
                put("kernelSha256", kernelSha256); put("fileOffset", start); put("uniqueSymbol", true)
                put("dataRegion", dataRegion)
                put("boundaryUpperBound", buildJsonObject {
                    put("kind", "next-symbol-start"); put("bytes", end - start); put("nextSymbolOffset", end)
                    put("completeCType", false); put("boundaryIsCSize", false)
                })
                put("sourceBytesSha256", UltraKernelSpec.sha256(source)); put("sourceBytes", bytesHex(source))
                put("relocationTable", table); put("relocateRoutine", routine); put("relocations", JsonArray(relocations))
            }.also { records[name] = it }
        }
    }
    fun derive(kernel: ByteArray, symbols: UltraKernelSymbols) = Facts(kernel, symbols)
}
