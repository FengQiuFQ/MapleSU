package dev.maplesu.manager.ultrakernel

import kotlinx.serialization.json.*

/** Machine accesses and real storage extents; these records are not BTF types. */
internal object UltraKernelLegacyRuntimeFields {
    private val namespace = setOf("task_struct.fs", "task_struct.files", "task_struct.nsproxy",
        "fs_struct.root", "fs_struct.pwd", "path.mnt", "path.dentry", "nsproxy.mnt_ns", "files_struct.count")
    private val sync = setOf("fs_struct.lock", "fs_struct.seq")
    private val taskFlags = setOf("task_struct.real_parent", "task_struct.atomic_flags")
    val supported: Set<String> = namespace + sync + taskFlags + UltraKernelRuntimeTaskCredFields.supported +
        UltraKernelRuntimeFsFields.supported
    val supportedAddresses: Set<String> = UltraKernelRuntimeTaskCredFields.supportedAddresses +
        UltraKernelRuntimeFsFields.supportedAddresses

    class Facts internal constructor(private val kernel: ByteArray, private val symbols: UltraKernelSymbols) {
        private val layouts by lazy { UltraKernelLegacyNamespaceLayouts.derive(kernel, symbols) }
        private val fields = mutableMapOf<String, JsonObject>()
        fun selectedAddress(name: String): JsonObject {
            need(name in supportedAddresses, "RUNTIME_ADDRESS_UNSUPPORTED:$name")
            return if (name in UltraKernelRuntimeTaskCredFields.supportedAddresses)
                UltraKernelRuntimeTaskCredFields.selectedAddress(kernel, symbols, name)
            else UltraKernelRuntimeFsFields.selectedAddress(kernel, symbols, name)
        }
        fun selected(name: String): JsonObject = fields.getOrPut(name) {
            need(name in supported, "RUNTIME_FIELD_UNSUPPORTED:$name")
            if (name in UltraKernelRuntimeTaskCredFields.supported)
                return@getOrPut UltraKernelRuntimeTaskCredFields.selected(kernel, symbols, name)
            if (name in UltraKernelRuntimeFsFields.supported)
                return@getOrPut UltraKernelRuntimeFsFields.selected(kernel, symbols, name)
            val owner = name.substringBefore('.'); val member = name.substringAfter('.')
            val record: JsonObject
            val field: JsonObject
            val used = sortedMapOf<Int, Long>()
            var dataReads: JsonArray? = null
            if (name in namespace) {
                record = layouts.selected(owner, setOf(member))
                field = record.getValue("members").jsonObject.getValue(member).jsonObject
            } else if (name in taskFlags) {
                record = layouts.selected("task_struct", setOf("fs"))
                val view = Image(kernel, symbols)
                val offset: Int
                val encoding: String
                if (member == "real_parent") {
                    offset = realParent(view); encoding = "rcu-parent-task-pointer64"
                } else {
                    val result = atomicFlags(view); offset = result.first; dataReads = result.second
                    encoding = "atomic-bitset64-no-new-privs-bit0"
                }
                field = buildJsonObject { put("offset", offset); put("bytes", 8); put("semanticEncoding", encoding) }
                used.putAll(view.used)
            } else {
                record = layouts.selected("fs_struct", setOf("root", "pwd"))
                val view = Image(kernel, symbols)
                val (lock, sequence) = fsSync(view)
                field = buildJsonObject {
                    put("offset", if (member == "lock") lock else sequence); put("bytes", 4)
                    put("semanticEncoding", if (member == "lock") "qspinlock32-acquire-release8" else
                        "seqcount32-odd-even-under-spinlock")
                }
                used.putAll(view.used)
            }
            val extent = record.getValue("physicalExtent").jsonObject
            for (row in record.getValue("decisiveInstructions").jsonArray) {
                val item = row.jsonObject
                used[item.getValue("offset").jsonPrimitive.int] = item.getValue("word").jsonPrimitive.long
            }
            val offset = field.getValue("offset").jsonPrimitive.int; val bytes = field.getValue("bytes").jsonPrimitive.int
            need(offset >= 0 && bytes > 0 && offset.toLong() + bytes <= extent.getValue("bytes").jsonPrimitive.long,
                "RUNTIME_FIELD_EXTENT:$name")
            buildJsonObject {
                put("schema", "maplesu-image-runtime-field/1"); put("origin", "input-image-machine-code")
                put("kernelSha256", UltraKernelSpec.sha256(kernel)); put("name", name)
                put("offset", offset); put("bytes", bytes); put("ownerExtent", extent)
                put("semanticEncoding", field.getValue("semanticEncoding")); put("nominalTypeQualified", false)
                put("decisiveInstructions", buildJsonArray { for ((at, word) in used) add(buildJsonObject {
                    put("offset", at); put("word", word) }) })
                dataReads?.let { put("decisiveData", it) }
            }
        }
    }
    fun derive(kernel: ByteArray, symbols: UltraKernelSymbols) = Facts(kernel, symbols)
    fun selected(kernel: ByteArray, symbols: UltraKernelSymbols, name: String) = derive(kernel, symbols).selected(name)
    internal fun need(ok: Boolean, code: String) { require(ok) { "LEGACY_IMAGE_LAYOUT:$code" } }
    internal fun signed(value: Long, bits: Int) = if (value and (1L shl (bits - 1)) != 0L) value - (1L shl bits) else value
    internal fun branch(at: Int, word: Long) = at + (signed(word and 0x3ffffffL, 26) * 4).toInt()
    internal data class Op(val at: Int, val word: Long)
    internal class Image(val kernel: ByteArray, val symbols: UltraKernelSymbols) {
        val used = sortedMapOf<Int, Long>()
        init { need(kernel.size == symbols.imageSize, "IMAGE_IDENTITY") }
        fun word(at: Int, retain: Boolean = true): Long {
            need(at >= 0 && at % 4 == 0 && at <= kernel.size - 4, "WORD_BOUNDS")
            val word = UltraKernelA64.le32Bits(kernel, at).toLong() and 0xffffffffL
            if (retain) used[at] = word
            return word
        }
        fun function(name: String): List<Op> {
            val spelling = bodySpelling(name)
            val start = symbols.offsetsOf(spelling).distinct().singleOrNull() ?: error("LEGACY_IMAGE_LAYOUT:SYMBOL:$name")
            val end = symbols.nextOffset(start) ?: error("LEGACY_IMAGE_LAYOUT:FUNCTION_END:$name")
            need(start >= 0 && start < end && end <= kernel.size && start % 4 == 0 && end % 4 == 0 &&
                end - start <= 256 * 1024, "WINDOW")
            return (start until end step 4).map { Op(it, word(it, false)) }
        }
        fun bodySpelling(name: String): String {
            val names = symbols.bodySymbolNames(name).distinct()
            return if (name in names) name else names.singleOrNull()
                ?: error("LEGACY_IMAGE_LAYOUT:SYMBOL_BODY:$name")
        }
        fun one(rows: List<Op>, code: String, predicate: (Long) -> Boolean): Op {
            val row = rows.filter { predicate(it.word) }.singleOrNull() ?: error("LEGACY_IMAGE_LAYOUT:$code")
            word(row.at); return row
        }
        fun noClobber(rows: List<Op>, register: Int, start: Int, stop: Int, code: String) {
            for ((at, value) in rows) {
                if (at <= start || at >= stop) continue
                word(at)
                val writes = mutableSetOf<Int>()
                if (value and 0x7c000000L == 0x14000000L) {
                    if (value and 0x80000000L != 0L) need(register == 31 || register in 19..29, "$code:CALL")
                    continue
                }
                if (value and 0xff000010L == 0x54000000L || value and 0x7e000000L in setOf(0x34000000L, 0x36000000L) ||
                    value and 0xfe000000L == 0xd6000000L) continue
                if (value and 0x3a000000L == 0x28000000L) {
                    if (value and (1L shl 22) != 0L) { writes += (value and 31L).toInt(); writes += ((value ushr 10) and 31L).toInt() }
                    if (((value ushr 23) and 3L) in setOf(1L, 3L)) writes += ((value ushr 5) and 31L).toInt()
                } else if (value and 0x3b000000L == 0x39000000L) {
                    if (((value ushr 22) and 3L) != 0L) writes += (value and 31L).toInt()
                } else if (value and 0x3b000000L == 0x38000000L) {
                    if (((value ushr 22) and 3L) != 0L) writes += (value and 31L).toInt()
                    if (((value ushr 10) and 3L) in setOf(1L, 3L) && value and (1L shl 21) == 0L)
                        writes += ((value ushr 5) and 31L).toInt()
                } else if (value and 0xfff00000L == 0xd5100000L) continue
                else if (register == 31) {
                    if (value and 0x1f000000L in setOf(0x11000000L, 0x0b000000L) && value and (1L shl 29) == 0L)
                        writes += (value and 31L).toInt()
                } else writes += (value and 31L).toInt()
                need(register !in writes, "$code:${at.toString(16)}")
            }
        }
    }
    internal fun calls(view: Image, rows: List<Op>, name: String): List<Int> {
        val spelling = view.bodySpelling(name)
        val body = view.symbols.offsetsOf(spelling).distinct().singleOrNull()
            ?: error("LEGACY_IMAGE_LAYOUT:CALL_SYMBOL:$name")
        val targets = mutableSetOf(body)
        val canonical = view.symbols.offsetsOf("$spelling.cfi_jt").distinct()
        need(canonical.size <= 1, "NAMESPACE_CALL_THUNK_AMBIGUOUS:$name")
        for (at in canonical) {
            val first = view.word(at)
            val branchAt = if (first == 0xd503245fL || first == 0xd50324dfL) at + 4 else at
            val word = view.word(branchAt)
            need(word and 0xfc000000L == 0x14000000L && branch(branchAt, word) == body, "NAMESPACE_CALL_THUNK:$name")
            targets += at
        }
        return rows.filter { it.word and 0xfc000000L == 0x94000000L && branch(it.at, it.word) in targets }
            .map { view.word(it.at); it.at }
    }
    internal fun call(view: Image, rows: List<Op>, name: String) = calls(view, rows, name).singleOrNull()
        ?: error("LEGACY_IMAGE_LAYOUT:NAMESPACE_CALL:$name")
    internal fun saved(view: Image, rows: List<Op>, argument: Int): Pair<Int, Int> =
        view.one(rows, "NAMESPACE_SAVED_ARGUMENT:$argument") {
            it and 0xffffffe0L == (0xaa0003e0L or (argument.toLong() shl 16)) && (it and 31L) in 19L..29L
        }.let { it.at to (it.word and 31L).toInt() }
    internal fun movArgument(view: Image, rows: List<Op>, call: Int, source: Int): Int {
        val row = rows.filter { it.at < call && it.word == (0xaa0003e0L or (source.toLong() shl 16)) }.lastOrNull()
            ?: error("LEGACY_IMAGE_LAYOUT:NAMESPACE_CALL_ARGUMENT")
        view.word(row.at); view.noClobber(rows, 0, row.at, call, "NAMESPACE_CALL_ARGUMENT_CLOBBER")
        return row.at
    }
    private fun constantBefore(view: Image, rows: List<Op>, register: Int, stop: Int): Pair<Long, Int> {
        var tracked = register
        for ((at, word) in rows.asReversed()) {
            if (at >= stop || (word and 31L).toInt() != tracked) continue
            view.word(at)
            if (word and 0x7fe0ffe0L == 0x2a0003e0L) {
                tracked = ((word ushr 16) and 31L).toInt()
                if (tracked == 31) return 0L to at
                continue
            }
            if (word and 0x7f800000L == 0x52800000L)
                return (((word ushr 5) and 0xffffL) shl (((word ushr 21) and 3L).toInt() * 16)) to at
            error("LEGACY_IMAGE_LAYOUT:RUNTIME_CONSTANT_VALUE")
        }
        error("LEGACY_IMAGE_LAYOUT:RUNTIME_CONSTANT_MISSING")
    }
    internal fun qspin(view: Image) {
        val rows = view.function("_raw_spin_lock")
        val atomic = view.one(rows, "RUNTIME_QSPIN_CAS32") { it and 0xffe0fc00L == 0x88e07c00L }
        val register = ((atomic.word ushr 5) and 31L).toInt()
        val savedAt = view.one(rows.filter { it.at < atomic.at }, "RUNTIME_QSPIN_ARGUMENT") {
            it == (0xaa0003e0L or register.toLong()) }.at
        val compare = ((atomic.word ushr 16) and 31L).toInt(); val desired = (atomic.word and 31L).toInt()
        val (zero, zeroAt) = constantBefore(view, rows, compare, atomic.at)
        val (one, oneAt) = constantBefore(view, rows, desired, atomic.at)
        need(zero == 0L && one == 1L, "RUNTIME_QSPIN_CAS_VALUES")
        need(savedAt < zeroAt && zeroAt < atomic.at && oneAt < atomic.at, "RUNTIME_QSPIN_ORDER")
        view.noClobber(rows, register, savedAt, atomic.at, "RUNTIME_QSPIN_POINTER")
        val candidates = mutableListOf<Int>(); val addresses = rows.mapTo(mutableSetOf()) { it.at }
        for ((at, word) in rows) {
            if (word and 0xfc000000L != 0x14000000L) continue
            val target = branch(at, word)
            if (target in addresses || target < 0 || target > view.kernel.size - 28) continue
            val words = (0 until 7).map { view.word(target + it * 4, false) }
            if (words[0] and 0xffffffe0L != (0xf9800000L or (register.toLong() shl 5))) continue
            val load = words[1]
            if (load and 0xffffffe0L != (0x885ffc00L or (register.toLong() shl 5))) continue
            val loaded = load and 31L; val eor = words[2]
            if (eor and 0xffe0ffe0L != (0x4a000000L or (loaded shl 5))) continue
            val check = eor and 31L; val expected = ((eor ushr 16) and 31L).toInt()
            if (words[3] != (0x35000000L or (3L shl 5) or check)) continue
            val store = words[4]
            if (store and 0xffe0ffe0L != (0x88007c00L or (register.toLong() shl 5))) continue
            val status = (store ushr 16) and 31L; val replacement = (store and 31L).toInt()
            if (words[5] != (0x35000000L or ((-4L and 0x7ffffL) shl 5) or status)) continue
            if (words[6] and 0xfc000000L != 0x14000000L || branch(target + 24, words[6]) != at + 4) continue
            val before = rows.filter { it.at < at }
            val expectedZero = view.one(before, "RUNTIME_QSPIN_LLSC_ZERO") { it == (0xaa1f03e0L or expected.toLong()) }.at
            val desiredOne = view.one(before, "RUNTIME_QSPIN_LLSC_ONE") { it == (0x52800020L or replacement.toLong()) }.at
            view.noClobber(rows, expected, expectedZero, at, "RUNTIME_QSPIN_LLSC_EXPECTED")
            view.noClobber(rows, replacement, desiredOne, at, "RUNTIME_QSPIN_LLSC_REPLACEMENT")
            for (index in 0 until 7) view.word(target + index * 4)
            view.word(at); candidates += target
        }
        need(candidates.size == 1, "RUNTIME_QSPIN_LLSC_PATH")
        val slow = call(view, rows, "queued_spin_lock_slowpath"); movArgument(view, rows, slow, register)
        val unlock = view.function("_raw_spin_unlock")
        val release = view.one(unlock, "RUNTIME_QSPIN_RELEASE8") { it and 0xffffffe0L == 0x089ffc00L }
        val value = (release.word and 31L).toInt()
        val zeroRelease = view.one(unlock.filter { it.at < release.at }, "RUNTIME_QSPIN_RELEASE_ZERO") {
            it == (0x2a1f03e0L or value.toLong()) }.at
        view.noClobber(unlock, 0, unlock.first().at - 4, release.at, "RUNTIME_QSPIN_RELEASE_ARGUMENT")
        view.noClobber(unlock, value, zeroRelease, release.at, "RUNTIME_QSPIN_RELEASE_VALUE")
    }
    private fun fsSync(view: Image): Pair<Int, Int> {
        val values = mutableListOf<Pair<Int, Int>>()
        for (anchor in listOf("set_fs_root", "set_fs_pwd")) {
            val rows = view.function(anchor); val (savedAt, fs) = saved(view, rows, 0)
            val pathRecord = UltraKernelLegacyNamespaceLayouts.derive(view.kernel, view.symbols).selected("fs_struct",
                setOf(if (anchor == "set_fs_root") "root" else "pwd"))
            val pathOffset = pathRecord.getValue("members").jsonObject.values.single().jsonObject.getValue("offset").jsonPrimitive.int
            // Retain the same path consumer proof used for this field's reference/release semantics.
            for (row in pathRecord.getValue("decisiveInstructions").jsonArray) {
                val item = row.jsonObject; view.used[item.getValue("offset").jsonPrimitive.int] = item.getValue("word").jsonPrimitive.long
            }
            val locked = call(view, rows, "_raw_spin_lock"); val unlocked = call(view, rows, "_raw_spin_unlock")
            val addition = view.one(rows.filter { it.at > savedAt && it.at < locked }, "RUNTIME_FS_LOCK_ADDRESS") {
                it and 0xffc003e0L == (0x91000000L or (fs.toLong() shl 5)) && (it and 31L) in 19L..29L }
            val lock = (addition.word and 31L).toInt(); val lockOffset = ((addition.word ushr 10) and 4095L).toInt()
            need(lock != fs && lockOffset > 0, "RUNTIME_FS_LOCK_OFFSET")
            movArgument(view, rows, locked, lock); movArgument(view, rows, unlocked, lock)
            view.noClobber(rows, fs, savedAt, unlocked, "RUNTIME_FS_SYNC_OWNER")
            view.noClobber(rows, lock, addition.at, unlocked, "RUNTIME_FS_SYNC_LOCK")
            val loads = rows.filter { it.at > locked && it.at < unlocked &&
                it.word and 0xffc003e0L == (0xb9400000L or (fs.toLong() shl 5)) }
            need(loads.size == 2, "RUNTIME_FS_SEQUENCE_LOADS")
            val sequence = loads.map { (((it.word ushr 10) and 4095L) * 4).toInt() }.distinct().singleOrNull()
                ?: error("LEGACY_IMAGE_LAYOUT:RUNTIME_FS_SEQUENCE_MEMBER")
            val stores = mutableListOf<Int>()
            for ((index, load) in loads.withIndex()) {
                val register = load.word and 31L; val stop = if (index + 1 < loads.size) loads[index + 1].at else unlocked
                val added = view.one(rows.filter { it.at > load.at && it.at < stop }, "RUNTIME_FS_SEQUENCE_INCREMENT") {
                    it == (0x11000400L or (register shl 5) or register) }.at
                val stored = view.one(rows.filter { it.at > added && it.at < stop }, "RUNTIME_FS_SEQUENCE_PUBLISH") {
                    it == (0xb9000000L or ((sequence / 4).toLong() shl 10) or (fs.toLong() shl 5) or register) }.at
                view.word(load.at)
                view.noClobber(rows, register.toInt(), load.at, added, "RUNTIME_FS_SEQUENCE_VALUE")
                view.noClobber(rows, register.toInt(), added, stored, "RUNTIME_FS_SEQUENCE_RESULT")
                stores += stored
            }
            val pathStore = view.one(rows, "RUNTIME_FS_SYNC_PATH") { it and 0xffc003e0L ==
                (0xa9000000L or (fs.toLong() shl 5)) && ((it ushr 15) and 127L) * 8 == pathOffset.toLong() }.at
            val barriers = rows.filter { it.word == 0xd5033abfL && it.at > stores[0] && it.at < loads[1].at }.map { it.at }
            need(barriers.size == 2 && barriers[0] < pathStore && pathStore < barriers[1] &&
                stores[0] < pathStore && pathStore < stores[1], "RUNTIME_FS_SEQUENCE_BARRIERS")
            barriers.forEach { view.word(it) }
            need(sequence >= 0 && (sequence + 4 <= lockOffset || lockOffset + 4 <= sequence) &&
                (sequence + 4 <= pathOffset || pathOffset + 16 <= sequence), "RUNTIME_FS_SYNC_OVERLAP")
            values += lockOffset to sequence
        }
        need(values.distinct().size == 1, "RUNTIME_FS_SYNC_CONFLICT"); qspin(view)
        return values.singleOrNull() ?: values.first()
    }
    private fun realParent(view: Image): Int {
        val rows = view.function("__arm64_sys_getppid")
        val shape = listOf(0xf800865eL, 0xa9be7bfdL, 0xf9000bf3L, 0x910003fdL, null, 0xd5384108L,
            null, 0x52800021L, 0xaa1f03e2L, null, 0x2a0003f3L, null, 0x93407e60L,
            0xf9400bf3L, 0xa8c27bfdL, 0xf85f8e5eL, 0xd65f03c0L)
        need(rows.size == shape.size, "RUNTIME_PARENT_FUNCTION_SHAPE")
        for ((row, expected) in rows.zip(shape)) if (expected != null) {
            need(row.word == expected, "RUNTIME_PARENT_INSTRUCTION"); view.word(row.at)
        }
        for ((index, name) in listOf(4 to "__rcu_read_lock", 9 to "__task_pid_nr_ns", 11 to "__rcu_read_unlock"))
            need(call(view, rows, name) == rows[index].at, "RUNTIME_PARENT_CALL:$name")
        val load = rows[6]
        need(load.word and 0xffc003ffL == 0xf9400100L, "RUNTIME_PARENT_TASK_POINTER"); view.word(load.at)
        return (((load.word ushr 10) and 4095L) * 8).toInt()
    }
    private fun expect(view: Image, at: Int, expected: Long, code: String) = need(view.word(at) == expected, code)
    private fun address(at: Int, word: Long): Int {
        val immediate = (((word ushr 5) and 0x7ffffL) shl 2) or ((word ushr 29) and 3L)
        val value = if (word and 0x9f000000L == 0x90000000L)
            (at.toLong() and -4096L) + (signed(immediate, 21) shl 12) else at + signed(immediate, 21)
        need(value in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong(), "RUNTIME_PRCTL_ADDRESS_RANGE")
        return value.toInt()
    }
    private fun branch19(view: Image, at: Int, mask: Long, opcode: Long): Int {
        val word = view.word(at)
        need(word and mask == opcode, "RUNTIME_PRCTL_CONDITIONAL_BRANCH")
        return at + (signed((word ushr 5) and 0x7ffffL, 19) * 4).toInt()
    }
    private fun atomicFlags(view: Image): Pair<Int, JsonArray> {
        val rows = view.function("__do_sys_prctl"); val start = rows.first().at; val end = rows.last().at + 4
        val wrapper = view.function("__arm64_sys_prctl"); val called = call(view, wrapper, "__do_sys_prctl")
        val wrapperAt = called - 16
        need((0 until 4).map { view.word(wrapperAt + it * 4) } ==
            listOf(0xb9400008L, 0xa9408801L, 0xa9419003L, 0x2a0803e0L), "RUNTIME_PRCTL_SYSCALL_ARGUMENTS")
        val dispatched = view.one(rows, "RUNTIME_PRCTL_OPTION_MINUS_ONE") { it == 0x51000708L }.at
        for ((delta, expected) in listOf(4 to 0x7100dd1fL, 8 to 0x928002a0L, 12 to 0xd5384113L,
                32 to 0x7868792bL, 36 to 0x8b0b094aL, 40 to 0xd61f0140L))
            expect(view, dispatched + delta, expected, "RUNTIME_PRCTL_DISPATCH")
        need(view.word(dispatched + 16) and 0xff00001fL == 0x54000008L, "RUNTIME_PRCTL_OPTION_BOUND")
        for ((register, word) in listOf(21 to 0xaa0403f5L, 23 to 0xaa0303f7L, 22 to 0xaa0203f6L,
                20 to 0xaa0103f4L, 24 to 0x2a0003f8L)) {
            val savedAt = view.one(rows.filter { it.at < dispatched }, "RUNTIME_PRCTL_SAVED_ARGUMENT") { it == word }.at
            view.noClobber(rows, register, savedAt, dispatched + 40, "RUNTIME_PRCTL_ARGUMENT_LIFETIME")
        }
        val page = view.word(dispatched + 20); val add = view.word(dispatched + 24); val base = view.word(dispatched + 28)
        need(page and 0x9f00001fL == 0x90000009L && add and 0xffc003ffL == 0x91000129L &&
            base and 0x9f00001fL == 0x1000000aL, "RUNTIME_PRCTL_TABLE_ADDRESS")
        val table = address(dispatched + 20, page) + ((add ushr 10) and 4095L).toInt()
        val labels = address(dispatched + 28, base)
        val reads = mutableListOf<JsonObject>(); val cases = mutableListOf<Int>()
        for (option in listOf(38, 39)) {
            val at = table + (option - 1) * 2
            need(at >= 0 && at <= view.kernel.size - 2, "RUNTIME_PRCTL_TABLE_BOUNDS")
            val low = view.kernel[at].toInt() and 255; val high = view.kernel[at + 1].toInt() and 255
            val target = labels + (low or (high shl 8)) * 4
            need(target >= start && target < end, "RUNTIME_PRCTL_CASE_BOUNDS")
            reads += buildJsonObject {
                put("offset", at); put("bytes", 2); put("hex", "%02x%02x".format(low, high))
            }
            cases += target
        }
        val setter = cases[0]; val getter = cases[1]
        for ((delta, expected) in listOf(0 to 0xf100069fL, 4 to 0x928002a0L, 12 to 0xaa1702a8L, 16 to 0xaa160108L))
            expect(view, setter + delta, expected, "RUNTIME_NO_NEW_PRIVS_SET_ARGUMENTS")
        val rejected = branch19(view, setter + 8, 0xff00001fL, 0x54000001L)
        val rejectedOther = branch19(view, setter + 20, 0xff00001fL, 0xb5000008L)
        need(rejected == rejectedOther, "RUNTIME_NO_NEW_PRIVS_SET_REJECT")
        val memberAddress = view.word(setter + 24)
        need(memberAddress and 0xffc003ffL == 0x91000268L, "RUNTIME_NO_NEW_PRIVS_MEMBER_ADDRESS")
        val offset = ((memberAddress ushr 10) and 4095L).toInt()
        var jump = setter + 28; val visited = mutableSetOf<Int>()
        for (iteration in 0 until 4) {
            val word = view.word(jump)
            if (word and 0xfc000000L != 0x14000000L) break
            val target = branch(jump, word)
            need(target >= start && target < end && visited.add(target), "RUNTIME_NO_NEW_PRIVS_ATOMIC_BRANCH")
            jump = target
        }
        for ((delta, expected) in listOf(0 to 0xf9800111L, 4 to 0xc85f7d09L, 8 to 0xb2400129L,
                12 to 0xc80a7d09L, 16 to 0x35ffffaaL))
            expect(view, jump + delta, expected, "RUNTIME_NO_NEW_PRIVS_ATOMIC_OR64")
        val finish = view.word(jump + 20)
        need(finish and 0xfc000000L == 0x14000000L, "RUNTIME_NO_NEW_PRIVS_ATOMIC_FINISH")
        val returned = branch(jump + 20, finish)
        expect(view, returned, 0xaa1f03e0L, "RUNTIME_NO_NEW_PRIVS_SET_SUCCESS")
        val setExit = view.word(returned + 4)
        need(setExit and 0xfc000000L == 0x14000000L && branch(returned + 4, setExit) == rejected,
            "RUNTIME_NO_NEW_PRIVS_SET_RETURN")
        for ((delta, expected) in listOf(0 to 0xaa1702a8L, 4 to 0xaa140108L, 8 to 0xaa160108L, 20 to 0x92400100L))
            expect(view, getter + delta, expected, "RUNTIME_NO_NEW_PRIVS_GET_ARGUMENTS")
        branch19(view, getter + 12, 0xff00001fL, 0xb5000008L)
        val load = view.word(getter + 16)
        need(load and 0xffc003ffL == 0xf9400268L && ((load ushr 10) and 4095L) * 8 == offset.toLong(),
            "RUNTIME_NO_NEW_PRIVS_READBACK_MEMBER")
        val getExit = view.word(getter + 24)
        need(getExit and 0xfc000000L == 0x14000000L && branch(getter + 24, getExit) == rejected,
            "RUNTIME_NO_NEW_PRIVS_GET_RETURN")
        return offset to JsonArray(reads)
    }
}
