package dev.maplesu.manager.ultrakernel

import kotlinx.serialization.json.*

/** Selected namespace accesses and real slab storage from the input Image. */
internal object UltraKernelLegacyNamespaceLayouts {
    class Facts internal constructor(private val kernel: ByteArray, private val symbols: UltraKernelSymbols) {
        private val records = mutableMapOf<String, JsonObject>()
        fun selected(typeName: String, members: Collection<String>): JsonObject {
            val record = records.getOrPut(typeName) { layout(kernel, symbols, typeName) }
            val fields = record.getValue("members").jsonObject
            val names = members.toSortedSet()
            need(names.isNotEmpty() && names.all(fields::containsKey), "MEMBERS:$typeName")
            return JsonObject(record.toMutableMap().apply {
                put("members", JsonObject(names.associateWith(fields::getValue)))
            })
        }
    }
    fun derive(kernel: ByteArray, symbols: UltraKernelSymbols) = Facts(kernel, symbols)
    private fun need(value: Boolean, code: String) {
        require(value) { "LEGACY_IMAGE_LAYOUT:$code" }
    }
    private fun signed(value: Long, bits: Int) = if (value and (1L shl (bits - 1)) != 0L)
        value - (1L shl bits) else value
    private fun branch(at: Int, word: Long) = at + (signed(word and 0x3ffffffL, 26) * 4).toInt()
    private fun address(at: Int, word: Long): Long {
        val immediate = ((word ushr 5) and 0x7ffffL) shl 2 or ((word ushr 29) and 3L)
        return if (word and 0x9f000000L == 0x90000000L)
            (at.toLong() and -4096L) + (signed(immediate, 21) shl 12) else at + signed(immediate, 21)
    }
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
        fun function(name: String): List<Op> {
            val start = symbols.offsetsOf(name).distinct().singleOrNull()
                ?: error("LEGACY_IMAGE_LAYOUT:SYMBOL:$name")
            val stop = symbols.nextOffset(start) ?: error("LEGACY_IMAGE_LAYOUT:FUNCTION_END:$name")
            need(start >= 0 && start < stop && stop <= kernel.size && start % 4 == 0 && stop % 4 == 0 &&
                stop - start <= 256 * 1024, "WINDOW")
            return (start until stop step 4).map { Op(it, word(it, false)) }
        }
        fun one(rows: List<Op>, code: String, predicate: (Long) -> Boolean): Op {
            val found = rows.filter { predicate(it.word) }.singleOrNull()
                ?: error("LEGACY_IMAGE_LAYOUT:$code")
            word(found.at)
            return found
        }
        fun exact(at: Int, expected: Long, code: String) { need(word(at) == expected, code) }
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
                    if (value and (1L shl 22) != 0L) {
                        writes += (value and 31L).toInt(); writes += ((value ushr 10) and 31L).toInt()
                    }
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
    private fun calls(view: Image, rows: List<Op>, name: String): List<Int> {
        val targets = view.symbols.offsetsOf(name).toMutableSet()
        for (at in view.symbols.offsetsOf("$name.cfi_jt")) {
            val word = view.word(at)
            need(word and 0xfc000000L == 0x14000000L && branch(at, word) in targets, "NAMESPACE_CALL_THUNK:$name")
            targets += at
        }
        return rows.filter { it.word and 0xfc000000L == 0x94000000L && branch(it.at, it.word) in targets }
            .map { view.word(it.at); it.at }
    }
    private fun call(view: Image, rows: List<Op>, name: String) = calls(view, rows, name).singleOrNull()
        ?: error("LEGACY_IMAGE_LAYOUT:NAMESPACE_CALL:$name")
    private fun saved(view: Image, rows: List<Op>, argument: Int): Pair<Int, Int> =
        view.one(rows, "NAMESPACE_SAVED_ARGUMENT:$argument") {
            it and 0xffffffe0L == (0xaa0003e0L or (argument.toLong() shl 16)) && (it and 31L) in 19L..29L
        }.let { it.at to (it.word and 31L).toInt() }
    private fun preservedPath(view: Image, rows: List<Op>, register: Int, start: Int, stop: Int) {
        val instructions = rows.associateBy { it.at }
        val pending = ArrayDeque<Int>().apply { addLast(start + 4) }
        val visited = mutableSetOf<Int>()
        while (pending.isNotEmpty()) {
            val at = pending.removeLast()
            if (at == stop) return
            val op = instructions[at] ?: continue
            if (!visited.add(at)) continue
            try { view.noClobber(listOf(op), register, at - 4, at + 4, "NAMESPACE_PATH_CLOBBER") }
            catch (_: IllegalArgumentException) { continue }
            val word = op.word
            when {
                word and 0xfc000000L == 0x14000000L -> pending.addLast(branch(at, word))
                word and 0xfe000000L == 0xd6000000L -> continue
                word and 0xff000010L == 0x54000000L || word and 0x7e000000L == 0x34000000L -> {
                    pending.addLast(at + 4); pending.addLast(at + (signed((word ushr 5) and 0x7ffffL, 19) * 4).toInt())
                }
                word and 0x7e000000L == 0x36000000L -> {
                    pending.addLast(at + 4); pending.addLast(at + (signed((word ushr 5) and 0x3fffL, 14) * 4).toInt())
                }
                else -> pending.addLast(at + 4)
            }
        }
        need(false, "NAMESPACE_PRESERVED_PATH")
    }
    private fun load(view: Image, rows: List<Op>, base: Int, register: Int? = null): Triple<Int, Int, Int> =
        view.one(rows, "NAMESPACE_LOAD:$base") { it and 0xffc003e0L == (0xf9400000L or (base.toLong() shl 5)) &&
            (register == null || (it and 31L).toInt() == register) }.let {
            Triple(it.at, (it.word and 31L).toInt(), (((it.word ushr 10) and 4095L) * 8).toInt()) }
    private fun movArgument(view: Image, rows: List<Op>, call: Int, source: Int): Int {
        val at = rows.lastOrNull { it.at < call && it.word == (0xaa0003e0L or (source.toLong() shl 16)) }?.at
            ?: error("LEGACY_IMAGE_LAYOUT:NAMESPACE_CALL_ARGUMENT")
        view.word(at); view.noClobber(rows, 0, at, call, "NAMESPACE_CALL_ARGUMENT_CLOBBER")
        return at
    }
    private fun taskMember(view: Image, anchor: String, release: String? = null): Int {
        val rows = view.function(anchor)
        val (loaded, pointer, offset) = load(view, rows, 0)
        val (moved, task) = saved(view, rows, 0)
        val cleared = view.one(rows, "NAMESPACE_TASK_DETACH:$anchor") {
            it == (0xf900001fL or ((offset / 8).toLong() shl 10) or (task.toLong() shl 5)) }.at
        need(loaded < moved && moved < cleared && offset > 0, "NAMESPACE_TASK_MEMBER_ORDER")
        view.noClobber(rows, 0, rows.first().at - 4, loaded, "NAMESPACE_TASK_INPUT")
        view.noClobber(rows, task, moved, cleared, "NAMESPACE_TASK_SAVED")
        if (release != null) {
            val called = call(view, rows, release)
            need(cleared < movArgument(view, rows, called, pointer), "NAMESPACE_TASK_RELEASE_ORDER")
            view.noClobber(rows, pointer, loaded, called, "NAMESPACE_TASK_MEMBER_LIFETIME")
        }
        return offset
    }
    private fun taskNsproxy(view: Image): Int {
        val rows = view.function("switch_task_namespaces")
        val (moved, task) = saved(view, rows, 0); val (newAt, new) = saved(view, rows, 1)
        val (loaded, old, offset) = load(view, rows, task)
        val stored = view.one(rows, "NAMESPACE_NSPROXY_EXCHANGE") {
            it == (0xf9000000L or ((offset / 8).toLong() shl 10) or (task.toLong() shl 5) or new.toLong()) }.at
        val locked = call(view, rows, "_raw_spin_lock"); val unlocked = call(view, rows, "_raw_spin_unlock")
        val released = call(view, rows, "free_nsproxy")
        need(moved < locked && locked < loaded && loaded < stored && stored < unlocked && unlocked < released &&
            newAt < stored, "NAMESPACE_NSPROXY_EXCHANGE_ORDER")
        view.noClobber(rows, task, moved, stored, "NAMESPACE_NSPROXY_TASK")
        view.noClobber(rows, new, newAt, stored, "NAMESPACE_NSPROXY_NEW")
        movArgument(view, rows, released, old)
        return offset
    }
    private fun cacheInput(view: Image, consumer: String): Long {
        val rows = view.function(consumer); val called = call(view, rows, "kmem_cache_alloc")
        val moved = view.one(rows.filter { it.at < called }, "NAMESPACE_CACHE_ARGUMENT:$consumer") {
            it and 0xffe0ffffL == 0xaa0003e0L }
        val pointer = ((moved.word ushr 16) and 31L).toInt()
        val loaded = rows.lastOrNull { it.at < moved.at && it.word and 0xffc0001fL == (0xf9400000L or pointer.toLong()) }
            ?: error("LEGACY_IMAGE_LAYOUT:NAMESPACE_CACHE_INPUT_LOAD:$consumer")
        val pageRegister = ((loaded.word ushr 5) and 31L).toInt()
        val page = rows.lastOrNull { it.at < loaded.at && it.word and 0x9f00001fL == (0x90000000L or pageRegister.toLong()) }
            ?: error("LEGACY_IMAGE_LAYOUT:NAMESPACE_CACHE_INPUT_PAGE:$consumer")
        for (at in listOf(moved.at, loaded.at, page.at)) view.word(at)
        view.noClobber(rows, pageRegister, page.at, loaded.at, "NAMESPACE_CACHE_INPUT_ADDRESS")
        view.noClobber(rows, pointer, loaded.at, moved.at, "NAMESPACE_CACHE_INPUT_POINTER")
        view.noClobber(rows, 0, moved.at, called, "NAMESPACE_CACHE_INPUT_FORWARD")
        return address(page.at, page.word) + ((loaded.word ushr 10) and 4095L) * 8
    }
    private fun slab(view: Image, owner: String, initializer: String, consumer: String): Int {
        val rows = view.function(initializer)
        val allocators = (calls(view, rows, "kmem_cache_create") + calls(view, rows, "kmem_cache_create_usercopy")).distinct().sorted()
        val expected = cacheInput(view, consumer); val candidates = arrayListOf<Int>()
        for (called in allocators) {
            val page = view.word(called + 4); val store = view.word(called + 8); val pageReg = page and 31L
            if (page and 0x9f000000L != 0x90000000L || pageReg in setOf(0L, 31L) ||
                store and 0xffc003ffL != (0xf9000000L or (pageReg shl 5))) continue
            if (address(called + 4, page) + ((store ushr 10) and 4095L) * 8 != expected) continue
            val first = allocators.filter { it < called }.maxOrNull()?.plus(12) ?: rows.first().at
            val prefix = rows.filter { it.at >= first && it.at < called }
            val nameAdd = view.one(prefix, "NAMESPACE_CACHE_NAME_ADD:$owner") { it and 0xffc003ffL == 0x91000000L }
            val namePage = view.one(prefix.filter { it.at < nameAdd.at }, "NAMESPACE_CACHE_NAME_PAGE:$owner") {
                it and 0x9f00001fL == 0x90000000L }
            view.noClobber(rows, 0, namePage.at, nameAdd.at, "NAMESPACE_CACHE_NAME_PAGE_CLOBBER")
            view.noClobber(rows, 0, nameAdd.at, called, "NAMESPACE_CACHE_NAME_CLOBBER")
            val name = address(namePage.at, namePage.word) + ((nameAdd.word ushr 10) and 4095L)
            val cacheNames = setOf(owner, owner.substringBefore("_struct") + "_cache")
            need(cacheNames.any { text -> (text.toByteArray(Charsets.US_ASCII) + byteArrayOf(0)).let { bytes ->
                name >= 0 && name <= view.kernel.size - bytes.size &&
                    view.kernel.copyOfRange(name.toInt(), name.toInt() + bytes.size).contentEquals(bytes) } }, "NAMESPACE_CACHE_NAME:$owner")
            val sizeWord = view.one(prefix, "NAMESPACE_CACHE_SIZE:$owner") { it and 0xff80001fL == 0x52800001L }
            val size = ((sizeWord.word ushr 5) and 0xffffL) shl (((sizeWord.word ushr 21) and 3L).toInt() * 16)
            view.noClobber(rows, 1, sizeWord.at, called, "NAMESPACE_CACHE_SIZE_CLOBBER")
            need(size in 1..Int.MAX_VALUE.toLong(), "NAMESPACE_CACHE_ZERO_SIZE"); candidates += size.toInt()
        }
        return candidates.singleOrNull() ?: error("LEGACY_IMAGE_LAYOUT:NAMESPACE_CACHE_PUBLICATION:$owner")
    }
    private fun pathFields(view: Image): Pair<Int, Int> {
        val put = view.function("path_put"); val (moved, root) = saved(view, put, 0)
        val (dentryAt, _, dentry) = load(view, put, 0, 0); val dput = call(view, put, "dput")
        val (mountAt, _, mount) = load(view, put, root, 0); val mntput = call(view, put, "mntput")
        need(moved < dentryAt && dentryAt < dput && dput < mountAt && mountAt < mntput && mount != dentry,
            "NAMESPACE_PATH_RELEASE_ORDER")
        view.noClobber(put, 0, put.first().at - 4, dentryAt, "NAMESPACE_PATH_ARGUMENT")
        view.noClobber(put, 0, dentryAt, dput, "NAMESPACE_DENTRY_ARGUMENT")
        view.noClobber(put, root, moved, mountAt, "NAMESPACE_PATH_SAVED")
        view.noClobber(put, 0, mountAt, mntput, "NAMESPACE_MOUNT_ARGUMENT")
        val get = view.function("path_get"); val (savedAt, saved) = saved(view, get, 0)
        val (loadAt, _, gotMount) = load(view, get, 0, 0); val retained = call(view, get, "mntget")
        val (secondAt, _, gotDentry) = load(view, get, saved)
        need(savedAt < loadAt && loadAt < retained && retained < secondAt && gotMount == mount && gotDentry == dentry,
            "NAMESPACE_PATH_REFERENCE_PAIR")
        view.noClobber(get, saved, savedAt, secondAt, "NAMESPACE_PATH_REFERENCE_BASE")
        view.noClobber(get, 0, loadAt, retained, "NAMESPACE_PATH_REFERENCE_ARGUMENT")
        need(setOf(mount, dentry) == setOf(0, 8), "NAMESPACE_PATH_POINTER_PAIR")
        return mount to dentry
    }
    private fun fsPath(view: Image, anchor: String): Int {
        val rows = view.function(anchor); val (savedFs, fs) = saved(view, rows, 0); val (savedPath, path) = saved(view, rows, 1)
        val get = call(view, rows, "path_get"); movArgument(view, rows, get, 1)
        val loaded = view.one(rows, "NAMESPACE_FS_PATH_LOAD") { it and 0xffc003e0L == (0xa9400000L or (path.toLong() shl 5)) }
        need((loaded.word ushr 15) and 127L == 0L, "NAMESPACE_FS_PATH_INPUT_OFFSET")
        val left = (loaded.word and 31L).toInt(); val right = ((loaded.word ushr 10) and 31L).toInt()
        val stored = view.one(rows, "NAMESPACE_FS_PATH_STORE") {
            it and 0xffc07fffL == (0xa9000000L or (right.toLong() shl 10) or (fs.toLong() shl 5) or left.toLong()) }
        val offset = (signed((stored.word ushr 15) and 127L, 7) * 8).toInt()
        val locked = call(view, rows, "_raw_spin_lock"); val unlocked = call(view, rows, "_raw_spin_unlock")
        need(savedFs < get && get < locked && locked < loaded.at && loaded.at < stored.at && stored.at < unlocked &&
            offset >= 0, "NAMESPACE_FS_PATH_COPY_ORDER")
        view.noClobber(rows, fs, savedFs, stored.at, "NAMESPACE_FS_PATH_BASE")
        view.noClobber(rows, path, savedPath, loaded.at, "NAMESPACE_FS_PATH_SOURCE")
        view.noClobber(rows, left, loaded.at, stored.at, "NAMESPACE_FS_PATH_FIRST")
        view.noClobber(rows, right, loaded.at, stored.at, "NAMESPACE_FS_PATH_SECOND")
        return offset
    }
    private fun nsMount(view: Image, taskNs: Int): Int {
        val free = view.function("free_nsproxy"); val (savedAt, _) = saved(view, free, 0)
        val (loaded, _, offset) = load(view, free, 0, 0); val put = call(view, free, "put_mnt_ns")
        need(savedAt < loaded && loaded < put, "NAMESPACE_MNT_NS_RELEASE_ORDER")
        view.noClobber(free, 0, loaded, put, "NAMESPACE_MNT_NS_RELEASE_ARGUMENT")
        val rows = view.function("create_new_namespaces"); val (taskAt, task) = saved(view, rows, 1)
        val copied = call(view, rows, "copy_mnt_ns")
        val source = view.one(rows.filter { it.at < copied }, "NAMESPACE_MNT_NS_TASK_SOURCE") {
            it and 0xffc003e0L == (0xf9400000L or (task.toLong() shl 5)) && ((it ushr 10) and 4095L) * 8 == taskNs.toLong() }
        val sourceReg = (source.word and 31L).toInt()
        val (memberAt, _, observed) = load(view, rows.filter { it.at > source.at && it.at < copied }, sourceReg, 1)
        need(observed == offset && taskAt < source.at, "NAMESPACE_MNT_NS_FIELD")
        view.noClobber(rows, task, taskAt, source.at, "NAMESPACE_MNT_NS_TASK")
        view.noClobber(rows, sourceReg, source.at, memberAt, "NAMESPACE_MNT_NS_OWNER")
        view.noClobber(rows, 1, memberAt, copied, "NAMESPACE_MNT_NS_COPY_ARGUMENT")
        val allocated = call(view, rows, "kmem_cache_alloc")
        val (newAt, new) = saved(view, rows.filter { it.at > allocated && it.at < copied }, 0)
        val stored = view.one(rows.filter { it.at > copied }, "NAMESPACE_MNT_NS_PUBLISH") {
            it == (0xf9000000L or ((offset / 8).toLong() shl 10) or (new.toLong() shl 5)) }.at
        view.noClobber(rows, new, newAt, stored, "NAMESPACE_MNT_NS_NEW_OWNER")
        view.noClobber(rows, 0, copied, stored, "NAMESPACE_MNT_NS_COPY_RESULT")
        return offset
    }
    private fun filesCount(view: Image, taskFiles: Int): Int {
        val rows = view.function("get_files_struct"); val (savedAt, task) = saved(view, rows, 0)
        val (loaded, files, observed) = load(view, rows, task)
        need(observed == taskFiles && savedAt < loaded, "NAMESPACE_FILES_GET_FIELD")
        val atomic = view.one(rows, "NAMESPACE_FILES_REFERENCE_LOAD") {
            it and 0xffffffe0L == (0x885f7c00L or (files.toLong() shl 5)) }
        val count = atomic.word and 31L
        view.exact(atomic.at + 4, 0x11000400L or (count shl 5) or count, "NAMESPACE_FILES_REFERENCE_INCREMENT")
        val store = view.word(atomic.at + 8)
        need(store and 0xffe0ffffL == (0x88007c00L or (files.toLong() shl 5) or count), "NAMESPACE_FILES_REFERENCE_STORE")
        val status = (store ushr 16) and 31L
        view.exact(atomic.at + 12, 0x35000000L or ((-3L and 0x7ffffL) shl 5) or status, "NAMESPACE_FILES_REFERENCE_RETRY")
        preservedPath(view, rows, files, loaded, atomic.at)
        val returned = view.one(rows, "NAMESPACE_FILES_RETURN") { it == 0xd65f03c0L }.at
        val returnedAt = movArgument(view, rows, returned, files)
        preservedPath(view, rows, files, atomic.at + 12, returnedAt)
        val put = view.function("put_files_struct"); val (moved, owner) = saved(view, put, 0)
        val released = view.one(put, "NAMESPACE_FILES_RELEASE_LOAD") {
            it and 0xffffffe0L == (0x885f7c00L or (owner.toLong() shl 5)) }
        val value = released.word and 31L; val subtract = view.word(released.at + 4)
        need(subtract and 0xffe0ffffL == (0x4b000000L or (value shl 5) or value), "NAMESPACE_FILES_RELEASE_SUBTRACT")
        val decrement = (subtract ushr 16) and 31L
        val oneAt = view.one(put.filter { it.at < released.at }, "NAMESPACE_FILES_RELEASE_ONE") { it == (0x52800020L or decrement) }.at
        preservedPath(view, put, decrement.toInt(), oneAt, released.at)
        val release = view.word(released.at + 8)
        need(release and 0xffe0ffffL == (0x8800fc00L or (owner.toLong() shl 5) or value), "NAMESPACE_FILES_RELEASE_STORE")
        val releaseStatus = (release ushr 16) and 31L
        view.exact(released.at + 12, 0x35000000L or ((-3L and 0x7ffffL) shl 5) or releaseStatus, "NAMESPACE_FILES_RELEASE_RETRY")
        view.exact(released.at + 16, 0xd5033bbfL, "NAMESPACE_FILES_RELEASE_BARRIER")
        preservedPath(view, put, owner, moved, released.at)
        need(moved >= 0 && moved < released.at, "NAMESPACE_FILES_RELEASE_ORDER")
        return 0
    }
    private data class Field(val offset: Int, val bytes: Int, val encoding: String)
    private fun layout(kernel: ByteArray, symbols: UltraKernelSymbols, type: String): JsonObject {
        val view = Image(kernel, symbols)
        val size: Int; val fields: Map<String, Field>
        when (type) {
            "task_struct" -> {
                val fs = taskMember(view, "exit_fs"); val files = taskMember(view, "exit_files", "put_files_struct"); val ns = taskNsproxy(view)
                size = slab(view, type, "fork_init", "dup_task_struct")
                fields = mapOf("fs" to Field(fs, 8, "fs-struct-pointer64"), "files" to Field(files, 8, "files-struct-pointer64"),
                    "nsproxy" to Field(ns, 8, "nsproxy-pointer64"))
            }
            "fs_struct" -> {
                val root = fsPath(view, "set_fs_root"); val pwd = fsPath(view, "set_fs_pwd")
                need(root + 16 <= pwd || pwd + 16 <= root, "NAMESPACE_FS_PATH_OVERLAP"); pathFields(view)
                size = slab(view, type, "proc_caches_init", "copy_fs_struct")
                fields = mapOf("root" to Field(root, 16, "referenced-mount-dentry-pair"), "pwd" to Field(pwd, 16, "referenced-mount-dentry-pair"))
            }
            "path" -> {
                val (mount, dentry) = pathFields(view); fsPath(view, "set_fs_root"); fsPath(view, "set_fs_pwd")
                size = maxOf(mount, dentry) + 8
                fields = mapOf("mnt" to Field(mount, 8, "vfsmount-pointer64"), "dentry" to Field(dentry, 8, "dentry-pointer64"))
            }
            "nsproxy" -> {
                val mount = nsMount(view, taskNsproxy(view)); size = slab(view, type, "nsproxy_cache_init", "create_new_namespaces")
                fields = mapOf("mnt_ns" to Field(mount, 8, "mnt-namespace-pointer64"))
            }
            "files_struct" -> {
                val count = filesCount(view, taskMember(view, "exit_files", "put_files_struct"))
                size = slab(view, type, "proc_caches_init", "dup_fd"); fields = mapOf("count" to Field(count, 4, "atomic-add-sub-32"))
            }
            else -> error("LEGACY_IMAGE_LAYOUT_UNSUPPORTED:$type")
        }
        need(size > 0 && fields.values.all { it.offset >= 0 && it.bytes > 0 && it.offset.toLong() + it.bytes <= size }, "NAMESPACE_MEMBER_BOUNDS")
        return buildJsonObject {
            put("schema", "maplesu-image-selected-physical-layout/1"); put("origin", "input-image-machine-code"); put("structure", type)
            put("kernelSha256", java.security.MessageDigest.getInstance("SHA-256").digest(kernel).joinToString("") { "%02x".format(it) })
            put("physicalExtent", buildJsonObject { put("bytes", size); put("kind", if (type == "path") "referenced-pointer-pair" else "slab-cache-object"); put("completeCType", false) })
            put("members", buildJsonObject { for ((name, field) in fields) put(name, buildJsonObject {
                put("offset", field.offset); put("bytes", field.bytes); put("semanticEncoding", field.encoding) }) })
            put("decisiveInstructions", buildJsonArray { for ((at, word) in view.used) add(buildJsonObject { put("offset", at); put("word", word) }) })
        }
    }
}
