package dev.maplesu.manager.ultrakernel

import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.Image
import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.Op
import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.branch
import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.call
import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.calls
import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.movArgument
import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.need
import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.qspin
import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.saved
import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.signed
import kotlinx.serialization.json.*

/** Physical task/credential accesses from the target Image, without nominal type claims. */
internal object UltraKernelRuntimeTaskCredFields {
    val supported = setOf("task_struct.mm", "task_struct.alloc_lock", "task_struct.flags",
        "task_struct.self_exec_id", "task_struct.usage", "task_struct.sighand", "task_struct.stack",
        "mm_struct.mm_count", "sighand_struct.siglock", "cred.fsuid", "cred.fsgid",
        "cred.user", "cred.security", "nsproxy.count", "task_struct.cred", "task_struct.real_cred",
        "cred.usage", "cred.non_rcu", "cred.uid", "cred.gid", "cred.euid", "cred.egid",
        "cred.cap_inheritable", "cred.cap_permitted", "cred.cap_effective",
        "task_struct.seccomp", "seccomp.mode", "seccomp.filter",
        "cred.securebits", "cred.cap_bset", "cred.cap_ambient", "cred.user_ns", "cred.group_info",
        "group_info.usage", "cred.suid", "cred.sgid", "mm_struct.mmap_lock", "task_struct.thread_info",
        "thread_info.flags", "thread_info.preempt_count", "task_struct.rcu", "task_struct.signal",
        "task_struct.thread_node", "signal_struct.thread_head", "task_struct.comm", "task_struct.pid")

    private fun Image.exact(at: Int, expected: Long, code: String) { need(word(at) == expected, code) }
    private fun address(at: Int, word: Long): Long {
        val immediate = ((word ushr 5) and 0x7ffffL) shl 2 or ((word ushr 29) and 3L)
        return if (word and 0x9f000000L == 0x90000000L)
            (at.toLong() and -4096L) + (signed(immediate, 21) shl 12) else at + signed(immediate, 21)
    }
    private fun preserved(view: Image, rows: List<Op>, register: Int, start: Int, stop: Int) {
        val instructions = rows.associateBy { it.at }
        val pending = ArrayDeque<Int>().apply { addLast(start + 4) }; val visited = mutableSetOf<Int>()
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
    private fun load(view: Image, rows: List<Op>, base: Int, width: Int = 8, dest: Int? = null): Triple<Int, Int, Int> {
        val opcode = if (width == 8) 0xf9400000L else 0xb9400000L
        return view.one(rows, "TASK_CRED_LOAD") {
            it and 0xffc003e0L == (opcode or (base.toLong() shl 5)) && (dest == null || (it and 31L).toInt() == dest)
        }.let { Triple(it.at, (it.word and 31L).toInt(), (((it.word ushr 10) and 4095L) * width).toInt()) }
    }
    private fun add(view: Image, rows: List<Op>, base: Int, dest: Int? = null): Triple<Int, Int, Int> =
        view.one(rows, "TASK_CRED_MEMBER_ADDRESS") {
            it and 0xffc003e0L == (0x91000000L or (base.toLong() shl 5)) &&
                (dest == null || (it and 31L).toInt() == dest)
        }.let { Triple(it.at, (it.word and 31L).toInt(), ((it.word ushr 10) and 4095L).toInt()) }

    private fun atomic(view: Image, rows: List<Op>, address: Int, subtract: Boolean = false): Int {
        val candidates = arrayListOf<Int>()
        for ((at, word) in rows) {
            if (word and 0xffffffe0L != (0x885f7c00L or (address.toLong() shl 5))) continue
            val value = word and 31L; val change = view.word(at + 4, false)
            if (subtract) {
                if (change and 0xffe0ffffL != (0x4b000000L or (value shl 5) or value)) continue
                val step = ((change ushr 16) and 31L).toInt()
                val one = view.one(rows.filter { it.at < at }, "TASK_CRED_ATOMIC_DECREMENT_ONE") {
                    it == (0x52800020L or step.toLong()) }
                preserved(view, rows, step, one.at, at)
            } else if (change != (0x11000400L or (value shl 5) or value)) continue
            val store = view.word(at + 8, false); val prefix = if (subtract) 0x8800fc00L else 0x88007c00L
            if (store and 0xffe0ffffL != (prefix or (address.toLong() shl 5) or value)) continue
            val status = (store ushr 16) and 31L
            if (view.word(at + 12, false) != (0x35000000L or ((-3L and 0x7ffffL) shl 5) or status)) continue
            for (current in at until at + 16 step 4) view.word(current)
            if (subtract) view.exact(at + 16, 0xd5033bbfL, "TASK_CRED_ATOMIC_RELEASE_BARRIER")
            candidates += at
        }
        need(candidates.size == 1, "TASK_CRED_ATOMIC_LOOP"); return candidates.single()
    }
    private fun namedSlab(view: Image, owner: String, initializer: String, consumer: String, cacheName: String): Int {
        val rows = view.function(initializer)
        val creators = (calls(view, rows, "kmem_cache_create") + calls(view, rows, "kmem_cache_create_usercopy")).distinct().sorted()
        val candidates = arrayListOf<Int>()
        for (called in creators) {
            val page = view.word(called + 4, false); val store = view.word(called + 8, false); val register = page and 31L
            if (page and 0x9f000000L != 0x90000000L || register in setOf(0L, 31L) ||
                store and 0xffc003ffL != (0xf9000000L or (register shl 5))) continue
            val first = creators.filter { it < called }.maxOrNull()?.plus(12) ?: rows.first().at
            val prefix = rows.filter { it.at >= first && it.at < called }
            val nameAdd = prefix.lastOrNull { it.word and 0xffc003ffL == 0x91000000L } ?: continue
            val namePage = prefix.lastOrNull { it.at < nameAdd.at && it.word and 0x9f00001fL == 0x90000000L } ?: continue
            val name = address(namePage.at, namePage.word) + ((nameAdd.word ushr 10) and 4095L)
            val text = cacheName.toByteArray(Charsets.US_ASCII) + byteArrayOf(0)
            if (name < 0 || name > view.kernel.size - text.size ||
                !view.kernel.copyOfRange(name.toInt(), name.toInt() + text.size).contentEquals(text)) continue
            view.word(nameAdd.at); view.word(namePage.at)
            view.noClobber(rows, 0, namePage.at, nameAdd.at, "TASK_CRED_CACHE_NAME_BASE")
            view.noClobber(rows, 0, nameAdd.at, called, "TASK_CRED_CACHE_NAME_ARGUMENT")
            val sizeWord = view.one(prefix, "TASK_CRED_CACHE_SIZE") { it and 0xff80001fL == 0x52800001L }
            val size = ((sizeWord.word ushr 5) and 0xffffL) shl (((sizeWord.word ushr 21) and 3L).toInt() * 16)
            view.noClobber(rows, 1, sizeWord.at, called, "TASK_CRED_CACHE_SIZE_ARGUMENT")
            need(size in 1..Int.MAX_VALUE.toLong(), "TASK_CRED_CACHE_SIZE_ZERO")
            val publication = address(called + 4, page) + ((store ushr 10) and 4095L) * 8
            view.word(called + 4); view.word(called + 8)
            val consumed = view.function(consumer); val uses = arrayListOf<Int>()
            for (alloc in calls(view, consumed, "kmem_cache_alloc")) {
                val loaded = consumed.lastOrNull { it.at < alloc && it.word and 0xffc0001fL == 0xf9400000L } ?: continue
                val base = (loaded.word ushr 5) and 31L
                val input = consumed.lastOrNull { it.at < loaded.at && it.word and 0x9f00001fL == (0x90000000L or base) } ?: continue
                if (address(input.at, input.word) + ((loaded.word ushr 10) and 4095L) * 8 != publication) continue
                view.noClobber(consumed, base.toInt(), input.at, loaded.at, "TASK_CRED_CACHE_CONSUMER_BASE")
                view.noClobber(consumed, 0, loaded.at, alloc, "TASK_CRED_CACHE_CONSUMER_ARGUMENT")
                view.word(input.at); view.word(loaded.at); uses += alloc
            }
            need(uses.size == 1, "TASK_CRED_CACHE_CONSUMPTION:$owner"); candidates += size.toInt()
        }
        need(candidates.size == 1, "TASK_CRED_NAMED_SLAB:$owner"); return candidates.single()
    }
    private fun owner(view: Image, name: String): Int {
        if (name == "thread_info") return threadInfo(view).third
        if (name == "group_info") return groups(view).second
        if (name == "seccomp") return seccomp(view).third
        if (name in setOf("task_struct", "nsproxy")) {
            val record = UltraKernelLegacyNamespaceLayouts.derive(view.kernel, view.symbols)
                .selected(name, setOf(if (name == "task_struct") "fs" else "mnt_ns"))
            for (row in record.getValue("decisiveInstructions").jsonArray) {
                val item = row.jsonObject
                view.used[item.getValue("offset").jsonPrimitive.int] = item.getValue("word").jsonPrimitive.long
            }
            return record.getValue("physicalExtent").jsonObject.getValue("bytes").jsonPrimitive.int
        }
        val (initializer, consumer, cache) = when (name) {
            "mm_struct" -> Triple("proc_caches_init", "mm_alloc", "mm_struct")
            "cred" -> Triple("cred_init", "prepare_creds", "cred_jar")
            "sighand_struct" -> Triple("proc_caches_init", "copy_process", "sighand_cache")
            "signal_struct" -> Triple("proc_caches_init", "copy_process", "signal_cache")
            else -> error("LEGACY_IMAGE_LAYOUT:TASK_CRED_OWNER:$name")
        }
        return namedSlab(view, name, initializer, consumer, cache)
    }

    private fun taskMm(view: Image): Pair<Int, Int> {
        val rows = view.function("get_task_mm"); val (savedAt, task) = saved(view, rows, 0)
        val (lockAt, lock, lockOffset) = add(view, rows, 0)
        val acquired = call(view, rows, "_raw_spin_lock"); val released = call(view, rows, "_raw_spin_unlock")
        need(lockAt < savedAt && savedAt < acquired, "TASK_CRED_MM_LOCK_INPUT")
        movArgument(view, rows, acquired, lock); movArgument(view, rows, released, lock)
        view.noClobber(rows, 0, rows.first().at - 4, lockAt, "TASK_CRED_TASK_INPUT")
        view.noClobber(rows, lock, lockAt, released, "TASK_CRED_LOCK_LIFETIME")
        val (loaded, mm, offset) = load(view, rows, task)
        val (addressAt, address, _) = add(view, rows, mm)
        val retained = atomic(view, rows, address)
        val returned = movArgument(view, rows, rows.last().at + 4, mm)
        need(savedAt < acquired && acquired < loaded && loaded < addressAt && addressAt < released && released < returned,
            "TASK_CRED_MM_LOCKED_LOAD")
        preserved(view, rows, address, addressAt, retained)
        preserved(view, rows, mm, loaded, addressAt); preserved(view, rows, mm, retained + 12, returned)
        qspin(view); return offset to lockOffset
    }
    private fun mmCount(view: Image): Int {
        val rows = view.function("use_mm"); val (savedAt, mm) = saved(view, rows, 0)
        val (addressAt, address, offset) = add(view, rows, mm)
        val incremented = atomic(view, rows, address)
        preserved(view, rows, mm, savedAt, addressAt); preserved(view, rows, address, addressAt, incremented)
        val current = view.one(rows, "TASK_CRED_MM_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val (loaded, old, _) = load(view, rows, (current.word and 31L).toInt())
        val (oldAt, oldAddress, oldOffset) = add(view, rows, old)
        need(oldOffset == offset, "TASK_CRED_MM_REFERENCE_SAME_FIELD")
        val decremented = atomic(view, rows, oldAddress, true)
        preserved(view, rows, oldAddress, oldAt, decremented); preserved(view, rows, old, loaded, oldAt)
        val release = call(view, rows, "__mmdrop"); val forward = movArgument(view, rows, release, old)
        preserved(view, rows, old, decremented + 16, forward)
        need(current.at < loaded && loaded < oldAt, "TASK_CRED_MM_OLD_SOURCE"); return offset
    }
    private fun sighand(view: Image): Pair<Int, Int> {
        val rows = view.function("__lock_task_sighand"); val (moved, task) = saved(view, rows, 0)
        val (flagsAt, flags) = saved(view, rows, 1)
        val locked = call(view, rows, "_raw_spin_lock_irqsave"); val released = call(view, rows, "_raw_spin_unlock_irqrestore")
        val entered = call(view, rows, "__rcu_read_lock"); val exited = call(view, rows, "__rcu_read_unlock")
        val loaded = view.one(rows.filter { it.at > entered && it.at < locked }, "TASK_CRED_SIGHAND_LOAD") {
            it and 0xffc003e0L == (0xf9400000L or (task.toLong() shl 5)) }
        val pointer = (loaded.word and 31L).toInt(); val offset = (((loaded.word ushr 10) and 4095L) * 8).toInt()
        val argument = movArgument(view, rows, locked, pointer)
        need(moved < entered && entered < loaded.at && loaded.at < argument && argument < locked &&
            locked < released && released < exited && flagsAt < locked, "TASK_CRED_SIGHAND_RCU_LOCK")
        view.exact(locked + 4, 0xf9000000L or (flags.toLong() shl 5), "TASK_CRED_SIGHAND_IRQ_FLAGS")
        val checked = view.one(rows.filter { it.at > locked && it.at < released }, "TASK_CRED_SIGHAND_RECHECK") {
            it and 0xffc003e0L == (0xf9400000L or (task.toLong() shl 5)) }
        need(((checked.word ushr 10) and 4095L) * 8 == offset.toLong(), "TASK_CRED_SIGHAND_RECHECK_OFFSET")
        view.exact(checked.at + 4, 0xeb00001fL or (pointer.toLong() shl 16) or ((checked.word and 31L) shl 5),
            "TASK_CRED_SIGHAND_RECHECK_POINTER")
        movArgument(view, rows, released, pointer); movArgument(view, rows, rows.last().at, pointer)
        qspin(view); return offset to 0
    }
    private fun flags(view: Image): Int {
        val rows = view.function("exit_signals"); val (moved, task) = saved(view, rows, 0); val offsets = mutableSetOf<Int>()
        for ((at, word) in rows) {
            if (word and 0xffc003e0L != (0xb9400000L or (task.toLong() shl 5))) continue
            val value = word and 31L
            if (view.word(at + 4, false) != (0x321e0000L or (value shl 5) or value)) continue
            val offset = (((word ushr 10) and 4095L) * 4).toInt()
            if (view.word(at + 8, false) != (0xb9000000L or ((offset / 4).toLong() shl 10) or (task.toLong() shl 5) or value)) continue
            preserved(view, rows, task, moved, at)
            for (current in at until at + 12 step 4) view.word(current)
            offsets += offset
        }
        need(offsets.size == 1, "TASK_CRED_EXITING_FLAGS"); return offsets.single()
    }
    private fun execId(view: Image): Int {
        val rows = view.function("setup_new_exec")
        val current = view.one(rows, "TASK_CRED_EXEC_CURRENT") {
            it and 0xffffffe0L == 0xd5384100L && (it and 31L) in 19L..29L }
        val task = current.word and 31L; val called = call(view, rows, "flush_signal_handlers"); val candidates = arrayListOf<Int>()
        for ((at, word) in rows) {
            if (at <= current.at || at >= called || word and 0xffc003e0L != (0xf9400000L or (task shl 5))) continue
            val value = word and 31L
            val increment = rows.filter { it.at > at && it.at < called && it.word == (0x91000400L or (value shl 5) or value) }
            if (increment.size != 1) continue
            val inc = increment.single().at; val offset = (((word ushr 10) and 4095L) * 8).toInt()
            val stores = rows.filter { it.at > inc && it.at < called &&
                it.word == (0xf9000000L or ((offset / 8).toLong() shl 10) or (task shl 5) or value) }
            if (stores.size != 1) continue
            val stored = stores.single().at
            view.noClobber(rows, value.toInt(), at, inc, "TASK_CRED_EXEC_GENERATION_LOAD")
            view.noClobber(rows, value.toInt(), inc, stored, "TASK_CRED_EXEC_GENERATION_VALUE")
            view.noClobber(rows, task.toInt(), current.at, stored, "TASK_CRED_EXEC_TASK")
            view.word(at); view.word(inc); view.word(stored); candidates += offset
        }
        need(candidates.size == 1, "TASK_CRED_EXEC_GENERATION"); return candidates.single()
    }
    private fun usage(view: Image): Int {
        val rows = view.function("get_pid_task"); val called = call(view, rows, "refcount_inc_checked")
        val added = view.one(rows.filter { it.at < called }, "TASK_CRED_TASK_REFERENCE_ARGUMENT") { it and 0xffc0001fL == 0x91000000L }
        val task = (added.word ushr 5) and 31L; val offset = ((added.word ushr 10) and 4095L).toInt()
        view.noClobber(rows, 0, added.at, called, "TASK_CRED_TASK_REFERENCE_FORWARD")
        val released = view.function("__put_task_struct"); val (savedAt, owner) = saved(view, released, 0)
        val checks = released.filter { it.word and 0xffc003e0L == (0xb9400000L or (owner.toLong() shl 5)) &&
            ((it.word ushr 10) and 4095L) * 4 == offset.toLong() }
        need(checks.isNotEmpty(), "TASK_CRED_TASK_RELEASE_REFERENCE"); val check = checks.first(); view.word(check.at)
        view.noClobber(released, owner, savedAt, check.at, "TASK_CRED_TASK_RELEASE_OWNER")
        val checked = view.word(check.at + 4)
        need(checked and 0xff00001fL == (0x35000000L or (check.word and 31L)), "TASK_CRED_TASK_RELEASE_ZERO")
        val target = check.at + 4 + (signed((checked ushr 5) and 0x7ffffL, 19) * 4).toInt()
        view.exact(target, 0xd4210000L, "TASK_CRED_TASK_RELEASE_NONZERO_TRAP")
        val returned = movArgument(view, rows, rows.last().at, 19)
        view.one(rows.filter { it.at > called && it.at < returned }, "TASK_CRED_REFERENCED_TASK_RETURN") {
            it == (0xaa0003f3L or (task shl 16)) }
        load(view, view.function("refcount_inc_checked").take(8), 0, 4); return offset
    }
    private fun stack(view: Image): Int {
        val rows = view.function("get_wchan"); val (savedAt, task) = saved(view, rows, 0)
        val retained = call(view, rows, "refcount_inc_not_zero_checked"); val released = call(view, rows, "put_task_stack")
        val put = view.function("put_task_stack"); val (moved, owner) = saved(view, put, 0)
        val free = call(view, put, "free_thread_stack"); val possible = arrayListOf<Pair<Int, Int>>()
        for ((clear, word) in put) {
            if (clear <= free || word and 0xffc003ffL != (0xf900001fL or (owner.toLong() shl 5))) continue
            val offset = (((word ushr 10) and 4095L) * 8).toInt()
            if (rows.any { (at, loaded) -> at > retained && at < released &&
                loaded and 0xffc003e0L == (0xf9400000L or (task.toLong() shl 5)) &&
                ((loaded ushr 10) and 4095L) * 8 == offset.toLong() &&
                view.word(at + 4, false) and 0xff00001fL == (0xb4000000L or (loaded and 31L)) }) possible += clear to offset
        }
        need(possible.size == 1, "TASK_CRED_STACK_CLEAR"); val (clear, offset) = possible.single(); view.word(clear)
        val loaded = view.one(rows.filter { it.at > retained && it.at < released }, "TASK_CRED_STACK_REFERENCE_LOAD") {
            it and 0xffc003e0L == (0xf9400000L or (task.toLong() shl 5)) && ((it ushr 10) and 4095L) * 8 == offset.toLong() }
        val checked = view.word(loaded.at + 4)
        need(checked and 0xff00001fL == (0xb4000000L or (loaded.word and 31L)), "TASK_CRED_STACK_NONNULL")
        movArgument(view, rows, released, task); preserved(view, rows, task, savedAt, loaded.at)
        need(moved < free && free < clear, "TASK_CRED_STACK_RELEASE_ORDER"); movArgument(view, put, free, owner)
        return offset
    }
    private fun fsId(view: Image, group: Boolean): Int {
        val rows = view.function(if (group) "__sys_setfsgid" else "__sys_setfsuid")
        val current = view.one(rows, "TASK_CRED_FSID_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val (loaded, old, _) = load(view, rows.filter { it.at > current.at }, (current.word and 31L).toInt())
        val prepared = call(view, rows, "prepare_creds"); val committed = call(view, rows, "commit_creds")
        val input = view.one(rows.filter { it.at < prepared }, "TASK_CRED_FSID_INPUT") {
            it and 0xffffffe0L == 0x2a0003e0L && (it and 31L) in 19L..29L }
        val requested = input.word and 31L
        val (newAt, new) = saved(view, rows.filter { it.at > prepared && it.at < committed }, 0)
        val stored = view.one(rows, "TASK_CRED_FSID_WRITE") {
            it and 0xffc003ffL == (0xb9000000L or (new.toLong() shl 5) or requested) }
        val offset = (((stored.word ushr 10) and 4095L) * 4).toInt()
        val oldLoads = rows.filter { it.at > loaded && it.at < prepared &&
            it.word and 0xffc003e0L == (0xb9400000L or (old.toLong() shl 5)) &&
            ((it.word ushr 10) and 4095L) * 4 == offset.toLong() }
        need(oldLoads.size == 1 && input.at < prepared && prepared < newAt && newAt < stored.at && stored.at < committed,
            "TASK_CRED_FSID_OLD_AND_NEW")
        view.word(oldLoads.single().at); preserved(view, rows, requested.toInt(), input.at, stored.at)
        preserved(view, rows, new, newAt, stored.at); movArgument(view, rows, committed, new); return offset
    }
    private fun credUser(view: Image): Int {
        val released = view.function("put_cred_rcu"); val freed = call(view, released, "free_uid")
        val loads = released.filter { it.at < freed && it.word and 0xffc0001fL == 0xf9400000L }
        need(loads.isNotEmpty(), "TASK_CRED_USER_FREE_ARGUMENT"); val loaded = loads.last(); view.word(loaded.at)
        val owner = ((loaded.word ushr 5) and 31L).toInt(); val offset = (((loaded.word ushr 10) and 4095L) * 8).toInt()
        view.noClobber(released, 0, loaded.at, freed, "TASK_CRED_USER_FREE_FORWARD")
        val prepared = view.function("prepare_creds"); val (savedAt, cred) = saved(view, prepared, 0)
        val retained = view.one(prepared, "TASK_CRED_USER_RETAIN_ARGUMENT") {
            it == (0xf9400000L or ((offset / 8).toLong() shl 10) or (cred.toLong() shl 5)) }
        val references = calls(view, prepared, "refcount_inc_checked").filter { it > retained.at }
        need(references.isNotEmpty(), "TASK_CRED_USER_RETAIN")
        view.noClobber(prepared, 0, retained.at, references.first(), "TASK_CRED_USER_RETAIN_FORWARD")
        need(savedAt < retained.at, "TASK_CRED_USER_OWNER")
        val (anchored, container) = saved(view, released, 0)
        val adjusted = view.one(released.filter { it.at > anchored && it.at < loaded.at }, "TASK_CRED_USER_RCU_CONTAINER") {
            it and 0xffe00fe0L == (0xb8400c00L or (container.toLong() shl 5)) }
        need(owner == container && adjusted.at < loaded.at, "TASK_CRED_USER_RCU_OWNER")
        preserved(view, released, owner, adjusted.at, loaded.at); return offset
    }
    private fun credSecurity(view: Image): Int {
        val rows = view.function("security_cred_free"); val (savedAt, cred) = saved(view, rows, 0)
        val freed = call(view, rows, "kfree")
        val (at, _, offset) = load(view, rows.filter { it.at > savedAt && it.at < freed }, cred, dest = 0)
        view.noClobber(rows, 0, at, freed, "TASK_CRED_LSM_FREE_FORWARD")
        val cleared = view.one(rows, "TASK_CRED_LSM_FREE_CLEAR") {
            it == (0xf900001fL or ((offset / 8).toLong() shl 10) or (cred.toLong() shl 5)) }
        need(freed < cleared.at, "TASK_CRED_LSM_FREE_ORDER")
        val prepared = view.function("prepare_creds"); val (moved, new) = saved(view, prepared, 0)
        val security = call(view, prepared, "security_prepare_creds")
        val zero = view.one(prepared, "TASK_CRED_LSM_PREPARE_CLEAR") {
            it == (0xf900001fL or ((offset / 8).toLong() shl 10) or (new.toLong() shl 5)) }
        need(moved < zero.at && zero.at < security, "TASK_CRED_LSM_PREPARE_ORDER")
        movArgument(view, prepared, security, new); return offset
    }
    private fun nsCount(view: Image): Int {
        val rows = view.function("switch_task_namespaces"); val released = call(view, rows, "free_nsproxy")
        val argument = rows.filter { it.at < released && it.word and 0xffe0ffffL == 0xaa0003e0L }.last()
        val ns = ((argument.word ushr 16) and 31L).toInt(); view.word(argument.at)
        view.noClobber(rows, 0, argument.at, released, "TASK_CRED_NSPROXY_RELEASE"); atomic(view, rows, ns, true)
        val copied = view.function("copy_namespaces"); val (savedAt, _) = saved(view, copied, 1)
        val (loaded, pointer, _) = load(view, copied.filter { it.at < savedAt }, 1)
        val retained = atomic(view, copied, pointer); preserved(view, copied, pointer, loaded, retained)
        need(loaded < savedAt, "TASK_CRED_NSPROXY_COPY_SOURCE"); return 0
    }
    private fun uidGetter(view: Image, member: String): Pair<Int, Int> {
        val rows = view.function("__arm64_sys_get$member")
        val current = view.one(rows, "TASK_CRED_ID_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val (loaded, cred, taskOffset) = load(view, rows, (current.word and 31L).toInt())
        val (read, value, offset) = load(view, rows.filter { it.at > loaded }, cred, 4)
        view.noClobber(rows, (current.word and 31L).toInt(), current.at, loaded, "TASK_CRED_ID_TASK")
        view.noClobber(rows, cred, loaded, read, "TASK_CRED_ID_CREDENTIAL")
        view.exact(read + 4, 0x3100041fL or (value.toLong() shl 5), "TASK_CRED_ID_OVERFLOW_COMPARE")
        val selected = view.word(read + 8)
        need(selected and 0xffe0fc1fL == 0x1a800000L && ((selected ushr 16) and 31L).toInt() == value,
            "TASK_CRED_ID_RETURN_SELECTION")
        view.exact(read + 12, 0xd65f03c0L, "TASK_CRED_ID_RETURN"); return taskOffset to offset
    }
    private fun credentialReference(view: Image): Triple<Int, Int, Int> {
        val rows = view.function("get_task_cred"); val (savedAt, task) = saved(view, rows, 0)
        val entered = call(view, rows, "__rcu_read_lock"); val exited = call(view, rows, "__rcu_read_unlock")
        val (loaded, cred, realOffset) = load(view, rows, task); val (read, value, usage) = load(view, rows, cred, 4)
        val atomic = view.one(rows, "TASK_CRED_CREDENTIAL_CAS32") {
            it and 0xffe0ffe0L == (0x88e0fc00L or (cred.toLong() shl 5)) }
        val exclusive = view.one(rows, "TASK_CRED_CREDENTIAL_EXCLUSIVE32") {
            it and 0xffffffe0L == (0x885f7c00L or (cred.toLong() shl 5)) }
        need(usage == 0 && savedAt < entered && entered < loaded && loaded < read && read < atomic.at && atomic.at < exited,
            "TASK_CRED_CREDENTIAL_REFERENCE_ORDER")
        val checked = view.word(read + 4)
        need(checked and 0xff00001fL == (0x34000000L or value.toLong()), "TASK_CRED_CREDENTIAL_REFERENCE_ZERO")
        view.one(rows, "TASK_CRED_CREDENTIAL_REFERENCE_INCREMENT") {
            it and 0xffffffe0L == (0x11000400L or (value.toLong() shl 5)) }
        val cleared = view.one(rows, "TASK_CRED_CREDENTIAL_RCU_CLEAR") {
            it and 0xffc003ffL == (0xb900001fL or (cred.toLong() shl 5)) }
        val nonRcu = (((cleared.word ushr 10) and 4095L) * 4).toInt()
        val ret = view.one(rows, "TASK_CRED_CREDENTIAL_RET") { it == 0xd65f03c0L }
        val returned = movArgument(view, rows, ret.at, cred)
        preserved(view, rows, cred, loaded, exclusive.at); preserved(view, rows, cred, exclusive.at, returned)
        val released = view.function("__put_cred"); val (countAt, count, countOffset) = load(view, released, 0, 4)
        need(countOffset == usage, "TASK_CRED_CREDENTIAL_RELEASE_SAME_COUNT")
        val branch = view.word(countAt + 4)
        need(branch and 0xff00001fL == (0x35000000L or count.toLong()), "TASK_CRED_CREDENTIAL_RELEASE_ZERO")
        val target = countAt + 4 + (signed((branch ushr 5) and 0x7ffffL, 19) * 4).toInt()
        view.exact(target, 0xd4210000L, "TASK_CRED_CREDENTIAL_RELEASE_TRAP")
        val adjusted = view.one(released, "TASK_CRED_NON_RCU_LOAD_ADVANCE") { it and 0xffe00fe0L == 0xb8400c00L }
        need(signed((adjusted.word ushr 12) and 511L, 9) == nonRcu.toLong() && read < cleared.at,
            "TASK_CRED_NON_RCU_MATCHING_OFFSET")
        val direct = call(view, released, "put_cred_rcu")
        need(adjusted.at < direct, "TASK_CRED_NON_RCU_DIRECT_RELEASE"); return Triple(realOffset, usage, nonRcu)
    }
    private fun capOutput(view: Image, member: String): Int {
        val rows = view.function("cap_capget"); val (moved, task) = saved(view, rows, 0)
        val entered = call(view, rows, "__rcu_read_lock"); val exited = call(view, rows, "__rcu_read_unlock")
        val (loaded, cred, _) = load(view, rows.filter { it.at > entered && it.at < exited }, task)
        val argument = when (member) { "cap_effective" -> 1; "cap_inheritable" -> 2; "cap_permitted" -> 3
            else -> error("LEGACY_IMAGE_LAYOUT:TASK_CRED_CAP_MEMBER:$member") }
        val (savedAt, output) = saved(view, rows, argument)
        val stored = view.one(rows, "TASK_CRED_CAP_OUTPUT_STORE") {
            it and 0xffffffe0L == (0xf9000000L or (output.toLong() shl 5)) }
        val value = stored.word and 31L
        val reads = rows.filter { it.at > loaded && it.at < stored.at &&
            it.word and 0xffc003ffL == (0xf9400000L or (cred.toLong() shl 5) or value) }
        need(reads.isNotEmpty(), "TASK_CRED_CAP_OUTPUT_LOAD"); val read = reads.last(); view.word(read.at)
        val offset = (((read.word ushr 10) and 4095L) * 8).toInt()
        need(moved < entered && entered < loaded && loaded < read.at && read.at < stored.at && stored.at < exited && savedAt < stored.at,
            "TASK_CRED_CAP_OUTPUT_ORDER")
        view.noClobber(rows, output, savedAt, stored.at, "TASK_CRED_CAP_OUTPUT_POINTER")
        view.noClobber(rows, value.toInt(), read.at, stored.at, "TASK_CRED_CAP_OUTPUT_VALUE"); return offset
    }
    private fun seccomp(view: Image): Triple<Int, Int, Int> {
        val modeRows = view.function("prctl_get_seccomp")
        val current = view.one(modeRows, "TASK_CRED_SECCOMP_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val read = view.one(modeRows, "TASK_CRED_SECCOMP_MODE_RETURN") {
            it and 0xffc003ffL == (0xb9800000L or ((current.word and 31L) shl 5)) }
        val mode = (((read.word ushr 10) and 4095L) * 4).toInt()
        need(current.at < read.at, "TASK_CRED_SECCOMP_MODE_SOURCE")
        view.exact(read.at + 4, 0xd65f03c0L, "TASK_CRED_SECCOMP_MODE_RET")
        val get = view.function("get_seccomp_filter"); val (loaded, pointer, filtered) = load(view, get, 0, dest = 0)
        val retained = call(view, get, "refcount_inc_checked")
        need(loaded < retained && pointer == 0, "TASK_CRED_SECCOMP_FILTER_RETAIN")
        view.noClobber(get, 0, loaded, retained, "TASK_CRED_SECCOMP_FILTER_RETAIN_FORWARD")
        val put = view.function("put_seccomp_filter"); val released = call(view, put, "refcount_dec_and_test_checked")
        val (oldAt, old, observed) = load(view, put.filter { it.at < released }, 0)
        need(observed == filtered && oldAt < released, "TASK_CRED_SECCOMP_FILTER_RELEASE_FIELD")
        movArgument(view, put, released, old); val freed = call(view, put, "kfree"); movArgument(view, put, freed, old)
        need(filtered > mode && (filtered - mode) % 8 == 0, "TASK_CRED_SECCOMP_EMBEDDED_RANGE")
        return Triple(mode, filtered - mode, filtered - mode + 8)
    }
    private data class PrctlCase(val rows: List<Op>, val start: Int, val cred: Int)
    private fun prctlCase(view: Image, option: Int): PrctlCase {
        val rows = view.function("cap_task_prctl")
        val sub = view.one(rows, "TASK_CRED_PRCTL_OPTION_INDEX") { it and 0xffc003e0L == 0x51000000L }
        val index = (sub.word and 31L).toInt(); val first = ((sub.word ushr 10) and 4095L).toInt()
        val compared = view.one(rows, "TASK_CRED_PRCTL_OPTION_BOUND") {
            it and 0xffc003ffL == (0x7100001fL or (index.toLong() shl 5)) }
        need(option in first..first + ((compared.word ushr 10) and 4095L).toInt(), "TASK_CRED_PRCTL_OPTION_RANGE")
        val bound = view.word(compared.at + 8)
        need(bound and 0xff00001fL == 0x54000008L, "TASK_CRED_PRCTL_OPTION_DEFAULT")
        val lookup = view.one(rows, "TASK_CRED_PRCTL_TABLE_BYTE") {
            it and 0xffe0fc00L == 0x38606800L && ((it ushr 16) and 31L).toInt() == index }
        val table = ((lookup.word ushr 5) and 31L).toInt(); val relative = lookup.word and 31L
        val page = view.one(rows.filter { it.at < lookup.at }, "TASK_CRED_PRCTL_TABLE_PAGE") {
            it and 0x9f00001fL == (0x90000000L or table.toLong()) }
        val added = view.one(rows.filter { it.at > page.at && it.at < lookup.at }, "TASK_CRED_PRCTL_TABLE_ADDRESS") {
            it and 0xffc003ffL == (0x91000000L or (table.toLong() shl 5) or table.toLong()) }
        val dispatch = view.word(lookup.at + 4); val base = (dispatch and 31L).toInt()
        need(dispatch == (0x8b000800L or (relative shl 16) or (base.toLong() shl 5) or base.toLong()),
            "TASK_CRED_PRCTL_CASE_RELATIVE")
        val baseAt = view.one(rows.filter { it.at < lookup.at }, "TASK_CRED_PRCTL_CASE_BASE") {
            it and 0x9f00001fL == (0x10000000L or base.toLong()) }
        view.exact(lookup.at + 12, 0xd61f0000L or (base.toLong() shl 5), "TASK_CRED_PRCTL_DISPATCH")
        val tableAt = address(page.at, page.word) + ((added.word ushr 10) and 4095L)
        val selected = tableAt + option - first
        need(selected >= 0 && selected < view.kernel.size, "TASK_CRED_PRCTL_TABLE_BOUNDS")
        val start = (address(baseAt.at, baseAt.word) + (view.kernel[selected.toInt()].toInt() and 255) * 4).toInt()
        need(rows.any { it.at == start }, "TASK_CRED_PRCTL_CASE_BOUNDS")
        view.noClobber(rows, index, sub.at, lookup.at, "TASK_CRED_PRCTL_INDEX")
        view.noClobber(rows, table, page.at, added.at, "TASK_CRED_PRCTL_TABLE_BASE")
        view.noClobber(rows, table, added.at, lookup.at, "TASK_CRED_PRCTL_TABLE")
        val current = view.one(rows.filter { it.at < lookup.at }, "TASK_CRED_PRCTL_CURRENT") {
            it and 0xffffffe0L == 0xd5384100L }
        val (loaded, cred, _) = load(view, rows.filter { it.at > current.at && it.at < lookup.at }, (current.word and 31L).toInt())
        view.noClobber(rows, cred, loaded, lookup.at + 12, "TASK_CRED_PRCTL_CREDENTIAL")
        return PrctlCase(rows, start, cred)
    }
    private fun securebits(view: Image): Int {
        val (rows, start, cred) = prctlCase(view, 27); val word = view.word(start)
        need(word and 0xffc003ffL == (0xb9400000L or (cred.toLong() shl 5)), "TASK_CRED_SECUREBITS_RETURN")
        val ret = view.one(rows, "TASK_CRED_PRCTL_RET") { it == 0xd65f03c0L }
        preserved(view, rows, 0, start, ret.at); return (((word ushr 10) and 4095L) * 4).toInt()
    }
    private fun capBset(view: Image): Pair<Int, Int> {
        val (rows, start, cred) = prctlCase(view, 23); val (moved, capability) = saved(view, rows, 1)
        val compared = view.word(start)
        need(compared and 0xffc003ffL == (0xf100001fL or (capability.toLong() shl 5)), "TASK_CRED_BSET_CAP_BOUND")
        val branch = view.word(start + 4)
        need(branch and 0xff00001fL == 0x54000008L, "TASK_CRED_BSET_CAP_DEFAULT")
        val last = ((compared ushr 10) and 4095L).toInt(); val shifted = view.word(start + 8); val index = shifted and 31L
        need(shifted == (0xd343fc00L or (capability.toLong() shl 5) or index), "TASK_CRED_BSET_WORD_INDEX_SHIFT")
        view.exact(start + 12, 0x927ee800L or (index shl 5) or index, "TASK_CRED_BSET_WORD_INDEX_MASK")
        val added = view.word(start + 16); val base = added and 31L
        need(added == (0x8b000000L or (index shl 16) or (cred.toLong() shl 5) or base), "TASK_CRED_BSET_WORD_ADDRESS")
        val read = view.word(start + 20); val value = read and 31L
        need(read and 0xffc003e0L == (0xb9400000L or (base shl 5)), "TASK_CRED_BSET_WORD_LOAD")
        val offset = (((read ushr 10) and 4095L) * 4).toInt()
        view.exact(start + 24, 0x1ac02400L or (capability.toLong() shl 16) or (value shl 5) or value, "TASK_CRED_BSET_BIT_SHIFT")
        view.exact(start + 28, 0x12000000L or (value shl 5), "TASK_CRED_BSET_BIT_RETURN")
        need(moved < start && last < 4096, "TASK_CRED_BSET_INPUT"); return offset to (last / 32 + 1) * 4
    }
    private fun capAmbient(view: Image): Int {
        val (rows, start, _) = prctlCase(view, 47); val (_, command) = saved(view, rows, 1)
        val compared = view.one(rows.filter { it.at >= start && it.at < start + 16 }, "TASK_CRED_AMBIENT_CLEAR_ALL_OPTION") {
            it == (0xf100101fL or (command.toLong() shl 5)) }
        val prepared = calls(view, rows, "prepare_creds").first { it > compared.at }
        val nextBranch = rows.first { it.at > prepared && it.word and 0xfc000000L == 0x14000000L }.at
        val cleared = view.one(rows.filter { it.at > prepared && it.at < nextBranch }, "TASK_CRED_AMBIENT_CLEAR_ALL64") {
            it and 0xffc003ffL == 0xf900001fL }
        view.noClobber(rows, 0, prepared, cleared.at, "TASK_CRED_AMBIENT_PREPARED_CREDENTIAL")
        return (((cleared.word ushr 10) and 4095L) * 8).toInt()
    }
    private fun userNs(view: Image): Int {
        val rows = view.function("cap_capable"); val (loaded, pointer, offset) = load(view, rows, 0)
        view.exact(loaded + 4, 0xeb01001fL or (pointer.toLong() shl 5), "TASK_CRED_USER_NAMESPACE_ARGUMENT_COMPARE")
        view.noClobber(rows, 0, rows.first().at - 4, loaded, "TASK_CRED_USER_NAMESPACE_CREDENTIAL"); return offset
    }
    private fun groups(view: Image): Pair<Int, Int> {
        val rows = view.function("set_groups"); val (loaded, old, offset) = load(view, rows, 0)
        val (moved, cred) = saved(view, rows, 0); val (savedAt, new) = saved(view, rows, 1)
        val oldCount = atomic(view, rows, old, true); val newCount = atomic(view, rows, new)
        val stored = view.one(rows, "TASK_CRED_GROUPS_PUBLICATION") {
            it == (0xf9000000L or ((offset / 8).toLong() shl 10) or (cred.toLong() shl 5) or new.toLong()) }
        preserved(view, rows, old, loaded, oldCount); preserved(view, rows, new, savedAt, newCount)
        preserved(view, rows, new, newCount + 12, stored.at); need(moved < stored.at, "TASK_CRED_GROUPS_CREDENTIAL")
        val allocated = view.function("groups_alloc")
        val shifted = view.one(allocated, "TASK_CRED_GROUPS_ELEMENT_SCALE") { it and 0xffffffe0L == 0x531e7400L }
        val size = view.one(allocated, "TASK_CRED_GROUPS_HEADER_EXTENT") {
            it and 0xffc003e0L == (0x11000000L or ((shifted.word and 31L) shl 5)) }
        val header = ((size.word ushr 10) and 4095L).toInt()
        val initialized = view.one(allocated, "TASK_CRED_GROUPS_REFERENCE_INITIALIZATION") { it and 0xffffffe0L == 0xb9000000L }
        need(shifted.at < size.at && size.at < initialized.at && header >= 4, "TASK_CRED_GROUPS_ALLOCATION_ORDER")
        return offset to header
    }
    private fun savedId(view: Image, group: Boolean): Int {
        val rows = view.function(if (group) "__do_sys_getresgid" else "__do_sys_getresuid")
        val current = view.one(rows, "TASK_CRED_SAVED_ID_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val credentials = rows.take(6).filter { it.at > current.at &&
            it.word and 0xffc003e0L == (0xf9400000L or ((current.word and 31L) shl 5)) }
        need(credentials.isNotEmpty(), "TASK_CRED_SAVED_ID_CREDENTIAL"); val loaded = credentials.first(); view.word(loaded.at)
        val cred = loaded.word and 31L
        val real = uidGetter(view, if (group) "gid" else "uid").second
        val effective = uidGetter(view, if (group) "egid" else "euid").second
        val fields = rows.take(12).filter { it.at > loaded.at &&
            it.word and 0xffc003e0L == (0xb9400000L or (cred shl 5)) &&
            (((it.word ushr 10) and 4095L) * 4).toInt() !in setOf(real, effective) }
        need(fields.size == 1, "TASK_CRED_SAVED_ID_THIRD_VALUE"); val field = fields.single()
        val value = field.word and 31L; val offset = (((field.word ushr 10) and 4095L) * 4).toInt()
        val compare = view.one(rows, "TASK_CRED_SAVED_ID_OVERFLOW") { it == (0x3100041fL or (value shl 5)) }
        val selected = view.word(compare.at + 4); val mapped = selected and 31L
        need(selected and 0xffe0fc00L == 0x1a800000L && (selected ushr 16) and 31L == value,
            "TASK_CRED_SAVED_ID_MAPPING")
        val candidates = arrayListOf<Int>()
        for (pointer in rows.filter { it.word and 0xffffffe0L == 0x9a9f0040L }) {
            for (store in rows) {
                if (pointer.at >= store.at || store.word != (0xb9000000L or ((pointer.word and 31L) shl 5) or mapped)) continue
                try {
                    preserved(view, rows, mapped.toInt(), compare.at + 4, store.at)
                    preserved(view, rows, (pointer.word and 31L).toInt(), pointer.at, store.at)
                } catch (_: IllegalArgumentException) { continue }
                view.word(pointer.at); view.word(store.at); candidates += store.at
            }
        }
        need(candidates.size == 1 && current.at < field.at && field.at < compare.at, "TASK_CRED_SAVED_ID_THIRD_OUTPUT")
        view.word(field.at); return offset
    }

    private fun window(view: Image, start: Int, stop: Int): List<Op> {
        need(start >= 0 && start < stop && stop <= view.kernel.size && start % 4 == 0 && stop % 4 == 0 &&
            stop - start <= 256 * 1024, "WINDOW")
        return (start until stop step 4).map { Op(it, view.word(it, false)) }
    }
    private fun symbol(view: Image, name: String): Int {
        val spelling = view.bodySpelling(name)
        return view.symbols.offsetsOf(spelling).distinct().singleOrNull()
            ?: error("LEGACY_IMAGE_LAYOUT:TASK_CRED_SYMBOL:$name")
    }
    private fun calledNamedBody(view: Image, rows: List<Op>, name: String): Pair<Int, List<Op>> {
        val spelling = view.bodySpelling(name)
        val bodies = view.symbols.offsetsOf(spelling).toSet()
        need(bodies.isNotEmpty(), "TASK_CRED_CALLED_BODY:$name")
        val targets = bodies.associateWith { it }.toMutableMap()
        val canonical = view.symbols.offsetsOf("$spelling.cfi_jt").toSet()
        need(canonical.size <= 1, "TASK_CRED_CALLED_CANONICAL:$name")
        for (at in canonical) {
            val first = view.word(at); val branchAt = if (first in setOf(0xd503245fL, 0xd50324dfL)) at + 4 else at
            val word = view.word(branchAt); val body = branch(branchAt, word)
            need(word and 0xfc000000L == 0x14000000L && body in bodies, "TASK_CRED_CALLED_CANONICAL_TARGET:$name")
            targets[at] = body
        }
        val found = rows.filter { it.word and 0xfc000000L == 0x94000000L && branch(it.at, it.word) in targets }
        need(found.size == 1, "TASK_CRED_CALLED_BODY_UNIQUE:$name")
        val called = found.single(); view.word(called.at); val body = targets.getValue(branch(called.at, called.word))
        need(body in view.symbols.offsetsOf(spelling), "TASK_CRED_CALLED_BODY_NAME:$name")
        val stop = view.symbols.nextOffset(body) ?: error("LEGACY_IMAGE_LAYOUT:TASK_CRED_CALLED_BODY_END:$name")
        return called.at to window(view, body, stop)
    }
    private fun threadFlags(view: Image): Int {
        val rows = view.function("signal_wake_up_state"); val (moved, task) = saved(view, rows, 0)
        val loaded = view.one(rows, "TASK_CRED_THREAD_FLAG_SET64") {
            it and 0xffffffe0L == (0xc85f7c00L or (task.toLong() shl 5)) }
        val value = loaded.word and 31L
        view.exact(loaded.at + 4, 0xb2400000L or (value shl 5) or value, "TASK_CRED_THREAD_SIGNAL_BIT_SET")
        val stored = view.word(loaded.at + 8)
        need(stored and 0xffe0ffffL == (0xc8007c00L or (task.toLong() shl 5) or value), "TASK_CRED_THREAD_FLAG_SET_STORE64")
        val status = (stored ushr 16) and 31L
        view.exact(loaded.at + 12, 0x35000000L or ((-3L and 0x7ffffL) shl 5) or status, "TASK_CRED_THREAD_FLAG_SET_RETRY")
        preserved(view, rows, task, moved, loaded.at)
        val offset = 0
        val recalc = view.function("recalc_sigpending")
        val current = view.one(recalc, "TASK_CRED_THREAD_FLAG_CLEAR_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val currentReg = (current.word and 31L).toInt(); val cleared = arrayListOf<Int>()
        for ((at, load) in recalc) {
            if (load and 0xffffffe0L != (0xc85f7c00L or (currentReg.toLong() shl 5))) continue
            val register = load and 31L; val change = view.word(at + 4, false)
            if (change and 0xffe0ffffL != (0x8a200000L or (register shl 5) or register)) continue
            val bit = ((change ushr 16) and 31L).toInt()
            val ones = recalc.filter { it.at < at && it.word == (0x52800020L or bit.toLong()) }
            need(ones.isNotEmpty(), "TASK_CRED_THREAD_SIGNAL_BIT_CLEAR"); val oneAt = ones.last().at
            val store = view.word(at + 8)
            need(store and 0xffe0ffffL == (0xc8007c00L or (currentReg.toLong() shl 5) or register), "TASK_CRED_THREAD_FLAG_CLEAR_STORE64")
            val state = (store ushr 16) and 31L
            view.exact(at + 12, 0x35000000L or ((-3L and 0x7ffffL) shl 5) or state, "TASK_CRED_THREAD_FLAG_CLEAR_RETRY")
            view.word(at); view.word(at + 4)
            preserved(view, recalc, currentReg, current.at, at); preserved(view, recalc, bit, oneAt, at); cleared += at
        }
        need(cleared.size == 1, "TASK_CRED_THREAD_SIGNAL_CLEAR_UNIQUE")
        val resume = view.function("do_notify_resume")
        val resumed = view.one(resume, "TASK_CRED_THREAD_RESUME_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val resumeReg = (resumed.word and 31L).toInt()
        val reads = resume.filter { it.at > resumed.at && it.word and 0xffffffe0L == (0xf9400000L or (resumeReg.toLong() shl 5)) }
        need(reads.isNotEmpty(), "TASK_CRED_THREAD_RESUME_FLAGS64")
        for (read in reads) { view.word(read.at); preserved(view, resume, resumeReg, resumed.at, read.at) }
        val returned = view.function("ret_to_user")
        val read = view.one(returned, "TASK_CRED_THREAD_RETURN_FLAGS64") { it and 0xffc00000L == 0xf9400000L }
        val base = ((read.word ushr 5) and 31L).toInt(); val result = read.word and 31L
        need(((read.word ushr 10) and 4095L) * 8 == offset.toLong(), "TASK_CRED_THREAD_RETURN_FLAGS_OFFSET")
        val mask = view.word(read.at + 4); val masked = mask and 31L
        need(mask == (0x92401400L or (result shl 5) or masked), "TASK_CRED_THREAD_RETURN_WORK_MASK")
        val pending = view.word(read.at + 8)
        need(pending and 0xff00001fL == (0xb5000000L or masked), "TASK_CRED_THREAD_RETURN_WORK_TEST")
        val target = read.at + 8 + (signed((pending ushr 5) and 0x7ffffL, 19) * 4).toInt()
        need(target == symbol(view, "work_pending"), "TASK_CRED_THREAD_RETURN_WORK_TARGET")
        call(view, view.function("work_pending"), "do_notify_resume")
        val entry = view.function("el0_sync")
        val entered = view.one(entry, "TASK_CRED_THREAD_ENTRY_CURRENT") { it == (0xd5184100L or base.toLong()) }
        val entryReads = entry.filter { it.at < entered.at && it.word and 0xffffffe0L == (0xf9400000L or (base.toLong() shl 5)) }
        need(entryReads.isNotEmpty(), "TASK_CRED_THREAD_ENTRY_FLAGS64")
        entryReads.forEach { view.word(it.at) }; return offset
    }
    private fun threadPreempt(view: Image): Int {
        val locked = view.function("_raw_spin_lock")
        val current = view.one(locked, "TASK_CRED_PREEMPT_LOCK_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val currentReg = (current.word and 31L).toInt(); val (loaded, value, offset) = load(view, locked, currentReg, 4)
        view.noClobber(locked, currentReg, current.at, loaded, "TASK_CRED_PREEMPT_LOCK_BASE")
        view.exact(loaded + 4, 0x11000400L or (value.toLong() shl 5) or value.toLong(), "TASK_CRED_PREEMPT_INCREMENT32")
        view.exact(loaded + 8, 0xb9000000L or ((offset / 4).toLong() shl 10) or (currentReg.toLong() shl 5) or value.toLong(),
            "TASK_CRED_PREEMPT_WRITE32")
        val unlocked = view.function("_raw_spin_unlock")
        val released = view.one(unlocked, "TASK_CRED_PREEMPT_UNLOCK_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val releasedReg = (released.word and 31L).toInt(); val read = released.at + 4; val word = view.word(read)
        need(word and 0xffc003e0L == (0xf9400000L or (releasedReg.toLong() shl 5)) &&
            ((word ushr 10) and 4095L) * 8 == offset.toLong(), "TASK_CRED_PREEMPT_COMBINED_READ64")
        val combined = word and 31L
        view.exact(read + 4, 0xf1000400L or (combined shl 5) or combined, "TASK_CRED_PREEMPT_COMBINED_SUB64")
        view.exact(read + 8, 0xb9000000L or ((offset / 4).toLong() shl 10) or (releasedReg.toLong() shl 5) or combined,
            "TASK_CRED_PREEMPT_LOW_WRITE32")
        val called = call(view, unlocked, "preempt_schedule"); val conditional = view.word(read + 12)
        need(conditional and 0xff00001fL == 0x54000000L &&
            read + 12 + (signed((conditional ushr 5) and 0x7ffffL, 19) * 4).toInt() == called,
            "TASK_CRED_PREEMPT_COMBINED_ZERO_SCHEDULE")
        need(offset % 8 == 0, "TASK_CRED_PREEMPT_COMBINED_ALIGNMENT")
        view.exact(read + 16, 0xf9400000L or ((offset / 8).toLong() shl 10) or (releasedReg.toLong() shl 5) or releasedReg.toLong(),
            "TASK_CRED_PREEMPT_RECHECK64")
        val checked = view.word(read + 20)
        need(checked and 0xff00001fL == (0xb4000000L or releasedReg.toLong()) &&
            read + 20 + (signed((checked ushr 5) and 0x7ffffL, 19) * 4).toInt() == called, "TASK_CRED_PREEMPT_RECHECK_ZERO_SCHEDULE")
        val resched = view.function("resched_curr")
        val rescheduled = view.one(resched, "TASK_CRED_PREEMPT_RESCHED_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val reschedReg = (rescheduled.word and 31L).toInt()
        val upper = view.one(resched, "TASK_CRED_PREEMPT_RESCHED_HIGH_CLEAR32") {
            it and 0xffc003ffL == (0xb900001fL or (reschedReg.toLong() shl 5)) }
        need(((upper.word ushr 10) and 4095L) * 4 == offset + 4L, "TASK_CRED_PREEMPT_HIGH_HALF")
        view.noClobber(resched, reschedReg, rescheduled.at, upper.at, "TASK_CRED_PREEMPT_RESCHED_BASE"); return offset
    }
    private fun threadInfo(view: Image): Triple<Int, Int, Int> {
        val flags = threadFlags(view); val preempt = threadPreempt(view); val switched = view.function("cpu_switch_to")
        val written = view.one(switched, "TASK_CRED_THREAD_NEXT_CURRENT") { it == 0xd5184101L }
        view.noClobber(switched, 1, switched.first().at - 4, written.at, "TASK_CRED_THREAD_NEXT_TASK_BASE")
        val rows = view.function("__switch_to"); val (savedAt, task) = saved(view, rows, 1)
        val called = call(view, rows, "cpu_switch_to")
        val forward = view.one(rows.filter { it.at < called }, "TASK_CRED_THREAD_NEXT_TASK_FORWARD") {
            it == (0xaa0003e1L or (task.toLong() shl 16)) }
        view.noClobber(rows, 1, forward.at, called, "TASK_CRED_THREAD_NEXT_TASK_ARGUMENT"); preserved(view, rows, task, savedAt, forward.at)
        val limits = arrayListOf<Int>()
        for ((at, load) in rows) {
            if (load and 0xffc003e0L != (0xf9400000L or (task.toLong() shl 5))) continue
            val value = load and 31L
            if (view.word(at + 4, false) == (0xb100041fL or (value shl 5))) {
                view.word(at); view.word(at + 4); preserved(view, rows, task, savedAt, at)
                limits += (((load ushr 10) and 4095L) * 8).toInt()
            }
        }
        need(limits.size == 1, "TASK_CRED_THREAD_ADDR_LIMIT64")
        val exited = view.function("finish_ret_to_user")
        val current = view.one(exited, "TASK_CRED_THREAD_TTBR_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val currentReg = (current.word and 31L).toInt(); val load = view.word(current.at + 4)
        need(load and 0xffc003e0L == (0xf9400000L or (currentReg.toLong() shl 5)), "TASK_CRED_THREAD_TTBR_READ64")
        val value = load and 31L; val ttbr = (((load ushr 10) and 4095L) * 8).toInt()
        val hardware = view.one(exited, "TASK_CRED_THREAD_TTBR_HARDWARE") { it == (0xd5182000L or value) }
        need(current.at + 4 < hardware.at, "TASK_CRED_THREAD_TTBR_ORDER")
        view.noClobber(exited, value.toInt(), current.at + 4, hardware.at, "TASK_CRED_THREAD_TTBR_VALUE")
        val offsets = listOf(flags, limits.single(), ttbr, preempt).sorted()
        need(offsets.first() == 0 && offsets.zipWithNext().all { (a, b) -> b == a + 8 }, "TASK_CRED_THREAD_FOUR_WORD_PREFIX")
        return Triple(flags, preempt, offsets.last() + 8)
    }
    private fun mmapLock(view: Image): Pair<Int, Int> {
        val allocated = view.function("mm_alloc"); val (moved, mm) = saved(view, allocated, 0)
        val (called, rows) = calledNamedBody(view, allocated, "mm_init"); val forwarded = movArgument(view, allocated, called, mm)
        preserved(view, allocated, mm, moved, forwarded)
        val (savedAt, owner) = saved(view, rows, 0); val initialized = call(view, rows, "__init_rwsem")
        val (at, _, offset) = add(view, rows.filter { it.at < initialized }, 0, dest = 0)
        view.noClobber(rows, 0, rows.first().at - 4, at, "TASK_CRED_MMAP_INIT_OWNER")
        view.noClobber(rows, 0, at, initialized, "TASK_CRED_MMAP_INIT_ARGUMENT")
        val namePage = view.one(rows.filter { it.at < initialized }, "TASK_CRED_MMAP_INIT_NAME_PAGE") {
            it and 0x9f00001fL == 0x90000001L }
        val nameAdd = view.one(rows.filter { it.at > namePage.at && it.at < initialized }, "TASK_CRED_MMAP_INIT_NAME_ADD") {
            it and 0xffc003ffL == 0x91000021L }
        val name = address(namePage.at, namePage.word) + ((nameAdd.word ushr 10) and 4095L)
        val names = listOf("&mm->mmap_sem\u0000", "&mm->mmap_lock\u0000").map { it.toByteArray(Charsets.US_ASCII) }
        need(names.any { name >= 0 && name <= view.kernel.size - it.size &&
            view.kernel.copyOfRange(name.toInt(), name.toInt() + it.size).contentEquals(it) }, "TASK_CRED_MMAP_INIT_NAME")
        view.noClobber(rows, 1, namePage.at, nameAdd.at, "TASK_CRED_MMAP_NAME_BASE")
        view.noClobber(rows, 1, nameAdd.at, initialized, "TASK_CRED_MMAP_NAME_ARGUMENT")
        val consumed = view.function("arm64_notify_segfault")
        val acquired = call(view, consumed, "down_read"); val released = call(view, consumed, "__up_read")
        val current = view.one(consumed, "TASK_CRED_MMAP_CURRENT") { it and 0xffffffe0L == 0xd5384100L }
        val currentReg = (current.word and 31L).toInt(); val mmOffset = taskMm(view).first; var previous = current.at
        for (edge in listOf(acquired, released)) {
            val interval = consumed.filter { it.at > previous && it.at < edge }
            val member = view.one(interval, "TASK_CRED_MMAP_CALL_MEMBER_ADDRESS") { it and 0xffc0001fL == 0x91000000L }
            val pointer = ((member.word ushr 5) and 31L).toInt(); val observedLock = ((member.word ushr 10) and 4095L).toInt()
            val (loaded, _, observed) = load(view, interval.filter { it.at < member.at }, currentReg, dest = pointer)
            need(observed == mmOffset && observedLock == offset, "TASK_CRED_MMAP_SAME_MM_AND_LOCK")
            view.noClobber(consumed, currentReg, current.at, loaded, "TASK_CRED_MMAP_CURRENT_LIFETIME")
            view.noClobber(consumed, pointer, loaded, member.at, "TASK_CRED_MMAP_POINTER")
            view.noClobber(consumed, 0, member.at, edge, "TASK_CRED_MMAP_CALL_ARGUMENT"); previous = edge
        }
        val wrapper = view.function("up_read"); val inner = call(view, wrapper, "__up_read")
        view.noClobber(wrapper, 0, wrapper.first().at - 4, inner, "TASK_CRED_MMAP_UP_READ_FORWARD")
        val init = view.function("__init_rwsem"); val (initSaved, sem) = saved(view, init, 0)
        val zero64 = init.filter { it.word and 0xffc003ffL == 0xf900001fL }.map { it.at to (((it.word ushr 10) and 4095L) * 8).toInt() }
        val zero32 = init.filter { it.word and 0xffc003ffL == 0xb900001fL }.map { it.at to (((it.word ushr 10) and 4095L) * 4).toInt() }
        need(zero64.size == 2 && zero32.size == 2, "TASK_CRED_MMAP_RWSEM_INITIAL_FIELDS")
        val down = view.function("down_read")
        val firstBranch = down.filter { it.word and 0xfc000000L == 0x14000000L }.minOf { it.at }
        val argument = view.one(down.filter { it.at < firstBranch }, "TASK_CRED_MMAP_DOWN_ARGUMENT") { it and 0xffffffe0L == 0xaa0003e0L }
        view.noClobber(down, 0, down.first().at - 4, argument.at, "TASK_CRED_MMAP_DOWN_INPUT")
        val pointer = (argument.word and 31L).toInt(); val (ownerAt, _, ownerOffset) = load(view, down, pointer)
        var active = argument.at + 4; val seen = mutableSetOf<Int>()
        while (view.word(active, false) and 0xfc000000L == 0x14000000L) {
            need(seen.add(active) && seen.size <= 16, "TASK_CRED_MMAP_DOWN_BRANCH_CHAIN")
            active = branch(active, view.word(active))
        }
        view.exact(active, 0xf9800011L or (pointer.toLong() shl 5), "TASK_CRED_MMAP_DOWN_COUNT_PREFETCH")
        val count = view.word(active + 4)
        need(count and 0xffffffe0L == (0xc85ffc00L or (pointer.toLong() shl 5)), "TASK_CRED_MMAP_DOWN_COUNT64")
        val value = count and 31L
        view.exact(active + 8, 0x91040000L or (value shl 5) or value, "TASK_CRED_MMAP_DOWN_READ_BIAS64")
        val store = view.word(active + 12)
        need(store and 0xffe0ffffL == (0xc8007c00L or (pointer.toLong() shl 5) or value), "TASK_CRED_MMAP_DOWN_COUNT_STORE64")
        val status = (store ushr 16) and 31L
        view.exact(active + 16, 0x35000000L or ((-3L and 0x7ffffL) shl 5) or status, "TASK_CRED_MMAP_DOWN_COUNT_RETRY")
        val jump = view.word(active + 20)
        need(jump and 0xfc000000L == 0x14000000L && down.any { it.at == branch(active + 20, jump) }, "TASK_CRED_MMAP_DOWN_COUNT_RETURN")
        val extended = down + (active until active + 24 step 4).map { Op(it, view.word(it, false)) }
        preserved(view, extended, pointer, argument.at, ownerAt)
        val up = view.function("__up_read")
        val upFirstBranch = up.filter { it.word and 0xfc000000L == 0x14000000L }.minOf { it.at }
        val (upSaved, upSem) = saved(view, up.filter { it.at < upFirstBranch }, 0)
        val (_, _, upOwner) = load(view, up, upSem)
        need(upOwner == ownerOffset && zero64.map { it.second }.toSet() == setOf(0, ownerOffset), "TASK_CRED_MMAP_RWSEM_COUNT_OWNER64")
        val (_, link, listOffset) = add(view, init, 0)
        val links = init.filter { it.word and 0xffc003ffL == (0xf9000000L or link.toLong()) }
            .map { it.at to (((it.word ushr 10) and 4095L) * 8).toInt() }
        need(links.size == 2 && links.map { it.second }.toSet() == setOf(listOffset, listOffset + 8) &&
            zero32.minOf { it.second } == zero64.maxOf { it.second } + 8 && zero32.maxOf { it.second } + 4 == listOffset,
            "TASK_CRED_MMAP_RWSEM_WAIT_FIELDS")
        val helper = call(view, up, "rwsem_unset_inherit_ux"); movArgument(view, up, helper, upSem)
        val tail = view.function("rwsem_unset_inherit_ux"); val (read, _, tailOffset) = load(view, tail, 0)
        val (tailSaved, tailSem) = saved(view, tail, 0)
        val clear = view.one(tail, "TASK_CRED_MMAP_RWSEM_TAIL_CLEAR64") {
            it == (0xf900001fL or ((tailOffset / 8).toLong() shl 10) or (tailSem.toLong() shl 5)) }
        need(read < tailSaved && tailSaved < clear.at && tailOffset >= listOffset + 16, "TASK_CRED_MMAP_RWSEM_TAIL_LIFETIME")
        preserved(view, tail, tailSem, tailSaved, clear.at)
        val initializedTail = view.one(init, "TASK_CRED_MMAP_RWSEM_TAIL_INIT64") {
            it == (0xf900001fL or ((tailOffset / 8).toLong() shl 10) or (sem.toLong() shl 5)) }
        preserved(view, init, sem, initSaved, initializedTail.at)
        (zero64 + zero32 + links).forEach { view.word(it.first) }; return offset to tailOffset + 8
    }

    private fun taskRcu(view: Image): Int {
        val rows = view.function("put_task_struct_rcu_user"); val checked = call(view, rows, "refcount_dec_and_test_checked")
        val (added, head, offset) = add(view, rows.filter { it.at < checked }, 0)
        movArgument(view, rows, checked, head)
        view.noClobber(rows, 0, rows.first().at - 4, added, "TASK_CRED_RCU_TASK_INPUT")
        need(offset > 0 && head in 19..29, "TASK_CRED_RCU_REFERENCE_ADDRESS")
        val wrapper = view.function("call_rcu")
        val edge = view.one(wrapper, "TASK_CRED_RCU_WRAPPER_DIRECT_EDGE") { it and 0xfc000000L == 0x94000000L }
        val helper = branch(edge.at, edge.word)
        need(view.symbols.isSymbolStart(helper), "TASK_CRED_RCU_HELPER_ENTRY")
        val stop = view.symbols.nextOffset(helper) ?: error("LEGACY_IMAGE_LAYOUT:TASK_CRED_RCU_HELPER_END")
        val worker = window(view, helper, stop)
        view.noClobber(wrapper, 0, wrapper.first().at - 4, edge.at, "TASK_CRED_RCU_WRAPPER_HEAD")
        view.noClobber(wrapper, 1, wrapper.first().at - 4, edge.at, "TASK_CRED_RCU_WRAPPER_CALLBACK")
        view.exact(edge.at - 4, 0x2a1f03e2L, "TASK_CRED_RCU_WRAPPER_LAZY_ZERO")
        val producers = rows.filter { it.at > checked && it.word and 0xfc000000L == 0x94000000L && branch(it.at, it.word) == helper }
        need(producers.size == 1, "TASK_CRED_RCU_PRODUCER_EDGE_UNIQUE")
        val queued = producers.single().at; view.word(queued); val forward = movArgument(view, rows, queued, head)
        preserved(view, rows, head, added, forward)
        val gate = view.word(checked + 4)
        need(gate and 0xfff8001fL == 0x36000000L &&
            checked + 4 + (signed((gate ushr 5) and 0x3fffL, 14) * 4).toInt() == queued + 4, "TASK_CRED_RCU_ZERO_GATE")
        val spelling = view.bodySpelling("delayed_put_task_struct")
        val body = symbol(view, "delayed_put_task_struct"); val targets = mutableSetOf(body)
        val canonical = view.symbols.offsetsOf("$spelling.cfi_jt").toSet()
        need(canonical.size <= 1, "TASK_CRED_RCU_CALLBACK_CANONICAL_UNIQUE")
        for (at in canonical) {
            val first = view.word(at); val branchAt = if (first in setOf(0xd503245fL, 0xd50324dfL)) at + 4 else at
            val word = view.word(branchAt)
            need(word and 0xfc000000L == 0x14000000L && branch(branchAt, word) == body, "TASK_CRED_RCU_CALLBACK_CANONICAL_TARGET")
            targets += at
        }
        val callbackAdd = view.one(rows.filter { it.at > checked && it.at < queued }, "TASK_CRED_RCU_CALLBACK_ADD") {
            it and 0xffc003ffL == 0x91000021L }
        val callbackPage = view.one(rows.filter { it.at > checked && it.at < callbackAdd.at }, "TASK_CRED_RCU_CALLBACK_PAGE") {
            it and 0x9f00001fL == 0x90000001L }
        need(address(callbackPage.at, callbackPage.word) + ((callbackAdd.word ushr 10) and 4095L) in targets.map { it.toLong() },
            "TASK_CRED_RCU_CALLBACK_IDENTITY")
        view.noClobber(rows, 1, callbackPage.at, callbackAdd.at, "TASK_CRED_RCU_CALLBACK_BASE")
        view.noClobber(rows, 1, callbackAdd.at, queued, "TASK_CRED_RCU_CALLBACK_FORWARD")
        view.exact(queued - 4, 0x2a1f03e2L, "TASK_CRED_RCU_PRODUCER_LAZY_ZERO")
        val delayed = view.function("delayed_put_task_struct")
        val inverse = view.one(delayed, "TASK_CRED_RCU_CONTAINER_INVERSE") { it and 0xffc003e0L == 0xd1000000L }
        val task = (inverse.word and 31L).toInt()
        need(((inverse.word ushr 10) and 4095L).toInt() == offset && task in 19..29, "TASK_CRED_RCU_CONTAINER_OFFSET")
        val freed = call(view, delayed, "__put_task_struct"); val argument = movArgument(view, delayed, freed, task)
        preserved(view, delayed, task, inverse.at, argument)
        val firstCall = worker.filter { it.word and 0xfc000000L == 0x94000000L }.minOf { it.at }
        val (savedAt, savedHead) = saved(view, worker.filter { it.at < firstCall }, 0)
        val initialized = view.one(worker, "TASK_CRED_RCU_NEXT_CALLBACK_PAIR64") { it == (0xa900041fL or (savedHead.toLong() shl 5)) }
        need(savedAt < initialized.at, "TASK_CRED_RCU_HEAD_INITIALIZATION_ORDER")
        view.noClobber(worker, 0, worker.first().at - 4, savedAt, "TASK_CRED_RCU_HELPER_HEAD_INPUT")
        view.noClobber(worker, 1, worker.first().at - 4, initialized.at, "TASK_CRED_RCU_HELPER_CALLBACK_INPUT")
        view.noClobber(worker, savedHead, savedAt, initialized.at, "TASK_CRED_RCU_HELPER_HEAD")
        val enqueue = call(view, worker, "rcu_segcblist_enqueue")
        view.exact(enqueue - 4, 0xaa0003e1L or (savedHead.toLong() shl 16), "TASK_CRED_RCU_ENQUEUE_HEAD")
        preserved(view, worker, savedHead, initialized.at, enqueue - 4)
        view.one(view.function("rcu_segcblist_enqueue"), "TASK_CRED_RCU_NEXT_NULL64") { it == 0xf900003fL }
        val dequeued = view.function("rcu_cblist_dequeue"); val (read, _, _) = load(view, dequeued, 0, dest = 0)
        view.one(dequeued.filter { it.at > read }, "TASK_CRED_RCU_NEXT_FOLLOW64") { it and 0xffffffe0L == 0xf9400000L }
        val batch = view.function("rcu_do_batch"); val callbacks = arrayListOf<Int>()
        for (pop in calls(view, batch, "rcu_cblist_dequeue")) {
            val moved = view.word(pop + 4, false)
            if (moved and 0xffffffe0L != 0xaa0003e0L || (moved and 31L) !in 19L..29L) continue
            val current = (moved and 31L).toInt(); val loadAt = pop + 12; val loadWord = view.word(loadAt, false)
            if (loadWord and 0xffffffe0L != (0xf9400400L or (current.toLong() shl 5))) continue
            val function = (loadWord and 31L).toInt()
            val invokes = batch.filter { it.at > loadAt && it.word == (0xd63f0000L or (function.toLong() shl 5)) &&
                view.word(it.at - 4, false) == (0xaa0003e0L or (current.toLong() shl 16)) }
            if (invokes.size != 1) continue
            val invoked = invokes.single().at
            val clears = batch.filter { it.at > loadAt && it.at < invoked && it.word == (0xf900041fL or (current.toLong() shl 5)) }
            if (clears.size != 1) continue
            listOf(pop + 4, loadAt, clears.single().at, invoked - 4, invoked).forEach { view.word(it) }
            preserved(view, batch, function, loadAt, invoked); preserved(view, batch, current, pop + 4, invoked)
            callbacks += invoked
        }
        need(callbacks.size == 1, "TASK_CRED_RCU_CALLBACK_CONSUMER"); return offset
    }
    private fun signalLinks(view: Image): Triple<Int, Int, Int> {
        val released = view.function("__put_task_struct"); val (savedAt, task) = saved(view, released, 0)
        val checked = call(view, released, "refcount_dec_and_test_checked")
        val (loaded, signal, signalOffset) = load(view, released.filter { it.at > savedAt && it.at < checked }, task)
        movArgument(view, released, checked, signal)
        val frees = calls(view, released, "kmem_cache_free").filter { view.word(it - 4, false) == (0xaa0003e1L or (signal.toLong() shl 16)) }
        need(frees.size == 1, "TASK_CRED_SIGNAL_CACHE_FREE"); val freed = frees.single()
        val page = view.word(freed - 12); val cacheLoad = view.word(freed - 8); val pageRegister = page and 31L
        need(page and 0x9f000000L == 0x90000000L && cacheLoad and 0xffc003ffL == (0xf9400000L or (pageRegister shl 5)),
            "TASK_CRED_SIGNAL_RELEASE_CACHE_GLOBAL")
        val publication = address(freed - 12, page) + ((cacheLoad ushr 10) and 4095L) * 8; view.word(freed - 4)
        val gate = view.word(checked + 4)
        need(gate and 0xfff8001fL == 0x36000000L &&
            checked + 4 + (signed((gate ushr 5) and 0x3fffL, 14) * 4).toInt() == freed + 4, "TASK_CRED_SIGNAL_ZERO_GATE")
        preserved(view, released, signal, loaded, freed - 4)
        val signalSize = namedSlab(view, "signal_struct", "proc_caches_init", "copy_process", "signal_cache")
        val initialized = view.function("proc_caches_init"); val identity = arrayListOf<Int>()
        for (created in calls(view, initialized, "kmem_cache_create")) {
            val base = view.word(created + 4, false); val store = view.word(created + 8, false)
            if (base and 0x9f000000L != 0x90000000L || store and 0xffc003ffL != (0xf9000000L or ((base and 31L) shl 5))) continue
            if (address(created + 4, base) + ((store ushr 10) and 4095L) * 8 != publication) continue
            val before = initialized.filter { it.at < created }
            val adds = before.filter { it.word and 0xffc003ffL == 0x91000000L }
            need(adds.isNotEmpty(), "TASK_CRED_SIGNAL_CACHE_NAME_ADD"); val added = adds.last()
            val pages = before.filter { it.at < added.at && it.word and 0x9f00001fL == 0x90000000L }
            need(pages.isNotEmpty(), "TASK_CRED_SIGNAL_CACHE_NAME_PAGE"); val namePage = pages.last()
            val name = address(namePage.at, namePage.word) + ((added.word ushr 10) and 4095L)
            need(name >= 0 && name <= view.kernel.size - 13 && view.kernel.copyOfRange(name.toInt(), name.toInt() + 13)
                .contentEquals("signal_cache\u0000".toByteArray(Charsets.US_ASCII)), "TASK_CRED_SIGNAL_RELEASE_NAMED_CACHE")
            listOf(created + 4, created + 8, added.at, namePage.at).forEach { view.word(it) }; identity += created
        }
        need(identity.size == 1, "TASK_CRED_SIGNAL_NAMED_RELEASE_GLOBAL")
        val copy = view.function("copy_process"); val allocations = arrayListOf<Pair<Int, Int>>()
        for (allocated in calls(view, copy, "kmem_cache_alloc")) {
            val store = view.word(allocated + 4, false)
            if (store and 0xffc0001fL != 0xf9000000L || ((store ushr 10) and 4095L) * 8 != signalOffset.toLong()) continue
            val cache = view.word(allocated - 8, false); val base = view.word(allocated - 12, false)
            if (base and 0x9f000000L != 0x90000000L || cache and 0xffc003ffL != (0xf9400000L or ((base and 31L) shl 5))) continue
            if (address(allocated - 12, base) + ((cache ushr 10) and 4095L) * 8 != publication) continue
            allocations += allocated to ((store ushr 5) and 31L).toInt()
        }
        need(allocations.size == 1, "TASK_CRED_SIGNAL_ALLOCATE_PUBLISH"); val (allocated, copyTask) = allocations.single()
        listOf(allocated - 12, allocated - 8, allocated + 4).forEach { view.word(it) }
        val duplicated = call(view, copy, "dup_task_struct")
        val nextDupCall = copy.filter { it.at > duplicated && it.word and 0xfc000000L == 0x94000000L }.minOf { it.at }
        val duplicatedAt = view.one(copy.filter { it.at > duplicated && it.at < nextDupCall }, "TASK_CRED_SIGNAL_TASK_ALLOCATION") {
            it == (0xaa0003e0L or copyTask.toLong()) }.at
        val nextAllocCall = copy.filter { it.at > allocated && it.word and 0xfc000000L == 0x94000000L }.minOf { it.at }
        val init = copy.filter { it.at > allocated && it.at < nextAllocCall }
        val pre = view.one(init, "TASK_CRED_SIGNAL_HEAD_PREINDEX_INIT") { it and 0xffe00c00L == 0xf8000c00L }
        val head = ((pre.word ushr 5) and 31L).toInt(); val node = (pre.word and 31L).toInt()
        val headOffset = signed((pre.word ushr 12) and 511L, 9).toInt()
        val (nodeAt, _, nodeOffset) = add(view, init.filter { it.at < pre.at }, copyTask, node)
        val source = view.one(init.filter { it.at < pre.at }, "TASK_CRED_SIGNAL_HEAD_BASE_FROM_ALLOC") { it == (0xaa0003e0L or head.toLong()) }
        need(headOffset > 0 && headOffset % 8 == 0 && headOffset + 16 <= signalSize, "TASK_CRED_SIGNAL_HEAD_EXTENT")
        view.exact(pre.at + 4, 0xf9000000L or (((headOffset + 8) / 8).toLong() shl 10) or node.toLong(), "TASK_CRED_SIGNAL_HEAD_PREV_INIT")
        for (distance in listOf(0, 8)) {
            val initializedNode = view.one(init, "TASK_CRED_SIGNAL_NODE_INIT") {
                it == (0xf9000000L or (((nodeOffset + distance) / 8).toLong() shl 10) or (copyTask.toLong() shl 5) or head.toLong()) }
            need(initializedNode.at > pre.at, "TASK_CRED_SIGNAL_NODE_HEAD_WRITEBACK")
            view.noClobber(copy, head, pre.at, initializedNode.at, "TASK_CRED_SIGNAL_INITIAL_HEAD")
        }
        view.noClobber(copy, 0, allocated, pre.at + 4, "TASK_CRED_SIGNAL_ALLOCATED_INPUT")
        view.noClobber(copy, head, source.at, pre.at, "TASK_CRED_SIGNAL_HEAD_BASE")
        view.noClobber(copy, node, nodeAt, pre.at + 4, "TASK_CRED_SIGNAL_INITIAL_NODE")
        preserved(view, copy, copyTask, duplicatedAt, nodeAt)
        val inserted = arrayListOf<Int>()
        for (called in calls(view, copy, "__list_add_valid")) {
            val sig = view.word(called - 28, false); val nodeAdd = view.word(called - 24, false)
            if (sig and 0xffc003e0L != (0xf9400000L or (copyTask.toLong() shl 5)) ||
                ((sig ushr 10) and 4095L) * 8 != signalOffset.toLong()) continue
            val sigReg = sig and 31L; val nodeReg = nodeAdd and 31L
            if (nodeAdd != (0x91000000L or (nodeOffset.toLong() shl 10) or (copyTask.toLong() shl 5) or nodeReg)) continue
            val prev = view.word(called - 16, false) and 31L; val headReg = view.word(called - 12, false) and 31L
            val expected = mapOf(
                -20 to (0xaa0003e0L or (nodeReg shl 16)),
                -16 to (0xf9400000L or (((headOffset + 8) / 8).toLong() shl 10) or (sigReg shl 5) or prev),
                -12 to (0x91000000L or (headOffset.toLong() shl 10) or (sigReg shl 5) or headReg),
                -8 to (0xaa0003e2L or (headReg shl 16)), -4 to (0xaa0003e1L or (prev shl 16)),
                8 to (0xf9000000L or ((nodeOffset / 8).toLong() shl 10) or (copyTask.toLong() shl 5) or headReg),
                12 to (0xf9000000L or (((nodeOffset + 8) / 8).toLong() shl 10) or (copyTask.toLong() shl 5) or prev),
                16 to (0xc89ffc00L or (prev shl 5) or nodeReg),
                20 to (0xf9000000L or (((headOffset + 8) / 8).toLong() shl 10) or (sigReg shl 5) or nodeReg))
            if (expected.any { (delta, word) -> view.word(called + delta, false) != word }) continue
            val branch = view.word(called + 4)
            need(branch and 0xfff8001fL == 0x36000000L, "TASK_CRED_SIGNAL_LIST_INSERT_GATE")
            (listOf(called - 28, called - 24) + expected.keys.map { called + it }).forEach { view.word(it) }
            preserved(view, copy, copyTask, duplicatedAt, called - 28); inserted += called
        }
        need(inserted.size == 1, "TASK_CRED_SIGNAL_LIST_TAIL_INSERT")
        val exit = view.function("__exit_signal"); val (exitSaved, exitTask) = saved(view, exit, 0); val removed = arrayListOf<Int>()
        for (called in calls(view, exit, "__list_del_entry_valid")) {
            if (view.word(called - 8, false) != (0x91000000L or (nodeOffset.toLong() shl 10) or (exitTask.toLong() shl 5))) continue
            val previous = view.word(called + 8, false) and 31L; val following = view.word(called + 12, false) and 31L
            val expected = mapOf(
                8 to (0xf9400000L or (((nodeOffset + 8) / 8).toLong() shl 10) or (exitTask.toLong() shl 5) or previous),
                12 to (0xf9400000L or ((nodeOffset / 8).toLong() shl 10) or (exitTask.toLong() shl 5) or following),
                16 to (0xf9000400L or (following shl 5) or previous), 20 to (0xf9000000L or (previous shl 5) or following))
            if (expected.any { (delta, word) -> view.word(called + delta, false) != word }) continue
            view.word(called - 8); expected.keys.forEach { view.word(called + it) }
            preserved(view, exit, exitTask, exitSaved, called - 8); removed += called
        }
        need(removed.size == 1, "TASK_CRED_SIGNAL_LIST_UNLINK")
        val runtime = view.function("thread_group_cputime"); val (runtimeSaved, runtimeTask) = saved(view, runtime, 0)
        val firstCurrent = runtime.filter { it.word and 0xffffffe0L == 0xd5384100L }.minOf { it.at }
        val (_, _, runtimeSignal) = load(view, runtime.filter { it.at > runtimeSaved && it.at < firstCurrent }, 0)
        need(runtimeSignal == signalOffset, "TASK_CRED_SIGNAL_RUNTIME_POINTER_FIELD"); val walked = arrayListOf<Int>()
        for ((at, word) in runtime) {
            if (word and 0xffe00c00L != 0xf8400c00L || signed((word ushr 12) and 511L, 9).toInt() != headOffset) continue
            val base = (word ushr 5) and 31L; val current = word and 31L
            if (view.word(at - 4, false) != (0xf9400000L or ((signalOffset / 8).toLong() shl 10) or (runtimeTask.toLong() shl 5) or base)) continue
            view.exact(at + 4, 0xeb00001fL or (current shl 16) or (base shl 5), "TASK_CRED_SIGNAL_LIST_EMPTY_COMPARE")
            val steps = runtime.filter { it.at > at && it.word == (0xf9400000L or (current shl 5) or current) }
            need(steps.size == 1, "TASK_CRED_SIGNAL_LIST_NEXT64"); val step = steps.single().at
            view.exact(step + 4, 0xf9400000L or ((signalOffset / 8).toLong() shl 10) or (runtimeTask.toLong() shl 5) or base,
                "TASK_CRED_SIGNAL_LIST_HEAD_RELOAD")
            view.exact(step + 8, 0x91000000L or (headOffset.toLong() shl 10) or (base shl 5) or base, "TASK_CRED_SIGNAL_LIST_HEAD_ADDRESS")
            view.exact(step + 12, 0xeb00001fL or (current shl 16) or (base shl 5), "TASK_CRED_SIGNAL_LIST_SENTINEL_COMPARE")
            val back = view.word(step + 16)
            need(back and 0xff00001fL == 0x54000001L &&
                step + 16 + (signed((back ushr 5) and 0x7ffffL, 19) * 4).toInt() == at + 12, "TASK_CRED_SIGNAL_LIST_BACKEDGE")
            listOf(at - 4, at, step).forEach { view.word(it) }; walked += at
        }
        need(walked.size == 1, "TASK_CRED_SIGNAL_LIST_RUNTIME_WALK"); return Triple(signalOffset, nodeOffset, headOffset)
    }

    private fun comm(view: Image): Pair<Int, Int> {
        val rows = view.function("__set_task_comm"); val (moved, task) = saved(view, rows, 0)
        val (savedSource, source) = saved(view, rows, 1)
        val locked = call(view, rows, "_raw_spin_lock"); val unlocked = call(view, rows, "_raw_spin_unlock")
        val (lockAt, lock, lockOffset) = add(view, rows.filter { it.at < moved }, 0)
        movArgument(view, rows, locked, lock); movArgument(view, rows, unlocked, lock)
        val length = call(view, rows, "strlen"); val copied = call(view, rows, "memcpy")
        movArgument(view, rows, length, source)
        val (addAt, destination, offset) = add(view, rows.filter { it.at > length - 16 && it.at < length }, task)
        val compared = view.one(rows.filter { it.at > length && it.at < copied }, "TASK_CRED_COMM_LENGTH_COMPARE") {
            it and 0xffc003ffL == 0xf100001fL }
        val bound = ((compared.word ushr 10) and 4095L).toInt()
        val immediate = view.one(rows.filter { it.at > compared.at && it.at < copied }, "TASK_CRED_COMM_COPY_BOUND") {
            it and 0xff800000L == 0x52800000L && ((it ushr 5) and 0xffffL).toInt() == bound }
        val limitRegister = immediate.word and 31L
        val selected = view.one(rows.filter { it.at > immediate.at && it.at < copied }, "TASK_CRED_COMM_MINIMUM_LENGTH") {
            it and 0xffffffe0L == (0x9a803000L or (limitRegister shl 16)) }
        val count = (selected.word and 31L).toInt()
        need(bound in 1..255 && length < compared.at && compared.at < immediate.at && immediate.at < selected.at && selected.at < copied,
            "TASK_CRED_COMM_BOUNDED_COPY_LENGTH")
        for ((argument, register) in listOf(0 to destination, 1 to source, 2 to count)) {
            val forwarded = view.one(rows.filter { it.at > selected.at && it.at < copied }, "TASK_CRED_COMM_COPY_ARGUMENT:$argument") {
                it == (0xaa0003e0L or (register.toLong() shl 16) or argument.toLong()) }
            view.noClobber(rows, argument, forwarded.at, copied, "TASK_CRED_COMM_COPY_FORWARD")
        }
        val terminated = view.one(rows.filter { it.at > copied && it.at < unlocked }, "TASK_CRED_COMM_MATCHING_TERMINATOR") {
            it == (0x3820681fL or (count.toLong() shl 16) or (destination.toLong() shl 5)) }
        preserved(view, rows, task, moved, addAt); preserved(view, rows, source, savedSource, length)
        preserved(view, rows, destination, addAt, terminated.at); preserved(view, rows, count, selected.at, terminated.at)
        need(locked < addAt && addAt < copied && copied < terminated.at && terminated.at < unlocked, "TASK_CRED_COMM_LOCKED_COPY")
        val getter = view.function("__get_task_comm"); val (getterSaved, getterTask) = saved(view, getter, 2)
        val (outputSaved, output) = saved(view, getter, 0); val (countSaved, counter) = saved(view, getter, 1)
        val entered = call(view, getter, "_raw_spin_lock"); val exited = call(view, getter, "_raw_spin_unlock")
        val (_, getterLock, observedLock) = add(view, getter.filter { it.at < getterSaved }, 2)
        movArgument(view, getter, entered, getterLock); movArgument(view, getter, exited, getterLock)
        val (copiedFrom, start, observed) = add(view, getter.filter { it.at > entered && it.at < exited }, getterTask)
        need(observed == offset && observedLock == lockOffset && lockOffset == taskMm(view).second,
            "TASK_CRED_COMM_SAME_STORAGE_AND_LOCK")
        val movedOutput = view.word(copiedFrom + 4); val target = movedOutput and 31L
        need(movedOutput == (0xaa0003e0L or (output.toLong() shl 16) or target), "TASK_CRED_COMM_GET_OUTPUT")
        val sourceWord = view.word(copiedFrom + 8); val cursor = sourceWord and 31L
        need(sourceWord == (0xaa0003e0L or (start.toLong() shl 16) or cursor), "TASK_CRED_COMM_GET_SOURCE")
        val loaded = view.word(copiedFrom + 12); val byte = loaded and 31L
        need(loaded == (0x38401400L or (cursor shl 5) or byte), "TASK_CRED_COMM_GET_BYTE_POSTINCREMENT")
        view.exact(copiedFrom + 16, 0x7100001fL or (byte shl 5), "TASK_CRED_COMM_GET_NUL_COMPARE")
        view.exact(copiedFrom + 20, 0x9a800000L or (cursor shl 16) or (start.toLong() shl 5) or start.toLong(), "TASK_CRED_COMM_GET_NUL_PADDING")
        view.exact(copiedFrom + 24, 0xf1000400L or (counter.toLong() shl 5) or counter.toLong(), "TASK_CRED_COMM_GET_LENGTH_DECREMENT")
        view.exact(copiedFrom + 28, 0x38001400L or (target shl 5) or byte, "TASK_CRED_COMM_GET_OUTPUT_POSTINCREMENT")
        val branchWord = view.word(copiedFrom + 32)
        need(branchWord and 0xff00001fL == 0x54000001L &&
            copiedFrom + 32 + (signed((branchWord ushr 5) and 0x7ffffL, 19) * 4).toInt() == copiedFrom + 8,
            "TASK_CRED_COMM_GET_COPY_BACKEDGE")
        preserved(view, getter, getterTask, getterSaved, copiedFrom)
        preserved(view, getter, output, outputSaved, copiedFrom + 4); preserved(view, getter, counter, countSaved, copiedFrom + 24)
        return offset to bound + 1
    }
    private fun traceConstant(view: Image, rows: List<Op>, register: Int, stop: Int): Int {
        val op = view.one(rows.filter { it.at < stop }, "TASK_CRED_TRACE_CONSTANT:$register") {
            it and 0xff80001fL == (0x52800000L or register.toLong()) || it == (0x2a1f03e0L or register.toLong()) }
        val value = if (op.word == (0x2a1f03e0L or register.toLong())) 0L else
            ((op.word ushr 5) and 0xffffL) shl (((op.word ushr 21) and 3L).toInt() * 16)
        view.noClobber(rows, register, op.at, stop, "TASK_CRED_TRACE_CONSTANT_FORWARD")
        need(value <= Int.MAX_VALUE, "TASK_CRED_TRACE_CONSTANT_RANGE"); return value.toInt()
    }
    private fun traceText(view: Image, rows: List<Op>, register: Int, stop: Int): Pair<Int, String> {
        val added = view.one(rows.filter { it.at < stop }, "TASK_CRED_TRACE_STRING_ADD") {
            it and 0xffc003ffL == (0x91000000L or (register.toLong() shl 5) or register.toLong()) }
        val page = view.one(rows.filter { it.at < added.at }, "TASK_CRED_TRACE_STRING_PAGE") {
            it and 0x9f00001fL == (0x90000000L or register.toLong()) }
        val address = address(page.at, page.word) + ((added.word ushr 10) and 4095L)
        need(address >= 0 && address < view.kernel.size, "TASK_CRED_TRACE_STRING_BOUNDS")
        val start = address.toInt()
        val end = (start until minOf(view.kernel.size, start + 256)).firstOrNull { view.kernel[it] == 0.toByte() }
        need(end != null && (start until end!!).all { (view.kernel[it].toInt() and 255) in 32..126 }, "TASK_CRED_TRACE_STRING_ASCII")
        view.noClobber(rows, register, page.at, added.at, "TASK_CRED_TRACE_STRING_BASE")
        view.noClobber(rows, register, added.at, stop, "TASK_CRED_TRACE_STRING_FORWARD")
        return start to String(view.kernel, start, end!! - start, Charsets.US_ASCII)
    }
    private fun dataU64(view: Image, at: Int): Long {
        need(at >= 0 && at <= view.kernel.size - 8, "TASK_CRED_TRACE_U64_BOUNDS")
        return (0 until 8).fold(0L) { value, index -> value or ((view.kernel[at + index].toLong() and 255) shl (index * 8)) }
    }
    private fun traceRegistration(view: Image): JsonObject {
        val start = symbol(view, "__relocate_kernel"); val stop = view.symbols.nextOffset(start)
        need(stop != null && stop - start == 18 * 4, "RELOCATE_ROUTINE_EXTENT")
        val words = (0 until 18).map { view.word(start + it * 4) }
        fun literal(index: Int, register: Int): Long {
            val word = words[index]
            need(word and 0xff00001fL == (0x18000000L or register.toLong()), "RELOCATE_LITERAL")
            return view.word(start + index * 4 + (signed((word ushr 5) and 0x7ffffL, 19) * 4).toInt())
        }
        val tableOffset = literal(0, 9); val length = literal(1, 10); val constants = mutableMapOf<Int, Long>()
        for (word in words.subList(2, 5)) {
            val register = (word and 31L).toInt(); val shift = (((word ushr 21) and 3L) * 16).toInt()
            val immediate = ((word ushr 5) and 0xffffL) shl shift
            when {
                word and 0xff800000L == 0x92800000L -> constants[register] = immediate.inv()
                word and 0xff800000L == 0xf2800000L && register in constants ->
                    constants[register] = (constants.getValue(register) and (0xffffL shl shift).inv()) or immediate
                else -> need(false, "RELOCATE_LINK_BASE_CONSTANT")
            }
        }
        need(constants.keys == setOf(11), "RELOCATE_LINK_BASE_REGISTER")
        listOf(0x8b17016bL, 0x8b0b0129L, 0x8b0a012aL, 0xeb0a013fL, 0x54000102L, 0xa8c1b52cL,
            0xf85f812eL, 0x71100dbfL, 0x54ffff61L, 0x8b1701ceL, 0xf837698eL, 0x17fffff8L, 0xd65f03c0L)
            .forEachIndexed { index, word -> need(words[index + 5] == word, "RELOCATE_ACTUAL_LOOP:${index + 5}") }
        val textOffset = dataU64(view, 8); val linkBase = constants.getValue(11) + textOffset
        val tableAt = tableOffset - textOffset
        need(tableAt >= 0 && length > 0 && length % 24 == 0L && tableAt <= view.kernel.size && length <= view.kernel.size - tableAt,
            "RELOCATION_TABLE_BOUNDS")
        data class Relative(val record: Int, val slot: Long, val addend: Long, val target: Long)
        val relatives = (tableAt.toInt() until (tableAt + length).toInt() step 24).mapNotNull { at ->
            if (dataU64(view, at + 8) != 1027L) null else {
                val addend = dataU64(view, at + 16); Relative(at, dataU64(view, at) - linkBase, addend, addend - linkBase) } }
        fun hex(at: Int, length: Int) = view.kernel.copyOfRange(at, at + length).joinToString("") { "%02x".format(it.toInt() and 255) }
        val event = symbol(view, "event_sched_process_fork"); val eventClass = symbol(view, "event_class_sched_process_fork")
        val chosen = arrayListOf<Pair<Int, JsonObject>>()
        for ((root, logical) in listOf(event to "event_class_sched_process_fork", eventClass to "trace_event_raw_event_sched_process_fork",
            eventClass to "trace_event_define_fields_sched_process_fork")) {
            val expected = symbol(view, logical); val targets = mutableSetOf(expected.toLong())
            if (logical.startsWith("trace_event_")) {
                val canonical = symbol(view, view.bodySpelling(logical) + ".cfi_jt"); val word = view.word(canonical)
                need(word and 0xfc000000L == 0x14000000L && branch(canonical, word) == expected, "TASK_CRED_TRACE_CANONICAL_TARGET:$logical")
                targets += canonical.toLong()
            }
            val end = view.symbols.nextOffset(root) ?: error("LEGACY_IMAGE_LAYOUT:TASK_CRED_TRACE_ROOT_END")
            val matches = relatives.filter { it.slot >= root && it.slot < end && it.target in targets }
            need(matches.size == 1, "TASK_CRED_TRACE_REGISTERED_POINTER:$logical"); val selected = matches.single()
            need(selected.slot in 0..(view.kernel.size - 8).toLong(), "TASK_CRED_TRACE_POINTER_BOUNDS")
            val slot = selected.slot.toInt(); val raw = dataU64(view, slot)
            need(raw == 0L || raw == selected.addend, "TASK_CRED_TRACE_POINTER_BYTES")
            chosen += slot to buildJsonObject {
                put("recordOffset", selected.record); put("slotOffset", slot); put("targetOffset", selected.target)
                put("rawRelaHex", hex(selected.record, 24)); put("rawSlotHex", hex(slot, 8)) }
        }
        return buildJsonObject {
            put("relocationTable", buildJsonObject { put("fileOffset", tableAt); put("bytes", length); put("entryBytes", 24) })
            put("bindingRecords", JsonArray(chosen.sortedBy { it.first }.map { it.second }))
        }
    }
    private data class DeclaredTraceField(val name: String, val type: String, val recordOffset: Int, val bytes: Int, val signed: Int) {
        fun json() = buildJsonObject { put("name", name); put("type", type); put("recordOffset", recordOffset); put("bytes", bytes); put("signed", signed) }
    }
    private fun pid(view: Image): Pair<Int, JsonObject> {
        val data = traceRegistration(view); val declarations = view.function("trace_event_define_fields_sched_process_fork")
        val defined = calls(view, declarations, "trace_define_field")
        need(defined.size == 4, "TASK_CRED_TRACE_FOUR_DECLARATIONS")
        val (firstSaved, event) = saved(view, declarations.filter { it.at < defined.first() }, 0)
        val fields = arrayListOf<DeclaredTraceField>(); val strings = sortedMapOf<Int, String>(); var previous = declarations.first().at - 4
        for (called in defined) {
            val interval = declarations.filter { it.at > previous && it.at < called }
            if (called == defined.first()) view.noClobber(declarations, 0, declarations.first().at - 4, called, "TASK_CRED_TRACE_FIRST_EVENT")
            else { val forwarded = movArgument(view, interval, called, event); preserved(view, declarations, event, firstSaved, forwarded) }
            val (typeAt, typeName) = traceText(view, interval, 1, called); val (nameAt, name) = traceText(view, interval, 2, called)
            strings[typeAt] = typeName; strings[nameAt] = name
            fields += DeclaredTraceField(name, typeName, traceConstant(view, interval, 3, called), traceConstant(view, interval, 4, called),
                traceConstant(view, interval, 5, called)); previous = called
        }
        val declared = fields.associateBy { it.name }
        need(declared.size == 4 && declared.keys == setOf("parent_comm", "parent_pid", "child_comm", "child_pid"), "TASK_CRED_TRACE_FIELD_NAMES")
        val (commOffset, commBytes) = comm(view)
        for (name in listOf("parent_comm", "child_comm")) {
            val field = declared.getValue(name)
            need(field.type == "char[$commBytes]" && field.bytes == commBytes && field.signed == 0, "TASK_CRED_TRACE_COMM_DECLARATION")
        }
        for (name in listOf("parent_pid", "child_pid")) {
            val field = declared.getValue(name)
            need(field.type == "pid_t" && field.bytes == 4 && field.signed == 1, "TASK_CRED_TRACE_PID_DECLARATION")
        }
        val rows = view.function("trace_event_raw_event_sched_process_fork")
        val firstCall = rows.filter { it.word and 0xfc000000L == 0x94000000L }.minOf { it.at }
        val (parentAt, parent) = saved(view, rows.filter { it.at < firstCall }, 1)
        val (childAt, child) = saved(view, rows.filter { it.at < firstCall }, 2)
        val (eventAt, eventFile) = saved(view, rows.filter { it.at < firstCall }, 0)
        val reserved = call(view, rows, "trace_event_buffer_reserve")
        val length = traceConstant(view, rows.filter { it.at > reserved - 24 && it.at < reserved }, 2, reserved)
        need(fields.all { it.recordOffset >= 0 && it.recordOffset.toLong() + it.bytes <= length }, "TASK_CRED_TRACE_RECORD_EXTENT")
        val input = view.one(rows.filter { it.at > reserved - 16 && it.at < reserved }, "TASK_CRED_TRACE_RESERVE_EVENT") {
            it == (0xaa0003e1L or (eventFile.toLong() shl 16)) }
        preserved(view, rows, eventFile, eventAt, input.at); view.noClobber(rows, 1, input.at, reserved, "TASK_CRED_TRACE_RESERVE_EVENT_FORWARD")
        val copied = calls(view, rows, "memcpy"); need(copied.size == 2, "TASK_CRED_TRACE_TWO_COMM_COPIES")
        val (recordAt, record) = saved(view, rows.filter { it.at > reserved && it.at < copied.first() }, 0)
        previous = reserved; val offsets = arrayListOf<Int>()
        for ((index, triple) in listOf(Triple("parent", parent, parentAt), Triple("child", child, childAt)).withIndex()) {
            val (logical, task, savedAt) = triple; val callAt = copied[index]; val interval = rows.filter { it.at > previous && it.at < callAt }
            val (sourceAt, _, sourceOffset) = add(view, interval, task, dest = 1)
            val destination = view.one(interval, "TASK_CRED_TRACE_COMM_DESTINATION") { it and 0xffc0001fL == 0x91000000L }
            val destinationBase = ((destination.word ushr 5) and 31L).toInt()
            if (destinationBase == 0) {
                need(index == 0, "TASK_CRED_TRACE_RESERVE_RESULT_SOURCE")
                view.noClobber(rows, 0, reserved, destination.at, "TASK_CRED_TRACE_RESERVE_RESULT_FORWARD")
            } else {
                need(destinationBase == record, "TASK_CRED_TRACE_RECORD_BASE"); preserved(view, rows, record, recordAt, destination.at)
            }
            val destinationOffset = ((destination.word ushr 10) and 4095L).toInt()
            need(sourceOffset == commOffset && destinationOffset == declared.getValue(logical + "_comm").recordOffset &&
                traceConstant(view, interval, 2, callAt) == commBytes, "TASK_CRED_TRACE_COMM_COPY_IDENTITY")
            preserved(view, rows, task, savedAt, sourceAt)
            view.noClobber(rows, 1, sourceAt, callAt, "TASK_CRED_TRACE_COMM_SOURCE_FORWARD")
            view.noClobber(rows, 0, destination.at, callAt, "TASK_CRED_TRACE_COMM_DESTINATION_FORWARD")
            val (loaded, value, offset) = load(view, rows, task, 4)
            val stored = view.one(rows, "TASK_CRED_TRACE_PID_RECORD_WRITE") {
                it == (0xb9000000L or ((declared.getValue(logical + "_pid").recordOffset / 4).toLong() shl 10) or
                    (record.toLong() shl 5) or value.toLong()) }
            need(loaded > callAt && loaded < stored.at, "TASK_CRED_TRACE_PID_COPY_ORDER")
            preserved(view, rows, task, savedAt, loaded); preserved(view, rows, record, recordAt, stored.at)
            view.noClobber(rows, value, loaded, stored.at, "TASK_CRED_TRACE_PID_COPY_VALUE"); offsets += offset; previous = callAt
        }
        need(offsets[0] == offsets[1], "TASK_CRED_TRACE_PID_PARENT_CHILD_FIELD")
        return offsets.first() to buildJsonObject {
            data.forEach { (name, value) -> put(name, value) }; put("schema", "maplesu-image-registered-trace-fields/1")
            put("fields", JsonArray(fields.map { it.json() })); put("recordBytes", length)
            put("stringReads", buildJsonArray { strings.forEach { (at, text) -> add(buildJsonObject { put("fileOffset", at); put("ascii", text) }) } })
        }
    }

    fun selected(kernel: ByteArray, symbols: UltraKernelSymbols, name: String): JsonObject {
        need(name in supported, "RUNTIME_FIELD_UNSUPPORTED:$name"); val view = Image(kernel, symbols)
        val ownerName = name.substringBefore('.')
        var decisiveData: JsonObject? = null
        val (offset, bytes, encoding) = when (name) {
            "task_struct.comm" -> comm(view).let { (offset, width) ->
                Triple(offset, width, "task-comm-locked-bounded-char-copy-and-terminator") }
            "task_struct.pid" -> pid(view).let { (offset, data) ->
                decisiveData = data; Triple(offset, 4, "task-pid-signed32-registered-sched-fork-parent-child-copy") }
            "cred.securebits" -> Triple(securebits(view), 4, "credential-securebits32-prctl-get-securebits")
            "cred.cap_bset" -> capBset(view).let { (offset, width) ->
                Triple(offset, width, "credential-bounding-capability-words-prctl-bit-query") }
            "cred.cap_ambient" -> Triple(capAmbient(view), 8, "credential-ambient-capability64-prctl-clear-all")
            "cred.user_ns" -> Triple(userNs(view), 8, "credential-user-namespace-pointer64-capable-namespace-argument")
            "cred.group_info", "group_info.usage" -> groups(view).let { (offset, _) ->
                if (ownerName == "cred") Triple(offset, 8, "credential-group-info-pointer64-retain-release-publication")
                else Triple(0, 4, "group-info-atomic-reference32-allocation-initialized") }
            "cred.suid", "cred.sgid" -> Triple(savedId(view, name.endsWith(".sgid")), 4, "credential-saved-id32-getres-third-output")
            "mm_struct.mmap_lock" -> mmapLock(view).let { (at, span) -> Triple(at, span, "rwsem-initialized-and-acquired-released-machine-span") }
            "task_struct.thread_info", "thread_info.flags", "thread_info.preempt_count" -> threadInfo(view).let { (flags, preempt, prefix) ->
                if (ownerName == "task_struct") Triple(0, prefix, "inline-current-task-four-word-machine-prefix")
                else if (name.endsWith(".flags")) Triple(flags, 8, "thread-flags64-signal-set-clear-entry-return")
                else Triple(preempt, 8, "combined-preempt64-low-count32-high-resched32") }
            "task_struct.rcu" -> Triple(taskRcu(view), 16, "rcu-next64-callback64-delayed-task-release")
            "task_struct.signal", "task_struct.thread_node", "signal_struct.thread_head" -> signalLinks(view).let { (signal, node, head) ->
                if (name == "task_struct.signal") Triple(signal, 8, "signal-cache-pointer64-checked-release")
                else if (name == "task_struct.thread_node") Triple(node, 16, "thread-list-next64-prev64-initialize-insert-unlink")
                else Triple(head, 16, "signal-thread-list-next64-prev64-runtime-sentinel") }
            "task_struct.seccomp", "seccomp.mode", "seccomp.filter" -> seccomp(view).let { (seccomp, filtered, extent) ->
                if (ownerName == "task_struct") Triple(seccomp, extent, "inline-seccomp-mode-and-refcounted-filter-range")
                else if (name.endsWith(".mode")) Triple(0, 4, "prctl-seccomp-mode-signed32") else
                    Triple(filtered, 8, "seccomp-filter-pointer64-retain-release-free") }
            "task_struct.cred", "cred.uid", "cred.gid", "cred.euid", "cred.egid" ->
                uidGetter(view, if (name == "task_struct.cred") "uid" else name.substringAfter('.')).let { (task, member) ->
                    if (ownerName == "task_struct") Triple(task, 8, "current-credential-pointer64-id-syscall") else
                        Triple(member, 4, "credential-id32-syscall-overflow-return") }
            "task_struct.real_cred", "cred.usage", "cred.non_rcu" -> credentialReference(view).let { (task, usage, nonRcu) ->
                if (ownerName == "task_struct") Triple(task, 8, "rcu-cas-retained-real-credential-pointer64")
                else if (name.endsWith(".usage")) Triple(usage, 4, "credential-cas-refcount32-release-zero-check") else
                    Triple(nonRcu, 4, "credential-non-rcu32-clear-on-retain-direct-release-selector") }
            "cred.cap_inheritable", "cred.cap_permitted", "cred.cap_effective" ->
                Triple(capOutput(view, name.substringAfter('.')), 8, "credential-capability64-capget-caller-output")
            "task_struct.mm", "task_struct.alloc_lock" -> taskMm(view).let { (mm, lock) ->
                if (name.endsWith(".mm")) Triple(mm, 8, "locked-retained-mm-pointer64") else
                    Triple(lock, 4, "qspinlock32-acquire-release8") }
            "task_struct.sighand", "sighand_struct.siglock" -> sighand(view).let { (sighand, lock) ->
                if (ownerName == "task_struct") Triple(sighand, 8, "rcu-rechecked-sighand-pointer64") else
                    Triple(lock, 4, "qspinlock32-irqsave-restore") }
            "task_struct.flags" -> Triple(flags(view), 4, "task-flags32-pf-exiting-read-modify-write")
            "task_struct.self_exec_id" -> Triple(execId(view), 8, "exec-generation64-increment-before-handler-flush")
            "task_struct.usage" -> Triple(usage(view), 4, "checked-task-refcount32")
            "task_struct.stack" -> Triple(stack(view), 8, "referenced-task-stack-pointer64-clear-after-free")
            "mm_struct.mm_count" -> Triple(mmCount(view), 4, "atomic-mm-count32-retain-release-mmdrop")
            "cred.fsuid" -> Triple(fsId(view, false), 4, "setfsuid-old-value-and-new-credential-write32")
            "cred.fsgid" -> Triple(fsId(view, true), 4, "setfsgid-old-value-and-new-credential-write32")
            "cred.user" -> Triple(credUser(view), 8, "credential-refcounted-user-pointer64-free-uid")
            "cred.security" -> Triple(credSecurity(view), 8, "credential-lsm-blob-pointer64-prepare-free-clear")
            "nsproxy.count" -> Triple(nsCount(view), 4, "atomic-nsproxy-count32-retain-release-free")
            else -> error("LEGACY_IMAGE_LAYOUT:RUNTIME_FIELD_UNSUPPORTED:$name")
        }
        val size = owner(view, ownerName)
        need(offset >= 0 && bytes > 0 && offset.toLong() + bytes <= size, "TASK_CRED_FIELD_EXTENT:$name")
        return buildJsonObject {
            put("schema", "maplesu-image-runtime-field/1"); put("origin", "input-image-machine-code")
            put("kernelSha256", UltraKernelSpec.sha256(kernel)); put("name", name); put("offset", offset); put("bytes", bytes)
            put("ownerExtent", buildJsonObject {
                put("bytes", size); put("kind", if (ownerName == "thread_info") "current-task-machine-access-prefix" else
                    if (ownerName == "seccomp") "task-embedded-access-range" else
                    if (ownerName == "group_info") "variable-allocation-prefix" else "slab-cache-object")
                put("completeCType", false) })
            put("semanticEncoding", encoding); put("nominalTypeQualified", false)
            put("decisiveInstructions", buildJsonArray { for ((at, word) in view.used) add(buildJsonObject {
                put("offset", at); put("word", word) }) })
            decisiveData?.let { put("decisiveData", it) }
        }
    }

    val supportedAddresses = setOf("task_struct.thread_info", "mm_struct.mmap_lock")
    fun selectedAddress(kernel: ByteArray, symbols: UltraKernelSymbols, name: String): JsonObject {
        need(name in supportedAddresses, "RUNTIME_ADDRESS_UNSUPPORTED:$name")
        val field = selected(kernel, symbols, name)
        return buildJsonObject {
            put("schema", "maplesu-image-runtime-address/1"); put("origin", field.getValue("origin"))
            put("kernelSha256", field.getValue("kernelSha256")); put("name", name); put("offset", field.getValue("offset"))
            put("ownerExtent", field.getValue("ownerExtent")); put("semanticEncoding", field.getValue("semanticEncoding"))
            put("nominalTypeQualified", false); put("projectionOnly", true)
            put("observedAccessSpanBytes", field.getValue("bytes")); put("decisiveInstructions", field.getValue("decisiveInstructions"))
        }
    }
}
