package dev.maplesu.manager.runtime

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Wire codec for the kernel-side standard-SU allowlist (ABI v2).
 *
 * <p>**What this is.** The hook route has no mount and no `su` file. The
 * kernel's exec hook redirects a standard `su` exec only for a UID that is in
 * its in-memory allowlist, and to the client image the Manager delivered into
 * that application's own library directory. This object is the complete
 * userspace half of that contract: it validates the `(uid, delivered path)`
 * entries and encodes the bounded request sequence that replaces the kernel
 * list. It is pure data (no Android, no I/O), so the host tests drive the exact
 * bytes the device path sends.
 *
 * <p>**ABI v2.** The delivered path is the application's real
 * `nativeLibraryDir/su`; on a modern Android install that is about 120 bytes
 * (`/data/app/~~<random>==/<package>-<hash>==/lib/arm64/su`), which the v1
 * 96-byte field could not hold. The field is 256 bytes and the record version is
 * 2: a v1 kernel refuses a v2 record and a v2 Manager refuses a v1 kernel (the
 * kernel answers `-EINVAL`, reported as [UNSUPPORTED][HookSuCompat.REASON_UNSUPPORTED]),
 * so a shortened/truncated path can never be accepted as a redirect target.
 *
 * <p>**Why a replacement, not a diff.** A revoke must be effective without a
 * second round trip, and a stale kernel entry is the one failure mode that
 * cannot be allowed to survive a bookkeeping mistake. The Manager therefore
 * publishes the complete desired list: `RESET`, one `ADD` batch per at most
 * [MAX_BATCH] entries, then `COMMIT`. The kernel only publishes a bank on
 * `COMMIT`; a failed or interrupted publication leaves the previous complete
 * list in force, and an empty list is `RESET` + `COMMIT` (no redirect at all).
 *
 * <p>**Bounds.** [MAX_ENTRIES] entries, [PATH_BYTES] bytes per path,
 * [MAX_BATCH] entries per request. Everything is fixed-size: the kernel admits
 * the same bounds and refuses the rest, so a caller cannot make the kernel
 * allocate or loop without a bound.
 */
internal object HookSuCompatCodec {
    /** Fixed sizes of the two C structures this codec mirrors. */
    const val REQUEST_BYTES = 88
    const val MAX_ENTRIES = 32
    const val MAX_BATCH = 8
    const val PATH_BYTES = 256
    const val ENTRY_BYTES = 4 + 4 + PATH_BYTES
    const val COMPAT_BYTES = 16 + MAX_BATCH * ENTRY_BYTES

    /** The boot-SDK request envelope and the SU-compat record are versioned separately. */
    const val ABI_VERSION = 1
    const val SU_VERSION = 2
    const val COMMAND_SU_COMPAT = 3
    const val ACTION_RESET = 1
    const val ACTION_ADD = 2
    const val ACTION_COMMIT = 3

    const val COMPAT_OFFSET = REQUEST_BYTES
    const val ENTRY_OFFSET = REQUEST_BYTES + 16

    /** The kernel accepts only application-range UIDs (its own ABI v2 rule). */
    fun acceptedUid(uid: Int): Boolean = uid in 10000 until 100000

    /** One allowlist entry: the delivered client image of one authorised UID. */
    data class Entry(val uid: Int, val path: String)

    /**
     * The same validation the kernel applies before it stores an entry: absolute
     * path, final component exactly `su`, no control bytes, no ambiguous
     * `//`, `/./` or `/../` spellings. A path that fails here is never sent.
     */
    fun validEntry(entry: Entry): Boolean {
        if (!acceptedUid(entry.uid)) return false
        val path = entry.path
        val bytes = path.toByteArray(Charsets.UTF_8)
        if (bytes.size != path.length) return false // non-ASCII would change lengths
        if (bytes.size < 4 || bytes.size >= PATH_BYTES) return false
        if (path[0] != '/') return false
        if (!path.endsWith("/su")) return false
        for (index in path.indices) {
            val at = path[index]
            if (at < ' ' || at == '\u007f') return false
            if (at != '/' || index + 1 >= path.length) continue
            if (path[index + 1] == '/') return false
            if (path[index + 1] != '.') continue
            if (index + 2 == path.length || path[index + 2] == '/') return false
            if (path[index + 2] == '.' &&
                (index + 3 == path.length || path[index + 3] == '/')
            ) return false
        }
        return true
    }

    /**
     * The complete publication sequence, or null when the list cannot be
     * represented (invalid entry, duplicate UID, too many entries). Null is a
     * refusal: the caller keeps the previous list and reports the reason.
     */
    fun replace(entries: List<Entry>): List<ByteArray>? {
        if (entries.size > MAX_ENTRIES) return null
        val seen = HashSet<Int>(entries.size * 2)
        for (entry in entries) {
            if (!validEntry(entry)) return null
            if (!seen.add(entry.uid)) return null
        }
        val ordered = entries.sortedBy { it.uid }
        val requests = ArrayList<ByteArray>(ordered.size / MAX_BATCH + 3)
        requests += request(ACTION_RESET, emptyList())
        var from = 0
        while (from < ordered.size) {
            val to = minOf(from + MAX_BATCH, ordered.size)
            requests += request(ACTION_ADD, ordered.subList(from, to))
            from = to
        }
        requests += request(ACTION_COMMIT, emptyList())
        return requests
    }

    /** One request: the fixed `msu_boot_sdk_request` plus the su-compat record. */
    fun request(action: Int, entries: List<Entry>): ByteArray {
        require(entries.size <= MAX_BATCH) { "SU_COMPAT_BATCH_TOO_LARGE" }
        val buffer = ByteBuffer.allocate(REQUEST_BYTES + COMPAT_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        // struct msu_boot_sdk_request
        buffer.putInt(ABI_VERSION)          // version
        buffer.putInt(COMMAND_SU_COMPAT)    // command
        buffer.putInt(0)                    // status
        buffer.putInt(0)                    // state
        buffer.putLong(0)                   // kernel_base
        buffer.putInt(0)                    // capabilities
        buffer.putInt(0)                    // reserved
        repeat(49) { buffer.put(0) }        // key[49] is never populated here
        repeat(7) { buffer.put(0) }         // padding[7]
        // struct msu_boot_sdk_su_compat
        buffer.putInt(SU_VERSION)           // version
        buffer.putInt(action)               // action
        buffer.putInt(entries.size)         // count
        buffer.putInt(0)                    // reserved
        val ordered = entries.sortedBy { it.uid }
        for (index in 0 until MAX_BATCH) {
            val entry = ordered.getOrNull(index)
            val path = entry?.path?.toByteArray(Charsets.US_ASCII)
            buffer.putInt(entry?.uid ?: 0)
            buffer.putInt(path?.size ?: 0)
            val room = PATH_BYTES
            if (path != null) buffer.put(path)
            repeat(room - (path?.size ?: 0)) { buffer.put(0) }
        }
        check(buffer.position() == buffer.capacity()) { "SU_COMPAT_REQUEST_SIZE" }
        return buffer.array()
    }

    /** Reads a request back; the host tests use it to prove the round trip. */
    fun decode(request: ByteArray): Decoded {
        require(request.size == REQUEST_BYTES + COMPAT_BYTES) { "SU_COMPAT_REQUEST_SIZE" }
        val buffer = ByteBuffer.wrap(request).order(ByteOrder.LITTLE_ENDIAN)
        val version = buffer.int
        val command = buffer.int
        buffer.int // status
        buffer.int // state
        buffer.long // kernel_base
        buffer.int // capabilities
        buffer.int // reserved
        repeat(49) { buffer.get() }
        repeat(7) { buffer.get() }
        val compatVersion = buffer.int
        val action = buffer.int
        val count = buffer.int
        buffer.int // reserved
        val entries = ArrayList<Entry>(count)
        for (index in 0 until MAX_BATCH) {
            val uid = buffer.int
            val length = buffer.int
            val path = ByteArray(PATH_BYTES)
            buffer.get(path)
            if (index < count) {
                entries += Entry(uid, String(path, 0, length, Charsets.US_ASCII))
            }
        }
        return Decoded(version, command, compatVersion, action, count, entries)
    }

    data class Decoded(
        val version: Int,
        val command: Int,
        val compatVersion: Int,
        val action: Int,
        val count: Int,
        val entries: List<Entry>,
    )
}
