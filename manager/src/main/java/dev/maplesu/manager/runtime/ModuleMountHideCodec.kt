package dev.maplesu.manager.runtime

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Wire codec for the kernel-side module-mount hiding list (ABI v1, command 4).
 *
 * <p>**What this is.** The Hook route projects module files over system paths
 * from the initial mount namespace. Every application gets a private copy of
 * that namespace during zygote specialization; the kernel's setresuid hook
 * unmounts the listed view layers from that private copy after the app-UID
 * transition, so an ordinary no-root application's `/proc/self/mountinfo`
 * contains no module projection and no maplesu path, while the initial
 * namespace (root, Manager, system servers) keeps the modules.
 *
 * <p>**What the Manager does with it.** `mount.sh` owns the projection and
 * prints one bounded `MAPLESU_MOUNT_HIDE:<absolute mount point>` line per mount
 * point it created. [parseProjection] validates those lines with the exact
 * bounds and shape the kernel accepts; [replace] encodes the complete
 * replacement sequence RESET -> ADD (batches of [MAX_BATCH]) -> COMMIT. The
 * kernel publishes a list only on COMMIT, so an interrupted publication leaves
 * the previous complete list in force.
 *
 * <p>Pure data (no Android, no I/O): the host tests drive the exact bytes the
 * device path sends.
 */
internal object ModuleMountHideCodec {

    /** `struct msu_boot_sdk_request`: the fixed envelope `maplesu_su.c` carries. */
    const val REQUEST_BYTES = 88

    /** `MSU_BOOT_SDK_MODULE_UMOUNT` in `boot_sdk_abi.h`. */
    const val COMMAND_MODULE_UMOUNT = 4

    /** Envelope and record are versioned separately, exactly like SU compat. */
    const val ABI_VERSION = 1
    const val RECORD_VERSION = 1

    const val ACTION_RESET = 1
    const val ACTION_ADD = 2
    const val ACTION_COMMIT = 3

    /** The kernel's bounds (`MSU_BOOT_SDK_UMOUNT_*`); every one is enforced here. */
    const val MAX_ENTRIES = 64
    const val MAX_BATCH = 8
    const val PATH_BYTES = 256
    const val ENTRY_BYTES = 4 + PATH_BYTES
    const val RECORD_BYTES = 16 + MAX_BATCH * ENTRY_BYTES
    const val RECORD_OFFSET = REQUEST_BYTES

    /** One mount.sh receipt line carrying one absolute mount point. */
    const val OUTPUT_PREFIX = "MAPLESU_MOUNT_HIDE:"

    /** The result of reading a mount.sh run's projection receipt. */
    data class Parsed(val paths: List<String>, val lines: Int) {
        val count: Int get() = paths.size
    }

    /**
     * The kernel's structural path rule: absolute, 5..[PATH_BYTES]-1 bytes,
     * ASCII printable, no empty/`.`/`..` component. The Manager refuses a path
     * the kernel would refuse instead of sending a list that fails half way.
     */
    fun validPath(path: String): Boolean {
        val bytes = path.toByteArray(Charsets.US_ASCII)
        if (bytes.size != path.length) return false        // non-ASCII would change bytes
        if (bytes.size < 5 || bytes.size >= PATH_BYTES) return false
        if (path[0] != '/') return false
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
     * Reads the complete projection receipt from one mount.sh run. A run that
     * printed no line means "nothing mounted" and yields an empty list - the
     * valid state that tears every previous entry down. A line that fails
     * validation, a duplicate, or more than [MAX_ENTRIES] entries refuses the
     * whole receipt (null): a partial list would leave a real mount visible.
     */
    fun parseProjection(lines: List<String>): Parsed? {
        val paths = ArrayList<String>()
        val seen = HashSet<String>()
        var count = 0
        for (line in lines) {
            if (!line.startsWith(OUTPUT_PREFIX)) continue
            count++
            val path = line.removePrefix(OUTPUT_PREFIX)
            if (!validPath(path)) return null
            if (!seen.add(path)) continue
            if (paths.size >= MAX_ENTRIES) return null
            paths += path
        }
        return Parsed(paths, count)
    }

    /** The complete replacement sequence, or null when the list cannot be represented. */
    fun replace(paths: List<String>): List<ByteArray>? {
        for (path in paths) if (!validPath(path)) return null
        if (paths.toSet().size != paths.size) return null
        if (paths.size > MAX_ENTRIES) return null
        val requests = ArrayList<ByteArray>(paths.size / MAX_BATCH + 3)
        requests += request(ACTION_RESET, emptyList())
        var from = 0
        while (from < paths.size) {
            val to = minOf(from + MAX_BATCH, paths.size)
            requests += request(ACTION_ADD, paths.subList(from, to))
            from = to
        }
        requests += request(ACTION_COMMIT, emptyList())
        return requests
    }

    /** One request: the fixed envelope plus one bounded umount record. */
    fun request(action: Int, entries: List<String>): ByteArray {
        require(entries.size <= MAX_BATCH) { "MODULE_UMOUNT_BATCH_TOO_LARGE" }
        val buffer = ByteBuffer.allocate(REQUEST_BYTES + RECORD_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        // struct msu_boot_sdk_request
        buffer.putInt(ABI_VERSION)              // version
        buffer.putInt(COMMAND_MODULE_UMOUNT)    // command
        buffer.putInt(0)                        // status
        buffer.putInt(0)                        // state
        buffer.putLong(0)                       // kernel_base
        buffer.putInt(0)                        // capabilities
        buffer.putInt(0)                        // reserved
        repeat(49) { buffer.put(0) }            // key[49] is never populated here
        repeat(7) { buffer.put(0) }             // padding[7]
        // struct msu_boot_sdk_module_umount
        buffer.putInt(RECORD_VERSION)           // version
        buffer.putInt(action)                   // action
        buffer.putInt(entries.size)             // count
        buffer.putInt(0)                        // reserved
        for (index in 0 until MAX_BATCH) {
            val path = entries.getOrNull(index)?.toByteArray(Charsets.US_ASCII)
            buffer.putInt(path?.size ?: 0)      // length
            if (path != null) buffer.put(path)
            repeat(PATH_BYTES - (path?.size ?: 0)) { buffer.put(0) }
        }
        check(buffer.position() == buffer.capacity()) { "MODULE_UMOUNT_REQUEST_SIZE" }
        return buffer.array()
    }

    /** Reads a request back; the host tests use it to prove the round trip. */
    fun decode(request: ByteArray): Decoded {
        require(request.size == REQUEST_BYTES + RECORD_BYTES) { "MODULE_UMOUNT_REQUEST_SIZE" }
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
        val recordVersion = buffer.int
        val action = buffer.int
        val count = buffer.int
        buffer.int // reserved
        val entries = ArrayList<String>(count)
        for (index in 0 until MAX_BATCH) {
            val length = buffer.int
            val path = ByteArray(PATH_BYTES)
            buffer.get(path)
            if (index < count) entries += String(path, 0, length, Charsets.US_ASCII)
        }
        return Decoded(version, command, recordVersion, action, count, entries)
    }

    data class Decoded(
        val version: Int,
        val command: Int,
        val recordVersion: Int,
        val action: Int,
        val count: Int,
        val entries: List<String>,
    )
}
