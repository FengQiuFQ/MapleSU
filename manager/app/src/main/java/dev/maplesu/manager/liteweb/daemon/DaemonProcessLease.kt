package dev.maplesu.manager.liteweb.daemon

import java.io.Closeable
import java.io.File
import java.io.RandomAccessFile
import java.nio.channels.FileLock
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions

/** The daemon owns its lock and publishes its PID only after its HTTP listener has started. */
internal class DaemonProcessLease private constructor(
    private val directory: File,
    private val pid: String,
    private val file: RandomAccessFile,
    private val lock: FileLock,
) : Closeable {
    private var publishedStart: String? = null

    @Synchronized
    fun publish() {
        val temporary = File(directory, "liteweb.pid.$pid.tmp")
        try {
            temporary.writeText("$pid\n")
            try {
                Files.setPosixFilePermissions(temporary.toPath(), PosixFilePermissions.fromString("rw-------"))
            } catch (_: UnsupportedOperationException) {
                // Windows host fixtures have no POSIX permissions; Android does.
            }
            Files.move(temporary.toPath(), File(directory, "liteweb.pid").toPath(),
                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            publishedStart = processStart(pid)
            publishedOwner = this
        } finally {
            temporary.delete()
        }
    }

    @Synchronized
    override fun close() {
        try {
            clearOwnPublishedPid()
        } finally {
            if (publishedOwner === this) publishedOwner = null
            try { lock.release() } finally { file.close() }
        }
    }

    /** All PID publishers own this same lease; cleanup finishes before ownership is released. */
    @Synchronized
    private fun clearOwnPublishedPid() {
        val start = publishedStart ?: return
        if (!lock.isValid || publishedOwner !== this || DaemonSelfStop.selfPid()?.toString() != pid) return
        runCatching {
            if (processStart(pid) != start) return
            val path = File(directory, "liteweb.pid").toPath()
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return
            if (String(Files.readAllBytes(path), Charsets.UTF_8).trim() != pid) return
            Files.delete(path)
            publishedStart = null
        }.onFailure { System.err.println("LITEWEB_PID_CLEANUP_FAILED:${it.javaClass.simpleName}") }
    }

    companion object {
        @Volatile
        private var publishedOwner: DaemonProcessLease? = null

        /** halt bypasses use/finally; keep the lease held until the process actually exits. */
        internal fun capturePublishedPidCleanup(): () -> Unit =
            publishedOwner?.let { owner -> { owner.clearOwnPublishedPid() } } ?: {}

        private fun processStart(pid: String): String? = runCatching {
            File("/proc/$pid/stat").readText().substringAfterLast(") ")
                .trim().split(Regex("\\s+")).getOrNull(19)?.takeIf { it.toLongOrNull() != null }
        }.getOrNull()

        fun acquire(directory: File, pid: String): DaemonProcessLease? {
            require(pid.matches(Regex("[1-9][0-9]*")))
            val file = RandomAccessFile(File(directory, "liteweb.lock"), "rw")
            val lock = try { file.channel.tryLock() } catch (_: OverlappingFileLockException) { null }
                catch (error: Exception) { file.close(); throw error }
            if (lock == null) { file.close(); return null }
            return DaemonProcessLease(directory, pid, file, lock)
        }
    }
}
