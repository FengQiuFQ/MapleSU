package dev.maplesu.manager.runtime

import android.content.Context
import android.system.Os
import android.system.OsConstants
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Best-effort fsync-backed evidence for the reboot investigation.
 *
 * Every filesystem call is defensive: Android framework classes are stubs in host
 * JVM tests and some filesystems reject directory fsync, and diagnostics must
 * never change the behavior of the path being observed.
 */
object DurableLog {
    const val BOOT_JOURNAL = "jailbreak/boot-journal.jsonl"

    fun bootId(): String? = runCatching {
        File("/proc/sys/kernel/random/boot_id").readText().trim().takeIf { it.isNotEmpty() }
    }.getOrNull()

    fun uptimeSeconds(): Long? = runCatching {
        File("/proc/uptime").readText().trim().substringBefore(' ').toDouble().toLong()
    }.getOrNull()

    fun elapsedRealtime(): Long = runCatching { android.os.SystemClock.elapsedRealtime() }.getOrDefault(0L)

    fun pid(): Int = runCatching { android.os.Process.myPid() }.getOrDefault(-1)

    /** Append one line and force it to storage before returning. */
    fun append(file: File, text: String) {
        runCatching {
            file.parentFile?.mkdirs()
            val existed = file.exists()
            FileOutputStream(file, true).use { stream ->
                stream.write(text.toByteArray(Charsets.UTF_8))
                stream.flush()
                runCatching { stream.fd.sync() }
            }
            if (!existed) syncDirectory(file.parentFile)
        }
    }

    /** Stage, fsync, atomically replace and fsync the parent directory. */
    fun write(file: File, text: String) {
        runCatching {
            file.parentFile?.mkdirs()
            val staging = File(file.parentFile, file.name + ".new")
            FileOutputStream(staging).use { stream ->
                stream.write(text.toByteArray(Charsets.UTF_8))
                stream.flush()
                runCatching { stream.fd.sync() }
            }
            try {
                Files.move(staging.toPath(), file.toPath(),
                    StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(staging.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
            syncDirectory(file.parentFile)
        }
    }

    /** Copy through a synced staging file so a torn destination is never observed. */
    fun copy(source: File, destination: File) {
        runCatching {
            destination.parentFile?.mkdirs()
            val staging = File(destination.parentFile, destination.name + ".new")
            source.inputStream().use { input ->
                FileOutputStream(staging).use { output ->
                    input.copyTo(output)
                    output.flush()
                    runCatching { output.fd.sync() }
                }
            }
            try {
                Files.move(staging.toPath(), destination.toPath(),
                    StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(staging.toPath(), destination.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
            syncDirectory(destination.parentFile)
        }
    }

    fun syncDirectory(directory: File?) {
        if (directory == null) return
        runCatching {
            val fd = Os.open(directory.absolutePath, OsConstants.O_RDONLY, 0)
            try {
                Os.fsync(fd)
            } finally {
                runCatching { Os.close(fd) }
            }
        }
    }

    /** Global boot journal shared by every process/boot; never cleared by an attempt. */
    fun journal(context: Context, step: String, message: String, attemptId: String? = null) {
        runCatching {
            val app = context.applicationContext ?: context
            val file = File(app.filesDir, BOOT_JOURNAL)
            val record = JSONObject().apply {
                put("updatedAtMillis", System.currentTimeMillis())
                put("bootId", bootId() ?: JSONObject.NULL)
                put("uptimeSec", uptimeSeconds() ?: JSONObject.NULL)
                put("elapsedRealtime", elapsedRealtime())
                put("pid", pid())
                put("step", step)
                put("message", message.take(1000))
                if (attemptId != null) put("attemptId", attemptId)
            }
            append(file, record.toString() + "\n")
        }
    }
}
