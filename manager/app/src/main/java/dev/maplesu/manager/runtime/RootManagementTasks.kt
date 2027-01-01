package dev.maplesu.manager.runtime

import android.content.Context
import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.Os
import android.system.OsConstants
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/** Root-owned management tasks, separate from the ordinary application authorization surface. */
internal class RootManagementTasks(
    private val context: Context,
    private val verifier: ManagerCallerVerifier,
) : Closeable {
    private val tasks = HashSet<Task>()
    private val handles = HashSet<Task>()
    private var closed = false
    private val workers = Executors.newCachedThreadPool { runnable ->
        Thread(runnable, "maplesu-management-task").apply { isDaemon = true }
    }

    fun start(argv: Array<out String>?, owner: IBinder?, globalMnt: Boolean): IRootTask =
        startInternal(argv, owner, globalMnt, null, directStreams = false)

    fun startModule(argv: Array<out String>?, owner: IBinder?, environment: Array<out String>?): IRootTask =
        startInternal(argv, owner, false, requireNotNull(environment) { "MODULE_ENVIRONMENT_REQUIRED" }.toList(),
            directStreams = false)

    fun startBuffered(argv: Array<out String>?, owner: IBinder?, globalMnt: Boolean): IRootTask =
        startInternal(argv, owner, globalMnt, null, directStreams = true)

    fun startModuleBuffered(argv: Array<out String>?, owner: IBinder?, environment: Array<out String>?): IRootTask =
        startInternal(argv, owner, false, requireNotNull(environment) { "MODULE_ENVIRONMENT_REQUIRED" }.toList(),
            directStreams = true)

    private fun startInternal(argv: Array<out String>?, owner: IBinder?, globalMnt: Boolean,
        moduleEnvironment: List<String>?, directStreams: Boolean): IRootTask {
        val uid = Binder.getCallingUid()
        return verifier.withCallingManager {
            check(Process.myUid() == 0) { "MANAGEMENT_ROOT_REQUIRED" }
            val arguments = requireNotNull(argv) { "MANAGEMENT_ARGUMENTS_REQUIRED" }.toList()
            val task = Task(uid, requireNotNull(owner) { "MANAGEMENT_OWNER_REQUIRED" }, arguments, globalMnt,
                moduleEnvironment, directStreams)
            synchronized(tasks) {
                check(!closed) { "MANAGEMENT_CLOSED" }
                check(tasks.size < 32) { "MANAGEMENT_TASK_LIMIT" }
                tasks.add(task)
                handles.add(task)
            }
            try { task.start(); task }
            catch (error: Exception) { task.release(forceCancel = true); throw error }
        }
    }

    override fun close() {
        val active = synchronized(tasks) { closed = true; handles.toList() }
        active.forEach { it.release(forceCancel = true) }
        workers.shutdownNow()
    }

    private class DirectStreamBuffer(capacity: Int = 65_536) {
        private val ring = ByteArray(capacity)
        private var head = 0
        private var size = 0
        private var eof = false
        private var closed = false
        private var failure: java.io.IOException? = null
        private val lock = Object()

        fun writeAll(source: ByteArray, length: Int): Boolean = synchronized(lock) {
            var offset = 0
            while (offset < length) {
                while (!closed && size == ring.size) {
                    try { lock.wait() }
                    catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        return false
                    }
                }
                if (closed) return false
                val space = minOf(length - offset, ring.size - size)
                val tail = (head + size) % ring.size
                val first = minOf(space, ring.size - tail)
                System.arraycopy(source, offset, ring, tail, first)
                if (space > first) {
                    System.arraycopy(source, offset + first, ring, 0, space - first)
                }
                size += space
                offset += space
                lock.notifyAll()
            }
            true
        }

        fun finish(error: java.io.IOException? = null) = synchronized(lock) {
            if (error != null && !closed && failure == null) failure = error
            eof = true
            lock.notifyAll()
        }

        fun close() = synchronized(lock) {
            closed = true
            eof = true
            lock.notifyAll()
        }

        fun available(): Int = synchronized(lock) { if (closed) 0 else size }

        fun readBounded(maxBytes: Int, waitMillis: Long = 200L): ByteArray = synchronized(lock) {
            if (size == 0 && !eof && failure == null && !closed && waitMillis > 0L) {
                try { lock.wait(waitMillis) }
                catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw IllegalStateException("MANAGEMENT_STREAM_INTERRUPTED")
                }
            }
            if (size > 0 && !closed) {
                val count = minOf(size, maxBytes)
                val frame = ByteArray(1 + count)
                frame[0] = 1
                val first = minOf(count, ring.size - head)
                System.arraycopy(ring, head, frame, 1, first)
                if (count > first) {
                    System.arraycopy(ring, 0, frame, 1 + first, count - first)
                }
                head = (head + count) % ring.size
                size -= count
                lock.notifyAll()
                return frame
            }
            failure?.takeIf { !closed }?.let { throw IllegalStateException("MANAGEMENT_STREAM_READ_FAILED", it) }
            if (eof || closed) return ByteArray(0)
            return byteArrayOf(0)
        }
    }

    private inner class Task(
        private val uid: Int,
        private val owner: IBinder,
        private val argv: List<String>,
        private val globalMnt: Boolean,
        private val moduleEnvironment: List<String>?,
        private val directStreams: Boolean,
    ) : IRootTask.Stub(), IBinder.DeathRecipient {
        private val released = AtomicBoolean(false)
        private val cancelRequested = AtomicBoolean(false)
        private val stdinLock = Any()
        private val stdoutBuffer = if (directStreams) DirectStreamBuffer() else null
        private val stderrBuffer = if (directStreams) DirectStreamBuffer() else null
        private val exited = CompletableFuture<Int>()
        private val endpoints = arrayOfNulls<ParcelFileDescriptor>(3)
        private val resources = ArrayList<ParcelFileDescriptor>()
        private val serverPipes = ArrayList<ParcelFileDescriptor>()
        @Volatile private var running: MapleSuSupervisedProcess? = null
        private var linked = false
        private var processEnded = false
        private var pumpsRemaining = if (directStreams) 2 else 3

        @Synchronized fun start() {
            check(!released.get()) { "MANAGEMENT_OWNER_DIED" }
            owner.linkToDeath(this, 0)
            linked = true
            val stdinPipe = if (directStreams) null else ParcelFileDescriptor.createPipe().also { resources.addAll(it) }
            val stdoutPipe = if (directStreams) null else ParcelFileDescriptor.createPipe().also { resources.addAll(it) }
            val stderrPipe = if (directStreams) null else ParcelFileDescriptor.createPipe().also { resources.addAll(it) }
            if (!directStreams) {
                serverPipes.addAll(listOf(stdinPipe!![0], stdoutPipe!![1], stderrPipe!![1]))
                endpoints[0] = stdinPipe[1]
                endpoints[1] = stdoutPipe[0]
                endpoints[2] = stderrPipe[0]
            }
            val process = if (moduleEnvironment == null) MapleSuSupervisedProcess.startRoot(context, argv, globalMnt)
                else MapleSuSupervisedProcess.startRootModule(context, argv, moduleEnvironment)
            running = process
            if (directStreams) {
                pumpDirect(process.process.inputStream, requireNotNull(stdoutBuffer))
                pumpDirect(process.process.errorStream, requireNotNull(stderrBuffer))
            } else {
                pump(ParcelFileDescriptor.AutoCloseInputStream(stdinPipe!![0]), process.process.outputStream)
                pump(process.process.inputStream, ParcelFileDescriptor.AutoCloseOutputStream(stdoutPipe!![1]))
                pump(process.process.errorStream, ParcelFileDescriptor.AutoCloseOutputStream(stderrPipe!![1]))
            }
            workers.execute {
                var code: Int? = null
                var failure: Exception? = null
                try { code = process.process.waitFor() }
                catch (error: Exception) {
                    process.cancel()
                    failure = error
                    if (error is InterruptedException) Thread.currentThread().interrupt()
                } finally {
                    process.closeControl()
                    synchronized(this) {
                        processEnded = true
                        // No command remains to consume input. Wake only the stdin
                        // pump; output pipes must still drain buffered command data.
                        stdinPipe?.let { runCatching { it[0].close() } }
                        synchronized(tasks) { tasks.remove(this) }
                        finishDrained()
                    }
                    if (failure == null) exited.complete(checkNotNull(code))
                    else exited.completeExceptionally(failure)
                }
            }
        }

        override fun openStdin(): ParcelFileDescriptor = claim(0)
        override fun openStdout(): ParcelFileDescriptor = claim(1)
        override fun openStderr(): ParcelFileDescriptor = claim(2)

        override fun writeStdin(data: ByteArray?) {
            enforceOwner()
            check(directStreams) { "MANAGEMENT_DIRECT_STREAM_REQUIRED" }
            val payload = requireNotNull(data) { "MANAGEMENT_STDIN_DATA_REQUIRED" }
            check(!released.get()) { "MANAGEMENT_TASK_CLOSED" }
            if (payload.isEmpty()) return
            val target = checkNotNull(running) { "MANAGEMENT_TASK_NOT_STARTED" }.process.outputStream
            synchronized(stdinLock) {
                target.write(payload)
                target.flush()
            }
        }

        override fun closeStdin() {
            enforceOwner()
            check(directStreams) { "MANAGEMENT_DIRECT_STREAM_REQUIRED" }
            val target = running?.process?.outputStream ?: return
            synchronized(stdinLock) {
                runCatching { target.close() }
            }
        }

        override fun readStream(stream: Int, maxBytes: Int): ByteArray {
            enforceOwner()
            check(directStreams) { "MANAGEMENT_DIRECT_STREAM_REQUIRED" }
            require(stream == 1 || stream == 2) { "MANAGEMENT_STREAM_INVALID" }
            val limit = maxBytes.coerceIn(1, 32_768)
            val buffer = if (stream == 1) stdoutBuffer else stderrBuffer
            return requireNotNull(buffer).readBounded(limit, 200L)
        }

        override fun availableStream(stream: Int): Int {
            enforceOwner()
            check(directStreams) { "MANAGEMENT_DIRECT_STREAM_REQUIRED" }
            require(stream == 1 || stream == 2) { "MANAGEMENT_STREAM_INVALID" }
            val buffer = if (stream == 1) stdoutBuffer else stderrBuffer
            return buffer?.available() ?: 0
        }

        override fun pollExit(timeoutMillis: Int): Long {
            enforceOwner()
            require(timeoutMillis in 0..30_000) { "MANAGEMENT_WAIT_INVALID" }
            return try {
                exited.get(timeoutMillis.toLong(), TimeUnit.MILLISECONDS).toLong() and 0xffffffffL
            } catch (_: TimeoutException) {
                -1L
            } catch (error: Exception) {
                if (error is InterruptedException) Thread.currentThread().interrupt()
                throw IllegalStateException("MANAGEMENT_WAIT_FAILED", error)
            }
        }

        private fun claim(index: Int): ParcelFileDescriptor {
            enforceOwner()
            synchronized(this) {
                check(!directStreams) { "MANAGEMENT_FD_STREAM_DISABLED" }
                check(!released.get()) { "MANAGEMENT_TASK_CLOSED" }
                val endpoint = checkNotNull(endpoints[index]) { "MANAGEMENT_STREAM_CLAIMED" }
                // Return an independent descriptor: cleanup may run before AIDL
                // serializes its result, so it must not close the returned object.
                val claimed = ParcelFileDescriptor.dup(endpoint.fileDescriptor)
                endpoints[index] = null
                endpoint.close()
                finishDrained()
                return claimed
            }
        }

        override fun awaitExit(timeoutMillis: Int): Bundle {
            val polled = pollExit(timeoutMillis)
            return if (polled < 0L) {
                Bundle().apply { putBoolean("finished", false) }
            } else {
                Bundle().apply {
                    putInt("exitCode", polled.toInt())
                    putBoolean("finished", true)
                    putBoolean("cancelRequested", cancelRequested.get())
                }
            }
        }

        override fun cancel() {
            enforceOwner()
            if (cancelRequested.compareAndSet(false, true)) running?.cancel()
        }

        override fun close() { enforceOwner(); release(forceCancel = cancelRequested.get()) }
        override fun binderDied() { release(forceCancel = true) }

        @Synchronized fun release(forceCancel: Boolean = false) {
            if (!released.compareAndSet(false, true)) return
            stdoutBuffer?.close()
            stderrBuffer?.close()
            serverPipes.forEach { descriptor -> runCatching { descriptor.close() } }
            running?.let { process ->
                runCatching { process.process.outputStream.close() }
                if (forceCancel || cancelRequested.get()) process.cancel()
                else process.finishSession()
                runCatching { process.process.inputStream.close() }
                runCatching { process.process.errorStream.close() }
            }
            resources.forEach { runCatching { it.close() } }
            if (linked) runCatching { owner.unlinkToDeath(this, 0) }
            synchronized(tasks) { tasks.remove(this); handles.remove(this) }
        }

        private fun enforceOwner() {
            if (Binder.getCallingUid() != uid) throw SecurityException("MANAGEMENT_OWNER_MISMATCH")
            verifier.withCallingManager { }
        }

        private fun pumpDirect(input: InputStream, target: DirectStreamBuffer) {
            workers.execute {
                val chunk = ByteArray(8_192)
                var readFailure: java.io.IOException? = null
                try {
                    input.use { source ->
                        while (!released.get()) {
                            val count = source.read(chunk)
                            if (count < 0) break
                            if (count > 0 && !target.writeAll(chunk, count)) break
                        }
                    }
                } catch (error: java.io.IOException) {
                    if (!released.get() && !processEnded) readFailure = error
                } finally {
                    target.finish(readFailure)
                    synchronized(this) { pumpsRemaining--; finishDrained() }
                }
            }
        }

        private fun pump(input: InputStream, output: OutputStream) {
            workers.execute {
                try { input.use { source -> output.use { destination -> source.copyTo(destination) } } }
                catch (_: Exception) { if (!released.get() && !exited.isDone) running?.cancel() }
                finally {
                    synchronized(this) { pumpsRemaining--; finishDrained() }
                }
            }
        }

        @Synchronized private fun finishDrained() {
            if (released.get() || !processEnded || pumpsRemaining != 0 || endpoints.any { it != null }) return
            // All bytes have reached the client's socket buffers. Close our
            // originals without shutdown(), which would discard unread output.
            resources.forEach { runCatching { it.close() } }
            if (linked) {
                runCatching { owner.unlinkToDeath(this, 0) }
                linked = false
            }
            synchronized(tasks) { handles.remove(this) }
        }
    }
}
