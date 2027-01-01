package dev.maplesu.manager.runtime

import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** A real Process adapter for libsu Shell.Builder.build(process), with independent stdio. */
internal class RootManagementProcess private constructor(
    private val task: IRootTask,
    @Suppress("unused") private val owner: IBinder,
    private val onClose: () -> Unit,
    private val directStreams: Boolean = false,
) : Process(), Closeable {
    private val closed = AtomicBoolean(false)
    private val stdin: OutputStream
    private val stdout: InputStream
    private val stderr: InputStream
    @Volatile private var status: Int? = null

    init {
        if (directStreams) {
            stdin = BinderStdinOutputStream(task)
            stdout = BinderTaskInputStream(task, 1)
            stderr = BinderTaskInputStream(task, 2)
        } else {
            val opened = ArrayList<ParcelFileDescriptor>(3)
            try {
                val input = checkNotNull(task.openStdin()) { "MANAGEMENT_STDIN_FD_UNAVAILABLE" }.also { opened.add(it) }
                val output = checkNotNull(task.openStdout()) { "MANAGEMENT_STDOUT_FD_UNAVAILABLE" }.also { opened.add(it) }
                val error = checkNotNull(task.openStderr()) { "MANAGEMENT_STDERR_FD_UNAVAILABLE" }.also { opened.add(it) }
                stdin = ParcelFileDescriptor.AutoCloseOutputStream(input)
                stdout = ParcelFileDescriptor.AutoCloseInputStream(output)
                stderr = ParcelFileDescriptor.AutoCloseInputStream(error)
            } catch (error: Exception) {
                runCatching { task.close() }
                opened.forEach { runCatching { it.close() } }
                throw error
            }
        }
    }

    override fun getOutputStream(): OutputStream = stdin
    override fun getInputStream(): InputStream = stdout
    override fun getErrorStream(): InputStream = stderr

    override fun waitFor(): Int {
        while (true) {
            if (Thread.interrupted()) throw InterruptedException()
            status?.let { return it }
            poll(1000)?.let { return it }
        }
    }

    override fun waitFor(timeout: Long, unit: TimeUnit): Boolean {
        if (Thread.interrupted()) throw InterruptedException()
        if (status != null || poll(0) != null) return true
        val nanos = unit.toNanos(timeout)
        if (nanos <= 0) return false
        val started = System.nanoTime()
        while (true) {
            if (Thread.interrupted()) throw InterruptedException()
            val remaining = nanos - (System.nanoTime() - started)
            if (remaining <= 0) return status != null
            val millis = TimeUnit.NANOSECONDS.toMillis(remaining).coerceIn(1, 1000).toInt()
            if (poll(millis) != null) return true
        }
    }

    override fun exitValue(): Int = status ?: poll(0) ?: throw IllegalThreadStateException("MANAGEMENT_TASK_RUNNING")
    override fun isAlive(): Boolean = status == null && poll(0) == null
    override fun destroy() { close() }
    override fun destroyForcibly(): Process {
        if (!closed.get()) runCatching { task.cancel() }
        close()
        return this
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        try {
            listOf(stdin, stdout, stderr).forEach { runCatching { it.close() } }
            runCatching { poll(0) }
            runCatching { task.close() }
        } finally {
            onClose()
        }
    }

    private fun poll(timeoutMillis: Int): Int? {
        status?.let { return it }
        if (directStreams) {
            val polled = task.pollExit(timeoutMillis)
            return if (polled < 0L) null else polled.toInt().also { status = it }
        }
        val result = checkNotNull(task.awaitExit(timeoutMillis)) { "MANAGEMENT_WAIT_TRANSACTION_FAILED" }
        return if (result.getBoolean("finished")) result.getInt("exitCode").also { status = it } else null
    }

    private class BinderStdinOutputStream(private val task: IRootTask) : OutputStream() {
        private val buffer = ByteArray(16_384)
        private var count = 0
        private var streamClosed = false

        @Synchronized
        override fun write(oneByte: Int) {
            ensureOpen()
            buffer[count++] = oneByte.toByte()
            if (count == buffer.size) flushLocked()
        }

        @Synchronized
        override fun write(source: ByteArray, offset: Int, length: Int) {
            if (offset < 0 || length < 0 || offset > source.size - length) throw IndexOutOfBoundsException()
            ensureOpen()
            if (length == 0) return
            var pos = offset
            var remaining = length
            while (remaining > 0) {
                if (count == 0 && remaining >= buffer.size) {
                    val chunk = minOf(remaining, 32_768)
                    sendChunk(source.copyOfRange(pos, pos + chunk))
                    pos += chunk
                    remaining -= chunk
                } else {
                    val space = minOf(remaining, buffer.size - count)
                    System.arraycopy(source, pos, buffer, count, space)
                    count += space
                    pos += space
                    remaining -= space
                    if (count == buffer.size) flushLocked()
                }
            }
        }

        @Synchronized
        override fun flush() {
            ensureOpen()
            flushLocked()
        }

        @Synchronized
        override fun close() {
            if (streamClosed) return
            var flushFailure: java.io.IOException? = null
            try {
                flushLocked()
            } catch (error: java.io.IOException) {
                flushFailure = error
            } finally {
                streamClosed = true
                runCatching { task.closeStdin() }
            }
            if (flushFailure != null) throw flushFailure
        }

        private fun ensureOpen() {
            if (streamClosed) throw java.io.IOException("MANAGEMENT_STDIN_CLOSED")
        }

        private fun flushLocked() {
            if (count == 0) return
            val payload = buffer.copyOf(count)
            count = 0
            sendChunk(payload)
        }

        private fun sendChunk(payload: ByteArray) {
            try {
                task.writeStdin(payload)
            } catch (error: Exception) {
                throw java.io.IOException("MANAGEMENT_STDIN_WRITE_FAILED", error)
            }
        }
    }

    private class BinderTaskInputStream(
        private val task: IRootTask,
        private val stream: Int,
    ) : InputStream() {
        private var buffer = ByteArray(0)
        private var offset = 0
        private var eof = false
        @Volatile private var streamClosed = false

        @Synchronized
        override fun read(): Int {
            val single = ByteArray(1)
            val n = read(single, 0, 1)
            return if (n < 0) -1 else single[0].toInt() and 0xff
        }

        @Synchronized
        override fun read(destination: ByteArray, destOffset: Int, length: Int): Int {
            if (destOffset < 0 || length < 0 || destOffset > destination.size - length) throw IndexOutOfBoundsException()
            if (streamClosed) throw java.io.IOException("MANAGEMENT_STREAM_CLOSED")
            if (length == 0) return 0
            while (offset >= buffer.size) {
                if (streamClosed) throw java.io.IOException("MANAGEMENT_STREAM_CLOSED")
                if (eof) return -1
                if (Thread.interrupted()) throw java.io.InterruptedIOException()
                val frame = try {
                    task.readStream(stream, minOf(length.coerceAtLeast(8_192), 32_768))
                } catch (error: Exception) {
                    if (streamClosed) return -1
                    throw java.io.IOException("MANAGEMENT_STREAM_READ_FAILED", error)
                } ?: throw java.io.IOException("MANAGEMENT_BINDER_STREAM_TRANSACTION_FAILED")
                when {
                    frame.isEmpty() -> {
                        eof = true
                        return -1
                    }
                    frame[0] == 0.toByte() -> continue
                    frame[0] == 1.toByte() && frame.size > 1 -> {
                        buffer = frame
                        offset = 1
                    }
                    else -> throw java.io.IOException("MANAGEMENT_STREAM_FRAME_INVALID")
                }
            }
            val copied = minOf(length, buffer.size - offset)
            System.arraycopy(buffer, offset, destination, destOffset, copied)
            offset += copied
            return copied
        }

        @Synchronized
        override fun available(): Int {
            if (streamClosed || eof) return 0
            val buffered = buffer.size - offset
            if (buffered > 0) return buffered
            return runCatching { task.availableStream(stream).coerceAtLeast(0) }.getOrDefault(0)
        }

        override fun close() {
            streamClosed = true
        }
    }

    companion object {
        fun start(service: IRootManagementService, argv: List<String>, globalMnt: Boolean = false): RootManagementProcess {
            return start({ owner -> checkNotNull(service.start(argv.toTypedArray(), owner, globalMnt)) { "MANAGEMENT_TASK_START_FAILED" } })
        }

        fun start(launch: (IBinder) -> IRootTask, onClose: () -> Unit = {}): RootManagementProcess {
            val owner = Binder()
            return RootManagementProcess(launch(owner), owner, onClose, directStreams = false)
        }

        fun startBuffered(launch: (IBinder) -> IRootTask, onClose: () -> Unit = {}): RootManagementProcess {
            val owner = Binder()
            return RootManagementProcess(launch(owner), owner, onClose, directStreams = true)
        }
    }
}
