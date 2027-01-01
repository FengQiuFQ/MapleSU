package dev.maplesu.manager.runtime

import android.os.Bundle
import android.os.IBinder
import android.os.ParcelFileDescriptor
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException

class RootManagementProcessBufferedTest {
    private open class FakeRootTask(
        private val stdoutData: ByteArray = ByteArray(0),
        private val stderrData: ByteArray = ByteArray(0),
        private val exitCode: Int = 0,
        private val heartbeatPollsBeforeData: Int = 1,
    ) : IRootTask {
        var openFdCalls = 0
        var cancelCalled = false
        var closeCalled = false
        var stdinClosed = false
        val receivedStdin = ByteArrayOutputStream()
        private var outPos = 0
        private var errPos = 0
        private var heartbeatsRemaining = heartbeatPollsBeforeData

        override fun asBinder(): IBinder? = null

        override fun openStdin(): ParcelFileDescriptor? {
            openFdCalls++
            // Simulates Binder BR_FAILED_REPLY when SELinux blocks BINDER_TYPE_FD from u:r:shell:s0.
            return null
        }

        override fun openStdout(): ParcelFileDescriptor? {
            openFdCalls++
            return null
        }

        override fun openStderr(): ParcelFileDescriptor? {
            openFdCalls++
            return null
        }

        override fun awaitExit(timeoutMillis: Int): Bundle? = null

        override fun pollExit(timeoutMillis: Int): Long = exitCode.toLong() and 0xffffffffL

        override fun cancel() {
            cancelCalled = true
        }

        override fun close() {
            closeCalled = true
        }

        override fun writeStdin(data: ByteArray?) {
            receivedStdin.write(requireNotNull(data))
        }

        override fun closeStdin() {
            stdinClosed = true
        }

        override fun readStream(stream: Int, maxBytes: Int): ByteArray? {
            if (stream == 1 && heartbeatsRemaining > 0) {
                heartbeatsRemaining--
                // Non-blocking 200ms bounded Binder poll frame (tag = 0).
                return byteArrayOf(0)
            }
            val source = if (stream == 1) stdoutData else stderrData
            val pos = if (stream == 1) outPos else errPos
            if (pos >= source.size) return ByteArray(0)
            val take = minOf(maxBytes, source.size - pos)
            val frame = ByteArray(1 + take)
            frame[0] = 1
            System.arraycopy(source, pos, frame, 1, take)
            if (stream == 1) outPos += take else errPos += take
            return frame
        }

        override fun availableStream(stream: Int): Int {
            val source = if (stream == 1) stdoutData else stderrData
            val pos = if (stream == 1) outPos else errPos
            return (source.size - pos).coerceAtLeast(0)
        }
    }

    @Test
    fun startBufferedNeverTransfersBinderFdsHandlesBoundedHeartbeatsAndStreamsPayloadsCleanly() {
        val expectedIn = ByteArray(45_000) { (it % 251).toByte() }
        val expectedOut = "SHELL_TEST\nuid=0(root)\nMAPLESU_OK\n".repeat(400).toByteArray(Charsets.UTF_8)
        val expectedErr = "warn-line\n".repeat(50).toByteArray(Charsets.UTF_8)
        val task = FakeRootTask(stdoutData = expectedOut, stderrData = expectedErr, exitCode = 0, heartbeatPollsBeforeData = 2)
        var unbound = false

        val process = RootManagementProcess.startBuffered({ task }, onClose = { unbound = true })
        assertEquals(0, task.openFdCalls)

        process.outputStream.write(expectedIn)
        process.outputStream.close()
        assertTrue(task.stdinClosed)
        assertArrayEquals(expectedIn, task.receivedStdin.toByteArray())

        assertTrue(process.inputStream.available() > 0)
        val actualOut = process.inputStream.readBytes()
        val actualErr = process.errorStream.readBytes()
        assertArrayEquals(expectedOut, actualOut)
        assertArrayEquals(expectedErr, actualErr)
        assertEquals(0, process.waitFor())

        process.close()
        assertFalse("Normal close must not cancel background daemons", task.cancelCalled)
        assertTrue(task.closeCalled)
        assertTrue(unbound)
    }

    @Test
    fun destroyForciblySignalsExplicitCancellationBeforeClose() {
        val task = FakeRootTask(exitCode = 137)
        val process = RootManagementProcess.startBuffered({ task })
        process.destroyForcibly()
        assertTrue(task.cancelCalled)
        assertTrue(task.closeCalled)
    }

    @Test
    fun fdModeReportsClearIllegalStateInsteadOfNullPointerWhenBinderBlocksFd() {
        val task = FakeRootTask()
        val error = runCatching {
            RootManagementProcess.start({ task })
        }.exceptionOrNull()
        assertTrue("Expected IllegalStateException, got $error", error is IllegalStateException)
        assertEquals("MANAGEMENT_STDIN_FD_UNAVAILABLE", error?.message)
        assertTrue(task.closeCalled)
    }

    @Test
    fun bufferedReadTreatsNullBinderReplyAsTransactionFailureInsteadOfSilentEof() {
        val brokenTask = object : FakeRootTask() {
            override fun readStream(stream: Int, maxBytes: Int): ByteArray? = null
        }
        val process = RootManagementProcess.startBuffered({ brokenTask })
        val error = runCatching { process.inputStream.read() }.exceptionOrNull()
        assertTrue("Expected IOException on null Binder reply, got $error", error is IOException)
        process.close()
    }
}
