package me.weishu.kernelsu.data.registry

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

class DownloadIntegrityTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val payload = ByteArray(20_000) { (it * 7 % 251).toByte() }
    private val sha = MessageDigest.getInstance("SHA-256").digest(payload).joinToString("") { "%02x".format(it) }
    private val expected = ExpectedFile(payload.size.toLong(), sha)

    @Test
    fun digestMatchIsAccepted() {
        val dest = File(tmp.root, "module.zip")
        copyForInstall(ByteArrayInputStream(payload), dest, expected)
        assertArrayEquals(payload, dest.readBytes())
    }

    @Test
    fun tamperedDigestIsRejected() {
        val dest = File(tmp.root, "module.zip")
        val tampered = payload.copyOf().also { it[123] = (it[123] + 1).toByte() }
        val e = assertThrows(DownloadVerificationException::class.java) {
            copyForInstall(ByteArrayInputStream(tampered), dest, expected)
        }
        assertEquals(DownloadVerificationException.Reason.SHA256_MISMATCH, e.reason)
    }

    @Test
    fun truncatedPayloadIsRejected() {
        val dest = File(tmp.root, "module.zip")
        val e = assertThrows(DownloadVerificationException::class.java) {
            copyForInstall(ByteArrayInputStream(payload.copyOf(payload.size - 1)), dest, expected)
        }
        assertEquals(DownloadVerificationException.Reason.SIZE_MISMATCH, e.reason)
    }

    @Test
    fun failureLeavesNoInstallablePartialFile() {
        val dest = File(tmp.root, "module.zip")
        dest.writeBytes(byteArrayOf(1, 2, 3)) // stale file from an earlier attempt
        val failing = object : InputStream() {
            private var served = 0
            override fun read(): Int = error("bulk read expected")
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (served >= 1024) throw IOException("connection reset")
                val n = minOf(len, 1024 - served)
                b.fill(0, off, off + n)
                served += n
                return n
            }
        }
        assertThrows(IOException::class.java) { copyForInstall(failing, dest, expected) }
        assertFalse(dest.exists())
        assertEquals(0, tmp.root.list()!!.size)
    }
}
