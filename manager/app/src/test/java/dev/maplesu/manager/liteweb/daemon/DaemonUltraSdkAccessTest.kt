package dev.maplesu.manager.liteweb.daemon

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class DaemonUltraSdkAccessTest {

    @Test
    fun extractsLarge18MbUltraBridgeLibraryAndReusesVerifiedFile() {
        val tempDir = Files.createTempDirectory("maplesu-daemon-sdk-").toFile()
        try {
            val apk = File(tempDir, "manager.apk")
            val payloadSize = 19 * 1024 * 1024
            val payload = ByteArray(payloadSize) { idx -> (idx * 31 + 7).toByte() }
            ZipOutputStream(FileOutputStream(apk)).use { zip ->
                zip.putNextEntry(ZipEntry("lib/arm64-v8a/libmaplesu_ultra_bridge.so"))
                zip.write(payload)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("lib/arm64-v8a/libmaplesu_runtime.so"))
                zip.write(ByteArray(4096) { 0x5a })
                zip.closeEntry()
            }

            val shell = DaemonShell { DaemonShellResult(1, "") }
            val access = DaemonUltraSdkAccess(
                shell = shell,
                recoveryRoot = tempDir.absolutePath,
                loadSdk = { true },
                bootId = { "boot-test-1" },
            )
            val extractedPath = access.ensureSdkLibrary(classpathApks = emptyList())
            assertNotNull("19 MiB libmaplesu_ultra_bridge.so must extract cleanly", extractedPath)
            val extractedFile = File(checkNotNull(extractedPath))
            assertTrue(extractedFile.isFile)
            assertEquals(payloadSize.toLong(), extractedFile.length())
            // Unrelated heavy JNI binaries must not be extracted unnecessarily.
            assertTrue(!File(tempDir, "native/libmaplesu_runtime.so").exists())

            val mtimeBefore = extractedFile.lastModified() - 10_000L
            extractedFile.setLastModified(mtimeBefore)
            val reusedPath = access.ensureSdkLibrary(classpathApks = emptyList())
            assertEquals(extractedFile.absolutePath, reusedPath)
            assertEquals("Matching size+CRC32 should reuse existing DSO", mtimeBefore, extractedFile.lastModified())
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun packageCatalogToleratesWarningsDigitSegmentsHyphensAndMultiUidSuffixes() {
        val raw = """
            WARNING: linker: Warning message from vendor hook
            package:dev.maplesu.manager uid:10321
            package:com.360.security uid:10400
            package:com.android.theme.icon-pack uid:10155,10010155
        """.trimIndent()

        val parsed = DaemonSuPackageCatalog.parse(raw)
        assertNotNull(parsed)
        val packages = checkNotNull(parsed).associate { it.packageName to it.uid }
        assertEquals(10321, packages["dev.maplesu.manager"])
        assertEquals(10400, packages["com.360.security"])
        assertEquals(10155, packages["com.android.theme.icon-pack"])
    }
}
