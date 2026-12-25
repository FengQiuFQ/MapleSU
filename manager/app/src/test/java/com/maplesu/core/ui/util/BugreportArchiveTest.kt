package com.maplesu.core.ui.util

import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import java.nio.file.Files
import java.nio.file.attribute.BasicFileAttributes

class BugreportArchiveTest {
    @get:Rule val temporary = TemporaryFolder()

    @Test fun helperAndSystemDirectoryPrefixesAreRedactedWithoutHidingBootReceipts() {
        val text = "/data/Abcd0123456789ef/init.log /data/Abcd0123456789efA/modules\n" +
            "boot=12345678-1234-1234-1234-123456789abc uid=0 /data/system/packages.list"
        val safe = BugreportArchive.redact(text)
        assertFalse(safe.contains("Abcd0123456789ef"))
        assertTrue(safe.contains("boot=12345678-1234-1234-1234-123456789abc"))
        assertTrue(safe.contains("/data/system/packages.list"))
    }

    @Test fun reportWithoutRootIsNonEmptyAndContainsReadableDiagnostics() {
        val directory = temporary.newFolder("report")
        File(directory, "basic.txt").writeText("MapleSU 5.0.0\nRoot: unavailable\n")
        File(directory, "越狱日志.txt").writeText("stage=ATTESTING\n")
        val report = BugreportArchive.pack(directory, File(temporary.root, "report.tar.gz"))
        assertTrue(report.length() > 0)
        val entries = linkedMapOf<String, String>()
        GZIPInputStream(report.inputStream()).use { gzip ->
            TarArchiveInputStream(gzip).use { tar ->
                while (true) {
                    val entry = tar.nextEntry ?: break
                    entries[entry.name] = tar.readBytes().toString(Charsets.UTF_8)
                }
            }
        }
        assertEquals("stage=ATTESTING\n", entries["越狱日志.txt"])
        assertTrue(entries.getValue("basic.txt").contains("Root: unavailable"))
    }

    @Test fun missingArchiveDoesNotOpenOrTruncateDestination() {
        var opened = false
        assertThrows(IOException::class.java) {
            BugreportArchive.copy(File(temporary.root, "missing.tar.gz")) {
                opened = true
                ByteArrayOutputStream()
            }
        }
        assertFalse(opened)
    }

    @Test fun emptyArchiveDoesNotOpenDestination() {
        val report = temporary.newFile("empty.tar.gz")
        assertThrows(IOException::class.java) {
            BugreportArchive.copy(report) { fail("Destination opened before archive exists"); null }
        }
    }

    @Test fun unavailableDestinationIsAnExportFailure() {
        val report = temporary.newFile("archive.tar.gz").apply { writeText("archive") }
        assertThrows(IOException::class.java) { BugreportArchive.copy(report) { null } }
    }

    @Test fun successfulExportCopiesAllBytesAndClosesDestination() {
        val report = temporary.newFile("archive.tar.gz").apply { writeBytes(ByteArray(8193) { it.toByte() }) }
        var closed = false
        val destination = object : ByteArrayOutputStream() {
            override fun close() { closed = true; super.close() }
        }
        assertEquals(report.length(), BugreportArchive.copy(report) { destination })
        assertTrue(closed)
        assertArrayEquals(report.readBytes(), destination.toByteArray())
    }

    @Test fun exportedTextsRedactHookTokensAndUltraKeysIncludingUnlabelledProcessArguments() {
        val directory = temporary.newFolder("sensitive-report")
        val token = "12abcdef34abcdef"
        val key = "Ab9_".repeat(12)
        val process = "app_process --root-key $key --su-token $token\n"
        val status = "{\"suToken\":\"$token\",\"rootKey\":\"$key\",\"token\":\"MAPLESU_HOOK_RESTORE_UNVERIFIED\"}"
        File(directory, "a-process.txt").writeText(process)
        File(directory, "z-status.json").writeText(status)
        val binary = byteArrayOf(0, 1, 127, -1)
        File(directory, "allowlist.bin").writeBytes(binary)

        val archive = BugreportArchive.pack(directory, File(temporary.root, "sensitive.tar.gz"), listOf(key))
        val entries = unpack(archive)
        for (name in listOf("a-process.txt", "z-status.json")) {
            val text = entries.getValue(name).toString(Charsets.UTF_8)
            assertFalse(text.contains(token))
            assertFalse(text.contains(key))
        }
        assertTrue(entries.getValue("z-status.json").toString(Charsets.UTF_8)
            .contains("MAPLESU_HOOK_RESTORE_UNVERIFIED"))
        assertArrayEquals(binary, entries["allowlist.bin"])
        assertEquals(process, File(directory, "a-process.txt").readText())
        assertEquals(status, File(directory, "z-status.json").readText())
        assertFalse(temporary.root.listFiles()!!.any { it.name.startsWith(".redacted-") })
    }

    @Test fun hashesAndDiagnosticTokensRemainIntactWhileCredentialShapedWordsAreRedacted() {
        val token = "0123456789abcdef"
        val hash = token.repeat(4)
        val plain = "word=" + "a".repeat(48) + "\nsha256=$hash\n" +
            "token=MAPLESU_HOOK_RESTORE_UNVERIFIED\nordinary=$token\n"
        assertEquals(plain.replace("a".repeat(48), "<REDACTED-KEY>"), BugreportArchive.redact(plain))
        assertEquals("sha256=$hash", BugreportArchive.redact("sha256=$hash", listOf(token)))
        assertEquals("{\"suToken\":\"<REDACTED-TOKEN>\"}",
            BugreportArchive.redact("{\"suToken\":1234567890123456}", listOf("1234567890123456")))
    }

    @Test fun redactionPreservesUnicodeLineEndingsAndValuesAcrossReadBuffers() {
        val directory = temporary.newFolder("buffer-report")
        val key = "Abc9".repeat(12)
        val text = "字".repeat(8184) + " rootKey=\"$key\"\r\nlast line without newline"
        File(directory, "native-stage.log").writeText(text)
        val report = BugreportArchive.pack(directory, File(temporary.root, "buffer.tar.gz"))
        assertEquals(BugreportArchive.redact(text), unpack(report).getValue("native-stage.log").toString(Charsets.UTF_8))
    }

    @Test fun collectionFilesExistBeforeCollectionAndWritesPreserveTheirOwnerAndIdentity() {
        val directory = temporary.newFolder("app-owned-staging")
        val file = File(directory, "root-log.txt")
        BugreportArchive.prepareCollectionFiles(listOf(file))
        assertTrue(file.canRead() && file.canWrite())
        val owner = Files.getOwner(file.toPath())
        val identity = Files.readAttributes(file.toPath(), BasicFileAttributes::class.java).fileKey()
        file.outputStream().use { it.write("root diagnostic".toByteArray()) }
        assertEquals(owner, Files.getOwner(file.toPath()))
        assertEquals(identity, Files.readAttributes(file.toPath(), BasicFileAttributes::class.java).fileKey())
        assertThrows(IllegalStateException::class.java) { BugreportArchive.prepareCollectionFiles(listOf(file)) }
        assertEquals("root diagnostic", file.readText())
    }

    @Test fun stagingIsCleanedOnBothSuccessAndAnEarlyCollectionFailure() {
        lateinit var success: File
        assertEquals("collected", BugreportArchive.withStagingDirectory(temporary.root) { directory ->
            success = directory
            File(directory, "evidence.txt").writeText("evidence")
            "collected"
        })
        assertFalse(success.exists())
        lateinit var failed: File
        assertThrows(IOException::class.java) {
            BugreportArchive.withStagingDirectory(temporary.root) { directory ->
                failed = directory
                File(directory, "partial.txt").writeText("partial")
                throw IOException("collection failed before packing")
            }
        }
        assertFalse(failed.exists())
    }

    @Test fun aPublicationFailureLeavesNoTemporaryArchiveOrRedactedCopies() {
        val directory = temporary.newFolder("publication-source")
        File(directory, "basic.txt").writeText("plain diagnostics")
        val blocked = temporary.newFolder("publication-blocked")
        assertThrows(IOException::class.java) { BugreportArchive.pack(directory, blocked) }
        assertFalse(temporary.root.listFiles()!!.any {
            it.name.startsWith(".bugreport-") || it.name.startsWith(".redacted-")
        })
        assertEquals("plain diagnostics", File(directory, "basic.txt").readText())
    }

    @Test fun destinationWriteFailuresAreReportedAndCloseTheOutput() {
        val report = temporary.newFile("failed-copy.tar.gz").apply { writeText("archive") }
        var closed = false
        val output = object : java.io.OutputStream() {
            override fun write(value: Int) { throw IOException("destination disconnected") }
            override fun close() { closed = true }
        }
        assertThrows(IOException::class.java) { BugreportArchive.copy(report) { output } }
        assertTrue(closed)
    }

    @Test fun unlabelledHistoricalAndTemporaryCredentialsAreRedactedWithoutTheCurrentKey() {
        val historical = "A1".repeat(24)
        val temporaryKey = "Z9".repeat(24)
        val text = "历史[$historical] 临时=$temporaryKey\nargv --credential $historical"
        assertEquals("历史[<REDACTED-KEY>] 临时=<REDACTED-KEY>\nargv --credential <REDACTED-KEY>",
            BugreportArchive.redact(text))
    }

    @Test fun keyLikeRedactionKeepsLongerAlphanumericTokensAndSha256Whole() {
        val key = "Abc9".repeat(12)
        val sha256 = "0123456789abcdef".repeat(4)
        val longer = listOf("a".repeat(47), "b".repeat(49), key + "A", "B" + key,
            key + key, "c".repeat(128), sha256)
        val unchanged = longer.joinToString(" ")
        assertEquals(unchanged, BugreportArchive.redact(unchanged))
        assertEquals("_<REDACTED-KEY>_ -<REDACTED-KEY>- 中文<REDACTED-KEY>🙂",
            BugreportArchive.redact("_${key}_ -$key- 中文${key}🙂"))
    }

    @Test fun archivesRedactUnlabelledKeysAcrossReadBuffersAndKeepUnicodeAndOriginalBytes() {
        val directory = temporary.newFolder("unlabelled-buffer-report")
        val historical = "A1".repeat(24)
        val temporaryKey = "Z9".repeat(24)
        val sha256 = "0123456789abcdef".repeat(4)
        val expected = linkedMapOf<String, String>()
        val originals = linkedMapOf<File, ByteArray>()
        for (offset in listOf(8150, 8170, 8180, 8190, 8191, 8192, 8193, 16370)) {
            val prefix = "字".repeat(offset) + "🙂 |"
            val text = prefix + historical + "|\r\n尾行 $temporaryKey sha256=$sha256"
            val file = File(directory, "诊断-$offset.log")
            file.writeText(text)
            originals[file] = file.readBytes()
            expected[file.name] = prefix + "<REDACTED-KEY>|\r\n尾行 <REDACTED-KEY> sha256=$sha256"
        }
        val archive = BugreportArchive.pack(directory, File(temporary.root, "unlabelled-buffer.tar.gz"))
        val entries = unpack(archive)
        assertEquals(expected.keys, entries.keys)
        expected.forEach { (name, text) ->
            assertEquals(name, text, entries.getValue(name).toString(Charsets.UTF_8))
        }
        originals.forEach { (file, bytes) -> assertArrayEquals(file.name, bytes, file.readBytes()) }
        assertFalse(temporary.root.listFiles()!!.any { it.name.startsWith(".redacted-") })
    }

    @Test fun archivedHashesAndLongTokensAcrossReadBuffersRemainByteForByteIntact() {
        val directory = temporary.newFolder("long-token-buffer-report")
        val tokens = listOf("0123456789abcdef".repeat(4), "Abc9".repeat(24), "Z".repeat(128))
        val originals = linkedMapOf<File, ByteArray>()
        tokens.forEachIndexed { index, token ->
            val file = File(directory, "哈希-$index.txt")
            file.writeText("字".repeat(8185) + "🙂 " + token + "\r\n末行🙂")
            originals[file] = file.readBytes()
        }
        val archive = BugreportArchive.pack(directory, File(temporary.root, "long-token-buffer.tar.gz"))
        val entries = unpack(archive)
        originals.forEach { (file, bytes) ->
            assertArrayEquals(file.name, bytes, entries.getValue(file.name))
            assertArrayEquals(file.name, bytes, file.readBytes())
        }
    }


    @Test fun labelledSecretsInsideNestedArchivesRedactUnlabelledRepeatsOutside() {
        val directory = temporary.newFolder("nested-secret-report")
        val token = "12abcdef34abcdef"
        // The labelled credential exists only inside the nested archive;
        // the top-level process list repeats it unlabelled.
        File(directory, "nested.zip").outputStream().use { raw ->
            ZipOutputStream(raw).use { zip ->
                zip.putNextEntry(java.util.zip.ZipEntry("inner.log"))
                zip.write("suToken=$token\n".toByteArray())
                zip.closeEntry()
            }
        }
        File(directory, "a-process.txt").writeText("app_process --credential $token\n")
        val entries = unpack(BugreportArchive.pack(
            directory, File(temporary.root, "nested-secret.tar.gz")))
        assertFalse(entries.getValue("a-process.txt").toString(Charsets.UTF_8).contains(token))
        val inner = unzip(entries.getValue("nested.zip"))
        assertFalse(inner.getValue("inner.log").contains(token))
    }

    @Test fun pseudoEmptyZipsAreMarkedWhileGenuineEmptyZipsSurvive() {
        val directory = temporary.newFolder("empty-zip-report")
        // EOCD signature with a nonzero entry count but no central directory.
        val lying = ByteArray(22)
        lying[0] = 0x50; lying[1] = 0x4B; lying[2] = 0x05; lying[3] = 0x06
        lying[8] = 1; lying[10] = 1
        File(directory, "lying.zip").writeBytes(lying)
        // Empty-archive signature, garbage, then a well-formed EOCD.
        val padded = ByteArray(22) { 0x50 } + ByteArray(40) { 0x41 } + ByteArray(22)
        padded[1] = 0x4B; padded[2] = 0x05; padded[3] = 0x06
        val eocd = padded.size - 22
        padded[eocd] = 0x50; padded[eocd + 1] = 0x4B
        padded[eocd + 2] = 0x05; padded[eocd + 3] = 0x06
        File(directory, "padded.zip").writeBytes(padded)
        // EOCD whose comment length does not account for the trailing bytes.
        val badComment = ByteArray(30)
        badComment[0] = 0x50; badComment[1] = 0x4B
        badComment[2] = 0x05; badComment[3] = 0x06
        badComment[20] = 3
        File(directory, "bad-comment.zip").writeBytes(badComment)
        // Genuine empty archives, with and without a comment. The last
        // comment itself holds an EOF-compatible fake EOCD signature;
        // the real EOCD before it is the one that must validate.
        File(directory, "empty.zip").outputStream().use { ZipOutputStream(it).use { } }
        File(directory, "commented.zip").outputStream().use { raw ->
            ZipOutputStream(raw).use { it.setComment("nothing here") }
        }
        File(directory, "fake-eocd-comment.zip").outputStream().use { raw ->
            ZipOutputStream(raw).use {
                it.setComment("PK\u0005\u0006" + "\u0000".repeat(18))
            }
        }
        val entries = unpack(BugreportArchive.pack(
            directory, File(temporary.root, "empty-zip.tar.gz")))
        for (name in listOf("lying.zip", "padded.zip", "bad-comment.zip")) {
            assertTrue(name, entries.getValue(name).toString(Charsets.UTF_8)
                .contains("UNREADABLE_NESTED_ARCHIVE"))
        }
        // unzip alone cannot tell a genuine empty ZIP from the
        // UNREADABLE_NESTED_ARCHIVE marker (both decode to no entries),
        // so verify the bytes hold a valid empty ZIP record first.
        for (name in listOf("empty.zip", "commented.zip", "fake-eocd-comment.zip")) {
            assertValidEmptyZip(name, entries.getValue(name))
            assertEquals(name, emptyMap<String, String>(), unzip(entries.getValue(name)))
        }
    }

    @Test fun zipCommentContainingFakeEocdStillKeepsItsEntries() {
        val directory = temporary.newFolder("fake-eocd-report")
        val token = "12abcdef34abcdef"
        File(directory, "commented.zip").outputStream().use { raw ->
            ZipOutputStream(raw).use { zip ->
                zip.setComment("PK\u0005\u0006" + "\u0000".repeat(18))
                zip.putNextEntry(java.util.zip.ZipEntry("a.log"))
                zip.write("suToken=$token\n".toByteArray())
                zip.closeEntry()
            }
        }
        val entries = unpack(BugreportArchive.pack(
            directory, File(temporary.root, "fake-eocd.tar.gz")))
        val inner = unzip(entries.getValue("commented.zip"))
        assertTrue(inner.getValue("a.log").contains("<REDACTED-TOKEN>"))
        assertFalse(inner.getValue("a.log").contains(token))
    }

    @Test fun malformedChildArchiveDoesNotStopSecretDiscoveryOfLaterSiblings() {
        val directory = temporary.newFolder("bad-child-report")
        val token = "12abcdef34abcdef"
        // Invalid empty ZIP first, then the labelled credential, then
        // its unlabelled repeat: discovery must reach the later entries
        // even though the child is markered during packing.
        val lying = ByteArray(22)
        lying[0] = 0x50; lying[1] = 0x4B; lying[2] = 0x05; lying[3] = 0x06
        lying[8] = 1; lying[10] = 1
        File(directory, "outer.zip").outputStream().use { raw ->
            ZipOutputStream(raw).use { zip ->
                zip.putNextEntry(java.util.zip.ZipEntry("bad.zip"))
                zip.write(lying)
                zip.closeEntry()
                zip.putNextEntry(java.util.zip.ZipEntry("status.log"))
                zip.write("suToken=$token\n".toByteArray())
                zip.closeEntry()
                zip.putNextEntry(java.util.zip.ZipEntry("argv.log"))
                zip.write("app_process --credential $token\n".toByteArray())
                zip.closeEntry()
            }
        }
        val entries = unpack(BugreportArchive.pack(
            directory, File(temporary.root, "bad-child.tar.gz")))
        val inner = unzip(entries.getValue("outer.zip"))
        assertTrue(inner.getValue("bad.zip").contains("UNREADABLE_NESTED_ARCHIVE"))
        assertFalse(inner.getValue("status.log").contains(token))
        assertFalse(inner.getValue("argv.log").contains(token))
    }

    @Test fun secretLabelledOnlyInDiscardedOverlongLineTailIsStillDiscovered() {
        val directory = temporary.newFolder("overlong-tail-report")
        val token = "12abcdef34abcdef"
        val paddedToken = "34abcdef12abcdef"
        File(directory, "nested.zip").outputStream().use { raw ->
            ZipOutputStream(raw).use { zip ->
                zip.putNextEntry(java.util.zip.ZipEntry("inner.log"))
                // Labelled only past the redacted-line cap (and past
                // several discovery windows), plus a label separated
                // from its value by a long whitespace run in the tail.
                zip.write(("x".repeat(300_000) + " suToken=$token " +
                    "y".repeat(20_000) + " suToken" + " ".repeat(5_000) +
                    "= $paddedToken\n").toByteArray())
                zip.closeEntry()
            }
        }
        File(directory, "a-process.txt")
            .writeText("app_process --credential $token $paddedToken\n")
        val entries = unpack(BugreportArchive.pack(
            directory, File(temporary.root, "overlong-tail.tar.gz")))
        val process = entries.getValue("a-process.txt").toString(Charsets.UTF_8)
        assertFalse(process.contains(token))
        assertFalse(process.contains(paddedToken))
        val inner = unzip(entries.getValue("nested.zip"))
        assertTrue(inner.getValue("inner.log").contains("<REDACTED-OVERLONG-LINE>"))
        assertFalse(inner.getValue("inner.log").contains(token))
    }

    @Test fun tooManyDiscoveredSecretsOmitsArchivesButKeepsTraces() {
        val directory = temporary.newFolder("too-many-secrets-report")
        File(directory, "nested.zip").outputStream().use { raw ->
            ZipOutputStream(raw).use { zip ->
                zip.putNextEntry(java.util.zip.ZipEntry("inner.log"))
                for (index in 0..8192) {
                    zip.write("suToken=%016x\n".format(index).toByteArray())
                }
                zip.write("suToken=0X12abcdef34abcdef\n".toByteArray())
                zip.write("suToken=12abcdef34abcdff\n".toByteArray())
                zip.closeEntry()
            }
        }
        // The last labelled value is past the discovery cap; repeated
        // unlabelled in a trace it must still not ship, and the trace
        // itself must remain exportable instead of the whole pack
        // aborting over the privileged attachment.
        val undiscovered = "0X12abcdef34abcdef"
        val undiscoveredBare = "12abcdef34abcdff"
        File(directory, "basic.txt").writeText(
            "MapleSU stage=ATTESTING\napp_process --credential $undiscovered $undiscoveredBare\n")
        val entries = unpack(BugreportArchive.pack(
            directory, File(temporary.root, "too-many-secrets.tar.gz")))
        assertTrue(entries.getValue("nested.zip").toString(Charsets.UTF_8)
            .contains("SECRET_DISCOVERY_LIMIT_ARCHIVE_OMITTED"))
        val basic = entries.getValue("basic.txt").toString(Charsets.UTF_8)
        assertTrue(basic.contains("stage=ATTESTING"))
        assertFalse(basic.contains(undiscovered))
        assertFalse(basic.contains(undiscoveredBare))
    }

    @Test fun duplicateZipEntriesAreRenamedAndPreserved() {
        val directory = temporary.newFolder("duplicate-zip-report")
        File(directory, "dup.zip").outputStream().use { raw ->
            ZipArchiveOutputStream(raw).use { zip ->
                for ((name, text) in listOf(
                    "a.txt" to "one", "a.txt" to "two", "a (2).txt" to "three",
                    "dir/" to "", "dir/" to "", "dir/b.log" to "four")) {
                    zip.putArchiveEntry(ZipArchiveEntry(name))
                    zip.write(text.toByteArray())
                    zip.closeArchiveEntry()
                }
            }
        }
        val entries = unpack(BugreportArchive.pack(
            directory, File(temporary.root, "duplicate-zip.tar.gz")))
        val inner = unzip(entries.getValue("dup.zip"))
        assertEquals("one", inner["a.txt"])
        assertEquals("two", inner["a (2).txt"])
        assertEquals("three", inner["a (2) (2).txt"])
        assertEquals("four", inner["dir/b.log"])
        assertTrue(inner.keys.count { it.startsWith("dir") && it.endsWith("/") } == 2)
    }

    @Test fun deeplyNestedInstallerJsonIsMarkedNotCrashing() {
        val directory = temporary.newFolder("deep-json-report")
        File(directory, "installer-service-failure.json")
            .writeText("[".repeat(100_000) + "]".repeat(100_000))
        File(directory, "basic.txt").writeText("plain\n")
        val entries = unpack(BugreportArchive.pack(
            directory, File(temporary.root, "deep-json.tar.gz")))
        assertTrue(entries.getValue("installer-service-failure.json")
            .toString(Charsets.UTF_8)
            .contains("INVALID_INSTALLER_SERVICE_FAILURE_JSON"))
        assertEquals("plain\n", entries.getValue("basic.txt").toString(Charsets.UTF_8))
    }

    /** Bytes are exactly one EOCD record (plus comment) declaring no entries. */
    private fun assertValidEmptyZip(name: String, bytes: ByteArray) {
        fun u16(offset: Int): Int =
            (bytes[offset].toInt() and 0xFF) or
                ((bytes[offset + 1].toInt() and 0xFF) shl 8)
        fun u32(offset: Int): Long =
            u16(offset).toLong() or (u16(offset + 2).toLong() shl 16)
        assertTrue(name, bytes.size >= 22)
        assertEquals(name, 0x50, bytes[0].toInt() and 0xFF)
        assertEquals(name, 0x4B, bytes[1].toInt() and 0xFF)
        assertEquals(name, 0x05, bytes[2].toInt() and 0xFF)
        assertEquals(name, 0x06, bytes[3].toInt() and 0xFF)
        assertEquals(name, 0, u16(4)) // disk
        assertEquals(name, 0, u16(6)) // central-directory disk
        assertEquals(name, 0, u16(8)) // entries on this disk
        assertEquals(name, 0, u16(10)) // total entries
        assertEquals(name, 0L, u32(12)) // central-directory size
        assertEquals(name, 0L, u32(16)) // central-directory offset
        assertEquals(name, bytes.size, 22 + u16(20)) // comment accounts for the rest
    }

    private fun unzip(bytes: ByteArray): Map<String, String> {
        val entries = linkedMapOf<String, String>()
        ZipInputStream(bytes.inputStream()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                entries[entry.name] = zip.readBytes().toString(Charsets.UTF_8)
            }
        }
        return entries
    }

    private fun unpack(report: File): Map<String, ByteArray> {
        val entries = linkedMapOf<String, ByteArray>()
        GZIPInputStream(report.inputStream()).use { gzip ->
            TarArchiveInputStream(gzip).use { tar ->
                while (true) {
                    val entry = tar.nextEntry ?: break
                    entries[entry.name] = tar.readBytes()
                }
            }
        }
        return entries
    }
}
