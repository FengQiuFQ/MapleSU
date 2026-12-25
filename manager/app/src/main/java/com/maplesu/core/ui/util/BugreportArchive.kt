package com.maplesu.core.ui.util

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream
import java.io.BufferedInputStream
import java.io.File
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.io.OutputStreamWriter
import java.io.RandomAccessFile
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import java.nio.file.Files

/** Packing and publishing use the app UID, including when no privileged channel is available. */
internal object BugreportArchive {
    // A line longer than this is replaced whole (see redactStream); the cap
    // bounds redactor memory regardless of the entry size the budget allows.
    private const val MAX_REDACTED_LINE_CHARS = 256 * 1024
    private const val OVERLONG_LINE_MARKER = "<REDACTED-OVERLONG-LINE>"

    private val textExtensions = setOf("txt", "log", "json", "jsonl", "xml", "prop", "csv", "tsv", "md", "yaml", "yml")
    private val keyField = Regex("""(?i)(?<![A-Za-z0-9_])(["']?(?:root[-_ ]?key|ultra[-_ ]?key|key)["']?\s*[:=]\s*)(["']?)([A-Za-z0-9_-]{48})(?![A-Za-z0-9_-])""")
    private val tokenField = Regex("""(?i)(?<![A-Za-z0-9_])(["']?(?:su[-_]?token|token)["']?\s*[:=]\s*)(["']?)((?:0x)?[0-9a-f]{16,128})(?![A-Za-z0-9_-])""")
    private val keyLike = Regex("(?<![A-Za-z0-9])[A-Za-z0-9]{48}(?![A-Za-z0-9])")
    private val privateSdkDirectory = Regex("""/data/[A-Za-z0-9]{16,17}(?=/|\s|["']|$)""")
    private val secretFields = listOf(keyField to "<REDACTED-KEY>", tokenField to "<REDACTED-TOKEN>")
    private val jsonLiteral = Regex("""(?:null|true|false|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)""")

    /**
     * Lowercase extension of an entry/file name, or "" when it has none.
     * Only the base name counts, so "dir.name/tombstone_06" is extensionless
     * and a dotfile like ".config" has no extension either.
     */
    private fun entryExtension(name: String): String {
        val base = name.substringAfterLast('/').substringAfterLast('\\')
        val dot = base.lastIndexOf('.')
        return if (dot <= 0) "" else base.substring(dot + 1).lowercase()
    }

    fun <T> withStagingDirectory(cache: File, collect: (File) -> T): T {
        val directory = Files.createTempDirectory(cache.toPath(), "bugreport-").toFile()
        try { return collect(directory) } finally { directory.deleteRecursively() }
    }

    /** Root writes into existing app-owned inodes, so the app can read every collected file. */
    fun prepareCollectionFiles(files: Collection<File>) {
        files.forEach { file -> check(file.createNewFile()) { "BUGREPORT_STAGING_FILE_EXISTS" } }
    }

    fun redact(text: String, knownSecrets: Collection<String> = emptyList()): String = redactor(knownSecrets)(text)

    // Secret shapes without a label, redacted only when discovery was
    // incomplete (see pack): an undiscovered labelled value repeated
    // unlabelled in a trace is indistinguishable from a hash, so the
    // degraded report sacrifices hash-shaped diagnostics rather than
    // risk shipping the credential -- or denying the whole report.
    private val unlabelledTokenLike =
        Regex("(?<![A-Za-z0-9_-])(?:0[xX])?[0-9a-fA-F]{16,128}(?![A-Za-z0-9_-])")
    private val unlabelledKeyLike =
        Regex("(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{48}(?![A-Za-z0-9_-])")

    private fun redactor(
        knownSecrets: Collection<String>,
        discoveryIncomplete: Boolean = false,
    ): (String) -> String {
        val known = knownSecrets.filter { it.length >= 16 }.distinct().map {
            Regex("(?<![A-Za-z0-9_-])${Regex.escape(it)}(?![A-Za-z0-9_-])")
        }
        return { text ->
            var safe = text
            for ((pattern, marker) in secretFields) {
                safe = pattern.replace(safe) { match ->
                    val quote = match.groupValues[2]
                    match.groupValues[1] + if (quote.isEmpty()) "\"$marker\"" else quote + marker
                }
            }
            known.forEach { safe = safe.replace(it, "<REDACTED>") }
            if (discoveryIncomplete) {
                safe = unlabelledKeyLike.replace(safe, "<REDACTED-KEY>")
                safe = unlabelledTokenLike.replace(safe, "<REDACTED-TOKEN>")
            }
            safe = keyLike.replace(safe, "<REDACTED-KEY>")
            privateSdkDirectory.replace(safe, "/data/<private>")
        }
    }

    // Installer JSON nested deeper than this is rejected whole (marker)
    // instead of recursing the parser/validators/redactor into a
    // StackOverflowError on attacker-shaped diagnostics.
    private const val MAX_JSON_DEPTH = 256

    private fun readInstallerFailure(file: File): JsonElement? {
        val text = file.readText()
        var inString = false
        var escaped = false
        for (char in text) {
            if (char < ' ' && (inString || char !in "\t\r\n")) return null
            if (escaped) escaped = false
            else if (inString && char == '\\') escaped = true
            else if (char == '"') inString = !inString
        }
        // The DOM parser also accepts bare words and non-JSON number forms.
        // The parser itself recurses, so a deeply nested document can also
        // overflow the stack before the depth check below ever runs.
        return try { Json.parseToJsonElement(text).takeIf { hasJsonLiterals(it) } }
            catch (_: SerializationException) { null }
            catch (_: StackOverflowError) { null }
    }

    private fun hasJsonLiterals(value: JsonElement, depth: Int = 0): Boolean = when {
        // collectJsonSecrets/redactJson only run on documents that passed
        // this check, so capping depth here bounds their recursion too.
        depth > MAX_JSON_DEPTH -> false
        value is JsonObject -> value.values.all { hasJsonLiterals(it, depth + 1) }
        value is JsonArray -> value.all { hasJsonLiterals(it, depth + 1) }
        value is JsonPrimitive -> value.isString || jsonLiteral.matches(value.content)
        else -> false
    }

    private fun collectSecrets(text: String, secrets: MutableSet<String>) {
        secretFields.forEach { (pattern, _) ->
            pattern.findAll(text).forEach { secrets += it.groupValues[3] }
        }
    }

    private fun collectJsonSecrets(value: JsonElement, secrets: MutableSet<String>, name: String? = null) {
        when (value) {
            is JsonObject -> value.forEach { (field, child) -> collectJsonSecrets(child, secrets, field) }
            is JsonArray -> value.forEach { collectJsonSecrets(it, secrets) }
            is JsonPrimitive -> {
                collectSecrets(value.content, secrets)
                if (name != null) collectSecrets("$name=${value.content}", secrets)
            }
        }
    }

    private fun redactJson(value: JsonElement, redact: (String) -> String, name: String? = null): JsonElement = when (value) {
        is JsonObject -> JsonObject(value.map { (field, child) ->
            redact(field) to redactJson(child, redact, field)
        }.toMap())
        is JsonArray -> JsonArray(value.map { redactJson(it, redact) })
        is JsonPrimitive -> {
            val marker = name?.let { field ->
                secretFields.firstOrNull { (pattern, _) -> pattern.matches("$field=${value.content}") }?.second
            }
            when {
                marker != null -> JsonPrimitive(marker)
                value.isString -> JsonPrimitive(redact(value.content))
                else -> value
            }
        }
    }

    fun pack(directory: File, destination: File, knownSecrets: Collection<String> = emptyList()): File {
        require(directory.isDirectory) { "BUGREPORT_DIRECTORY_MISSING" }
        val files = directory.walkTopDown().filter { it.isFile }.sortedBy { it.path }.toList()
        val secrets = knownSecrets.toMutableSet()
        // Discover labelled values before packing, including values repeated in process argv.
        files.filter { file ->
            val extension = entryExtension(file.name)
            extension in textExtensions || (extension.isEmpty() && isTextLike(file))
        }.forEach { file ->
            file.useLines { lines -> lines.forEach { line ->
                collectSecrets(line, secrets)
            } }
            if (file.name == "installer-service-failure.json") {
                readInstallerFailure(file)?.let { collectJsonSecrets(it, secrets) }
            }
        }
        // Labelled credentials that only appear inside a nested archive
        // (tombstones.tar.gz, dropbox.zip, ...) must also reach the
        // redactor: the same value repeated unlabelled in a top-level
        // process list would otherwise survive. The scan mirrors the
        // sanitizer's traversal, depth cap and byte/entry budget, so it
        // cannot decompress anything the pack itself would not. An
        // archive the scan cannot read is replaced by a marker during
        // packing (fail closed), so its contents never ship either way.
        // Discovery past the secret limit cannot be completed, and
        // publishing the nested archives with the partial redactor
        // would ship unlabelled repeats of every secret past the limit.
        // Aborting the whole pack for that also denies the unrelated
        // Manager traces, which need no privileged attachment to export.
        // Degrade instead: omit every nested archive (marker entry
        // below, so the omission is visible in the report), keep the
        // traces, and redact secret-shaped unlabelled values in them,
        // since an undiscovered secret repeated unlabelled there is
        // indistinguishable from a hash.
        var discoveryIncomplete = false
        for (file in files.filter { isArchive(it.name) }) {
            if (discoveryIncomplete) break
            try {
                collectArchiveSecrets(
                    file, file.name, depth = 0, destination.parentFile,
                    ArchiveBudget(), secrets)
            } catch (_: SecretDiscoveryLimitException) {
                discoveryIncomplete = true
            } catch (_: Exception) {
                // Sanitizing below markers the unreadable archive.
            } catch (_: StackOverflowError) {
            } catch (_: OutOfMemoryError) {
            }
        }
        val redact = redactor(secrets, discoveryIncomplete)
        val temporary = File.createTempFile(".bugreport-", ".tmp", destination.parentFile)
        try {
            GZIPOutputStream(temporary.outputStream().buffered()).use { gzip ->
                TarArchiveOutputStream(gzip, "UTF-8").use { tar ->
                    tar.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX)
                    files.forEach { file ->
                        // Nested archives (tombstones.tar.gz, dropbox.tar.gz, ...)
                        // are repacked with their text entries redacted; packing
                        // them verbatim would bypass redaction entirely.
                        val extension = entryExtension(file.name)
                        val copy = if (extension in textExtensions ||
                            extension.isEmpty() || isArchive(file.name) ||
                            discoveryIncomplete) {
                            File.createTempFile(".redacted-", ".tmp", destination.parentFile)
                        } else null
                        try {
                            if (discoveryIncomplete &&
                                (isArchive(file.name) ||
                                    (extension !in textExtensions &&
                                        extension.isNotEmpty()))) {
                                // Degraded pack: only redacted text ships.
                                // Archives and named binaries are omitted
                                // whole, since neither can be checked
                                // against the undiscovered secrets.
                                copy!!.writeText(
                                    "bugreportRedactionError: " +
                                        "SECRET_DISCOVERY_LIMIT_ARCHIVE_OMITTED\n")
                            } else if (copy != null) {
                                writeSanitized(file, copy, redact, depth = 0)
                            }
                            val source = copy ?: file
                            val entry = TarArchiveEntry(source, file.relativeTo(directory).invariantSeparatorsPath)
                            tar.putArchiveEntry(entry)
                            source.inputStream().use { it.copyTo(tar) }
                            tar.closeArchiveEntry()
                        } finally { copy?.delete() }
                    }
                    tar.finish()
                }
            }
            if (temporary.length() == 0L || !temporary.renameTo(destination)) {
                throw IOException("BUGREPORT_PUBLISH_FAILED")
            }
            return destination
        } finally {
            temporary.delete()
        }
    }

    // Upper bound on discovered secrets: each becomes a compiled regex in
    // the redactor, so an archive full of labelled values must not turn
    // collection into unbounded memory/CPU. Past the cap discovery is
    // incomplete and pack degrades (nested archives omitted, secret-
    // shaped unlabelled values redacted) instead of publishing the
    // archives with a partial redactor or denying the whole report.
    private const val MAX_COLLECTED_SECRETS = 8192

    /** Discovery hit [MAX_COLLECTED_SECRETS]; pack degrades, scans rethrow. */
    private class SecretDiscoveryLimitException :
        IOException("BUGREPORT_TOO_MANY_SECRETS")

    // Discovery window for the tail of an overlong line, and the suffix
    // kept as overlap when the window slides. A labelled match is at most
    // ~150 chars once whitespace runs are collapsed (see below), so the
    // overlap cannot split a label from its value.
    private const val SECRET_SCAN_WINDOW_CHARS = 8192
    private const val SECRET_SCAN_OVERLAP_CHARS = 1024

    /** Collect labelled secrets from one text stream, line by bounded line. */
    private fun collectSecretsFromStream(input: InputStream, secrets: MutableSet<String>) {
        // Replacement decoding is deliberate here (unlike redactStream's
        // strict decode): a labelled ASCII credential inside otherwise
        // invalid UTF-8 is still worth collecting, and the entry itself
        // is markered by the sanitizer if it is not valid text.
        val reader = InputStreamReader(input, Charsets.UTF_8).buffered()
        val buffer = CharArray(8192)
        val line = StringBuilder()
        var scanningTail = false
        fun collect(text: String) {
            collectSecrets(text, secrets)
            if (secrets.size > MAX_COLLECTED_SECRETS) {
                throw SecretDiscoveryLimitException()
            }
        }
        fun flushLine() {
            collect(line.toString())
            line.setLength(0)
            scanningTail = false
        }
        // Whitespace runs collapse to one space for discovery only. The
        // labelled patterns allow \s* around ':'/'=', so collapsing can
        // never hide a value; it bounds the label-to-value distance so a
        // sliding window's overlap always covers a whole match, however
        // much padding separates them. (It may over-collect, e.g.
        // "root  key=...", which only redacts more.)
        fun appendDiscoveryChar(char: Char) {
            val whitespace = char == ' ' || char == '\t' || char == '\r' ||
                char == '\u000B' || char == '\u000C'
            if (whitespace && line.isNotEmpty() && line[line.length - 1] == ' ') {
                return
            }
            line.append(if (whitespace) ' ' else char)
        }
        while (true) {
            val count = reader.read(buffer)
            if (count < 0) break
            for (index in 0 until count) {
                val char = buffer[index]
                when {
                    char == '\n' -> flushLine()
                    scanningTail -> {
                        // The output line is replaced whole by a marker
                        // (redactStream), but discovery must still scan
                        // the discarded tail: a credential labelled only
                        // there can repeat unlabelled on a short line
                        // elsewhere. Slide a bounded window over it.
                        appendDiscoveryChar(char)
                        if (line.length >= SECRET_SCAN_WINDOW_CHARS) {
                            collect(line.toString())
                            line.delete(0, line.length - SECRET_SCAN_OVERLAP_CHARS)
                        }
                    }
                    line.length >= MAX_REDACTED_LINE_CHARS -> {
                        collect(line.toString())
                        // Seed the tail window with the prefix suffix so
                        // a label at the end of the prefix still pairs
                        // with a value in the tail.
                        line.delete(0, line.length - SECRET_SCAN_OVERLAP_CHARS)
                        scanningTail = true
                        appendDiscoveryChar(char)
                    }
                    else -> appendDiscoveryChar(char)
                }
            }
        }
        if (line.isNotEmpty()) flushLine()
    }

    /** Spool one counted entry stream to a temp file for rescanning. */
    private fun spoolForScan(
        input: InputStream,
        directory: File?,
        budget: ArchiveBudget,
        expectedSize: Long,
    ): File {
        var readBytes = 0L
        val counted = budget.counting(input) { readBytes += it }
        val spooled = File.createTempFile(".scan-", ".tmp", directory)
        try {
            spooled.outputStream().use { counted.copyTo(it) }
            if (expectedSize >= 0 && readBytes != expectedSize) {
                throw IOException("BUGREPORT_MALFORMED_NESTED_ARCHIVE")
            }
            return spooled
        } catch (error: Throwable) {
            spooled.delete()
            throw error
        }
    }

    /** Scan one archive entry for labelled secrets, mirroring sanitizeEntry. */
    private fun collectEntrySecrets(
        name: String,
        input: InputStream,
        directory: File?,
        depth: Int,
        budget: ArchiveBudget,
        secrets: MutableSet<String>,
        expectedSize: Long = -1,
    ) {
        val extension = entryExtension(name)
        when {
            isArchive(name) && depth < 2 -> {
                val raw = spoolForScan(input, directory, budget, expectedSize)
                try {
                    collectArchiveSecrets(raw, name, depth + 1, directory, budget, secrets)
                } catch (error: SecretDiscoveryLimitException) {
                    throw error
                } catch (_: Exception) {
                    // Mirror the sanitizer: an unreadable child archive
                    // is markered there and its siblings still ship, so
                    // discovery must likewise continue with later
                    // siblings instead of aborting the whole scan and
                    // leaving their labelled secrets undiscovered.
                } finally { raw.delete() }
            }
            isArchive(name) -> drainEntry(input, budget, expectedSize)
            extension in textExtensions -> {
                var readBytes = 0L
                collectSecretsFromStream(budget.counting(input) { readBytes += it }, secrets)
                if (expectedSize >= 0 && readBytes != expectedSize) {
                    throw IOException("BUGREPORT_MALFORMED_NESTED_ARCHIVE")
                }
            }
            extension.isEmpty() -> {
                val raw = spoolForScan(input, directory, budget, expectedSize)
                try {
                    if (isTextLike(raw)) {
                        raw.inputStream().use { collectSecretsFromStream(it, secrets) }
                    }
                } finally { raw.delete() }
            }
            else -> drainEntry(input, budget, expectedSize)
        }
    }

    /**
     * Read-only twin of sanitizeArchive for secret discovery: same entry
     * types, same depth cap, same shared budget. An unreadable nested
     * child is isolated by the caller (the sanitizer markers it and keeps
     * its siblings); failures of this archive itself throw and are
     * markered by the sanitizer during packing.
     */
    private fun collectArchiveSecrets(
        source: File,
        name: String,
        depth: Int,
        directory: File?,
        budget: ArchiveBudget,
        secrets: MutableSet<String>,
    ) {
        val lower = name.lowercase()
        when {
            lower.endsWith(".zip") -> {
                validateZipStructure(source)
                source.inputStream().buffered().use { rawInput ->
                    ZipInputStream(rawInput).use { zip ->
                        var entry = zip.nextEntry
                        while (entry != null) {
                            budget.countEntry()
                            if (entry.isDirectory) {
                                drainEntry(zip, budget, entry.size)
                            } else {
                                collectEntrySecrets(
                                    entry.name, zip, directory, depth, budget,
                                    secrets, entry.size)
                            }
                            entry = zip.nextEntry
                        }
                    }
                }
            }
            lower.endsWith(".tar") || lower.endsWith(".tar.gz") || lower.endsWith(".tgz") -> {
                source.inputStream().buffered().use { rawInput ->
                    val input = if (lower.endsWith(".tar")) rawInput
                        else GZIPInputStream(rawInput)
                    input.use { stream ->
                        TarArchiveInputStream(stream).use { tar ->
                            var entry = tar.nextEntry
                            while (entry != null) {
                                budget.countEntry()
                                if (entry.isFile) {
                                    collectEntrySecrets(
                                        entry.name, tar, directory, depth, budget,
                                        secrets, entry.size)
                                } else {
                                    drainEntry(tar, budget, entry.size)
                                }
                                entry = tar.nextEntry
                            }
                        }
                    }
                }
            }
            else -> { // single-file .gz
                budget.countEntry()
                val innerName = name.dropLast(3)
                val decompressed = File.createTempFile(".scan-", ".tmp", directory)
                try {
                    source.inputStream().buffered().use { rawInput ->
                        GZIPInputStream(rawInput).use { input ->
                            decompressed.outputStream().use { output ->
                                budget.counting(input).copyTo(output)
                            }
                        }
                    }
                    val innerExtension = entryExtension(innerName)
                    when {
                        isArchive(innerName) && depth < 2 -> try {
                            collectArchiveSecrets(
                                decompressed, innerName, depth + 1, directory, budget, secrets)
                        } catch (error: SecretDiscoveryLimitException) {
                            throw error
                        } catch (_: Exception) {
                            // As in collectEntrySecrets: the sanitizer
                            // markers this inner archive and keeps its
                            // siblings, so discovery continues too.
                        }
                        isArchive(innerName) -> Unit // too deep: markered when packing
                        innerExtension in textExtensions || isTextLike(decompressed) ->
                            decompressed.inputStream().use {
                                collectSecretsFromStream(it, secrets)
                            }
                        else -> Unit
                    }
                } finally { decompressed.delete() }
            }
        }
    }

    private fun writeRedacted(source: File, destination: File, redact: (String) -> String) {
        if (source.name == "installer-service-failure.json") {
            // Decode escaped paths first, then let the serializer escape replacements inside strings.
            val value = readInstallerFailure(source)
            destination.writeText(
                try {
                    if (value != null) redactJson(value, redact).toString()
                    else """{"bugreportRedactionError":"INVALID_INSTALLER_SERVICE_FAILURE_JSON"}"""
                } catch (_: StackOverflowError) {
                    """{"bugreportRedactionError":"INVALID_INSTALLER_SERVICE_FAILURE_JSON"}"""
                })
            return
        }
        try {
            source.inputStream().use { input ->
                destination.outputStream().use { output -> redactStream(input, output, redact) }
            }
        } catch (_: CharacterCodingException) {
            destination.writeText("bugreportRedactionError: INVALID_UTF8_TEXT\n")
        } catch (_: OutOfMemoryError) {
            destination.writeText("bugreportRedactionError: REDACTION_OUT_OF_MEMORY\n")
        }
    }

    // Does not close either stream: callers may be mid-archive (tar/zip entry),
    // where closing the entry stream would end the whole archive read.
    // Decoding is strict UTF-8: malformed input throws CharacterCodingException
    // instead of being silently replaced with U+FFFD, and callers turn that
    // into a marker. Line accumulation is bounded: a line past
    // MAX_REDACTED_LINE_CHARS is discarded as it streams and replaced whole
    // by a marker, because redacting it in chunks could split a secret
    // across a chunk boundary and leak both halves.
    private fun redactStream(input: InputStream, output: OutputStream, redact: (String) -> String) {
        val reader = InputStreamReader(
            input,
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT),
        ).buffered()
        val writer = OutputStreamWriter(
            output,
            Charsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT),
        ).buffered()
        val buffer = CharArray(8192)
        val line = StringBuilder()
        var overlong = false

        fun flushLine() {
            try {
                writer.write(redact(line.toString()))
            } catch (_: OutOfMemoryError) {
                // Last resort under heap pressure: the bounded line is
                // dropped for a marker rather than crashing the pack.
                writer.write(OVERLONG_LINE_MARKER + "\n")
            } finally {
                line.setLength(0)
            }
        }

        while (true) {
            val count = reader.read(buffer)
            if (count < 0) break
            for (index in 0 until count) {
                val char = buffer[index]
                when {
                    overlong -> if (char == '\n') {
                        writer.write(OVERLONG_LINE_MARKER + "\n")
                        overlong = false
                    }
                    char == '\n' -> {
                        line.append(char)
                        flushLine()
                    }
                    line.length >= MAX_REDACTED_LINE_CHARS -> {
                        overlong = true
                        line.setLength(0)
                    }
                    else -> line.append(char)
                }
            }
        }
        if (overlong) writer.write(OVERLONG_LINE_MARKER)
        else if (line.isNotEmpty()) flushLine()
        writer.flush()
    }

    private fun isArchive(name: String): Boolean {
        val lower = name.lowercase()
        return lower.endsWith(".tar.gz") || lower.endsWith(".tgz") ||
            lower.endsWith(".tar") || lower.endsWith(".zip") || lower.endsWith(".gz")
    }

    /**
     * Entry/decompressed-byte budget for one top-level archive, shared with
     * every nested archive so recursion cannot reset the limits. Bytes are
     * charged as they are read, before they reach a spool file or the
     * redactor, so an oversized attachment is rejected while streaming
     * instead of after it has been staged.
     */
    private class ArchiveBudget {
        private var entries = 0
        private var bytes = 0L

        fun countEntry() {
            entries++
            if (entries > 10000) throw IOException("BUGREPORT_NESTED_ARCHIVE_TOO_LARGE")
        }

        fun counting(
            input: InputStream,
            onBytes: (Int) -> Unit = {},
        ): InputStream = object : FilterInputStream(input) {
            override fun read(): Int {
                val value = super.read()
                if (value >= 0) {
                    addBytes(1)
                    onBytes(1)
                }
                return value
            }

            override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                val count = super.read(buffer, offset, length)
                if (count > 0) {
                    addBytes(count)
                    onBytes(count)
                }
                return count
            }
        }

        private fun addBytes(count: Int) {
            bytes += count
            if (bytes > 256L * 1024 * 1024) {
                throw IOException("BUGREPORT_NESTED_ARCHIVE_TOO_LARGE")
            }
        }
    }

    /** Discard an entry's data through the budget instead of letting nextEntry skip it uncounted. */
    private fun drain(input: InputStream) {
        val buffer = ByteArray(8192)
        while (input.read(buffer) >= 0) Unit
    }

    /** Drain an entry and fail when fewer bytes arrive than its header promised. */
    private fun drainEntry(input: InputStream, budget: ArchiveBudget, expectedSize: Long) {
        var readBytes = 0L
        drain(budget.counting(input) { readBytes += it })
        if (expectedSize >= 0 && readBytes != expectedSize) {
            throw IOException("BUGREPORT_MALFORMED_NESTED_ARCHIVE")
        }
    }

    /**
     * True when the spooled content is valid UTF-8 text without control
     * characters (tab/CR/LF/FF and ESC for ANSI-coloured logs aside), i.e.
     * content redactStream can round-trip without altering bytes.
     */
    private fun isTextLike(file: File): Boolean {
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            var remaining = 0
            var codePoint = 0
            var minCodePoint = 0
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                for (index in 0 until count) {
                    val byte = buffer[index].toInt() and 0xFF
                    if (remaining > 0) {
                        if (byte !in 0x80..0xBF) return false
                        codePoint = (codePoint shl 6) or (byte and 0x3F)
                        remaining--
                        if (remaining == 0 && (codePoint < minCodePoint ||
                                codePoint > 0x10FFFF || codePoint in 0xD800..0xDFFF)) {
                            return false
                        }
                        continue
                    }
                    when {
                        byte < 0x80 -> {
                            val char = byte.toChar()
                            if ((char < ' ' && char !in "\t\r\n\u000C\u001B") ||
                                char == '\u007F') return false
                        }
                        byte in 0xC2..0xDF -> {
                            remaining = 1; codePoint = byte and 0x1F; minCodePoint = 0x80
                        }
                        byte in 0xE0..0xEF -> {
                            remaining = 2; codePoint = byte and 0x0F; minCodePoint = 0x800
                        }
                        byte in 0xF0..0xF4 -> {
                            remaining = 3; codePoint = byte and 0x07; minCodePoint = 0x10000
                        }
                        else -> return false
                    }
                }
            }
            return remaining == 0
        }
    }

    private fun writeSanitized(
        source: File,
        destination: File,
        redact: (String) -> String,
        depth: Int,
        name: String = source.name,
        budget: ArchiveBudget = ArchiveBudget(),
    ) {
        if (!isArchive(name)) {
            // Extensionless content (tombstone_06 and the like) is redacted
            // when it is text; extensionless binary cannot be classified
            // safely, so it fails closed instead of being packed verbatim.
            if (entryExtension(name).isEmpty() && !isTextLike(source)) {
                destination.writeText(
                    "bugreportRedactionError: UNSUPPORTED_EXTENSIONLESS_CONTENT\n")
            } else {
                writeRedacted(source, destination, redact)
            }
            return
        }
        try {
            sanitizeArchive(source, destination, redact, depth, name, budget)
        } catch (_: Exception) {
            // Fail closed: an archive we cannot inspect is replaced, never
            // packed verbatim with whatever secrets it may contain.
            destination.writeText("bugreportRedactionError: UNREADABLE_NESTED_ARCHIVE\n")
        } catch (_: StackOverflowError) {
            // Deeply recursive archive metadata (e.g. TAR pax headers) can
            // overflow the parser's stack; that is an unreadable archive,
            // not a reason to crash the whole pack.
            destination.writeText("bugreportRedactionError: UNREADABLE_NESTED_ARCHIVE\n")
        } catch (_: OutOfMemoryError) {
            destination.writeText("bugreportRedactionError: REDACTION_OUT_OF_MEMORY\n")
        }
    }

    /** Spool one archive entry to a temp file with redaction applied as needed. */
    private fun sanitizeEntry(
        name: String,
        input: InputStream,
        directory: File?,
        redact: (String) -> String,
        depth: Int,
        budget: ArchiveBudget,
        expectedSize: Long = -1,
    ): File {
        val spooled = File.createTempFile(".entry-", ".tmp", directory)
        try {
            // Every read from the entry stream is charged to the budget as
            // it happens: raw spooling, text redaction and binary copies
            // alike stop at the limit instead of staging first.
            var readBytes = 0L
            val counted = budget.counting(input) { readBytes += it }
            val extension = entryExtension(name)
            when {
                isArchive(name) && depth < 2 -> {
                    val raw = File.createTempFile(".entry-raw-", ".tmp", directory)
                    try {
                        raw.outputStream().use { counted.copyTo(it) }
                        writeSanitized(raw, spooled, redact, depth + 1, name, budget)
                    } finally { raw.delete() }
                }
                isArchive(name) -> {
                    // Too deeply nested to inspect: fail closed with a
                    // marker instead of packing the archive verbatim.
                    drain(counted)
                    spooled.writeText("bugreportRedactionError: NESTED_ARCHIVE_TOO_DEEP\n")
                }
                extension in textExtensions -> try {
                    spooled.outputStream().use { redactStream(counted, it, redact) }
                } catch (_: CharacterCodingException) {
                    // Not valid UTF-8 despite the name: drain the rest of
                    // the entry through the budget and fail closed with a
                    // marker instead of lossy replacement characters.
                    drain(counted)
                    spooled.writeText("bugreportRedactionError: INVALID_UTF8_TEXT\n")
                }
                extension.isEmpty() -> {
                    // Extensionless entries are often text (tombstone_06,
                    // dumpstate fragments): spool, classify, redact text,
                    // and marker binary rather than copying either verbatim.
                    val raw = File.createTempFile(".entry-raw-", ".tmp", directory)
                    try {
                        raw.outputStream().use { counted.copyTo(it) }
                        if (isTextLike(raw)) {
                            raw.inputStream().use { rawInput ->
                                spooled.outputStream().use { output ->
                                    redactStream(rawInput, output, redact)
                                }
                            }
                        } else {
                            spooled.writeText(
                                "bugreportRedactionError: " +
                                    "UNSUPPORTED_EXTENSIONLESS_CONTENT\n")
                        }
                    } finally { raw.delete() }
                }
                // Named binary entries (.so, .png, .bin, ...) are preserved
                // verbatim; only unclassifiable content fails closed above.
                else -> spooled.outputStream().use { counted.copyTo(it) }
            }
            if (expectedSize >= 0 && readBytes != expectedSize) {
                throw IOException("BUGREPORT_MALFORMED_NESTED_ARCHIVE")
            }
            return spooled
        } catch (error: Throwable) {
            spooled.delete()
            throw error
        }
    }

    /**
     * Reject a ".zip" that is not structurally a ZIP before repacking it:
     * ZipInputStream returns no entries for garbage or an empty file, which
     * would otherwise be repacked as a valid empty archive. A real ZIP
     * starts with a local-header, empty-archive, ZIP64 or spanned signature
     * and ends with an end-of-central-directory record whose comment length
     * exactly accounts for the trailing bytes. The EOCD fields are checked
     * too: an "empty" signature followed by garbage, nonzero entry counts
     * or a central directory that does not end where the EOCD begins is a
     * pseudo-archive, not an empty one. Returns true only for a structurally
     * valid empty archive, the one case where zero entries is legitimate.
     */
    private fun validateZipStructure(source: File): Boolean {
        fun malformed(): Nothing =
            throw IOException("BUGREPORT_MALFORMED_NESTED_ARCHIVE")
        fun u16(bytes: ByteArray, offset: Int): Int =
            (bytes[offset].toInt() and 0xFF) or ((bytes[offset + 1].toInt() and 0xFF) shl 8)
        fun u32(bytes: ByteArray, offset: Int): Long =
            u16(bytes, offset).toLong() or (u16(bytes, offset + 2).toLong() shl 16)
        fun u64(bytes: ByteArray, offset: Int): Long =
            u32(bytes, offset) or (u32(bytes, offset + 4) shl 32)
        if (source.length() < 22) malformed()
        val localHeader = byteArrayOf(0x50, 0x4B, 0x03, 0x04)
        val emptyArchive = byteArrayOf(0x50, 0x4B, 0x05, 0x06)
        val zip64End = byteArrayOf(0x50, 0x4B, 0x06, 0x06)
        val zip64Locator = byteArrayOf(0x50, 0x4B, 0x06, 0x07)
        val spanned = byteArrayOf(0x50, 0x4B, 0x07, 0x08)
        RandomAccessFile(source, "r").use { file ->
            val signature = ByteArray(4)
            file.readFully(signature)
            val empty = signature.contentEquals(emptyArchive)
            val zip64 = signature.contentEquals(zip64End)
            if (!empty && !zip64 && !signature.contentEquals(localHeader) &&
                !signature.contentEquals(spanned)) {
                malformed()
            }
            val tailSize = minOf(source.length(), 22L + 65535).toInt()
            val tail = ByteArray(tailSize)
            file.seek(source.length() - tailSize)
            file.readFully(tail)
            // The EOCD must end exactly at EOF: its comment length has to
            // account for every byte after the fixed 22-byte record. A
            // comment can itself contain an EOF-compatible signature
            // (e.g. PK\x05\x06 followed by 18 NUL bytes), so a candidate
            // is only accepted once its directory fields validate;
            // otherwise the search continues to earlier candidates and
            // the archive is malformed only when none validates. Returns
            // true for a structurally valid empty archive, false for a
            // valid non-empty one, null for an invalid candidate.
            fun validateCandidate(eocdIndex: Int): Boolean? {
                val eocdOffset = source.length() - tailSize + eocdIndex
                val disk = u16(tail, eocdIndex + 4)
                val centralDisk = u16(tail, eocdIndex + 6)
                val entriesOnDisk = u16(tail, eocdIndex + 8)
                val totalEntries = u16(tail, eocdIndex + 10)
                val centralSize = u32(tail, eocdIndex + 12)
                val centralOffset = u32(tail, eocdIndex + 16)
                if (empty) {
                    // A genuine empty archive is just the EOCD (plus
                    // comment): no entries, no central directory,
                    // nothing before it.
                    if (eocdOffset != 0L || disk != 0 || centralDisk != 0 ||
                        entriesOnDisk != 0 || totalEntries != 0 ||
                        centralSize != 0L || centralOffset != 0L) {
                        return null
                    }
                    return true
                }
                if (zip64) {
                    // Empty ZIP64: ZIP64 EOCD record + locator + EOCD,
                    // with zero entries in the record and
                    // zero-or-placeholder fields in the EOCD.
                    if (source.length() < 56 + 20 + 22) return null
                    val record = ByteArray(56)
                    file.seek(0)
                    file.readFully(record)
                    val recordSize = u64(record, 4)
                    if (recordSize < 44) return null
                    val locatorOffset = 12 + recordSize
                    if (locatorOffset + 20 != eocdOffset) return null
                    val locator = ByteArray(20)
                    file.seek(locatorOffset)
                    file.readFully(locator)
                    if (!locator.copyOf(4).contentEquals(zip64Locator)) return null
                    if (u32(record, 16) != 0L || u32(record, 20) != 0L ||
                        u64(record, 24) != 0L || u64(record, 32) != 0L ||
                        u64(record, 40) != 0L) {
                        return null
                    }
                    if (disk != 0 || centralDisk != 0 ||
                        (entriesOnDisk != 0 && entriesOnDisk != 0xFFFF) ||
                        (totalEntries != 0 && totalEntries != 0xFFFF) ||
                        (centralSize != 0L && centralSize != 0xFFFFFFFFL) ||
                        (centralOffset != 0L && centralOffset != 0xFFFFFFFFL)) {
                        return null
                    }
                    return true
                }
                // Local-header archive. Spanned/multi-disk archives
                // cannot be read by ZipInputStream and are rejected
                // rather than repacked as whatever subset happens to be
                // in this file.
                if (disk != 0 || centralDisk != 0) return null
                val placeholder = entriesOnDisk == 0xFFFF || totalEntries == 0xFFFF ||
                    centralSize == 0xFFFFFFFFL || centralOffset == 0xFFFFFFFFL
                if (!placeholder) {
                    if (entriesOnDisk != totalEntries ||
                        centralOffset + centralSize != eocdOffset) {
                        return null
                    }
                } else {
                    // ZIP64 placeholders require the locator + record
                    // right before the EOCD, with a central directory
                    // that ends where the ZIP64 record begins.
                    if (eocdOffset < 20) return null
                    val locator = ByteArray(20)
                    file.seek(eocdOffset - 20)
                    file.readFully(locator)
                    if (!locator.copyOf(4).contentEquals(zip64Locator)) return null
                    val recordOffset = u64(locator, 8)
                    if (recordOffset < 0 || recordOffset + 56 > eocdOffset - 20) {
                        return null
                    }
                    val record = ByteArray(56)
                    file.seek(recordOffset)
                    file.readFully(record)
                    if (!record.copyOf(4).contentEquals(zip64End)) return null
                    if (u64(record, 24) != u64(record, 32) ||
                        u64(record, 48) + u64(record, 40) != recordOffset) {
                        return null
                    }
                }
                return false
            }
            for (index in tail.size - 22 downTo 0) {
                if (tail[index] == emptyArchive[0] && tail[index + 1] == emptyArchive[1] &&
                    tail[index + 2] == emptyArchive[2] &&
                    tail[index + 3] == emptyArchive[3] &&
                    index + 22 + u16(tail, index + 20) == tail.size) {
                    validateCandidate(index)?.let { return it }
                }
            }
            malformed()
        }
    }

    /**
     * A name for [name] that is not in [used] yet, renaming duplicates
     * ("a.txt" -> "a (2).txt", "dir/" -> "dir (2)/") instead of letting
     * ZipOutputStream throw on the second entry and losing the archive.
     * Both copies are preserved; only the later name changes.
     */
    private fun uniqueZipEntryName(name: String, used: MutableSet<String>): String {
        if (used.add(name)) return name
        val directory = name.endsWith("/")
        val base = if (directory) name.dropLast(1) else name
        val extension = entryExtension(base)
        val stem = if (extension.isEmpty()) base
            else base.dropLast(extension.length + 1)
        val suffix = if (extension.isEmpty()) "" else ".$extension"
        var counter = 2
        while (true) {
            val candidate = "$stem ($counter)$suffix" + if (directory) "/" else ""
            if (used.add(candidate)) return candidate
            counter++
        }
    }

    /**
     * True for a 512-byte TAR header block that is either an all-zero
     * end-of-archive block or carries a valid header checksum (unsigned, or
     * the signed-byte variant old writers used). Garbage renamed to .tar
     * fails here instead of yielding zero entries and an empty repack.
     */
    private fun isValidTarHeader(block: ByteArray): Boolean {
        if (block.all { it == 0.toByte() }) return true
        val stored = String(block, 148, 8, Charsets.US_ASCII)
            .trim { it == ' ' || it == '\u0000' }
            .toLongOrNull(8) ?: return false
        var unsigned = 0L
        var signed = 0L
        for (index in block.indices) {
            if (index in 148..155) {
                unsigned += 0x20
                signed += 0x20
            } else {
                unsigned += block[index].toInt() and 0xFF
                signed += block[index].toInt()
            }
        }
        return stored == unsigned || stored == signed
    }

    private fun sanitizeArchive(
        source: File,
        destination: File,
        redact: (String) -> String,
        depth: Int,
        name: String,
        budget: ArchiveBudget,
    ) {
        val lower = name.lowercase()
        val directory = destination.parentFile
        when {
            lower.endsWith(".zip") -> {
                val emptyArchive = validateZipStructure(source)
                // Raw streams are owned by their own use scopes before any
                // wrapper is constructed, so a failing wrapper constructor
                // cannot leak them.
                source.inputStream().buffered().use { rawInput ->
                    ZipInputStream(rawInput).use { zip ->
                        destination.outputStream().buffered().use { rawOutput ->
                            ZipOutputStream(rawOutput).use { out ->
                                var entryCount = 0
                                val usedNames = mutableSetOf<String>()
                                var entry = zip.nextEntry
                                while (entry != null) {
                                    // Count every entry, directories included,
                                    // before processing it.
                                    budget.countEntry()
                                    entryCount++
                                    if (entry.isDirectory) {
                                        drainEntry(zip, budget, entry.size)
                                        out.putNextEntry(
                                            ZipEntry(uniqueZipEntryName(entry.name, usedNames)))
                                        out.closeEntry()
                                    } else {
                                        val spooled = sanitizeEntry(
                                            entry.name, zip, directory, redact, depth,
                                            budget, entry.size)
                                        try {
                                            out.putNextEntry(
                                                ZipEntry(uniqueZipEntryName(entry.name, usedNames)))
                                            spooled.inputStream().use { it.copyTo(out) }
                                            out.closeEntry()
                                        } finally { spooled.delete() }
                                    }
                                    entry = zip.nextEntry
                                }
                                if (entryCount == 0 && !emptyArchive) {
                                    throw IOException(
                                        "BUGREPORT_MALFORMED_NESTED_ARCHIVE")
                                }
                            }
                        }
                    }
                }
            }
            lower.endsWith(".tar") || lower.endsWith(".tar.gz") || lower.endsWith(".tgz") -> {
                val gzipped = !lower.endsWith(".tar")
                source.inputStream().buffered().use { rawInput ->
                    val input = if (gzipped) GZIPInputStream(rawInput) else rawInput
                    input.use stream@{ stream ->
                        // Validate the first header block before trusting a
                        // zero-entry read: garbage or a truncated header is
                        // malformed, not an empty archive.
                        val buffered = BufferedInputStream(stream)
                        val firstBlock = ByteArray(512)
                        var firstCount = 0
                        buffered.mark(1024)
                        while (firstCount < firstBlock.size) {
                            val count = buffered.read(
                                firstBlock, firstCount, firstBlock.size - firstCount)
                            if (count < 0) break
                            firstCount += count
                        }
                        if (firstCount < firstBlock.size ||
                            !isValidTarHeader(firstBlock)) {
                            throw IOException("BUGREPORT_MALFORMED_NESTED_ARCHIVE")
                        }
                        if (firstBlock.all { it == 0.toByte() }) {
                            // End-of-archive blocks only: verify the whole
                            // stream is zero padding (charged to the budget)
                            // so entries hidden after a zero block cannot
                            // be silently dropped, then write an empty tar.
                            buffered.reset()
                            var total = 0L
                            val counted = budget.counting(buffered)
                            val buffer = ByteArray(8192)
                            while (true) {
                                val count = counted.read(buffer)
                                if (count < 0) break
                                total += count
                                for (index in 0 until count) {
                                    if (buffer[index] != 0.toByte()) {
                                        throw IOException(
                                            "BUGREPORT_MALFORMED_NESTED_ARCHIVE")
                                    }
                                }
                            }
                            if (total % 512 != 0L) {
                                throw IOException("BUGREPORT_MALFORMED_NESTED_ARCHIVE")
                            }
                            destination.outputStream().buffered().use { rawOutput ->
                                val output =
                                    if (gzipped) GZIPOutputStream(rawOutput) else rawOutput
                                output.use { outStream ->
                                    TarArchiveOutputStream(outStream, "UTF-8").use { out ->
                                        out.setLongFileMode(
                                            TarArchiveOutputStream.LONGFILE_POSIX)
                                        out.finish()
                                    }
                                }
                            }
                            return@stream
                        }
                        buffered.reset()
                        TarArchiveInputStream(buffered).use { tar ->
                            destination.outputStream().buffered().use { rawOutput ->
                                val output = if (gzipped) GZIPOutputStream(rawOutput) else rawOutput
                                output.use { outStream ->
                                    TarArchiveOutputStream(outStream, "UTF-8").use { out ->
                                        out.setLongFileMode(
                                            TarArchiveOutputStream.LONGFILE_POSIX)
                                        var entryCount = 0
                                        var entry = tar.nextEntry
                                        while (entry != null) {
                                            budget.countEntry()
                                            entryCount++
                                            when {
                                                entry.isDirectory -> {
                                                    drainEntry(tar, budget, entry.size)
                                                    val copy = TarArchiveEntry(entry.name)
                                                    copy.mode = entry.mode
                                                    out.putArchiveEntry(copy)
                                                    out.closeArchiveEntry()
                                                }
                                                entry.isFile -> {
                                                    val spooled = sanitizeEntry(
                                                        entry.name, tar, directory,
                                                        redact, depth, budget, entry.size)
                                                    try {
                                                        val copy = TarArchiveEntry(entry.name)
                                                        copy.mode = entry.mode
                                                        copy.size = spooled.length()
                                                        out.putArchiveEntry(copy)
                                                        spooled.inputStream().use {
                                                            it.copyTo(out)
                                                        }
                                                        out.closeArchiveEntry()
                                                    } finally { spooled.delete() }
                                                }
                                                // Links and other types are not
                                                // repacked, but their data is
                                                // still charged to the budget.
                                                else -> drainEntry(tar, budget, entry.size)
                                            }
                                            entry = tar.nextEntry
                                        }
                                        if (entryCount == 0) {
                                            throw IOException(
                                                "BUGREPORT_MALFORMED_NESTED_ARCHIVE")
                                        }
                                        out.finish()
                                    }
                                }
                            }
                        }
                    }
                }
            }
            else -> { // single-file .gz, e.g. defconfig.gz or foo.log.gz
                budget.countEntry()
                // GZIPInputStream does not expose the header's original
                // file name, so the member name is the outer name minus
                // ".gz"; its type decides how the content is treated.
                val innerName = name.dropLast(3)
                val decompressed = File.createTempFile(".entry-", ".tmp", directory)
                try {
                    source.inputStream().buffered().use { rawInput ->
                        GZIPInputStream(rawInput).use { input ->
                            decompressed.outputStream().use { output ->
                                budget.counting(input).copyTo(output)
                            }
                        }
                    }
                    val processed = File.createTempFile(".entry-", ".tmp", directory)
                    try {
                        val innerExtension = entryExtension(innerName)
                        when {
                            isArchive(innerName) && depth < 2 -> writeSanitized(
                                decompressed, processed, redact, depth + 1, innerName, budget)
                            isArchive(innerName) -> processed.writeText(
                                "bugreportRedactionError: NESTED_ARCHIVE_TOO_DEEP\n")
                            // Text content (declared or not, e.g. the
                            // extensionless defconfig) is redacted; valid
                            // UTF-8 round-trips through redactStream
                            // byte-identically apart from the redactions.
                            isTextLike(decompressed) ->
                                decompressed.inputStream().use { input ->
                                    processed.outputStream().use { output ->
                                        redactStream(input, output, redact)
                                    }
                                }
                            // Named binary content is preserved verbatim,
                            // as binary entries inside ZIP/TAR already are,
                            // instead of being silently corrupted by a
                            // text decode.
                            innerExtension.isNotEmpty() &&
                                innerExtension !in textExtensions ->
                                decompressed.inputStream().use { input ->
                                    processed.outputStream().use { output ->
                                        input.copyTo(output)
                                    }
                                }
                            // Extensionless or text-named binary content
                            // cannot be classified safely: explicit
                            // marker rather than altered or leaked bytes.
                            else -> processed.writeText(
                                "bugreportRedactionError: UNSUPPORTED_GZIP_CONTENT\n")
                        }
                        destination.outputStream().buffered().use { rawOutput ->
                            GZIPOutputStream(rawOutput).use { output ->
                                processed.inputStream().use { it.copyTo(output) }
                            }
                        }
                    } finally { processed.delete() }
                } finally { decompressed.delete() }
            }
        }
    }

    fun copy(archive: File, openOutput: () -> OutputStream?): Long {
        if (!archive.isFile || archive.length() == 0L) throw IOException("BUGREPORT_ARCHIVE_MISSING")
        val size = archive.length()
        val output = openOutput() ?: throw IOException("BUGREPORT_DESTINATION_UNAVAILABLE")
        val copied = output.use { target -> archive.inputStream().use { it.copyTo(target) } }
        if (copied != size) throw IOException("BUGREPORT_COPY_INCOMPLETE")
        return copied
    }
}
