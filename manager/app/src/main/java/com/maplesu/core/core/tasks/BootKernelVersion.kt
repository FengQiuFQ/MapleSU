package com.maplesu.core.core.tasks

import org.apache.commons.io.IOUtils
import com.maplesu.core.core.utils.DataSourceChannel
import dev.maplesu.image.KernelCompression
import dev.maplesu.image.KernelIdentity
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.StandardOpenOption
import java.util.zip.GZIPInputStream

/**
 * Mirrors ksud's parse_kmi_from_boot: touches only the boot header plus the
 * kernel block to find the KMI (e.g. "android15-6.6").
 */
object BootKernelVersion {
    private const val BOOT_MAGIC = "ANDROID!"
    private const val HEADER_READ_SIZE = 64
    private const val INITIAL_KERNEL_PROBE = 1L shl 20
    private const val INITIAL_REMOTE_PROBE = 256L * 1024
    private const val REMOTE_PROBE_GROWTH = 4L
    private const val KMI_SCAN_OVERLAP = 64

    /** 解压输出的硬上限（与 image-core MAX_KERNEL_BYTES 128MB 对齐）：防解压炸弹把内存吃光 */
    private const val MAX_DECOMPRESSED_BYTES = KernelCompression.MAX_KERNEL_BYTES.toLong()

    private val SUPPORTED_LEGACY_PAGE_SIZES = setOf(2048L, 4096L, 8192L, 16384L, 32768L)

    // Boot header total sizes per header version (android_bootimg layouts)
    private val HEADER_TOTAL_SIZE = mapOf(
        0L to 1632L,
        1L to 1648L,
        2L to 1660L,
        3L to 1580L,
        4L to 1584L,
    )

    private val gzipMagic = byteArrayOf(0x1F, 0x8B.toByte())

    fun parseKmiFromBoot(file: File): String? {
        FileChannel.open(file.toPath(), StandardOpenOption.READ).use { channel ->
            val header = readRange(channel, 0, HEADER_READ_SIZE.toLong()) ?: return null
            val (kernelOffset, kernelSize) = bootKernelBlock(header) ?: return null

            var probeSize = minOf(INITIAL_KERNEL_PROBE, kernelSize.toLong())
            while (true) {
                val data = readRange(channel, kernelOffset.toLong(), probeSize) ?: return null
                parseKmi(data)?.let { return it }
                if (probeSize >= kernelSize) {
                    decompressPartial(data)?.let { parseKmi(it) }?.let { return it }
                    return null
                }
                probeSize = minOf(probeSize * 4, kernelSize.toLong())
            }
        }
    }

    /** Reads a boot image stream, including a decompressed ZIP entry. */
    fun parseKmiFromBoot(input: InputStream): String? {
        val stream = DataInputStream(input)
        val header = ByteArray(HEADER_READ_SIZE)
        if (IOUtils.read(stream, header) < header.size) return null
        val (kernelOffset, kernelSize) = bootKernelBlock(header) ?: return null
        IOUtils.skipFully(stream, kernelOffset.toLong() - header.size)

        var data = ByteArray(minOf(INITIAL_KERNEL_PROBE, kernelSize.toLong()).toInt())
        var previousSize = 0
        while (true) {
            stream.readFully(data, previousSize, data.size - previousSize)
            parseKmi(data)?.let { return it }
            decompressPartial(data)?.let { parseKmi(it) }?.let { return it }
            if (data.size >= kernelSize) return null
            previousSize = data.size
            data = data.copyOf(minOf(data.size.toLong() * 4, kernelSize.toLong()).toInt())
        }
    }

    /**
     * KMI from a range-readable channel (HTTP Range or local file), touching
     * only the boot header plus a small banner probe.
     */
    fun parseKmiFromBoot(channel: DataSourceChannel): String? {
        val maxSize = channel.size()
        var probeSize = minOf(INITIAL_REMOTE_PROBE, maxSize)
        while (true) {
            val data = channel.readFully(0, probeSize) ?: return null
            parseKmiFromBootData(data)?.let { return it }
            if (probeSize >= maxSize) return null
            probeSize = minOf(probeSize * REMOTE_PROBE_GROWTH, maxSize)
        }
    }

    /**
     * Parses a partial boot image prefix; [data] must start at offset 0.
     * [fromPrefixOffset] skips already-scanned bytes so the op-walking probe
     * stays cheap when the banner is deep.
     */
    fun parseKmiFromBootData(data: ByteArray, fromPrefixOffset: Int = 0): String? {
        val (kernelOffset, kernelSize) = bootKernelBlock(data) ?: return null
        if (data.size <= kernelOffset + 4) return null

        val kernelEnd = minOf(data.size, kernelOffset + kernelSize)
        if (kernelEnd <= kernelOffset) return null

        // Scan only the new bytes, with overlap for a banner straddling the
        // probe boundary.
        val scanFrom = maxOf(kernelOffset, fromPrefixOffset - KMI_SCAN_OVERLAP)
        if (scanFrom < kernelEnd) {
            parseKmi(data, scanFrom, kernelEnd)?.let { return it }
        }

        // Compressed kernel: decompress the prefix so far; the banner usually
        // sits early in the output.
        if (isCompressedKernel(data, kernelOffset)) {
            val kernelData = data.copyOfRange(kernelOffset, kernelEnd)
            decompressPartial(kernelData)?.let { parseKmi(it) }?.let { return it }
        }
        return null
    }

    /**
     * Scans arbitrary bytes, e.g. a single op's uncompressed chunk.
     */
    fun scanKmi(buffer: ByteArray): String? = parseKmi(buffer)

    /**
     * @return (kernel block offset, size), or null without a valid boot header.
     */
    fun bootKernelBlock(data: ByteArray): Pair<Int, Int>? {
        if (data.size < HEADER_READ_SIZE) return null
        if (!startsWith(data, BOOT_MAGIC.toByteArray())) return null
        val kernelSize = data.u32le(8)
        if (kernelSize <= 0) return null
        val rawVersion = data.u32le(40)
        val legacyPage = data.u32le(36)
        val headerVersion = if (rawVersion >= 40L && legacyPage in SUPPORTED_LEGACY_PAGE_SIZES) 0L else rawVersion
        val headerTotal = HEADER_TOTAL_SIZE[headerVersion] ?: return null
        val pageSize = if (headerVersion >= 3L) 4096L else legacyPage
        if (headerVersion < 3L && pageSize !in SUPPORTED_LEGACY_PAGE_SIZES) return null
        if (pageSize <= 0) return null
        return align(headerTotal, pageSize).toInt() to kernelSize.toInt()
    }

    /**
     * 内核块是否压缩。[KernelIdentity] 是唯一的容器格式判定（含 lz4-legacy / zstd ——
     * 旧实现只认 gzip/xz/lz4-frame，于是这两种机型连"要不要解压"都判错）。
     */
    private fun isCompressedKernel(data: ByteArray, offset: Int): Boolean =
        KernelIdentity.isCompressedFormat(KernelIdentity.formatOf(data, offset))

    private fun readRange(channel: FileChannel, position: Long, length: Long): ByteArray? {
        if (length > Int.MAX_VALUE) return null
        val buffer = ByteBuffer.allocate(length.toInt())
        var total = 0
        while (total < buffer.capacity()) {
            val read = channel.read(buffer, position + total)
            if (read < 0) break
            total += read
        }
        if (total == 0) return null
        buffer.flip()
        val data = ByteArray(total)
        buffer.get(data)
        return data
    }

    private fun parseKmi(buffer: ByteArray, from: Int = 0, to: Int = buffer.size): String? {
        val limit = minOf(to, buffer.size)
        for (i in maxOf(0, from) until limit - 3) {
            val b0 = buffer[i].toInt() and 0xFF
            val b1 = buffer[i + 1].toInt() and 0xFF
            val b2 = buffer[i + 2].toInt() and 0xFF
            if (b1 != '.'.code || b2 < '0'.code || b2 > '9'.code) continue
            if (b0 < '4'.code || b0 > '9'.code) continue
            val sliceEnd = minOf(buffer.size, i + 100)
            val nul = (i until sliceEnd).firstOrNull { buffer[it] == 0.toByte() } ?: sliceEnd
            val text = String(buffer, i, nul - i, StandardCharsets.UTF_8)
            val kmi = KernelIdentity.kmiOfText(text)
            if (!kmi.isNullOrEmpty()) return kmi
        }
        return null
    }

    /**
     * 解压内核块：统一走 image-core 零外部依赖解码器（覆盖 GZIP / LZ4_LEGACY(+size/+dtb) /
     * LZ4_FRAME / ZSTD / XZ / LZMA / BZIP2 / UNCOMPRESSED_IMG，彻底避免 commons-codec XXHash32 缺失）；
     * 若输入为 HTTP Range 截断的 GZIP 前缀，再回退流式 GZIPInputStream 提取已解压前缀。
     */
    private fun decompressPartial(data: ByteArray): ByteArray? {
        val format = KernelIdentity.formatOf(data)
        if (KernelIdentity.isCompressedFormat(format)) {
            try {
                return KernelCompression.decode(data, format, MAX_DECOMPRESSED_BYTES.toInt())
            } catch (_: Throwable) {
                // Fall through to streaming prefix fallback for partial Range probes (e.g. GZIP).
            }
        }
        return try {
            val stream = when {
                startsWith(data, gzipMagic) -> GZIPInputStream(ByteArrayInputStream(data))
                else -> return null
            }
            stream.use { decompressPrefix(it) }
        } catch (_: Throwable) {
            null
        }
    }

    private fun decompressPrefix(input: InputStream): ByteArray? {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        runCatching {
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                val allowed = (MAX_DECOMPRESSED_BYTES - output.size().toLong()).toInt()
                if (allowed <= 0) break
                output.write(buffer, 0, minOf(read, allowed))
                if (read >= allowed) break
            }
        }
        return if (output.size() > 0) output.toByteArray() else null
    }

    private fun align(value: Long, alignment: Long): Long {
        return (value + alignment - 1) / alignment * alignment
    }

    private fun startsWith(data: ByteArray, magic: ByteArray): Boolean {
        if (data.size < magic.size) return false
        for (i in magic.indices) {
            if (data[i] != magic[i]) return false
        }
        return true
    }

    private fun ByteArray.u32le(pos: Int): Long {
        return (this[pos].toLong() and 0xFF) or
            ((this[pos + 1].toLong() and 0xFF) shl 8) or
            ((this[pos + 2].toLong() and 0xFF) shl 16) or
            ((this[pos + 3].toLong() and 0xFF) shl 24)
    }
}
