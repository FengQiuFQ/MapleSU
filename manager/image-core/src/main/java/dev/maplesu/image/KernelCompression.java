package dev.maplesu.image;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/** Bounded, platform-independent codecs. No native libraries or external programs. */
public final class KernelCompression {
    public static final int MAX_KERNEL_BYTES = 128 * 1024 * 1024;
    private static final int BLOCK_SIZE = 8 * 1024 * 1024;
    private static final byte[] LZ4_MAGIC = {2, 33, 76, 24};

    private KernelCompression() {}

    public static byte[] decode(byte[] compressed, String format, int limit) throws IOException {
        cancelled();
        if (limit <= 0 || limit > MAX_KERNEL_BYTES) throw new IOException("INVALID_DECODE_LIMIT");
        switch (format) {
            case "RAW_ARM64": {
                int rawLen = rawArm64Length(compressed);
                if (rawLen > limit) throw new IOException("DECOMPRESSION_LIMIT");
                return Arrays.copyOf(compressed, rawLen);
            }
            case "UNCOMPRESSED_IMG": {
                int rawLen = uncompressedImgKernelLength(compressed);
                if (rawLen > limit) throw new IOException("DECOMPRESSION_LIMIT");
                return Arrays.copyOfRange(compressed, 20, 20 + rawLen);
            }
            case "GZIP":
                try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(compressed))) {
                    return readBounded(in, limit);
                }
            case "LZ4_LEGACY":
                return decodeLegacy(compressed, limit);
            case "LZ4_FRAME":
                return Lz4FrameCodec.decode(compressed, limit);
            case "ZSTD":
                return ZstdCodec.decode(compressed, limit);
            case "XZ":
                return XzCodec.decode(compressed, limit);
            case "LZMA":
                return XzCodec.decodeLzmaAlone(compressed, limit, null);
            case "BZIP2":
                return Bzip2Codec.decode(compressed, limit, null);
            default:
                throw new IOException("UNSUPPORTED_COMPRESSION:" + format);
        }
    }

    /** Verify a complete legacy stream and hash its decoded bytes using at most one block of scratch. */
    public static String decodedLegacySha256(byte[] compressed, int limit) throws IOException {
        cancelled();
        if (limit <= 0 || limit > MAX_KERNEL_BYTES) throw new IOException("INVALID_DECODE_LIMIT");
        byte[] scratch = new byte[Math.min(BLOCK_SIZE, limit)];
        final MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IOException("SHA256_UNAVAILABLE", error);
        }
        legacyBlocks(compressed, limit, scratch, digest, null, null);
        StringBuilder hex = new StringBuilder(64);
        for (byte value : digest.digest()) {
            hex.append(Character.forDigit((value >>> 4) & 15, 16));
            hex.append(Character.forDigit(value & 15, 16));
        }
        return hex.toString();
    }

    /**
     * LZ4 containers share a bounded block compressor. Zstd writes raw blocks and xz writes
     * uncompressed LZMA2 chunks; none of the codecs needs a native library or external program.
     */
    public static byte[] encode(byte[] raw, String format) throws IOException {
        cancelled();
        if (raw.length == 0 || raw.length > MAX_KERNEL_BYTES) throw new IOException("INVALID_KERNEL_SIZE");
        if ("RAW_ARM64".equals(format)) return raw.clone();
        if ("UNCOMPRESSED_IMG".equals(format)) {
            byte[] wrapped = new byte[20 + raw.length];
            byte[] hdr = "UNCOMPRESSED_IMG".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            System.arraycopy(hdr, 0, wrapped, 0, 16);
            for (int i = 0; i < 4; i++) wrapped[16 + i] = (byte) ((raw.length >>> (i * 8)) & 255);
            System.arraycopy(raw, 0, wrapped, 20, raw.length);
            return wrapped;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if ("GZIP".equals(format)) {
            try (GZIPOutputStream gzip = new GZIPOutputStream(out)) {
                for (int offset = 0; offset < raw.length; offset += 64 * 1024) {
                    cancelled();
                    gzip.write(raw, offset, Math.min(64 * 1024, raw.length - offset));
                }
            }
        } else if ("LZ4_LEGACY".equals(format)) {
            out.write(LZ4_MAGIC);
            for (int offset = 0; offset < raw.length; offset += BLOCK_SIZE) {
                cancelled();
                int length = Math.min(BLOCK_SIZE, raw.length - offset);
                byte[] block = Lz4BlockEncoder.encode(raw, offset, length);
                writeU32(out, block.length);
                out.write(block);
            }
        } else if ("LZ4_FRAME".equals(format)) {
            return Lz4FrameCodec.encode(raw);
        } else if ("ZSTD".equals(format)) {
            return ZstdCodec.encode(raw);
        } else if ("XZ".equals(format)) {
            return XzCodec.encode(raw);
        } else if ("LZMA".equals(format)) {
            return XzCodec.encodeLzmaAlone(raw);
        } else if ("BZIP2".equals(format)) {
            return Bzip2Codec.encode(raw);
        } else {
            throw new IOException("UNSUPPORTED_COMPRESSION:" + format);
        }
        return out.toByteArray();
    }

    /** Re-encodes a kernel while retaining bytes after its compressed stream (for example DTBs). */
    public static byte[] encodeKernelComponent(byte[] raw, byte[] original, String format) throws IOException {
        cancelled();
        int[] consumed = {original.length};
        boolean[] lz4SizeTrailer = {false};
        switch (format) {
            case "RAW_ARM64": consumed[0] = rawArm64Length(original); break;
            case "UNCOMPRESSED_IMG": consumed[0] = 20 + uncompressedImgKernelLength(original); break;
            case "GZIP": consumed[0] = gzipMembersEnd(original); break;
            case "LZ4_FRAME": Lz4FrameCodec.decode(original, MAX_KERNEL_BYTES, consumed); break;
            case "XZ": XzCodec.decode(original, MAX_KERNEL_BYTES, consumed); break;
            case "LZMA": XzCodec.decodeLzmaAlone(original, MAX_KERNEL_BYTES, consumed); break;
            case "BZIP2": Bzip2Codec.decode(original, MAX_KERNEL_BYTES, consumed); break;
            case "ZSTD": ZstdCodec.decode(original, MAX_KERNEL_BYTES, consumed); break;
            case "LZ4_LEGACY": legacyBlocks(original, MAX_KERNEL_BYTES, null, null, consumed, lz4SizeTrailer); break;
            default: throw new IOException("UNSUPPORTED_COMPRESSION:" + format);
        }
        int end = consumed[0];
        byte[] encoded = encode(raw, format);
        if (lz4SizeTrailer[0]) {
            int base = encoded.length;
            encoded = Arrays.copyOf(encoded, base + 4);
            for (int i = 0; i < 4; i++) encoded[base + i] = (byte) ((raw.length >>> (i * 8)) & 255);
        }
        if (end == original.length) return encoded;
        byte[] component = Arrays.copyOf(encoded, encoded.length + original.length - end);
        System.arraycopy(original, end, component, encoded.length, original.length - end);
        return component;
    }

    /** Exact raw ARM64 Image byte length before any appended Flattened Device Tree (Image-dtb) tail. */
    public static int rawArm64Length(byte[] input) {
        if (input == null || input.length < 104) return input == null ? 0 : input.length;
        for (int pos = 64; pos <= input.length - 40; pos++) {
            if (input[pos] == (byte) 0xD0 && input[pos + 1] == 0x0D
                    && input[pos + 2] == (byte) 0xFE && input[pos + 3] == (byte) 0xED) {
                if (isValidFdtChain(input, pos)) return pos;
            }
        }
        return input.length;
    }

    private static int uncompressedImgKernelLength(byte[] input) throws IOException {
        if (input == null || input.length < 20 || !KernelIdentity.FORMAT_UNCOMPRESSED_IMG.equals(KernelIdentity.formatOf(input, 0))) {
            throw new IOException("INVALID_UNCOMPRESSED_IMG_HEADER");
        }
        long len = readU32(input, 16);
        if (len <= 0 || len > input.length - 20) throw new IOException("INVALID_UNCOMPRESSED_IMG_SIZE");
        return (int) len;
    }

    /** True iff {@code input[start..input.length)} is one or more valid FDT blobs tiling to EOF. */
    static boolean isValidFdtChain(byte[] input, int start) {
        if (start < 0 || input.length - start < 40) return false;
        int cursor = start;
        int count = 0;
        while (cursor < input.length) {
            if (input.length - cursor < 40) {
                for (int i = cursor; i < input.length; i++) if (input[i] != 0) return false;
                return count > 0;
            }
            if ((input[cursor] & 255) != 0xD0 || (input[cursor + 1] & 255) != 0x0D
                    || (input[cursor + 2] & 255) != 0xFE || (input[cursor + 3] & 255) != 0xED) {
                for (int i = cursor; i < input.length; i++) if (input[i] != 0) return false;
                return count > 0;
            }
            long totalSize = readBeU32(input, cursor + 4);
            long offStruct = readBeU32(input, cursor + 8);
            long offStrings = readBeU32(input, cursor + 12);
            long offRsvMap = readBeU32(input, cursor + 16);
            long version = readBeU32(input, cursor + 20);
            long lastComp = readBeU32(input, cursor + 24);
            if (totalSize < 40 || totalSize > input.length - cursor) return false;
            if (version < 16 || version > 20 || lastComp < 16 || lastComp > version) return false;
            if (offStruct < 40 || offStruct >= totalSize || (offStruct & 3) != 0) return false;
            if (offStrings < 40 || offStrings > totalSize) return false;
            if (offRsvMap < 40 || offRsvMap >= totalSize) return false;
            cursor += (int) totalSize;
            count++;
            // Optional zero alignment padding (up to 16 bytes) between concatenated DTBs.
            int pad = 0;
            while (cursor < input.length && input[cursor] == 0 && pad < 16) {
                cursor++;
                pad++;
            }
        }
        return count > 0;
    }

    private static long readBeU32(byte[] input, int pos) {
        return ((input[pos] & 255L) << 24) | ((input[pos + 1] & 255L) << 16)
                | ((input[pos + 2] & 255L) << 8) | (input[pos + 3] & 255L);
    }

    /** Finds the boundary from deflate consumption, never from a guessed footer or DTB signature. */
    private static int gzipMembersEnd(byte[] input) throws IOException {
        int position = 0, total = 0;
        byte[] buffer = new byte[64 * 1024];
        do {
            cancelled();
            int header = position;
            requireBytes(input, position, 10, "TRUNCATED_GZIP_HEADER");
            int flags = input[position + 3] & 255;
            if ((input[position] & 255) != 31 || (input[position + 1] & 255) != 139
                    || input[position + 2] != 8 || (flags & 224) != 0) {
                throw new IOException("INVALID_GZIP_HEADER");
            }
            position += 10;
            if ((flags & 4) != 0) {
                requireBytes(input, position, 2, "TRUNCATED_GZIP_HEADER");
                int length = (input[position] & 255) | ((input[position + 1] & 255) << 8);
                position += 2;
                requireBytes(input, position, length, "TRUNCATED_GZIP_HEADER");
                position += length;
            }
            for (int flag : new int[]{8, 16}) {
                if ((flags & flag) == 0) continue;
                while (true) {
                    requireBytes(input, position, 1, "TRUNCATED_GZIP_HEADER");
                    if ((position & 65535) == 0) cancelled();
                    if (input[position++] == 0) break;
                }
            }
            CRC32 crc = new CRC32();
            if ((flags & 2) != 0) {
                requireBytes(input, position, 2, "TRUNCATED_GZIP_HEADER");
                crc.update(input, header, position - header);
                int expected = (input[position] & 255) | ((input[position + 1] & 255) << 8);
                if ((crc.getValue() & 65535) != expected) throw new IOException("INVALID_GZIP_HEADER_CRC");
                position += 2;
                crc.reset();
            }
            Inflater inflater = new Inflater(true);
            int size = 0;
            try {
                inflater.setInput(input, position, input.length - position);
                while (!inflater.finished()) {
                    cancelled();
                    int count = inflater.inflate(buffer);
                    if (count > MAX_KERNEL_BYTES - total) throw new IOException("DECOMPRESSION_LIMIT");
                    crc.update(buffer, 0, count);
                    total += count;
                    size += count;
                    if (count == 0 && !inflater.finished()) {
                        if (inflater.needsInput()) throw new IOException("TRUNCATED_GZIP_DATA");
                        throw new IOException("INVALID_GZIP_DATA");
                    }
                }
                position = input.length - inflater.getRemaining();
            } catch (DataFormatException error) {
                throw new IOException("INVALID_GZIP_DATA", error);
            } finally {
                inflater.end();
            }
            requireBytes(input, position, 8, "TRUNCATED_GZIP_TRAILER");
            if (readU32(input, position) != crc.getValue() || readU32(input, position + 4) != size) {
                throw new IOException("INVALID_GZIP_TRAILER");
            }
            position += 8;
        } while (input.length - position >= 2 && (input[position] & 255) == 31
                && (input[position + 1] & 255) == 139);
        if (total == 0) throw new IOException("EMPTY_KERNEL");
        return position;
    }

    private static void requireBytes(byte[] input, int position, int size, String error) throws IOException {
        if (size > input.length - position) throw new IOException(error);
    }

    private static long readU32(byte[] input, int position) {
        return (input[position] & 255L) | ((input[position + 1] & 255L) << 8)
                | ((input[position + 2] & 255L) << 16) | ((input[position + 3] & 255L) << 24);
    }

    static byte[] decodeLegacy(byte[] input, int limit, int[] consumedOut) throws IOException {
        int length = legacyBlocks(input, limit, null, null, consumedOut, null);
        cancelled();
        byte[] output = new byte[length];
        if (legacyBlocks(input, length, output, null, null, null) != length) {
            throw new IOException("INVALID_LZ4_DECODED_SIZE");
        }
        return output;
    }

    private static byte[] decodeLegacy(byte[] input, int limit) throws IOException {
        return decodeLegacy(input, limit, null);
    }

    /** A null output validates the same block grammar without retaining decoded bytes. */
    private static int legacyBlocks(byte[] input, int limit, byte[] output, MessageDigest digest,
                                    int[] consumedOut, boolean[] hasSizeTrailerOut) throws IOException {
        if (input.length < 4 || input[0] != LZ4_MAGIC[0] || input[1] != LZ4_MAGIC[1]
                || input[2] != LZ4_MAGIC[2] || input[3] != LZ4_MAGIC[3]) {
            throw new IOException("INVALID_LZ4_MAGIC");
        }
        int position = 4, count = 0;
        while (position < input.length) {
            cancelled();
            if (count > 0 && isValidFdtChain(input, position)) {
                break;
            }
            if (input.length - position < 4) throw new IOException("TRUNCATED_LZ4_BLOCK_HEADER");
            long size = (input[position] & 255L) | ((input[position + 1] & 255L) << 8)
                    | ((input[position + 2] & 255L) << 16) | ((input[position + 3] & 255L) << 24);
            if (count > 0 && size == (count & 0xFFFFFFFFL)
                    && (position + 4 == input.length || isValidFdtChain(input, position + 4))) {
                position += 4;
                if (hasSizeTrailerOut != null) hasSizeTrailerOut[0] = true;
                break;
            }
            position += 4;
            if (count > 0 && size == 0x184C2102L) {
                continue;
            }
            if (count > 0 && size == 0) {
                for (int i = position; i < input.length; i++) {
                    if (input[i] != 0) throw new IOException("INVALID_LZ4_BLOCK_SIZE");
                }
                position = input.length;
                break;
            }
            if (size == 0 || size > BLOCK_SIZE + BLOCK_SIZE / 255 + 16
                    || size > input.length - position) throw new IOException("INVALID_LZ4_BLOCK_SIZE");
            int decoded = decodeBlock(input, position, (int) size, Math.min(BLOCK_SIZE, limit - count),
                    output, digest == null ? count : 0);
            if (digest != null) digest.update(output, 0, decoded);
            count += decoded;
            position += (int) size;
        }
        if (count == 0) throw new IOException("EMPTY_KERNEL");
        if (consumedOut != null) consumedOut[0] = position;
        return count;
    }

    private static int decodeBlock(byte[] input, int start, int size, int limit,
                                   byte[] output, int outputOffset) throws IOException {
        int in = start, end = start + size, count = 0;
        while (in < end) {
            cancelled();
            int token = input[in++] & 255;
            int literals = token >>> 4;
            if (literals == 15) {
                int next;
                do {
                    if ((in & 65535) == 0) cancelled();
                    if (in == end) throw new IOException("TRUNCATED_LZ4_LENGTH");
                    next = input[in++] & 255;
                    if (literals > limit - next) throw new IOException("DECOMPRESSION_LIMIT");
                    literals += next;
                } while (next == 255);
            }
            if (literals > end - in) throw new IOException("TRUNCATED_LZ4_LITERALS");
            if (literals > limit - count) throw new IOException("DECOMPRESSION_LIMIT");
            if (output != null) System.arraycopy(input, in, output, outputOffset + count, literals);
            in += literals;
            count += literals;
            if (in == end) break;
            if (end - in < 2) throw new IOException("TRUNCATED_LZ4_OFFSET");
            int distance = (input[in] & 255) | ((input[in + 1] & 255) << 8);
            in += 2;
            if (distance == 0 || distance > count) throw new IOException("INVALID_LZ4_OFFSET");
            int match = (token & 15) + 4;
            if ((token & 15) == 15) {
                int next;
                do {
                    if ((in & 65535) == 0) cancelled();
                    if (in == end) throw new IOException("TRUNCATED_LZ4_LENGTH");
                    next = input[in++] & 255;
                    if (match > limit - next) throw new IOException("DECOMPRESSION_LIMIT");
                    match += next;
                } while (next == 255);
            }
            if (match > limit - count) throw new IOException("DECOMPRESSION_LIMIT");
            if (output == null) {
                count += match;
            } else if (distance >= match) {
                int remaining = match;
                while (remaining > 0) {
                    cancelled();
                    int chunk = Math.min(remaining, 65536);
                    System.arraycopy(output, outputOffset + count - distance, output, outputOffset + count, chunk);
                    count += chunk;
                    remaining -= chunk;
                }
            } else {
                for (int i = 0; i < match; i++) {
                    if ((i & 65535) == 0) cancelled();
                    output[outputOffset + count] = output[outputOffset + count - distance];
                    count++;
                }
            }
        }
        if (count == 0) throw new IOException("EMPTY_LZ4_BLOCK");
        return count;
    }

    private static byte[] readBounded(InputStream in, int limit) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[64 * 1024];
        int count;
        while ((count = in.read(buffer)) != -1) {
            cancelled();
            if (count > limit - out.size()) throw new IOException("DECOMPRESSION_LIMIT");
            out.write(buffer, 0, count);
        }
        if (out.size() == 0) throw new IOException("EMPTY_KERNEL");
        return out.toByteArray();
    }

    private static void writeU32(ByteArrayOutputStream out, int value) {
        for (int i = 0; i < 4; i++) out.write((value >>> (i * 8)) & 255);
    }

    private static void cancelled() throws IOException {
        if (Thread.currentThread().isInterrupted()) throw new IOException("CANCELLED");
    }
}
