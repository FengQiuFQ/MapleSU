package dev.maplesu.image;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;

/** Real legacy blocks exercise exact allocation, structural validation and decoded hashing. */
public final class KernelCompressionLegacyTest {
    private static final int BLOCK = 8 * 1024 * 1024;
    private static int checks;

    private KernelCompressionLegacyTest() {}

    static int check() throws Exception {
        int before = checks;
        for (int length : new int[]{1, 15, 270, 65537, BLOCK + 17}) {
            byte[] raw = new byte[length];
            new Random(length).nextBytes(raw);
            byte[] compressed = KernelCompression.encode(raw, "LZ4_LEGACY");
            byte[] frozen = compressed.clone();
            require(Arrays.equals(raw, KernelCompression.decode(compressed, "LZ4_LEGACY", length)), "round trip " + length);
            require(sha256(raw).equals(KernelCompression.decodedLegacySha256(compressed, length)), "decoded digest " + length);
            require(Arrays.equals(frozen, compressed), "input changed");
        }
        byte[] overlapping = stream(new byte[]{0x1f, 'a', 1, 0, 10, 0x50, 'b', 'c', 'd', 'e', 'f'});
        byte[] expected = new byte[35];
        Arrays.fill(expected, 0, 30, (byte) 'a');
        System.arraycopy(new byte[]{'b', 'c', 'd', 'e', 'f'}, 0, expected, 30, 5);
        require(Arrays.equals(expected, KernelCompression.decode(overlapping, "LZ4_LEGACY", 35)), "overlapping match");
        require(sha256(expected).equals(KernelCompression.decodedLegacySha256(overlapping, 35)), "overlap digest");

        rejects(new byte[4], "INVALID_LZ4_MAGIC");
        rejects(new byte[]{2, 33, 76, 24}, "EMPTY_KERNEL");
        rejects(new byte[]{2, 33, 76, 24, 1}, "TRUNCATED_LZ4_BLOCK_HEADER");
        rejects(new byte[]{2, 33, 76, 24, 0, 0, 0, 0}, "INVALID_LZ4_BLOCK_SIZE");
        rejects(new byte[]{2, 33, 76, 24, -1, -1, -1, -1}, "INVALID_LZ4_BLOCK_SIZE");
        rejects(new byte[]{2, 33, 76, 24, 2, 0, 0, 0, 0}, "INVALID_LZ4_BLOCK_SIZE");
        rejects(stream(new byte[]{0}), "EMPTY_LZ4_BLOCK");
        rejects(stream(new byte[]{0x10, 'a', 0, 0}), "INVALID_LZ4_OFFSET");
        rejects(stream(new byte[]{0x10, 'a', 2, 0}), "INVALID_LZ4_OFFSET");
        rejects(stream(new byte[]{(byte) 0xf0}), "TRUNCATED_LZ4_LENGTH");
        rejects(stream(new byte[]{0x50, 1}), "TRUNCATED_LZ4_LITERALS");
        rejects(stream(new byte[]{0x10, 'a', 1}), "TRUNCATED_LZ4_OFFSET");
        rejects(stream(new byte[]{0x1f, 'a', 1, 0}), "TRUNCATED_LZ4_LENGTH");
        // Block history resets even though the final result is one shared array.
        rejects(stream(new byte[]{0x10, 'a'}, new byte[]{0, 1, 0}), "INVALID_LZ4_OFFSET");
        // A valid prefix must not hide a malformed tail in either decode or digest.
        rejects(stream(new byte[]{0x10, 'a'}, new byte[]{0x10, 'b', 0, 0}), "INVALID_LZ4_OFFSET");
        rejects(stream(repeatedBlock(BLOCK + 1)), "DECOMPRESSION_LIMIT");
        byte[] block = repeatedBlock(BLOCK);
        byte[][] seventeen = new byte[17][];
        Arrays.fill(seventeen, block);
        rejects(stream(seventeen), "DECOMPRESSION_LIMIT");

        byte[] twoBlocks = stream(new byte[]{0x10, 'a'}, new byte[]{0x10, 'b'});
        rejected(() -> KernelCompression.decode(twoBlocks, "LZ4_LEGACY", 1), "DECOMPRESSION_LIMIT");
        rejected(() -> KernelCompression.decodedLegacySha256(twoBlocks, 1), "DECOMPRESSION_LIMIT");
        for (int limit : new int[]{0, -1, KernelCompression.MAX_KERNEL_BYTES + 1}) {
            rejected(() -> KernelCompression.decode(twoBlocks, "LZ4_LEGACY", limit), "INVALID_DECODE_LIMIT");
            rejected(() -> KernelCompression.decodedLegacySha256(twoBlocks, limit), "INVALID_DECODE_LIMIT");
        }
        for (Checked operation : new Checked[]{
                () -> KernelCompression.decode(overlapping, "LZ4_LEGACY", 35),
                () -> KernelCompression.decodedLegacySha256(overlapping, 35),
                () -> KernelCompression.encodeKernelComponent(new byte[]{1}, overlapping, "LZ4_LEGACY")}) {
            Thread.currentThread().interrupt();
            try {
                rejected(operation, "CANCELLED");
                require(Thread.currentThread().isInterrupted(), "interrupt flag was cleared");
            } finally {
                Thread.interrupted();
            }
        }
        return checks - before;
    }

    private static void rejects(byte[] input, String code) throws Exception {
        rejected(() -> KernelCompression.decode(input, "LZ4_LEGACY", KernelCompression.MAX_KERNEL_BYTES), code);
        rejected(() -> KernelCompression.decodedLegacySha256(input, KernelCompression.MAX_KERNEL_BYTES), code);
        rejected(() -> KernelCompression.encodeKernelComponent(new byte[]{1}, input, "LZ4_LEGACY"), code);
    }

    private interface Checked { void run() throws Exception; }

    private static void rejected(Checked operation, String code) throws Exception {
        try {
            operation.run();
            throw new AssertionError("Accepted malformed stream: " + code);
        } catch (IOException error) {
            require(code.equals(error.getMessage()), code + " != " + error.getMessage());
        }
    }

    private static byte[] repeatedBlock(int length) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x1f); out.write('a'); out.write(1); out.write(0);
        int extra = length - 1 - 5 - 19;
        while (extra >= 255) { out.write(255); extra -= 255; }
        out.write(extra);
        out.write(0x50);
        for (int i = 0; i < 5; i++) out.write('a');
        return out.toByteArray();
    }

    private static byte[] stream(byte[]... blocks) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(new byte[]{2, 33, 76, 24});
        for (byte[] block : blocks) {
            for (int i = 0; i < 4; i++) out.write((block.length >>> (i * 8)) & 255);
            out.write(block);
        }
        return out.toByteArray();
    }

    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static void require(boolean value, String message) {
        if (!value) throw new AssertionError(message);
        checks++;
    }

    public static void main(String[] args) throws Exception {
        System.out.println("PASS " + check() + " legacy codec checks");
    }
}
