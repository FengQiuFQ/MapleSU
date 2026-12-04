package dev.maplesu.image;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

/** Run each pressure case in a fresh -Xmx256m JVM; never catches OOM or forces collection. */
public final class KernelCompressionLegacyMemoryTest {
    private static final int RAW_BYTES = 40 * 1024 * 1024 + 4099;
    private static volatile byte[] retained;

    private static byte value(int position) { return (byte) (position * 31 + (position >>> 12)); }

    public static void main(String[] args) throws Exception {
        Path fixture = Path.of(args[1]);
        if ("fixture".equals(args[0])) {
            byte[] raw = new byte[RAW_BYTES];
            for (int i = 0; i < raw.length; i++) raw[i] = value(i);
            byte[] encoded = KernelCompression.encode(raw, "LZ4_LEGACY");
            Files.write(fixture, encoded);
            System.out.println("FIXTURE raw=" + raw.length + " encoded=" + encoded.length + " sha256=" + sha256(raw));
            return;
        }
        retained = new byte[Integer.parseInt(args[2]) * 1024 * 1024];
        Arrays.fill(retained, (byte) 0x5a);
        byte[] encoded = Files.readAllBytes(fixture);
        String actual;
        if ("component".equals(args[0])) {
            byte[] replacement = new byte[4096];
            Arrays.fill(replacement, (byte) 37);
            byte[] component = KernelCompression.encodeKernelComponent(replacement, encoded, "LZ4_LEGACY");
            if (!Arrays.equals(replacement, KernelCompression.decode(component, "LZ4_LEGACY", replacement.length)))
                throw new AssertionError("component changed replacement");
            actual = sha256(component);
        } else if ("digest".equals(args[0])) {
            // Reflection lets the identical pressure fixture compile against the old API too.
            actual = (String) KernelCompression.class.getMethod("decodedLegacySha256", byte[].class, int.class)
                .invoke(null, encoded, RAW_BYTES);
            if (!expectedDigest().equals(actual)) throw new AssertionError("decoded digest differs");
        } else {
            byte[] raw = KernelCompression.decode(encoded, "LZ4_LEGACY", KernelCompression.MAX_KERNEL_BYTES);
            if (raw.length != RAW_BYTES) throw new AssertionError("decoded size differs");
            for (int i = 0; i < raw.length; i++) if (raw[i] != value(i))
                throw new AssertionError("decoded byte differs at " + i);
            actual = sha256(raw);
            if (!expectedDigest().equals(actual)) throw new AssertionError("decoded digest differs");
        }
        if (retained.length != 0 && (retained[0] != 0x5a || retained[retained.length - 1] != 0x5a))
            throw new AssertionError("background lost");
        System.out.println("PASS " + args[0] + " raw=" + RAW_BYTES + " retained=" + retained.length
            + " maxHeap=" + Runtime.getRuntime().maxMemory() + " sha256=" + actual);
    }

    private static String expectedDigest() throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[65536];
        for (int at = 0; at < RAW_BYTES; at += buffer.length) {
            int size = Math.min(buffer.length, RAW_BYTES - at);
            for (int i = 0; i < size; i++) buffer[i] = value(at + i);
            digest.update(buffer, 0, size);
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
}
