package dev.maplesu.image;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Exact original-component bytes as bounded copies from the installed component and literals. */
final class InitBootRecoveryDelta {
    private static final byte[] MAGIC = {'M', 'S', 'U', 'I', 'B', 'D', '0', '1'};
    private static final int HEADER_BYTES = 20, HASH_BITS = 18, STRIDE = 16, MIN_COPY = 32;

    private InitBootRecoveryDelta() {}

    /** Returns null when the encoding does not save bytes. The index always occupies one MiB. */
    static byte[] encode(byte[] original, byte[] installed) throws IOException {
        size(original.length); size(installed.length);
        int[] table = new int[1 << HASH_BITS];
        Arrays.fill(table, -1);
        for (int at = 0; at <= installed.length - MIN_COPY; at += STRIDE) {
            if ((at & 65535) == 0) BootImageRebuilder.cancelled();
            table[hash(installed, at)] = at;
        }
        ByteBuffer out = null;
        int at = 0, anchor = 0, commands = 0, checkpoint = 0;
        while (at <= original.length - MIN_COPY) {
            if (at >= checkpoint) { BootImageRebuilder.cancelled(); checkpoint = at + 65536; }
            int reference = table[hash(original, at)], length = 0;
            if (reference >= 0) {
                int maximum = Math.min(original.length - at, installed.length - reference);
                while (length < maximum && original[at + length] == installed[reference + length]) {
                    length++;
                    if ((length & 65535) == 0) BootImageRebuilder.cancelled();
                }
            }
            if (length < MIN_COPY) { at++; continue; }
            int pending = at - anchor;
            long required = (out == null ? HEADER_BYTES : out.position()) + 9L + (pending == 0 ? 0L : 5L + pending);
            if (required >= original.length) return null;
            if (out == null) {
                out = ByteBuffer.allocate(original.length).order(ByteOrder.LITTLE_ENDIAN);
                out.put(MAGIC).putInt(original.length).putInt(installed.length).putInt(0);
            }
            if (pending > 0) { literal(out, original, anchor, pending); commands++; }
            out.put((byte) 1).putInt(reference).putInt(length); commands++;
            at += length; anchor = at;
        }
        if (out == null) return null;
        if (anchor < original.length) {
            if ((long) out.position() + 5 + original.length - anchor >= original.length) return null;
            literal(out, original, anchor, original.length - anchor); commands++;
        }
        out.putInt(16, commands);
        return Arrays.copyOf(out.array(), out.position());
    }

    static byte[] decode(byte[] encoded, byte[] installed, int originalBytes) throws IOException {
        size(originalBytes); size(installed.length);
        apply(encoded, installed, originalBytes, null);
        byte[] original = new byte[originalBytes];
        apply(encoded, installed, originalBytes, original);
        return original;
    }

    /** Validate all command totals and ranges before allocating from the declared output length. */
    private static void apply(byte[] encoded, byte[] installed, int originalBytes, byte[] original) throws IOException {
        if (encoded.length < HEADER_BYTES || encoded.length >= originalBytes) throw error("SIZE");
        ByteBuffer input = ByteBuffer.wrap(encoded).order(ByteOrder.LITTLE_ENDIAN);
        byte[] magic = new byte[MAGIC.length]; input.get(magic);
        int target = input.getInt(), base = input.getInt(), count = input.getInt();
        if (!Arrays.equals(magic, MAGIC) || target != originalBytes || base != installed.length ||
                count <= 0 || count > input.remaining() / 5) throw error("HEADER");
        int written = 0;
        for (int index = 0; index < count; index++) {
            BootImageRebuilder.cancelled();
            if (input.remaining() < 5) throw error("TRUNCATED");
            int kind = Byte.toUnsignedInt(input.get());
            int offset = 0;
            if (kind == 1) {
                if (input.remaining() < 8) throw error("TRUNCATED");
                offset = input.getInt();
            } else if (kind != 0) throw error("KIND");
            int length = input.getInt();
            if (length <= 0 || length > originalBytes - written) throw error("RANGE");
            if (kind == 1) {
                if (length < MIN_COPY || offset < 0 || offset > installed.length - length) throw error("RANGE");
                if (original != null) System.arraycopy(installed, offset, original, written, length);
            } else {
                if (length > input.remaining()) throw error("TRUNCATED");
                if (original != null) input.get(original, written, length);
                else input.position(input.position() + length);
            }
            written += length;
        }
        if (input.hasRemaining() || written != originalBytes) throw error("LENGTH");
    }

    private static void literal(ByteBuffer out, byte[] original, int start, int length) {
        out.put((byte) 0).putInt(length).put(original, start, length);
    }

    private static int hash(byte[] input, int at) {
        int word = (input[at] & 255) | (input[at + 1] & 255) << 8 |
                (input[at + 2] & 255) << 16 | (input[at + 3] & 255) << 24;
        return (word * 0x9E3779B1) >>> (32 - HASH_BITS);
    }

    private static void size(int length) throws IOException {
        if (length <= 0 || length > RamdiskInspector.MAX_COMPONENT_BYTES) throw error("SIZE");
    }

    private static IOException error(String code) { return new IOException("ULTRA_INIT_BOOT_RECOVERY_DELTA_" + code); }
}
