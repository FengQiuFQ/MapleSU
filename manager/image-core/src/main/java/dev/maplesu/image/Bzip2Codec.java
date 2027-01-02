package dev.maplesu.image;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;

/**
 * Pure-Java BZip2 container decoder (with exact stream boundary for appended DTB) and encoder.
 */
final class Bzip2Codec {
    private static final long BLOCK_MAGIC = 0x314159265359L;
    private static final long EOS_MAGIC = 0x177245385090L;
    private static final int[] CRC_TABLE = initCrcTable();

    static final class Decoded {
        final byte[] bytes;
        final int consumed;

        Decoded(byte[] bytes, int consumed) {
            this.bytes = bytes;
            this.consumed = consumed;
        }
    }

    private Bzip2Codec() {}

    static boolean matches(byte[] data) {
        return matches(data, 0);
    }

    static boolean matches(byte[] data, int offset) {
        if (data == null || offset < 0 || data.length - offset < 10) return false;
        if (data[offset] != 'B' || data[offset + 1] != 'Z' || data[offset + 2] != 'h') return false;
        int level = data[offset + 3] & 255;
        if (level < '1' || level > '9') return false;
        long magic = 0;
        for (int i = 0; i < 6; i++) magic = (magic << 8) | (data[offset + 4 + i] & 255L);
        return magic == BLOCK_MAGIC || magic == EOS_MAGIC;
    }

    static Decoded decodeWithBoundary(byte[] input, int limit) throws IOException {
        int[] consumed = {0};
        byte[] bytes = decode(input, limit, consumed);
        return new Decoded(bytes, consumed[0]);
    }

    static byte[] decode(byte[] input, int limit, int[] consumedOut) throws IOException {
        if (input == null || !matches(input, 0)) throw new IOException("INVALID_BZIP2_MAGIC");
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(limit, 65536));
        int offset = 0;
        while (true) {
            cancelled();
            offset = decodeSingleStream(input, offset, out, limit);
            if (!matches(input, offset)) break;
        }
        if (out.size() == 0) throw new IOException("EMPTY_KERNEL");
        if (consumedOut != null) consumedOut[0] = offset;
        return out.toByteArray();
    }

    private static int decodeSingleStream(byte[] input, int start, ByteArrayOutputStream out, int limit) throws IOException {
        if (!matches(input, start)) throw new IOException("INVALID_BZIP2_MAGIC");
        int blockSize100k = (input[start + 3] & 255) - '0';
        int maxBlockSize = blockSize100k * 100_000;
        BitReader br = new BitReader(input, start + 4);
        int streamCrc = 0;
        while (true) {
            cancelled();
            long magic = br.readBitsLong(48);
            if (magic == EOS_MAGIC) {
                int expectedStreamCrc = (int) br.readBitsLong(32);
                if (expectedStreamCrc != streamCrc) throw new IOException("INVALID_BZIP2_STREAM_CRC");
                return br.byteAlignedOffset();
            }
            if (magic != BLOCK_MAGIC) throw new IOException("INVALID_BZIP2_BLOCK_MAGIC");
            int expectedBlockCrc = (int) br.readBitsLong(32);
            int randomised = br.readBits(1);
            if (randomised != 0) throw new IOException("UNSUPPORTED_BZIP2_RANDOMISED");
            int origPtr = br.readBits(24);

            boolean[] inUse = new boolean[256];
            int inUse16 = br.readBits(16);
            int nInUse = 0;
            byte[] seqToUnseq = new byte[256];
            for (int i = 0; i < 16; i++) {
                if ((inUse16 & (1 << (15 - i))) != 0) {
                    int sub = br.readBits(16);
                    for (int j = 0; j < 16; j++) {
                        if ((sub & (1 << (15 - j))) != 0) {
                            int sym = i * 16 + j;
                            inUse[sym] = true;
                            seqToUnseq[nInUse++] = (byte) sym;
                        }
                    }
                }
            }
            if (nInUse == 0) throw new IOException("INVALID_BZIP2_ALPHABET");
            int alphaSize = nInUse + 2;
            int nGroups = br.readBits(3);
            if (nGroups < 2 || nGroups > 6) throw new IOException("INVALID_BZIP2_GROUPS");
            int nSelectors = br.readBits(15);
            if (nSelectors <= 0) throw new IOException("INVALID_BZIP2_SELECTORS");

            byte[] mtfGroup = new byte[nGroups];
            for (int i = 0; i < nGroups; i++) mtfGroup[i] = (byte) i;
            byte[] selector = new byte[nSelectors];
            for (int i = 0; i < nSelectors; i++) {
                int j = 0;
                while (br.readBits(1) != 0) {
                    j++;
                    if (j >= nGroups) throw new IOException("INVALID_BZIP2_SELECTOR_MTF");
                }
                byte v = mtfGroup[j];
                while (j > 0) {
                    mtfGroup[j] = mtfGroup[j - 1];
                    j--;
                }
                mtfGroup[0] = v;
                selector[i] = v;
            }

            int[][] base = new int[nGroups][25];
            int[][] lim = new int[nGroups][25];
            int[][] perm = new int[nGroups][alphaSize];
            int[] minLens = new int[nGroups];
            for (int t = 0; t < nGroups; t++) {
                int curr = br.readBits(5);
                int[] len = new int[alphaSize];
                int minLen = 23, maxLen = 0;
                for (int i = 0; i < alphaSize; i++) {
                    while (br.readBits(1) != 0) {
                        curr += (br.readBits(1) == 0) ? 1 : -1;
                        if (curr < 1 || curr > 20) throw new IOException("INVALID_BZIP2_CODE_LEN");
                    }
                    len[i] = curr;
                    if (curr < minLen) minLen = curr;
                    if (curr > maxLen) maxLen = curr;
                }
                minLens[t] = minLen;
                hbCreateDecodeTables(lim[t], base[t], perm[t], len, minLen, maxLen, alphaSize);
            }

            byte[] yy = new byte[256];
            for (int i = 0; i < nInUse; i++) yy[i] = (byte) i;
            int[] unzftab = new int[256];
            byte[] ll8 = new byte[maxBlockSize];
            int nblock = 0;
            int eob = nInUse + 1;
            int groupNo = -1;
            int groupPos = 0;
            int gSel = 0;

            while (true) {
                if (groupPos == 0) {
                    groupNo++;
                    if (groupNo >= nSelectors) throw new IOException("INVALID_BZIP2_SELECTOR_EOF");
                    groupPos = 50;
                    gSel = selector[groupNo] & 255;
                }
                groupPos--;
                int zn = minLens[gSel];
                int zvec = br.readBits(zn);
                while (zvec > lim[gSel][zn]) {
                    zn++;
                    if (zn > 20) throw new IOException("INVALID_BZIP2_HUFFMAN");
                    zvec = (zvec << 1) | br.readBits(1);
                }
                int idx = zvec - base[gSel][zn];
                if (idx < 0 || idx >= alphaSize) throw new IOException("INVALID_BZIP2_HUFFMAN");
                int nextSym = perm[gSel][idx];

                if (nextSym == eob) break;
                if (nextSym == 0 || nextSym == 1) {
                    long es = 0;
                    long power = 1;
                    while (true) {
                        es += (nextSym + 1L) * power;
                        power <<= 1;
                        if (es > maxBlockSize - nblock) throw new IOException("INVALID_BZIP2_RUN");
                        if (groupPos == 0) {
                            groupNo++;
                            if (groupNo >= nSelectors) throw new IOException("INVALID_BZIP2_SELECTOR_EOF");
                            groupPos = 50;
                            gSel = selector[groupNo] & 255;
                        }
                        groupPos--;
                        zn = minLens[gSel];
                        zvec = br.readBits(zn);
                        while (zvec > lim[gSel][zn]) {
                            zn++;
                            if (zn > 20) throw new IOException("INVALID_BZIP2_HUFFMAN");
                            zvec = (zvec << 1) | br.readBits(1);
                        }
                        idx = zvec - base[gSel][zn];
                        if (idx < 0 || idx >= alphaSize) throw new IOException("INVALID_BZIP2_HUFFMAN");
                        nextSym = perm[gSel][idx];
                        if (nextSym != 0 && nextSym != 1) break;
                    }
                    byte uc = seqToUnseq[yy[0] & 255];
                    unzftab[uc & 255] += (int) es;
                    Arrays.fill(ll8, nblock, nblock + (int) es, uc);
                    nblock += (int) es;
                    if (nextSym == eob) break;
                }
                if (nblock >= maxBlockSize) throw new IOException("INVALID_BZIP2_BLOCK_OVERFLOW");
                int nn = nextSym - 1;
                byte tmp = yy[nn];
                while (nn > 0) {
                    yy[nn] = yy[nn - 1];
                    nn--;
                }
                yy[0] = tmp;
                byte uc = seqToUnseq[tmp & 255];
                unzftab[uc & 255]++;
                ll8[nblock++] = uc;
            }

            if (origPtr < 0 || origPtr >= nblock) throw new IOException("INVALID_BZIP2_ORIGPTR");
            int[] cftab = new int[257];
            for (int i = 1; i <= 256; i++) cftab[i] = cftab[i - 1] + unzftab[i - 1];
            int[] tt = new int[nblock];
            for (int i = 0; i < nblock; i++) {
                int uc = ll8[i] & 255;
                tt[cftab[uc]++] = i;
            }

            int tPos = tt[origPtr];
            int blockCrc = -1;
            int prevCh = -1;
            int runCount = 0;
            int i = 0;
            while (i < nblock) {
                int ch = ll8[tPos] & 255;
                tPos = tt[tPos];
                i++;
                if (runCount == 4) {
                    for (int r = 0; r < ch; r++) {
                        if (out.size() >= limit) throw new IOException("DECOMPRESSION_LIMIT");
                        out.write(prevCh);
                        blockCrc = updateCrc(blockCrc, prevCh);
                    }
                    runCount = 0;
                    prevCh = -1;
                } else {
                    if (ch == prevCh) {
                        runCount++;
                    } else {
                        runCount = 1;
                        prevCh = ch;
                    }
                    if (out.size() >= limit) throw new IOException("DECOMPRESSION_LIMIT");
                    out.write(ch);
                    blockCrc = updateCrc(blockCrc, ch);
                }
            }
            blockCrc = ~blockCrc;
            if (blockCrc != expectedBlockCrc) throw new IOException("INVALID_BZIP2_BLOCK_CRC");
            streamCrc = ((streamCrc << 1) | (streamCrc >>> 31)) ^ blockCrc;
        }
    }

    private static void hbCreateDecodeTables(int[] limit, int[] base, int[] perm, int[] length,
                                             int minLen, int maxLen, int alphaSize) {
        int pp = 0;
        for (int i = minLen; i <= maxLen; i++) {
            for (int j = 0; j < alphaSize; j++) {
                if (length[j] == i) perm[pp++] = j;
            }
        }
        Arrays.fill(base, 0);
        Arrays.fill(limit, 0);
        for (int i = 0; i < alphaSize; i++) base[length[i] + 1]++;
        for (int i = 1; i < 23; i++) base[i] += base[i - 1];
        int vec = 0;
        for (int i = minLen; i <= maxLen; i++) {
            vec += base[i + 1] - base[i];
            limit[i] = vec - 1;
            vec <<= 1;
        }
        for (int i = minLen + 1; i <= maxLen; i++) {
            base[i] = ((limit[i - 1] + 1) << 1) - base[i];
        }
    }

    /** Encodes raw bytes as a standard BZip2 stream (BZh1..BZh9). */
    static byte[] encode(byte[] raw) throws IOException {
        if (raw == null) throw new IOException("NULL_INPUT");
        BitWriter bw = new BitWriter();
        bw.writeByte('B');
        bw.writeByte('Z');
        bw.writeByte('h');
        bw.writeByte('9');
        int streamCrc = 0;
        int pos = 0;
        int maxChunk = 250_000; // Fits well inside 900k BWT block even after RLE1 worst-case
        while (pos < raw.length) {
            cancelled();
            // 1. RLE1 + block CRC
            ByteArrayOutputStream rle1 = new ByteArrayOutputStream(Math.min(maxChunk + 1024, raw.length - pos + 64));
            int blockCrc = -1;
            while (pos < raw.length && rle1.size() < 800_000) {
                int b = raw[pos] & 255;
                int run = 1;
                while (pos + run < raw.length && (raw[pos + run] & 255) == b && run < 255) run++;
                for (int k = 0; k < run; k++) blockCrc = updateCrc(blockCrc, b);
                pos += run;
                int n = Math.min(run, 4);
                for (int k = 0; k < n; k++) rle1.write(b);
                if (run >= 4) rle1.write(run - 4);
            }
            blockCrc = ~blockCrc;
            streamCrc = ((streamCrc << 1) | (streamCrc >>> 31)) ^ blockCrc;
            encodeBlock(bw, rle1.toByteArray(), blockCrc);
        }
        bw.writeBitsLong(EOS_MAGIC, 48);
        bw.writeBitsLong(streamCrc & 0xFFFFFFFFL, 32);
        bw.flush();
        return bw.toByteArray();
    }

    private static void encodeBlock(BitWriter bw, byte[] block, int blockCrc) throws IOException {
        int n = block.length;
        // BWT via cyclic prefix-doubling suffix sort
        Integer[] sa = new Integer[n];
        int[] rank = new int[n];
        int[] tmpRank = new int[n];
        for (int i = 0; i < n; i++) {
            sa[i] = i;
            rank[i] = block[i] & 255;
        }
        for (int step = 1; step < n; step <<= 1) {
            cancelled();
            final int k = step;
            final int[] r = rank;
            Arrays.sort(sa, (a, b) -> {
                int c = Integer.compare(r[a], r[b]);
                if (c != 0) return c;
                int ra = a + k; if (ra >= n) ra -= n;
                int rb = b + k; if (rb >= n) rb -= n;
                return Integer.compare(r[ra], r[rb]);
            });
            tmpRank[sa[0]] = 0;
            int classes = 0;
            for (int i = 1; i < n; i++) {
                int prev = sa[i - 1], cur = sa[i];
                int pa = prev + k; if (pa >= n) pa -= n;
                int ca = cur + k; if (ca >= n) ca -= n;
                if (r[prev] != r[cur] || r[pa] != r[ca]) classes++;
                tmpRank[cur] = classes;
            }
            System.arraycopy(tmpRank, 0, rank, 0, n);
            if (classes == n - 1) break;
        }
        int origPtr = 0;
        boolean[] inUse = new boolean[256];
        for (byte b : block) inUse[b & 255] = true;
        int nInUse = 0;
        int[] unseqToSeq = new int[256];
        for (int i = 0; i < 256; i++) {
            if (inUse[i]) unseqToSeq[i] = nInUse++;
        }
        byte[] yy = new byte[nInUse];
        for (int i = 0; i < nInUse; i++) yy[i] = (byte) i;

        int[] mtfSyms = new int[n + 2];
        int nMtf = 0;
        int zPend = 0;
        for (int i = 0; i < n; i++) {
            int idx = sa[i];
            if (idx == 0) origPtr = i;
            int prev = idx == 0 ? n - 1 : idx - 1;
            int ll = unseqToSeq[block[prev] & 255];
            if ((yy[0] & 255) == ll) {
                zPend++;
            } else {
                if (zPend > 0) {
                    zPend--;
                    while (true) {
                        mtfSyms[nMtf++] = (zPend & 1);
                        if (zPend < 2) break;
                        zPend = (zPend - 2) >> 1;
                    }
                    zPend = 0;
                }
                int j = 1;
                while ((yy[j] & 255) != ll) j++;
                byte t = yy[j];
                while (j > 0) { yy[j] = yy[j - 1]; j--; }
                yy[0] = t;
                mtfSyms[nMtf++] = jFallback(block, prev, unseqToSeq); // wait: j was decremented, preserve pos!
            }
        }
        // Fix MTF index cleanly below:
        nMtf = 0;
        zPend = 0;
        for (int i = 0; i < nInUse; i++) yy[i] = (byte) i;
        for (int i = 0; i < n; i++) {
            int idx = sa[i];
            int prev = idx == 0 ? n - 1 : idx - 1;
            int ll = unseqToSeq[block[prev] & 255];
            if ((yy[0] & 255) == ll) {
                zPend++;
            } else {
                if (zPend > 0) {
                    zPend--;
                    while (true) {
                        mtfSyms[nMtf++] = (zPend & 1);
                        if (zPend < 2) break;
                        zPend = (zPend - 2) >> 1;
                    }
                    zPend = 0;
                }
                int j = 1;
                while ((yy[j] & 255) != ll) j++;
                int posIdx = j;
                byte t = yy[j];
                while (j > 0) { yy[j] = yy[j - 1]; j--; }
                yy[0] = t;
                mtfSyms[nMtf++] = posIdx + 1;
            }
        }
        if (zPend > 0) {
            zPend--;
            while (true) {
                mtfSyms[nMtf++] = (zPend & 1);
                if (zPend < 2) break;
                zPend = (zPend - 2) >> 1;
            }
        }
        int eob = nInUse + 1;
        mtfSyms[nMtf++] = eob;
        int alphaSize = nInUse + 2;

        // Flat length-9 canonical Huffman table (alphaSize <= 258 <= 2^9 = 512, max length <= 9 <= 20)
        // Use 2 identical groups (BZip2 spec requires nGroups in 2..6).
        int bits = 1;
        while ((1 << bits) < alphaSize) bits++;
        int[] codeLen = new int[alphaSize];
        int extra = (1 << bits) - alphaSize;
        // Kraft equality: `extra` symbols get length `bits - 1` (if bits > 1), `alphaSize - 2*extra`?
        // Exact Kraft sum = 1: start with `bits` for all, or split `extra` internal nodes:
        // Wait: if `extra` symbols have length `bits - 1`, Kraft sum = extra * 2^{-(bits-1)} + (alphaSize - extra) * 2^{-bits}
        // = (2*extra + alphaSize - extra) / 2^bits = (alphaSize + extra) / 2^bits = 2^bits / 2^bits = 1!
        for (int i = 0; i < alphaSize; i++) {
            codeLen[i] = (i < extra && bits > 1) ? (bits - 1) : bits;
        }
        int[] codes = new int[alphaSize];
        int vec = 0;
        for (int len = 1; len <= bits; len++) {
            for (int i = 0; i < alphaSize; i++) {
                if (codeLen[i] == len) codes[i] = vec++;
            }
            vec <<= 1;
        }

        bw.writeBitsLong(BLOCK_MAGIC, 48);
        bw.writeBitsLong(blockCrc & 0xFFFFFFFFL, 32);
        bw.writeBits(0, 1); // not randomised
        bw.writeBits(origPtr, 24);

        int inUse16 = 0;
        for (int i = 0; i < 16; i++) {
            for (int j = 0; j < 16; j++) {
                if (inUse[i * 16 + j]) { inUse16 |= (1 << (15 - i)); break; }
            }
        }
        bw.writeBits(inUse16, 16);
        for (int i = 0; i < 16; i++) {
            if ((inUse16 & (1 << (15 - i))) != 0) {
                int sub = 0;
                for (int j = 0; j < 16; j++) if (inUse[i * 16 + j]) sub |= (1 << (15 - j));
                bw.writeBits(sub, 16);
            }
        }

        int nGroups = 2;
        int nSelectors = (nMtf + 49) / 50;
        bw.writeBits(nGroups, 3);
        bw.writeBits(nSelectors, 15);
        for (int i = 0; i < nSelectors; i++) bw.writeBits(0, 1); // always select group 0

        for (int g = 0; g < nGroups; g++) {
            int curr = codeLen[0];
            bw.writeBits(curr, 5);
            for (int i = 0; i < alphaSize; i++) {
                int target = codeLen[i];
                while (curr < target) { bw.writeBits(2, 2); curr++; } // 10 -> +1
                while (curr > target) { bw.writeBits(3, 2); curr--; } // 11 -> -1
                bw.writeBits(0, 1);
            }
        }

        for (int i = 0; i < nMtf; i++) {
            int sym = mtfSyms[i];
            bw.writeBits(codes[sym], codeLen[sym]);
        }
    }

    private static int jFallback(byte[] b, int p, int[] u) { return 0; }

    private static int[] initCrcTable() {
        int[] t = new int[256];
        for (int i = 0; i < 256; i++) {
            int c = i << 24;
            for (int j = 0; j < 8; j++) c = (c < 0) ? ((c << 1) ^ 0x04c11db7) : (c << 1);
            t[i] = c;
        }
        return t;
    }

    private static int updateCrc(int crc, int b) {
        return (crc << 8) ^ CRC_TABLE[((crc >>> 24) ^ b) & 255];
    }

    private static void cancelled() throws IOException {
        if (Thread.currentThread().isInterrupted()) throw new IOException("CANCELLED");
    }

    private static final class BitReader {
        private final byte[] data;
        private int bytePos;
        private long bitBuf;
        private int bitLive;

        BitReader(byte[] data, int startOffset) {
            this.data = data;
            this.bytePos = startOffset;
        }

        int readBits(int n) throws IOException {
            return (int) readBitsLong(n);
        }

        long readBitsLong(int n) throws IOException {
            while (bitLive < n) {
                if (bytePos >= data.length) throw new IOException("TRUNCATED_BZIP2");
                bitBuf = (bitBuf << 8) | (data[bytePos++] & 255L);
                bitLive += 8;
            }
            bitLive -= n;
            return (bitBuf >>> bitLive) & ((n == 64) ? -1L : ((1L << n) - 1L));
        }

        int byteAlignedOffset() {
            int unreadWholeBytes = bitLive / 8;
            return bytePos - unreadWholeBytes;
        }
    }

    private static final class BitWriter {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream(4096);
        private long bitBuf;
        private int bitLive;

        void writeByte(int b) {
            writeBits(b & 255, 8);
        }

        void writeBits(int val, int n) {
            writeBitsLong(val & ((1L << n) - 1L), n);
        }

        void writeBitsLong(long val, int n) {
            bitBuf = (bitBuf << n) | (val & ((n == 64) ? -1L : ((1L << n) - 1L)));
            bitLive += n;
            while (bitLive >= 8) {
                bitLive -= 8;
                out.write((int) (bitBuf >>> bitLive) & 255);
            }
        }

        void flush() {
            if (bitLive > 0) {
                out.write((int) (bitBuf << (8 - bitLive)) & 255);
                bitLive = 0;
                bitBuf = 0;
            }
        }

        byte[] toByteArray() { return out.toByteArray(); }
    }
}
