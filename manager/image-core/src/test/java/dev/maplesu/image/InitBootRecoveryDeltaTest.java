package dev.maplesu.image;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Random;

/** Narrow recovery-format checks; files are inert and no device or module is executed. */
public final class InitBootRecoveryDeltaTest {
    private static int checks;
    private interface Operation { void run() throws Exception; }
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
        checks++;
    }
    private static void rejects(String code, Operation operation) throws Exception {
        try { operation.run(); throw new AssertionError("expected " + code); }
        catch (IOException error) {
            check(error.getMessage().startsWith(code), "expected " + code + " got " + error);
        }
    }
    private static byte[] noise(int length, int seed) {
        byte[] bytes = new byte[length]; new Random(seed).nextBytes(bytes); return bytes;
    }
    private static void codec() throws Exception {
        for (int length : new int[]{1, 19, 31, 32, 33, 64, 65536, 1048576}) {
            byte[] original = noise(length, length);
            byte[] installed = new byte[length + 119];
            System.arraycopy(original, 0, installed, 53, length);
            byte[] encoded = InitBootRecoveryDelta.encode(original, installed);
            if (encoded != null) check(Arrays.equals(original, InitBootRecoveryDelta.decode(encoded, installed, length)), "shifted exact bytes round trip " + length);
            else check(length < 128, "large identical component saves bytes");
        }
        byte[] original = noise(1024 * 1024, 1), installed = noise(1024 * 1024, 2);
        check(InitBootRecoveryDelta.encode(original, installed) == null, "unrelated incompressible components have no false saving");
        for (byte[] repetitive : new byte[][]{new byte[65536], "ABCD".repeat(16384).getBytes(java.nio.charset.StandardCharsets.US_ASCII)}) {
            byte[] delta = InitBootRecoveryDelta.encode(repetitive, repetitive);
            check(delta != null && Arrays.equals(repetitive, InitBootRecoveryDelta.decode(delta, repetitive, repetitive.length)),
                    "tail short hash anchors do not hide repeated matches");
        }
        installed = original.clone();
        byte[] encoded = InitBootRecoveryDelta.encode(original, installed), base = installed;
        check(encoded != null && encoded.length < 1024, "shared incompressible component uses copy references");
        byte[] wrongBase = noise(installed.length - 1, 2);
        rejects("ULTRA_INIT_BOOT_RECOVERY_DELTA_HEADER", () -> InitBootRecoveryDelta.decode(encoded, wrongBase, original.length));
        rejects("ULTRA_INIT_BOOT_RECOVERY_DELTA_HEADER", () -> InitBootRecoveryDelta.decode(encoded, base, original.length - 1));
        byte[] bad = encoded.clone(); bad[0] ^= 1;
        rejects("ULTRA_INIT_BOOT_RECOVERY_DELTA_HEADER", () -> InitBootRecoveryDelta.decode(bad, base, original.length));
        byte[] range = encoded.clone(); ByteBuffer.wrap(range).order(ByteOrder.LITTLE_ENDIAN).putInt(21, Integer.MAX_VALUE);
        rejects("ULTRA_INIT_BOOT_RECOVERY_DELTA_RANGE", () -> InitBootRecoveryDelta.decode(range, base, original.length));
        byte[] length = encoded.clone(); ByteBuffer.wrap(length).order(ByteOrder.LITTLE_ENDIAN).putInt(25, Integer.MAX_VALUE);
        rejects("ULTRA_INIT_BOOT_RECOVERY_DELTA_RANGE", () -> InitBootRecoveryDelta.decode(length, base, original.length));
        byte[] kind = encoded.clone(); kind[20] = 9;
        rejects("ULTRA_INIT_BOOT_RECOVERY_DELTA_KIND", () -> InitBootRecoveryDelta.decode(kind, base, original.length));
        byte[] trailing = Arrays.copyOf(encoded, encoded.length + 1);
        rejects("ULTRA_INIT_BOOT_RECOVERY_DELTA_LENGTH", () -> InitBootRecoveryDelta.decode(trailing, base, original.length));
        rejects("ULTRA_INIT_BOOT_RECOVERY_DELTA_TRUNCATED", () -> InitBootRecoveryDelta.decode(Arrays.copyOf(encoded, encoded.length - 1), base, original.length));
        byte[] declared = ByteBuffer.allocate(29).order(ByteOrder.LITTLE_ENDIAN)
                .put(new byte[]{'M','S','U','I','B','D','0','1'}).putInt((int)RamdiskInspector.MAX_COMPONENT_BYTES)
                .putInt(32).putInt(1).put((byte)1).putInt(0).putInt(32).array();
        rejects("ULTRA_INIT_BOOT_RECOVERY_DELTA_LENGTH", () -> InitBootRecoveryDelta.decode(declared, new byte[32], (int)RamdiskInspector.MAX_COMPONENT_BYTES));
        Thread.currentThread().interrupt();
        try { rejects("CANCELLED", () -> InitBootRecoveryDelta.encode(original, base)); }
        finally { Thread.interrupted(); }
    }
    private static byte[] cpio(Path image) throws Exception {
        byte[] encoded = UltraInitBootProducer.component(image.toFile(), BootImageInspector.inspect(image.toFile()));
        String codec = RamdiskInspector.inspectRamdisk(encoded).compression;
        return "RAW".equals(codec) ? encoded : KernelCompression.decode(encoded, codec, (int)RamdiskInspector.DEFAULT_MAX_BYTES);
    }
    private static int version(Path image, Path record) throws Exception {
        check(BootImageRebuilder.extractRecoveryRecord(image.toFile(), record.toFile(), BootImageRebuilder.OutputPolicy.STRICT), "owned record extracted");
        return ByteBuffer.wrap(Files.readAllBytes(record)).order(ByteOrder.LITTLE_ENDIAN).getInt(8);
    }
    private static void image(String[] args) throws Exception {
        Path original = Path.of(args[0]), patched = Path.of(args[1]), bundle = Path.of(args[2]), work = Path.of(args[3]);
        Files.createDirectories(work);
        byte[] baseline = Files.readAllBytes(original), current = Files.readAllBytes(patched);
        check(version(patched, work.resolve("record.bin")) == 2, "actual capacity failure selected v2");
        byte[] record = Files.readAllBytes(work.resolve("record.bin"));
        var header = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN);
        long snapshot = header.getLong(16), originalBytes = header.getLong(24), delta = record.length - 64 - snapshot - 32;
        check(snapshot == 12768 && originalBytes == 4087394 && delta < originalBytes, "complete snapshot and smaller original-byte delta retained");
        System.out.println("v2 snapshot=" + snapshot + " original=" + originalBytes + " delta=" + delta + " record=" + record.length);
        Path copied = work.resolve("copied.img"), restored = work.resolve("restored.img"), repeated = work.resolve("repeated.img");
        Files.write(copied, current);
        UltraInitBootProducer.restore(copied.toFile(), restored.toFile());
        check(Arrays.equals(baseline, Files.readAllBytes(restored)), "self-contained image with no receipt restores exact original");
        byte[] deployment = UltraInitBootProducer.readDeploymentNamespace(copied.toFile());
        var artifact = UltraInitBootProducer.readArtifact(bundle.resolve("manifest.json").toFile()).withDeploymentNamespace(deployment);
        UltraInitBootProducer.produce(copied.toFile(), repeated.toFile(), artifact);
        check(Arrays.equals(current, Files.readAllBytes(repeated)), "v2 second patch is byte idempotent");
        Path changedBundle = Files.createDirectory(work.resolve("changed-component"));
        try (var files = Files.list(bundle)) {
            for (Path path : files.filter(Files::isRegularFile).toList()) Files.copy(path, changedBundle.resolve(path.getFileName()));
        }
        Path handoff = changedBundle.resolve("ultra-init");
        byte[] changedHandoff = Files.readAllBytes(handoff); changedHandoff[256] ^= 1; Files.write(handoff, changedHandoff);
        Path manifest = changedBundle.resolve("manifest.json");
        Files.writeString(manifest, Files.readString(manifest).replace(artifact.handoffSha256, KernelIdentity.sha256(changedHandoff)));
        var changed = UltraInitBootProducer.readArtifact(manifest.toFile()).withDeploymentNamespace(deployment);
        Path upgraded = work.resolve("upgraded.img"), upgradedRestore = work.resolve("upgraded-restore.img"), upgradedAgain = work.resolve("upgraded-again.img");
        UltraInitBootProducer.produce(copied.toFile(), upgraded.toFile(), changed);
        check(!Arrays.equals(current, Files.readAllBytes(upgraded)) && version(upgraded, work.resolve("upgrade-record.bin")) == 2,
                "changed component upgrades v2 using a new complete owned recovery record");
        check(Arrays.equals(deployment, UltraInitBootProducer.readDeploymentNamespace(upgraded.toFile())), "v2 upgrade retains deployment namespace");
        UltraInitBootProducer.restore(upgraded.toFile(), upgradedRestore.toFile());
        check(Arrays.equals(baseline, Files.readAllBytes(upgradedRestore)), "v2 component upgrade restores the first input");
        UltraInitBootProducer.produce(upgraded.toFile(), upgradedAgain.toFile(), changed);
        check(Arrays.equals(Files.readAllBytes(upgraded), Files.readAllBytes(upgradedAgain)), "upgraded v2 is byte idempotent");
        byte[] beforeCpio = cpio(original), afterCpio = cpio(patched);
        var before = RamdiskInspector.inspectRamdisk(beforeCpio);
        var after = RamdiskInspector.inspectRamdisk(afterCpio);
        int cursor = 0;
        for (var entry : before.entries) {
            var present = after.entries.get(cursor++);
            if (entry.path.equals("init")) {
                check(present.path.equals(UltraInitRamdisk.ORIGINAL) && present.mode == entry.mode && present.sha256.equals(entry.sha256), "original init mode/data retained");
                cursor++;
            } else check(entry.path.equals(present.path) && Arrays.equals(beforeCpio, entry.headerOffset, entry.endOffset, afterCpio, present.headerOffset, present.endOffset), "non-target CPIO entry preserved " + entry.path);
        }
        var footer0 = AvbFooter.parse(original.toFile()); var footer1 = AvbFooter.parse(patched.toFile());
        check(current.length == baseline.length && footer1.vbmetaOffset > footer0.vbmetaOffset && footer1.vbmetaOffset + footer1.vbmetaSize <= current.length - 64,
                "footer relocates using actual eight MiB container capacity");
        check(Arrays.equals(baseline, (int)footer0.vbmetaOffset, (int)(footer0.vbmetaOffset + footer0.vbmetaSize),
                current, (int)footer1.vbmetaOffset, (int)(footer1.vbmetaOffset + footer1.vbmetaSize)), "original vbmeta bytes retained");
        byte[] oldFooter = Arrays.copyOfRange(baseline, baseline.length - 64, baseline.length);
        byte[] newFooter = Arrays.copyOfRange(current, current.length - 64, current.length);
        Arrays.fill(oldFooter, 12, 28, (byte)0); Arrays.fill(newFooter, 12, 28, (byte)0);
        check(Arrays.equals(oldFooter, newFooter), "only original_image_size/vbmeta_offset fields change");
        byte[] stillSmall = Arrays.copyOf(baseline, 4902912);
        System.arraycopy(baseline, baseline.length - 64, stillSmall, stillSmall.length - 64, 64);
        Path stillSmallImage = work.resolve("delta-still-too-large.img"), tooLargeOutput = work.resolve("delta-still-too-large-output.img");
        Files.write(stillSmallImage, stillSmall);
        rejects("AVB_PARTITION_SIZE_LIMIT", () -> UltraInitBootProducer.produce(stillSmallImage.toFile(), tooLargeOutput.toFile(), artifact));
        check(!Files.exists(tooLargeOutput) && Arrays.equals(stillSmall, Files.readAllBytes(stillSmallImage)),
                "smaller delta still enforces the real container limit and preserves input");
        var layout = BootImageInspector.inspect(patched.toFile());
        byte[] corrupt = current.clone(); corrupt[(int)layout.ramdiskOffset + 4] ^= 1;
        Path damaged = work.resolve("corrupt.img"), failed = work.resolve("failed.img"); Files.write(damaged, corrupt);
        rejects("ULTRA_INIT_BOOT_RECOVERY_CHECKSUM", () -> UltraInitBootProducer.restore(damaged.toFile(), failed.toFile()));
        check(!Files.exists(failed), "changed installed ramdisk leaves no restored candidate");
        byte[] badRecord = record.clone(); badRecord[badRecord.length - 33] ^= 1;
        Files.write(work.resolve("damaged-record.bin"), badRecord);
        Path replacement = work.resolve("ramdisk.bin"); Files.write(replacement, UltraInitBootProducer.component(patched.toFile(), layout));
        Path corruptRecordImage = work.resolve("corrupt-record.img");
        BootImageRebuilder.rebuildRamdiskWithRecoveryFile(patched.toFile(), replacement.toFile(), corruptRecordImage.toFile(),
                work.resolve("damaged-record.bin").toFile(), BootImageRebuilder.OutputPolicy.STRICT);
        rejects("ULTRA_INIT_BOOT_RECOVERY_CHECKSUM", () -> UltraInitBootProducer.restore(corruptRecordImage.toFile(), failed.toFile()));
        check(!Files.exists(failed), "corrupt record leaves no restored candidate");
        check(Arrays.equals(baseline, Files.readAllBytes(original)) && Arrays.equals(current, Files.readAllBytes(patched)), "input and published output remain unchanged");
        System.out.println("restoredSha256=" + KernelIdentity.sha256(Files.readAllBytes(restored)));
        System.out.println("repeatedSha256=" + KernelIdentity.sha256(Files.readAllBytes(repeated)));
        if (args.length >= 6) {
            Path legacy = Path.of(args[4]), legacyOriginal = Path.of(args[5]), legacyRestore = work.resolve("legacy-restore.img"), legacyRepeated = work.resolve("legacy-repatch.img");
            check(version(legacy, work.resolve("legacy-record.bin")) == 1, "historic image keeps original v1 format");
            UltraInitBootProducer.restore(legacy.toFile(), legacyRestore.toFile());
            check(Arrays.equals(Files.readAllBytes(legacyOriginal), Files.readAllBytes(legacyRestore)), "old v1 restores the exact historic input");
            var oldArtifact = UltraInitBootProducer.readArtifact(bundle.resolve("manifest.json").toFile())
                    .withDeploymentNamespace(UltraInitBootProducer.readDeploymentNamespace(legacy.toFile()));
            UltraInitBootProducer.produce(legacy.toFile(), legacyRepeated.toFile(), oldArtifact);
            check(Arrays.equals(Files.readAllBytes(legacy), Files.readAllBytes(legacyRepeated)), "old v1 same-component repatch remains byte idempotent");
            Path legacyUpgrade = work.resolve("legacy-upgrade.img"), legacyUpgradeRestore = work.resolve("legacy-upgrade-restore.img");
            UltraInitBootProducer.produce(legacy.toFile(), legacyUpgrade.toFile(), UltraInitBootProducer.readArtifact(manifest.toFile())
                    .withDeploymentNamespace(UltraInitBootProducer.readDeploymentNamespace(legacy.toFile())));
            check(!Arrays.equals(Files.readAllBytes(legacy), Files.readAllBytes(legacyUpgrade)), "old v1 accepts an updated component");
            UltraInitBootProducer.restore(legacyUpgrade.toFile(), legacyUpgradeRestore.toFile());
            check(Arrays.equals(Files.readAllBytes(legacyOriginal), Files.readAllBytes(legacyUpgradeRestore)), "v1 component upgrade preserves exact first input recovery");
        }
    }
    public static void main(String[] args) throws Exception {
        codec();
        if (args.length > 0) image(args);
        System.out.println("PASS " + checks + " delta format and exact image recovery checks");
    }
}
