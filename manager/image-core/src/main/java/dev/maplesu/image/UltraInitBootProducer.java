package dev.maplesu.image;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.UUID;

/** File-only module carrier production. Module loading, SDK and OEM boot trust are separate evidence. */
public final class UltraInitBootProducer {
    private static final byte[] MAGIC = {'M', 'S', 'U', 'I', 'B', 'R', '0', '1'};
    private static final int HEADER_BYTES = 64;
    private static final BootImageRebuilder.OutputPolicy POLICY = BootImageRebuilder.OutputPolicy.STRICT;

    private UltraInitBootProducer() {}
    interface Checkpoint {
        void afterPublish(Path work) throws IOException;
        default BootImageRebuilder.OutputIdentity capture(Path candidate, Path anchor) throws IOException {
            return BootImageRebuilder.OutputIdentity.capture(candidate, anchor);
        }
    }

    public static final class Artifact {
        /** Build identity of a reusable component, never facts observed from a target kernel. */
        public final KmiComponent component;
        public final boolean isKmiComponent;
        /** Unbound source ABI template; only forTarget may supply an actual input Image. */
        public final boolean isTargetTemplate;
        public final File templateManifest, bundleDirectory;
        public final String componentKmi;
        /** Present only for an exact-target artifact. Reusable components carry no target Image. */
        public final File targetBoot;
        /** Schema1 target identity; schema2 kernelRelease is the component build release only. */
        public final String kernelRelease, kernelSha256, credentialSha256;
        public final String targetBootSha256, handoffSha256, bridgeSha256;
        public final String ksuInitSha256;
        public final String credentialMode;
        public final int metadataDisplacement;
        public final boolean supportsDeploymentNamespace;
        public final java.util.Map<String, String> targetInputSha256;
        final byte[] handoff, bridge;
        final int configPageSize;
        private final byte[] credential;
        private final byte[] deploymentNamespace;
        private final byte[] taskProfileMetadata;
        private final String declaredCredentialSha256;

        Artifact(File targetBoot, String targetHash, String release, String kernelHash,
                 String credentialHash, byte[] handoff, byte[] bridge) {
            this(targetBoot, targetHash, release, kernelHash, credentialHash, handoff, bridge, null);
        }

        Artifact(File targetBoot, String targetHash, String release, String kernelHash,
                 String credentialHash, byte[] handoff, byte[] bridge, String ksuInitSha256) {
            this(targetBoot, targetHash, release, kernelHash, credentialHash, handoff, bridge, ksuInitSha256,
                    java.util.Map.of(), 0);
        }

        Artifact(File targetBoot, String targetHash, String release, String kernelHash,
                 String credentialHash, byte[] handoff, byte[] bridge, String ksuInitSha256,
                 java.util.Map<String, String> targetInputs, int configPageSize) {
            this(targetBoot, targetHash, release, kernelHash, credentialHash, handoff, bridge, ksuInitSha256,
                    targetInputs, configPageSize, "embedded", 0, false, null, null, null);
        }

        Artifact(File targetBoot, String targetHash, String release, String kernelHash,
                 String credentialHash, byte[] handoff, byte[] bridge, String ksuInitSha256,
                 java.util.Map<String, String> targetInputs, int configPageSize,
                 String credentialMode, int metadataDisplacement) {
            this(targetBoot, targetHash, release, kernelHash, credentialHash, handoff, bridge, ksuInitSha256,
                    targetInputs, configPageSize, credentialMode, metadataDisplacement, false, null, null, null);
        }

        Artifact(File targetBoot, String targetHash, String release, String kernelHash,
                 String credentialHash, byte[] handoff, byte[] bridge, String ksuInitSha256,
                 java.util.Map<String, String> targetInputs, int configPageSize,
                 String credentialMode, int metadataDisplacement, boolean supportsDeploymentNamespace) {
            this(targetBoot, targetHash, release, kernelHash, credentialHash, handoff, bridge, ksuInitSha256,
                    targetInputs, configPageSize, credentialMode, metadataDisplacement, supportsDeploymentNamespace, null, null, null);
        }

        private Artifact(File targetBoot, String targetHash, String release, String kernelHash,
                         String credentialHash, byte[] handoff, byte[] bridge, String ksuInitSha256,
                         java.util.Map<String, String> targetInputs, int configPageSize,
                         String credentialMode, int metadataDisplacement, boolean supportsDeploymentNamespace,
                         byte[] credential, byte[] deploymentNamespace, byte[] taskProfileMetadata) {
            this(targetBoot, targetHash, release, kernelHash, credentialHash, handoff, bridge, ksuInitSha256,
                    targetInputs, configPageSize, credentialMode, metadataDisplacement, supportsDeploymentNamespace,
                    credential, deploymentNamespace, taskProfileMetadata, null);
        }

        private Artifact(File targetBoot, String targetHash, String release, String kernelHash,
                         String credentialHash, byte[] handoff, byte[] bridge, String ksuInitSha256,
                         java.util.Map<String, String> targetInputs, int configPageSize,
                         String credentialMode, int metadataDisplacement, boolean supportsDeploymentNamespace,
                         byte[] credential, byte[] deploymentNamespace, byte[] taskProfileMetadata,
                         KmiComponent component) {
            this(targetBoot, targetHash, release, kernelHash, credentialHash, handoff, bridge, ksuInitSha256,
                    targetInputs, configPageSize, credentialMode, metadataDisplacement, supportsDeploymentNamespace,
                    credential, deploymentNamespace, taskProfileMetadata, component, null);
        }

        private Artifact(File targetBoot, String targetHash, String release, String kernelHash,
                         String credentialHash, byte[] handoff, byte[] bridge, String ksuInitSha256,
                         java.util.Map<String, String> targetInputs, int configPageSize,
                         String credentialMode, int metadataDisplacement, boolean supportsDeploymentNamespace,
                         byte[] credential, byte[] deploymentNamespace, byte[] taskProfileMetadata,
                         KmiComponent component, File templateManifest) {
            this.templateManifest = templateManifest;
            this.bundleDirectory = templateManifest != null ? templateManifest.getAbsoluteFile().getParentFile() :
                    targetBoot == null ? null : targetBoot.getAbsoluteFile().getParentFile();
            isTargetTemplate = targetBoot == null && templateManifest != null;
            this.component = component; isKmiComponent = component != null;
            componentKmi = component == null ? "" : component.kmi;
            this.targetBoot = targetBoot; targetBootSha256 = targetHash;
            kernelRelease = release; kernelSha256 = kernelHash;
            declaredCredentialSha256 = credentialHash;
            this.credential = credential == null ? null : credential.clone();
            credentialSha256 = this.credential == null ? credentialHash : KernelIdentity.sha256(this.credential);
            this.credentialMode = credentialMode; this.metadataDisplacement = metadataDisplacement;
            this.supportsDeploymentNamespace = supportsDeploymentNamespace;
            this.deploymentNamespace = deploymentNamespace == null ? null : deploymentNamespace.clone();
            this.taskProfileMetadata = taskProfileMetadata == null ? null : taskProfileMetadata.clone();
            this.handoff = handoff.clone(); this.bridge = bridge.clone();
            handoffSha256 = KernelIdentity.sha256(handoff); bridgeSha256 = KernelIdentity.sha256(bridge);
            this.ksuInitSha256 = ksuInitSha256;
            targetInputSha256 = java.util.Map.copyOf(targetInputs); this.configPageSize = configPageSize;
        }

        static Artifact component(KmiComponent component, String release, byte[] handoff, byte[] bridge,
                                  String ksuInitSha256, int displacement) {
            return new Artifact(null, "", release, "", null, handoff, bridge, ksuInitSha256,
                    java.util.Map.of(), component.pageSize, "keyless", displacement, true,
                    null, null, null, component);
        }

        static Artifact template(File manifest, String bootHash, String release, String kernelHash,
                                 byte[] handoff, byte[] bridge, String ksuInitSha256,
                                 java.util.Map<String, String> inputs, int page, int displacement,
                                 boolean deployment) {
            return new Artifact(null, bootHash, release, kernelHash, null, handoff, bridge, ksuInitSha256,
                    inputs, page, "keyless", displacement, deployment, null, null, null, null,
                    manifest.getAbsoluteFile());
        }

        /** A copy of the source module; a target resolver never mutates the retained template. */
        public byte[] bridgeBytes() { return bridge.clone(); }

        /** Derived bytes are supplied by the Image/BTF resolver; identity checks run again here. */
        public Artifact forTarget(File boot, String bootHash, String release, String kernelHash,
                                  byte[] module, java.util.Map<String, String> inputs,
                                  int pageBytes, int displacement, String vermagic,
                                  boolean modversions) throws IOException {
            if (isKmiComponent || !"keyless".equals(credentialMode) || boot == null || module == null ||
                    inputs == null || !bootHash.matches("[0-9a-f]{64}") ||
                    !kernelHash.matches("[0-9a-f]{64}")) throw error("TARGET_BINDING");
            Artifact result = new Artifact(boot, bootHash, release, kernelHash,
                    declaredCredentialSha256, handoff, module, ksuInitSha256, inputs,
                    pageBytes, credentialMode, displacement, supportsDeploymentNamespace,
                    credential, deploymentNamespace, taskProfileMetadata, null, templateManifest);
            UltraInitBootArtifact.verifyRebound(result, vermagic, modversions);
            return result;
        }

        /** Retain authenticated module facts across target rebinding and public namespace copies. */
        public byte[] taskProfileMetadataBytes() {
            return taskProfileMetadata == null ? null : taskProfileMetadata.clone();
        }

        public Artifact withTaskProfileMetadata(byte[] metadata) throws IOException {
            if (isKmiComponent) throw error("RUNTIME_TASK_PROFILE_REQUIRED");
            if (metadata == null || metadata.length == 0 || metadata.length > 1048576)
                throw error("TASK_PROFILE_METADATA_SIZE");
            return new Artifact(targetBoot, targetBootSha256, kernelRelease, kernelSha256,
                    declaredCredentialSha256, handoff, bridge, ksuInitSha256, targetInputSha256,
                    configPageSize, credentialMode, metadataDisplacement, supportsDeploymentNamespace,
                    credential, deploymentNamespace, metadata, component, templateManifest);
        }

        /** Historic artifact decoder only; production rejects credential-bearing artifacts. */
        public Artifact withCredential(byte[] actualBound) throws IOException {
            if (!"module-parameter".equals(credentialMode)) throw error("CREDENTIAL_MODE");
            if (actualBound == null || actualBound.length != 48) throw error("CREDENTIAL_INVALID");
            byte[] copy = actualBound.clone();
            try {
                credentialShape(copy);
                if (declaredCredentialSha256 != null && !declaredCredentialSha256.equals(KernelIdentity.sha256(copy)))
                    throw error("CREDENTIAL_HASH");
                return new Artifact(targetBoot, targetBootSha256, kernelRelease, kernelSha256,
                        declaredCredentialSha256, handoff, bridge, ksuInitSha256, targetInputSha256,
                        configPageSize, credentialMode, metadataDisplacement, supportsDeploymentNamespace, copy, deploymentNamespace, taskProfileMetadata, component, templateManifest);
            } finally { Arrays.fill(copy, (byte) 0); }
        }

        /** Public path namespace only; neither a credential nor an installation-generation marker. */
        public Artifact withDeploymentNamespace(byte[] record) throws IOException {
            if (!supportsDeploymentNamespace) throw error("DEPLOYMENT_NAMESPACE_UNSUPPORTED");
            if (record == null || record.length != 24) throw error("DEPLOYMENT_NAMESPACE_INVALID");
            byte[] copy = record.clone();
            deploymentNamespaceShape(copy);
            return new Artifact(targetBoot, targetBootSha256, kernelRelease, kernelSha256,
                    declaredCredentialSha256, handoff, bridge, ksuInitSha256, targetInputSha256,
                    configPageSize, credentialMode, metadataDisplacement, supportsDeploymentNamespace, credential, copy, taskProfileMetadata, component, templateManifest);
        }
    }

    public static final class KmiComponent {
        public final String kmi, architecture, cfiMode, runtimeFactsAbi, sourceGenerationSha256;
        public final int pageSize;

        KmiComponent(String kmi, String architecture, int pageSize, String cfiMode,
                     String runtimeFactsAbi, String sourceGenerationSha256) {
            this.kmi = kmi; this.architecture = architecture; this.pageSize = pageSize;
            this.cfiMode = cfiMode; this.runtimeFactsAbi = runtimeFactsAbi;
            this.sourceGenerationSha256 = sourceGenerationSha256;
        }
    }

    public static final class Report {
        public final String imageSha256, sourceSha256;
        public final int changedBytes;
        public final long recoveryRecordBytes, originalRamdiskBytes, installedRamdiskBytes;
        public final BootImageRebuilder.Report container;
        public final boolean flashableCandidate = false, kernelServiceVerified = false, structuralOnly = true;

        private Report(String sourceHash, BootImageRebuilder.Report container, int changedBytes,
                       long recoveryRecordBytes, long originalRamdiskBytes, long installedRamdiskBytes) {
            sourceSha256 = sourceHash; imageSha256 = container.image.sha256;
            this.container = container; this.changedBytes = changedBytes;
            this.recoveryRecordBytes = recoveryRecordBytes; this.originalRamdiskBytes = originalRamdiskBytes;
            this.installedRamdiskBytes = installedRamdiskBytes;
        }
    }

    public static Artifact readArtifact(File manifest) throws IOException {
        return UltraInitBootArtifact.read(manifest);
    }

    /** KMI components have no target image; exact-target artifacts retain their read-only input. */
    public static Report produce(File source, File output, Artifact artifact) throws IOException {
        return produce(source, output, artifact, null);
    }

    /**
     * Production force-patch entry: runs strict {@link #produce} first, and if foreign ramdisk
     * markers, non-canonical metadata, or leftover block-device trailer bytes block strict
     * recovery capture, sanitizes the trailer and applies {@link UltraInitRamdisk#installLenient}.
     */
    public static Report produceWithForceFallback(File source, File output, Artifact artifact) throws IOException {
        try {
            return produce(source, output, artifact, null);
        } catch (IOException error) {
            if (error instanceof java.io.InterruptedIOException || Thread.currentThread().isInterrupted()) {
                throw error;
            }
            String msg = error.getMessage() == null ? "" : error.getMessage();
            if (msg.contains("ARTIFACT_REQUIRED") || msg.contains("TARGET_BINDING_REQUIRED") ||
                    msg.contains("KEYLESS_COMPONENT_REQUIRED") || msg.contains("DEPLOYMENT_NAMESPACE_REQUIRED") ||
                    msg.contains("ULTRA_INIT_BOOT_CONTAINER") || msg.contains("ULTRA_INIT_IMAGE_SIZE")) {
                throw error;
            }
            Files.deleteIfExists(output.toPath());
            return produceLenient(source, output, artifact);
        }
    }

    private static Report produceLenient(File source, File output, Artifact artifact) throws IOException {
        BootImageInspector.Report before = requireInitBoot(source);
        UltraInitBootArtifact.verifyArtifact(artifact);
        Path work = Files.createTempDirectory(output.toPath().toAbsolutePath().getParent(), ".maplesu-init-force-");
        Publication publication = new Publication(output, null);
        Throwable failure = null;
        try {
            byte[] deployment = artifact.deploymentNamespace;
            byte[] retained = null;
            try { retained = readDeploymentNamespaceForInstall(source); } catch (IOException ignored) {}
            if (retained != null) deployment = retained;
            File base = sanitizeCorruptedTrailer(source, before, work);
            if (hasInstalledPayload(base)) {
                try {
                    File restored = work.resolve("base-restored.img").toFile();
                    restoreFromCpio(base, restored, work);
                    base = restored;
                } catch (IOException ignored) {}
            }
            BootImageInspector.Report layout = requireInitBoot(base);
            byte[] original = component(base, layout);
            String compression = original.length == 0 ? "RAW" : ramdisk(original).compression;
            byte[] cpio = decode(original, compression);
            byte[] edited = UltraInitRamdisk.installLenient(cpio, artifact.handoff, artifact.bridge,
                    artifact.credential, deployment);
            String encodeCompression = original.length == 0 ? "GZIP" : compression;
            byte[] encoded = "RAW".equals(encodeCompression) ? edited : KernelCompression.encode(edited, encodeCompression);
            RamdiskInspector.Report generated = ramdisk(encoded);
            if (!generated.decompressedSha256.equals(KernelIdentity.sha256(edited))) throw error("CODEC_READBACK");
            File snapshot = work.resolve("capture.bin").toFile();
            BootImageRecovery.capture(base, BootImageRecovery.Component.RAMDISK, snapshot,
                    BootImageRebuilder.OutputPolicy.DISCARD_INVALID_AVB_IF_ZERO_TAIL);
            File record = work.resolve("new-record.bin").toFile();
            writeRecord(record, snapshot, original, encoded);
            File replacement = work.resolve("ramdisk.bin").toFile();
            Files.write(replacement.toPath(), encoded, StandardOpenOption.CREATE_NEW);
            File candidate = work.resolve("candidate.img").toFile();
            BootImageRebuilder.Report rebuilt;
            try {
                rebuilt = BootImageRebuilder.rebuildRamdiskWithRecoveryFile(base, replacement, candidate, record,
                        BootImageRebuilder.OutputPolicy.DISCARD_INVALID_AVB_IF_ZERO_TAIL);
            } catch (BootImageRebuilder.ValidationException capacity) {
                if (!"AVB_PARTITION_SIZE_LIMIT".equals(capacity.getMessage())) throw capacity;
                byte[] delta = InitBootRecoveryDelta.encode(original, encoded);
                if (delta != null) {
                    record = work.resolve("delta-record.bin").toFile();
                    writeRecord(record, snapshot, original, encoded, delta);
                    rebuilt = BootImageRebuilder.rebuildRamdiskWithRecoveryFile(base, replacement, candidate, record,
                            BootImageRebuilder.OutputPolicy.DISCARD_INVALID_AVB_IF_ZERO_TAIL);
                } else {
                    rebuilt = BootImageRebuilder.rebuildRamdiskWithRecoveryFile(base, replacement, candidate, null,
                            BootImageRebuilder.OutputPolicy.DISCARD_INVALID_AVB_IF_ZERO_TAIL);
                }
            }
            if (rebuilt.image.kernelSize != layout.kernelSize ||
                    !Arrays.equals(encoded, component(candidate, rebuilt.image))) throw error("READBACK");
            unchanged(source, before.sha256);
            long changed = BootImageEquivalence.diff(source, candidate).changedBytes;
            publication.publish(candidate, rebuilt.image.sha256);
            unchanged(source, before.sha256);
            return new Report(before.sha256, rebuilt, Math.toIntExact(changed), record.length(),
                    original.length, encoded.length);
        } catch (IOException | RuntimeException | Error exception) {
            failure = exception; throw exception;
        } finally { finish(work, publication, failure); }
    }

    static Report produce(File source, File output, Artifact artifact, Checkpoint checkpoint) throws IOException {
        if (artifact == null) throw error("ARTIFACT_REQUIRED");
        if (artifact.isTargetTemplate) throw error("TARGET_BINDING_REQUIRED");
        if (!"keyless".equals(artifact.credentialMode) || artifact.credential != null) throw error("KEYLESS_COMPONENT_REQUIRED");
        if (artifact.supportsDeploymentNamespace && artifact.deploymentNamespace == null) throw error("DEPLOYMENT_NAMESPACE_REQUIRED");
        BootImageInspector.Report before = requireInitBoot(source);
        UltraInitBootArtifact.verifyArtifact(artifact);
        Path work = Files.createTempDirectory(output.toPath().toAbsolutePath().getParent(), ".maplesu-init-");
        Publication publication = new Publication(output, checkpoint);
        Throwable failure = null;
        try {
            File base = source;
            byte[] deployment = artifact.deploymentNamespace;
            if (tryReadOwned(source, work)) {
                byte[] retained = readDeploymentNamespaceForInstall(source);
                if (retained != null) {
                    if (deployment != null && !Arrays.equals(deployment, retained)) throw error("DEPLOYMENT_NAMESPACE_CONFLICT");
                    deployment = retained;
                }
                base = work.resolve("base.img").toFile();
                restoreOwned(source, base, work);
            } else if (hasInstalledPayload(source)) {
                byte[] retained = readDeploymentNamespaceForInstall(source);
                if (retained != null) {
                    if (deployment != null && !Arrays.equals(deployment, retained)) throw error("DEPLOYMENT_NAMESPACE_CONFLICT");
                    deployment = retained;
                }
                base = work.resolve("base.img").toFile();
                restoreFromCpio(source, base, work);
            }
            BootImageInspector.Report layout = requireInitBoot(base);
            byte[] original = component(base, layout);
            String compression = original.length == 0 ? "RAW" : ramdisk(original).compression;
            byte[] cpio = decode(original, compression);
            byte[] edited = UltraInitRamdisk.install(cpio, artifact.handoff, artifact.bridge, artifact.ksuInitSha256, artifact.credential, deployment);
            String encodeCompression = original.length == 0 ? "GZIP" : compression;
            byte[] encoded = "RAW".equals(encodeCompression) ? edited :
                    KernelCompression.encode(edited, encodeCompression);
            RamdiskInspector.Report generated = ramdisk(encoded);
            if (!generated.decompressedSha256.equals(KernelIdentity.sha256(edited))) throw error("CODEC_READBACK");
            File snapshot = work.resolve("capture.bin").toFile();
            BootImageRecovery.capture(base, BootImageRecovery.Component.RAMDISK, snapshot, POLICY);
            File record = work.resolve("new-record.bin").toFile();
            writeRecord(record, snapshot, original, encoded);
            File replacement = work.resolve("ramdisk.bin").toFile();
            Files.write(replacement.toPath(), encoded, StandardOpenOption.CREATE_NEW);
            File candidate = work.resolve("candidate.img").toFile();
            BootImageRebuilder.Report rebuilt;
            try {
                rebuilt = BootImageRebuilder.rebuildRamdiskWithRecoveryFile(base, replacement, candidate, record, POLICY);
            } catch (BootImageRebuilder.ValidationException capacity) {
                if (!"AVB_PARTITION_SIZE_LIMIT".equals(capacity.getMessage())) throw capacity;
                byte[] delta = InitBootRecoveryDelta.encode(original, encoded);
                if (delta == null) throw capacity;
                record = work.resolve("delta-record.bin").toFile();
                writeRecord(record, snapshot, original, encoded, delta);
                try {
                    rebuilt = BootImageRebuilder.rebuildRamdiskWithRecoveryFile(base, replacement, candidate, record, POLICY);
                } catch (BootImageRebuilder.ValidationException deltaCapacity) {
                    if (!"AVB_PARTITION_SIZE_LIMIT".equals(deltaCapacity.getMessage())) throw deltaCapacity;
                    byte[] compressed = KernelCompression.encode(delta, "GZIP");
                    if (compressed.length >= delta.length) throw deltaCapacity;
                    // v3 compresses the same bounded delta; its installed-byte basis and hashes are unchanged.
                    record = work.resolve("compressed-delta-record.bin").toFile();
                    writeRecord(record, snapshot, original, encoded, compressed, 3);
                    rebuilt = BootImageRebuilder.rebuildRamdiskWithRecoveryFile(base, replacement, candidate, record, POLICY);
                }
            }
            if (rebuilt.image.kernelSize != layout.kernelSize || !rebuilt.equivalence.ok() ||
                    !Arrays.equals(encoded, component(candidate, rebuilt.image))) throw error("READBACK");
            // Exercise the exact recovery bytes before exposing a candidate to the caller.
            Path check = Files.createDirectory(work.resolve("check"));
            if (!readOwned(candidate, check)) throw error("RECOVERY_MISSING");
            File recovered = check.resolve("restored.img").toFile();
            restoreOwned(candidate, recovered, check);
            if (!BootImageInspector.inspect(recovered).sha256.equals(layout.sha256)) throw error("RECOVERY_READBACK");
            unchanged(source, before.sha256);
            UltraInitBootArtifact.verifyArtifact(artifact);
            long changed = BootImageEquivalence.diff(source, candidate).changedBytes;
            publication.publish(candidate, rebuilt.image.sha256);
            if (checkpoint != null) checkpoint.afterPublish(work);
            unchanged(source, before.sha256);
            if (!artifact.isKmiComponent) unchanged(artifact.targetBoot, artifact.targetBootSha256);
            return new Report(before.sha256, rebuilt, Math.toIntExact(changed), record.length(), original.length, encoded.length);
        } catch (IOException | RuntimeException | Error exception) {
            failure = exception; throw exception;
        } finally { finish(work, publication, failure); }
    }

    /** Payload evidence ranks installation carriers; it is not an exact-restore proof. */
    public static boolean hasInstalledPayload(File image) throws IOException {
        BootImageInspector.Report layout = BootImageInspector.inspect(image);
        if (layout.headerVersion < 0 || layout.headerVersion > 4 || layout.ramdiskSize == 0) return false;
        byte[] encoded = component(image, layout);
        boolean owned = UltraInitRamdisk.hasOwnedPath(decode(encoded, ramdisk(encoded).compression));
        unchanged(image, layout.sha256);
        return owned;
    }

    /** Discriminate the ramdisk record format before a kernel inverse reader consumes it. */
    public static boolean hasRamdiskRecoveryRecord(File image) throws IOException {
        Path work = Files.createTempDirectory("maplesu-init-kind-");
        Throwable failure = null;
        try {
            File record = work.resolve("record.bin").toFile();
            if (!BootImageRebuilder.extractRecoveryRecord(image, record, POLICY)) return false;
            try (FileChannel input = FileChannel.open(record.toPath(), StandardOpenOption.READ)) {
                return input.size() >= MAGIC.length && Arrays.equals(MAGIC, BootImageRebuilder.read(input, 0, MAGIC.length));
            }
        } catch (IOException | RuntimeException | Error error) { failure = error; throw error; }
        finally { cleanup(work, failure); }
    }

    /** Public path data does not require an original-image inverse to read the current payload. */
    public static byte[] readDeploymentNamespaceForInstall(File image) throws IOException {
        BootImageInspector.Report layout = BootImageInspector.inspect(image);
        if (layout.headerVersion < 0 || layout.headerVersion > 4 || layout.ramdiskSize == 0) return null;
        byte[] encoded = component(image, layout);
        byte[] cpio = decode(encoded, ramdisk(encoded).compression);
        byte[] deployment = UltraInitRamdisk.readDeploymentNamespace(cpio);
        if (deployment == null && UltraInitRamdisk.hasOwnedPath(cpio))
            deployment = UltraInitRamdisk.readLegacyDeploymentNamespace(cpio);
        unchanged(image, layout.sha256);
        return deployment;
    }

    private static boolean tryReadOwned(File image, Path work) throws IOException {
        try {
            return readOwned(image, work);
        } catch (IOException error) {
            if (error instanceof java.io.InterruptedIOException || Thread.currentThread().isInterrupted()) throw error;
            Files.deleteIfExists(work.resolve("record.bin"));
            Files.deleteIfExists(work.resolve("snapshot.bin"));
            Files.deleteIfExists(work.resolve("original.bin"));
            return false;
        }
    }

    private static void restoreFromCpio(File image, File output, Path work) throws IOException {
        BootImageInspector.Report layout = requireInitBoot(image);
        byte[] encoded = component(image, layout);
        String compression = encoded.length == 0 ? "RAW" : ramdisk(encoded).compression;
        byte[] stripped = UltraInitRamdisk.stripOwned(decode(encoded, compression));
        byte[] reencoded = "RAW".equals(compression) ? stripped : KernelCompression.encode(stripped, compression);
        File cleanRamdisk = work.resolve("cpio-restored-ramdisk.bin").toFile();
        Files.write(cleanRamdisk.toPath(), reencoded, StandardOpenOption.CREATE_NEW);
        File sanitized = sanitizeCorruptedTrailer(image, layout, work);
        BootImageRebuilder.rebuildRamdiskWithRecoveryFile(sanitized, cleanRamdisk, output, null, POLICY);
    }

    /** Exposed inside image-core/ultrakernel for sanitizing leftover flash garbage in block-device tails. */
    public static File sanitizeBootTrailerCopy(File image, File outputCopy) throws IOException {
        BootImageInspector.Report layout = BootImageInspector.inspect(image);
        long page = layout.pageSize;
        long bodyEnd;
        if (layout.headerVersion >= 3) {
            bodyEnd = ((layout.signatureOffset + layout.signatureSize + page - 1) / page) * page;
        } else {
            long end = layout.pageSize;
            long[][] parts = {{layout.kernelOffset, layout.kernelSize}, {layout.ramdiskOffset, layout.ramdiskSize},
                    {layout.secondOffset, layout.secondSize}, {layout.recoveryDtboOffset, layout.recoveryDtboSize},
                    {layout.dtbOffset, layout.dtbSize}};
            for (long[] part : parts) if (part[1] > 0) end = Math.max(end, part[0] + ((part[1] + page - 1) / page) * page);
            bodyEnd = end;
        }
        long originalEnd = layout.fileSize;
        if (layout.fileSize >= 64) {
            byte[] footer = new byte[64];
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(image, "r")) {
                raf.seek(layout.fileSize - 64);
                raf.readFully(footer);
            }
            if (footer[0] == 'A' && footer[1] == 'V' && footer[2] == 'B' && footer[3] == 'f') {
                long origSz = java.nio.ByteBuffer.wrap(footer, 12, 8).order(java.nio.ByteOrder.BIG_ENDIAN).getLong();
                if (origSz >= bodyEnd && origSz <= layout.fileSize - 64) {
                    originalEnd = origSz;
                }
            }
        }
        long cursor = bodyEnd;
        if (layout.headerVersion >= 3 && originalEnd - cursor >= 16384) {
            byte[] avb = new byte[4];
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(image, "r")) {
                raf.seek(cursor);
                raf.readFully(avb);
            }
            if (avb[0] == 'A' && avb[1] == 'V' && avb[2] == 'B' && avb[3] == '0') {
                cursor += 16384;
            }
        }
        Files.copy(image.toPath(), outputCopy.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        if (cursor < originalEnd) {
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(outputCopy, "rw")) {
                byte[] zeros = new byte[65536];
                long pos = cursor;
                while (pos < originalEnd) {
                    int chunk = (int) Math.min(zeros.length, originalEnd - pos);
                    raf.seek(pos);
                    raf.write(zeros, 0, chunk);
                    pos += chunk;
                }
            }
        }
        return outputCopy;
    }

    private static File sanitizeCorruptedTrailer(File image, BootImageInspector.Report layout, Path work)
            throws IOException {
        long page = layout.pageSize;
        long bodyEnd;
        if (layout.headerVersion >= 3) {
            bodyEnd = ((layout.signatureOffset + layout.signatureSize + page - 1) / page) * page;
        } else {
            long end = layout.ramdiskOffset + ((layout.ramdiskSize + page - 1) / page) * page;
            if (layout.secondSize > 0) end = Math.max(end, layout.secondOffset + ((layout.secondSize + page - 1) / page) * page);
            if (layout.recoveryDtboSize > 0) end = Math.max(end, layout.recoveryDtboOffset + ((layout.recoveryDtboSize + page - 1) / page) * page);
            if (layout.dtbSize > 0) end = Math.max(end, layout.dtbOffset + ((layout.dtbSize + page - 1) / page) * page);
            bodyEnd = end;
        }
        long originalEnd = layout.fileSize;
        if (layout.fileSize >= 64) {
            byte[] footer = new byte[64];
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(image, "r")) {
                raf.seek(layout.fileSize - 64);
                raf.readFully(footer);
            }
            if (footer[0] == 'A' && footer[1] == 'V' && footer[2] == 'B' && footer[3] == 'f') {
                long origSz = java.nio.ByteBuffer.wrap(footer, 12, 8).order(java.nio.ByteOrder.BIG_ENDIAN).getLong();
                if (origSz >= bodyEnd && origSz <= layout.fileSize - 64) {
                    originalEnd = origSz;
                }
            }
        }
        long cursor = bodyEnd;
        if (layout.headerVersion >= 3 && originalEnd - cursor >= 16384) {
            byte[] avb = new byte[4];
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(image, "r")) {
                raf.seek(cursor);
                raf.readFully(avb);
            }
            if (avb[0] == 'A' && avb[1] == 'V' && avb[2] == 'B' && avb[3] == '0') {
                cursor += 16384;
            }
        }
        if (cursor >= originalEnd) return image;
        File copy = work.resolve("sanitized-carrier.img").toFile();
        Files.copy(image.toPath(), copy.toPath());
        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(copy, "rw")) {
            byte[] zeros = new byte[65536];
            long pos = cursor;
            while (pos < originalEnd) {
                int chunk = (int) Math.min(zeros.length, originalEnd - pos);
                raf.seek(pos);
                raf.write(zeros, 0, chunk);
                pos += chunk;
            }
        }
        return copy;
    }

    /** Recognizes either an exact tail recovery record or self-contained CPIO ownership markers. */
    public static boolean recognizes(File image) throws IOException {
        BootImageInspector.Report layout = BootImageInspector.inspect(image);
        if (layout.headerVersion < 0 || layout.headerVersion > 4 || layout.ramdiskSize == 0) return false;
        Path work = Files.createTempDirectory("maplesu-init-read-");
        Throwable failure = null;
        try {
            if (tryReadOwned(image, work)) return true;
            return hasInstalledPayload(image);
        } catch (IOException | RuntimeException | Error exception) { failure = exception; throw exception; }
        finally { cleanup(work, failure); }
    }

    /** Reads the deployment namespace directly from CPIO without failing on stale tail records. */
    public static byte[] readDeploymentNamespace(File image) throws IOException {
        return readDeploymentNamespaceForInstall(image);
    }

    /** Restores exact recorded bytes when tail recovery matches, otherwise strips owned CPIO entries in-place. */
    public static File restore(File image, File output) throws IOException {
        return restore(image, output, null);
    }

    static File restore(File image, File output, Checkpoint checkpoint) throws IOException {
        BootImageInspector.Report before = requireInitBoot(image);
        Path work = Files.createTempDirectory(output.toPath().toAbsolutePath().getParent(), ".maplesu-init-restore-");
        Publication publication = new Publication(output, checkpoint);
        Throwable failure = null;
        try {
            File restored = work.resolve("restored.img").toFile();
            String expected;
            if (tryReadOwned(image, work)) {
                restoreOwned(image, restored, work);
                expected = BootImageRecovery.read(work.resolve("snapshot.bin").toFile()).originalImageSha256;
            } else if (hasInstalledPayload(image)) {
                restoreFromCpio(image, restored, work);
                expected = BootImageInspector.inspect(restored).sha256;
            } else {
                throw error("RECOVERY_MISSING");
            }
            unchanged(image, before.sha256);
            publication.publish(restored, expected);
            if (checkpoint != null) checkpoint.afterPublish(work);
            unchanged(image, before.sha256);
            return output;
        } catch (IOException | RuntimeException | Error exception) { failure = exception; throw exception; }
        finally { finish(work, publication, failure); }
    }

    private static void restoreOwned(File image, File output, Path work) throws IOException {
        BootImageRecovery.restore(image, work.resolve("original.bin").toFile(),
                work.resolve("snapshot.bin").toFile(), output);
    }

    private static boolean readOwned(File image, Path work) throws IOException {
        BootImageInspector.Report layout = requireInitBoot(image);
        File record = work.resolve("record.bin").toFile();
        if (!BootImageRebuilder.extractRecoveryRecord(image, record, POLICY)) return unowned(image, layout);
        try (FileChannel input = FileChannel.open(record.toPath(), StandardOpenOption.READ)) {
            if (input.size() < MAGIC.length || !Arrays.equals(MAGIC, BootImageRebuilder.read(input, 0, MAGIC.length)))
                return unowned(image, layout);
            if (input.size() < HEADER_BYTES + 32) throw error("RECOVERY_FORMAT");
            ByteBuffer header = ByteBuffer.wrap(BootImageRebuilder.read(input, 0, HEADER_BYTES)).order(ByteOrder.LITTLE_ENDIAN);
            header.position(8);
            int version = header.getInt();
            if ((version < 1 || version > 3) || header.getInt() != HEADER_BYTES) throw error("RECOVERY_VERSION");
            long snapshotBytes = header.getLong(), originalBytes = header.getLong();
            long storedBytes = input.size() - HEADER_BYTES - snapshotBytes - 32;
            if (snapshotBytes <= 0 || snapshotBytes > BootImageRecovery.MAX_SNAPSHOT_BYTES || originalBytes < 0 ||
                    originalBytes > RamdiskInspector.MAX_COMPONENT_BYTES ||
                    (version == 1 ? storedBytes != originalBytes : storedBytes <= 0 || storedBytes >= originalBytes))
                throw error("RECOVERY_SIZE");
            byte[] installedHash = new byte[32]; header.get(installedHash);
            byte[] installed = version >= 2 ? component(image, layout) : null;
            if (!hex(installedHash).equals(KernelIdentity.sha256(installed == null ? component(image, layout) : installed)) ||
                    !hex(BootImageRebuilder.read(input, input.size() - 32, 32)).equals(
                            BootImageRebuilder.hash(input, 0, input.size() - 32))) throw error("RECOVERY_CHECKSUM");
            copyRange(input, HEADER_BYTES, snapshotBytes, work.resolve("snapshot.bin"));
            if (version == 1) copyRange(input, HEADER_BYTES + snapshotBytes, originalBytes, work.resolve("original.bin"));
            else {
                byte[] delta = BootImageRebuilder.read(input, HEADER_BYTES + snapshotBytes, (int) storedBytes);
                if (version == 3) delta = KernelCompression.decode(delta, "GZIP", (int) originalBytes);
                Files.write(work.resolve("original.bin"), InitBootRecoveryDelta.decode(
                        delta, installed, (int) originalBytes), StandardOpenOption.CREATE_NEW);
            }
            BootImageRecovery.Snapshot snapshot = BootImageRecovery.read(work.resolve("snapshot.bin").toFile());
            if (snapshot.target != BootImageRecovery.Component.RAMDISK || snapshot.targetComponentBytes != originalBytes ||
                    !snapshot.targetComponentSha256.equals(hash(work.resolve("original.bin")))) throw error("RECOVERY_TARGET");
            unchanged(image, layout.sha256);
            return true;
        }
    }

    private static boolean unowned(File image, BootImageInspector.Report layout) throws IOException {
        if (layout.ramdiskSize == 0) {
            unchanged(image, layout.sha256);
            return false;
        }
        byte[] encoded = component(image, layout);
        RamdiskInspector.Report report = ramdisk(encoded);
        if (UltraInitRamdisk.hasOwnedPath(decode(encoded, report.compression))) throw error("RECOVERY_MISSING");
        unchanged(image, layout.sha256);
        return false;
    }

    private static void writeRecord(File file, File snapshot, byte[] original, byte[] installed) throws IOException {
        writeRecord(file, snapshot, original, installed, null);
    }

    private static void writeRecord(File file, File snapshot, byte[] original, byte[] installed, byte[] delta) throws IOException {
        writeRecord(file, snapshot, original, installed, delta == null ? original : delta, delta == null ? 1 : 2);
    }

    private static void writeRecord(File file, File snapshot, byte[] original, byte[] installed, byte[] stored, int version) throws IOException {
        long snapshotSize = Files.size(snapshot.toPath());
        if (HEADER_BYTES + snapshotSize + stored.length + 32 > BootImageRebuilder.MAX_RECOVERY_FILE_BYTES)
            throw error("RECOVERY_SIZE");
        try (FileChannel out = FileChannel.open(file.toPath(), StandardOpenOption.CREATE_NEW,
                StandardOpenOption.READ, StandardOpenOption.WRITE);
             FileChannel saved = FileChannel.open(snapshot.toPath(), StandardOpenOption.READ)) {
            ByteBuffer header = ByteBuffer.allocate(HEADER_BYTES).order(ByteOrder.LITTLE_ENDIAN);
            header.put(MAGIC).putInt(version).putInt(HEADER_BYTES).putLong(snapshotSize).putLong(original.length)
                    .put(unhex(KernelIdentity.sha256(installed)));
            header.flip(); BootImageRebuilder.write(out, header);
            BootImageRebuilder.copy(saved, 0, snapshotSize, out);
            BootImageRebuilder.write(out, ByteBuffer.wrap(stored));
            byte[] digest = unhex(BootImageRebuilder.hash(out, 0, out.position()));
            BootImageRebuilder.write(out, ByteBuffer.wrap(digest)); out.force(true);
        }
    }

    static byte[] component(File image, BootImageInspector.Report report) throws IOException {
        if (report.ramdiskSize < 0 || report.ramdiskSize > RamdiskInspector.MAX_COMPONENT_BYTES) throw error("RAMDISK_SIZE");
        return range(image, report.ramdiskOffset, (int) report.ramdiskSize);
    }

    static byte[] range(File file, long offset, int size) throws IOException {
        try (FileChannel input = FileChannel.open(file.toPath(), StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            if (offset < 0 || size < 0 || size > input.size() - offset) throw error("COMPONENT_RANGE");
            return BootImageRebuilder.read(input, offset, size);
        }
    }

    private static byte[] decode(byte[] encoded, String format) throws IOException {
        return "RAW".equals(format) ? encoded.clone() :
                KernelCompression.decode(encoded, format, (int) RamdiskInspector.DEFAULT_MAX_BYTES);
    }

    private static RamdiskInspector.Report ramdisk(byte[] encoded) throws IOException {
        RamdiskInspector.Report result = RamdiskInspector.inspectRamdisk(encoded);
        if (result.malformed) throw error("RAMDISK:" + result.errorCode);
        return result;
    }

    private static BootImageInspector.Report requireInitBoot(File image) throws IOException {
        BootImageRebuilder.input(image.toPath(), 4096, RamdiskInspector.MAX_IMAGE_BYTES, "ULTRA_INIT_IMAGE_SIZE");
        BootImageInspector.Report report = BootImageInspector.inspect(image);
        if (report.headerVersion < 0 || report.headerVersion > 4 ||
                (report.kernelSize == 0 && (report.headerVersion != 4 || report.ramdiskSize == 0))) throw error("CONTAINER");
        return report;
    }

    private static void copyRange(FileChannel input, long start, long length, Path output) throws IOException {
        try (FileChannel out = FileChannel.open(output, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            BootImageRebuilder.copy(input, start, length, out); out.force(true);
        }
    }

    private static final class Publication {
        final Path path;
        final Checkpoint checkpoint;
        BootImageRebuilder.OutputIdentity identity = null;
        String expectedHash;
        Publication(File output, Checkpoint checkpoint) { path = output.toPath(); this.checkpoint = checkpoint; }

        void publish(File candidate, String expected) throws IOException {
            expectedHash = expected;
            Path staged = candidate.toPath();
            Path anchor = path.resolveSibling(".maplesu-init-" + UUID.randomUUID() + ".anchor");
            try (FileChannel input = FileChannel.open(staged, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
                // Capture before exposing a path: a capture/close failure leaves no unowned output.
                identity = checkpoint == null ? BootImageRebuilder.OutputIdentity.capture(staged, anchor) :
                        checkpoint.capture(staged, anchor);
                if (!identity.matches(staged) || !expected.equals(BootImageRebuilder.hash(input, 0, input.size()))) throw error("READBACK");
                BootImageRebuilder.cancelled();
            }
            // Staging is in the output parent filesystem. No REPLACE_EXISTING or ATOMIC_MOVE:
            // the latter may replace an existing destination despite the absent replace option.
            Files.move(staged, path);
            verify();
        }

        void releaseAnchor() throws IOException {
            if (identity != null && identity.anchor != null) Files.deleteIfExists(identity.anchor);
        }

        void verify() throws IOException {
            if (identity == null || !identity.matches(path) || !expectedHash.equals(hash(path))) throw error("READBACK");
        }

        void abort(Throwable primary) throws IOException {
            BootImageRebuilder.cleanup(() -> {
                if (identity != null && Files.exists(path, LinkOption.NOFOLLOW_LINKS) && identity.matches(path)) Files.delete(path);
            }, this::releaseAnchor, primary);
        }
    }

    private static void finish(Path work, Publication publication, Throwable primary) throws IOException {
        Throwable problem = primary;
        try { cleanup(work, problem); }
        catch (IOException | RuntimeException | Error exception) { problem = exception; }
        if (problem == null) {
            try { BootImageRebuilder.cancelled(); publication.verify(); publication.releaseAnchor(); }
            catch (IOException | RuntimeException | Error exception) { problem = exception; }
        }
        if (problem != null) {
            publication.abort(problem);
            if (primary == null) {
                if (problem instanceof IOException) throw (IOException) problem;
                if (problem instanceof RuntimeException) throw (RuntimeException) problem;
                throw (Error) problem;
            }
        }
    }

    private static void cleanup(Path work, Throwable primary) throws IOException {
        BootImageRebuilder.cleanup(() -> {
            try (var files = Files.walk(work)) {
                var iterator = files.sorted(java.util.Comparator.reverseOrder()).iterator();
                while (iterator.hasNext()) Files.delete(iterator.next());
            }
        }, () -> {}, primary);
    }

    static String hash(Path file) throws IOException {
        try (FileChannel input = FileChannel.open(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            return BootImageRebuilder.hash(input, 0, input.size());
        }
    }

    private static void unchanged(File file, String expected) throws IOException {
        if (!expected.equals(hash(file.toPath()))) throw error("SOURCE_CHANGED");
    }

    static void credentialShape(byte[] bytes) throws IOException {
        if (bytes == null || bytes.length != 48) throw error("CREDENTIAL_INVALID");
        for (byte value : bytes) if (!(value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' ||
                value >= '0' && value <= '9')) throw error("CREDENTIAL_INVALID");
    }

    static void deploymentNamespaceShape(byte[] bytes) throws IOException {
        // Canonical manager_deployment_namespace.h: LE magic, schema1, sizeof(record), name16.
        if (bytes == null || bytes.length != 24) throw error("DEPLOYMENT_NAMESPACE_INVALID");
        ByteBuffer record = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        if (record.getInt(0) != 0x4e44534d || record.getShort(4) != 1 || record.getShort(6) != 24)
            throw error("DEPLOYMENT_NAMESPACE_INVALID");
        for (int index = 8; index < 24; index++) {
            byte value = bytes[index];
            if (!(value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' || value >= '0' && value <= '9'))
                throw error("DEPLOYMENT_NAMESPACE_INVALID");
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) out.append(Character.forDigit((value >>> 4) & 15, 16)).append(Character.forDigit(value & 15, 16));
        return out.toString();
    }
    private static byte[] unhex(String value) {
        byte[] out = new byte[value.length() / 2];
        for (int index = 0; index < out.length; index++) out[index] = (byte) Integer.parseInt(value.substring(index * 2, index * 2 + 2), 16);
        return out;
    }
    private static IOException error(String code) { return new IOException("ULTRA_INIT_BOOT_" + code); }
}
