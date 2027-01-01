package dev.maplesu.manager.installer

import dev.maplesu.manager.ultrakernel.UltraKernelAssetSource
import dev.maplesu.manager.ultrakernel.UltraKernelFlow
import dev.maplesu.manager.ultrakernel.UltraKernelOriginalRecovery
import dev.maplesu.manager.ultrakernel.UltraKernelPlan
import dev.maplesu.manager.ultrakernel.UltraKernelSpec
import dev.maplesu.image.BootImageInspector
import dev.maplesu.image.AvbFooter
import dev.maplesu.image.LenovoAvbSigner
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files

internal data class AlternateSlotImages(val slot: String, val images: Map<String, File>)

/** Resolves stock sources for both inspection and preparation; never writes a partition. */
internal class StockOriginalResolver(
    private val assets: UltraKernelAssetSource?,
    private val receipts: File?,
    private val originals: List<File> = emptyList(),
    private val alternate: (File) -> AlternateSlotImages? = { null },
) {
    data class Resolution(val originals: Map<String, File>, val family: String, val sourceSlot: String,
                          val kind: ImageRestorationKind = ImageRestorationKind.EXACT_STOCK,
                          val ownershipSource: String = "")

    /** SDK markers rank source slots; only the actual patcher decides whether input is usable. */
    fun resolveForInstall(snapshot: InstallerSnapshot, live: Map<String, File>, output: File,
                          partition: String): Resolution {
        check(partition in setOf("boot", "init_boot") && partition in snapshot.partitions) {
            "INSTALLER_PARTITION_INVALID"
        }
        val sizes = mapOf(partition to snapshot.partitions.getValue(partition).size)
        fun hasIssueOrSdkMarker(image: File, header: BootImageInspector.Report): Boolean {
            if (hasSdkRecoveryMarker(image, header)) return true
            if (runCatching { dev.maplesu.image.UltraInitBootProducer.recognizes(image) }.getOrDefault(false)) return true
            if (partition == "boot" && receipts != null && assets != null &&
                UltraKernelOriginalRecovery(assets).hasLocalReceipt(image, receipts)) return true
            if (header.ramdiskSize <= 0L) return false
            val ramdisk = runCatching { dev.maplesu.image.RamdiskInspector.inspect(image) }.getOrNull()
                ?: return true
            if (ramdisk.malformed || ramdisk.hasMagiskMarker) return true
            return ramdisk.entries.any {
                val path = it.path.removePrefix("./")
                path == ".maplesu_ultra" || path.startsWith(".maplesu_ultra/") || path == "init.maplesu.orig" ||
                    path == ".backup" || path.startsWith(".backup/") ||
                    path == "init.magisk.rc" || path == "overlay/init.magisk.rc" ||
                    path == ".apatch" || path.startsWith(".apatch/") || path == "kpimg"
            }
        }
        fun slotMatchesRelease(images: Map<String, File>, slot: String): Boolean {
            if (slot == snapshot.slotSuffix) return true
            val bootImage = images["boot"]
            if (partition == "boot") {
                return bootImage != null && runCatching {
                    UltraKernelSpec.releaseOf(UltraKernelPlan.readKernel(bootImage)) == snapshot.kernelRelease
                }.getOrDefault(false)
            }
            return bootImage == null || runCatching {
                UltraKernelSpec.releaseOf(UltraKernelPlan.readKernel(bootImage)) == snapshot.kernelRelease
            }.getOrDefault(true)
        }
        fun validateSlotInput(images: Map<String, File>, slot: String): Pair<File, BootImageInspector.Report>? {
            val image = images[partition] ?: return null
            if (!image.isFile || Files.isSymbolicLink(image.toPath()) || image.length() != sizes[partition]) return null
            val header = try { BootImageInspector.inspect(image) } catch (error: BootImageInspector.InvalidImageException) {
                if (Thread.currentThread().isInterrupted) throw error
                return null
            }
            if ((partition == "boot") != (header.kernelSize > 0)) return null
            if (slot == snapshot.slotSuffix) check(UltraKernelSpec.sha256(image) ==
                snapshot.partitions.getValue(partition).sha256) { "INSTALLER_IMAGE_CHANGED" }
            if (!slotMatchesRelease(images, slot)) return null
            return image to header
        }
        fun candidate(images: Map<String, File>, slot: String, preferUnpatched: Boolean = true): Resolution? {
            val (image, header) = validateSlotInput(images, slot) ?: return null
            if (preferUnpatched && hasIssueOrSdkMarker(image, header)) return null
            return publish(mapOf(partition to image), sizes, output, "slot-input", slot)
        }
        fun recoverOwnedForInstall(images: Map<String, File>, slot: String): Resolution? {
            val (image, _) = validateSlotInput(images, slot) ?: return null
            val targetSize = sizes.getValue(partition)
            val stageDir = File(output, "install-owned-recovery-${slot.ifEmpty { "current" }}")
            return try {
                val restoredRaw = when (partition) {
                    "init_boot" -> {
                        if (assets == null || !dev.maplesu.image.UltraInitBootProducer.recognizes(image)) return null
                        check(stageDir.isDirectory || stageDir.mkdirs()) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
                        dev.maplesu.image.UltraInitBootProducer.restore(image, File(stageDir, "restored-init_boot.img"))
                    }
                    "boot" -> {
                        val recovery = assets?.let(::UltraKernelOriginalRecovery) ?: return null
                        val receiptDir = receipts ?: File(output, "no-receipts")
                        (recovery.recover(image, receiptDir, originals, File(stageDir, "gen"), generatedOnly = true)
                            ?: recovery.recover(image, receiptDir, originals, File(stageDir, "full"), generatedOnly = false))
                            ?.image ?: return null
                    }
                    else -> return null
                }
                if (!restoredRaw.isFile || restoredRaw.length() > targetSize) return null
                val prepared = if (restoredRaw.length() == targetSize) {
                    restoredRaw
                } else {
                    if (AvbFooter.parse(restoredRaw).present) return null
                    check(stageDir.isDirectory || stageDir.mkdirs()) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
                    File(stageDir, "padded-$partition.img").also { padded ->
                        restoredRaw.copyTo(padded, overwrite = true)
                        RandomAccessFile(padded, "rw").use { raf ->
                            raf.setLength(targetSize)
                            raf.fd.sync()
                        }
                    }
                }
                if (slot == snapshot.slotSuffix) check(UltraKernelSpec.sha256(image) ==
                    snapshot.partitions.getValue(partition).sha256) { "INSTALLER_IMAGE_CHANGED" }
                if (partition == "boot" && slot != snapshot.slotSuffix) {
                    val release = runCatching { UltraKernelSpec.releaseOf(UltraKernelPlan.readKernel(prepared)) }.getOrNull()
                    if (release != snapshot.kernelRelease) return null
                }
                publish(mapOf(partition to prepared), sizes, output, "maplesu-owned", slot)
            } catch (error: Throwable) {
                rethrowInstallerCancellation(error)
                if (error is IllegalStateException && error.message == "INSTALLER_IMAGE_CHANGED") throw error
                null
            } finally {
                stageDir.deleteRecursively()
            }
        }
        candidate(live, snapshot.slotSuffix)?.let { return it }
        recoverOwnedForInstall(live, snapshot.slotSuffix)?.let { return it }
        val other = if (snapshot.slotSuffix in setOf("_a", "_b")) {
            runCatching { alternate(File(output, "alternate")) }.onFailure {
                rethrowInstallerCancellation(it)
            }.getOrNull()?.takeIf { it.slot == if (snapshot.slotSuffix == "_a") "_b" else "_a" }
        } else null
        other?.let { candidate(it.images, it.slot, preferUnpatched = true) }?.let { return it }
        other?.let { recoverOwnedForInstall(it.images, it.slot) }?.let { return it }
        // If both slots carry unrecoverable foreign patch markers or structural issues, force-patch current directly.
        candidate(live, snapshot.slotSuffix, preferUnpatched = false)?.let { return it }
        other?.let { candidate(it.images, it.slot, preferUnpatched = false) }?.let { return it }
        error("INSTALLER_SOURCE_INVALID")
    }

    /** The opaque image-owned region is distinct from a KSU ramdisk marker. */
    private fun hasSdkRecoveryMarker(image: File, header: BootImageInspector.Report): Boolean {
        val components = listOf(header.kernelOffset to header.kernelSize, header.ramdiskOffset to header.ramdiskSize,
            header.secondOffset to header.secondSize, header.recoveryDtboOffset to header.recoveryDtboSize,
            header.dtbOffset to header.dtbSize, header.signatureOffset to header.signatureSize)
        val end = components.filter { it.second > 0 }.fold(header.pageSize) { end, (offset, bytes) ->
            maxOf(end, ((offset + bytes + header.pageSize - 1) / header.pageSize) * header.pageSize)
        }
        if (image.length() - end < 8) return false
        return RandomAccessFile(image, "r").use { input ->
            input.seek(end)
            val marker = ByteArray(8).also(input::readFully)
            marker.contentEquals(byteArrayOf(77, 83, 85, 82, 82, 69, 71, 0)) // MSURREG\0
        }
    }

    fun resolveForRestore(snapshot: InstallerSnapshot, live: Map<String, File>, output: File,
                          targets: Set<String>?, selectedManager: String = "", userId: Int = 0,
                          requireSignedOwnedRestore: Boolean = true): Resolution {
        try {
            return resolve(snapshot, live, output, selectedManager, userId, restoreTargets = targets)
        } catch (error: IllegalStateException) {
            if (error.message != "INSTALLER_STOCK_BACKUP_UNAVAILABLE") throw error
            val bootHasOwnedPatch = live["boot"]?.let { boot ->
                val probeDir = File(output, "probe-boot-recovery")
                try {
                    assets?.let(::UltraKernelOriginalRecovery)?.recover(
                        boot, receipts ?: File(output, "no-receipts"), emptyList(),
                        probeDir, generatedOnly = true,
                    ) != null
                } finally {
                    probeDir.deleteRecursively()
                }
            } ?: false
            live["init_boot"]?.takeIf {
                targets == setOf("init_boot") || (targets == null && !bootHasOwnedPatch)
            }?.let { current ->
                if (dev.maplesu.image.UltraInitBootProducer.recognizes(current)) {
                    val row = snapshot.partitions.getValue("init_boot")
                    check(current.length() == row.size && UltraKernelSpec.sha256(current) == row.sha256) {
                        "INSTALLER_IMAGE_CHANGED"
                    }
                    val directory = File(output, "owned-init-recovery").apply {
                        check(isDirectory || mkdirs()) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
                    }
                    val restored = dev.maplesu.image.UltraInitBootProducer.restore(current, File(directory, "restored.img"))
                    check(restored.length() <= row.size) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
                    if (restored.length() < row.size) {
                        check(!AvbFooter.parse(restored).present) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
                        RandomAccessFile(restored, "rw").use { it.setLength(row.size); it.fd.sync() }
                    }
                    check(UltraKernelSpec.sha256(current) == row.sha256) { "INSTALLER_IMAGE_CHANGED" }
                    return publish(mapOf("init_boot" to restored), mapOf("init_boot" to row.size), output,
                        "maplesu-owned", snapshot.slotSuffix).copy(kind = ImageRestorationKind.OWNED_WRITES_REMOVED,
                        ownershipSource = "IMAGE_BOUND_INIT_BOOT_INPUT")
                }
            }
            val recovery = assets?.let(::UltraKernelOriginalRecovery) ?: throw error
            val boot = live["boot"] ?: throw error
            if (targets != null && "boot" !in targets) throw error
            val row = snapshot.partitions["boot"] ?: throw error
            check(boot.length() == row.size && UltraKernelSpec.sha256(boot) == row.sha256) { "INSTALLER_IMAGE_CHANGED" }
            val recovered = recovery.recover(boot, receipts ?: File(output, "no-receipts"), emptyList(),
                File(output, "owned-recovery"), generatedOnly = true) ?: throw error
            // Image-owned and packaged inverses prove the kernel without local install state.
            if (recovered.source !in setOf(UltraKernelOriginalRecovery.Source.IMAGE_BOUND_KERNEL_REVERSE,
                UltraKernelOriginalRecovery.Source.ARCHIVED_KERNEL_REVERSE,
                UltraKernelOriginalRecovery.Source.IMAGE_BOUND_EXACT_INPUT)) throw error
            val signed = requireSignedOwnedRestore && AvbFooter.parse(boot).present
            val signingDirectory = File(output, "owned-recovery-signed")
            try {
                var image = recovered.image
                if (signed) {
                    val main = live["vbmeta"] ?: error("LENOVO_AVB_IMAGE_REQUIRED_vbmeta")
                    val mainRow = snapshot.partitions["vbmeta"] ?: error("LENOVO_AVB_IMAGE_REQUIRED_vbmeta")
                    check(main.length() == mainRow.size && UltraKernelSpec.sha256(main) == mainRow.sha256) { "INSTALLER_IMAGE_CHANGED" }
                    // Boot-only removal preserves the current chain key and never rewrites main vbmeta.
                    LenovoAvbSigner.verifySigned(LenovoAvbSigner.Mode.CHAINED, "boot", mapOf("boot" to boot, "vbmeta" to main))
                    val outputs = LenovoAvbSigner.sign(LenovoAvbSigner.Mode.CHAINED, "boot", image, boot,
                        emptyMap(), signingDirectory, { bits ->
                            LenovoAvbSigner.decodeKey(requireNotNull(assets).read("maplesu/avb/testkey_rsa$bits.pem"))
                        }, {})
                    check(outputs.keys == setOf("boot")) { "INSTALLER_STOCK_TARGETS_INVALID" }
                    image = outputs.getValue("boot")
                    LenovoAvbSigner.verifySigned(LenovoAvbSigner.Mode.CHAINED, "boot", outputs + ("vbmeta" to main))
                    check(UltraKernelSpec.sha256(main) == mainRow.sha256) { "INSTALLER_IMAGE_CHANGED" }
                }
                check(image.length() <= row.size) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
                if (image.length() < row.size) {
                    check(!AvbFooter.parse(image).present) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
                    RandomAccessFile(image, "rw").use { it.setLength(row.size); it.fd.sync() }
                }
                check(UltraKernelSpec.sha256(boot) == row.sha256) { "INSTALLER_IMAGE_CHANGED" }
                val result = publish(mapOf("boot" to image), mapOf("boot" to row.size), output,
                    "maplesu-owned", snapshot.slotSuffix)
                return result.copy(kind = ImageRestorationKind.OWNED_WRITES_REMOVED,
                    ownershipSource = recovered.source.name)
            } catch (failure: Exception) {
                if (signed) File(output, "boot.img").delete()
                throw failure
            } finally {
                if (signed) {
                    recovered.image.delete()
                    signingDirectory.deleteRecursively()
                }
            }
        }
    }

    fun resolve(snapshot: InstallerSnapshot, live: Map<String, File>, output: File,
                selectedManager: String = "", userId: Int = 0, restoreTargets: Set<String>? = null): Resolution {
        if (restoreTargets != null) check(restoreTargets.isNotEmpty() && restoreTargets.all {
            it in setOf("boot", "init_boot") && it in snapshot.partitions
        }) { "INSTALLER_STOCK_TARGETS_INVALID" }
        val sizes = snapshot.partitions.filterKeys { it in (restoreTargets ?: setOf("boot", "init_boot")) }.mapValues { it.value.size }
        val selectedLive = live.filterKeys { it in sizes }
        if (restoreTargets != null) check(selectedLive.keys == restoreTargets) { "INSTALLER_STOCK_BACKUP_UNAVAILABLE" }
        val backup = StockBackupResolver(managerPackage = selectedManager.takeIf { it.isNotBlank() }, userId = userId)
        val boot = selectedLive["boot"]
        if (restoreTargets == null) check(boot != null) { "INSTALLER_STOCK_BACKUP_UNAVAILABLE" }
        val recovery = assets?.let(::UltraKernelOriginalRecovery)
        val restored = boot?.let { recovery?.recover(it, receipts ?: File(output, "no-receipts"), originals,
            File(output, "exact-recovery")) }
        val local = runCatching {
            val recoveredBoot = restored?.image?.let { original ->
                val size = sizes.getValue("boot")
                if (original.length() == size) original else {
                    // The receipt proves the complete compact source first. Match the writer's
                    // zero padding, but never relocate or bury a stock AVB footer.
                    check(original.length() < size && !AvbFooter.parse(original).present) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
                    File(output, "recovered-partition.img").also { padded ->
                        original.copyTo(padded, overwrite = true)
                        RandomAccessFile(padded, "rw").use { file ->
                            file.seek(file.length())
                            val zeros = ByteArray(64 * 1024)
                            while (file.length() < size) {
                                check(!Thread.currentThread().isInterrupted) { "INSTALLER_CANCELLED" }
                                file.write(zeros, 0, minOf(zeros.size.toLong(), size - file.length()).toInt())
                            }
                            file.fd.sync()
                        }
                    }
                }
            }
            backup.resolve(if (recoveredBoot == null) selectedLive else selectedLive + ("boot" to recoveredBoot), sizes,
                File(output, "local-originals"))
        }
        local.getOrNull()?.let { result ->
            if (restored != null || result.family == "ksu" && result.restoredPartitions.isNotEmpty()) {
                if (restoreTargets != null) check((result.restoredPartitions +
                    if (restored != null) setOf("boot") else emptySet()) == restoreTargets) { "INSTALLER_STOCK_BACKUP_UNAVAILABLE" }
                return publish(result.originals, sizes, output,
                    if (restored != null) "maplesu-receipt" else result.family, snapshot.slotSuffix)
            }
            if (restoreTargets == null) {
                val source = result.originals
                val clean = RamdiskBaselineCleanliness().verify(source, sizes,
                    BaselinePatchEvidence(true, false, null, "current-slot"))
                if (clean.clean && clean.patchMarkers.allAbsent) {
                    check(selectedLive.all { (name, image) ->
                        image.length() == sizes.getValue(name) &&
                            UltraKernelSpec.sha256(image) == snapshot.partitions.getValue(name).sha256
                    }) { "INSTALLER_IMAGE_CHANGED" }
                    return publish(source, sizes, output, "current-slot", snapshot.slotSuffix)
                }
            }
        }
        val other = if (snapshot.slotSuffix in setOf("_a", "_b")) {
            runCatching { alternate(File(output, "alternate")) }.onFailure {
                if (it is InterruptedException) throw it
            }.getOrNull()
        } else null
        if (other == null) throw local.exceptionOrNull() ?: IllegalStateException("INSTALLER_STOCK_BACKUP_UNAVAILABLE")
        check(other.slot == if (snapshot.slotSuffix == "_a") "_b" else "_a") { "INSTALLER_STOCK_SLOT_MISMATCH" }
        if (!sizes.keys.all { name ->
                other.images[name]?.let { it.isFile && !Files.isSymbolicLink(it.toPath()) && it.length() == sizes[name] } == true
            }) {
            throw local.exceptionOrNull() ?: IllegalStateException("INSTALLER_STOCK_BACKUP_UNAVAILABLE")
        }
        other.images["boot"]?.let { otherBoot ->
            val raw = runCatching { UltraKernelPlan.readKernel(otherBoot) }.getOrNull()
            if (raw == null || UltraKernelSpec.releaseOf(raw) != snapshot.kernelRelease) {
                throw local.exceptionOrNull() ?: IllegalStateException("INSTALLER_STOCK_BACKUP_UNAVAILABLE")
            }
        }
        val source = other.images.filterKeys { it in sizes }
        val clean = RamdiskBaselineCleanliness().verify(source, sizes,
            BaselinePatchEvidence(true, false, null, "alternate-slot"))
        if (!clean.clean || !clean.patchMarkers.allAbsent) {
            throw local.exceptionOrNull() ?: IllegalStateException("INSTALLER_STOCK_BACKUP_UNAVAILABLE")
        }
        return publish(source, sizes, output, "alternate-slot", other.slot)
    }

    private fun publish(images: Map<String, File>, sizes: Map<String, Long>, output: File,
                        family: String, slot: String): Resolution {
        check(images.keys == sizes.keys && (output.isDirectory || output.mkdirs())) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
        val published = images.mapValues { (name, image) ->
            val target = File(output, "$name.img")
            check(!Files.isSymbolicLink(target.toPath()) && target.canonicalFile.parentFile == output.canonicalFile &&
                images.values.none { it.canonicalFile == target.canonicalFile }) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
            val hash = UltraKernelSpec.sha256(image)
            image.copyTo(target, overwrite = true)
            check(target.length() == sizes[name] && UltraKernelSpec.sha256(target) == hash) { "INSTALLER_STOCK_BACKUP_MISMATCH" }
            target
        }
        return Resolution(published, family, slot)
    }
}
