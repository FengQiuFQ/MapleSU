package dev.maplesu.manager.workmode.service

import dev.maplesu.image.BootImageInspector
import dev.maplesu.image.RamdiskInspector
import dev.maplesu.image.UltraInitBootProducer
import dev.maplesu.manager.installer.KsuKernelPreservation
import dev.maplesu.manager.ksu.KsuBootInfoSubcommand
import dev.maplesu.manager.ksu.KsuCommands
import dev.maplesu.manager.ksu.KsuInstallProducer
import dev.maplesu.manager.ksu.KsuRootCommandRunner
import dev.maplesu.manager.ksu.KsuShellResult
import dev.maplesu.manager.ksu.KsuTimeouts
import dev.maplesu.manager.ksu.RamdiskState
import dev.maplesu.manager.ultrakernel.UltraKernelAssetSource
import dev.maplesu.manager.ultrakernel.UltraKernelOriginalRecovery
import dev.maplesu.manager.ultrakernel.UltraKernelPlan
import dev.maplesu.manager.ultrakernel.UltraKernelSpec
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.switch.CandidateResult
import dev.maplesu.manager.workmode.switch.ModeSwitchCodes
import dev.maplesu.manager.workmode.switch.ModeSwitchHashes
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.LinkOption

/** Builds only a recovered source copy; callers own partition snapshots and writes. */
internal class ModeSwitchSourceRecovery(
    private val assets: UltraKernelAssetSource,
    private val receiptsDirectory: File,
    private val retainedOriginals: List<File>,
    private val daemon: String,
    private val runner: KsuRootCommandRunner,
    private val logger: (String) -> Unit = {},
    /** App owner of a root-produced recovery; null is for non-root file callers. */
    private val appUid: Int? = null,
) {
    fun recover(from: WorkMode, partition: String, input: File, outputDir: File,
                sourceKnown: Boolean): CandidateResult = try {
        if (!Files.isRegularFile(input.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            failed("SOURCE_RECOVERY_INPUT_MISSING", input.path)
        } else if (partition !in setOf("boot", "init_boot")) {
            failed("SOURCE_RECOVERY_PARTITION_UNSUPPORTED", partition)
        } else {
            val before = BootImageInspector.inspect(input)
            when (from) {
                WorkMode.KSU -> normal(partition, input, outputDir, sourceKnown, before)
                WorkMode.LITE -> ultra(partition, input, outputDir, sourceKnown, before)
            }
        }
    } catch (error: CommandExecutionFailure) {
        failed("SOURCE_RECOVERY_COMMAND_FAILED", error.message.orEmpty())
    } catch (error: BootImageInspector.InvalidImageException) {
        failed("SOURCE_RECOVERY_CONTAINER_INVALID", error.code)
    } catch (error: IOException) {
        failed(error.message.orEmpty().substringBefore(':').takeIf { it.startsWith("ULTRA_INIT_") }
            ?: "SOURCE_RECOVERY_IO", error.message.orEmpty())
    } catch (error: Exception) {
        val code = if (error.message == ModeSwitchCodes.PRODUCE_OUTPUT_SIZE_INVALID)
            ModeSwitchCodes.PRODUCE_OUTPUT_SIZE_INVALID else "SOURCE_RECOVERY_FAILED"
        failed(code, error.message.orEmpty())
    }

    private fun normal(partition: String, input: File, outputDir: File, sourceKnown: Boolean,
                       before: BootImageInspector.Report): CandidateResult {
        if (partition == "boot" && before.ramdiskSize == 0L && !sourceKnown)
            return complete(input, input, before, "ksu:unchanged:no-ramdisk")

        val query = runCatching {
            execute(KsuCommands.bootInfo(daemon, KsuBootInfoSubcommand.RAMDISK_STATE, input), KsuTimeouts.COMMAND_MS).first
        }.getOrNull()
        val token = if (query?.code == 0) query.out.map(String::trim).filter(String::isNotEmpty).singleOrNull() else null
        val state = RamdiskState.fromToken(token)
        when (state) {
            RamdiskState.STOCK -> return complete(input, input, before, "ksu:unchanged:${state.token}")
            RamdiskState.UNKNOWN, RamdiskState.FOREIGN -> {
                if (!sourceKnown) return complete(input, input, before, "ksu:unchanged:${state.token}")
            }
            RamdiskState.OUR, RamdiskState.COMPATIBLE -> Unit
        }

        val work = workspace(outputDir)
        val compact = File(work, "rebuilt.img")
        val restore = runCatching {
            execute(KsuCommands.bootRebuildCopy(daemon, input, work, compact.name), KsuTimeouts.BOOT_RESTORE_MS).first
        }.getOrNull()
        if (restore?.code != 0 || !Files.isRegularFile(compact.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            val fallback = fallbackCleanCandidate(partition, input, work, before, expectSameKernelBytes = true)
                ?: return failed("SOURCE_RECOVERY_UNAVAILABLE", "$partition ksu restore unavailable")
            val full = fullSizeSwitchCandidate(fallback.first, File(work, "source-base.img"), before.fileSize)
            return complete(input, full, before, fallback.second)
        }
        if (!handoffToApp(compact)) return failed("SOURCE_RECOVERY_OUTPUT_HANDOFF_FAILED", compact.path)
        BootImageInspector.inspect(compact)
        when (val kernel = KsuKernelPreservation.check(partition, input, compact)) {
            is KsuKernelPreservation.Verdict.Rejected -> return failed(kernel.code, kernel.detail)
            KsuKernelPreservation.Verdict.Ok -> Unit
        }
        val full = fullSizeSwitchCandidate(compact, File(work, "source-base.img"), before.fileSize)
        return complete(input, full, before, "ksu:file-only:${state.token}")
    }

    private fun ultra(partition: String, input: File, outputDir: File, sourceKnown: Boolean,
                      before: BootImageInspector.Report): CandidateResult {
        val recognizes = runCatching { UltraInitBootProducer.recognizes(input) }.getOrDefault(false)
        if (partition != "boot" || recognizes) {
            if (!recognizes) {
                return complete(input, input, before, "ultra:unchanged:non-source")
            }
            val work = workspace(outputDir)
            val recovered = runCatching { UltraInitBootProducer.restore(input, File(work, "restored.img")) }.getOrNull()
            if (recovered != null) {
                val full = fullSizeSwitchCandidate(recovered, File(work, "source-base.img"), before.fileSize)
                return complete(input, full, before, "ultra:$partition:owned-writes-restored")
            }
            val fallback = fallbackCleanCandidate(partition, input, work, before, expectSameKernelBytes = partition != "boot")
                ?: return failed("SOURCE_RECOVERY_UNAVAILABLE", "$partition ultra restore unavailable")
            val full = fullSizeSwitchCandidate(fallback.first, File(work, "source-base.img"), before.fileSize)
            return complete(input, full, before, fallback.second)
        }
        val work = workspace(outputDir)
        val recovery = UltraKernelOriginalRecovery(assets)
        val recovered = runCatching {
            recovery.recover(input, receiptsDirectory, retainedOriginals, work)
                ?: recovery.recover(input, receiptsDirectory, emptyList(), work, generatedOnly = true)
        }.getOrNull()
        if (recovered != null) {
            val full = fullSizeSwitchCandidate(recovered.image, File(work, "source-base.img"), before.fileSize)
            return complete(input, full, before, "ultra:${recovered.source.name}")
        }
        if (sourceKnown) {
            val fallback = fallbackCleanCandidate(partition, input, work, before, expectSameKernelBytes = false)
                ?: return failed("SOURCE_RECOVERY_UNAVAILABLE", "$partition ultra kernel original unavailable")
            val full = fullSizeSwitchCandidate(fallback.first, File(work, "source-base.img"), before.fileSize)
            return complete(input, full, before, fallback.second)
        }
        return complete(input, input, before, "ultra:unchanged:non-source")
    }

    private fun handoffToApp(file: File): Boolean {
        val uid = appUid
        if (uid != null) {
            if (uid <= 0) return false
            val command = recoveredImageHandoff(file, uid)
            val transferred = runCatching {
                executeCommand(command, KsuTimeouts.COMMAND_MS, "handoff=$command").first
            }.getOrNull() ?: return false
            if (transferred.code != 0) return false
        }
        return file.canRead()
    }

    private fun hasSdkRecoveryMarker(image: File, header: BootImageInspector.Report): Boolean {
        val components = listOf(
            header.kernelOffset to header.kernelSize,
            header.ramdiskOffset to header.ramdiskSize,
            header.secondOffset to header.secondSize,
            header.recoveryDtboOffset to header.recoveryDtboSize,
            header.dtbOffset to header.dtbSize,
            header.signatureOffset to header.signatureSize,
        )
        val end = components.filter { it.second > 0 }.fold(header.pageSize) { acc, (offset, bytes) ->
            maxOf(acc, ((offset + bytes + header.pageSize - 1) / header.pageSize) * header.pageSize)
        }
        if (image.length() - end < 8) return false
        return runCatching {
            RandomAccessFile(image, "r").use { raf ->
                raf.seek(end)
                val marker = ByteArray(8).also(raf::readFully)
                marker.contentEquals(byteArrayOf(77, 83, 85, 82, 82, 69, 71, 0)) // MSURREG\0
            }
        }.getOrDefault(false)
    }

    private fun isCleanUnpatched(
        partition: String,
        originalInput: File,
        candidate: File,
        expectedSize: Long,
        expectSameKernelBytes: Boolean,
    ): Boolean {
        if (!Files.isRegularFile(candidate.toPath(), LinkOption.NOFOLLOW_LINKS) || !candidate.canRead()) return false
        val report = runCatching { BootImageInspector.inspect(candidate) }.getOrNull() ?: return false
        if (report.fileSize != expectedSize) return false
        if ((partition == "boot") != (report.kernelSize > 0L)) return false
        if (hasSdkRecoveryMarker(candidate, report)) return false
        if (runCatching { UltraInitBootProducer.recognizes(candidate) }.getOrDefault(false)) return false
        if (partition == "boot" &&
            runCatching { UltraKernelOriginalRecovery(assets).hasLocalReceipt(candidate, receiptsDirectory) }.getOrDefault(false)) {
            return false
        }
        if (report.ramdiskSize > 0L) {
            val ramdisk = runCatching { RamdiskInspector.inspect(candidate) }.getOrNull() ?: return false
            if (ramdisk.malformed || ramdisk.hasMagiskMarker) return false
            val hasPatchEntry = ramdisk.entries.any {
                val path = it.path.removePrefix("./")
                path == ".maplesu_ultra" || path.startsWith(".maplesu_ultra/") || path == "init.maplesu.orig" ||
                    path == ".backup" || path.startsWith(".backup/") ||
                    path == "init.magisk.rc" || path == "overlay/init.magisk.rc" ||
                    path == ".apatch" || path.startsWith(".apatch/") || path == "kpimg"
            }
            if (hasPatchEntry) return false
        }
        val ksuQuery = runCatching {
            execute(KsuCommands.bootInfo(daemon, KsuBootInfoSubcommand.RAMDISK_STATE, candidate), KsuTimeouts.COMMAND_MS).first
        }.getOrNull()
        if (ksuQuery?.code == 0) {
            val token = ksuQuery.out.map(String::trim).filter(String::isNotEmpty).singleOrNull()
            val state = RamdiskState.fromToken(token)
            if (state == RamdiskState.OUR || state == RamdiskState.COMPATIBLE || state == RamdiskState.FOREIGN) return false
        }
        if (partition == "boot") {
            if (expectSameKernelBytes) {
                if (KsuKernelPreservation.check(partition, originalInput, candidate) is KsuKernelPreservation.Verdict.Rejected) {
                    return false
                }
            } else {
                val origRelease = runCatching { UltraKernelSpec.releaseOf(UltraKernelPlan.readKernel(originalInput)) }.getOrNull()
                val candRelease = runCatching { UltraKernelSpec.releaseOf(UltraKernelPlan.readKernel(candidate)) }.getOrNull()
                if (origRelease.isNullOrBlank() || origRelease != candRelease) return false
            }
        }
        return true
    }

    private fun fallbackCleanCandidate(
        partition: String,
        input: File,
        work: File,
        before: BootImageInspector.Report,
        expectSameKernelBytes: Boolean,
    ): Pair<File, String>? {
        val baselineCopy = File(work, "fallback-baseline-$partition.img")
        val copySavedScript = buildString {
            appendLine("set -e")
            appendLine("OUT=${KsuInstallProducer.shellJoin(listOf(baselineCopy.absolutePath))}")
            appendLine("for c in '/data/adb/maplesu-workmode/boot/baseline/$partition.img' " +
                "/data/adb/maplesu-workmode/boot/baseline/*/'$partition.img' " +
                "/data/adb/maplesu/install-recovery/originals/*/'$partition.img' " +
                "'/data/adb/maplesu/install-recovery/originals/$partition.img'; do")
            appendLine("  if [ -f \"\$c\" ] && [ ! -L \"\$c\" ]; then")
            appendLine("    cp -f \"\$c\" \"\$OUT\" && exit 0")
            appendLine("  fi")
            appendLine("done")
            appendLine("exit 1")
        }
        val copiedSaved = runCatching {
            executeCommand(copySavedScript, KsuTimeouts.COMMAND_MS, "fallback-saved-$partition").first
        }.getOrNull()
        if (copiedSaved?.code == 0 && handoffToApp(baselineCopy) &&
            isCleanUnpatched(partition, input, baselineCopy, before.fileSize, expectSameKernelBytes)) {
            return baselineCopy to "fallback:saved-baseline:$partition"
        }
        baselineCopy.delete()

        val oppCopy = File(work, "fallback-opposite-slot-$partition.img")
        val dumpOppositeScript = buildString {
            appendLine("s=\$(getprop ro.boot.slot_suffix 2>/dev/null | tr -d ' \\r\\n')")
            appendLine("[ -n \"\$s\" ] || s=\$(getprop ro.boot.slot 2>/dev/null | tr -d ' \\r\\n')")
            appendLine("case \"\$s\" in _a|a) opp='_b' ;; _b|b) opp='_a' ;; *) exit 1 ;; esac")
            appendLine("DEV=\"/dev/block/by-name/${partition}\${opp}\"")
            appendLine("[ -e \"\$DEV\" ] || exit 1")
            appendLine("dd if=\"\$DEV\" of=${KsuInstallProducer.shellJoin(listOf(oppCopy.absolutePath))} bs=1048576 2>/dev/null || exit 1")
        }
        val dumpedOpp = runCatching {
            executeCommand(dumpOppositeScript, KsuTimeouts.BOOT_RESTORE_MS, "fallback-opposite-$partition").first
        }.getOrNull()
        if (dumpedOpp?.code == 0 && handoffToApp(oppCopy) &&
            isCleanUnpatched(partition, input, oppCopy, before.fileSize, expectSameKernelBytes)) {
            return oppCopy to "fallback:opposite-slot:$partition"
        }
        oppCopy.delete()
        return null
    }

    private fun complete(input: File, candidate: File, before: BootImageInspector.Report,
                         evidence: String): CandidateResult {
        if (ModeSwitchHashes.sha256(input) != before.sha256)
            return failed("SOURCE_RECOVERY_INPUT_CHANGED", input.path)
        val report = if (candidate == input) before else BootImageInspector.inspect(candidate)
        return CandidateResult(candidate, report.sha256, report.fileSize, structureEvidence = evidence)
    }

    private fun workspace(outputDir: File): File {
        if (!outputDir.isDirectory && !outputDir.mkdirs()) throw IOException("SOURCE_RECOVERY_OUTPUT_CREATE_FAILED")
        return Files.createTempDirectory(outputDir.toPath(), "source-recovery-").toFile()
    }

    private fun recoveredImageHandoff(image: File, uid: Int): String = buildString {
        appendLine("D=${KsuInstallProducer.shellJoin(listOf(image.parentFile!!.absolutePath))}")
        appendLine("F=${KsuInstallProducer.shellJoin(listOf(image.absolutePath))}")
        appendLine("[ -d \"\$D\" ] && [ ! -L \"\$D\" ] && [ -f \"\$F\" ] && [ ! -L \"\$F\" ] || exit 72")
        appendLine("/system/bin/chown $uid:$uid \"\$F\" || exit 73")
        appendLine("/system/bin/chmod 0600 \"\$F\" || exit 74")
        appendLine("/system/bin/restorecon \"\$F\" 2>/dev/null || true")
        appendLine("[ \"\$(/system/bin/stat -c '%u:%g:%a' \"\$F\")\" = '$uid:$uid:600' ] || exit 75")
        appendLine("C=\$(/system/bin/stat -c '%C' \"\$D\") || exit 76")
        appendLine("case \"\$C\" in u:object_r:*:s0*) ;; *) exit 76 ;; esac")
        appendLine("[ \"\$(/system/bin/stat -c '%C' \"\$F\")\" = \"\$C\" ] || exit 77")
    }

    private fun execute(argv: List<String>, timeoutMs: Long): Pair<KsuShellResult, String> =
        executeCommand(KsuInstallProducer.shellJoin(argv), timeoutMs, "argv=$argv")

    private fun executeCommand(command: String, timeoutMs: Long, description: String): Pair<KsuShellResult, String> {
        val result = try {
            runner.run(command, timeoutMs)
        } catch (error: Exception) {
            val detail = redact("$description exception=${error.javaClass.simpleName}: ${error.message.orEmpty()}")
            logger(detail)
            throw CommandExecutionFailure(detail)
        }
        val detail = redact("$description code=${result.code} stdout=${result.outText} stderr=${result.errText}")
        logger(detail)
        return result to detail
    }

    private fun failed(code: String, detail: String) = CandidateResult(null, "", 0, code, redact(detail))

    private fun redact(text: String) = text.replace(KEY_LIKE, "<REDACTED-KEY>")

    private class CommandExecutionFailure(message: String) : Exception(message)

    private companion object {
        // Match the existing SDK logging rule without introducing an Android runtime dependency.
        val KEY_LIKE = Regex("(?<![A-Za-z0-9])[A-Za-z0-9]{48}(?![A-Za-z0-9])")
    }
}
