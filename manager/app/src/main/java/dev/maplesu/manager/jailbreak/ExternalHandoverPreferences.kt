package dev.maplesu.manager.jailbreak

import android.content.Context
import android.system.Os
import android.util.Log
import dev.maplesu.manager.runtime.BootId
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import org.json.JSONObject

/**
 * User-selected target mode and pre-staged L3 payload for external escalation tools
 * (e.g. DirtyFrag / DFRoot / TimerRoot) that hand over uid=0 to MapleSU's `libksud.so`
 * without MapleSU ever auto-running its own built-in exploit.
 *
 * Stored at `<DE>/maplesu-external-handover.env` with mode `0600` (readable only by
 * MapleSU and root, never by other apps — zero side-channel leaks).
 */
object ExternalHandoverPreferences {
    private const val TAG = "MapleSUExternalHandover"

    const val ENV_FILE = "maplesu-external-handover.env"
    const val ENV_SCHEMA = "maplesu.external.handover.v1"
    const val HANDOVER_RECEIPT_FILE = "maplesu-handover.json"
    const val PROVIDER_EXTERNAL = "external"
    const val TARGET_ULTRA = "ultra"
    const val TARGET_NORMAL = "normal"

    data class Config(
        val targetBackend: String,
        val stage2Sha256: String? = null,
    ) {
        val targetWire: String
            get() = if (targetBackend == JailbreakRequest.BACKEND_KSU) TARGET_NORMAL else TARGET_ULTRA
    }

    data class Receipt(
        val attemptId: String,
        val bootId: String,
        val target: String,
        val provider: String,
        val stage2: String,
        val gate: String,
        val enforcingFinal: Int,
        val restoreFailures: Int,
    )

    private val UUID_RE = Regex("^[0-9a-f-]{36}$")
    private val HEX64_RE = Regex("^[0-9a-fA-F]{64}$")

    /** Parse the `maplesu-external-handover.env` document; defaults to Ultra (`BACKEND_HOOK`). */
    @JvmStatic
    fun parseEnv(text: String?): Config {
        if (text.isNullOrBlank()) return Config(JailbreakRequest.BACKEND_HOOK, null)
        var targetBackend = JailbreakRequest.BACKEND_HOOK
        var stage2Sha256: String? = null
        text.lineSequence()
            .flatMap { it.trim().split(Regex("\\s+")).asSequence() }
            .forEach { token ->
                val eq = token.indexOf('=')
                if (eq <= 0) return@forEach
                val key = token.substring(0, eq)
                val value = token.substring(eq + 1)
                when (key) {
                    "target" -> targetBackend = when (value) {
                        TARGET_NORMAL -> JailbreakRequest.BACKEND_KSU
                        else -> JailbreakRequest.BACKEND_HOOK
                    }
                    "stage2_sha256" -> if (HEX64_RE.matches(value)) {
                        stage2Sha256 = value.lowercase()
                    }
                }
            }
        return Config(targetBackend, stage2Sha256)
    }

    /** Format the `maplesu-external-handover.env` document. */
    @JvmStatic
    @JvmOverloads
    fun formatEnv(
        targetBackend: String,
        stage2Sha256: String?,
        bootstrapPath: String? = null,
    ): String {
        val wire = if (targetBackend == JailbreakRequest.BACKEND_KSU) TARGET_NORMAL else TARGET_ULTRA
        return buildString {
            append("schema=").append(ENV_SCHEMA).append('\n')
            append("target=").append(wire).append('\n')
            if (wire == TARGET_ULTRA && !stage2Sha256.isNullOrBlank() && HEX64_RE.matches(stage2Sha256)) {
                append("stage2_sha256=").append(stage2Sha256.lowercase()).append('\n')
            }
            if (!bootstrapPath.isNullOrBlank() && bootstrapPath.startsWith("/data/app/") && !bootstrapPath.contains("..")) {
                append("bootstrap_path=").append(bootstrapPath).append('\n')
            }
        }
    }

    /**
     * Pure parser for `<DE>/maplesu-handover.json` written by `bootstrap --handover`
     * when invoked by an external escalation tool (`provider == "external"`).
     */
    @JvmStatic
    fun parseExternalUltraReceipt(text: String?, currentBootId: String?): Receipt? {
        if (text.isNullOrBlank() || currentBootId.isNullOrBlank()) return null
        return runCatching {
            val doc = JSONObject(text)
            if (doc.optString("schema") != "maplesu.handover.v1") return null
            val provider = doc.optString("provider")
            if (provider != PROVIDER_EXTERNAL) return null
            val target = doc.optString("target")
            if (target != TARGET_ULTRA) return null
            val bootId = doc.optString("bootId")
            if (bootId != currentBootId) return null
            val attemptId = doc.optString("attempt")
            if (!UUID_RE.matches(attemptId)) return null
            if (doc.optString("verdict") != "OK") return null
            val carrier = doc.optJSONObject("carrier") ?: return null
            if (carrier.optString("kind") != "l3-gate") return null
            val gate = carrier.optString("gate")
            if (gate != "ARMED") return null
            val stage2 = carrier.optString("stage2")
            if (stage2 != "LOADED" && stage2 != "ALREADY_RESIDENT") return null
            val restore = doc.optJSONObject("restore") ?: return null
            val enforcingFinal = restore.optInt("enforcingFinal", -1)
            val restoreFailures = restore.optInt("failures", -1)
            if (enforcingFinal != 1 || restoreFailures != 0) return null
            Receipt(
                attemptId = attemptId,
                bootId = bootId,
                target = target,
                provider = provider,
                stage2 = stage2,
                gate = gate,
                enforcingFinal = enforcingFinal,
                restoreFailures = restoreFailures,
            )
        }.getOrNull()
    }

    fun envFile(context: Context): File =
        File(context.createDeviceProtectedStorageContext().dataDir, ENV_FILE)

    fun receiptFile(context: Context): File =
        File(context.createDeviceProtectedStorageContext().dataDir, HANDOVER_RECEIPT_FILE)

    /** Current user-selected target mode for external escalation handover (default: Ultra). */
    @JvmStatic
    fun readTarget(context: Context): String {
        val file = envFile(context)
        val text = runCatching { if (file.isFile) file.readText(Charsets.UTF_8) else null }.getOrNull()
        return parseEnv(text).targetBackend
    }

    /** Path to MapleSU's `libksud.so` inside `nativeLibraryDir` for external escalation tools. */
    @JvmStatic
    fun ksudPath(context: Context): String =
        File(context.applicationInfo.nativeLibraryDir, "libksud.so").absolutePath

    /**
     * Persist target mode (`BACKEND_HOOK` = Ultra, `BACKEND_KSU` = Normal) and pre-stage
     * `<DE>/maplesu_stage2.ko` when Ultra is selected so external tools invoking `libksud.so`
     * can complete the Ultra handover without running any built-in exploit.
     */
    @JvmStatic
    fun sync(context: Context, targetBackend: String = readTarget(context)): Config {
        val app = context.applicationContext
        val directory = app.createDeviceProtectedStorageContext().dataDir
        if (!directory.isDirectory) directory.mkdirs()

        val effectiveBackend = if (targetBackend == JailbreakRequest.BACKEND_KSU) {
            JailbreakRequest.BACKEND_KSU
        } else {
            JailbreakRequest.BACKEND_HOOK
        }

        var stage2Digest: String? = null
        if (effectiveBackend == JailbreakRequest.BACKEND_HOOK) {
            stage2Digest = ensureStage2Prestaged(app, directory)
        }

        val bootstrapPath = File(app.applicationInfo.nativeLibraryDir, "libmaplesu_dirtyfrag_bootstrap.so")
            .takeIf { it.isFile }?.absolutePath
        val content = formatEnv(effectiveBackend, stage2Digest, bootstrapPath)
        writePrivateAtomically(File(directory, ENV_FILE), content)
        return Config(effectiveBackend, stage2Digest)
    }

    /** Lightweight startup sync: creates default `target=ultra` + `maplesu_stage2.ko` if missing. */
    @JvmStatic
    fun syncIfNeeded(context: Context) {
        runCatching {
            val app = context.applicationContext
            val directory = app.createDeviceProtectedStorageContext().dataDir
            val env = File(directory, ENV_FILE)
            val current = parseEnv(if (env.isFile) env.readText(Charsets.UTF_8) else null)
            val stage2 = File(directory, IrImages.STAGE2_FILE)
            val needsStage2 = current.targetBackend == JailbreakRequest.BACKEND_HOOK &&
                (!stage2.isFile || current.stage2Sha256.isNullOrBlank())
            if (!env.isFile || needsStage2) {
                sync(app, current.targetBackend)
            }
        }.onFailure {
            Log.w(TAG, "external handover pre-stage skipped: ${it.message}")
        }
    }

    /**
     * Reads a verified root-owned external Ultra handover receipt for the current boot.
     * Never triggers any exploit; strictly passive verification of `st_uid == 0` evidence.
     */
    @JvmStatic
    fun readValidExternalReceipt(context: Context, currentBootId: String? = BootId.read()): Receipt? {
        if (currentBootId.isNullOrBlank()) return null
        val file = receiptFile(context)
        if (!file.isFile) return null
        val owner = runCatching { Os.stat(file.path).st_uid }.getOrNull()
        if (owner != 0) return null
        val text = runCatching { file.readText(Charsets.UTF_8) }.getOrNull() ?: return null
        return parseExternalUltraReceipt(text, currentBootId)
    }

    /** True when a valid external Ultra receipt exists for this boot and is not yet adopted as DAEMON_READY. */
    @JvmStatic
    fun hasPendingExternalReceipt(context: Context): Boolean {
        val bootId = BootId.read() ?: return false
        val receipt = readValidExternalReceipt(context, bootId) ?: return false
        val status = JailbreakStatus.read(context)
        return status == null ||
            status.bootId != bootId ||
            status.attemptId != receipt.attemptId ||
            status.stage != JailbreakStatus.STAGE_DAEMON_READY ||
            status.failure != null
    }

    private fun ensureStage2Prestaged(context: Context, directory: File): String? {
        val existing = File(directory, IrImages.STAGE2_FILE)
        val release = runCatching { Os.uname().release }.getOrNull()
        val expected = release?.let { IrImages.inventory(context).l3For(it) }
        if (expected != null && existing.isFile && existing.length() == expected.bytes) {
            val digest = runCatching { sha256Hex(existing) }.getOrNull()
            if (digest != null && digest.equals(expected.sha256, ignoreCase = true)) {
                return expected.sha256.lowercase()
            }
        }
        return runCatching {
            IrImages.stageHookModule(context, directory)?.takeIf { it.isNotEmpty() }?.lowercase()
        }.onFailure {
            Log.w(TAG, "stage2 pre-stage unavailable for $release: ${it.message}")
        }.getOrNull()
    }

    private fun sha256Hex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(16384)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun writePrivateAtomically(target: File, content: String) {
        val staging = File(target.parentFile, "${target.name}.new")
        runCatching {
            staging.writeText(content, Charsets.UTF_8)
            runCatching {
                Files.setPosixFilePermissions(
                    staging.toPath(),
                    PosixFilePermissions.fromString("rw-------"),
                )
            }.onFailure {
                runCatching { Os.chmod(staging.path, 384) }
            }
            Files.move(staging.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            runCatching { Os.chmod(target.path, 384) }
        }.onFailure {
            runCatching { staging.delete() }
            Log.w(TAG, "write ${target.name} failed: ${it.message}")
        }
    }
}
