package dev.maplesu.manager.liteweb.daemon

import dev.maplesu.manager.recovery.RecoveryBundle
import dev.maplesu.manager.recovery.RecoveryCommandResult
import dev.maplesu.manager.recovery.RecoveryCommandRunner
import dev.maplesu.manager.recovery.RecoveryPaths
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import dev.maplesu.manager.litehidden.RecoveryIdentity
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** Fixed manager-only operation. Runs in the recovery daemon, never the app being removed. */
class DaemonManagerUninstall(
    private val bundle: RecoveryBundle,
    private val runner: RecoveryCommandRunner,
    private val hidden: () -> Boolean?,
    private val receiptPath: String = RECEIPT_PATH,
    private val recoveryReady: () -> Boolean = { false },
    private val logger: (String) -> Unit = {},
) {
    @Synchronized
    fun uninstall(): String {
        if (hidden() != true) return failure("MANAGER_HIDE_NOT_VERIFIED")
        val verified = runCatching { bundle.verify() }.getOrNull()
        if (verified?.ok != true || verified.manifest?.packageName != PACKAGE) {
            return failure("MANAGER_RECOVERY_NOT_VERIFIED")
        }
        if (!runCatching(recoveryReady).getOrDefault(false)) return failure("MANAGER_FULL_RESTORE_UNAVAILABLE")
        val result = runCatching { runner.run(script(receiptPath)) }.getOrNull()
            ?: return failure("MANAGER_UNINSTALL_FAILED")
        val command = commandReceipt(result)
        persistCommandReceipt(command.toString())
        val lines = result.output.lineSequence().map(String::trim).filter { it.startsWith(MARKER) }.toList()
        val success = result.code == 0 && lines.size == 1 && RECEIPT.matches(lines.single())
        return if (success) {
            if (result.nativeReceipt == null) """{"ok":true,"state":"absent","data":"retained"}"""
            else buildJsonObject {
                put("ok", true)
                put("state", "absent")
                put("data", "retained")
                put("command", command)
            }.toString()
        } else failure("MANAGER_UNINSTALL_UNVERIFIED",
            listOf("exit=${result.code}", result.detail, result.output).filter(String::isNotEmpty).joinToString(";"), result)
    }

    private fun commandReceipt(result: RecoveryCommandResult) = buildJsonObject {
        put("code", result.code)
        put("output", result.output)
        put("detail", result.detail)
        put("notSubmitted", result.notSubmitted)
        result.nativeReceipt?.let { put("nativeReceipt", it) }
    }

    private fun persistCommandReceipt(raw: String) {
        val saved = runCatching {
            val directory = File(RecoveryPaths.DIR).toPath()
            val temp = Files.createTempFile(directory, ".manager-uninstall-command-", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            try {
                FileOutputStream(temp.toFile()).use { output ->
                    output.write(raw.toByteArray(Charsets.UTF_8))
                    output.fd.sync()
                }
                Files.move(temp, directory.resolve("manager-uninstall-command.json"),
                    StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } finally {
                Files.deleteIfExists(temp)
            }
        }
        if (saved.isFailure) runCatching { logger("MAPLESU_MANAGER_UNINSTALL receipt_save_failed") }
    }

    private fun failure(code: String, detail: String = "", result: RecoveryCommandResult? = null): String {
        logger("MAPLESU_MANAGER_UNINSTALL code=$code")
        return buildJsonObject {
            put("ok", false)
            put("code", code)
            if (detail.isNotEmpty()) put("detail", detail)
            if (result != null) put("command", commandReceipt(result))
        }.toString()
    }

    companion object {
        const val PACKAGE = "dev.maplesu.manager"
        const val RECEIPT_PATH = "${RecoveryPaths.DIR}/manager-uninstall.receipt"
        const val MARKER = "MAPLESU_MANAGER_UNINSTALL"
        val RECEIPT = Regex("^$MARKER ABSENT uid=([0-9]+) data=retained$")
        private val RETAINED_UID = Regex("^$MARKER (?:PREPARED|ABSENT) uid=([0-9]+) data=retained$")

        internal fun script(receiptPath: String): String {
            require(receiptPath.startsWith('/') && !receiptPath.contains('\''))
            return """
                umask 077
                STAGE=initial_packages
                fail() { CODE=${'$'}{1:-${'$'}?}; printf '%s\n' "$MARKER FAILED stage=${'$'}STAGE exit=${'$'}CODE"; exit 1; }
                DATA='/data/user/0/$PACKAGE'
                RECEIPT='$receiptPath'
                save_receipt() {
                  printf '%s\n' "${'$'}VALUE" > "${'$'}RECEIPT.tmp" && chmod 0600 "${'$'}RECEIPT.tmp" && mv -f "${'$'}RECEIPT.tmp" "${'$'}RECEIPT" || fail
                  [ "${'$'}(cat "${'$'}RECEIPT")" = "${'$'}VALUE" ] || fail
                }
                PACKAGES=${'$'}(pm list packages --user 0 '$PACKAGE' 2>&1) || { CODE=${'$'}?; printf '%s\n' "${'$'}PACKAGES"; fail "${'$'}CODE"; }
                if ! printf '%s\n' "${'$'}PACKAGES" | grep -qx 'package:$PACKAGE'; then
                  STAGE=existing_receipt
                  [ -r "${'$'}RECEIPT" ] || fail
                  OLD=${'$'}(cat "${'$'}RECEIPT") || fail
                  UID_SAVED=${'$'}{OLD#*uid=}; UID_SAVED=${'$'}{UID_SAVED%% *}
                  case "${'$'}UID_SAVED" in ''|*[!0-9]*) fail ;; esac
                  [ "${'$'}UID_SAVED" -ge 10000 ] && [ "${'$'}UID_SAVED" -lt 100000 ] || fail
                  VALUE='$MARKER ABSENT uid='"${'$'}UID_SAVED"' data=retained'
                  PREPARED='$MARKER PREPARED uid='"${'$'}UID_SAVED"' data=retained'
                  [ "${'$'}OLD" = "${'$'}VALUE" ] || [ "${'$'}OLD" = "${'$'}PREPARED" ] || fail
                  STAGE=retained_data
                  [ -d "${'$'}DATA" ] && [ "${'$'}(stat -c '%u' "${'$'}DATA")" = "${'$'}UID_SAVED" ] || fail
                  rm -rf /data/misc/profiles/cur/*/'$PACKAGE' /data/misc/profiles/ref/'$PACKAGE' 2>/dev/null || :
                  STAGE=absent_receipt
                  save_receipt
                  printf '%s\n' "${'$'}VALUE"
                  exit 0
                fi
                STAGE=manager_data
                [ -d "${'$'}DATA" ] || fail
                UID_SAVED=${'$'}(stat -c '%u' "${'$'}DATA") || fail
                case "${'$'}UID_SAVED" in ''|*[!0-9]*) fail ;; esac
                [ "${'$'}UID_SAVED" -ge 10000 ] && [ "${'$'}UID_SAVED" -lt 100000 ] || fail
                VALUE='$MARKER PREPARED uid='"${'$'}UID_SAVED"' data=retained'
                STAGE=prepared_receipt
                save_receipt
                STAGE=pm_uninstall
                RESULT=${'$'}(pm uninstall -k '$PACKAGE' 2>&1)
                CODE=${'$'}?
                printf '%s\n' "${'$'}RESULT"
                [ "${'$'}CODE" -eq 0 ] || fail "${'$'}CODE"
                STAGE=pm_uninstall_reply
                printf '%s\n' "${'$'}RESULT" | grep -qx 'Success' || fail
                STAGE=package_readback
                PACKAGES=${'$'}(pm list packages --user 0 '$PACKAGE' 2>&1) || { CODE=${'$'}?; printf '%s\n' "${'$'}PACKAGES"; fail "${'$'}CODE"; }
                if printf '%s\n' "${'$'}PACKAGES" | grep -qx 'package:$PACKAGE'; then fail; fi
                STAGE=retained_data
                [ -d "${'$'}DATA" ] && [ "${'$'}(stat -c '%u' "${'$'}DATA")" = "${'$'}UID_SAVED" ] || fail
                rm -rf /data/misc/profiles/cur/*/'$PACKAGE' /data/misc/profiles/ref/'$PACKAGE' 2>/dev/null || :
                VALUE='$MARKER ABSENT uid='"${'$'}UID_SAVED"' data=retained'
                STAGE=absent_receipt
                save_receipt
                printf '%s\n' "${'$'}VALUE"
            """.trimIndent()
        }

        fun retainedUid(receiptPath: String = RECEIPT_PATH): Int? {
            val receipt = File(receiptPath)
            if (!receipt.exists()) return null
            return runCatching {
                RETAINED_UID.matchEntire(receipt.readText().trim())?.groupValues?.get(1)?.toIntOrNull()
            }.getOrNull()?.takeIf { it in 10000..99999 }
        }
    }
}

/** Validate the retained manager identity needed by the recovery flow. */
class DaemonManagerRecoveryReadiness(
    private val identityText: () -> String? = { File("${RecoveryPaths.DIR}/identity.json").readText() },
) {
    fun ready(): Boolean = runCatching {
        val identity = identityText()?.let(RecoveryIdentity::parse) ?: return false
        identity.packageName == DaemonManagerUninstall.PACKAGE && identity.uid in 10000..99999
    }.getOrDefault(false)
}
