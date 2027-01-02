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
                RECEIPT='$receiptPath'
                IDENTITY='${RecoveryPaths.DIR}/identity.json'
                save_receipt() {
                  mkdir -p "${'$'}{RECEIPT%/*}" 2>/dev/null || :
                  if printf '%s\n' "${'$'}VALUE" > "${'$'}RECEIPT.tmp" 2>/dev/null; then
                    chmod 0600 "${'$'}RECEIPT.tmp" 2>/dev/null || :
                    mv -f "${'$'}RECEIPT.tmp" "${'$'}RECEIPT" 2>/dev/null || :
                  fi
                }
                UID_SAVED=''
                PKG_UID_LINE=${'$'}(pm list packages -U --user 0 '$PACKAGE' 2>/dev/null | tr -d '\r' | grep -F 'package:$PACKAGE uid:' | head -n 1 || true)
                if [ -n "${'$'}PKG_UID_LINE" ]; then
                  CAND=${'$'}{PKG_UID_LINE#*uid:}
                  CAND=${'$'}{CAND%%,*}
                  CAND=${'$'}{CAND%% *}
                  case "${'$'}CAND" in ''|*[!0-9]*) ;; *) [ "${'$'}CAND" -ge 10000 ] && UID_SAVED=${'$'}CAND ;; esac
                fi
                if [ -z "${'$'}UID_SAVED" ] && [ -r "${'$'}IDENTITY" ]; then
                  CAND=${'$'}(sed -n 's/.*"uid":\([0-9][0-9]*\).*/\1/p' "${'$'}IDENTITY" 2>/dev/null | head -n 1)
                  case "${'$'}CAND" in ''|*[!0-9]*) ;; *) [ "${'$'}CAND" -ge 10000 ] && UID_SAVED=${'$'}CAND ;; esac
                fi
                if [ -z "${'$'}UID_SAVED" ]; then
                  for D in '/data_mirror/data_ce/null/0/$PACKAGE' '/data/user_de/0/$PACKAGE' '/data/user/0/$PACKAGE' '/data/data/$PACKAGE'; do
                    [ -d "${'$'}D" ] || continue
                    CAND=${'$'}(stat -L -c '%u' "${'$'}D" 2>/dev/null || true)
                    case "${'$'}CAND" in ''|*[!0-9]*) ;; *) if [ "${'$'}CAND" -ge 10000 ]; then UID_SAVED=${'$'}CAND; break; fi ;; esac
                  done
                fi
                if [ -z "${'$'}UID_SAVED" ] && [ -r "${'$'}RECEIPT" ]; then
                  OLD=${'$'}(cat "${'$'}RECEIPT" 2>/dev/null || true)
                  CAND=${'$'}{OLD#*uid=}; CAND=${'$'}{CAND%% *}
                  case "${'$'}CAND" in ''|*[!0-9]*) ;; *) [ "${'$'}CAND" -ge 10000 ] && UID_SAVED=${'$'}CAND ;; esac
                fi
                [ -n "${'$'}UID_SAVED" ] || UID_SAVED=0
                if [ "${'$'}UID_SAVED" -ge 10000 ]; then USER_ID=${'$'}((UID_SAVED / 100000)); else USER_ID=0; fi
                PACKAGES=${'$'}(pm list packages --user "${'$'}USER_ID" '$PACKAGE' 2>&1 || cmd package list packages --user "${'$'}USER_ID" '$PACKAGE' 2>&1) || { CODE=${'$'}?; printf '%s\n' "${'$'}PACKAGES"; fail "${'$'}CODE"; }
                if printf '%s\n' "${'$'}PACKAGES" | tr -d '\r' | grep -qx 'package:$PACKAGE'; then
                  VALUE='$MARKER PREPARED uid='"${'$'}UID_SAVED"' data=retained'
                  save_receipt
                  escape_cg() {
                    TP="${'$'}1"
                    case "${'$'}TP" in ''|*[!0-9]*) return 0;; esac
                    if [ -d /sys/fs/cgroup/uid_0 ]; then
                      mkdir -p "/sys/fs/cgroup/uid_0/pid_${'$'}TP" 2>/dev/null && printf '%s\n' "${'$'}TP" > "/sys/fs/cgroup/uid_0/pid_${'$'}TP/cgroup.procs" 2>/dev/null || :
                    fi
                    for CG in /sys/fs/cgroup/cgroup.procs /sys/fs/cgroup/uid_0/cgroup.procs /sys/fs/cgroup/system/cgroup.procs /dev/freezer/cgroup.procs /dev/cpuctl/cgroup.procs /acct/uid_0/cgroup.procs /acct/cgroup.procs; do
                      grep -qE '(^|/)uid_[1-9][0-9]{4,}(/|$)' "/proc/${'$'}TP/cgroup" 2>/dev/null || break
                      [ -w "${'$'}CG" ] && printf '%s\n' "${'$'}TP" > "${'$'}CG" 2>/dev/null || :
                    done
                  }
                  escape_cg "${'$'}${'$'}"
                  if [ -r '${RecoveryPaths.DIR}/liteweb.pid' ]; then
                    escape_cg "${'$'}(cat '${RecoveryPaths.DIR}/liteweb.pid' 2>/dev/null || true)"
                  fi
                  if [ -x '${RecoveryPaths.DIR}/parasite-start.sh' ]; then
                    for SC in '/system/bin/setsid' 'setsid' 'toybox setsid' ''; do
                      if [ -z "${'$'}SC" ] || ${'$'}SC /system/bin/sh -c ':' >/dev/null 2>&1; then
                        nohup ${'$'}SC /system/bin/sh -c "sleep 2; /system/bin/sh '${RecoveryPaths.DIR}/parasite-start.sh' >/dev/null 2>&1" </dev/null >/dev/null 2>&1 &
                        escape_cg "${'$'}!"
                        break
                      fi
                    done
                  fi
                  STAGE=pm_uninstall
                  RESULT=${'$'}(pm uninstall -k '$PACKAGE' 2>&1 || cmd package uninstall -k '$PACKAGE' 2>&1)
                  CODE=${'$'}?
                  STILL_CHECK=${'$'}(pm list packages --user "${'$'}USER_ID" '$PACKAGE' 2>/dev/null || cmd package list packages --user "${'$'}USER_ID" '$PACKAGE' 2>/dev/null || true)
                  if [ "${'$'}CODE" != 0 ] || printf '%s\n' "${'$'}STILL_CHECK" | tr -d '\r' | grep -qx 'package:$PACKAGE'; then
                    RESULT_USER=${'$'}(pm uninstall -k --user "${'$'}USER_ID" '$PACKAGE' 2>&1 || cmd package uninstall -k --user "${'$'}USER_ID" '$PACKAGE' 2>&1)
                    CODE=${'$'}?
                    RESULT="${'$'}RESULT
${'$'}RESULT_USER"
                  fi
                  printf '%s\n' "${'$'}RESULT"
                  STAGE=package_readback
                  AFTER_OK=0
                  AFTER=${'$'}(pm list packages --user "${'$'}USER_ID" '$PACKAGE' 2>&1 || cmd package list packages --user "${'$'}USER_ID" '$PACKAGE' 2>&1) && AFTER_OK=1
                  if [ "${'$'}AFTER_OK" = 1 ]; then
                    if printf '%s\n' "${'$'}AFTER" | tr -d '\r' | grep -qx 'package:$PACKAGE'; then
                      fail "${'$'}CODE"
                    fi
                  else
                    printf '%s\n' "${'$'}RESULT" | tr -d '\r' | grep -qx 'Success' || fail "${'$'}CODE"
                  fi
                fi
                rm -rf /data/misc/profiles/cur/*/'$PACKAGE' /data/misc/profiles/ref/'$PACKAGE' 2>/dev/null || :
                VALUE='$MARKER ABSENT uid='"${'$'}UID_SAVED"' data=retained'
                save_receipt
                printf '%s\n' "${'$'}VALUE"
            """.trimIndent()
        }

        fun retainedUid(receiptPath: String = RECEIPT_PATH): Int? {
            val receipt = File(receiptPath)
            if (!receipt.exists()) return null
            return runCatching {
                RETAINED_UID.matchEntire(receipt.readText().trim())?.groupValues?.get(1)?.toIntOrNull()
            }.getOrNull()?.takeIf { it >= 10000 }
        }
    }
}

/** Validate the retained manager identity needed by the recovery flow. */
class DaemonManagerRecoveryReadiness(
    private val identityText: () -> String? = { runCatching { File("${RecoveryPaths.DIR}/identity.json").readText() }.getOrNull() },
    private val retainedUidProvider: () -> Int? = { DaemonManagerUninstall.retainedUid() },
) {
    fun ready(): Boolean = runCatching {
        val identity = identityText()?.let(RecoveryIdentity::parse)
        if (identity != null) {
            identity.packageName == DaemonManagerUninstall.PACKAGE && identity.uid >= 10000
        } else {
            (retainedUidProvider() ?: -1) >= 10000
        }
    }.getOrDefault(false)
}
