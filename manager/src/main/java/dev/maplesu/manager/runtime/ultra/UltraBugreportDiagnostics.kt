// SPDX-License-Identifier: GPL-3.0-or-later
package dev.maplesu.manager.runtime.ultra

import com.maplesu.core.ui.util.BugreportArchive
import java.io.File
import java.net.URLDecoder
import org.json.JSONObject

/** Uses the current-task SDK channel independently of the standard SU shell channel. */
internal object UltraBugreportDiagnostics {
    private const val MAX_TEXT_BYTES = 1536 * 1024
    private const val MAX_COLLECTION_BYTES = 8 * 1024 * 1024
    private val privateHandle = Regex("""(?i)(?<![A-Za-z0-9_])(["']?(?:session[-_ ]?handle|handle|nonce)["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}]+)""")

    private fun redact(text: String): String = privateHandle.replace(BugreportArchive.redact(text)) {
        it.groupValues[1] + "<REDACTED-HANDLE>"
    }

    private fun saveReport(directory: File, report: StringBuilder) {
        runCatching {
            val primary = File(directory, "ultra-authorization.txt")
            val target = if (primary.length() > 0L) File.createTempFile("ultra-authorization-", ".txt", directory) else primary
            val safe = redact(report.toString())
            target.writeText(if (safe.length <= 131072) safe else
                safe.take(65536) + "\n[TRUNCATED_REPORT_MIDDLE char_limit=131072]\n" + safe.takeLast(65536))
        }
    }

    interface Port {
        fun sdkBuildIdentity(): NativeReceipt
        fun suRuntimeStatus(): NativeReceipt? = null
        fun environment(): NativeReceipt
        fun authorizations(): UltraRuntimeClient.SuAuthSnapshot
        fun rootCommand(command: String): NativeReceipt
        fun selfSu(): Pair<Int?, String?>
        fun installedHelperPath(): String? = null
        fun installedHelperReadback(): NativeReceipt? = null
        fun fullUid(): Int = android.os.Process.myUid()
    }

    fun collect(directory: File, enabled: Boolean, portProvider: () -> Port) {
        if (!enabled) return
        val report = StringBuilder(
            "Package-list readback and Manager-only su probe; not a target-app execution proof.\n",
        )
        val port = runCatching(portProvider).getOrElse {
            if (it is InterruptedException) Thread.currentThread().interrupt()
            report.append("port: EXCEPTION:${it.javaClass.simpleName}\n")
            saveReport(directory, report)
            return
        }
        fun record(label: String, read: () -> NativeReceipt?): NativeReceipt? =
            runCatching(read).fold(
                onSuccess = { receipt ->
                    if (receipt == null) return@fold null
                    report.append("$label: ok=${receipt.succeeded} sdkError=${receipt.sdkError} sdkErrorCode=${receipt.sdkErrorCode}\n")
                    receipt.obj("rootCommand")?.let { root ->
                        fun appendFields(values: JSONObject, fields: List<String>, prefix: String = "") {
                            for (field in fields) {
                                val value = values.opt(field)
                                val text = when {
                                    value is Boolean -> value.toString()
                                    (value is Number || value is String) && value.toString().toLongOrNull() != null -> value.toString()
                                    field == "rootPhase" && value is String && value.matches(Regex("[A-Za-z0-9_-]{1,32}")) -> value
                                    else -> continue
                                }
                                report.append("$label.rootCommand.$prefix$field=$text\n")
                            }
                        }
                        // Fixed diagnostic scalars only; never serialize commands, output or handles.
                        appendFields(root, listOf(
                            "error", "phase", "systemError", "workingDirectoryError",
                            "shellCloseAttempted", "shellStatus", "shellError", "transportPhase", "transportError",
                            "childStatus", "childStatusValid", "vendorChildStatus", "vendorChildStatusValid",
                            "receiptComplete", "rootProcess", "rootInvocationKnown", "rootAttempted", "rootReturned",
                            "rootReportReceived", "rootPhase", "rootError", "rootSystemError", "ownerMode",
                            "environmentCompleted", "threadsTotal", "cpusetMoved", "stuneMoved", "cgroupError",
                        ))
                        for (group in listOf("credentials", "taskState")) {
                            root.optJSONObject(group)?.let { values ->
                                appendFields(values, listOf("attempted", "replyObserved", "error", "status", "effects", "completed"), "$group.")
                            }
                        }
                    }
                    receipt
                },
                onFailure = { error ->
                    if (error is InterruptedException) Thread.currentThread().interrupt()
                    report.append("$label: EXCEPTION:${error.javaClass.simpleName}\n")
                    null
                },
            )
        report.append("sdk_build_identity_source=PACKAGED_CONSTANTS; installed identity is collected separately.\n")
        record("sdk_build", port::sdkBuildIdentity)?.let { identity ->
            if (identity.succeeded) {
                for (field in listOf("buildId", "sdkSha256", "helperBuildId")) {
                    report.append("$field=${identity.string(field)}\n")
                }
            }
        }
        record("su_runtime_status", port::suRuntimeStatus)?.let { receipt ->
            report.append("su_runtime_status.rawReceipt=${redact(receipt.raw.take(65536))}\n")
            val flags = receipt.obj("suRuntimeResult")?.optJSONObject("factory")?.opt("flags")
                ?.toString()?.toLongOrNull()
            if (flags != null) {
                // MAPLESU_SU_RUNTIME_* flags are 1, 2, 4 and 8 in request_protocol.h.
                for ((bit, name) in listOf("initialized", "bound", "started", "published").withIndex()) {
                    report.append("su_runtime_status.$name=${flags and (1L shl bit) != 0L}\n")
                }
            }
        }
        record("environment", port::environment)?.let { report.append("state=${it.string("state")}\n") }
        record("su_auth") {
            port.authorizations().also { snapshot ->
                if (snapshot.ok) report.append("packages=${snapshot.packages.joinToString(",")}\n")
            }.receipt
        }
        record("sdk_root_identity") { port.rootCommand("id; getenforce") }?.let { receipt ->
            if (receipt.succeeded) runCatching {
                check(receipt.string("encoding") == "url")
                // Keep actual line breaks: URL/JSON-escaped newlines hide key boundaries from redaction.
                val encoded = receipt.string("result").orEmpty()
                check(encoded.length <= 3 * 8192) { "IDENTITY_OUTPUT_LIMIT" }
                report.append("sdk_root_identity_output:\n")
                    .append(redact(URLDecoder.decode(encoded, "UTF-8"))).append('\n')
            }
        }
        // Fixed, read-only commands. Do not call SuRedirectPrint: SDK init also changes UID-control storage.
        val commands = linkedMapOf(
            "ultra-recovery.txt" to recoveryDiagnostics(),
            "ultra-module-policy.txt" to modulePolicyDiagnostics(),
            "packages.txt" to "cat /data/system/packages.list",
            "dmesg.txt" to ringSnapshot("dmesg", "dmesg", 1048576),
            "ultra-oem-kernel.txt" to oemKernelDiagnostics(),
            "logcat.txt" to ringSnapshot("logcat", "logcat -b all -d -v threadtime", 1048576),
            "ultra-previous-boot.txt" to previousBootDiagnostics(),
            "ultra-vendor-boot.txt" to vendorBootDiagnostics(),
            "ultra-runtime-identity.txt" to runtimeIdentityDiagnostics(),
        )
        val cachedHelper = runCatching { port.installedHelperPath() }.getOrNull()
        val helper = cachedHelper ?: record("installed_helper", port::installedHelperReadback)?.let { receipt ->
            if (receipt.succeeded) UltraInstalledIdentityProbe.parseOwnerReadback(receipt, port.fullUid())?.path
            else null
        }
        if (helper != null && helper.matches(Regex("/data/[A-Za-z0-9]{16}/init"))) {
            commands["ultra-environment-boot.txt"] = bootDiagnostics(helper)
        } else report.append("boot_diagnostics: HELPER_PATH_UNAVAILABLE\n")
        var remainingBytes = MAX_COLLECTION_BYTES
        for ((name, command) in commands) {
            val destination = File(directory, name)
            if (destination.length() > 0L) {
                report.append("$name: PRESERVED_EXISTING bytes=${destination.length()}\n")
                continue
            }
            val receipt = record(name) { port.rootCommand(command) } ?: continue
            val encoded = receipt.string("result") ?: continue
            runCatching {
                check(receipt.string("encoding") == "url")
                if (encoded.length > 3 * MAX_TEXT_BYTES) {
                    report.append("$name: ENCODED_OUTPUT_LIMIT chars=${encoded.length}\n")
                    return@runCatching
                }
                val text = URLDecoder.decode(encoded, "UTF-8")
                // A shell may fail after emitting partial evidence. Retain only our framed source output.
                if (!receipt.succeeded && !text.startsWith("diagnostic_source=")) return@runCatching
                val safe = redact(text)
                val bytes = safe.toByteArray(Charsets.UTF_8).size
                if (bytes > MAX_TEXT_BYTES || bytes > remainingBytes) {
                    report.append("$name: DECODED_OUTPUT_LIMIT bytes=$bytes remaining=$remainingBytes\n")
                    return@runCatching
                }
                destination.writeText(safe)
                remainingBytes -= bytes
                report.append("$name: storedBytes=$bytes\n")
            }.onFailure { report.append("$name: DECODE_OR_WRITE_FAILED:${it.javaClass.simpleName}\n") }
        }
        runCatching { port.selfSu() }.fold(
            onSuccess = { (uid, failure) -> report.append("manager_no_key_su: uid=$uid failure=$failure\n") },
            onFailure = { report.append("manager_no_key_su: EXCEPTION:${it.javaClass.simpleName}\n") },
        )
        // .txt is included in BugreportArchive's root-key/token redaction pass.
        saveReport(directory, report)
    }


    private fun snapshotHeader(source: String, scope: String): String = """
        echo 'diagnostic_source=$source'
        echo 'boot_scope=$scope'
        printf 'collection_boot_id='; cat /proc/sys/kernel/random/boot_id 2>&1
        echo "boot_id_read_rc=${'$'}?"
        printf 'collection_uptime='; cat /proc/uptime 2>&1
        echo "uptime_read_rc=${'$'}?"
    """.trimIndent()

    /** Read the complete ring before selection; bound bytes sent across JNI, including both ends. */
    private fun ringSnapshot(source: String, command: String, limit: Int, filter: String? = null): String =
        snapshotHeader(source, "CURRENT_RING_UNVERIFIED_ENTRIES") + "\n" + """
        export LC_ALL=C
        D=${'$'}($command 2>&1)
        R=${'$'}?
        echo "source_rc=${'$'}R"
        printf 'source_bytes='; printf '%s' "${'$'}D" | wc -c
        echo 'trailing_newlines=SHELL_NORMALIZED'
        ${filter.orEmpty()}
        N=${'$'}(printf '%s' "${'$'}D" | wc -c)
        echo "selected_bytes=${'$'}N byte_limit=$limit"
        if [ "${'$'}N" -le $limit ]; then
            echo 'truncated=false'
            printf '%s\n' "${'$'}D"
        else
            echo 'truncated=true retained=head_and_tail'
            printf '%s' "${'$'}D" | head -c ${limit / 2}
            printf '\n[TRUNCATED_MIDDLE byte_limit=$limit]\n'
            printf '%s' "${'$'}D" | tail -c ${limit / 2}
            echo
        fi
        echo "diagnostic_source_end=$source source_rc=${'$'}R"
        exit "${'$'}R"
    """.trimIndent()

    private fun oemKernelDiagnostics(): String = ringSnapshot("oem_kernel", "dmesg", 262144,
        "if [ \"\$R\" -eq 0 ]; then D=\$(printf '%s\\n' \"\$D\" | grep -E 'MapleSU OEM|MapleSU native UID|secureguard_new|root_check|execve_block|MapleSU early init|MapleSU init bridge|MapleSU runtime native accessor|MapleSU preinit|MapleSU module initrc'); echo \"filter_rc=\$?\"; else echo 'filter_rc=SKIPPED_SOURCE_FAILURE'; fi")

    /** No traversal or secret files; every fixed source retains native command status and metadata. */
    private fun boundedFileReader(): String = """
        read_bounded_file() {
            F="${'$'}1"; L="${'$'}2"; SCOPE="${'$'}{3:-PERSISTED_UNVERIFIED}"
            echo "source=${'$'}F boot_scope=${'$'}SCOPE byte_limit=${'$'}L"
            if [ -L "${'$'}F" ]; then echo 'source_state=SYMLINK_SKIPPED'; return; fi
            B=${'$'}(stat -c '%s %Y %i' "${'$'}F" 2>&1); S=${'$'}?
            echo "metadata_before=${'$'}B metadata_rc=${'$'}S"
            [ "${'$'}S" -eq 0 ] && [ -f "${'$'}F" ] || { echo 'source_state=MISSING_OR_NOT_REGULAR'; return; }
            N=${'$'}{B%% *}
            T=${'$'}(head -c "${'$'}((L + 1))" "${'$'}F" 2>&1; S=${'$'}?; printf '.'; exit "${'$'}S"); S=${'$'}?
            T=${'$'}{T%?}
            C=${'$'}(printf '%s' "${'$'}T" | wc -c)
            echo "head_read_rc=${'$'}S captured_head_bytes=${'$'}C"
            if [ "${'$'}N" -le "${'$'}L" ] && [ "${'$'}C" -le "${'$'}L" ]; then
                echo 'truncated=false'
                printf '%s\n' "${'$'}T"
            else
                echo 'truncated=true retained=head_and_tail'
                HALF=${'$'}((L / 2))
                printf '%s' "${'$'}T" | head -c "${'$'}HALF"
                echo; echo '[TRUNCATED_MIDDLE]'
                tail -c "${'$'}HALF" "${'$'}F" 2>&1
                S=${'$'}?; echo; echo "tail_read_rc=${'$'}S"
            fi
            A=${'$'}(stat -c '%s %Y %i' "${'$'}F" 2>&1); S=${'$'}?
            echo "metadata_after=${'$'}A metadata_rc=${'$'}S"
            if [ "${'$'}B" = "${'$'}A" ] && [ "${'$'}S" -eq 0 ]; then echo 'metadata_stable=true'; else echo 'metadata_stable=false'; fi
        }
    """.trimIndent()

    private fun previousBootDiagnostics(): String = snapshotHeader("previous_boot", "PERSISTED_UNVERIFIED") + "\n" +
        boundedFileReader() + "\n" + """
        stat -c 'pstore_mode=%a' /sys/fs/pstore 2>&1; echo "pstore_metadata_rc=${'$'}?"
        COUNT=0
        for F in /sys/fs/pstore/console-* /sys/fs/pstore/dmesg-* /sys/fs/pstore/pmsg-*; do
            [ -f "${'$'}F" ] || continue
            COUNT=${'$'}((COUNT + 1))
            [ "${'$'}COUNT" -le 16 ] || { echo 'TRUNCATED_SOURCE_COUNT limit=16'; break; }
            read_bounded_file "${'$'}F" 65536
        done
        echo "pstore_sources_observed=${'$'}COUNT"
        read_bounded_file /proc/last_kmsg 131072
        echo 'diagnostic_source_end=previous_boot'
    """.trimIndent()

    private fun vendorBootDiagnostics(): String = snapshotHeader("vendor_boot", "PERSISTED_UNVERIFIED") + "\n" +
        boundedFileReader() + "\n" + """
        COUNT=0
        for D in /mnt/oplus/op2/media/log/boot_log /data/adb/sevenk/log; do
            echo "source_directory=${'$'}D boot_scope=PERSISTED_UNVERIFIED"
            stat -c 'mode=%a' "${'$'}D" 2>&1; echo "directory_metadata_rc=${'$'}?"
            [ -L "${'$'}D" ] && { echo 'source_state=SYMLINK_SKIPPED'; continue; }
            for F in "${'$'}D"/*.log "${'$'}D"/*.txt; do
                [ -f "${'$'}F" ] || continue
                COUNT=${'$'}((COUNT + 1))
                [ "${'$'}COUNT" -le 16 ] || { echo 'TRUNCATED_SOURCE_COUNT limit=16'; break 2; }
                read_bounded_file "${'$'}F" 32768
            done
        done
        echo 'diagnostic_source_end=vendor_boot'
    """.trimIndent()

    private fun runtimeIdentityDiagnostics(): String = snapshotHeader("runtime_identity", "CURRENT_READBACK") + "\n" +
        boundedFileReader() + "\n" + """
        echo 'identity_scope=installed_files_and_sysfs; executing_image_not_proven'
        uname -a; echo "uname_rc=${'$'}?"
        getconf PAGESIZE 2>&1; echo "page_size_rc=${'$'}?"
        for P in ro.product.manufacturer ro.product.model ro.product.device ro.build.fingerprint ro.build.version.sdk; do
            printf '%s=' "${'$'}P"; getprop "${'$'}P" 2>&1; echo "property_rc=${'$'}?"
        done
        read_bounded_file /proc/version 4096 CURRENT_READBACK
        for N in version srcversion taint; do
            read_bounded_file "/sys/module/maplesu_ultra_bridge/${'$'}N" 4096 CURRENT_READBACK
        done
        for F in /sys/kernel/notes /sys/module/maplesu_ultra_bridge/notes/.note.gnu.build-id; do
            echo "source=${'$'}F boot_scope=CURRENT_READBACK byte_limit=512 encoding=hex"
            od -An -tx1 -N512 "${'$'}F" 2>&1; echo "source_read_rc=${'$'}?"
            echo 'truncation=NOT_DETERMINED_FIXED_PREFIX'
        done
        echo 'diagnostic_source_end=runtime_identity'
    """.trimIndent()

    /** Export existing evidence only; exporting never installs hooks or repeats SDK probes. */
    private fun modulePolicyDiagnostics(): String = """
        echo 'module_policy_diagnostics:'
        date -u
        uname -a
        printf 'page_size='; getconf PAGESIZE 2>/dev/null || echo UNREADABLE
        printf 'current_boot='; cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo UNREADABLE
        printf 'enforcement='; getenforce 2>/dev/null || echo UNREADABLE
        for N in requested effective attempt experimental experimental-support; do
            echo "state:${'$'}N:"
            F="/data/adb/maplesu/module-policy/${'$'}N"
            if [ -f "${'$'}F" ] && [ ! -L "${'$'}F" ]; then
                head -c 128 "${'$'}F" 2>/dev/null || echo UNREADABLE
            else echo MISSING_OR_UNREADABLE; fi
            echo
        done
        echo 'kernel_notes:hex:'
        od -An -tx1 -N512 /sys/kernel/notes 2>/dev/null || echo UNREADABLE
        echo 'btf_metadata:'
        stat -c 'size=%s mode=%a' /sys/kernel/btf/vmlinux 2>/dev/null || echo MISSING_OR_UNREADABLE
        echo 'kernel_config:bounded_262144_bytes:'
        if [ -f /proc/config.gz ]; then
            gzip -dc /proc/config.gz 2>/dev/null | head -c 262144
        else echo MISSING_OR_UNREADABLE; fi
        echo
        for N in compatibility.previous.log compatibility.log; do
            echo "evidence:${'$'}N:"
            F="/data/adb/maplesu/module-policy/${'$'}N"
            if [ -f "${'$'}F" ] && [ ! -L "${'$'}F" ]; then
                tail -c 65536 "${'$'}F" 2>/dev/null || echo UNREADABLE
            else echo MISSING_OR_UNREADABLE; fi
            echo
        done
        echo 'module_policy_diagnostics_end'
    """.trimIndent()

    /** Read restore facts through the same working Ultra channel; never export keys, token or nonce. */
    private fun recoveryDiagnostics(): String = """
        R='/data/adb/maplesu/recovery'
        echo 'recovery_state:'
        printf 'hidden='
        H=${'$'}(cat /data/adb/maplesu/lite_hidden 2>/dev/null)
        case "${'$'}H" in 0|1) echo "${'$'}H";; *) echo UNREADABLE;; esac
        STAGE=${'$'}(sed -nE 's/^(pending|confirmed):[a-f0-9-]{36}${'$'}/\1/p' "${'$'}R/manager-restore.ticket" 2>/dev/null)
        case "${'$'}STAGE" in pending|confirmed) echo "handover=${'$'}STAGE";; *) echo 'handover=MISSING_OR_INVALID';; esac
        for name in manager.apk manifest.json identity.json webui.conf parasite-start.sh liteweb.pid webui.paused; do
            echo "file:${'$'}name:"
            stat -c 'uid=%u mode=%a size=%s' "${'$'}R/${'$'}name" 2>/dev/null || echo MISSING_OR_UNREADABLE
        done
        echo 'manager_uninstall:'
        sed -nE '/^MAPLESU_MANAGER_UNINSTALL (PREPARED|ABSENT) uid=[0-9]+ data=retained${'$'}/p' "${'$'}R/manager-uninstall.receipt" 2>/dev/null
        echo 'manager_package:'
        pm path 'dev.maplesu.manager' 2>&1
        pm list packages -U --user 0 'dev.maplesu.manager' 2>&1
        echo 'manager_launcher:'
        cmd package resolve-activity --brief --user 0 -a android.intent.action.MAIN -c android.intent.category.LAUNCHER 'dev.maplesu.manager' 2>&1
        echo 'host_backups:'
        COUNT=0
        for D in "${'$'}R/host"/*; do
            [ -d "${'$'}D" ] && [ ! -L "${'$'}D" ] || continue
            COUNT=${'$'}((COUNT+1)); [ "${'$'}COUNT" -le 16 ] || { echo TRUNCATED_HOSTS; break; }
            echo "host:${'$'}{D##*/}"
            if [ -f "${'$'}D/host.manifest" ] && [ ! -L "${'$'}D/host.manifest" ]; then
                head -c 16384 "${'$'}D/host.manifest" 2>/dev/null
                echo
            else echo MANIFEST_MISSING_OR_UNREADABLE; fi
            FILES=0
            for F in "${'$'}D"/*.orig; do
                [ -f "${'$'}F" ] && [ ! -L "${'$'}F" ] || continue
                FILES=${'$'}((FILES+1)); [ "${'$'}FILES" -le 64 ] || { echo TRUNCATED_FILES; break; }
                sha256sum "${'$'}F" 2>/dev/null || echo ORIGINAL_UNREADABLE
            done
        done
        echo 'restore_results:'
        if [ -f "${'$'}R/liteweb.log" ] && [ ! -L "${'$'}R/liteweb.log" ]; then
            tail -c 32768 "${'$'}R/liteweb.log" 2>/dev/null | grep -E '^MAPLESU_(RESTORE|MANAGER_UNINSTALL|RECOVERY_UNAVAILABLE) ' | tail -n 16
        fi
        echo 'recovery_state_end'
    """.trimIndent()

    /** Fixed, bounded reads only. Missing/unreadable receipts never become a successful boot. */
    private fun bootDiagnostics(helper: String): String = snapshotHeader("helper_boot", "PERSISTED_UNVERIFIED") + "\n" +
        boundedFileReader() + "\n" + """
        echo 'current_boot_id:'
        cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo UNREADABLE
        echo 'uptime:'
        cat /proc/uptime 2>/dev/null || echo UNREADABLE
        echo 'boot_completed:'
        getprop sys.boot_completed
        echo 'boot_reason:'
        getprop ro.boot.bootreason
        getprop sys.boot.reason
        H='$helper'
        D='${helper.substringBeforeLast('/')}'
        for name in init ${dev.maplesu.manager.compat.StoredInputs.ENVIRONMENT_VERSION_FILE} init.safe_flag init.boot_fail_protect init.log.enable init.boot_stage init.boot_kernel init.boot_session.work init.boot_session.duplicate init.boot_session.completed; do
            case "${'$'}name" in
                ${dev.maplesu.manager.compat.StoredInputs.ENVIRONMENT_VERSION_FILE}) echo 'file:maplesu.sdk.ver:';;
                *) echo "file:${'$'}name:";;
            esac
            if [ -e "${'$'}D/${'$'}name" ]; then
                stat -c 'uid=%u mode=%a size=%s' "${'$'}D/${'$'}name" 2>/dev/null || echo METADATA_UNREADABLE
            else
                echo MISSING_OR_UNREADABLE
            fi
        done
        for suffix in safe_flag boot_fail_protect log.enable; do
            echo "value:${'$'}suffix:hex:"
            if [ -f "${'$'}H.${'$'}suffix" ] && [ ! -L "${'$'}H.${'$'}suffix" ]; then
                od -An -tx1 -N16 "${'$'}H.${'$'}suffix" 2>/dev/null || echo UNREADABLE
            else
                echo MISSING_OR_UNREADABLE
            fi
        done
        for suffix in boot_session.work boot_session.duplicate boot_session.completed; do
            echo "receipt:${'$'}suffix:"
            if [ -f "${'$'}H.${'$'}suffix" ] && [ ! -L "${'$'}H.${'$'}suffix" ]; then
                head -c 128 "${'$'}H.${'$'}suffix" 2>/dev/null || echo UNREADABLE
            else
                echo MISSING_OR_UNREADABLE
            fi
            echo
        done
        echo 'helper_sha256:'
        if [ -f "${'$'}H" ] && [ ! -L "${'$'}H" ]; then
            B=${'$'}(stat -c '%s %Y %i' "${'$'}H" 2>&1); echo "helper_metadata_before=${'$'}B metadata_rc=${'$'}?"
            sha256sum "${'$'}H" 2>&1; echo "helper_digest_rc=${'$'}?"
            A=${'$'}(stat -c '%s %Y %i' "${'$'}H" 2>&1); S=${'$'}?; echo "helper_metadata_after=${'$'}A metadata_rc=${'$'}S"
            if [ "${'$'}B" = "${'$'}A" ] && [ "${'$'}S" -eq 0 ]; then echo 'helper_metadata_stable=true'; else echo 'helper_metadata_stable=false'; fi
        else echo 'helper_state=MISSING_OR_NOT_REGULAR'; fi
        echo 'helper_log:'
        read_bounded_file "${'$'}H.log" 1048576
        echo 'helper_kernel_failure_log:'
        read_bounded_file "${'$'}H.boot_kernel" 262144
        echo 'helper_boot_stage:'
        if [ -f "${'$'}H.boot_stage" ] && [ ! -L "${'$'}H.boot_stage" ]; then
            STAGE_SIZE=${'$'}(stat -c '%s' "${'$'}H.boot_stage" 2>&1); S=${'$'}?
            echo "stage_size=${'$'}STAGE_SIZE stage_metadata_rc=${'$'}S"
            if [ "${'$'}S" -eq 0 ]; then
                if [ "${'$'}STAGE_SIZE" -gt 512 ]; then echo 'stage_truncated=true'; else echo 'stage_truncated=false'; fi
            else echo 'stage_truncated=UNKNOWN'; fi
            T=${'$'}(head -c 512 "${'$'}H.boot_stage" 2>&1); S=${'$'}?
            printf '%s\n' "${'$'}T"; echo "stage_read_rc=${'$'}S byte_limit=512"
            STAGE_BOOT=${'$'}(printf '%s\n' "${'$'}T" | sed -nE 's/^MSUBOOT3 boot=([a-f0-9-]{36}) .*/\1/p')
            CURRENT_BOOT=${'$'}(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
            if [ "${'$'}S" -eq 0 ] && [ -n "${'$'}STAGE_BOOT" ] && [ -n "${'$'}CURRENT_BOOT" ]; then
                if [ "${'$'}STAGE_BOOT" = "${'$'}CURRENT_BOOT" ]; then echo 'stage_current_boot_match=true'; else echo 'stage_current_boot_match=false'; fi
            else echo 'stage_current_boot_match=UNKNOWN'; fi
        else echo 'stage_state=MISSING_OR_NOT_REGULAR stage_current_boot_match=UNKNOWN'; fi
        echo 'diagnostic_source_end=helper_boot'
    """.trimIndent()
}
