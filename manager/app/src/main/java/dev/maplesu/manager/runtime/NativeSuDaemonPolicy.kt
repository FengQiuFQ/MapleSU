package dev.maplesu.manager.runtime

import android.content.Context
import android.os.Looper
import android.system.Os
import android.util.AtomicFile
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/** Installs only the fixed socket transport rules, preserving global Enforcing. */
internal object NativeSuDaemonPolicy {
    private var applied: String? = null

    @Synchronized
    fun check(context: Context): String = execute(context, apply = false)

    @Synchronized
    fun ensure(context: Context): String = applied ?: execute(context, apply = true)

    private fun execute(context: Context, apply: Boolean): String {
        kotlin.check(Looper.myLooper() != Looper.getMainLooper()) { "SU_POLICY_BACKGROUND_THREAD_REQUIRED" }
        val executable = File(context.applicationInfo.nativeLibraryDir, "libmaplesu_policy.so")
        kotlin.check(executable.isFile && executable.canExecute()) { "SU_POLICY_TOOL_UNAVAILABLE" }
        val bytes = context.assets.open("maplesu-su-socket.rule").use { it.readBytes() }
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        val source = File(context.noBackupFilesDir, "su-daemon-policy.rule")
        val atomic = AtomicFile(source)
        val stream = atomic.startWrite()
        try {
            Os.fchmod(stream.fd, 0x180) // 0600
            stream.write(bytes)
            atomic.finishWrite(stream)
        } catch (error: Exception) {
            atomic.failWrite(stream)
            throw error
        }
        // Freeze the asset in a root-owned directory before the loader reads it.
        // Neither this entry point nor its CLI accepts external module rules.
        // Never mutate live SELinux policy when zero modules are active or when
        // policy_view Hide isolation is not active, preventing maplesu_su_socket leaks.
        val applyCommand = if (apply) """
            active_modules=0
            for mdir in /data/adb/modules/*; do
                [ -d "${'$'}mdir" ] || continue
                [ ! -L "${'$'}mdir" ] || continue
                [ ! -e "${'$'}mdir/disable" ] || continue
                [ ! -e "${'$'}mdir/remove" ] || continue
                active_modules=1
                break
            done
            cfg_json=${'$'}(${quote(executable.absolutePath)} config 2>/dev/null || true)
            hide_active=0
            case "${'$'}cfg_json" in
                *'"effective":3'*'"capabilities":3'*'"hideFailed":false'*) hide_active=1 ;;
            esac
            if [ "${'$'}active_modules" -eq 1 ] && [ "${'$'}hide_active" -eq 1 ]; then
                ${quote(executable.absolutePath)} apply --require-boot-policy --rules "${'$'}rules"
            else
                /system/bin/printf '{"schemaVersion":1,"event":"result","action":"apply","status":"skipped","committed":false}\n'
            fi
        """.trimIndent() else ""
        val script = """
            (
            set -eu
            stage=enforcing
            trap 'code=${'$'}?; if [ "${'$'}code" -ne 0 ]; then /system/bin/printf "SU_POLICY_STAGE:%s exit=%s\n" "${'$'}stage" "${'$'}code" >&2; fi' EXIT
            test "${'$'}(/system/bin/getenforce)" = Enforcing
            stage=parent_directory
            test ! -L /data/adb
            if [ ! -d /data/adb ]; then
                /system/bin/mkdir /data/adb
                /system/bin/chown 0:0 /data/adb
                /system/bin/chmod 0700 /data/adb
            fi
            test "${'$'}(/system/bin/stat -c %u /data/adb)" = 0
            test "${'$'}((8#${'$'}(/system/bin/stat -c %a /data/adb) & 8#22))" -eq 0
            base=/data/adb/maplesu-su-policy
            stage=private_directory
            test ! -L "${'$'}base"
            /system/bin/mkdir -p "${'$'}base"
            test "${'$'}(/system/bin/stat -c %u "${'$'}base")" = 0
            /system/bin/chmod 0700 "${'$'}base"
            rules=${'$'}(/system/bin/mktemp "${'$'}base/rules.XXXXXX")
            trap 'code=${'$'}?; /system/bin/rm -f "${'$'}rules"; if [ "${'$'}code" -ne 0 ]; then /system/bin/printf "SU_POLICY_STAGE:%s exit=%s\n" "${'$'}stage" "${'$'}code" >&2; fi' EXIT
            stage=freeze_asset
            test ! -L ${quote(source.absolutePath)}
            /system/bin/cat ${quote(source.absolutePath)} > "${'$'}rules"
            /system/bin/chmod 0400 "${'$'}rules"
            test "${'$'}(/system/bin/sha256sum "${'$'}rules" | /system/bin/cut -d ' ' -f 1)" = '$digest'
            stage=check
            ${quote(executable.absolutePath)} check --rules "${'$'}rules"
            stage=apply
            $applyCommand
            test "${'$'}(/system/bin/getenforce)" = Enforcing
            )
        """.trimIndent()
        val result = MapleSuRuntime.openShell(context).use { shell ->
            shell.newJob().add(script).to(ArrayList<String>(), ArrayList<String>())
                .enqueue().get(30, TimeUnit.SECONDS)
        }
        val output = result.out.joinToString("\n")
        kotlin.check(result.isSuccess) {
            "SU_POLICY_${if (apply) "APPLY" else "CHECK"}_FAILED exit=${result.code}: $output\n${result.err.joinToString("\n")}"
        }
        val report = result.out.lastOrNull { line ->
            runCatching { JSONObject(line).optString("event") == "result" }.getOrDefault(false)
        }?.let(::JSONObject) ?: error("SU_POLICY_RESULT_MISSING")
        if (apply) {
            val status = report.getString("status")
            kotlin.check(status == "applied" || status == "skipped") { "SU_POLICY_RESULT_INVALID: $report" }
            val committed = report.getBoolean("committed")
            kotlin.check(committed == (status == "applied")) { "SU_POLICY_COMMIT_STATE_INVALID: $report" }
            if (committed) applied = output
        } else {
            kotlin.check(report.getString("status") == "checked") { "SU_POLICY_RESULT_INVALID: $report" }
            kotlin.check(!report.getBoolean("committed")) { "SU_POLICY_COMMIT_STATE_INVALID: $report" }
        }
        return output
    }

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
