package dev.maplesu.manager.installer

import android.content.Context
import android.os.Bundle
import dev.maplesu.manager.workmode.service.ModeSwitchRootCommandRunner

/** Runs in the authenticated root installer while holding its existing device lock. */
internal object UltraModuleCleanup {
    fun remove(@Suppress("UNUSED_PARAMETER") context: Context, managerUid: Int): Bundle {
        require(managerUid >= 10_000)
        val result = ModeSwitchRootCommandRunner().execute("""
            set -eu
            phase=root
            trap 'code=${'$'}?; if [ "${'$'}code" -ne 0 ]; then printf "MODULE_CLEANUP_FAILURE:phase=%s:code=%s\n" "${'$'}phase" "${'$'}code"; fi' EXIT
            test "${'$'}(/system/bin/id -u)" = 0
            phase=remove
            /system/bin/rm -rf -- /data/adb/modules /data/adb/modules_update
            phase=readback
            for directory in /data/adb/modules /data/adb/modules_update; do
                test ! -e "${'$'}directory"
                test ! -L "${'$'}directory"
            done
            printf 'MODULE_CLEANUP_OK\n'
        """.trimIndent())
        check(result.code == 0 && result.detail.isEmpty()) {
            "MODULE_CLEANUP_FAILED:code=${result.code}:detail=${result.detail}\n${result.output}"
        }
        check(result.output.lineSequence().any { it == "MODULE_CLEANUP_OK" }) {
            "MODULE_CLEANUP_INCOMPLETE:code=${result.code}\n${result.output}"
        }
        return Bundle().apply { putBoolean("complete", true) }
    }
}
