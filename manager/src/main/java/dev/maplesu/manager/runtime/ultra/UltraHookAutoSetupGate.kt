package dev.maplesu.manager.runtime.ultra

import android.content.Context
import dev.maplesu.manager.runtime.DurableLog
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Diagnostic-only gate for the reboot investigation.
 *
 * While the temporary-jailbreak Hook root channel is armed, every automatic
 * Ultra environment setup / SDK session / HotLoad / Boot continuation is
 * suppressed so the root channel can be observed in isolation. Explicit user
 * actions are not routed through this gate.
 */
internal object UltraHookAutoSetupGate {
    const val ALLOW_HOOK_AUTO_SETUP = false
    const val REASON = "DIAG_HOOK_AUTO_SETUP_DISABLED"
    private const val NOTE_FILE = "diagnostics/ultra-hook-auto-setup-gate.txt"
    private val noted = ConcurrentHashMap.newKeySet<String>()

    fun hookArmed(context: Context): Boolean {
        val app = context.applicationContext ?: context
        return runCatching {
            dev.maplesu.manager.runtime.HookRootExecutor.production(app).available()
        }.getOrDefault(false)
    }

    fun blocked(context: Context): Boolean = !ALLOW_HOOK_AUTO_SETUP && hookArmed(context)

    /** Returns the refusal reason when the Hook automatic path is gated, else null. */
    fun reason(context: Context): String? = if (blocked(context)) REASON else null

    /** Durably note each gated path once per process boot and append to the boot journal. */
    fun note(context: Context, path: String, detail: String = ""): String {
        val app = context.applicationContext ?: context
        val message = (if (detail.isEmpty()) "path=$path" else "path=$path detail=$detail").take(1000)
        DurableLog.journal(app, "gate:$path", message)
        if (noted.add(message)) {
            runCatching {
                val stamp = buildString {
                    append(System.currentTimeMillis())
                    append(" bootId=").append(DurableLog.bootId() ?: "?")
                    append(" uptimeSec=").append(DurableLog.uptimeSeconds() ?: -1L)
                    append(" elapsedRealtime=").append(DurableLog.elapsedRealtime())
                    append(" pid=").append(DurableLog.pid())
                    append(' ').append(message)
                    append('\n')
                }
                DurableLog.append(File(app.filesDir, NOTE_FILE), stamp)
            }
        }
        return REASON
    }
}
