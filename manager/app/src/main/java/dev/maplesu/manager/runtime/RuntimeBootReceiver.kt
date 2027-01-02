package dev.maplesu.manager.runtime

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.maplesu.manager.runtime.authorization.SuperuserControl

/**
 * Boot reconcile for a failed kernel-side mirror (design §3.2/§3.4, `PENDING_APPLY`).
 *
 * Retry the selected mirror and, when the Hook gate is armed, its boot-scoped
 * kernel allowlist. The marker avoids a privileged read on every boot.
 *
 * <p>The retry is one-shot and bounded: if the transport is still unavailable it leaves
 * the marker in place and the next boot (or the next UI commit) tries again. It never
 * changes the saved decision.
 */
class RuntimeBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        NativeSuBrokerService.initialize(context)
        if (!SuperuserControl.hasPendingMarker(context)) return
        val pending = goAsync()
        Thread({
            try {
                SuperuserControl.reconcilePending(context)
            } finally {
                runCatching { pending.finish() }
            }
        }, "maplesu-superuser-reconcile").apply { isDaemon = true }.start()
    }
}
