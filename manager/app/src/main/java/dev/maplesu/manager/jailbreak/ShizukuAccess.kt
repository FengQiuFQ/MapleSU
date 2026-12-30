package dev.maplesu.manager.jailbreak

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import rikka.shizuku.Shizuku
import rikka.shizuku.ShizukuProvider

/** UI permission and execution-process checks use the same observed state. */
internal object ShizukuAccess {
    private const val PROVIDER_CLASS = "rikka.shizuku.ShizukuProvider"

    data class State(val running: Boolean = false, val granted: Boolean = false) {
        val ready: Boolean get() = running && granted
    }

    /**
     * `ShizukuProvider` is disabled in the manifest by default so zero-permission apps
     * cannot discover Manager via `<queries><provider android:authorities="...shizuku"/></queries>`.
     * Enable it on demand only when the user actually interacts with the Shizuku jailbreak route.
     */
    fun ensureProviderEnabled(context: Context) {
        runCatching {
            val app = context.applicationContext
            val pm = app.packageManager
            val component = ComponentName(app.packageName, PROVIDER_CLASS)
            if (pm.getComponentEnabledSetting(component) != PackageManager.COMPONENT_ENABLED_STATE_ENABLED) {
                pm.setComponentEnabledSetting(
                    component,
                    PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                    PackageManager.DONT_KILL_APP,
                )
            }
            ShizukuProvider.requestBinderForNonProviderProcess(app)
        }
    }

    fun state(context: Context? = null): State = runCatching {
        if (context != null) ensureProviderEnabled(context)
        val running = Shizuku.pingBinder()
        State(running, running && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED)
    }.getOrDefault(State())

    fun requestPermission() {
        if (state().running) Shizuku.requestPermission(93260)
    }

    fun requireReady(context: Context? = null) {
        val state = state(context)
        if (!state.running) throw java.io.IOException("SHIZUKU_NOT_RUNNING")
        if (!state.granted) throw java.io.IOException("SHIZUKU_PERMISSION_REQUIRED")
    }
}
