package dev.maplesu.manager.runtime.ultra

import android.content.Context

/** Host test boundary for the diagnostic automatic-setup gate. */
internal object UltraHookAutoSetupGate {
    fun blocked(context: Context) = false
    fun note(context: Context, path: String, detail: String = "") = ""
}
