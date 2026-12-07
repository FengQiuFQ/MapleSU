package dev.maplesu.manager.runtime.ultra

import android.content.Context
import dev.maplesu.manager.runtime.HookRootExecutor
import dev.maplesu.manager.runtime.RootExecResult

/**
 * Verifies the Manager's own root through the route that actually enforces it.
 *
 * On a temporary-jailbreak/Hook boot there is no standard `su` binary or
 * su-redirect kernel module yet; the live Hook root channel is the real transport
 * (`run_root_cmd` via the provider works). Probing the absent su binary would burn
 * the 5 s/candidate budget and fail honestly-false anyway, so the Hook probe is
 * used there with a short bounded budget. Native/KSU/installed-SU routes keep the
 * existing standard `su` probe unchanged. Neither route fabricates success: a real
 * `id -u` observation of 0 is required.
 */
internal object UltraManagerRoot {
    /**
     * Short `id -u` budget for the Hook probe (the Hook executor default is 30 s and
     * the su binary probe budget is 5 s/candidate). A real hook channel answers in
     * milliseconds; a stuck channel fails honestly and fast instead of stalling the
     * auto-setup/verification pass.
     */
    const val HOOK_PROBE_TIMEOUT_MS = 1_500

    internal const val UID_SCRIPT = "id -u"

    /** Reads `id -u` through an injected root runner; null = no honest observation. */
    internal fun hookUid(run: (String) -> RootExecResult): String? = try {
        val result = run(UID_SCRIPT)
        if (result.ok) result.output.trim().takeIf { it.isNotEmpty() } else null
    } catch (error: InterruptedException) {
        Thread.currentThread().interrupt()
        null
    } catch (_: Exception) {
        null
    }

    /**
     * Pure route selection. Hook route: only the live hook `id -u` observation counts
     * (the absent su binary is not consulted). Other routes: the standard su probe
     * decides exactly as before.
     */
    internal fun verified(hookArmed: Boolean, hookUid: String?, suUid: Int?): Boolean =
        if (hookArmed) hookUid == "0" else suUid == 0

    /** Production probe. Bounded on the Hook route, unchanged elsewhere. */
    fun isManagerRoot(context: Context): Boolean {
        val app = context.applicationContext
        val hook = runCatching {
            HookRootExecutor.production(app, HOOK_PROBE_TIMEOUT_MS)
        }.getOrNull()
        val armed = hook != null && runCatching { hook.available() }.getOrDefault(false)
        if (!armed) return verified(false, null, UltraSuChannel().rootUid())
        val hookExecutor = requireNotNull(hook)
        return verified(true, hookUid { script -> hookExecutor.run(script) }, null)
    }
}
