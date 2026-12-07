package dev.maplesu.manager.runtime

import android.content.Context
import dev.maplesu.manager.jailbreak.DirtyfragAttempt
import dev.maplesu.manager.jailbreak.JailbreakRequest
import dev.maplesu.manager.jailbreak.JailbreakStatus

/**
 * The current boot's armed L3 control token, split into the ABI's two 32-bit
 * words, and one admission wrapper around [NativeSuControl.apply].
 *
 * <p>**Why this is shared.** The resident control channel carries more than the
 * standard-SU allowlist: the Manager also publishes the module-mount list the
 * kernel-side setresuid hook unmounts from application mount namespaces. Both
 * publications authenticate the same way - a forked child takes this boot's L3
 * root credential through the ABI's op-1 gate and only then issues the prctl
 * control call - so the token binding lives in exactly one place instead of two
 * copies that could drift.
 *
 * <p>**What the token is bound to.** The helper's root-owned record for *this*
 * attempt and *this* kernel boot; [SuGate.read] refuses a record that is
 * missing, unowned, malformed, or belongs to another boot. No SDK environment
 * probe, capability snapshot or health state participates: the attempt's own
 * kernel record is the authority, and its absence is reported as no token
 * rather than replaced by a default.
 */
internal object L3ControlChannel {

    /** The ABI's two 32-bit halves of one 64-bit token. */
    data class Token(val lo: Long, val hi: Long)

    /**
     * One authenticated control request. Returns the kernel's own answer (0 is
     * success, a negative errno otherwise) or [NO_TOKEN] when this boot has no
     * armed gate to authenticate with. A missing token submits nothing.
     */
    fun apply(context: Context, request: ByteArray): Int {
        val token = token(context) ?: return NO_TOKEN
        return runCatching { NativeSuControl.apply(token.lo, token.hi, request) }
            .getOrElse { LOCAL_FAILURE }
    }

    /** `-1`-style local failure distinct from every kernel errno the ABI returns. */
    const val NO_TOKEN = -1001
    const val LOCAL_FAILURE = -1002

    /**
     * The current boot's armed L3 token.
     *
     * <p>The same binding the standard-SU publication uses: the provider's
     * attempt status names the attempt and the boot, and [SuGate.read] returns a
     * token only for that attempt and boot when the record is root-owned and
     * says ARMED. A missing, stale or unowned record returns null - never a
     * default token.
     */
    fun token(context: Context): Token? = runCatching {
        val status = JailbreakStatus.read(context) ?: return null
        val boot = DirtyfragAttempt.readBootId()?.takeIf { it.isNotBlank() } ?: return null
        if (status.rootBackend != JailbreakRequest.BACKEND_HOOK ||
            status.stage != JailbreakStatus.STAGE_DAEMON_READY ||
            status.bootId != boot
        ) return null
        val attempt = status.attemptId?.takeIf { it.isNotBlank() } ?: return null
        val gate = SuGate.read(context, attempt, boot)
        val token = gate.suToken?.takeIf { gate.armed } ?: return null
        val value = token.value
        Token(value and 0xffffffffL, (value ushr 32) and 0xffffffffL)
    }.getOrNull()
}
