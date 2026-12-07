package dev.maplesu.manager.runtime

import android.content.Context

/**
 * Publishes the module-mount hide list to the resident kernel hook.
 *
 * <p>**What it does.** `mount.sh` prints the complete set of mount points the
 * module projection created (`MAPLESU_MOUNT_HIDE:<path>` per line). This object
 * validates that receipt with [ModuleMountHideCodec], encodes the
 * replace-only publication (RESET -> ADD batches -> COMMIT) and sends every
 * request through the same authenticated resident control channel the
 * standard-SU allowlist uses ([L3ControlChannel] -> [NativeSuControl]).
 *
 * <p>**What the kernel does with it.** The boot-SDK module keeps the bounded
 * list and, after a successful `setresuid` in a process whose mount namespace
 * is not the initial one, unmounts exactly those entries from that private
 * namespace with the kernel's own root credential. The initial namespace is
 * untouched, so root/the Manager/system servers keep the module projection.
 *
 * <p>**Honest results.** Every outcome is the kernel's own answer:
 * `0` published, `-EINVAL` unsupported (an older L3 without the command, or a
 * family built without the static layout), another negative errno a real
 * refusal, [L3ControlChannel.NO_TOKEN] when this boot has no armed gate (nothing
 * was submitted). No SDK environment probe or health snapshot gates the call,
 * and no failure is reported as success.
 */
internal object ModuleMountHide {

    /** One kernel answer for the whole replacement sequence. */
    sealed interface Result {
        /** The kernel published exactly this list. */
        data class Published(val count: Int) : Result

        /** This L3 artifact answers `-EINVAL`: the hide command does not exist. */
        data class Unsupported(val code: Int) : Result

        /** The receipt could not be represented (invalid/too many paths). */
        data class Invalid(val reason: String) : Result

        /** This boot has no armed control gate; nothing was sent. */
        data object NoToken : Result

        /** The kernel refused or the transport failed; the previous list stays. */
        data class Failed(val code: Int) : Result
    }

    /** `0` from the resident command means the new complete list is published. */
    const val UNSUPPORTED_CODE = -22

    /**
     * Publishes [paths] as the complete hide list. An empty list is a valid
     * publication (RESET + COMMIT with no entries) and is how disable/uninstall
     * retires a previous projection.
     */
    fun publish(context: Context, paths: List<String>): Result =
        publish(paths) { request -> L3ControlChannel.apply(context, request) }

    /** Host-testable seam: the same decision logic over an injected transport. */
    internal fun publish(paths: List<String>, apply: (ByteArray) -> Int): Result {
        val requests = ModuleMountHideCodec.replace(paths)
            ?: return Result.Invalid("MODULE_UMOUNT_LIST_INVALID")
        for (request in requests) {
            val code = apply(request)
            when {
                code == 0 -> continue
                code == L3ControlChannel.NO_TOKEN -> return Result.NoToken
                code == UNSUPPORTED_CODE -> return Result.Unsupported(code)
                else -> return Result.Failed(code)
            }
        }
        return Result.Published(paths.size)
    }

    /** Short, secret-free receipt text for logs and module runtime receipts. */
    fun describe(result: Result): String = when (result) {
        is Result.Published -> "published:${result.count}"
        is Result.Unsupported -> "unsupported:${result.code}"
        is Result.Invalid -> "invalid:${result.reason}"
        Result.NoToken -> "no-token"
        is Result.Failed -> "failed:${result.code}"
    }

    /**
     * The success rule used by the module toggle path: a published hide list, or
     * an artifact/family that honestly does not implement the command (the
     * caller records that as the residual, never as "hidden"). A sync failure
     * and a missing gate are failures: the projection is visible to apps.
     */
    fun stateChangedResult(result: Result): Boolean = when (result) {
        is Result.Published, is Result.Unsupported -> true
        else -> false
    }
}
