package dev.maplesu.manager.runtime

/**
 * The Manager's side of the resident control channel (kernel ABI v2).
 *
 * <p>**Why a separate object.** [NativeSu]'s entries are the L3 credential gate
 * used for command execution; this one carries the standard-SU allowlist that
 * the kernel's exec hooks read. Both ride the same native shim
 * (`libmaplesu_l3_su.so`, `manager/src/main/cpp/maplesu_su.c`), and both fork a
 * short-lived child: an ART process never changes its own credentials.
 *
 * <p>**ABI v2.** The record version is 2 and the per-entry path field is 256
 * bytes, so the real per-app `nativeLibraryDir/su` (about 120 bytes) is carried
 * intact; v1's 96 bytes could only have described a shortened path. The kernel
 * honours the command only when both exec hooks (`__arm64_sys_execve` and the
 * path-based `__arm64_sys_execveat`) are resident, and a v1 kernel answers
 * `-EINVAL` for a v2 record - the honest "unsupported" answer, never a silent
 * truncation.
 *
 * <p>**The child, in order.** It first takes the L3 root credential through the
 * existing ABI v2 gate (the native shim's credential entry, described in
 * `manager/src/main/cpp/maplesu_su.c`), proves `getuid() == 0`, and only then
 * issues the resident control call (the shim's control entry carrying this
 * boot's tag words and the request pointer). The kernel's control channel admits
 * that second call only from a root subject of this boot's module, so a plain
 * application process cannot publish or clear the allowlist.
 *
 * <p>**Honest result.** The native call returns the kernel's own answer: `0`
 * when the request was applied, a negative errno otherwise (`-EINVAL` for an
 * unsupported command/record version on an older L3 artifact, `-EPERM` when the
 * root subject is not this boot's, `-ETIMEDOUT` when the child had to be
 * killed). No branch turns "could not ask" or "the kernel refused" into success.
 */
internal object NativeSuControl {
    /**
     * Sends one encoded request ([HookSuCompatCodec] layout) and returns the
     * kernel's result. The request bytes are copied before the fork; the child
     * performs no allocation.
     */
    external fun apply(tokenLo: Long, tokenHi: Long, request: ByteArray): Int

    /** `0` is the only success the kernel can report. */
    fun applied(result: Int): Boolean = result == 0
}
