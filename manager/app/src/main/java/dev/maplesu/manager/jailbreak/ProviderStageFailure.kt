package dev.maplesu.manager.jailbreak

/** A source-stage failure says nothing about unobserved handover or restore effects. */
internal data class ProviderStageFailure(
    val code: String,
    val stage: String,
    val rawLines: List<String>,
    val exitCode: Int,
) {
    val detail: String
        get() = "provider stage=$stage exitCode=$exitCode; handover/restore effects unconfirmed\n" +
            rawLines.joinToString("\n")

    companion object {
        private const val VERIFY_FAILED = "patch: crash_dump64 verification failed"
        private const val NOT_VULNERABLE = "patch: DEVICE NOT VULNERABLE"
        private const val PATCH_FAILED = "patch: ERROR - failed to patch files"

        /** Only this attempt's fully collected output and a real exit can settle its source stage. */
        fun from(lines: List<String>, exitCode: Int?, outputComplete: Boolean): ProviderStageFailure? {
            if (exitCode == null || !outputComplete) return null
            val raw = lines.filter { it == VERIFY_FAILED || it == NOT_VULNERABLE || it == PATCH_FAILED }
            val code = when {
                VERIFY_FAILED in raw -> "DIRTYFRAG_PATCH_VERIFICATION_FAILED"
                NOT_VULNERABLE in raw -> "DIRTYFRAG_DEVICE_NOT_VULNERABLE"
                PATCH_FAILED in raw -> "DIRTYFRAG_PATCH_FAILED"
                else -> return null
            }
            return ProviderStageFailure(code, "patch", raw.toList(), exitCode)
        }
    }
}
