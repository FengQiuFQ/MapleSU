package dev.maplesu.manager.installer

import dev.maplesu.manager.runtime.RootServiceBootstrap

internal fun rethrowInstallerCancellation(error: Throwable) {
    val cancelled = generateSequence(error) { it.cause }.take(8).firstOrNull {
        it is java.util.concurrent.CancellationException || it is InterruptedException
    } ?: return
    if (cancelled is InterruptedException) Thread.currentThread().interrupt()
    throw cancelled
}

internal fun installerServiceFailure(error: RootServiceBootstrap.Failure): RuntimeException =
    if (error.message == "INSTALLER_ROOT_REQUIRED") InstallerServiceClient.AuthorizationFailure(error) else error

internal fun installerFailureExitCode(error: Throwable, fallback: Int = 1): Int =
    generateSequence(error) { it.cause }.take(8).filterIsInstance<RootServiceBootstrap.Failure>()
        .firstOrNull()?.result?.code?.takeUnless { it == 0 } ?: fallback

/** Surface a stable diagnostic identifier, never arbitrary exception messages or paths. */
internal fun installerFailureDiagnostic(error: Throwable?, recorded: String = ""): String {
    val messages = generateSequence(error) { it.cause }.take(8).mapNotNull { it.message }.toList() + recorded
    val stableCode = Regex("(?<![A-Za-z0-9_])((?:INSTALLER|VR_BOOTSTRAP|ULTRA_KERNEL|ULTRA_INIT|LENOVO_AVB|BASELINE|SWITCH|MODE_SWITCH|KSU|PRODUCE|ULTRA_ENV|HIDDEN|SUPERUSER|MOVE)_[A-Z0-9_]{1,100})(?![A-Za-z0-9_])")
    val codes = messages.flatMap { message ->
        val legacy = message.substringBefore(':').takeIf { it == "PRODUCE_KSud_FAILED" }
        legacy?.let(::listOf) ?: stableCode.findAll(message).map { it.value }.toList()
    }
    codes.firstOrNull { it.startsWith("INSTALLER_SERVICE_") }?.let { return it }
    val phases = setOf("OPERATION", "PREPARE", "SOURCE", "PRODUCE", "VALIDATE", "BEFORE_COMMIT", "COMMIT")
        .map { "INSTALLER_" + it + "_FAILED" }.toSet()
    return codes.firstOrNull { it !in phases } ?: codes.firstOrNull() ?: "INSTALLER_OPERATION_FAILED"
}

/** Only stable codes and actual numeric errno cross the service boundary. */
internal fun installerFailureDetails(error: Throwable?, recorded: String = "",
                                     fallback: String = "INSTALLER_OPERATION_FAILED"): String {
    val causes = generateSequence(error) { it.cause }.take(8).toList()
    val code = installerFailureDiagnostic(error, recorded).let {
        if (it == "INSTALLER_OPERATION_FAILED") fallback else it
    }
    val errno = causes.filterIsInstance<android.system.ErrnoException>().firstOrNull()?.errno
        ?: (causes.mapNotNull { it.message } + recorded).firstNotNullOfOrNull {
            Regex("(?i)\\berrno\\s*[=:]\\s*(-?[0-9]+)\\b").find(it)?.groupValues?.get(1)?.toIntOrNull()
        }
    return code + (errno?.let { " errno=" + it } ?: "")
}

/** Binder serializes supported exception messages, but can discard their cause chains. */
internal fun <T> installerPreparationOperation(action: () -> T): T = try {
    action()
} catch (error: Exception) {
    rethrowInstallerCancellation(error)
    if (error is SecurityException) throw error
    throw IllegalStateException(installerFailureDetails(error, fallback = "INSTALLER_PREPARE_FAILED"), error)
}
