package dev.maplesu.manager.runtime.ultra

import dev.maplesu.manager.runtime.PageReadDeadline
import java.util.concurrent.TimeoutException
import java.util.concurrent.locks.ReentrantLock
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration.Companion.nanoseconds

internal const val ULTRA_ENVIRONMENT_ACTION_TIMEOUT_MILLIS = 10_000L

/** Upgrade and idle recovery retain their original shared, reentrant transaction ownership. */
internal val environmentUpgradeTransactionLock = ReentrantLock()

/** Synchronous installation work retains the caller context without creating a deadline. */
internal fun <T> environmentActionOnWorker(block: () -> T): T = block()

/** Only an explicitly supplied read context has a time budget. */
internal suspend fun <T> runUltraEnvironmentAction(deadline: CoroutineContext? = null, block: suspend () -> T): T = if (deadline == null) {
    currentCoroutineContext().ensureActive()
    block()
} else try {
    withContext(deadline) {
        val remaining = requireNotNull(PageReadDeadline.currentNanos()) - System.nanoTime()
        withTimeout(remaining.nanoseconds) { block() }
    }
} catch (timeout: TimeoutCancellationException) {
    currentCoroutineContext().ensureActive()
    throw TimeoutException("ULTRA_ENVIRONMENT_ACTION_DEADLINE_EXCEEDED").apply { initCause(timeout) }
}
