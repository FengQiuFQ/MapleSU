package dev.maplesu.manager.runtime

import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

internal const val SU_AUTH_LOCK_DEADLINE_EXCEEDED = "SU_AUTH_LOCK_DEADLINE_EXCEEDED"
internal const val SU_AUTH_LOCK_INTERRUPTED = "SU_AUTH_LOCK_INTERRUPTED"

/** Queue admission shares the caller's deadline; admitted transactions keep their original receipts. */
internal inline fun <T> ReentrantLock.withPageDeadline(
    onUnavailable: (String) -> T,
    block: () -> T,
): T {
    val deadline = PageReadDeadline.currentNanos()
    val acquired = try {
        if (deadline == null) {
            lockInterruptibly()
            true
        } else {
            val remaining = deadline - System.nanoTime()
            remaining > 0 && tryLock(remaining, TimeUnit.NANOSECONDS)
        }
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        return onUnavailable(SU_AUTH_LOCK_INTERRUPTED)
    }
    if (!acquired) return onUnavailable(SU_AUTH_LOCK_DEADLINE_EXCEEDED)
    try {
        if (Thread.currentThread().isInterrupted) return onUnavailable(SU_AUTH_LOCK_INTERRUPTED)
        if (deadline != null && deadline - System.nanoTime() <= 0)
            return onUnavailable(SU_AUTH_LOCK_DEADLINE_EXCEEDED)
        return block()
    } finally {
        unlock()
    }
}
