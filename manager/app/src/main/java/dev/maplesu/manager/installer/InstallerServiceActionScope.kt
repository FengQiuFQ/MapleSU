package dev.maplesu.manager.installer

import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** Owns service bindings only for one synchronous explicit action on its worker. */
internal class InstallerServiceActionScope<K, V> {
    data class Binding<V>(val value: V, val close: () -> Unit)
    private val current = ThreadLocal<MutableMap<K, Binding<V>>?>()

    fun <T> run(block: () -> T): T {
        if (current.get() != null) return block()
        val bindings = linkedMapOf<K, Binding<V>>()
        current.set(bindings)
        var failure: Throwable? = null
        return try { block() } catch (error: Throwable) {
            failure = error
            throw error
        } finally {
            current.remove()
            var closeFailure: Throwable? = null
            for (binding in bindings.values.toList().asReversed()) {
                try { binding.close() } catch (error: Throwable) {
                    val original = failure ?: closeFailure
                    if (original != null) original.addSuppressed(error) else closeFailure = error
                }
            }
            if (failure == null) closeFailure?.let { throw it }
        }
    }

    fun <T> withBinding(key: K, open: () -> Binding<V>, action: (V) -> T): T {
        val bindings = current.get()
        val binding = bindings?.getOrPut(key, open) ?: open()
        return try { action(binding.value) } finally {
            if (bindings == null) binding.close()
        }
    }
}

/** A bind wait and an RPC dispatch consume the caller's existing action budget. */
internal fun installerServiceWaitNanos(timeoutMillis: Long, deadlineNanos: Long?,
                                       nowNanos: Long = System.nanoTime()): Long {
    if (Thread.currentThread().isInterrupted) throw InterruptedException("INSTALLER_CANCELLED")
    val local = TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
    val remaining = deadlineNanos?.minus(nowNanos) ?: local
    if (remaining <= 0) throw TimeoutException("INSTALLER_SERVICE_DEADLINE_EXCEEDED")
    return minOf(local, remaining)
}
