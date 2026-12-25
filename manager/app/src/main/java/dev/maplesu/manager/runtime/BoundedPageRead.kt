package dev.maplesu.manager.runtime

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.asContextElement
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext

/** Propagates one page deadline through IO children without changing SDK concurrency. */
internal object PageReadDeadline {
    private val deadline = ThreadLocal<Long?>()

    fun currentNanos(): Long? = deadline.get()

    fun limitNanos(timeoutMillis: Long): Long {
        val next = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis.coerceAtLeast(0))
        return deadline.get()?.let { minOf(it, next) } ?: next
    }

    fun context(timeoutMillis: Long): CoroutineContext = deadline.asContextElement(limitNanos(timeoutMillis))

    fun <T> onWorker(limitNanos: Long, block: () -> T): T {
        val previous = deadline.get()
        deadline.set(previous?.let { minOf(it, limitNanos) } ?: limitNanos)
        return try { block() } finally {
            if (previous == null) deadline.remove() else deadline.set(previous)
        }
    }
}

/** One process-wide read per page, even when a caller times out inside non-interruptible JNI. */
internal class BoundedPageRead<T>(private val timeoutMillis: Long = 5_000L) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Any()
    private class Flight<T>(val key: Any?, val generation: Long) {
        lateinit var task: Deferred<T>
        var readers = 0
    }
    private var inFlight: Flight<T>? = null
    private var generation = 0L

    fun invalidate() { synchronized(lock) { generation++ } }

    /** Local PackageManager work has no SDK timeout; retire it when its last page leaves. */
    suspend fun readLocal(key: Any?, query: suspend () -> T): T =
        readFresh(key, { false }, query, local = true)

    suspend fun read(key: Any?, retryIf: (T) -> Boolean = { false }, query: suspend () -> T): T =
        withContext(PageReadDeadline.context(timeoutMillis)) {
            val remaining = requireNotNull(PageReadDeadline.currentNanos()) - System.nanoTime()
            if (remaining <= 0) throw TimeoutException("PAGE_QUERY_TIMEOUT:${timeoutMillis}ms")
            try {
                withTimeout(TimeUnit.NANOSECONDS.toMillis(remaining).coerceAtLeast(1L)) {
                    readFresh(key, retryIf, query)
                }
            } catch (timeout: TimeoutCancellationException) {
                currentCoroutineContext().ensureActive()
                throw TimeoutException("PAGE_QUERY_TIMEOUT:${timeoutMillis}ms").apply { initCause(timeout) }
            }
        }

    private suspend fun queryWithRetry(flight: Flight<T>, retryIf: (T) -> Boolean, query: suspend () -> T): T {
        val retryDelayMillis = minOf(100L, (timeoutMillis / 10).coerceAtLeast(1L))
        fun canRetry() = synchronized(lock) { flight.readers > 0 && flight.generation == generation } &&
            requireNotNull(PageReadDeadline.currentNanos()) - System.nanoTime() >
                TimeUnit.MILLISECONDS.toNanos(retryDelayMillis + 1L)
        suspend fun awaitRetry(): Boolean {
            if (!canRetry()) return false
            delay(retryDelayMillis)
            return canRetry()
        }
        repeat(3) { attempt ->
            currentCoroutineContext().ensureActive()
            try {
                // Composite reads share the original page deadline across SDK stages.
                // The worker keeps ownership until JNI exits, so retries never overlap.
                val result = query()
                if (!retryIf(result) || attempt == 2 || !awaitRetry()) return result
            } catch (timeout: TimeoutCancellationException) {
                currentCoroutineContext().ensureActive()
                val error = TimeoutException("PAGE_QUERY_TIMEOUT:${timeoutMillis}ms").apply { initCause(timeout) }
                if (attempt == 2 || !awaitRetry()) throw error
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                if (error is InterruptedException) Thread.currentThread().interrupt()
                if (!isTransientPageReadFailure(error) || attempt == 2 || !awaitRetry()) throw error
            }
        }
        error("Page read attempts exhausted")
    }

    private suspend fun readFresh(key: Any?, retryIf: (T) -> Boolean, query: suspend () -> T, local: Boolean = false): T {
        while (true) {
            val pending = synchronized(lock) {
                val previous = inFlight
                val flight = previous?.takeUnless { it.task.isCompleted || it.generation != generation }
                    ?: Flight<T>(key, generation).also { next ->
                        next.task = scope.async(if (local) EmptyCoroutineContext else PageReadDeadline.context(timeoutMillis), start = CoroutineStart.LAZY) {
                            // The current-generation caller owns the next query. Its worker still
                            // waits for retired JNI to finish, so native reads never overlap.
                            previous?.task?.join()
                            currentCoroutineContext().ensureActive()
                            if (synchronized(lock) { next.readers == 0 }) throw CancellationException("PAGE_QUERY_CANCELLED")
                            if (!local && requireNotNull(PageReadDeadline.currentNanos()) <= System.nanoTime())
                                throw TimeoutException("PAGE_QUERY_TIMEOUT:${timeoutMillis}ms")
                            if (local) query() else queryWithRetry(next, retryIf, query)
                        }
                        inFlight = next
                    }
                if (flight.key == key && !(local && flight.task.isCancelled)) flight.readers++
                flight
            }
            if (pending.key != key || local && pending.task.isCancelled) {
                // A retired page can leave JNI in flight. Wait within this page's budget,
                // then query its own scope without inheriting the old result or failure.
                pending.task.join()
                continue
            }
            try {
                val result = pending.task.await()
                if (synchronized(lock) { pending.generation == generation }) return result
            } catch (error: Exception) {
                // Own cancellation always wins. Only an invalidated read's failure is
                // retired; it cannot be published into the current generation.
                currentCoroutineContext().ensureActive()
                if (synchronized(lock) { pending.generation == generation }) throw error
            } finally {
                synchronized(lock) {
                    pending.readers--
                    if (local && pending.readers == 0 && pending.task.isActive) pending.task.cancel()
                }
            }
            // A completed write invalidated this observation. Reread within the same
            // page budget, after the old worker has finished, without replaying a write.
        }
    }
}

/** Repository failures remain Result failures; lifecycle cancellation keeps its meaning. */
internal suspend fun <T> BoundedPageRead<Result<T>>.readResult(
    key: Any?,
    query: suspend () -> Result<T>,
): Result<T> = try {
    read(key, retryIf = { result -> result.exceptionOrNull()?.let(::isTransientPageReadFailure) == true }, query = query)
} catch (cancelled: CancellationException) {
    throw cancelled
} catch (error: Exception) {
    Result.failure(error)
}

/** Structured read failures decide retry eligibility from their complete native receipt. */
internal interface PageReadFailure {
    val retryablePageRead: Boolean
}

/** Only transient read failures qualify; identity, cancellation and permanent errors retain their result. */
internal fun isTransientPageReadFailure(error: Throwable): Boolean {
    if (error is CancellationException || error is InterruptedException ||
        terminalPageReadCode.containsMatchIn(error.message.orEmpty())) return false
    if (error is PageReadFailure) return error.retryablePageRead
    return error is TimeoutException || error is java.net.SocketTimeoutException ||
        (error is java.io.InterruptedIOException && error.message in setOf("timeout", "deadline reached")) ||
        isTransientPageReadCode(error.message) ||
        error.cause?.takeUnless { it === error }?.let(::isTransientPageReadFailure) == true
}

internal fun isTransientPageReadCode(value: String?): Boolean =
    !terminalPageReadCode.containsMatchIn(value.orEmpty()) && transientPageReadCode.containsMatchIn(value.orEmpty())

private val terminalPageReadCode = Regex(
    "(?:^|[^A-Z0-9_])(?:[A-Z0-9_]*_)?(?:CONTEXT_CHANGED|SCOPE_CHANGED|IDENTITY_CHANGED|ESTALE|SESSION_CLOSED|QUARANTINED|EINPROGRESS|PENDING|INTERRUPTED|CANCELLED)(?=$|[^A-Z0-9_])")

private val transientPageReadCode = Regex(
    "(?:^|[^A-Z0-9_])(?:[A-Z0-9_]*_)?(?:BUSY|EAGAIN|ETIMEDOUT|TIMEOUT|TIMED_OUT|DEADLINE_EXCEEDED)(?=$|[^A-Z0-9_])")
