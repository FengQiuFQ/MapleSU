package com.maplesu.core.ui.viewmodel

import dev.maplesu.manager.runtime.PageReadDeadline
import dev.maplesu.manager.workmode.WorkMode
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeout

internal const val SUPERUSER_PAGE_TIMEOUT_MILLIS = 10_000L

/** Loads through the repository with the current mode observation, including unresolved mode. */
internal class SuperuserStartupLoader(
    private val currentMode: () -> WorkMode?,
) {
    /** Package enumeration follows page cancellation; each SDK read keeps its own deadline. */
    suspend fun load(
        load: suspend (WorkMode?) -> Unit,
    ): Boolean {
        suspend fun read(): Boolean {
            currentCoroutineContext().ensureActive()
            load(currentMode())
            currentCoroutineContext().ensureActive()
            return true
        }
        val deadline = PageReadDeadline.currentNanos() ?: return read()
        val remaining = ((deadline - System.nanoTime()) / 1_000_000L).coerceAtLeast(0L)
        return withTimeout(remaining) { read() }
    }
}
