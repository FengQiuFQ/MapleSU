package com.maplesu.core.ui.screen.settings

/** Pending visual edits keep their own targets; a late completion never replaces a newer choice. */
internal class ThemeSettingValue<T>(initial: T) {
    private var sequence = 0L
    private var committedSequence = 0L
    private var committed = initial
    private val pending = linkedMapOf<Long, T>()

    val value: T
        get() = pending.entries.lastOrNull { it.key > committedSequence }?.value ?: committed

    fun observe(value: T) {
        if (pending.isEmpty()) committed = value
    }

    fun begin(value: T): Long = (++sequence).also { pending[it] = value }

    fun complete(request: Long, succeeded: Boolean) {
        val target = pending.remove(request) ?: return
        if (succeeded && request > committedSequence) {
            committed = target
            committedSequence = request
        }
    }
}
