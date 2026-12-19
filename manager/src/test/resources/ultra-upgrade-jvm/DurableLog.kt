package dev.maplesu.manager.runtime

import android.content.Context
import java.io.File

/** Host test boundary for persisted boot journal evidence. */
object DurableLog {
    fun journal(context: Context, step: String, message: String, attemptId: String? = null) {}
    fun syncDirectory(directory: File?) {}
}
