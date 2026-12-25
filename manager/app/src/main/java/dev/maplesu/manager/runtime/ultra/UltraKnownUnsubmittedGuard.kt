package dev.maplesu.manager.runtime.ultra

import android.content.SharedPreferences
import java.util.concurrent.CancellationException

/** Caller holds its existing consumer lock. No ownership survives process death. */
internal class UltraKnownUnsubmittedGuard(private val clearFailure: String) {
    private class Cleanup(val preferences: SharedPreferences, val key: String, val boot: String) {
        var failure: String? = null
    }

    private var pending: Cleanup? = null

    /** Only a prior invocation that proved no submission may leave work here. */
    fun retryPendingCleanup(): String? {
        val cleanup = pending ?: return null
        return try {
            clear(cleanup)
            null
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            if (error is InterruptedException) {
                Thread.currentThread().interrupt()
                throw error
            }
            val original = cleanup.failure ?: "KNOWN_UNSUBMITTED_CLEANUP_PENDING"
            val changed = "${clearFailure}_GUARD_CHANGED"
            val recovery = if (error is IllegalStateException && error.message == changed) changed
                else "$clearFailure:${error.javaClass.simpleName}"
            "$original;recovery=$recovery"
        }
    }

    fun rememberFailure(reason: String) { pending?.failure = reason }

    fun attempt(preferences: SharedPreferences, key: String, boot: String): Reservation {
        check(pending == null) { "${clearFailure}_PENDING" }
        return Reservation(preferences, key, boot)
    }

    inner class Reservation internal constructor(
        private val preferences: SharedPreferences,
        private val key: String,
        private val boot: String,
    ) {
        private var reserved = false

        fun markSubmitted(): Boolean {
            check(!reserved && pending == null) { "${clearFailure}_PENDING" }
            // A failed commit may still update memory; own cleanup before starting it.
            reserved = true
            return preferences.edit().putString(key, boot).commit()
        }

        /** Called only by the attempt's confirmed-unsubmitted cleanup boundary. */
        fun clearUnsubmitted() {
            if (!reserved) return
            check(pending == null) { "${clearFailure}_PENDING" }
            reserved = false
            val cleanup = Cleanup(preferences, key, boot)
            pending = cleanup
            clear(cleanup)
        }
    }

    private fun clear(cleanup: Cleanup) {
        val value = cleanup.preferences.all[cleanup.key]
        check(value == null || value == cleanup.boot) { "${clearFailure}_GUARD_CHANGED" }
        // commit(false) can remove the memory key while leaving the disk guard intact.
        // The retained ownership, rather than the memory key, requires this disk write.
        check(cleanup.preferences.edit().remove(cleanup.key).commit()) { clearFailure }
        pending = null
    }
}
