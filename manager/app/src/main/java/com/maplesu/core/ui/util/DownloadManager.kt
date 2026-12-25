package com.maplesu.core.ui.util

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import me.weishu.kernelsu.data.registry.DownloadVerificationException
import me.weishu.kernelsu.data.registry.ExpectedFile
import me.weishu.kernelsu.data.registry.RegistryUrls
import me.weishu.kernelsu.data.registry.canShareDownload
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

object DownloadManager {

    enum class Status { PENDING, DOWNLOADING, COMPLETED, FAILED }

    data class DownloadState(
        val id: Int,
        val fileName: String,
        val url: String,
        val progress: Int = 0,
        val status: Status = Status.PENDING,
        val resultUri: Uri? = null,
        val error: String? = null,
        /** Set when a registry download was rejected (URL allowlist, size or SHA-256 mismatch). */
        val verificationFailure: DownloadVerificationException.Reason? = null,
        /** Size + SHA-256 a registry download is verified against; null for plain downloads. */
        val expected: ExpectedFile? = null,
        val mimeType: String? = null,
        val targetPath: String? = null,
        val completionAction: DownloadCompletionAction = DownloadCompletionAction.INSTALL_MODULE,
        /**
         * True while FAILED only because the caller's wait timed out. The
         * service may still be running, so this is not terminal: progress
         * revives the record and a late completion is still accepted and
         * delivered. A real failure or a user cancel clears it.
         */
        val timedOut: Boolean = false,
    )

    private val idCounter = AtomicInteger(0)
    private val _downloads = MutableStateFlow<Map<Int, DownloadState>>(emptyMap())
    val downloads: StateFlow<Map<Int, DownloadState>> = _downloads.asStateFlow()

    private val completionCallbacks = ConcurrentHashMap<Int, (Uri) -> Unit>()
    private val mainHandler = Handler(Looper.getMainLooper())

    /**
     * Serializes terminal-state transitions against result-claim release
     * (below), so a finishing attempt can never decide to delete a file in
     * the gap between a retry publishing it and recording its completion.
     */
    private val stateLock = Any()

    /**
     * Attempts currently owning each result location (registry file path or
     * MediaStore Uri string). Registry downloads for the same expected file
     * share one deterministic path, so an old attempt's cleanup must not
     * delete the file while a retry that will publish to the same path is
     * still in flight.
     */
    private val resultClaims = ConcurrentHashMap<String, MutableSet<Int>>()

    /**
     * Disowned result files whose deletion was deferred because another
     * attempt still claimed the same location, keyed by that location.
     * Only accessed under [stateLock]. An entry is created only while at
     * least one claim on its key remains, so the final claimant's
     * release always gets to execute the obligation -- or discard it if
     * a completion has since referenced the location -- even when that
     * final attempt failed before publishing anything itself and has no
     * pending file of its own to delete.
     */
    private val deferredResultDeletions = mutableMapOf<String, MutableSet<Uri>>()

    internal fun claimResult(id: Int, key: String) {
        synchronized(stateLock) {
            resultClaims.getOrPut(key) { mutableSetOf() }.add(id)
        }
    }

    /**
     * Releases [id]'s claim on [key] and deletes the disowned files:
     * [pendingUri] (this attempt's own file, if it published one it does
     * not own) plus any deletion deferred by an earlier attempt on the
     * same location. Files are deleted only when no other attempt still
     * claims the location and no completed record references it.
     *
     * If another claim still protects the location, [pendingUri] is
     * retained in [deferredResultDeletions] instead of being dropped:
     * the remaining claimant may fail before publishing anything, and
     * its release -- as the final claimant -- then deletes the deferred
     * file even though it has no pending file of its own. If a
     * completed record references the location, the file belongs to
     * that record, so any deferred obligation is discarded rather than
     * executed by a later release.
     *
     * For shared registry file paths, [delete] runs inside [stateLock]:
     * claimResult and markCompleted take the same lock, and a registry
     * attempt claims its deterministic path before publishing to it, so
     * no retry can claim, publish and complete at this location between
     * the decision and the unlink and then have its verified file
     * removed by this attempt's inherited cleanup. MediaStore creates a
     * distinct URI for each attempt, so its provider IPC runs after the
     * lock is released and cannot stall unrelated download transitions.
     */
    internal fun releaseResultClaim(
        id: Int,
        key: String,
        pendingUri: Uri?,
        delete: (Uri) -> Unit,
    ) {
        val providerDeletions = mutableSetOf<Uri>()
        synchronized(stateLock) {
            val claimants = resultClaims[key]
            claimants?.remove(id)
            if (claimants.isNullOrEmpty()) resultClaims.remove(key)
            val referencedByCompleted = _downloads.value.values.any {
                it.status == Status.COMPLETED && it.resultUri?.toString() == key
            }
            when {
                referencedByCompleted -> deferredResultDeletions.remove(key)
                !claimants.isNullOrEmpty() -> {
                    if (pendingUri != null) {
                        deferredResultDeletions.getOrPut(key) { mutableSetOf() }
                            .add(pendingUri)
                    }
                }
                else -> {
                    val toDelete = deferredResultDeletions.remove(key)
                        ?.toMutableSet() ?: mutableSetOf()
                    if (pendingUri != null) toDelete.add(pendingUri)
                    toDelete.forEach { uri ->
                        if (uri.scheme == "file") delete(uri) else providerDeletions.add(uri)
                    }
                }
            }
        }
        providerDeletions.forEach(delete)
    }

    /**
     * Deletes a disowned result using the same reference check as
     * [releaseResultClaim]. Shared registry file paths keep the check and
     * unlink atomic; deletion of a per-attempt MediaStore URI runs outside
     * the lock so provider IPC cannot block unrelated download transitions.
     */
    internal fun deleteDisownedIfUnreferenced(uri: Uri, delete: (Uri) -> Unit) {
        var deleteProviderUri = false
        synchronized(stateLock) {
            val referenced = _downloads.value.values.any {
                it.status == Status.COMPLETED && it.resultUri == uri
            } || !resultClaims[uri.toString()].isNullOrEmpty()
            if (!referenced) {
                if (uri.scheme == "file") delete(uri) else deleteProviderUri = true
            }
        }
        if (deleteProviderUri) delete(uri)
    }

    fun registerLocalSave(
        fileName: String,
        mimeType: String? = null,
        targetPath: String? = null,
        completionAction: DownloadCompletionAction = DownloadCompletionAction.OPEN_FILE,
    ): Int {
        val id = idCounter.incrementAndGet()
        val state = DownloadState(
            id = id,
            fileName = fileName,
            url = "local-save:$id",
            mimeType = mimeType,
            targetPath = targetPath,
            completionAction = completionAction,
        )
        _downloads.update { it + (id to state) }
        return id
    }

    fun enqueue(
        context: Context,
        url: String,
        fileName: String,
        onCompleted: ((Uri) -> Unit)? = null,
        expected: ExpectedFile? = null,
        targetPath: String? = null,
        mimeType: String? = null,
        cookie: String? = null,
        userAgent: String? = null,
        completionAction: DownloadCompletionAction = DownloadCompletionAction.INSTALL_MODULE,
    ): Int {
        // Only share an in-flight download that is verified exactly like this request.
        val existing = _downloads.value.values.find {
            !it.url.startsWith("local-save:") &&
                it.fileName == fileName &&
                it.targetPath == targetPath &&
                it.completionAction == completionAction &&
                (it.status == Status.PENDING || it.status == Status.DOWNLOADING) &&
                canShareDownload(url, expected, it.url, it.expected)
        }
        if (existing != null) {
            if (onCompleted != null) {
                completionCallbacks.merge(existing.id, onCompleted) { a, b -> { uri -> a(uri); b(uri) } }
                // It may have finished in between; markCompleted / markFailed already drained the
                // callbacks then, so run (completed) or drop (failed) what was merged afterwards.
                val now = _downloads.value[existing.id]
                if (now?.status == Status.COMPLETED && now.resultUri != null) {
                    completionCallbacks.remove(existing.id)?.let { cb -> mainHandler.post { cb(now.resultUri) } }
                } else if (now == null || now.status == Status.FAILED) {
                    completionCallbacks.remove(existing.id)
                }
            }
            return existing.id
        }

        val id = idCounter.incrementAndGet()
        val state = DownloadState(
            id = id,
            fileName = fileName,
            url = url,
            expected = expected,
            targetPath = targetPath,
            mimeType = mimeType,
            completionAction = completionAction,
        )
        _downloads.update { it + (id to state) }

        if (expected != null && !RegistryUrls.isAllowedReleaseDownloadUrl(url)) {
            markFailed(id, "Download URL not allowed", DownloadVerificationException.Reason.URL_NOT_ALLOWED)
            return id
        }

        if (onCompleted != null) {
            completionCallbacks[id] = onCompleted
        }

        val intent = Intent(context, DownloadService::class.java).apply {
            action = DownloadService.ACTION_DOWNLOAD
            putExtra(DownloadService.EXTRA_DOWNLOAD_ID, id)
            putExtra(DownloadService.EXTRA_URL, url)
            putExtra(DownloadService.EXTRA_FILE_NAME, fileName)
            if (expected != null) {
                putExtra(DownloadService.EXTRA_EXPECTED_SIZE, expected.size)
                putExtra(DownloadService.EXTRA_EXPECTED_SHA256, expected.sha256)
            }
            putExtra(DownloadService.EXTRA_TARGET_PATH, targetPath)
            putExtra(DownloadService.EXTRA_MIME_TYPE, mimeType)
            putExtra(DownloadService.EXTRA_COOKIE, cookie)
            putExtra(DownloadService.EXTRA_USER_AGENT, userAgent)
            putExtra(DownloadService.EXTRA_COMPLETION_ACTION, completionAction.name)
        }
        ContextCompat.startForegroundService(context, intent)

        return id
    }

    internal fun updateProgress(id: Int, progress: Int) {
        synchronized(stateLock) {
            _downloads.update { map ->
                val state = map[id] ?: return@update map
                // Terminal states are final, with one exception: a record
                // FAILED only by the caller's wait timeout whose service is
                // demonstrably still running (this progress report) revives,
                // so a retry shares this attempt instead of racing it and
                // its eventual completion is delivered normally.
                if (state.status == Status.COMPLETED) return@update map
                if (state.status == Status.FAILED && !state.timedOut) return@update map
                if (state.progress == progress && state.status == Status.DOWNLOADING) {
                    return@update map
                }
                map + (id to state.copy(
                    progress = progress, status = Status.DOWNLOADING,
                    error = null, timedOut = false))
            }
        }
    }

    /**
     * Returns whether the completion was accepted. A terminal record rejects
     * a late completion and the caller must not publish that attempt's
     * result as a success -- except a record FAILED only by the caller's
     * wait timeout: the download itself succeeded, so the late completion
     * is accepted, the file is kept and the caller notifies as usual
     * instead of deleting a finished download nobody can open.
     */
    internal fun markCompleted(id: Int, uri: Uri): Boolean {
        var transitioned = false
        synchronized(stateLock) {
            _downloads.update { map ->
                transitioned = false
                val state = map[id] ?: return@update map
                transitioned = state.status != Status.COMPLETED &&
                    (state.status != Status.FAILED || state.timedOut)
                if (!transitioned) return@update map
                map + (id to state.copy(
                    status = Status.COMPLETED, progress = 100, resultUri = uri,
                    error = null, timedOut = false))
            }
        }

        val callback = if (transitioned) completionCallbacks.remove(id) else null
        if (callback != null) {
            mainHandler.post { callback(uri) }
        }
        return transitioned
    }

    internal fun markFailed(
        id: Int,
        error: String,
        verificationFailure: DownloadVerificationException.Reason? = null,
    ) {
        var transitioned = false
        synchronized(stateLock) {
            _downloads.update { map ->
                val state = map[id] ?: return@update map
                // A real failure/cancel also supersedes a timeout-only
                // FAILED: from here the record is terminal and a late
                // completion is rejected again.
                transitioned = state.status != Status.COMPLETED &&
                    (state.status != Status.FAILED || state.timedOut)
                if (!transitioned) return@update map
                map + (id to state.copy(
                    status = Status.FAILED, error = error,
                    verificationFailure = verificationFailure, timedOut = false))
            }
        }
        if (transitioned) completionCallbacks.remove(id)
    }

    /**
     * The caller's wait timed out, not necessarily the download: record
     * FAILED so the caller and the enqueue dedup move on, but keep the
     * recovery path open (see [DownloadState.timedOut]). The completion
     * callback is dropped -- the caller has already been told it failed;
     * a late success is delivered through the completion notification and
     * this record instead.
     *
     * Returns the FAILED state this waiter must report, captured under
     * [stateLock] at the transition: the new timeout state, or the
     * pre-existing FAILED state if the download had already failed (or
     * an earlier waiter on the same record had already timed out).
     * Returns null only when completion beat the timeout (or the record
     * is gone), so the caller does not report a failure for a download
     * that finished. Capturing the result here matters because the
     * record is not terminal: progress may revive it to DOWNLOADING
     * immediately after this returns, and a caller re-reading the
     * mutable record would then see neither FAILED nor COMPLETED and
     * report no result at all, its completion callback already dropped.
     *
     * The callback is removed inside [stateLock], atomically with the
     * transition: revival (updateProgress) also takes the lock, so the
     * removal always precedes any revival, and a callback a new enqueue
     * merges after revival can never be deleted by this timeout.
     */
    internal fun markTimedOut(id: Int): DownloadState? {
        var transitioned = false
        var failure: DownloadState? = null
        synchronized(stateLock) {
            _downloads.update { map ->
                // update may re-invoke this lambda on CAS contention;
                // reset the captures so they describe the committed map.
                transitioned = false
                failure = null
                val state = map[id] ?: return@update map
                when (state.status) {
                    Status.COMPLETED -> map
                    Status.FAILED -> {
                        failure = state
                        map
                    }
                    Status.PENDING, Status.DOWNLOADING -> {
                        val timedOut = state.copy(
                            status = Status.FAILED, error = "timeout", timedOut = true)
                        transitioned = true
                        failure = timedOut
                        map + (id to timedOut)
                    }
                }
            }
            if (transitioned) completionCallbacks.remove(id)
        }
        return failure
    }
}
