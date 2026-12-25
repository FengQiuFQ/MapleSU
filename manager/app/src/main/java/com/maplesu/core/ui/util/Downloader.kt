package com.maplesu.core.ui.util

import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import me.weishu.kernelsu.data.registry.ExpectedFile
import com.maplesu.core.ksuApp
import com.maplesu.core.ui.util.module.LatestVersionInfo

/**
 * @author weishu
 * @date 2023/6/22.
 */
suspend fun download(
    url: String,
    fileName: String,
    onDownloaded: (Uri) -> Unit = {},
    onDownloading: () -> Unit = {},
    onProgress: (Int) -> Unit = {},
    expected: ExpectedFile? = null,
    onFailed: (DownloadManager.DownloadState) -> Unit = {},
    targetPath: String? = null,
    mimeType: String? = null,
    cookie: String? = null,
    userAgent: String? = null,
    completionAction: DownloadCompletionAction = DownloadCompletionAction.INSTALL_MODULE,
) {
    onDownloading()

    val downloadId = DownloadManager.enqueue(
        context = ksuApp,
        url = url,
        fileName = fileName,
        onCompleted = onDownloaded,
        expected = expected,
        targetPath = targetPath,
        mimeType = mimeType,
        cookie = cookie,
        userAgent = userAgent,
        completionAction = completionAction,
    )

    // 🔴（v2.19）等"下载结束"必须带超时：旧写法 `.first { COMPLETED || FAILED }` 在
    // DownloadService 被杀、或系统压根没回写状态时会**永远挂住** —— 这个协程不返回，
    // 调用方的 `isDownloading` 就一直是 true，界面永远转圈、按钮点不动。
    // 给 10 分钟封顶，超时按失败处理（见下面 finished == null 分支）。
    val finished = withTimeoutOrNull(DOWNLOAD_TIMEOUT_MS) {
        DownloadManager.downloads
            .onEach { map -> map[downloadId]?.let { onProgress(it.progress) } }
            .first { map ->
                val status = map[downloadId]?.status
                status == DownloadManager.Status.COMPLETED ||
                    status == DownloadManager.Status.FAILED
            }
    }
    var timeoutFailure: DownloadManager.DownloadState? = null
    if (finished == null) {
        // 🔴（v2.19）超时**按失败处理**：不落 FAILED 的话这条记录会永久停在
        // DOWNLOADING/PENDING，而 `DownloadManager.enqueue` 的同 URL 去重判据正是
        // `PENDING || DOWNLOADING` ⇒ 用户点重试会拿回同一个死 id，同一个文件永远
        // 下载不了。这里**不回调 onDownloaded**。
        // 但超时只是"等的人不等了"，服务可能还在下：markTimedOut 落的 FAILED
        // 带 timedOut 标记、不是终态 —— 服务后续的进度会让记录复活，晚到的成功
        // 仍被接受、文件保留并照常发完成通知，而不是把下好的文件删掉。真失败/
        // 用户取消走 markFailed，那才是终态。
        // 结果必须用 markTimedOut 在锁内捕获的返回值，不能事后重读记录：
        // 进度可能已经把记录复活成 DOWNLOADING，重读会既不是 FAILED 也不是
        // COMPLETED，这次等待就既不回调 onDownloaded（已被超时移除）也不回调
        // onFailed。反之完成若抢在超时转换之前，返回 null，不误报失败。
        timeoutFailure = DownloadManager.markTimedOut(downloadId)
        if (timeoutFailure != null) {
            android.util.Log.w(TAG, "download timeout(${DOWNLOAD_TIMEOUT_MS}ms), 按失败处理: $url")
        }
    }
    val finalState = finished?.get(downloadId) ?: timeoutFailure
    if (finalState?.status == DownloadManager.Status.FAILED) {
        withContext(Dispatchers.Main) { onFailed(finalState) }
    }
}

internal suspend fun isDownloadAvailable(uri: Uri): Boolean = withContext(Dispatchers.IO) {
    runCatching {
        ksuApp.contentResolver.openFileDescriptor(uri, "r").use { it != null }
    }.getOrDefault(false)
}

private const val TAG = "Downloader"

/** 等一次下载结束的最长时间（10 分钟）：超时按失败处理，见 [download]。 */
private const val DOWNLOAD_TIMEOUT_MS = 10L * 60 * 1000

fun checkNewVersion(): LatestVersionInfo {
    if (!isNetworkAvailable(ksuApp)) return LatestVersionInfo()
    return fetchLatestManagerVersion(ksuApp.okhttpClient)
}
