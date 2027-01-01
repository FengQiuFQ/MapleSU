package com.maplesu.core.ui.webui

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.net.Uri
import android.view.ViewGroup
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.webkit.WebViewAssetLoader
import androidx.core.net.toUri
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode

/** Aligns module WebUI loading with KernelSU while keeping root JS bridges scoped to module origin. */
// AndroidX WebKit 1.17 flags the super constructor even with the lifecycle override below.
internal open class ModuleWebViewClient @SuppressLint("MissingOnRenderProcessGone") constructor(
    private val assets: WebViewAssetLoader,
    private val openExternal: (Uri) -> Unit,
    private val onRendererGone: (WebView) -> Unit,
    @Suppress("UNUSED_PARAMETER") normalCompatibility: Boolean = ModeRuntime.active == WorkMode.KSU,
) : WebViewClient() {
    companion object {
        private const val MODULE_HOST = "mui.kernelsu.org"

        internal fun isModuleOrigin(uri: Uri) =
            uri.scheme.equals("https", true) && uri.host.equals(MODULE_HOST, true) &&
                uri.userInfo == null && (uri.port == -1 || uri.port == 443)

        internal fun isTrustedModuleUrl(url: String): Boolean =
            runCatching { isModuleOrigin(url.toUri()) }.getOrDefault(false)

        private fun isWebHttpScheme(uri: Uri) =
            uri.scheme.equals("https", true) || uri.scheme.equals("http", true)

        private fun isBlockedLocalScheme(uri: Uri) =
            uri.scheme.equals("file", true) || uri.scheme.equals("content", true)

        private fun blocked() = WebResourceResponse(
            "text/plain", "utf-8", 403, "Forbidden", emptyMap(), null)
    }

    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
        val uri = request.url
        if (uri.scheme == "https" && uri.host == BlobDownloadHandler.HOST) return true
        if (isModuleOrigin(uri) || isWebHttpScheme(uri)) return false
        if (isBlockedLocalScheme(uri)) return true
        if (request.isForMainFrame) {
            openExternal(uri)
        }
        return true
    }

    override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
        val uri = request.url
        if (isModuleOrigin(uri)) {
            val response = assets.shouldInterceptRequest(uri)
                ?: WebResourceResponse("text/plain", "utf-8", 404, "Not Found", emptyMap(), null)
            response.responseHeaders = (response.responseHeaders ?: emptyMap()) + mapOf(
                "Cache-Control" to "no-store",
            )
            return response
        }
        if (uri.host.equals(MODULE_HOST, true) || isBlockedLocalScheme(uri)) return blocked()
        return null
    }

    override fun onPageStarted(view: WebView, url: String?, favicon: Bitmap?) {
        // Root JS bridges are origin-scoped via WebViewBuilder/addDocumentStartJavaScript.
        // Only stop loading if the main frame switches to a non-web scheme.
        if (url == null || (!url.equals("about:blank", ignoreCase = true) && !isTrustedModuleUrl(url) && !isWebHttpScheme(url.toUri()))) {
            view.stopLoading()
        }
        super.onPageStarted(view, url, favicon)
    }

    override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
        (view.parent as? ViewGroup)?.removeView(view)
        view.destroy()
        onRendererGone(view)
        return true
    }
}
