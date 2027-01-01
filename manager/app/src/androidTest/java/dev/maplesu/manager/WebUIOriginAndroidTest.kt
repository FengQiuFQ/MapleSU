package dev.maplesu.manager

import android.net.Uri
import android.os.SystemClock
import android.view.ViewGroup
import android.webkit.ConsoleMessage
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.webkit.WebViewAssetLoader
import com.maplesu.core.ui.MainActivity
import com.maplesu.core.ui.webui.ModuleWebOrigin
import com.maplesu.core.ui.webui.ModuleWebViewClient
import com.maplesu.core.ui.webui.WebUIState
import com.maplesu.core.ui.webui.WebViewInterface
import com.maplesu.core.ui.webui.createScopedModuleWebView
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Real WebView renderer, production client and origin-scoped bridge; responses are in-memory, without root/network. */
@RunWith(AndroidJUnit4::class)
class WebUIOriginAndroidTest {
    private class Fixture(val view: WebView, val client: ModuleWebViewClient, val state: WebUIState) {
        val hits = CopyOnWriteArrayList<String>()
        val externalLinks = CopyOnWriteArrayList<Uri>()
        val remoteRequests = CopyOnWriteArrayList<String>()
        val pages = CopyOnWriteArrayList<String>()
        val requests = CopyOnWriteArrayList<String>()
        val blockedRequests = CopyOnWriteArrayList<String>()
        val consumedNavigations = CopyOnWriteArrayList<String>()
        var rendererGone = false
    }

    private fun html(value: String, headers: Map<String, String> = emptyMap()) =
        WebResourceResponse("text/html", "utf-8", 200, "OK", headers, value.byteInputStream())

    private fun withPage(restrictDocuments: Boolean = true, normalCompatibility: Boolean = false,
                         block: (Fixture) -> Unit) {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val ready = CountDownLatch(1)
            lateinit var fixture: Fixture
            scenario.onActivity { activity ->
                val assets = WebViewAssetLoader.Builder().setDomain("mui.kernelsu.org")
                    .addPathHandler("/") { path ->
                        if (path == "index.html") html("<html><body></body></html>")
                        else if (path == "child.html") html("<script>console.log('MAPLESU_PROBE:child:'+(typeof window.ksu))</script>")
                        else if (path == "worker.js") WebResourceResponse("application/javascript", "utf-8",
                            "self.onmessage=e=>self.postMessage('same-origin:'+e.data);".byteInputStream())
                        else if (path == "static/style.css") WebResourceResponse("text/css", "utf-8",
                            "#static-fixture { color: rgb(19, 37, 73); }".byteInputStream())
                        else if (path == "static/main.js") WebResourceResponse("application/javascript", "utf-8",
                            ("const r=await fetch(new URL('./nested/value.json?rev=1',import.meta.url));" +
                                "const v=await r.json();document.querySelector('#static-fixture').textContent=v.message;" +
                                "window.staticFixtureReady=true;").byteInputStream())
                        else if (path == "static/nested/value.json") WebResourceResponse("application/json", "utf-8",
                            "{\"message\":\"Normal static WebUI loaded\"}".byteInputStream())
                        else WebResourceResponse("text/plain", "utf-8", 404, "Not Found", emptyMap(), null)
                    }.build()
                val state = WebUIState().apply {
                    modDir = activity.cacheDir.absolutePath
                }
                val view = if (restrictDocuments) {
                    createScopedModuleWebView(activity, ModuleWebOrigin.KSU_ASSET, state)
                } else {
                    WebView(activity).also { raw ->
                        raw.addJavascriptInterface(WebViewInterface(state), "ksu")
                    }
                }
                state.webView = view
                val client = object : ModuleWebViewClient(assets, { fixture.externalLinks += it },
                    { fixture.rendererGone = true }, normalCompatibility) {
                    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                        val consumed = restrictDocuments && super.shouldOverrideUrlLoading(view, request)
                        if (consumed) fixture.consumedNavigations += request.url.toString()
                        return consumed
                    }

                    override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
                        fixture.requests += request.url.toString()
                        val response = if (restrictDocuments) super.shouldInterceptRequest(view, request)
                            else assets.shouldInterceptRequest(request.url)
                        response?.let {
                            if (it.statusCode == 403) fixture.blockedRequests += request.url.toString()
                            return it
                        }
                        fixture.remoteRequests += request.url.toString()
                        return when (request.url.path) {
                            "/script.js" -> WebResourceResponse("text/javascript", "utf-8",
                                "console.log('MAPLESU_PROBE:cdn');".byteInputStream())
                            "/value.json" -> WebResourceResponse("application/json", "utf-8", 200, "OK",
                                mapOf("Access-Control-Allow-Origin" to "https://mui.kernelsu.org"),
                                "{\"value\":42}".byteInputStream())
                            else -> html("<script>console.log('MAPLESU_PROBE:foreign:'+(typeof window.ksu))</script>")
                        }
                    }

                    override fun onPageStarted(view: WebView, url: String?, favicon: android.graphics.Bitmap?) {
                        if (restrictDocuments) super.onPageStarted(view, url, favicon)
                        fixture.pages += url ?: ""
                    }

                    override fun onPageFinished(view: WebView, url: String) {
                        if (url == "https://mui.kernelsu.org/index.html") ready.countDown()
                    }
                }
                fixture = Fixture(view, client, state)
                view.settings.javaScriptEnabled = true
                view.webViewClient = client
                view.webChromeClient = object : WebChromeClient() {
                    override fun onConsoleMessage(consoleMessage: ConsoleMessage): Boolean {
                        val msg = consoleMessage.message().orEmpty()
                        if (msg.startsWith("MAPLESU_PROBE:")) {
                            fixture.hits += msg.removePrefix("MAPLESU_PROBE:")
                            return true
                        }
                        return super.onConsoleMessage(consoleMessage)
                    }
                }
                activity.addContentView(view, ViewGroup.LayoutParams(1, 1))
                view.loadUrl("https://mui.kernelsu.org/index.html")
            }
            try {
                assertTrue("Module page did not load", ready.await(10, TimeUnit.SECONDS))
                block(fixture)
            } finally {
                instrumentation.runOnMainSync {
                    fixture.state.httpBridge?.close()
                    fixture.state.javascriptBridge?.destroy()
                    fixture.state.downloadBridge?.destroy()
                    if (!fixture.rendererGone) {
                        (fixture.view.parent as? ViewGroup)?.removeView(fixture.view)
                        fixture.view.destroy()
                    }
                }
            }
        }
    }

    private fun evaluate(view: WebView, script: String): String {
        val done = CountDownLatch(1)
        var result = ""
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            view.evaluateJavascript(script) { result = it; done.countDown() }
        }
        assertTrue("JavaScript evaluation timed out", done.await(5, TimeUnit.SECONDS))
        return result
    }

    private fun awaitCondition(message: String, condition: () -> Boolean) {
        val deadline = SystemClock.uptimeMillis() + 5_000
        while (SystemClock.uptimeMillis() < deadline) {
            if (condition()) return
            SystemClock.sleep(20)
        }
        fail(message)
    }

    @Test fun modulePageKeepsTheKsuBridgeAndLocalResources() = withPage { fixture ->
        assertEquals("object", evaluate(fixture.view, "typeof ksu").let { JSONObject("{\"v\":$it}").getString("v") })
        assertEquals("true", evaluate(fixture.view, "Array.isArray(JSON.parse(ksu.listPackages('all')))"))
        assertEquals("true", evaluate(fixture.view, "window.isSecureContext"))
        assertTrue(fixture.remoteRequests.isEmpty())
    }

    @Test fun staticHtmlUsesLocalCssModuleJavascriptAndJsonWithRelativeAndRootPaths() = withPage { fixture ->
        evaluate(fixture.view, "document.body.innerHTML='<p id=\"static-fixture\">Loading</p>';" +
            "var css=document.createElement('link');css.rel='stylesheet';css.href='static/style.css?rev=1';document.head.append(css);" +
            "var script=document.createElement('script');script.type='module';script.src='/static/main.js?rev=1';document.body.append(script);")
        awaitCondition("Static module JavaScript did not run") {
            evaluate(fixture.view, "window.staticFixtureReady===true") == "true"
        }
        assertEquals("\"Normal static WebUI loaded\"", evaluate(fixture.view, "document.querySelector('#static-fixture').textContent"))
        assertEquals("\"rgb(19, 37, 73)\"", evaluate(fixture.view, "getComputedStyle(document.querySelector('#static-fixture')).color"))
        assertTrue(fixture.requests.containsAll(listOf(
            "https://mui.kernelsu.org/static/style.css?rev=1",
            "https://mui.kernelsu.org/static/main.js?rev=1",
            "https://mui.kernelsu.org/static/nested/value.json?rev=1",
        )))
        assertTrue(fixture.remoteRequests.isEmpty())
    }

    @Test fun externalHttpNavigationAndForeignIframesLoadWithoutKsuBridgeAndBackRestoresBridge() = withPage { fixture ->
        // 1. Foreign iframe loads cleanly without receiving window.ksu.
        evaluate(fixture.view, "var f=document.createElement('iframe'); f.src='https://outside.invalid/frame'; document.body.append(f);")
        awaitCondition("Foreign iframe did not load") { fixture.hits.contains("foreign:undefined") }
        assertFalse(fixture.hits.contains("foreign:object"))

        // 2. Main-frame navigation to external HTTP(S) page loads without window.ksu.
        fixture.hits.clear()
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            fixture.view.loadUrl("https://outside.invalid/docs")
        }
        awaitCondition("External main-frame page did not load") { fixture.hits.contains("foreign:undefined") }
        assertEquals("\"undefined\"", evaluate(fixture.view, "typeof window.ksu"))

        // 3. Navigating back to module origin restores window.ksu cleanly.
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            fixture.view.loadUrl("https://mui.kernelsu.org/index.html")
        }
        awaitCondition("Module origin did not restore window.ksu") {
            evaluate(fixture.view, "typeof window.ksu") == "\"object\""
        }
        assertTrue(fixture.externalLinks.isEmpty())
    }

    @Test fun nonHttpExternalIntentOpensExternalHandler() = withPage { fixture ->
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            assertTrue(fixture.client.shouldOverrideUrlLoading(fixture.view, request("mailto:test@example.com")))
        }
        assertEquals(listOf(Uri.parse("mailto:test@example.com")), fixture.externalLinks.toList())
    }

    @Test fun unrestrictedControlExposesKsuBridgeToForeignFrame() = withPage(false) { fixture ->
        evaluate(fixture.view, "var f=document.createElement('iframe'); f.src='https://outside.invalid/frame'; document.body.append(f);")
        awaitCondition("Unrestricted control did not expose ksu to foreign frame") { fixture.hits.contains("foreign:object") }
        assertTrue(fixture.remoteRequests.contains("https://outside.invalid/frame"))
    }

    @Test fun sameOriginChildFramesAndWorkersWorkWhileForeignNestedFramesStayUnprivileged() = withPage { fixture ->
        val nested = "<script>console.log('MAPLESU_PROBE:srcdoc')</script><iframe src='https://outside.invalid/nested'></iframe>"
        evaluate(fixture.view, "var c=document.createElement('iframe'); c.src='/child.html'; document.body.append(c);" +
            "var s=document.createElement('iframe'); s.srcdoc=${JSONObject.quote(nested)}; document.body.append(s);" +
            "window.workerResults=[]; var same=new Worker('/worker.js'); same.onmessage=e=>{workerResults.push(e.data);same.terminate()};" +
            "same.postMessage('ok');")
        awaitCondition("Same-origin child frame did not receive ksu") { fixture.hits.contains("child:object") }
        awaitCondition("Module-authored srcdoc did not run") { fixture.hits.contains("srcdoc") }
        awaitCondition("Nested foreign iframe did not load unprivileged") { fixture.hits.contains("foreign:undefined") }
        awaitCondition("Same-origin worker did not respond") { evaluate(fixture.view, "workerResults.length") == "1" }
        assertFalse(fixture.hits.contains("foreign:object"))
    }

    @Test fun normalAllowsSameOriginAndBlobWorkersAndUnprivilegedForeignFrames() = withPage(normalCompatibility = true) { fixture ->
        evaluate(fixture.view, "window.workerResults=[]; window.workerErrors=[];" +
            "var same=new Worker('/worker.js');same.onmessage=e=>{workerResults.push(e.data);same.terminate()};" +
            "same.onerror=e=>workerErrors.push(e.message);same.postMessage('normal');" +
            "var source=URL.createObjectURL(new Blob([\"self.onmessage=e=>self.postMessage('blob:'+e.data);\"],{type:'application/javascript'}));" +
            "var blob=new Worker(source);blob.onmessage=e=>{workerResults.push(e.data);blob.terminate();URL.revokeObjectURL(source)};" +
            "blob.onerror=e=>workerErrors.push(e.message);blob.postMessage('normal');" +
            "var foreign=document.createElement('iframe');foreign.src='https://outside.invalid/frame';document.body.append(foreign);")
        awaitCondition("Normal workers did not respond") { evaluate(fixture.view, "workerResults.length") == "2" }
        awaitCondition("Foreign frame did not load unprivileged") { fixture.hits.contains("foreign:undefined") }
        assertEquals("[\"blob:normal\",\"same-origin:normal\"]", evaluate(fixture.view, "workerResults.sort()"))
        assertEquals("[]", evaluate(fixture.view, "workerErrors"))
        assertFalse(fixture.hits.contains("foreign:object"))
    }

    @Test fun moduleFetchAndExplicitScriptImportsStillWork() = withPage { fixture ->
        evaluate(fixture.view, "window.networkValue=null; fetch('https://outside.invalid/value.json')" +
            ".then(r=>r.json()).then(v=>{window.networkValue=v.value;});" +
            "var s=document.createElement('script'); s.src='https://outside.invalid/script.js'; document.body.append(s);")
        awaitCondition("Module JSON fetch did not finish") { evaluate(fixture.view, "window.networkValue") == "42" }
        awaitCondition("Module script import did not run") { fixture.hits.contains("cdn") }
        assertEquals(setOf("https://outside.invalid/value.json", "https://outside.invalid/script.js"), fixture.remoteRequests.toSet())
    }

    private fun request(value: String, mainFrame: Boolean = true, verb: String = "GET") = object : WebResourceRequest {
        override fun getUrl() = Uri.parse(value)
        override fun isForMainFrame() = mainFrame
        override fun isRedirect() = false
        override fun hasGesture() = true
        override fun getMethod() = verb
        override fun getRequestHeaders() = emptyMap<String, String>()
    }

    @Test fun localMissesAndSpoofedModuleHostNeverFallBackToNetwork() = withPage { fixture ->
        val cases = mapOf(
            "https://mui.kernelsu.org/missing.html" to 404,
            "https://mui.kernelsu.org:444/index.html" to 403,
            "http://mui.kernelsu.org/index.html" to 403,
            "https://user@mui.kernelsu.org/index.html" to 403,
        )
        for ((url, status) in cases) {
            assertEquals(status, fixture.client.shouldInterceptRequest(fixture.view, request(url))!!.statusCode)
        }
        assertEquals(200, fixture.client.shouldInterceptRequest(fixture.view,
            request("https://mui.kernelsu.org/index.html", verb = "POST"))!!.statusCode)
        assertTrue(fixture.remoteRequests.isEmpty())
    }

    @Test fun fileContentAndIntentNavigationsAreConsumedWhileHttpSubframesAreAllowed() = withPage { fixture ->
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            for (url in listOf("file:///etc/hosts", "content://media/external/file/1")) {
                assertTrue(fixture.client.shouldOverrideUrlLoading(fixture.view, request(url)))
            }
            assertFalse(fixture.client.shouldOverrideUrlLoading(fixture.view,
                request("https://outside.invalid/frame", mainFrame = false)))
            assertFalse(fixture.client.shouldOverrideUrlLoading(fixture.view,
                request("https://mui.kernelsu.org/index.html#route")))
        }
        assertTrue(fixture.externalLinks.isEmpty())
    }

    @Test fun rendererExitCallbackDisposesItsViewAndNotifiesTheOwner() = withPage { fixture ->
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            val detail = object : RenderProcessGoneDetail() {
                override fun didCrash() = true
                override fun rendererPriorityAtExit() = WebView.RENDERER_PRIORITY_IMPORTANT
            }
            assertNotNull(fixture.view.parent)
            assertTrue(fixture.client.onRenderProcessGone(fixture.view, detail))
            assertNull(fixture.view.parent)
            assertTrue(fixture.rendererGone)
        }
    }
}
