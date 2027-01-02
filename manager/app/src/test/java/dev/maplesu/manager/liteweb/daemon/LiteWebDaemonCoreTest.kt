package dev.maplesu.manager.liteweb.daemon

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import com.sun.net.httpserver.HttpServer
import dev.maplesu.manager.litehidden.HttpHiddenManagerRemoval
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicReference
import dev.maplesu.manager.liteweb.LiteWebRequestHandler
import java.nio.file.Files

/** 自包含 daemon：config 解析/token 鉴权/路由/恢复动作转发（无 Android 依赖）。 */
class LiteWebDaemonCoreTest {
    private val config = LiteWebDaemonConfig(port = 18437, token = "0123456789abcdef0123456789abcdef")

    private fun core(
        restore: (String) -> String = { """{"ok":true,"code":"","steps":["x"]}""" },
        status: () -> String = { """{"service":"x","running":true}""" },
    ) = LiteWebDaemonCore(config, restore, status)

    @Test
    fun handoverRoutesAuthenticateAndOnlyTheRootOnlyNonceConfirms() {
        var confirmations = 0
        val nonce = "01234567-89ab-cdef-0123-456789abcdef"
        val service = LiteWebDaemonCore(config,
            restoreStatus = { DaemonResponse(200, """{"ok":true,"awaitingConfirmation":true}""") },
            confirmRestore = { received ->
                assertEquals(nonce, received)
                confirmations++
                DaemonResponse(200, """{"ok":true}""")
            },
        )
        val prefix = "/x7k9f/${config.token}"
        val status = service.handle("GET", "$prefix/api/restore/status", emptyMap(), "")
        assertTrue(status.body.contains("\"awaitingConfirmation\":true"))
        assertFalse(status.body.contains(nonce))
        val unauthConfirm = service.handle("POST", "/x7k9f/api/manager/confirm", emptyMap(), """{"nonce":"$nonce"}""")
        assertEquals(404, unauthConfirm.status)
        assertEquals("", unauthConfirm.body)
        assertTrue(unauthConfirm.dropConnection)
        assertEquals(400, service.handle("POST", "$prefix/api/manager/confirm", emptyMap(), "{}").status)
        assertEquals(0, confirmations)
        assertEquals(200, service.handle("POST", "$prefix/api/manager/confirm", emptyMap(), """{"nonce":"$nonce"}""").status)
        assertEquals(1, confirmations)
    }

    @Test
    fun ultraLegacyUnhideCompletesFullRestoreInOneTransactionWhenInstalled() {
        var restored = 0
        var scheduledStop = false
        val service = LiteWebDaemonCore(
            config.copy(workMode = "LITE"),
            restoreResponse = {
                restored++
                DaemonResponse(
                    200,
                    """{"ok":true,"awaitingConfirmation":false,"completed":true}""",
                    afterResponse = { scheduledStop = true },
                )
            },
            managerInstalled = { true },
        )
        val response = service.handle("POST", "/x7k9f/${config.token}/api/hidden", emptyMap(), """{"enable":false}""")
        assertEquals(200, response.status)
        assertEquals(1, restored)
        assertTrue(response.body.contains("\"awaitingConfirmation\":false"))
        assertTrue(response.body.contains("\"completed\":true"))
        assertNotNull(response.afterResponse)
        response.afterResponse?.invoke()
        assertTrue(scheduledStop)
    }

    @Test
    fun configParseAndReject() {
        assertEquals(config, LiteWebDaemonConfig.parse("port=18437\ntoken=${config.token}"))
        assertNull(LiteWebDaemonConfig.parse("port=0\ntoken=${config.token}"))
        assertNull(LiteWebDaemonConfig.parse("port=18437\ntoken=short"))
        assertNull(LiteWebDaemonConfig.parse("token=${config.token}"))
        assertNull(LiteWebDaemonConfig.parse("port=18437"))
        assertEquals("KSU", LiteWebDaemonConfig.parse("port=18437\ntoken=${config.token}\nworkMode=KSU\n")?.workMode)
        assertEquals("LITE", LiteWebDaemonConfig.parse("port=18437\ntoken=${config.token}\nworkMode=LITE\n")?.workMode)
        assertNull(LiteWebDaemonConfig.parse("port=18437\ntoken=${config.token}\nworkMode=auto\n"))
    }

    @Test
    fun unauthorizedRequestsAreDroppedWithZeroHttpBytesOverDaemonWire() {
        val response = core().handle("GET", "/x7k9f/ping", emptyMap(), "")
        assertEquals(404, response.status)
        assertEquals("", response.body)
        assertTrue(response.dropConnection)

        val server = dev.maplesu.manager.liteweb.LiteWebServer(
            handler = DaemonRequestHandler(core()),
            portCandidates = listOf(0),
        )
        server.start()
        try {
            val port = server.boundPort
            for (rawProbe in listOf(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n",
                "GET /x7k9f/ping HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n",
                "GET /x7k9f/ping?token=${config.token} HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n",
                "GET /x7k9f/ping HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nX-MapleSU-Token: ${config.token}\r\n\r\n",
                "GET /x7k9f/${config.token}/ping HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            )) {
                java.net.Socket("127.0.0.1", port).use { socket ->
                    socket.soTimeout = 5_000
                    socket.getOutputStream().write(rawProbe.toByteArray(Charsets.ISO_8859_1))
                    socket.getOutputStream().flush()
                    val bytes = try {
                        socket.getInputStream().readBytes()
                    } catch (_: java.net.SocketException) {
                        ByteArray(0)
                    } catch (_: java.io.EOFException) {
                        ByteArray(0)
                    }
                    assertEquals(0, bytes.size)
                }
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun queryAndHeaderCannotAuthorizeRestore() {
        val service = core(restore = { error("Unauthenticated restore reached the backend") })
        val header = mapOf("X-MapleSU-Token" to config.token)
        for ((path, headers) in listOf(
            "/x7k9f/api/restore?token=${config.token}" to emptyMap(),
            "/x7k9f/api/restore" to header,
            "/x7k9f/api/restore?token=${config.token}" to header,
            "/x7k9f/${"f".repeat(32)}/api/restore?token=${config.token}" to header,
        )) {
            val response = service.handle("POST", path, headers, """{"action":"full"}""")
            assertEquals(404, response.status)
            assertEquals("", response.body)
            assertTrue(response.dropConnection)
        }
    }

    @Test
    fun pingAndStatusRoutes() {
        val ping = core().handle("GET", "/x7k9f/${config.token}/ping", emptyMap(), "")
        assertTrue(ping.body.contains("maplesu-liteweb-daemon"))
        val status = core().handle("GET", "/x7k9f/${config.token}/status", emptyMap(), "")
        assertEquals(200, status.status)
        assertTrue(status.body.contains("\"running\":true"))
    }

    @Test
    fun restoreRouteRequiresPostAndAction() {
        var action: String? = null
        val service = core(restore = { value ->
            action = value
            """{"ok":true,"steps":["verify:ok"]}"""
        })
        val missing = service.handle("POST", "/x7k9f/${config.token}/api/restore", emptyMap(), "{}")
        assertEquals(400, missing.status)
        assertTrue(missing.body.contains("RESTORE_ACTION_MISSING"))

        val ok = service.handle(
            "POST", "/x7k9f/${config.token}/api/restore", emptyMap(), """{"action":"full"}""",
        )
        assertEquals(200, ok.status)
        assertEquals("full", action)
        assertTrue(ok.body.contains("verify:ok"))

        val wrongMethod = service.handle("GET", "/x7k9f/${config.token}/api/restore", emptyMap(), "")
        assertEquals(404, wrongMethod.status)
    }

    @Test
    fun pathTraversalAndUnknownRoutesAreRejected() {
        assertEquals(
            400,
            core().handle("GET", "/x7k9f/${config.token}/../etc/passwd", emptyMap(), "").status,
        )
        assertEquals(
            404,
            core().handle("GET", "/x7k9f/${config.token}/nope", emptyMap(), "").status,
        )
    }

    @Test
    fun tokenAcceptedFromPathLikeTheRecoveryLink() {
        // 恢复链接形状：/x7k9f/<token>/ —— 必须与 ping 用同一形状，链接才是活的。
        val ping = core().handle("GET", "/x7k9f/${config.token}/ping", emptyMap(), "")
        assertEquals(200, ping.status)
        assertTrue(ping.body.contains("maplesu-liteweb-daemon"))
        val status = core().handle("GET", "/x7k9f/${config.token}/status", emptyMap(), "")
        assertEquals(200, status.status)
        // token 之后的多段路由（webuiPathPrefix/token/api/restore）也要能定位到 /api/restore。
        val restore = core().handle(
            "POST",
            "/x7k9f/${config.token}/api/restore",
            emptyMap(),
            """{"action":"full"}""",
        )
        assertEquals(200, restore.status)
    }

    @Test
    fun pathTokenMustMatchExactlyAndNeverBeTreatedAsRoute() {
        val badToken = core().handle("GET", "/x7k9f/${"f".repeat(32)}/ping", emptyMap(), "")
        assertEquals(404, badToken.status)
        assertEquals("", badToken.body)
        assertTrue(badToken.dropConnection)
        val badPrefix = core().handle("GET", "/nope/${config.token}/ping", emptyMap(), "")
        assertEquals(404, badPrefix.status)
        assertEquals("", badPrefix.body)
        assertTrue(badPrefix.dropConnection)
        val shortToken = core().handle("GET", "/x7k9f/abc/ping", emptyMap(), "")
        assertEquals(404, shortToken.status)
        assertEquals("", shortToken.body)
        assertTrue(shortToken.dropConnection)
    }

    @Test
    fun configParsesTheProductionWebuiConfShape() {
        val token = "a".repeat(64)
        val parsed = LiteWebDaemonConfig.parse("webuiPort=18427\ntoken=$token\n")
        assertEquals(18427, parsed?.port)
        assertEquals(token, parsed?.token)
        val customPrefix = dev.maplesu.manager.liteweb.LiteWebPrefix.generate()
        val withPrefix = LiteWebDaemonConfig.parse("webuiPort=39124\ntoken=$token\nprefix=$customPrefix\nworkMode=LITE\n")
        assertEquals(39124, withPrefix?.port)
        assertEquals(customPrefix, withPrefix?.prefix)
        val customCore = LiteWebDaemonCore(withPrefix!!)
        assertEquals(404, customCore.handle("GET", "/x7k9f/$token/ping", emptyMap(), "").status)
        assertEquals(200, customCore.handle("GET", "/$customPrefix/$token/ping", emptyMap(), "").status)
    }

    @Test
    fun mismatchTokenIsUnauthorized() {
        val mismatch = core().handle("GET", "/x7k9f/ffffffffffffffffffffffffffffffff/ping", emptyMap(), "")
        assertEquals(404, mismatch.status)
        assertEquals("", mismatch.body)
    }

    @Test
    fun managerRemovalIsAuthenticatedFixedBodyAndSynchronous() {
        var removed = 0
        val service = LiteWebDaemonCore(config, uninstallManager = {
            removed++
            """{"ok":true,"state":"absent","data":"retained"}"""
        })
        val path = "/x7k9f/${config.token}/api/manager/uninstall"
        assertEquals(404, service.handle("POST", "/x7k9f/api/manager/uninstall", emptyMap(), "{}").status)
        assertEquals(404, service.handle("GET", path, emptyMap(), "{}").status)
        assertEquals(400, service.handle("POST", path, emptyMap(), """{"package":"other.app"}""").status)
        assertEquals(0, removed)
        assertEquals(200, service.handle("POST", path, emptyMap(), "{}").status)
        assertEquals(1, removed)
    }

    @Test
    fun capabilitiesRejectOlderRestorationCodeBeforeDaemonReuse() {
        val expected = """{"ok":true,"managerUninstall":1,"fullRestore":6}"""
        val response = core().handle("GET", "/x7k9f/${config.token}/api/manager/capabilities", emptyMap(), "")
        assertEquals(200, response.status)
        assertEquals(expected, response.body)
        val body = AtomicReference(expected)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/x7k9f/${config.token}/api/manager/capabilities") { exchange ->
            val bytes = body.get().toByteArray()
            exchange.sendResponseHeaders(200, bytes.size.toLong())
            exchange.responseBody.use { it.write(bytes) }
        }
        server.start()
        try {
            val client = HttpHiddenManagerRemoval()
            assertTrue(client.supported(server.address.port, config.token))
            body.set("""{"ok":true,"managerUninstall":1,"fullRestore":5}""")
            assertFalse(client.supported(server.address.port, config.token))
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun installedNormalUnhideStillUsesFullKernelRestoration() {
        var restored = 0
        val service = LiteWebDaemonCore(config.copy(workMode = "KSU"), restoreResponse = {
            assertEquals("full", it); restored++; DaemonResponse(200, "{}")
        }, managerInstalled = { true })
        assertEquals(200, service.handle("POST", "/x7k9f/${config.token}/api/hidden", emptyMap(), """{"enable":false}""").status)
        assertEquals(1, restored)
    }

    @Test
    fun capabilitiesAlwaysAvailableWithoutDefensiveClasspathLockout() {
        val service = LiteWebDaemonCore(config, independentCodeReady = { false })
        val response = service.handle("GET", "/x7k9f/${config.token}/api/manager/capabilities", emptyMap(), "")
        assertEquals(200, response.status)
        assertEquals(LiteWebDaemonCore.MANAGER_CAPABILITIES_JSON, response.body)
    }

    @Test
    fun restorationCompletionIsCarriedToTheWireWithoutRunningEarly() {
        var completed = false
        val service = LiteWebDaemonCore(config, restoreResponse = {
            DaemonResponse(200, "{}", afterResponse = { completed = true })
        })
        val response = DaemonRequestHandler(service).handle(dev.maplesu.manager.liteweb.LiteWebHttpRequest(
            "POST", "/x7k9f/${config.token}/api/restore", mapOf("Host" to "127.0.0.1"),
            """{"action":"full"}""".toByteArray(),
        ))
        assertFalse(completed)
        assertNotNull(response.afterResponse)
        response.afterResponse?.invoke()
        assertTrue(completed)
    }

    @Test
    fun legacyUnhideAliasesRestoreTheManagerBeforeTearingDownItsOnlyEntry() {
        var restored = 0
        val service = LiteWebDaemonCore(config, restoreResponse = {
            assertEquals("full", it)
            restored++
            DaemonResponse(200, """{"ok":true}""")
        }, managerInstalled = { false })
        for (body in listOf("""{"enable":false}""", """{"enable":"0"}""", """{"hidden":"off"}""", """{"hidden":"disable"}""")) {
            assertEquals(200, service.handle("POST", "/x7k9f/${config.token}/api/hidden", emptyMap(), body).status)
        }
        assertEquals(4, restored)
    }

    @Test
    fun unreadableManagerPresenceProceedsWithFullRestoreInsteadOfLockout() {
        var restored = 0
        val service = LiteWebDaemonCore(
            config,
            restoreResponse = {
                assertEquals("full", it)
                restored++
                DaemonResponse(200, """{"ok":true,"completed":true}""")
            },
            managerInstalled = { null },
        )
        val response = service.handle("POST", "/x7k9f/${config.token}/api/hidden", emptyMap(), """{"enable":false}""")
        assertEquals(200, response.status)
        assertEquals(1, restored)
        assertTrue(response.body.contains("\"completed\":true"))
    }

    @Test
    fun missingTrailingSlashRedirectsToCanonicalTokenDirectory() {
        val dir = Files.createTempDirectory("maplesu-trailing-slash-").toFile()
        try {
            val env = DaemonLiteWebTestEnv(dir)
            env.createTextApk(mapOf("assets/liteweb/index.html" to "<!doctype html><title>MapleSU</title>"))
            env.backend().use { backend ->
                val handlerToken = DaemonBridgeToken.derive(config.token)
                val handler = LiteWebRequestHandler(
                    tokenProvider = { handlerToken },
                    backend = backend,
                    documentTokenProvider = { config.token },
                )
                val service = LiteWebDaemonCore(config, handler = handler)

                val redirect = service.handle("GET", "/x7k9f/${config.token}", emptyMap(), "")
                assertEquals(302, redirect.status)
                assertEquals("/x7k9f/${config.token}/", redirect.headers["Location"])

                val redirectWithQuery = service.handle("GET", "/x7k9f/${config.token}?tab=hidden", emptyMap(), "")
                assertEquals(302, redirectWithQuery.status)
                assertEquals("/x7k9f/${config.token}/?tab=hidden", redirectWithQuery.headers["Location"])

                val directHandlerRedirect = handler.handle(
                    dev.maplesu.manager.liteweb.LiteWebHttpRequest(
                        method = "GET",
                        target = "/x7k9f/$handlerToken",
                        headers = mapOf("Host" to "127.0.0.1:18437"),
                    ),
                )
                assertEquals(302, directHandlerRedirect.status)
                assertEquals("/x7k9f/${config.token}/", directHandlerRedirect.headers["Location"])

                val served = service.handle("GET", "/x7k9f/${config.token}/", emptyMap(), "")
                assertEquals(200, served.status)
                assertTrue(served.body.contains("MapleSU"))

                val headServed = service.handle("HEAD", "/x7k9f/${config.token}/", emptyMap(), "")
                assertEquals(200, headServed.status)

                val encodedPing = service.handle("GET", "/x7k9f/${config.token}/%70ing#frag", emptyMap(), "")
                assertEquals(200, encodedPing.status)
                assertTrue(encodedPing.body.contains("maplesu-liteweb-daemon"))

                val encodedTraversal = service.handle("GET", "/x7k9f/${config.token}/%2e%2e/etc/passwd", emptyMap(), "")
                assertEquals(400, encodedTraversal.status)
                assertTrue(encodedTraversal.dropConnection)
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun daemonBackendUsesConfiguredWorkModeWhenBootSdkIsNotInstalled() {
        val dir = Files.createTempDirectory("maplesu-daemon-mode-fallback-").toFile()
        try {
            val env = DaemonLiteWebTestEnv(dir)
            env.addModule("m1", "id=m1\nname=ModuleOne\nversion=1.0\n")
            val jailbreakRuntime = object : DaemonRuntimeSource {
                override fun snapshot() = DaemonRuntimeSnapshot(
                    mode = "UNKNOWN", rootBackend = "NONE", probe = "NotInstalled", source = "sdk_not_installed",
                )
                override fun ultraModules() = DaemonModulesSnapshot(error = "ULTRA_MODULES_UNAVAILABLE")
            }
            DaemonLiteWebBackend(
                adbRoot = env.adbRoot.absolutePath,
                managerApkPath = env.apk.absolutePath,
                hiddenStatePath = env.hiddenFile.absolutePath,
                modulesRoot = env.modulesRoot.absolutePath,
                suLogPath = env.suLog.absolutePath,
                configuredPortValue = 18437,
                selfUid = { 0 },
                runtimeSource = jailbreakRuntime,
                configuredWorkMode = "LITE",
            ).use { backend ->
                assertEquals("LITE", backend.status().mode)
                assertEquals("LITE", backend.workModePort().read().mode)
                assertEquals("LITE", backend.diagnosticsPort().read().mode)
                assertEquals("LITE", backend.modeBackend().mode().mode)
                val modulesJson = backend.modulesJson()
                assertTrue(modulesJson, modulesJson.contains("\"id\":\"m1\""))
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun daemonAssetsFallbackToInstalledManagerApkAndInvalidateOnPrimaryUpdate() {
        val dir = Files.createTempDirectory("maplesu-assets-fallback-").toFile()
        try {
            val dataApp = java.io.File(dir, "data-app")
            val installedDir = java.io.File(dataApp, "~~hash123/dev.maplesu.manager-xyz").apply { mkdirs() }
            val installedApk = java.io.File(installedDir, "base.apk")
            java.util.zip.ZipOutputStream(java.io.FileOutputStream(installedApk)).use { zip ->
                zip.putNextEntry(java.util.zip.ZipEntry("assets/liteweb/index.html"))
                zip.write("installed-v1".toByteArray(Charsets.UTF_8))
                zip.closeEntry()
            }

            val discovered = DaemonClasspathApk.installedManagerApks(dataAppRoot = dataApp)
            assertEquals(listOf(installedApk.absolutePath), discovered)

            val primaryApk = java.io.File(dir, "recovery/manager.apk")
            DaemonLiteWebAssets(
                apkPath = primaryApk.absolutePath,
                dynamicFallbackApkPaths = { DaemonClasspathApk.installedManagerApks(dataAppRoot = dataApp) },
            ).use { assets ->
                assertEquals("installed-v1", assets.read("index.html")?.toString(Charsets.UTF_8))

                primaryApk.parentFile?.mkdirs()
                java.util.zip.ZipOutputStream(java.io.FileOutputStream(primaryApk)).use { zip ->
                    zip.putNextEntry(java.util.zip.ZipEntry("assets/liteweb/index.html"))
                    zip.write("recovery-v2-longer".toByteArray(Charsets.UTF_8))
                    zip.closeEntry()
                }
                assertEquals("recovery-v2-longer", assets.read("index.html")?.toString(Charsets.UTF_8))

                java.util.zip.ZipOutputStream(java.io.FileOutputStream(primaryApk)).use { zip ->
                    zip.putNextEntry(java.util.zip.ZipEntry("assets/liteweb/index.html"))
                    zip.write("recovery-v3-even-longer-payload".toByteArray(Charsets.UTF_8))
                    zip.closeEntry()
                }
                assertEquals("recovery-v3-even-longer-payload", assets.read("index.html")?.toString(Charsets.UTF_8))
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun hiddenStatusCarriesUnknownManagerPresenceThroughTheRealHandler() {
        val dir = Files.createTempDirectory("maplesu-hidden-presence-").toFile()
        try {
            DaemonLiteWebBackend(adbRoot = dir.absolutePath).use { backend ->
                val handler = LiteWebRequestHandler({ DaemonBridgeToken.derive(config.token) }, backend)
                val service = LiteWebDaemonCore(config, handler = handler)
                val response = service.handle("GET", "/x7k9f/${config.token}/api/hidden", emptyMap(), "")
                assertEquals(200, response.status)
                assertTrue(response.body, response.body.contains("\"managerUninstalled\":null"))
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun hiddenStatusReportsVerifiedPresentAbsentUnknownAndProbeFailure() {
        val dir = Files.createTempDirectory("maplesu-hidden-presence-").toFile()
        try {
            val probes: List<Pair<() -> Boolean?, String>> = listOf(
                ({ true }) to "false",
                ({ false }) to "true",
                ({ null }) to "null",
                ({ throw IllegalStateException("pm failed") }) to "null",
            )
            for ((probe, expected) in probes) {
                DaemonLiteWebBackend(adbRoot = dir.absolutePath, managerInstalled = probe).use { backend ->
                    val handler = LiteWebRequestHandler({ DaemonBridgeToken.derive(config.token) }, backend)
                    val service = LiteWebDaemonCore(config, handler = handler, managerInstalled = probe)
                    val response = service.handle("GET", "/x7k9f/${config.token}/api/hidden", emptyMap(), "")
                    assertEquals(200, response.status)
                    assertTrue(response.body, response.body.contains("\"managerUninstalled\":$expected"))
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
