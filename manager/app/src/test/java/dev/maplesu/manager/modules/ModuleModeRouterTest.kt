// SPDX-License-Identifier: GPL-3.0-or-later
package dev.maplesu.manager.modules

import dev.maplesu.manager.workmode.WorkMode
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * W13 模块后端模式路由表驱动测试（纯 JVM，无 Android 依赖）。
 *
 * 覆盖：LITE/未判定直调、KSU 路由、端口缺失、实际操作结果与异常。
 */
class ModuleModeRouterTest {

    private class FakePort(
        private val label: String,
        private val json: String = "[]",
        private val available: Boolean = true,
        private val result: Boolean = true,
        private val failWith: Throwable? = null,
        private val availabilityFailure: Throwable? = null,
    ) : ModuleOpsPort {
        val calls = mutableListOf<String>()
        var availabilityReads = 0

        override fun isAvailable(): Boolean {
            availabilityReads++
            availabilityFailure?.let { throw it }
            return available
        }

        override fun listJson(): String {
            record("listJson")
            return json
        }

        override fun toggle(id: String, enable: Boolean): Boolean {
            record("toggle:$id:$enable")
            return result
        }

        override fun uninstall(id: String): Boolean {
            record("uninstall:$id")
            return result
        }

        override fun undoUninstall(id: String): Boolean {
            record("undoUninstall:$id")
            return result
        }

        override fun install(zip: File): Boolean {
            record("install:${zip.name}")
            return result
        }

        private fun record(call: String) {
            calls += call
            failWith?.let { throw it }
        }

        override fun toString(): String = "FakePort($label)"
    }

    private val lite = FakePort("lite")
    private val ksu = FakePort("ksu")

    private fun router(
        mode: () -> WorkMode?,
        litePort: ModuleOpsPort? = lite,
        ksuPort: ModuleOpsPort? = ksu,
    ) = ModuleBackendRouter(mode = mode, litePort = { litePort }, ksuPort = { ksuPort })

    // ── LITE：原实现路径 ────────────────────────────────────────────────

    @Test
    fun liteListDelegatesToLitePortOnly() {
        val result = router({ WorkMode.LITE }).listJson()
        assertEquals(ModuleRouteResult.Ok("[]"), result)
        assertEquals(listOf("listJson"), lite.calls)
        assertTrue(ksu.calls.isEmpty())
    }

    @Test
    fun liteToggleUninstallUndoInstallDelegateToLitePort() {
        val r = router({ WorkMode.LITE })
        assertEquals(ModuleRouteResult.Ok(true), r.toggle("m1", true))
        assertEquals(ModuleRouteResult.Ok(true), r.uninstall("m1"))
        assertEquals(ModuleRouteResult.Ok(true), r.undoUninstall("m1"))
        assertEquals(ModuleRouteResult.Ok(true), r.install(File("m1.zip")))
        assertEquals(
            listOf("toggle:m1:true", "uninstall:m1", "undoUninstall:m1", "install:m1.zip"),
            lite.calls,
        )
        assertTrue(ksu.calls.isEmpty())
    }

    // ── KSU：路由到 KsuModuleOps 端口 ───────────────────────────────────

    @Test
    fun ksuListDelegatesToKsuPortOnly() {
        val ksuJson = """[{"id":"ksu-mod","enabled":"true"}]"""
        val port = FakePort("ksu-list", json = ksuJson)
        val result = router({ WorkMode.KSU }, ksuPort = port).listJson()
        assertEquals(ModuleRouteResult.Ok(ksuJson), result)
        assertEquals(listOf("listJson"), port.calls)
        assertTrue(lite.calls.isEmpty())
    }

    @Test
    fun ksuToggleUninstallUndoInstallDelegateToKsuPort() {
        val port = FakePort("ksu-ops")
        val r = router({ WorkMode.KSU }, ksuPort = port)
        assertEquals(ModuleRouteResult.Ok(true), r.toggle("mod", false))
        assertEquals(ModuleRouteResult.Ok(true), r.uninstall("mod"))
        assertEquals(ModuleRouteResult.Ok(true), r.undoUninstall("mod"))
        assertEquals(ModuleRouteResult.Ok(true), r.install(File("mod.zip")))
        assertEquals(
            listOf("toggle:mod:false", "uninstall:mod", "undoUninstall:mod", "install:mod.zip"),
            port.calls,
        )
        assertTrue(lite.calls.isEmpty())
    }

    // ── 未判定：调用已有 Lite/SDK 端口 ────────────────────────────────

    @Test
    fun unresolvedCallsLitePortForEveryOperation() {
        val r = router({ null })
        assertEquals(ModuleRouteResult.Ok("[]"), r.listJson())
        assertEquals(ModuleRouteResult.Ok(true), r.toggle("m1", true))
        assertEquals(ModuleRouteResult.Ok(true), r.uninstall("m1"))
        assertEquals(ModuleRouteResult.Ok(true), r.undoUninstall("m1"))
        assertEquals(ModuleRouteResult.Ok(true), r.install(File("m1.zip")))
        assertEquals(listOf("listJson", "toggle:m1:true", "uninstall:m1", "undoUninstall:m1", "install:m1.zip"), lite.calls)
        assertTrue(ksu.calls.isEmpty())
    }

    @Test
    fun modeProviderFailureStillCallsLitePort() {
        val r = ModuleBackendRouter(
            mode = { error("probe crashed") },
            litePort = { lite },
            ksuPort = { ksu },
        )
        assertEquals(ModuleRouteResult.Ok("[]"), r.listJson())
        assertEquals(listOf("listJson"), lite.calls)
        assertTrue(ksu.calls.isEmpty())
        assertNull(r.routedMode())
    }

    // ── 后端缺失/不可用/异常：显式降级 ─────────────────────────────────

    @Test
    fun missingKsuPortIsExplicitlyUnavailable() {
        val result = router({ WorkMode.KSU }, ksuPort = null).listJson()
        assertTrue(result is ModuleRouteResult.Unavailable)
        assertTrue((result as ModuleRouteResult.Unavailable).reason.contains("ksu"))
    }

    @Test
    fun unavailableFlagDoesNotPreventActualOperation() {
        val port = FakePort("ksu-down", available = false)
        val result = router({ WorkMode.KSU }, ksuPort = port).toggle("m1", true)
        assertEquals(ModuleRouteResult.Ok(true), result)
        assertEquals(listOf("toggle:m1:true"), port.calls)
        assertEquals(0, port.availabilityReads)
    }

    @Test
    fun availabilityProbeExceptionIsNotReadBeforeOperation() {
        val port = FakePort("lite-probe", availabilityFailure = IllegalStateException("stale health"))
        assertEquals(ModuleRouteResult.Ok("[]"), router({ null }, litePort = port).listJson())
        assertEquals(listOf("listJson"), port.calls)
        assertEquals(0, port.availabilityReads)
    }

    @Test
    fun failedOperationKeepsFalseWithoutHealthProbe() {
        val port = FakePort("lite-false", available = false, result = false)
        assertEquals(ModuleRouteResult.Ok(false), router({ null }, litePort = port).uninstall("m1"))
        assertEquals(listOf("uninstall:m1"), port.calls)
        assertEquals(0, port.availabilityReads)
    }

    @Test
    fun factoryExceptionKeepsOriginalFailure() {
        val failure = IllegalStateException("factory failed")
        val r = ModuleBackendRouter(mode = { WorkMode.KSU }, litePort = { lite }, ksuPort = { throw failure })
        val result = r.listJson()
        assertTrue(result is ModuleRouteResult.Failed)
        assertSame(failure, (result as ModuleRouteResult.Failed).error)
        assertTrue(lite.calls.isEmpty())
    }

    @Test
    fun portExceptionDegradesToFailed() {
        val port = FakePort("ksu-boom", failWith = IllegalStateException("ksud crashed"))
        val result = router({ WorkMode.KSU }, ksuPort = port).listJson()
        assertTrue(result is ModuleRouteResult.Failed)
        assertEquals("ksud crashed", (result as ModuleRouteResult.Failed).error.message)
    }

    @Test
    fun litePortExceptionAlsoDegrades() {
        val port = FakePort("lite-boom", failWith = RuntimeException("lite backend"))
        val result = router({ WorkMode.LITE }, litePort = port).uninstall("m1")
        assertTrue(result is ModuleRouteResult.Failed)
    }

    @Test
    fun routedModeExposesResolvedMode() {
        assertNull(router({ null }).routedMode())
        assertEquals(WorkMode.LITE, router({ WorkMode.LITE }).routedMode())
        assertEquals(WorkMode.KSU, router({ WorkMode.KSU }).routedMode())
    }

    @Test
    fun liteModuleBootServiceSkipsWhenSdkOwnsBootOrZeroLocalScriptModulesExist() {
        org.junit.Assert.assertFalse(
            LiteModuleModePolicy.shouldLaunchService(
                mode = WorkMode.LITE,
                residentSdkOwnsBoot = true,
                hasLocalLiteScriptModules = true,
            ),
        )
        org.junit.Assert.assertFalse(
            LiteModuleModePolicy.shouldLaunchService(
                mode = WorkMode.LITE,
                residentSdkOwnsBoot = false,
                hasLocalLiteScriptModules = false,
            ),
        )
        org.junit.Assert.assertFalse(
            LiteModuleModePolicy.shouldLaunchService(
                mode = WorkMode.KSU,
                residentSdkOwnsBoot = false,
                hasLocalLiteScriptModules = true,
            ),
        )
        org.junit.Assert.assertFalse(
            LiteModuleModePolicy.shouldLaunchService(
                mode = null,
                residentSdkOwnsBoot = false,
                hasLocalLiteScriptModules = true,
            ),
        )
        assertTrue(
            LiteModuleModePolicy.shouldLaunchService(
                mode = WorkMode.LITE,
                residentSdkOwnsBoot = false,
                hasLocalLiteScriptModules = true,
            ),
        )

        val temp = java.nio.file.Files.createTempDirectory("maplesu-zero-modules-").toFile()
        try {
            val ce = File(temp, "ce").apply { mkdirs() }
            val de = File(temp, "de").apply { mkdirs() }
            File(ce, "module-runtime/receipts").apply {
                mkdirs()
                File(this, "_common.properties").writeText("stage.service.bootId=abc\n")
            }
            org.junit.Assert.assertFalse(
                "common receipt alone without any module must not trigger LiteModuleBootService",
                LiteModuleBootService.hasLocalLiteScriptModules(ce, de),
            )
            File(ce, "module-catalog/installed").apply {
                mkdirs()
                File(this, "m1.record").writeText("id=m1\n")
            }
            assertTrue(LiteModuleBootService.hasLocalLiteScriptModules(ce, de))
        } finally {
            temp.deleteRecursively()
        }
    }
}
