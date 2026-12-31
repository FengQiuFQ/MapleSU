package dev.maplesu.manager.runtime.ultra

import dev.maplesu.manager.ultrakernel.UltraInitBootCatalog
import dev.maplesu.manager.workmode.ModeActivation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class UltraRecognitionRegressionTest {

    @get:Rule
    val temporary = TemporaryFolder()

    private fun assetsRoot(): File = listOf(
        File("src/main/assets"),
        File("app/src/main/assets"),
        File("manager/app/src/main/assets"),
    ).first { File(it, "ultra-init-bridge/catalog-kmi.json").isFile }

    @Test
    fun initBootCatalogNormalizesKgGenerationAndSeriesMatchedKmis() {
        val root = assetsRoot()
        val open = { path: String -> File(root, path).inputStream() }

        assertEquals("android17-6.18", UltraInitBootCatalog.matchKmi(open, "android17-6.18-kg5"))
        assertEquals(
            "android17-6.18",
            UltraInitBootCatalog.matchKmi(open, "6.18.2-android17-0-kg5-g123456789abc-4k"),
        )
        assertEquals("android12-5.10", UltraInitBootCatalog.matchKmi(open, "android13-5.10"))
        assertEquals("android13-5.15", UltraInitBootCatalog.matchKmi(open, "android14-5.15"))

        val resolved = UltraInitBootCatalog.resolveKmi(temporary.newFolder(), open, "android17-6.18-kg5")
        assertNotNull(resolved)
        assertEquals("android17-6.18", resolved?.componentKmi)
    }

    @Test
    fun healthSnapshotRecognizesWrappedRootProbeNoBootWithoutMisclassifyingPermissionErrors() {
        val ownerNoBoot = checkNotNull(NativeReceipt.parse(
            """{"schemaVersion":1,"bridgeVersion":1,"backend":"ultra","operation":"query_manager_owner_identity","ok":false,"operationCompleted":true,"sdkError":"ERR_MODULE_NO_BOOT","sdkErrorCode":-19998}""",
        ))
        val envUnknown = checkNotNull(NativeReceipt.parse(
            """{"schemaVersion":1,"bridgeVersion":1,"backend":"ultra","operation":"get_maplesu_environment_state","ok":true,"operationCompleted":true,"sdkError":"OK","sdkErrorCode":0,"data":{"state":"Unknown"}}""",
        ))
        val rootNoBootWrapped = parseManagerOwnerRoot(checkNotNull(NativeReceipt.parse(
            """{"schemaVersion":1,"bridgeVersion":1,"backend":"ultra","operation":"probe_manager_owner_root","ok":false,"operationCompleted":true,"sdkError":"MAPLESU_BRIDGE_PROCESS","sdkErrorCode":-1006,"data":{"abiVersion":1,"ownerBound":false,"channelError":"-19998"}}""",
        )))
        val absentSnapshot = UltraEnvironmentProbe.healthSnapshot(
            receipt = envUnknown,
            root = rootNoBootWrapped,
            owner = null,
            confirmed = null,
            activation = ModeActivation.Unresolved,
            installationKnown = false,
            ownerReceipt = ownerNoBoot,
        )
        assertEquals(UltraEnvironmentProbe.State.NotInstalled, absentSnapshot.state)
        assertTrue(absentSnapshot.kernelChannelAbsent)
        assertFalse(absentSnapshot.sdkChannelAvailable)

        val ownerDenied = checkNotNull(NativeReceipt.parse(
            """{"schemaVersion":1,"bridgeVersion":1,"backend":"ultra","operation":"query_manager_owner_identity","ok":false,"operationCompleted":true,"sdkError":"ERR_MODULE_PERMISSION","sdkErrorCode":-19997}""",
        ))
        val rootDeniedWrapped = parseManagerOwnerRoot(checkNotNull(NativeReceipt.parse(
            """{"schemaVersion":1,"bridgeVersion":1,"backend":"ultra","operation":"probe_manager_owner_root","ok":false,"operationCompleted":true,"sdkError":"MAPLESU_BRIDGE_PROCESS","sdkErrorCode":-1006,"data":{"abiVersion":1,"ownerBound":false,"channelError":"-19997"}}""",
        )))
        val deniedSnapshot = UltraEnvironmentProbe.healthSnapshot(
            receipt = envUnknown,
            root = rootDeniedWrapped,
            owner = null,
            confirmed = null,
            activation = ModeActivation.Unresolved,
            installationKnown = false,
            ownerReceipt = ownerDenied,
        )
        assertEquals(UltraEnvironmentProbe.State.Unknown, deniedSnapshot.state)
        assertFalse(deniedSnapshot.sdkChannelAvailable)
        assertFalse(deniedSnapshot.state == UltraEnvironmentProbe.State.NotInstalled)
    }
}
