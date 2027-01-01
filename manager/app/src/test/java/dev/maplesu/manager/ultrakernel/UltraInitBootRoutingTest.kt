package dev.maplesu.manager.ultrakernel

import dev.maplesu.image.UltraInitBootProducer
import dev.maplesu.image.BootImageEquivalence
import dev.maplesu.image.BootImageInspector
import dev.maplesu.manager.installer.InstallPartition
import dev.maplesu.manager.installer.InstallPartitionPolicy
import dev.maplesu.manager.installer.InstallPartitionResolution
import dev.maplesu.manager.installer.InstallTargetMode
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.switch.ModeSwitchPreflight
import java.io.File
import java.net.URLClassLoader
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Synthetic container inputs prove routing/failure boundaries, never bridge bootability. */
class UltraInitBootRoutingTest {
    @get:Rule val temporary = TemporaryFolder()

    @Test fun defaultComponentProviderUsesOnlyTheSelectedInitBoot() {
        val (source, artifact) = componentFixture(false)
        val baseline = source.readBytes()
        val flow = UltraKernelFlow(temporary.newFolder(), UltraKernelMemoryAssets(emptyMap()), moduleArtifact = {
            assertEquals(source, it)
            artifact
        })
        val prepared = flow.prepare(source)
        val candidate = requireNotNull(prepared.candidate)
        assertEquals("init_boot", candidate.partition)
        assertEquals("android15-6.6", candidate.componentKmi)
        assertEquals("INIT_BOOT_KMI_COMPONENT", prepared.planOrigin)
        assertNull(artifact.targetBoot)
        val restored = File(temporary.newFolder(), "restored.img")
        UltraInitBootProducer.restore(candidate.image, restored)
        assertArrayEquals(baseline, restored.readBytes())
        assertArrayEquals(baseline, source.readBytes())
    }

    @Test fun explicitBootComponentSkipsRawKallsymsAndDefaultTemplateSelection() {
        val (source, artifact) = componentFixture(true)
        val flow = UltraKernelFlow(temporary.newFolder(), UltraKernelMemoryAssets(emptyMap()),
            moduleArtifact = { error("explicit component must not open the default target template") })
        val prepared = flow.prepareTarget(source, "generated", artifact)
        val candidate = requireNotNull(prepared.candidate)
        assertEquals("boot", candidate.partition)
        assertEquals("android15-6.6", candidate.componentKmi)
        assertEquals(UltraKernelSpec.sha256(UltraKernelPlan.readKernel(source)), candidate.kernelSha256)
        assertEquals("6.6.1-android15-1-fixture", candidate.kernelRelease)
    }

    @Test fun rawBootToComponentRecoversKernelAndKeepsInputSeparateFromUninstallBaseline() {
        val (stock, artifact) = componentFixture(true)
        val baseline = stock.readBytes()
        val raw = UltraKernelPlan.readKernel(stock)
        val namespace = UltraKernelDeploymentNamespace.create()
        val input = rawPatched(stock, namespace)
        val before = input.readBytes()
        val work = temporary.newFolder()
        val prepared = UltraKernelFlow(work, UltraKernelMemoryAssets(emptyMap()))
            .prepareTarget(input, "generated", artifact)
        val candidate = requireNotNull(prepared.candidate)
        assertArrayEquals("old raw hook and credential are removed before installing the bridge",
            raw, UltraKernelPlan.readKernel(candidate.image))
        assertEquals(UltraKernelSpec.sha256(before), candidate.baseBootSha256)
        assertEquals(UltraKernelSpec.sha256(raw), candidate.kernelSha256)
        assertEquals(BootImageEquivalence.diff(input, candidate.image).changedBytes.toInt(), candidate.differingBytes)
        assertArrayEquals(namespace.record(), requireNotNull(UltraInitBootProducer.readDeploymentNamespace(candidate.image)))
        val receipt = Json.parseToJsonElement(File(work, candidate.image.nameWithoutExtension + ".json").readText()).jsonObject
        assertEquals(UltraKernelSpec.sha256(before), receipt.getValue("sourceSha256").jsonPrimitive.content)
        assertEquals(UltraKernelSpec.sha256(baseline), receipt.getValue("recoveryBaseSha256").jsonPrimitive.content)
        assertEquals("IMAGE_BOUND_EXACT_INPUT", receipt.getValue("normalizationSource").jsonPrimitive.content)
        assertEquals("NORMALIZED_INPUT_EXACT", receipt.getValue("recoveryCoverage").jsonPrimitive.content)
        val restored = File(temporary.newFolder(), "restored.img")
        UltraInitBootProducer.restore(candidate.image, restored)
        assertArrayEquals("uninstall restores the original container rather than the old raw patch", baseline, restored.readBytes())
        assertArrayEquals(before, input.readBytes())
        assertArrayEquals(baseline, stock.readBytes())
    }

    @Test fun componentRepatchAlsoNormalizesAnOlderModuleWithRawRecoveryBaseline() {
        val (stock, artifact) = componentFixture(true)
        val namespace = UltraKernelDeploymentNamespace.create()
        val raw = rawPatched(stock, namespace)
        val input = File(temporary.newFolder(), "old-module.img")
        UltraInitBootProducer.produce(raw, input, artifact.withDeploymentNamespace(namespace.record()))
        val before = input.readBytes()
        val rawBefore = raw.readBytes()
        val prepared = UltraKernelFlow(temporary.newFolder(), UltraKernelMemoryAssets(emptyMap()))
            .prepareTarget(input, "generated", artifact)
        val candidate = requireNotNull(prepared.candidate)
        assertEquals(UltraKernelSpec.sha256(before), candidate.baseBootSha256)
        assertArrayEquals(UltraKernelPlan.readKernel(stock), UltraKernelPlan.readKernel(candidate.image))
        assertArrayEquals(namespace.record(), requireNotNull(UltraInitBootProducer.readDeploymentNamespace(candidate.image)))
        val restored = File(temporary.newFolder(), "restored.img")
        UltraInitBootProducer.restore(candidate.image, restored)
        assertArrayEquals(stock.readBytes(), restored.readBytes())
        assertArrayEquals(before, input.readBytes())
        assertArrayEquals(rawBefore, raw.readBytes())
    }

    @Test fun damagedRawInverseFailsBeforeInstallingAComponent() {
        val (stock, artifact) = componentFixture(true)
        val input = rawPatched(stock, UltraKernelDeploymentNamespace.create())
        val before = input.readBytes().apply { this[BootImageInspector.inspect(input).kernelOffset.toInt() + 1024] = 0 }
        input.writeBytes(before)
        val work = temporary.newFolder()
        val failure = runCatching {
            UltraKernelFlow(work, UltraKernelMemoryAssets(emptyMap()))
                .prepareTarget(input, "generated", artifact)
        }.exceptionOrNull()
        assertEquals("ULTRA_KERNEL_RECOVERY_CURRENT_MISMATCH", failure?.message)
        assertArrayEquals(before, input.readBytes())
        assertTrue(work.listFiles().orEmpty().isEmpty())
    }

    @Test fun moduleAndRawDeploymentConflictKeepsTheActualRecoveryFailure() {
        val (stock, artifact) = componentFixture(true)
        val raw = rawPatched(stock, UltraKernelDeploymentNamespace.create())
        val input = File(temporary.newFolder(), "old-module.img")
        UltraInitBootProducer.produce(raw, input, artifact.withDeploymentNamespace(UltraKernelDeploymentNamespace.create().record()))
        val before = input.readBytes()
        val work = temporary.newFolder()
        val failure = runCatching {
            UltraKernelFlow(work, UltraKernelMemoryAssets(emptyMap()))
                .prepareTarget(input, "generated", artifact)
        }.exceptionOrNull()
        assertEquals("ULTRA_INIT_BOOT_DEPLOYMENT_NAMESPACE_CONFLICT", failure?.message)
        assertArrayEquals(before, input.readBytes())
        assertTrue(work.listFiles().orEmpty().isEmpty())
    }

    private fun rawPatched(base: File, namespace: UltraKernelDeploymentNamespace): File {
        val raw = UltraKernelPlan.readKernel(base)
        val credential = UltraKernelCredential.of("A".repeat(48))
        val plan = UltraKernelPlan.fromRecords(UltraKernelSpec.releaseOf(raw), listOf(
            UltraKernelPlan.PatchRecord("fixture", 1024, ByteArray(48), credential.copySecret()),
            UltraKernelPlan.PatchRecord("path", 2048, ByteArray(UltraKernelCredential.INIT_PATH_FIELD),
                credential.initPathField(UltraKernelCredential.INIT_PATH_FIELD)),
            UltraKernelPlan.PatchRecord("manager_claim:deployment_namespace", 3000,
                ByteArray(UltraKernelDeploymentNamespace.RECORD_BYTES), namespace.record()),
            UltraKernelPlan.PatchRecord("hook", 3072, ByteArray(4), byteArrayOf(0, 0, 0, 0x14)),
        ), credential, baseKernelSha256 = UltraKernelSpec.sha256(raw))
            .let { it.withDerived(it.apply(raw).derived) }
        val text = plan.specText()
        val asset = UltraKernelGeneratedAsset.of(plan, base.length(), BootImageInspector.inspect(base).ramdiskSize, text)
        return UltraKernelBuilder(temporary.newFolder()).generate(base, asset, UltraKernelSpec.parse(text)).image
    }

    @Suppress("UNCHECKED_CAST")
    private fun componentFixture(boot: Boolean): Pair<File, UltraInitBootProducer.Artifact> {
        val classes = listOf(File("../image-core/build/classes/java/test"),
            File("image-core/build/classes/java/test")).first { it.isDirectory }
        return URLClassLoader(arrayOf(classes.toURI().toURL()), javaClass.classLoader).use { loader ->
        val helpers = loader.loadClass("dev.maplesu.image.UltraInitBootProducerTest")
        val files = helpers.getDeclaredMethod("kmiBundle").apply { isAccessible = true }.invoke(null) as Map<String, ByteArray>
        val directory = temporary.newFolder()
        files.forEach { (path, bytes) -> File(directory, path).writeBytes(bytes) }
        val artifact = UltraInitBootProducer.readArtifact(File(directory, "manifest.json"))
        val kernel = if (boot) (helpers.getDeclaredMethod("kernel").apply { isAccessible = true }.invoke(null) as ByteArray).also {
            java.util.Arrays.fill(it, 128, 512, 0.toByte())
            "Linux version 6.6.1-android15-1-fixture (fixture)\n".toByteArray().copyInto(it, 128)
        } else ByteArray(0)
        val ramdisk = helpers.getDeclaredMethod("stock", java.lang.Boolean.TYPE, java.lang.Boolean.TYPE)
            .apply { isAccessible = true }.invoke(null, false, false) as ByteArray
        val bytes = helpers.getDeclaredMethod("image", ByteArray::class.java, ByteArray::class.java)
            .apply { isAccessible = true }.invoke(null, kernel, ramdisk) as ByteArray
        File(directory, if (boot) "boot.img" else "init_boot.img").also { it.writeBytes(bytes) } to artifact
        }
    }

    @Test fun automaticUltraPrefersInitBootAndUsesBootOnlyWhenThePartitionIsAbsent() {
        for ((partitions, target) in listOf(setOf("boot") to InstallPartition.BOOT,
            setOf("boot", "init_boot") to InstallPartition.INIT_BOOT)) {
            assertEquals(InstallPartitionResolution.Ready(target),
                InstallPartitionPolicy.resolve(InstallTargetMode.ULTRA, null, partitions))
        }
        assertTrue(InstallPartitionPolicy.resolve(InstallTargetMode.ULTRA, "init_boot", setOf("boot"))
            is InstallPartitionResolution.Rejected)
    }

    @Test fun missingArtifactFailsBeforeAnyCandidateIsProducedAndKeepsInput() {
        val input = initBoot()
        val before = input.readBytes()
        val workspace = temporary.newFolder("candidate-work")
        val flow = UltraKernelFlow(workspace, UltraKernelMemoryAssets(emptyMap()))
        val error = runCatching {
            flow.prepareTarget(input)
        }.exceptionOrNull()
        assertNotNull(error)
        assertTrue(error!!.message.orEmpty().startsWith("ULTRA_KERNEL_INIT_BOOT_ARTIFACT_REQUIRED:"))
        assertArrayEquals(before, input.readBytes())
        assertTrue(workspace.listFiles().orEmpty().isEmpty())
        assertTrue(runCatching { flow.releaseOf(input) }.exceptionOrNull()
            ?.message.orEmpty().contains("ULTRA_KERNEL_BASE_NO_KERNEL"))
    }

    @Test fun sameCarrierPlansStayMinimalAndUnknownCarrierCannotInventInitBoot() {
        assertEquals(listOf("init_boot"), ModeSwitchPreflight.writeOrder(
            WorkMode.KSU, "init_boot", "init_boot", setOf("boot", "init_boot")))
        assertEquals(listOf("boot"), ModeSwitchPreflight.writeOrder(
            WorkMode.LITE, "boot", "", setOf("boot")))
        assertEquals(listOf("init_boot", "boot"), ModeSwitchPreflight.writeOrder(
            WorkMode.LITE, "init_boot", "boot", setOf("boot", "init_boot")))
        assertTrue(runCatching { ModeSwitchPreflight.writeOrder(
            WorkMode.LITE, "init_boot", "", setOf("boot")) }.isFailure)
    }

    @Test fun bootWithNonInitStubRamdiskOn6xDoesNotMisrouteToModuleProducer() {
        val (stockWithInit, artifact) = componentFixture(true)
        assertTrue(UltraKernelFlow.hasRamdiskInit(stockWithInit))
        val classes = listOf(File("../image-core/build/classes/java/test"),
            File("image-core/build/classes/java/test")).first { it.isDirectory }
        val stubBoot = URLClassLoader(arrayOf(classes.toURI().toURL()), javaClass.classLoader).use { loader ->
            val helpers = loader.loadClass("dev.maplesu.image.UltraInitBootProducerTest")
            val kernel = (helpers.getDeclaredMethod("kernel").apply { isAccessible = true }.invoke(null) as ByteArray).also {
                java.util.Arrays.fill(it, 128, 512, 0.toByte())
                "Linux version 6.6.1-android15-1-fixture (fixture)\n".toByteArray().copyInto(it, 128)
            }
            val entryMethod = helpers.getDeclaredMethod("entry", String::class.java, Integer.TYPE, ByteArray::class.java, java.lang.Boolean.TYPE)
                .apply { isAccessible = true }
            val joinMethod = helpers.getDeclaredMethod("join", Array<ByteArray>::class.java).apply { isAccessible = true }
            val stubCpio = joinMethod.invoke(null, arrayOf(
                entryMethod.invoke(null, "first_stage_ramdisk", 0x41ed, ByteArray(0), false) as ByteArray,
                entryMethod.invoke(null, "TRAILER!!!", 0, ByteArray(0), false) as ByteArray,
            )) as ByteArray
            val imageBytes = helpers.getDeclaredMethod("image", ByteArray::class.java, ByteArray::class.java)
                .apply { isAccessible = true }.invoke(null, kernel, stubCpio) as ByteArray
            File(temporary.newFolder(), "stub-boot.img").also { it.writeBytes(imageBytes) }
        }
        assertFalse(UltraKernelFlow.hasRamdiskInit(stubBoot))
        var moduleCalled = false
        val flow = UltraKernelFlow(temporary.newFolder(), UltraKernelMemoryAssets(emptyMap()), moduleArtifact = {
            moduleCalled = true
            artifact
        })
        val err = runCatching { flow.prepare(stubBoot) }.exceptionOrNull()
        assertFalse("6.6 boot.img with non-init stub ramdisk must route to raw kernel patching, not init_boot module", moduleCalled)
        assertNotNull(err)
    }

    @Test fun nonCfi510BootWithEmptyRamdiskRoutesToModuleProducer() {
        val classes = listOf(File("../image-core/build/classes/java/test"),
            File("image-core/build/classes/java/test")).first { it.isDirectory }
        val assetsRoot = listOf(File("src/main/assets/ultra-init-bridge"),
            File("app/src/main/assets/ultra-init-bridge")).first { it.isDirectory }
        val dir = temporary.newFolder()
        File(assetsRoot, "ultra-init").copyTo(File(dir, "ultra-init"))
        File(assetsRoot, "components/android12-5.10/bridge.ko").copyTo(File(dir, "bridge.ko"))
        File(assetsRoot, "components/android12-5.10/manifest.json").copyTo(File(dir, "manifest.json"))
        val artifact510 = UltraInitBootProducer.readArtifact(File(dir, "manifest.json"))
        val boot510 = URLClassLoader(arrayOf(classes.toURI().toURL()), javaClass.classLoader).use { loader ->
            val helpers = loader.loadClass("dev.maplesu.image.UltraInitBootProducerTest")
            val kernel = (helpers.getDeclaredMethod("kernel").apply { isAccessible = true }.invoke(null) as ByteArray).also {
                java.util.Arrays.fill(it, 128, 512, 0.toByte())
                "Linux version 5.10.237-android12-9-custom (fixture)\n".toByteArray().copyInto(it, 128)
            }
            val imageBytes = helpers.getDeclaredMethod("image", ByteArray::class.java, ByteArray::class.java)
                .apply { isAccessible = true }.invoke(null, kernel, ByteArray(0)) as ByteArray
            File(dir, "boot-510.img").also { it.writeBytes(imageBytes) }
        }
        val flow = UltraKernelFlow(temporary.newFolder(), UltraKernelMemoryAssets(emptyMap()), moduleArtifact = {
            artifact510
        })
        val prepared = flow.prepare(boot510)
        assertEquals("KMI_BOOT_MODULE", prepared.planOrigin)
        val candidate = requireNotNull(prepared.candidate)
        assertEquals("GZIP", dev.maplesu.image.RamdiskInspector.inspect(candidate.image).compression)
    }

    @Test fun claimLayoutVariantAcceptsAndroid15Work56With24ByteSrcuStruct() {
        val manifest = Json.parseToJsonElement("""
            {
              "payloads": {
                "android15-6.6": {
                  "layoutVariants": [
                    {
                      "id": "android-oem-work56",
                      "assetFamily": "android15-6.6/variants/android-oem-work56",
                      "targetLayouts": {
                        "work_struct": "swork_struct:56{0=i8:64;}",
                        "delayed_work": "sdelayed_work:144{0=swork_struct:56{0=i8:64;};}",
                        "user_namespace": "suser_namespace:664{0=i8:64;}",
                        "srcu_struct": "ssrcu_struct:24{0=i4:32;64=*ssrcu_data;128=slockdep_map:0{};128=*ssrcu_usage;}"
                      },
                      "targetMembers": {
                        "work_struct": { "android_oem_data1": { "offset": 48, "bytes": 8, "signature": "i8:64" } },
                        "delayed_work": { "work": { "offset": 0, "bytes": 56, "signature": "swork_struct:56{0=i8:64;}" } },
                        "user_namespace": { "work": { "offset": 368, "bytes": 56, "signature": "swork_struct:56{0=i8:64;}" } },
                        "srcu_struct": { "srcu_sup": { "offset": 16, "bytes": 8, "signature": "*ssrcu_usage" } }
                      },
                      "payload": { "bytes": 4 }
                    }
                  ]
                }
              }
            }
        """.trimIndent()).jsonObject
        val sel = UltraKernelClaimLayoutVariant.select(manifest, "android15-6.6", null, null)
        assertEquals("android15-6.6", sel.family)
        assertNull(sel.candidate)
    }

    private fun initBoot(): File {
        val bytes = ByteArray(8192)
        "ANDROID!".toByteArray(Charsets.US_ASCII).copyInto(bytes)
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(12, 4); putInt(20, 1584); putInt(40, 4)
        }
        return File(temporary.root, "init_boot.img").also { it.writeBytes(bytes) }
    }
}
