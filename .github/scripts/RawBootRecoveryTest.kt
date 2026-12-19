package dev.maplesu.manager.ultrakernel

import dev.maplesu.image.BootImageInspector
import dev.maplesu.image.RamdiskInspector
import java.io.File
import kotlinx.serialization.json.*

fun main(args: Array<String>) {
    val source = File(args[0]); val candidate = File(args[1]); val assets = UltraKernelFileAssets(File(args[2]))
    val out = File(args[3]).also { check(it.mkdirs()) }
    val originalHash = UltraKernelSpec.sha256(source)
    val before = BootImageInspector.inspect(source); val after = BootImageInspector.inspect(candidate)
    check(before.headerVersion == after.headerVersion && before.ramdiskSize == after.ramdiskSize)
    fun ramdisk(image: File, offset: Long, length: Long) = image.inputStream().use { input ->
        var skipped = 0L
        while (skipped < offset) { val count = input.skip(offset - skipped); check(count > 0); skipped += count }
        ByteArray(length.toInt()).also { bytes -> var read = 0
            while (read < bytes.size) { val count = input.read(bytes, read, bytes.size - read); check(count > 0); read += count }
        }
    }
    check(ramdisk(source, before.ramdiskOffset, before.ramdiskSize).contentEquals(
        ramdisk(candidate, after.ramdiskOffset, after.ramdiskSize))) { "RAW_KERNEL_CHANGED_RAMDISK" }
    check(RamdiskInspector.inspect(candidate).entries.none { it.path == ".maplesu_ultra/bridge.ko" })
    val restored = requireNotNull(UltraKernelOriginalRecovery(assets).recoverImageBoundExactInput(candidate, File(out, "restored")))
    check(restored.image.readBytes().contentEquals(source.readBytes())) { "RAW_KERNEL_EXACT_RECOVERY_DIFFERS" }
    val kernel = UltraKernelPlan.readKernel(candidate)
    val symbols = UltraKernelKallsymsTable.decode(UltraKernelPlan.readKernel(source))
    val textStart = requireNotNull(symbols.offsetOf("_stext")); val textEnd = requireNotNull(symbols.offsetOf("_etext"))
    val report = Json.parseToJsonElement(File(candidate.parentFile, "production.json").readText()).jsonObject
    val code = report.getValue("records").jsonArray.map { it.jsonObject }.filter {
        val role = it.getValue("role").jsonPrimitive.content
        listOf("bootstrap", "materializer", "permissions", "continuation").any { name ->
            role == "manager_claim:$name" || role.startsWith("manager_claim:$name:")
        }
    }
    check(code.isNotEmpty() && code.all {
        val offset = it.getValue("offset").jsonPrimitive.int; val length = it.getValue("length").jsonPrimitive.int
        offset >= textStart && offset + length <= textEnd
    }) { "RAW_KERNEL_CODE_IS_NOT_PERMANENT_TEXT" }
    // Also use the real preparation and candidate handoff, with the same module
    // resolver as the Android constructor. This stock boot has no ramdisk, so
    // production must stay on the generated raw-kernel route, not a module.
    val flow = UltraKernelFlow(File(out, "flow-workspace"), assets, false, assets) { input ->
        UltraKernelFlow.artifactForKernelBoot(File(out, "flow-catalog"),
            { path -> File(args[2], path).inputStream() }, input, assets)
    }
    val prepared = flow.prepareTarget(source, "generated", null, null) { println(it) }
    check(prepared.planOrigin == "GENERATED") { "RAW_FLOW_CHANGED_TO_MODULE_ROUTE" }
    val flowPlan = requireNotNull((prepared.variant as? UltraKernelGeneratedAsset)?.plan)
    val actual = flow.candidateForInstall(source, prepared)
    check(flowPlan.apply(UltraKernelPlan.readKernel(source)).kernel.contentEquals(UltraKernelPlan.readKernel(actual.image))) {
        "RAW_FLOW_FINAL_KERNEL_DIFFERS_FROM_PLAN"
    }
    check(ramdisk(source, before.ramdiskOffset, before.ramdiskSize).contentEquals(
        BootImageInspector.inspect(actual.image).let { ramdisk(actual.image, it.ramdiskOffset, it.ramdiskSize) }))
    check(RamdiskInspector.inspect(actual.image).entries.none { it.path == ".maplesu_ultra/bridge.ko" })
    val flowRestored = requireNotNull(UltraKernelOriginalRecovery(assets)
        .recoverImageBoundExactInput(actual.image, File(out, "flow-restored")))
    check(UltraKernelSpec.sha256(flowRestored.image) == originalHash)
    check(UltraKernelSpec.sha256(source) == originalHash)
    check(flowRestored.image.delete())
    File(out, "RESULT.json").writeText(buildJsonObject {
        put("passed", true); put("originalSha256", originalHash); put("candidateSha256", UltraKernelSpec.sha256(candidate))
        put("candidateKernelSha256", UltraKernelSpec.sha256(kernel)); put("restoredSha256", UltraKernelSpec.sha256(restored.image))
        put("ramdiskUnchanged", true); put("residentKoAdded", false); put("allSupportInPermanentText", true)
        put("supportFragments", code.size); put("actualFlowPreparation", true)
        put("actualFlowCandidateReadback", true); put("actualFlowExactRecovery", true)
        put("actualFlowOrigin", prepared.planOrigin); put("deviceExecuted", false)
    }.toString())
    check(restored.image.delete())
    println("PASS exact raw-boot recovery, unchanged ramdisk, no resident bridge, permanent .text support")
}
