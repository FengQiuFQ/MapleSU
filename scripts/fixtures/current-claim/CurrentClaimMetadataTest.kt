package dev.maplesu.manager.ultrakernel

import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.GZIPOutputStream
import kotlinx.serialization.json.*
import org.tukaani.xz.XZInputStream

private fun changed(owner: JsonObject, path: List<String>, value: JsonElement?): JsonObject =
    JsonObject(owner.toMutableMap().apply {
        if (path.size == 1) {
            if (value == null) remove(path.single()) else put(path.single(), value)
        } else put(path.first(), changed(owner.getValue(path.first()).jsonObject, path.drop(1), value))
    })

private class RepackedClaims(
    private val base: UltraKernelAssetSource, manifest: JsonObject, family: String, payload: JsonObject,
) : UltraKernelAssetSource {
    private val overlay = mutableMapOf<String, ByteArray>()
    init {
        val decoded = payload.toString().toByteArray()
        val compressed = ByteArrayOutputStream().also { bytes ->
            GZIPOutputStream(bytes).use { it.write(decoded) }
        }.toByteArray()
        val chunks = compressed.indices.step(512 * 1024).mapIndexed { index, start ->
            val bytes = compressed.copyOfRange(start, minOf(start + 512 * 1024, compressed.size))
            val path = "$family/current-metadata-test-$index.gz"
            overlay["ultra-manager-claim/$path"] = bytes
            buildJsonObject { put("path", path); put("bytes", bytes.size); put("sha256", UltraKernelSpec.sha256(bytes)) }
        }
        val original = manifest.getValue("payloads").jsonObject.getValue(family).jsonObject
        val descriptor = JsonObject(original.toMutableMap().apply {
            put("metadataEncoding", JsonPrimitive("gzip-chunks-v1"))
            put("decodedBytes", JsonPrimitive(decoded.size)); put("decodedSha256", JsonPrimitive(UltraKernelSpec.sha256(decoded)))
            remove("xzBytes"); remove("xzSha256")
            put("gzipBytes", JsonPrimitive(compressed.size)); put("gzipSha256", JsonPrimitive(UltraKernelSpec.sha256(compressed)))
            put("chunks", JsonArray(chunks))
        })
        overlay["ultra-manager-claim/manifest.json"] = changed(manifest, listOf("payloads", family), descriptor).toString().toByteArray()
    }
    override fun list(directory: String) = base.list(directory)
    override fun read(path: String) = overlay[path] ?: base.read(path)
}

fun main(args: Array<String>) {
    val assets = UltraKernelFileAssets(File(args[0]))
    val manifest = Json.parseToJsonElement(assets.read("ultra-manager-claim/manifest.json").decodeToString()).jsonObject
    for (release in listOf("6.1.1", "6.6.1", "6.12.1", "6.18.1")) {
        val payload = UltraKernelManagerClaimPayload.load(assets, release)
        check(payload.elf.isNotEmpty() && payload.referenceAbi != null && payload.sourceSupport != null)
        println("PASS actual-family:$release")
    }
    val family = "android15-6.6"
    val descriptor = manifest.getValue("payloads").jsonObject.getValue(family).jsonObject
    val compressed = ByteArrayOutputStream().also { output ->
        descriptor.getValue("chunks").jsonArray.forEach { part ->
            output.write(assets.read("ultra-manager-claim/" + part.jsonObject.getValue("path").jsonPrimitive.content))
        }
    }.toByteArray()
    val original = XZInputStream(compressed.inputStream()).use {
        Json.parseToJsonElement(it.readBytes().decodeToString()).jsonObject
    }
    check(UltraKernelManagerClaimPayload.load(RepackedClaims(assets, manifest, family, original), "6.6.1").sourceSupport != null)
    println("PASS unchanged-gzip-repack")
    var negatives = 0
    fun reject(name: String, path: List<String>, value: JsonElement?, code: String, global: Boolean = false) {
        val selectedManifest = if (global) changed(manifest, path, value) else manifest
        val selectedPayload = if (global) original else changed(original, path, value)
        val error = runCatching {
            UltraKernelManagerClaimPayload.load(RepackedClaims(assets, selectedManifest, family, selectedPayload), "6.6.1")
        }.exceptionOrNull()
        check(error?.message?.startsWith(code) == true) { "NEGATIVE_MISMATCH:$name:$error" }
        negatives++
        println("PASS rejected:$name:${error?.message}")
    }
    val core = listOf("referenceAbi", "coreLifecycleAbi")
    val facts = core + "compiledFacts"
    val management = listOf("referenceAbi", "managementAbi")
    val coreFacts = original.getValue("referenceAbi").jsonObject.getValue("coreLifecycleAbi").jsonObject
        .getValue("compiledFacts").jsonObject
    if (coreFacts.getValue("taskStateVerified").jsonPrimitive.int == 1) {
        val native = management + "taskStateAbi"
        reject("task-state-compiled-off", facts + "taskStateVerified", JsonPrimitive(0), "ULTRA_KERNEL_CORE_TASK_STATE_FEATURE")
        reject("task-state-missing-native-proof", native, null, "ULTRA_KERNEL_CORE_TASK_STATE_REFERENCE")
        reject("task-state-object-generation", native + listOf("objectIdentity", "sha256"),
            JsonPrimitive("0".repeat(64)), "ULTRA_KERNEL_CORE_TASK_STATE_REFERENCE")
        reject("task-state-missing-dispatch", native + listOf("internalCallbackProof", "dispatchRelocations", "msu_task_state_release_current"),
            JsonArray(emptyList()), "ULTRA_KERNEL_CORE_TASK_STATE_DISPATCH")
        reject("task-state-unqualified-native-helper", core + listOf("nativeFunctionAbi", "seccomp_filter_release", "verified"),
            JsonPrimitive(false), "ULTRA_KERNEL_CORE_NATIVE_INCOMPLETE:seccomp_filter_release")
    } else {
        reject("task-state-enabled-without-native-dispatch", facts + "taskStateVerified", JsonPrimitive(1),
            "ULTRA_KERNEL_CORE_TASK_STATE_FEATURE")
    }
    reject("missing-legacy-packet-offset", facts + "sessionLegacyPacketOffset", null, "ULTRA_KERNEL_CORE_COMPILED_FACTS")
    reject("extra-core-fact", facts + "unexpectedOffset", JsonPrimitive(0), "ULTRA_KERNEL_CORE_COMPILED_FACTS")
    val packet = original.getValue("referenceAbi").jsonObject.getValue("coreLifecycleAbi").jsonObject
        .getValue("compiledFacts").jsonObject.getValue("sessionLegacyPacketOffset").jsonPrimitive.int
    reject("wrong-legacy-packet-offset", facts + "sessionLegacyPacketOffset", JsonPrimitive(packet + 1), "ULTRA_KERNEL_CORE_COMPILED_MEMBER:session.legacy_packet")
    reject("partial-legacy-session-layout", core + listOf("compiledLayouts", "session", "members", "legacy_packet"), null, "ULTRA_KERNEL_CORE_COMPILED_FACTS")
    val profile = original.getValue("referenceAbi").jsonObject.getValue("coreLifecycleAbi").jsonObject
        .getValue("compiledLayouts").jsonObject.getValue("profile").jsonObject.getValue("signature").jsonPrimitive.content
    reject("wrong-profile-signature", core + listOf("compiledLayouts", "profile", "signature"), JsonPrimitive(profile + "x"), "ULTRA_KERNEL_CORE_LAYOUT_SIGNATURE:profile")
    val boot = listOf("support", "bootstrap")
    reject("source-anchor-version", boot + "sourceAnchorVersion", JsonPrimitive(6), "ULTRA_KERNEL_RESIDENT_SOURCE_SUPPORT_IDENTITY")
    reject("source-anchor-size", boot + "sourceAnchorBytes", JsonPrimitive(95), "ULTRA_KERNEL_RESIDENT_SOURCE_SUPPORT_IDENTITY")
    reject("partial-source-handshake", boot + "sourceRecordBytes", null, "ULTRA_KERNEL_RESIDENT_SOURCE_SUPPORT_IDENTITY")
    reject("unaligned-source-bootstrap", boot + "deploymentSourceBootEntryOffset", JsonPrimitive(1), "ULTRA_KERNEL_RESIDENT_SOURCE_SUPPORT_ENTRY")
    reject("source-bootstrap-alias", boot + "deploymentSourceBootEntryOffset", original.getValue("support").jsonObject
        .getValue("bootstrap").jsonObject.getValue("deploymentBootEntryOffset"), "ULTRA_KERNEL_RESIDENT_SOURCE_SUPPORT_ENTRY")
    val materializer = listOf("support", "materializer")
    reject("source-materializer-version", materializer + "sourceProtocolVersion", JsonPrimitive(5), "ULTRA_KERNEL_RESIDENT_SOURCE_SUPPORT_IDENTITY", true)
    reject("source-materializer-entry", materializer + "sourceEntryOffset", JsonPrimitive(0), "ULTRA_KERNEL_RESIDENT_SOURCE_SUPPORT_ENTRY", true)
    println("CURRENT_CLAIM_METADATA_PASS actualFamilies=4 unchangedRepack=1 negatives=$negatives")
}
