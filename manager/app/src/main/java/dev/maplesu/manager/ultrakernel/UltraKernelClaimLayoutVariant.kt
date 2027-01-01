package dev.maplesu.manager.ultrakernel

import kotlinx.serialization.json.*

/** Select compiled candidates by the target's own by-value layout, never a device name. */
internal object UltraKernelClaimLayoutVariant {
    private const val ID = "android-oem-work56"
    private const val SCHEMA = "maplesu-claim-work-layout-variant/1"
    private val SUPPORTED_FAMILIES = setOf("android14-6.1", "android15-6.6", "android16-6.12", "android17-6.18")
    private val REQUIRED_TYPES = linkedSetOf("work_struct", "delayed_work", "user_namespace", "srcu_struct")
    private val FIXED_WORK_SIZES = mapOf("work_struct" to 56, "delayed_work" to 144)

    data class Selection(val family: String, val manifest: JsonObject, val candidate: JsonObject?)

    private fun declaredStructBytes(type: String, signature: String): Int {
        val prefix = "s$type:"
        require(signature.startsWith(prefix) && signature.length <= 65536) {
            "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_SELECTOR"
        }
        val brace = signature.indexOf('{', prefix.length)
        require(brace > prefix.length) { "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_SELECTOR" }
        val bytes = signature.substring(prefix.length, brace).toIntOrNull()
        require(bytes != null && bytes in 1..65536) { "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_SELECTOR" }
        FIXED_WORK_SIZES[type]?.let { expected ->
            require(bytes == expected) { "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_SELECTOR" }
        }
        return bytes
    }

    private fun candidateSizes(layouts: JsonObject): Map<String, Int> {
        require(layouts.keys == REQUIRED_TYPES) { "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_SELECTOR" }
        return REQUIRED_TYPES.associateWith { name ->
            val value = layouts.getValue(name).jsonPrimitive
            require(value.isString) { "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_SELECTOR" }
            declaredStructBytes(name, value.content)
        }
    }

    fun select(manifest: JsonObject, family: String, kernel: ByteArray?, symbols: UltraKernelSymbols?): Selection {
        val descriptor = manifest["payloads"]?.jsonObject?.get(family)?.jsonObject
        val variants = descriptor?.get("layoutVariants")?.jsonArray ?: return Selection(family, manifest, null)
        if (variants.isEmpty()) return Selection(family, manifest, null)
        require(family in SUPPORTED_FAMILIES && variants.size in 1..4) { "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANTS" }
        val paths = hashSetOf<String>()
        val candidates = variants.map { element ->
            val row = element.jsonObject
            val id = row["id"]?.jsonPrimitive?.content
            val path = row["assetFamily"]?.jsonPrimitive?.content
            require(id == ID && path == "$family/variants/$id" && paths.add(path) && row["payload"] is JsonObject) {
                "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_ID"
            }
            val layouts = row.getValue("targetLayouts").jsonObject
            val expectedSizes = candidateSizes(layouts)
            val members = row.getValue("targetMembers").jsonObject
            require(members.keys == REQUIRED_TYPES && members.all { (type, fields) ->
                val maxBytes = expectedSizes.getValue(type)
                fields.jsonObject.size in 1..256 && fields.jsonObject.all { (name, value) ->
                    val field = value.jsonObject
                    val offset = field["offset"]?.jsonPrimitive?.intOrNull
                    val bytes = field["bytes"]?.jsonPrimitive?.intOrNull
                    val signature = field["signature"]?.jsonPrimitive?.content
                    name.matches(Regex("[A-Za-z_][A-Za-z_0-9]*")) && offset != null && offset >= 0 &&
                        bytes != null && bytes > 0 && offset.toLong() + bytes <= maxBytes &&
                        signature != null && signature.isNotEmpty() && signature.length <= 65536
                }
            }) { "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_MEMBERS" }
            row to expectedSizes
        }
        if (kernel == null || symbols == null) return Selection(family, manifest, null)
        val target = UltraKernelBtf.typeSignatures(kernel, symbols, REQUIRED_TYPES)
            ?: return Selection(family, manifest, null)
        val matched = candidates.filter { (row, expectedSizes) ->
            row.getValue("targetLayouts").jsonObject.all { (name, value) -> target[name] == value.jsonPrimitive.content } &&
                row.getValue("targetMembers").jsonObject.let { expected ->
                    val observed = UltraKernelBtf.selectedStructures(kernel, symbols,
                        expected.mapValues { it.value.jsonObject.keys })
                    observed != null && expected.all { (type, members) ->
                        val layout = observed.getValue(type)
                        layout.bytes == expectedSizes.getValue(type) && members.jsonObject.all { (name, value) ->
                            val field = layout.members.getValue(name)
                            val fact = value.jsonObject
                            field.offset == fact.getValue("offset").jsonPrimitive.int &&
                                field.bytes == fact.getValue("bytes").jsonPrimitive.int &&
                                field.signature == fact.getValue("signature").jsonPrimitive.content
                        }
                    }
                }
        }.map { it.first }
        require(matched.size <= 1) { "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_AMBIGUOUS" }
        val candidate = matched.singleOrNull() ?: return Selection(family, manifest, null)
        val path = candidate.getValue("assetFamily").jsonPrimitive.content
        return Selection(path, JsonObject(manifest.toMutableMap().apply {
            put("payloads", JsonObject(manifest.getValue("payloads").jsonObject +
                (path to candidate.getValue("payload"))))
        }), candidate)
    }

    fun verify(candidate: JsonObject?, abi: JsonObject, elf: ByteArray) {
        val record = abi["layoutVariant"]?.jsonObject
        if (candidate == null) {
            require(record == null) { "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_UNSELECTED" }
            return
        }
        val layouts = candidate.getValue("targetLayouts").jsonObject
        val expectedSizes = candidateSizes(layouts)
        val expectedFamily = candidate.getValue("assetFamily").jsonPrimitive.content.substringBefore("/variants/")
        require(expectedFamily in SUPPORTED_FAMILIES &&
            record != null && record["schema"]?.jsonPrimitive?.content == SCHEMA &&
            record["id"] == candidate["id"] && record["kernelFamily"]?.jsonPrimitive?.content == expectedFamily &&
            record["claimSha256"]?.jsonPrimitive?.content == UltraKernelSpec.sha256(elf) &&
            record["interpretation"]?.jsonPrimitive?.content == "compiled-candidate-expected-layout-not-reference-kernel" &&
            record["targetLayouts"] == layouts && record["targetMembers"] == candidate["targetMembers"] &&
            record["targetQualified"]?.jsonPrimitive?.booleanOrNull == false &&
            record["deviceQualified"]?.jsonPrimitive?.booleanOrNull == false &&
            record["baselineBtfSha256"] == abi.getValue("source").jsonObject["btfSha256"]) {
            "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_REFERENCE"
        }
        val overlay = record.getValue("overlay").jsonObject
        fun identity(row: JsonObject): Boolean = row["bytes"]?.jsonPrimitive?.longOrNull?.let { it > 0 } == true &&
            row["sha256"]?.jsonPrimitive?.content?.matches(Regex("[0-9a-f]{64}")) == true
        require(overlay["schema"]?.jsonPrimitive?.content == SCHEMA && overlay["id"] == candidate["id"] &&
            overlay["kernelFamily"] == record["kernelFamily"] &&
            overlay["operation"]?.jsonPrimitive?.content == "append-u64-android_oem_data1-to-work_struct" &&
            listOf("before", "after", "generator").all { identity(overlay.getValue(it).jsonObject) } &&
            overlay.getValue("before").jsonObject["sha256"] != overlay.getValue("after").jsonObject["sha256"]) {
            "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_COMPILER"
        }
        val consumers = record.getValue("consumerObjects").jsonObject
        require(consumers.keys == setOf("manager_management", "manager_uid_snapshot", "manager_resident_host",
            "manager_su_runtime_factory", "su_nonroot_mount_source", "su_observed_install_source") &&
            consumers.values.all { element -> element.jsonObject["workSignature"] == layouts["work_struct"] }) {
            "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_CONSUMERS"
        }
        val data = abi.getValue("dataAbi").jsonObject
        val declarations = abi.getValue("declarationAbi").jsonObject
        for ((variable, type) in mapOf("init_user_ns" to "user_namespace", "tracepoint_srcu" to "srcu_struct")) {
            val declaration = declarations.getValue(variable).jsonObject
            require(data[variable] == layouts[type] &&
                declaration["method"]?.jsonPrimitive?.content == "compiled-work-layout-candidate-typed-address" &&
                declaration["signature"] == data[variable] &&
                declaration["expectedCandidateObjectBytes"]?.jsonPrimitive?.intOrNull == expectedSizes.getValue(type)) {
                "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_DATA:$variable"
            }
        }
    }
}
