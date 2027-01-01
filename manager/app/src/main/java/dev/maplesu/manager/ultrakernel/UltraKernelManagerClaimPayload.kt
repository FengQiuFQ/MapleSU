package dev.maplesu.manager.ultrakernel

import kotlinx.serialization.json.*

/** Build-owned, position-independent recovery code packaged with the manager. */
internal data class UltraKernelManagerClaimPayload(
    val bootstrap: ByteArray,
    val materializer: ByteArray,
    val elf: ByteArray,
    val referenceAbi: ReferenceAbi? = null,
    val permissions: ByteArray? = null,
    val bootEntryOffset: Int? = null,
    val deploymentBootEntryOffset: Int? = null,
    val runtimeLayout: RuntimeLayoutFacts? = null,
    val runtimeProfiles: RuntimeProfilesFacts? = null,
    val sessionAbi: SessionAbiFacts? = null,
    val bootEventsAbi: BootEventsAbiFacts? = null,
    val ksuCompatAbi: KsuCompatAbiFacts? = null,
    val sourceSupport: SourceSupport? = null,
    val retireWorkOffset: Int? = null,
    val retirementCallbackOffset: Int? = null,
) {
    data class SourceSupport(
        val deploymentSourceBootEntryOffset: Int,
        val materializerSourceEntryOffset: Int,
        val anchorVersion: Int,
        val anchorBytes: Int,
        val bindingBytes: Int,
        val configBytes: Int,
        val recordBytes: Int,
        val protocolVersion: Int,
        val headerBytes: Int,
        val sourceBytesOffset: Int,
        val chunkBytes: Int,
    )

    data class RuntimeLayoutField(
        val type: String,
        val member: String,
        val signature: String?,
        val alignment: Int,
        val key: String = "$type.$member",
    ) {
        fun targetKeys(): List<String> {
            val mountNamespace = key == "vfsmount.mnt_user_ns" && type == "vfsmount" &&
                member in setOf("mnt_user_ns", "mnt_userns")
            val mmapLock = key == "mm_struct.mmap_lock" && type == "mm_struct" &&
                member in setOf("mmap_lock", "mmap_sem")
            require(key == "$type.$member" || mountNamespace || mmapLock) { "ULTRA_KERNEL_RUNTIME_LAYOUT_MEMBER:$key" }
            return when {
                mountNamespace -> listOf("vfsmount.mnt_user_ns", "vfsmount.mnt_userns")
                mmapLock -> listOf("mm_struct.mmap_lock", "mm_struct.mmap_sem")
                else -> listOf("$type.$member")
            }
        }
    }

    data class RuntimeLayoutFacts(
        val offset: Int,
        val bytes: Int,
        val compiledSha256: String,
        val words: List<Int>,
        val fields: List<RuntimeLayoutField>,
    )

    data class RuntimeProfileFilename(
        val offset: Int,
        val bytes: Int,
        val ownerBytes: Int,
        val signature: String,
        val alignment: Int,
    )

    data class RuntimeProfilesFacts(
        val offset: Int,
        val bytes: Int,
        val compiledSha256: String,
        val words: List<Int>,
        val names: List<String>,
        val filename: RuntimeProfileFilename,
        val targetFacts: List<Int>,
        val execAbi: String,
        val userArgPtrBytes: Int,
        val flagsRegister: Int,
        val registersSignature: String,
    )

    data class SessionCallback(
        val symbol: String,
        val member: String,
        val signature: String,
        val offset: Int,
        val kcfiPrefix: Int?,
        val objectKcfiType: Int?,
    )

    data class SessionGid(val offset: Int, val elementBytes: Int, val alignment: Int, val signature: String)

    data class SessionAbiFacts(
        val offset: Int,
        val bytes: Int,
        val compiledSha256: String,
        val words: List<Int>,
        val groupInfo: UltraKernelResidentAbi.CompiledLayout,
        val groupAlignment: Int,
        val gid: SessionGid,
        val fileOperations: UltraKernelResidentAbi.CompiledLayout,
        val fileOperationsAlignment: Int,
        val callbacks: Map<String, SessionCallback>,
        val cfiMode: String,
        val normalizeIntegers: Boolean,
    )

    data class BootEventsAbiFacts(
        val offset: Int,
        val bytes: Int,
        val compiledSha256: String,
        val words: List<Int>,
        val layouts: Map<String, UltraKernelResidentAbi.CompiledLayout>,
        val callbacks: Map<String, SessionCallback>,
        val cfiMode: String,
        val normalizeIntegers: Boolean,
    )

    data class KsuCompatAbiFacts(
        val offset: Int,
        val bytes: Int,
        val compiledSha256: String,
        val words: List<Int>,
        val layouts: Map<String, UltraKernelResidentAbi.CompiledLayout>,
        val callbacks: Map<String, SessionCallback>,
        val cfiMode: String,
        val normalizeIntegers: Boolean,
    )

    data class ReferenceAbi(
        val functions: Map<String, String>,
        val callbacks: Map<String, String>,
        val bootstrapFunctions: Map<String, String>,
        val dataImports: Set<String>,
        val cfi: CallbackCfi,
        val dataSignatures: Map<String, String> = emptyMap(),
        val management: UltraKernelResidentAbi.ManagementFacts? = null,
        val managementLayoutSha256: String? = null,
        val descriptor: DescriptorAbi? = null,
        val credentialDomainSha256: String? = null,
        val taskProfile: TaskProfileFacts? = null,
        val assemblyFunctions: Map<String, String> = emptyMap(),
        val coreTaskCleanupQualified: Boolean = false,
        val selectedPhysicalLayouts: List<JsonObject> = emptyList(),
        val opaqueData: Map<String, JsonObject> = emptyMap(),
    )

    data class TaskProfileFacts(
        val words: List<Int>,
        val layoutSha256: String,
        val verified: Boolean,
        val missing: Set<String>,
        val imports: Map<String, String>,
        val entries: Map<String, CallbackPrefix>,
        val cfiMode: String,
        val targetSha256: String?,
        val configSha256: String?,
        val config: Map<String, String>,
        val dispatcherAbi: Map<String, String>,
        val callbackEntries: Map<String, CallbackPrefix>,
        val implementation: UltraKernelTaskProfileTarget.Implementation? = null,
    ) {
        fun supports(flags: Long) = verified && flags and 1L.inv() == 0L
    }

    data class DescriptorAbi(
        val hostSymbolOffset: Int,
        val hostBytes: Int,
        val baseOffset: Int,
        val extendedOffset: Int,
        val descriptorBytes: Int,
        val sectionName: String,
        val sectionOffset: Int,
        val sectionBytes: Int,
        val sectionFlags: Long,
        val uidOffset: Int? = null,
        val procattrOffset: Int? = null,
        val taskOffset: Int? = null,
    )

    data class CallbackCfi(
        val mode: String,
        val normalizeIntegers: Boolean,
        val prefixes: Map<String, CallbackPrefix>,
    )

    data class CallbackPrefix(val entry: Int, val typeid: Int)
    data class SourceQualification(val claimSha256: String, val configSha256: String)
    data class RetainedFunction(val section: String, val entry: Int, val bytes: Int, val typeid: Int?)

    companion object {
        private const val DIRECTORY = "ultra-manager-claim"

        internal fun coreTaskCleanupQualified(reference: JsonObject): Boolean {
            val core = reference["coreLifecycleAbi"]?.jsonObject ?: return false
            val su = reference["suProviderAbi"]?.jsonObject ?: return false
            return core["kernelMetadataComplete"]?.jsonPrimitive?.booleanOrNull == true &&
                core["taskState"]?.jsonObject?.isNotEmpty() == true &&
                su["callbackOrigins"]?.jsonObject?.containsKey("su.task.validate") == true &&
                (core["config"]?.jsonObject?.get("CONFIG_SECCOMP_FILTER")?.jsonPrimitive?.content != "y" ||
                    core["nativeFunctionAbi"]?.jsonObject?.get("seccomp_filter_release")?.jsonObject
                        ?.get("verified")?.jsonPrimitive?.booleanOrNull == true)
        }

        internal fun assemblyDeclarations(reference: JsonObject): Map<String, String> {
            val declarations = reference["declarationAbi"]?.jsonObject ?: return emptyMap()
            return declarations.filterKeys { it in UltraKernelResidentAbi.assemblyFunctionSignatures }
                .mapValues { (name, value) ->
                    val item = value.jsonObject
                    val expected = UltraKernelResidentAbi.assemblyFunctionSignatures.getValue(name)
                    require(
                        item["kind"]?.jsonPrimitive?.content == "FUNC" &&
                            item["signature"]?.jsonPrimitive?.content == expected &&
                            reference.getValue("functionAbi").jsonObject[name]?.jsonPrimitive?.content == expected
                    ) { "ULTRA_KERNEL_RESIDENT_ASM_REFERENCE:$name" }
                    expected
                }
        }

        internal val taskProfileFunctions = mapOf(
            "msu_task_profile_flags_supported" to "fi4:16777248(i8:64;)",
            "msu_task_profile_check_current" to "fi4:16777248(*fi4:16777248(*v;);*v;)",
            "msu_task_profile_apply_current" to "fi4:16777248(i8:64;*fi4:16777248(*v;);*v;*smsu_task_profile_receipt;)",
        )

        internal val taskProfileLayoutNames = (
            "SCHEMA KERNEL_VERSION BUILD_VERIFIED NATIVE_ENABLED GENERIC_ENTRY " +
                "THREAD_INFO_IN_TASK TASK_SIZE TASK_ALIGN TASK_THREAD_INFO_OFFSET TASK_THREAD_INFO_BYTES " +
                "TASK_SIGNAL_OFFSET TASK_SIGNAL_BYTES THREAD_INFO_SIZE THREAD_INFO_ALIGN FLAGS_OFFSET FLAGS_BYTES " +
                "ROOT_BIT WORK_OFFSET WORK_BYTES WORK_BIT SIGNAL_SIZE SIGNAL_ALIGN THREAD_HEAD_OFFSET " +
                "THREAD_HEAD_BYTES THREAD_NODE_OFFSET THREAD_NODE_BYTES"
            ).split(' ').map { "MSU_TASK_PROFILE_$it" }

        internal fun parseTaskProfile(
            report: JsonObject,
            payload: JsonObject,
            reference: JsonObject,
            elf: ByteArray,
            mode: String,
            normalize: Boolean,
        ): TaskProfileFacts {
            require(
                report["schema"]?.jsonPrimitive?.content == "maplesu-task-profile-abi/1" &&
                    report["claimSha256"]?.jsonPrimitive?.content == UltraKernelSpec.sha256(elf)
            ) { "ULTRA_KERNEL_TASK_PROFILE_SCHEMA" }
            val words = report.getValue("layoutValues").jsonArray.map {
                val word = it.jsonPrimitive.long
                require(word in Int.MIN_VALUE.toLong()..0xffffffffL) { "ULTRA_KERNEL_TASK_PROFILE_WORD" }
                word.toInt()
            }
            require(
                report["layoutWords"]?.jsonPrimitive?.intOrNull == 26 && words.size == 26 && words[0] == 1 &&
                    report.getValue("layoutNames").jsonArray.map { it.jsonPrimitive.content } == taskProfileLayoutNames &&
                    report["symbol"]?.jsonPrimitive?.content == "msu_task_profile_compiled_layout" &&
                    report["section"]?.jsonPrimitive?.content == ".msu.task_profile.layout" &&
                    (2..5).all { words[it] in 0..1 } && words[16] == 63 && words[19] in 0..62
            ) { "ULTRA_KERNEL_TASK_PROFILE_LAYOUT" }
            val bytes = java.nio.ByteBuffer.allocate(104).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                .apply { words.forEach { putInt(it) } }.array()
            val digest = UltraKernelSpec.sha256(bytes)
            val exported = payload.getValue("compiledLayouts").jsonObject.getValue("msu_task_profile_compiled_layout").jsonObject
            require(
                report["compiledLayoutSha256"]?.jsonPrimitive?.content == digest &&
                    exported["bytes"]?.jsonPrimitive?.intOrNull == 104 && report["exportOffset"] == exported["offset"]
            ) { "ULTRA_KERNEL_TASK_PROFILE_LAYOUT_IDENTITY" }
            val config = report.getValue("config").jsonObject
            val verified = words[2] == 1
            val implementationReport = report["implementation"]?.jsonObject
            val apis = report.getValue("apis").jsonObject
            require(apis.keys == taskProfileFunctions.keys) { "ULTRA_KERNEL_TASK_PROFILE_APIS" }
            val entries = apis.mapValues { (name, value) ->
                val api = value.jsonObject
                require(api["signature"]?.jsonPrimitive?.content == taskProfileFunctions.getValue(name)) {
                    "ULTRA_KERNEL_TASK_PROFILE_API_TYPE:$name"
                }
                val typeid = if (mode == "kcfi") api.getValue("typeid").jsonPrimitive.long.also {
                    require(it in 0..0xffffffffL) { "ULTRA_KERNEL_TASK_PROFILE_TYPEID:$name" }
                }.toInt() else 0
                CallbackPrefix(api.getValue("entryOffset").jsonPrimitive.int, typeid)
            }
            val imports = report.getValue("nativeImports").jsonObject.mapValues { it.value.jsonPrimitive.content }
            require(imports.all { (name, signature) ->
                reference.getValue("functionAbi").jsonObject[name]?.jsonPrimitive?.content == signature
            }) { "ULTRA_KERNEL_TASK_PROFILE_IMPORTS" }
            val proofs = report.getValue("qualification").jsonObject
            val required = if (implementationReport?.get("targetProofSchema")?.jsonPrimitive?.content ==
                UltraKernelTaskProfileTarget.PROOF_SCHEMA
            ) UltraKernelTaskProfileTarget.proofBits.keys
            else setOf("slot63", "rcu", "bitops", "cfi", "syscallTracepoint", "cloneExec")
            val target = report["targetSha256"]?.jsonPrimitive?.content
            val missing = required.filter { key ->
                proofs[key]?.jsonObject?.get("verified")?.jsonPrimitive?.booleanOrNull != true
            }.toSet()
            val dispatcherAbi = linkedMapOf<String, String>()
            val callbackEntries = linkedMapOf<String, CallbackPrefix>()
            if (verified) {
                val trace = proofs.getValue("syscallTracepoint").jsonObject
                val dispatcher = trace.getValue("dispatcher").jsonPrimitive.content
                val signature = trace.getValue("dispatcherSignature").jsonPrimitive.content
                dispatcherAbi[dispatcher] = signature
                val validators = proofs.getValue("cfi").jsonObject.getValue("validators").jsonObject
                for ((name, value) in validators + (trace.getValue("callback").jsonPrimitive.content to trace.getValue("callbackEntry"))) {
                    val callback = value.jsonObject
                    val typeid = if (mode == "kcfi") callback.getValue("typeid").jsonPrimitive.long.toInt() else 0
                    callbackEntries[name] = CallbackPrefix(callback.getValue("entryOffset").jsonPrimitive.int, typeid)
                }
            }
            val implementation = implementationReport?.let {
                UltraKernelTaskProfileTarget.parseImplementation(it, report, elf, mode, normalize)
            }
            return TaskProfileFacts(
                words,
                digest,
                verified,
                missing,
                imports,
                entries,
                mode,
                target,
                report["configIdentity"]?.jsonObject?.get("sha256")?.jsonPrimitive?.content,
                config.mapValues { it.value.jsonPrimitive.content },
                dispatcherAbi,
                callbackEntries,
                implementation,
            )
        }

        private val families = mapOf(
            "5.10" to "android12-5.10",
            "5.15" to "android13-5.15",
            "6.1" to "android14-6.1",
            "6.6" to "android15-6.6",
            "6.12" to "android16-6.12",
            "6.18" to "android17-6.18",
        )

        private fun decodeSourceQualification(reference: JsonObject, elf: ByteArray): SourceQualification? {
            val core = reference["coreLifecycleAbi"]?.jsonObject ?: return null
            val proof = core["sourceQualification"]?.jsonObject ?: return null
            val configSha = proof["configIdentity"]?.jsonObject?.get("sha256")?.jsonPrimitive?.content ?: return null
            return SourceQualification(UltraKernelSpec.sha256(elf), configSha)
        }

        private fun runtimeWord(value: JsonElement): Int {
            val number = value.jsonPrimitive.long
            require(number in -1L..0xffffffffL) { "ULTRA_KERNEL_RUNTIME_LAYOUT_WORD" }
            return number.toInt()
        }

        private fun parseRuntimeLayout(report: JsonObject, payload: JsonObject, elf: ByteArray): RuntimeLayoutFacts {
            val digest = UltraKernelSpec.sha256(elf)
            require(
                report["symbol"]?.jsonPrimitive?.content == "msu_runtime_layout" &&
                    report["section"]?.jsonPrimitive?.content == ".msu.runtime.layout" &&
                    report["claimSha256"]?.jsonPrimitive?.content == digest &&
                    payload["sha256"]?.jsonPrimitive?.content == digest
            ) { "ULTRA_KERNEL_RUNTIME_LAYOUT_MANIFEST" }
            val offset = report.getValue("offset").jsonPrimitive.int
            val bytes = report.getValue("bytes").jsonPrimitive.int
            val compiledSha256 = report.getValue("compiledSha256").jsonPrimitive.content
            val words = report.getValue("values").jsonArray.map(::runtimeWord)
            val fields = report.getValue("fields").jsonArray.mapIndexed { index, value ->
                val item = value.jsonObject
                val type = item.getValue("type").jsonPrimitive.content
                val member = item.getValue("member").jsonPrimitive.content
                val key = item.getValue("key").jsonPrimitive.content
                val at = 6 + index * 3
                require(
                    type.matches(Regex("[A-Za-z_][A-Za-z0-9_]*")) &&
                        member.matches(Regex("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*")) &&
                        item["slot"]?.jsonPrimitive?.intOrNull == index &&
                        key.substringBefore('.') == type &&
                        at + 2 < words.size &&
                        runtimeWord(item.getValue("compiledOffset")) == words[at] &&
                        runtimeWord(item.getValue("compiledBytes")) == words[at + 1] &&
                        runtimeWord(item.getValue("compiledOwnerBytes")) == words[at + 2]
                ) { "ULTRA_KERNEL_RUNTIME_LAYOUT_SLOT:$index" }
                val signature = item["signature"]?.takeUnless { it is JsonNull }?.jsonPrimitive?.content
                val alignment = item.getValue("alignment").jsonPrimitive.int
                RuntimeLayoutField(type, member, signature, alignment, key).also { it.targetKeys() }
            }
            require(
                offset >= 0 && offset % 4 == 0 && bytes in 24..65536 && bytes % 4 == 0 &&
                    fields.size in 1..1024 && words.size == 6 + fields.size * 3 && words.size * 4 == bytes &&
                    words.take(6) == listOf(0x4d53554c, 1, bytes, fields.size, 0, 0) &&
                    compiledSha256.matches(Regex("[0-9a-f]{64}"))
            ) { "ULTRA_KERNEL_RUNTIME_LAYOUT_HEADER" }
            return RuntimeLayoutFacts(offset, bytes, compiledSha256, words, fields)
        }

        private fun parseRuntimeProfiles(report: JsonObject, payload: JsonObject, elf: ByteArray): RuntimeProfilesFacts {
            val elfDigest = UltraKernelSpec.sha256(elf)
            require(
                report["symbol"]?.jsonPrimitive?.content == "msu_su_runtime_profiles" &&
                    report["section"]?.jsonPrimitive?.content == ".msu.su-runtime.profiles" &&
                    report["claimSha256"]?.jsonPrimitive?.content == elfDigest &&
                    payload["sha256"]?.jsonPrimitive?.content == elfDigest
            ) { "ULTRA_KERNEL_SU_RUNTIME_PROFILES_MANIFEST" }
            val offset = report.getValue("offset").jsonPrimitive.int
            val bytes = report.getValue("bytes").jsonPrimitive.int
            val digest = report.getValue("compiledSha256").jsonPrimitive.content
            val words = report.getValue("values").jsonArray.map(::runtimeWord)
            val names = report.getValue("names").jsonArray.map { it.jsonPrimitive.content }
            val filename = report.getValue("filename").jsonObject.let {
                RuntimeProfileFilename(
                    it.getValue("offset").jsonPrimitive.int,
                    it.getValue("bytes").jsonPrimitive.int,
                    it.getValue("ownerBytes").jsonPrimitive.int,
                    it.getValue("signature").jsonPrimitive.content,
                    it.getValue("alignment").jsonPrimitive.int,
                )
            }
            val targetFacts = report.getValue("targetFacts").jsonArray.map(::runtimeWord)
            val execAbi = report.getValue("execAbi").jsonPrimitive.content
            val execLayout = report.getValue("execLayout").jsonObject
            val userArgPtrBytes = execLayout.getValue("userArgPtrBytes").jsonPrimitive.int
            val flagsRegister = execLayout.getValue("flagsRegister").jsonPrimitive.int
            val registersSignature = report.getValue("registersSignature").jsonPrimitive.content
            require(offset >= 0 && offset % 4 == 0 && bytes == 372 && words.size * 4 == bytes) {
                "ULTRA_KERNEL_SU_RUNTIME_PROFILES_HEADER"
            }
            return RuntimeProfilesFacts(
                offset,
                bytes,
                digest,
                words,
                names,
                filename,
                targetFacts,
                execAbi,
                userArgPtrBytes,
                flagsRegister,
                registersSignature,
            )
        }

        internal fun decodeSessionAbi(report: JsonObject): SessionAbiFacts {
            require(
                report["schemaVersion"]?.jsonPrimitive?.intOrNull == 1 &&
                    report["sectionFlags"]?.jsonPrimitive?.longOrNull == 2L &&
                    report["symbol"]?.jsonPrimitive?.content == "msu_su_session_abi_words" &&
                    report["section"]?.jsonPrimitive?.content == ".msu.session.abi"
            ) { "ULTRA_KERNEL_SESSION_ABI_MANIFEST" }
            val offset = report.getValue("offset").jsonPrimitive.int
            val bytes = report.getValue("bytes").jsonPrimitive.int
            val digest = report.getValue("compiledSha256").jsonPrimitive.content
            val words = report.getValue("values").jsonArray.map(::runtimeWord)
            require(
                offset >= 0 && offset % 4 == 0 && bytes == 96 && words.size == 24 &&
                    words.take(3) == listOf(0x4d535553, 1, bytes) && digest.matches(Regex("[0-9a-f]{64}"))
            ) { "ULTRA_KERNEL_SESSION_ABI_HEADER" }
            fun layout(name: String, type: String, expected: Set<String>): Pair<UltraKernelResidentAbi.CompiledLayout, Int> {
                val value = report.getValue(name).jsonObject
                val size = value.getValue("bytes").jsonPrimitive.int
                val alignment = value.getValue("alignment").jsonPrimitive.int
                val signature = value.getValue("signature").jsonPrimitive.content
                val fields = value.getValue("members").jsonObject.mapValues { (_, item) ->
                    item.jsonObject.let { member ->
                        UltraKernelResidentAbi.CompiledMember(
                            member.getValue("offset").jsonPrimitive.int,
                            member.getValue("bytes").jsonPrimitive.int,
                            member.getValue("signature").jsonPrimitive.content,
                        )
                    }
                }
                require(size > 0 && signature.startsWith("s$type:$size{") && fields.keys == expected) {
                    "ULTRA_KERNEL_SESSION_ABI_COMPILED_TYPE:$type"
                }
                return UltraKernelResidentAbi.CompiledLayout(size, signature, fields) to alignment
            }
            val group = layout("groupInfo", "group_info", setOf("usage", "ngroups"))
            val gid = report.getValue("groupInfo").jsonObject.getValue("gid").jsonObject.let {
                SessionGid(
                    it.getValue("offset").jsonPrimitive.int,
                    it.getValue("elementBytes").jsonPrimitive.int,
                    it.getValue("alignment").jsonPrimitive.int,
                    it.getValue("signature").jsonPrimitive.content,
                )
            }
            val members = linkedMapOf("owner" to 14, "unlocked_ioctl" to 16, "flush" to 20, "release" to 22)
            if (words[18] != -1) members["compat_ioctl"] = 18
            val operations = layout("fileOperations", "file_operations", members.keys)
            val policy = report.getValue("cfiPolicy").jsonObject
            val mode = policy.getValue("mode").jsonPrimitive.content
            val normalized = policy.getValue("normalizeIntegers").jsonPrimitive.boolean
            fun typeid(value: JsonElement?): Int? =
                value?.takeUnless { it is JsonNull }?.jsonPrimitive?.long?.toInt()
            val callbacks = report.getValue("callbacks").jsonObject.mapValues { (_, element) ->
                val item = element.jsonObject
                SessionCallback(
                    item.getValue("symbol").jsonPrimitive.content,
                    item.getValue("member").jsonPrimitive.content,
                    item.getValue("signature").jsonPrimitive.content,
                    item.getValue("offset").jsonPrimitive.int,
                    typeid(item["kcfiPrefix"]),
                    typeid(item["objectKcfiType"]),
                )
            }
            return SessionAbiFacts(
                offset,
                bytes,
                digest,
                words,
                group.first,
                group.second,
                gid,
                operations.first,
                operations.second,
                callbacks,
                mode,
                normalized,
            )
        }

        internal fun decodeBootEventsAbi(report: JsonObject): BootEventsAbiFacts {
            val schema = report["schemaVersion"]?.jsonPrimitive?.intOrNull
            require(
                report["symbol"]?.jsonPrimitive?.content == "msu_boot_events_abi_words" &&
                    report["section"]?.jsonPrimitive?.content == ".msu.boot_events.abi" &&
                    schema in setOf(1, 2)
            ) { "ULTRA_KERNEL_BOOT_EVENTS_ABI_MANIFEST" }
            val offset = report.getValue("offset").jsonPrimitive.int
            val bytes = report.getValue("bytes").jsonPrimitive.int
            val digest = report.getValue("compiledSha256").jsonPrimitive.content
            val words = report.getValue("values").jsonArray.map(::runtimeWord)
            val layouts = report.getValue("layouts").jsonObject.mapValues { (_, element) ->
                val item = element.jsonObject
                val size = item.getValue("bytes").jsonPrimitive.int
                val signature = item.getValue("signature").jsonPrimitive.content
                val members = item.getValue("members").jsonObject.mapValues { (_, field) ->
                    field.jsonObject.let {
                        UltraKernelResidentAbi.CompiledMember(
                            it.getValue("offset").jsonPrimitive.int,
                            it.getValue("bytes").jsonPrimitive.int,
                            it.getValue("signature").jsonPrimitive.content,
                        )
                    }
                }
                UltraKernelResidentAbi.CompiledLayout(size, signature, members)
            }
            val policy = report.getValue("cfiPolicy").jsonObject
            val mode = policy.getValue("mode").jsonPrimitive.content
            val normalized = policy.getValue("normalizeIntegers").jsonPrimitive.boolean
            fun typeid(value: JsonElement?): Int? =
                value?.takeUnless { it is JsonNull }?.jsonPrimitive?.long?.toInt()
            val callbacks = report.getValue("callbacks").jsonObject.mapValues { (_, element) ->
                val item = element.jsonObject
                SessionCallback(
                    item.getValue("symbol").jsonPrimitive.content,
                    item.getValue("member").jsonPrimitive.content,
                    item.getValue("signature").jsonPrimitive.content,
                    item.getValue("offset").jsonPrimitive.int,
                    typeid(item["kcfiPrefix"]),
                    typeid(item["objectKcfiType"]),
                )
            }
            return BootEventsAbiFacts(offset, bytes, digest, words, layouts, callbacks, mode, normalized)
        }

        internal fun decodeKsuCompatAbi(report: JsonObject): KsuCompatAbiFacts {
            require(
                report["symbol"]?.jsonPrimitive?.content == "msu_ksu_compat_layout" &&
                    report["section"]?.jsonPrimitive?.content == ".msu.ksu-compat.layout" &&
                    report["schemaVersion"]?.jsonPrimitive?.intOrNull in setOf(1, 2)
            ) { "ULTRA_KERNEL_KSU_COMPAT_ABI_MANIFEST" }
            val offset = report.getValue("offset").jsonPrimitive.int
            val bytes = report.getValue("bytes").jsonPrimitive.int
            val digest = report.getValue("compiledSha256").jsonPrimitive.content
            val words = report.getValue("values").jsonArray.map(::runtimeWord)
            val layouts = report.getValue("layouts").jsonObject.mapValues { (_, element) ->
                val item = element.jsonObject
                val size = item.getValue("bytes").jsonPrimitive.int
                val signature = item.getValue("signature").jsonPrimitive.content
                val members = item.getValue("members").jsonObject.mapValues { (_, field) ->
                    field.jsonObject.let {
                        UltraKernelResidentAbi.CompiledMember(
                            it.getValue("offset").jsonPrimitive.int,
                            it.getValue("bytes").jsonPrimitive.int,
                            it.getValue("signature").jsonPrimitive.content,
                        )
                    }
                }
                UltraKernelResidentAbi.CompiledLayout(size, signature, members)
            }
            val policy = report.getValue("cfiPolicy").jsonObject
            val mode = policy.getValue("mode").jsonPrimitive.content
            val normalized = policy.getValue("normalizeIntegers").jsonPrimitive.boolean
            fun typeid(value: JsonElement?): Int? =
                value?.takeUnless { it is JsonNull }?.jsonPrimitive?.long?.toInt()
            val callbacks = report.getValue("callbacks").jsonObject.mapValues { (_, element) ->
                val item = element.jsonObject
                SessionCallback(
                    item.getValue("symbol").jsonPrimitive.content,
                    item.getValue("member").jsonPrimitive.content,
                    item.getValue("signature").jsonPrimitive.content,
                    item.getValue("offset").jsonPrimitive.int,
                    typeid(item["kcfiPrefix"]),
                    typeid(item["objectKcfiType"]),
                )
            }
            return KsuCompatAbiFacts(offset, bytes, digest, words, layouts, callbacks, mode, normalized)
        }

        private fun runtimeManifest(
            manifest: JsonObject,
            family: String,
            elf: ByteArray,
            read: (String, Int) -> ByteArray,
        ): JsonObject {
            val version = manifest["schemaVersion"]?.jsonPrimitive
            require(version == null || !version.isString && version.intOrNull in setOf(1, 2)) {
                "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_SCHEMA"
            }
            val descriptor = manifest["payloads"]?.jsonObject?.get(family)?.jsonObject
            if (version?.intOrNull != 2) {
                require(descriptor?.get("metadataEncoding") == null) { "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_SCHEMA" }
                return manifest
            }
            val encoding = (descriptor?.get("metadataEncoding") as? JsonPrimitive)?.takeIf { it.isString }?.content
            require(descriptor != null && encoding in setOf("gzip-chunks-v1", "xz-chunks-v1")) {
                "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_ENCODING"
            }
            val codec = if (encoding == "xz-chunks-v1") "xz" else "gzip"
            fun bytes(value: JsonElement?, maximum: Int): Int {
                val number = value as? JsonPrimitive
                val count = number?.longOrNull
                require(number != null && !number.isString && count != null && count in 1..maximum.toLong()) {
                    "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_SIZE"
                }
                return count.toInt()
            }
            fun digest(value: JsonElement?): String {
                val hash = value as? JsonPrimitive
                require(hash != null && hash.isString && hash.content.matches(Regex("[0-9a-f]{64}"))) {
                    "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_HASH"
                }
                return hash.content
            }
            val decodedBytes = bytes(descriptor["decodedBytes"], 32 * 1048576)
            val decodedHash = digest(descriptor["decodedSha256"])
            val compressedBytes = bytes(descriptor["${codec}Bytes"], 4 * 1048576)
            val compressedHash = digest(descriptor["${codec}Sha256"])
            val payloadBytes = bytes(descriptor["bytes"], 1048576)
            val payloadHash = digest(descriptor["sha256"])
            require(elf.size == payloadBytes && UltraKernelSpec.sha256(elf) == payloadHash) {
                "ULTRA_KERNEL_RESIDENT_REFERENCE_IDENTITY"
            }
            val chunks = descriptor["chunks"] as? JsonArray
            require(chunks != null && chunks.size in 1..8) { "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_CHUNKS" }
            val paths = linkedSetOf<String>()
            val compressed = java.io.ByteArrayOutputStream(compressedBytes)
            for (element in chunks) {
                val chunk = element.jsonObject
                val path = (chunk["path"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                require(
                    path != null && path.length <= 256 && path.startsWith("$family/") &&
                        path.matches(Regex("[A-Za-z0-9._/-]+")) &&
                        path.split('/').all { it.isNotEmpty() && it != "." && it != ".." } && paths.add(path)
                ) { "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_PATH" }
                val size = bytes(chunk["bytes"], 512 * 1024)
                val hash = digest(chunk["sha256"])
                val content = read(path, 1048576)
                require(content.size == size && UltraKernelSpec.sha256(content) == hash) {
                    "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_CHUNK_IDENTITY"
                }
                compressed.write(content)
            }
            val encoded = compressed.toByteArray()
            require(encoded.size == compressedBytes && UltraKernelSpec.sha256(encoded) == compressedHash) {
                "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_${codec.uppercase()}_IDENTITY"
            }
            val output = java.io.ByteArrayOutputStream(minOf(decodedBytes, 65536))
            try {
                val stream = java.io.ByteArrayInputStream(encoded)
                val decoder = if (codec == "xz") org.tukaani.xz.XZInputStream(stream, 32 * 1024)
                else java.util.zip.GZIPInputStream(stream)
                decoder.use { input ->
                    val buffer = ByteArray(16384)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        require(count <= decodedBytes - output.size()) { "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_DECODED_SIZE" }
                        output.write(buffer, 0, count)
                    }
                }
            } catch (error: java.io.IOException) {
                throw IllegalStateException("ULTRA_KERNEL_MANAGER_CLAIM_METADATA_${codec.uppercase()}", error)
            }
            val decoded = output.toByteArray()
            require(decoded.size == decodedBytes && UltraKernelSpec.sha256(decoded) == decodedHash) {
                "ULTRA_KERNEL_MANAGER_CLAIM_METADATA_DECODED_IDENTITY"
            }
            val payload = Json.parseToJsonElement(decoded.decodeToString(throwOnInvalidSequence = true)).jsonObject
            require(
                bytes(payload["bytes"], 1048576) == payloadBytes && digest(payload["sha256"]) == payloadHash &&
                    payload["metadataEncoding"] == null
            ) { "ULTRA_KERNEL_RESIDENT_REFERENCE_IDENTITY" }
            return JsonObject(manifest.toMutableMap().apply {
                put("payloads", JsonObject(mapOf(family to payload)))
            })
        }

        fun load(
            source: UltraKernelAssetSource,
            release: String,
            kernel: ByteArray? = null,
            symbols: UltraKernelSymbols? = null,
        ): UltraKernelManagerClaimPayload {
            val baseFamily = families[KernelSeries.of(release)]
                ?: error("ULTRA_KERNEL_MANAGER_CLAIM_FAMILY:$release")
            fun read(path: String, limit: Int): ByteArray = source.read("$DIRECTORY/$path").also {
                require(it.isNotEmpty() && it.size <= limit) {
                    "ULTRA_KERNEL_MANAGER_CLAIM_ASSET_SIZE:$path"
                }
            }
            val selection = if ("manifest.json" in source.list(DIRECTORY))
                UltraKernelClaimLayoutVariant.select(
                    Json.parseToJsonElement(String(read("manifest.json", 1048576), Charsets.UTF_8)).jsonObject,
                    baseFamily,
                    kernel,
                    symbols,
                ) else null
            val family = selection?.family ?: baseFamily
            val elf = read("$family/claim.so", 1048576)
            val manifest = selection?.let { runtimeManifest(it.manifest, family, elf, ::read) }
            val reference = if (manifest != null) {
                val payload = manifest["payloads"]?.jsonObject?.get(family)?.jsonObject
                payload?.get("referenceAbi")?.jsonObject?.let { abi ->
                    UltraKernelClaimLayoutVariant.verify(selection.candidate, abi, elf)
                    require(
                        payload["sha256"]?.jsonPrimitive?.content == UltraKernelSpec.sha256(elf) &&
                            abi["claimSha256"]?.jsonPrimitive?.content == UltraKernelSpec.sha256(elf) &&
                            abi["complete"]?.jsonPrimitive?.booleanOrNull == true
                    ) { "ULTRA_KERNEL_RESIDENT_REFERENCE_IDENTITY" }
                    val managementReport = abi["managementAbi"]?.jsonObject
                    fun signatures(name: String) =
                        abi.getValue(name).jsonObject.mapValues { it.value.jsonPrimitive.content }
                    val cfi = payload["callbackCfi"]?.jsonObject ?: error("ULTRA_KERNEL_RESIDENT_CFI_MISSING")
                    require(
                        cfi["claimSha256"]?.jsonPrimitive?.content == UltraKernelSpec.sha256(elf) &&
                            cfi["supported"]?.jsonPrimitive?.booleanOrNull == true
                    ) { "ULTRA_KERNEL_RESIDENT_CFI_UNSUPPORTED" }
                    val mode = cfi.getValue("mode").jsonPrimitive.content
                    require(mode in setOf("none", "kcfi")) { "ULTRA_KERNEL_RESIDENT_CFI_MODE" }
                    val normalizeIntegers = cfi.getValue("normalizeIntegers").jsonPrimitive.boolean
                    val prefixes = if (mode != "kcfi") emptyMap() else
                        cfi.getValue("callbacks").jsonObject.mapValues { (_, value) ->
                            val item = value.jsonObject
                            require(
                                item["verified"]?.jsonPrimitive?.booleanOrNull == true &&
                                    item.getValue("prefixWord") == item.getValue("typeid")
                            ) { "ULTRA_KERNEL_RESIDENT_CFI_PREFIX" }
                            CallbackPrefix(
                                item.getValue("entryOffset").jsonPrimitive.int,
                                item.getValue("typeid").jsonPrimitive.long.toInt(),
                            )
                        }
                    val taskProfile = abi["taskProfileAbi"]?.jsonObject?.let {
                        parseTaskProfile(it, payload, abi, elf, mode, normalizeIntegers)
                    }
                    val sourceQualification = decodeSourceQualification(abi, elf)
                    val management = managementReport?.let { facts ->
                        require(
                            facts["schemaVersion"]?.jsonPrimitive?.intOrNull == 1 &&
                                facts["claimSha256"]?.jsonPrimitive?.content == UltraKernelSpec.sha256(elf)
                        ) { "ULTRA_KERNEL_MANAGEMENT_REFERENCE_IDENTITY" }
                        val origins = facts.getValue("callbackOrigins").jsonObject.mapValues { (_, value) ->
                            val origin = value.jsonObject
                            UltraKernelResidentAbi.CallbackOrigin(
                                origin.getValue("kind").jsonPrimitive.content,
                                origin.getValue("source").jsonPrimitive.content,
                                origin.getValue("signature").jsonPrimitive.content,
                                origin["secondarySource"]?.jsonPrimitive?.contentOrNull,
                                origin["parameterIndex"]?.jsonPrimitive?.intOrNull,
                            )
                        }
                        val uidSnapshot = facts["uidSnapshotAbi"]?.jsonObject?.let { uid ->
                            val uidOrigins = uid.getValue("callbackOrigins").jsonObject.mapValues { (_, value) ->
                                val origin = value.jsonObject
                                UltraKernelResidentAbi.CallbackOrigin(
                                    origin.getValue("kind").jsonPrimitive.content,
                                    origin.getValue("source").jsonPrimitive.content,
                                    origin.getValue("signature").jsonPrimitive.content,
                                    origin["secondarySource"]?.jsonPrimitive?.contentOrNull,
                                    origin["parameterIndex"]?.jsonPrimitive?.intOrNull,
                                )
                            }
                            val layouts = uid.getValue("compiledLayouts").jsonObject.mapValues { (_, value) ->
                                val layout = value.jsonObject
                                UltraKernelResidentAbi.CompiledLayout(
                                    layout.getValue("bytes").jsonPrimitive.int,
                                    layout.getValue("signature").jsonPrimitive.content,
                                    layout.getValue("members").jsonObject.mapValues { (_, member) ->
                                        val field = member.jsonObject
                                        UltraKernelResidentAbi.CompiledMember(
                                            field.getValue("offset").jsonPrimitive.int,
                                            field.getValue("bytes").jsonPrimitive.int,
                                            field.getValue("signature").jsonPrimitive.content,
                                        )
                                    },
                                )
                            }
                            UltraKernelResidentAbi.UidSnapshotFacts(
                                uid.getValue("compiledFacts").jsonObject.mapValues { it.value.jsonPrimitive.int },
                                layouts,
                                uid.getValue("config").jsonObject.mapValues { it.value.jsonPrimitive.content },
                                uidOrigins,
                            )
                        }
                        val wire = facts.getValue("wireLayout").jsonObject.mapValues { it.value.jsonPrimitive.int }
                        val views = wire["queryViews"] ?: 2
                        fun supplemental(key: String, symbol: String, wordCount: Int): UltraKernelResidentAbi.SupplementalFacts {
                            val layout = payload.getValue("compiledLayouts").jsonObject.getValue(symbol).jsonObject
                            val values = layout.getValue("values").jsonArray.map { it.jsonPrimitive.long.toInt() }
                            val bytes = java.nio.ByteBuffer.allocate(wordCount * 4)
                                .order(java.nio.ByteOrder.LITTLE_ENDIAN)
                                .apply { values.forEach { putInt(it) } }.array()
                            val digest = UltraKernelSpec.sha256(bytes)
                            val item = facts[key]?.jsonObject
                                ?: return UltraKernelResidentAbi.SupplementalFacts(1, wordCount, digest)
                            val callbackOrigins = item["callbackOrigins"]?.jsonObject?.mapValues { (_, value) ->
                                val origin = value.jsonObject
                                UltraKernelResidentAbi.CallbackOrigin(
                                    origin.getValue("kind").jsonPrimitive.content,
                                    origin.getValue("source").jsonPrimitive.content,
                                    origin.getValue("signature").jsonPrimitive.content,
                                    origin["secondarySource"]?.jsonPrimitive?.contentOrNull,
                                    origin["parameterIndex"]?.jsonPrimitive?.intOrNull,
                                )
                            }.orEmpty()
                            return UltraKernelResidentAbi.SupplementalFacts(
                                1,
                                wordCount,
                                digest,
                                item["config"]?.jsonObject?.mapValues { it.value.jsonPrimitive.content }.orEmpty(),
                                item["constants"]?.jsonObject?.mapValues { it.value.jsonPrimitive.int }.orEmpty(),
                                item["typeAlignments"]?.jsonObject?.mapValues { it.value.jsonPrimitive.int }.orEmpty(),
                                item["targetQualified"]?.jsonPrimitive?.booleanOrNull ?: false,
                                callbackOrigins,
                                sourceQualification,
                            )
                        }
                        val enabledFeatures = facts.getValue("enabledFeatures").jsonArray.map { it.jsonPrimitive.content }.toSet()
                        val procattrNative = facts["procattrAbi"]?.jsonObject?.takeIf {
                            it["metadataComplete"]?.jsonPrimitive?.booleanOrNull == true || "procattr" in enabledFeatures
                        }?.let { native ->
                            val compiled = native.getValue("compiledFacts").jsonObject.mapValues { it.value.jsonPrimitive.int }
                            val layouts = native.getValue("compiledLayouts").jsonObject.mapValues { (_, value) ->
                                val layout = value.jsonObject
                                UltraKernelResidentAbi.CompiledLayout(
                                    layout.getValue("bytes").jsonPrimitive.int,
                                    layout.getValue("signature").jsonPrimitive.content,
                                    layout.getValue("members").jsonObject.mapValues { (_, member) ->
                                        val field = member.jsonObject
                                        UltraKernelResidentAbi.CompiledMember(
                                            field.getValue("offset").jsonPrimitive.int,
                                            field.getValue("bytes").jsonPrimitive.int,
                                            field.getValue("signature").jsonPrimitive.content,
                                        )
                                    },
                                )
                            }
                            val functions = native.getValue("functionAbi").jsonObject.mapValues { it.value.jsonPrimitive.content }
                            val marker = native["marker"]?.jsonObject
                            val markerCfi = marker?.get("cfi")?.jsonObject
                            val markerMode = markerCfi?.get("mode")?.jsonPrimitive?.content
                            val markerNormalize = markerCfi?.get("normalizeIntegers")?.jsonPrimitive?.boolean
                            val markerTypeid = if (compiled["configured"] == 1 && mode == "kcfi")
                                markerCfi?.get("declarationTypeid")?.jsonPrimitive?.long?.toInt() else null
                            UltraKernelResidentAbi.ProcattrFacts(
                                native.getValue("layoutSchema").jsonPrimitive.int,
                                native.getValue("layoutWords").jsonPrimitive.int,
                                native.getValue("compiledLayoutSha256").jsonPrimitive.content,
                                compiled,
                                layouts,
                                native.getValue("typeAlignments").jsonObject.mapValues { it.value.jsonPrimitive.int },
                                native.getValue("config").jsonObject.mapValues { it.value.jsonPrimitive.content },
                                functions,
                                native["writeSignature"]?.jsonPrimitive?.content,
                                markerMode,
                                markerNormalize,
                                markerTypeid,
                            )
                        }
                        val procattr = if (views >= 4) supplemental("procattrAbi", "msu_procattr_compiled_layout", 40) else null
                        val taskState = if (views == 5) supplemental("taskStateAbi", "msu_task_state_compiled_layout", 53) else null
                        UltraKernelResidentAbi.ManagementFacts(
                            facts.getValue("layoutSchema").jsonPrimitive.int,
                            facts.getValue("layoutWords").jsonPrimitive.int,
                            facts.getValue("config").jsonObject.mapValues { it.value.jsonPrimitive.content },
                            facts.getValue("constants").jsonObject.mapValues { it.value.jsonPrimitive.int },
                            facts.getValue("typeAlignments").jsonObject.mapValues { it.value.jsonPrimitive.int },
                            origins,
                            enabledFeatures,
                            facts.getValue("gateVerified").jsonPrimitive.boolean,
                            wire,
                            uidSnapshot,
                            procattr,
                            taskState,
                            procattrNative = procattrNative,
                            sourceQualification = sourceQualification,
                        )
                    }
                    val dataSignatures = abi["dataAbi"]?.jsonObject?.mapValues { it.value.jsonPrimitive.content }.orEmpty()
                    val opaqueData = abi["opaqueData"]?.jsonObject?.mapValues { it.value.jsonObject }.orEmpty()
                    val dataImports = abi.getValue("dataImports").jsonArray.map { it.jsonPrimitive.content }.toSet()
                    val descriptor = if (management == null) null else {
                        val item = managementReport!!.getValue("descriptorAbi").jsonObject
                        DescriptorAbi(
                            item.getValue("hostSymbolOffset").jsonPrimitive.int,
                            item.getValue("hostBytes").jsonPrimitive.int,
                            item.getValue("baseOffset").jsonPrimitive.int,
                            item.getValue("extendedOffset").jsonPrimitive.int,
                            item.getValue("descriptorBytes").jsonPrimitive.int,
                            item.getValue("sectionName").jsonPrimitive.content,
                            item.getValue("sectionOffset").jsonPrimitive.int,
                            item.getValue("sectionBytes").jsonPrimitive.int,
                            item.getValue("sectionFlags").jsonPrimitive.long,
                            item["uidOffset"]?.jsonPrimitive?.intOrNull,
                            item["procattrOffset"]?.jsonPrimitive?.intOrNull,
                            item["taskOffset"]?.jsonPrimitive?.intOrNull,
                        )
                    }
                    ReferenceAbi(
                        signatures("functionAbi"),
                        signatures("callbackAbi"),
                        signatures("bootstrapFunctionAbi"),
                        dataImports,
                        CallbackCfi(mode, normalizeIntegers, prefixes),
                        dataSignatures,
                        management,
                        managementReport?.get("compiledLayoutSha256")?.jsonPrimitive?.content,
                        descriptor,
                        abi["coreLifecycleAbi"]?.jsonObject?.get("credentialDomain")?.jsonObject
                            ?.get("compiledLayoutSha256")?.jsonPrimitive?.content,
                        taskProfile,
                        assemblyFunctions = assemblyDeclarations(abi),
                        coreTaskCleanupQualified = coreTaskCleanupQualified(abi),
                        selectedPhysicalLayouts = abi["suProviderAbi"]?.jsonObject?.get("nativeNamespace")?.jsonObject
                            ?.get("targetLayouts")?.jsonObject?.values.orEmpty().map { it.jsonObject }.filter {
                                it["schema"]?.jsonPrimitive?.content == "maplesu-image-selected-physical-layout/1"
                            },
                        opaqueData = opaqueData,
                    )
                }
            } else null

            val permissions = manifest?.get("support")?.jsonObject?.get("permissions")?.jsonObject?.let { item ->
                read("permissions.bin", 65536).also { bytes ->
                    require(
                        item["sha256"]?.jsonPrimitive?.content == UltraKernelSpec.sha256(bytes) &&
                            item["bytes"]?.jsonPrimitive?.intOrNull == bytes.size
                    ) { "ULTRA_KERNEL_RESIDENT_PERMISSIONS_IDENTITY" }
                }
            }
            val familySupport = manifest?.get("payloads")?.jsonObject?.get(family)?.jsonObject?.get("support")?.jsonObject
            val familyBootstrap = familySupport?.get("bootstrap")?.jsonObject
            val bootstrapItem = familyBootstrap ?: manifest?.get("support")?.jsonObject?.get("bootstrap")?.jsonObject
            val bootstrapPath = if (familyBootstrap != null) "$family/bootstrap.bin" else "bootstrap.bin"
            val bootstrap = read(bootstrapPath, 65536)
            bootstrapItem?.let { item ->
                require(
                    item["sha256"]?.jsonPrimitive?.content == UltraKernelSpec.sha256(bootstrap) &&
                        item["bytes"]?.jsonPrimitive?.intOrNull == bootstrap.size && bootstrap.size % 4 == 0 &&
                        item["entryOffset"]?.jsonPrimitive?.intOrNull == 0
                ) { "ULTRA_KERNEL_RESIDENT_BOOTSTRAP_IDENTITY" }
                item["retirement"]?.jsonObject?.let { retirement ->
                    val offset = retirement.getValue("callbackOffset").jsonPrimitive.int
                    val prefix = retirement.getValue("kcfiPrefix").jsonPrimitive.long
                    require(
                        offset >= 4 && offset % 4 == 0 && offset.toLong() + 4 <= bootstrap.size &&
                            prefix in 0..0xffffffffL &&
                            UltraKernelA64.le32Bits(bootstrap, offset - 4) == prefix.toInt()
                    ) { "ULTRA_KERNEL_RESIDENT_RETIREMENT_IDENTITY" }
                }
            }
            val retireWork = bootstrapItem?.get("retireWorkOffset")?.jsonPrimitive?.int
            val bootEntry = bootstrapItem?.get("bootEntryOffset")?.jsonPrimitive?.int
            val deploymentEntry = bootstrapItem?.get("deploymentBootEntryOffset")?.jsonPrimitive?.int
            val payloadObj = manifest?.get("payloads")?.jsonObject?.get(family)?.jsonObject
            val runtimeLayout = payloadObj?.get("runtimeLayout")?.jsonObject?.let { parseRuntimeLayout(it, payloadObj, elf) }
            val runtimeProfiles = payloadObj?.get("runtimeProfiles")?.jsonObject?.let { parseRuntimeProfiles(it, payloadObj, elf) }
            val sessionAbi = payloadObj?.get("sessionAbi")?.jsonObject?.let(::decodeSessionAbi)
            val bootEventsAbi = payloadObj?.get("bootEventsAbi")?.jsonObject?.let(::decodeBootEventsAbi)
            val ksuCompatAbi = payloadObj?.get("ksuCompatAbi")?.jsonObject?.let(::decodeKsuCompatAbi)
            val materializer = read("materializer.bin", 65536)
            manifest?.get("support")?.jsonObject?.get("materializer")?.jsonObject?.let { item ->
                require(
                    item["bytes"]?.jsonPrimitive?.intOrNull == materializer.size &&
                        item["sha256"]?.jsonPrimitive?.content == UltraKernelSpec.sha256(materializer)
                ) { "ULTRA_KERNEL_MANAGER_CLAIM_MATERIALIZER_IDENTITY" }
            }
            val sourceSupport = bootstrapItem?.let { boot ->
                val materialize = manifest?.get("support")?.jsonObject?.get("materializer")?.jsonObject
                val sourceBoot = boot["deploymentSourceBootEntryOffset"]?.jsonPrimitive?.intOrNull
                val sourceMaterializer = materialize?.get("sourceEntryOffset")?.jsonPrimitive?.intOrNull
                if (sourceBoot != null && sourceMaterializer != null) {
                    SourceSupport(sourceBoot, sourceMaterializer, 5, 96, 56, 88, 24, 4, 56, 52, 8)
                } else null
            }
            return UltraKernelManagerClaimPayload(
                bootstrap,
                materializer,
                elf,
                reference,
                permissions,
                bootEntry,
                deploymentEntry,
                runtimeLayout,
                runtimeProfiles,
                sessionAbi,
                bootEventsAbi,
                ksuCompatAbi,
                sourceSupport,
                retireWork,
                bootstrapItem?.get("retirement")?.jsonObject?.get("callbackOffset")?.jsonPrimitive?.int,
            )
        }
    }
}
