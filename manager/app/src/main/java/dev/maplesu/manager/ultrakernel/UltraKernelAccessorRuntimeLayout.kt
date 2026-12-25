package dev.maplesu.manager.ultrakernel

import kotlinx.serialization.json.*

/** Partial target evidence is retained for diagnosis; only complete, typed evidence may be bound. */
internal object UltraKernelAccessorRuntimeLayout {
    data class Resolution(
        val layout: UltraKernelLayout,
        val missing: Map<String, String>,
        val memberSignatures: Map<String, String> = emptyMap(),
        val source: String = "accessor:v2",
        val ownerSizes: Map<String, Int> = emptyMap(),
        val machineFields: Map<String, JsonObject> = emptyMap(),
        val machineAddresses: Map<String, JsonObject> = emptyMap(),
    )

    fun resolve(kernel: ByteArray, symbols: UltraKernelSymbols, needed: Set<String>): Resolution {
        // A malformed target BTF must remain a BTF error, not silently change evidence sources.
        require(symbols.offsetOf("__start_BTF") == null) { "ULTRA_KERNEL_ACCESSOR_BTF_PRESENT" }
        val ownerSizes = needed.map { it.substringBefore('.') }.distinct().mapNotNull { owner ->
            UltraKernelOwnerSizes.size(symbols, kernel, owner)?.let { owner to it }
        }.toMap()
        val fields = linkedMapOf<String, UltraKernelLayoutField>()
        val missing = linkedMapOf<String, String>()
        val machineFields = linkedMapOf<String, JsonObject>()
        val machineAddresses = linkedMapOf<String, JsonObject>()
        val machine by lazy { UltraKernelLegacyRuntimeFields.derive(kernel, symbols) }
        for (name in needed.sorted()) {
            if (name in UltraKernelLegacyRuntimeFields.supportedAddresses) {
                machineAddresses[name] = machine.selectedAddress(name)
                continue
            }
            val field = try {
                if (name in UltraKernelLegacyRuntimeFields.supported) {
                    val record = machine.selected(name)
                    val extent = record.getValue("ownerExtent").jsonObject
                    val offset = record.getValue("offset").jsonPrimitive.int
                    val bytes = record.getValue("bytes").jsonPrimitive.int
                    val owner = extent.getValue("bytes").jsonPrimitive.int
                    require(offset >= 0 && bytes > 0 && offset.toLong() + bytes <= owner) {
                        "ULTRA_KERNEL_RUNTIME_MACHINE_FIELD_RANGE:$name"
                    }
                    machineFields[name] = record
                    UltraKernelLayoutField(offset, bytes, owner,
                        "input-image-machine-code:" + record.getValue("semanticEncoding").jsonPrimitive.content, 1)
                } else UltraKernelStructOffsets.runtimeAccessorField(symbols, kernel, name)
            } catch (error: UltraKernelGenerateException) {
                missing[name] = error.message ?: "STRUCT_ACCESSOR_UNRESOLVED:$name"
                continue
            } catch (error: IllegalArgumentException) {
                if (name !in UltraKernelLegacyRuntimeFields.supported) throw error
                missing[name] = error.message ?: "RUNTIME_MACHINE_FIELD_UNRESOLVED:$name"
                continue
            } catch (error: IllegalStateException) {
                if (name !in UltraKernelLegacyRuntimeFields.supported) throw error
                missing[name] = error.message ?: "RUNTIME_MACHINE_FIELD_UNRESOLVED:$name"
                continue
            }
            fields[name] = field
            if (field.ownerSizeBytes == null) missing[name] = "STRUCT_OWNER_EXTENT_UNPROVEN:${name.substringBefore('.')}"
        }
        // LDR/STR width alone proves neither typedef identity, signedness nor atomic/refcount semantics.
        return Resolution(UltraKernelLayout(fields), missing, ownerSizes = ownerSizes,
            machineFields = machineFields, machineAddresses = machineAddresses)
    }
}
