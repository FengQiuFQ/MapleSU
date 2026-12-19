package dev.maplesu.manager.ultrakernel

import java.io.File
import kotlinx.serialization.json.*

fun main(args: Array<String>) {
    val source = File(args[0]).readBytes()
    val assets = UltraKernelFileAssets(File(args[1]))
    val out = File(args[2]).also { check(it.mkdirs()) }
    val plan = UltraKernelSpecGenerator(managerClaimAssets = assets).generate(source)
    val profiles = UltraKernelKallsymsTable.decode(source)
    val symbols = UltraKernelExecveEntry.resolve(profiles, source)
    val storage = UltraKernelResidentStorage.candidate(source, symbols)
    File(out, "contiguous.Image").writeBytes(plan.apply(source).kernel)
    val frame = plan.records.single { it.role == "arm64_notify_die+0x0" }
    val gate = plan.records.single { it.role == "die+0x0" }
    val base = plan.records.filterNot { it.role.startsWith("manager_claim:") }.map { record ->
        if (record != frame) record else UltraKernelPlan.PatchRecord(record.role, record.offset,
            record.original, record.replacement.copyOf().apply {
                UltraKernelA64.writeLe32(this, size - 4, UltraKernelA64.encodeB(record.offset + size - 4, gate.offset).toLong())
            }, record.cave, record.caveBase, record.caveOffset, record.shiftedFrom)
    }
    // Test-only no-op reservations make the exact production allocator encounter
    // sub-1-KiB gaps, without changing kernel instructions or adding a product flag.
    val method = UltraKernelManagerClaimCarrier::class.java.getDeclaredMethod("padding", ByteArray::class.java,
        UltraKernelSymbols::class.java, List::class.java, List::class.java).also { it.isAccessible = true }
    val spans = method.invoke(UltraKernelManagerClaimCarrier, source, symbols, base, emptyList<Any>()) as List<*>
    val fences = spans.flatMap { span ->
        requireNotNull(span)
        fun field(name: String) = span.javaClass.getDeclaredField(name).also { it.isAccessible = true }.getInt(span)
        val start = field("start"); val end = field("end")
        (start + 1000 until end step 1004).map { at ->
            val bytes = source.copyOfRange(at, at + 4)
            UltraKernelPlan.PatchRecord("qemu-noop-fence:$at", at.toLong(), bytes, bytes)
        }
    }
    val namespace = UltraKernelDeploymentNamespace.decode(plan.records.single {
        it.role == "manager_claim:deployment_namespace"
    }.replacement)
    val payload = UltraKernelManagerClaimPayload.load(assets, plan.kernelRelease, source, symbols)
    val connected = UltraKernelManagerClaimCarrier.connect(source, symbols, base + fences, payload, namespace, profiles)
    check(connected.any { it.role.startsWith("manager_claim:bootstrap:") })
    check(connected.any { it.role.startsWith("manager_claim:materializer:") })
    val patched = source.copyOf()
    for (record in connected) {
        check(record.original.contentEquals(source.copyOfRange(record.offset.toInt(), record.offset.toInt() + record.length)))
        record.replacement.copyInto(patched, record.offset.toInt())
    }
    File(out, "fragmented.Image").writeBytes(patched)
    File(out, "KERNEL.json").writeText(buildJsonObject {
        put("release", plan.kernelRelease); put("slotOffset", storage.slotOffset)
        put("imageMemoryBytes", storage.imageMemoryBytes); put("noopFences", fences.size)
        put("bootstrapFragments", connected.count { it.role.startsWith("manager_claim:bootstrap:") })
        put("materializerFragments", connected.count { it.role.startsWith("manager_claim:materializer:") })
        put("stockSha256", UltraKernelSpec.sha256(source)); put("fragmentedSha256", UltraKernelSpec.sha256(patched))
        put("deviceExecuted", false)
    }.toString())
}
