package dev.maplesu.manager.ultrakernel

import java.io.File
import kotlinx.serialization.json.*

fun main(args: Array<String>) {
    val assets = UltraKernelFileAssets(File(args[0]))
    val out = File(args[1]).also { check(it.mkdirs()) }
    var count = 0
    for (release in listOf("6.1.1", "6.6.1", "6.12.1", "6.18.1")) {
        val payload = UltraKernelManagerClaimPayload.load(assets, release)
        val roots = setOfNotNull(0, payload.bootEntryOffset, payload.deploymentBootEntryOffset,
            payload.sourceSupport?.deploymentSourceBootEntryOffset, payload.retireWorkOffset, payload.retirementCallbackOffset)
        for ((name, binary, entries) in listOf(Triple("bootstrap", payload.bootstrap, roots),
            Triple("materializer", payload.materializer, setOf(0, requireNotNull(payload.sourceSupport).materializerSourceEntryOffset)))) {
            for (capacity in listOf(1024, 256, 128)) for (layout in 0..2) {
                println("TEST $release $name $capacity entries=$entries")
                val before = binary.copyOf()
                val slots = (0 until 96).map { 0x100000 + it * 0x11004 }.toMutableList()
                if (layout == 1) slots.reverse()
                if (layout == 2) java.util.Collections.shuffle(slots, java.util.Random(20261218))
                var cursor = 0
                val placed = UltraKernelFragmentedCode.place(binary, entries) { size ->
                    slots[cursor++] to minOf(size, capacity)
                }
                check(binary.contentEquals(before))
                check(placed.fragments.all { it.bytes.size <= capacity })
                for (entry in entries) {
                    check(placed.address(entry) >= 0)
                    if (entry > 0) {
                        val prefix = placed.address(entry - 4)
                        check(placed.address(entry) == prefix + 4)
                        val fragment = placed.fragments.single { prefix >= it.offset && prefix + 4 <= it.offset + it.bytes.size }
                        if (name == "bootstrap" && entry == payload.retirementCallbackOffset)
                            check(fragment.bytes.copyOfRange(prefix - fragment.offset, prefix - fragment.offset + 4)
                                .contentEquals(binary.copyOfRange(entry - 4, entry)))
                    }
                }
                val stem = "$release-$name-$capacity-$layout"
                File(out, "$stem.original.bin").writeBytes(binary)
                val image = ByteArray(placed.end)
                placed.fragments.forEach { it.bytes.copyInto(image, it.offset) }
                File(out, "$stem.fragmented.bin").writeBytes(image)
                File(out, "$stem.json").writeText(buildJsonObject {
                    put("name", name); put("capacity", capacity); put("first", placed.first); put("end", placed.end)
                    put("entries", buildJsonObject { entries.forEach { put(it.toString(), placed.address(it)) } })
                    put("fragments", buildJsonArray { placed.fragments.forEach { fragment -> add(buildJsonObject {
                        put("offset", fragment.offset); put("bytes", fragment.bytes.size)
                    }) } })
                }.toString())
                count++
            }
        }
    }
    println("PASS fragmented support: $count actual support placements; entries, KCFI prefixes, input bytes")
}
