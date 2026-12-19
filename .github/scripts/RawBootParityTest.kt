package dev.maplesu.manager.ultrakernel

import java.io.File
import kotlinx.serialization.json.*

fun main(args: Array<String>) {
    val boot = File(args[0]); val out = File(args[3]).also { check(it.mkdirs()) }
    val results = buildJsonArray {
        for ((label, path) in listOf("release-inputs" to args[1], "signed-apk" to args[2])) {
            for (vivo in listOf(false, true)) {
                val result = buildJsonObject {
                    put("assets", label); put("vivoVrFilter", vivo)
                    try {
                        val assets = UltraKernelFileAssets(File(path))
                        val plan = UltraKernelSpecGenerator(vivoVrFilter = vivo, managerClaimAssets = assets).generate(boot)
                        val applied = plan.apply(UltraKernelPlan.readKernel(boot))
                        put("ok", true); put("records", plan.records.size)
                        put("changedBytes", applied.derived.changedBytes)
                        put("roles", buildJsonArray { plan.records.forEach { add(it.role) } })
                    } catch (error: Exception) {
                        put("ok", false); put("error", error.message.orEmpty())
                    }
                }
                println(result)
                add(result)
            }
        }
    }
    File(out, "PARITY.json").writeText(results.toString())
    check(results.map { it.jsonObject }.filter { !it.getValue("vivoVrFilter").jsonPrimitive.boolean }
        .all { it.getValue("ok").jsonPrimitive.boolean }) { "PRODUCTION_APK_ASSET_PARITY_FAILED" }
}
