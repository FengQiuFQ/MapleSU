package dev.maplesu.manager.jailbreak

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/**
 * Three-carrier host flows: which L3 family asset each carrier's Ultra path selects,
 * and the receipt/source evidence each carrier's caller applies after the shared
 * helper.
 *
 * <p>All three carriers stage the same packaged `maplesu_l3.ko` family, selected by the
 * running kernel release ([IrImages.l3For]); the difference is only how they obtain
 * the first root. These tests pin the selection and the per-carrier receipt gates with
 * fakes, so a carrier-specific regression is visible without a device - the DirtyFrag
 * and GhostLock devices are not connected in this round.
 */
class CarrierFlowHostTest {

    // -- L3 family asset wiring ------------------------------------------------- //

    private fun module(asset: String, sha: String = asset.padEnd(64, 'a').take(64)) =
        """{"asset":"$asset","sha256":"$sha","bytes":1000}"""

    /** The product manifest: one release-independent root module plus six L3 families. */
    private fun manifest(withFamilies: Boolean = true, legacyKmi: String = "android15-6.6"): String {
        val families = linkedMapOf(
            "android12-5.10" to "maplesu/l3/android12-5.10/maplesu_l3.ko",
            "android13-5.15" to "maplesu/l3/android13-5.15/maplesu_l3.ko",
            "android14-6.1" to "maplesu/l3/android14-6.1/maplesu_l3.ko",
            "android15-6.6" to "maplesu/l3/android15-6.6/maplesu_l3.ko",
            "android16-6.12" to "maplesu/l3/android16-6.12/maplesu_l3.ko",
            "android17-6.18" to "maplesu/l3/android17-6.18/maplesu_l3.ko",
        )
        val familyJson = if (withFamilies) families.entries.joinToString(",") {
            """"${it.key}":${module(it.value)}"""
        } else ""
        val l3Modules = if (withFamilies) """"l3Modules":{$familyJson},""" else ""
        return """{"schemaVersion":2,"ir":{""" +
            """"module":${module("maplesu/ir/maplesu_ir.ko")},""" +
            """"specs":[],"root":${module("maplesu/root/maplesu_root.ko")},""" +
            """"l3Module":{"kmi":"$legacyKmi","asset":"maplesu/l3/maplesu_l3.ko",""" +
            """"sha256":"${"d".repeat(64)}","bytes":1000},""" +
            l3Modules +
            """"mode":"product"}}"""
    }

    @Test
    fun `the manifest exposes the six measured L3 families including the 6_6 DirtyFrag target`() {
        val inventory = IrImages.parseManifest(manifest())
        assertTrue(inventory.hasL3)
        assertEquals(6, inventory.l3Modules.size)
        // 6.6.66 is DirtyFrag's original failure kernel and 6.6.89 the reference; only
        // the KMI (android15-6.6) is the selection key, so both resolve to one asset.
        for (release in listOf("6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k",
            "6.6.89-android15-8-g7e1f3c083cc6-abogki467167594-4k",
            "6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k")) {
            val selected = inventory.l3For(release)
            assertNotNull("no L3 asset for $release", selected)
            assertTrue(selected!!.asset.contains("android15-6.6"))
        }
    }

    @Test
    fun `every carrier's shipped kernel family resolves the shared L3 asset`() {
        val inventory = IrImages.parseManifest(manifest())
        // The release families each carrier actually ships a first stage / profile for.
        val carriers = mapOf(
            // DirtyFrag embeds dfroot modules for all eight KMI entries (only android12
            // measured the 5.10 L3; the two 5.10 Android KMIs are one kernel minor and
            // only the measured one is selectable - asserted below).
            "dirtyfrag" to listOf(
                "5.10.226-android12-9-o-gb4f7990ee2d5" to "android12-5.10",
                "5.15.167-android13-8-o-01144-gb3f32e037fab" to "android13-5.15",
                "5.15.152-android14-11-o-g1f02c7c8b2e4" to "android13-5.15",
                "6.1.25-android14-11-o-gf12b379cb280" to "android14-6.1",
                "6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k" to "android15-6.6",
                "6.12.58-android16-6-gdd6fd5c98918-abogki543627742-4k" to "android16-6.12",
                "6.18.21-android17-5-gf957accaf563-ab15926176-4k" to "android17-6.18",
            ),
            // GhostLock ships one packaged 6.6.89 profile; imported profiles for other
            // releases still select by KMI.
            "ghostlock" to listOf(
                "6.6.89-android15-8-g7e1f3c083cc6-abogki467167594-4k" to "android15-6.6",
                "6.12.58-android16-6-gdd6fd5c98918-abogki543627742-4k" to "android16-6.12",
            ),
            // MapleSu_93260 catalog: 6.12.x retained engine, 6.18.x and 6.6.11x plants.
            "maplesu_93260" to listOf(
                "6.12.58-android16-6-gdd6fd5c98918-abogki543627742-4k" to "android16-6.12",
                "6.12.69-android16-6-g242e1a07f878-ab15865446-4k" to "android16-6.12",
                "6.18.21-android17-5-gf957accaf563-ab15926176-4k" to "android17-6.18",
                "6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k" to "android15-6.6",
            ),
        )
        for ((carrier, releases) in carriers) {
            for ((release, family) in releases) {
                val selected = inventory.l3For(release)
                assertNotNull("$carrier has no L3 asset for $release", selected)
                assertEquals("$carrier $release", family,
                    selected!!.asset.substringAfter("maplesu/l3/").substringBefore("/"))
            }
        }
        // Shared asset: the same release selects the same bytes for every carrier.
        val release = "6.12.58-android16-6-gdd6fd5c98918-abogki543627742-4k"
        assertEquals(inventory.l3Modules["android16-6.12"]!!.sha256,
            inventory.l3For(release)!!.sha256)
    }

    @Test
    fun `unmeasured 5_10 android KMI fails closed instead of borrowing the other family`() {
        // 5.10 has two Android KMIs in the carrier KMI tables; only android12-5.10 was
        // measured. The selector must return null (stageHookModule then refuses with
        // MAPLESU_L3_NOT_PACKAGED) instead of silently loading a module pinned to a
        // different image.
        val inventory = IrImages.parseManifest(manifest())
        assertNull(inventory.l3For("5.10.218-android13-8-o-gb4f7990ee2d5"))
        assertNotNull(inventory.l3For("5.10.226-android12-9-o-gb4f7990ee2d5"))
    }

    @Test
    fun `an unknown kernel release selects no L3 asset`() {
        val inventory = IrImages.parseManifest(manifest())
        assertNull(inventory.l3For("7.1.2-android20-1-gdeadbeef"))
        assertNull(inventory.l3For(""))
    }

    @Test
    fun `a build with a single legacy l3Module still selects its own KMI`() {
        // Older packaging emitted one `l3Module` with its `kmi`; the parser must keep
        // reading that shape so a carrier is not refused by a packaging upgrade.
        val inventory = IrImages.parseManifest(manifest(withFamilies = false))
        assertTrue(inventory.hasL3)
        assertNotNull(inventory.l3For("6.6.89-android15-8-g7e1f3c083cc6-abogki467167594-4k"))
        assertNull(inventory.l3For("6.12.58-android16-6-gdd6fd5c98918-abogki543627742-4k"))
    }

    @Test
    fun `a manifest without any L3 block reports no su gate instead of guessing`() {
        val inventory = IrImages.parseManifest(
            """{"schemaVersion":2,"ir":{"module":${module("maplesu/ir/maplesu_ir.ko")},"specs":[]}}""")
        assertTrue(!inventory.hasL3)
        assertNull(inventory.l3For("6.6.89-android15-8"))
    }

    // -- carrier selection ------------------------------------------------------ //

    @Test
    fun `each carrier selects ultra for the hook backend and keeps its own wire name`() {
        for (method in JailbreakMethod.entries) {
            assertEquals("ultra", GhostlockHandover.target(JailbreakRequest.BACKEND_HOOK))
            assertEquals("normal", GhostlockHandover.target(JailbreakRequest.BACKEND_KSU))
            assertNull(GhostlockHandover.target(null))
            assertNull(JailbreakRequest.validateBackend(JailbreakRequest.BACKEND_HOOK))
            assertNull(JailbreakRequest.validateBackend(JailbreakRequest.BACKEND_KSU))
            assertTrue(method.wireName in setOf("dirtyfrag", "ghostlock", "maplesu_93260"))
        }
        // A target this build does not route is named, never silently re-routed.
        assertEquals("JAILBREAK_BACKEND_UNKNOWN:bogus",
            JailbreakRequest.validateBackend("bogus"))
        try {
            GhostlockHandover.target("bogus")
            throw AssertionError("unsupported backend must not select a route")
        } catch (expected: IOException) {
            assertEquals("GHOSTLOCK_BACKEND_UNSUPPORTED:bogus", expected.message)
        }
    }

    // -- 93260-vs-ghostlock receipt binding ------------------------------------- //

    private fun request(method: JailbreakMethod, backend: String) = JailbreakRequest(
        method = method.wireName, attemptId = "attempt-a", bootId = "boot-a",
        rootBackend = backend)

    private fun handover(
        method: JailbreakMethod,
        backend: String = JailbreakRequest.BACKEND_HOOK,
        provider: String? = method.wireName,
    ): JSONObject = JSONObject().apply {
        put("schema", "maplesu.handover.v1")
        put("attempt", "attempt-a")
        put("bootId", "boot-a")
        put("target", GhostlockHandover.target(backend))
        put("verdict", "OK")
        if (provider != null) put("provider", provider)
        put("carrier", JSONObject().apply {
            if (backend == JailbreakRequest.BACKEND_HOOK) {
                put("kind", "l3-gate"); put("gate", "ARMED"); put("stage2", "LOADED")
            } else {
                put("kind", "ksu-lkm"); put("ksu", "LATE_LOAD_OK")
            }
        })
        put("restore", JSONObject().put("enforcingFinal", 1).put("failures", 0))
    }

    @Test
    fun `maplesu93260 handover receipt must name its own provider`() {
        val request = request(JailbreakMethod.MAPLESU_93260, JailbreakRequest.BACKEND_HOOK)
        assertNull(GhostlockHandover.refusal(handover(JailbreakMethod.MAPLESU_93260).toString(),
            request))
        // Same receipt claiming the other provider cannot prove this carrier.
        assertEquals("GHOSTLOCK_HANDOVER_BINDING_MISMATCH", GhostlockHandover.refusal(
            handover(JailbreakMethod.MAPLESU_93260, provider = "ghostlock").toString(), request))
        // The provider field is optional for GhostLock: bootstrap's env parser defaults
        // it to "ghostlock", and the App must accept the helper's default.
        assertNull(GhostlockHandover.refusal(
            handover(JailbreakMethod.GHOSTLOCK, provider = null).toString(),
            request(JailbreakMethod.GHOSTLOCK, JailbreakRequest.BACKEND_HOOK)))
    }

    @Test
    fun `ghostlock worker result is bound to its provider boot and attempt`() {
        val request = request(JailbreakMethod.GHOSTLOCK, JailbreakRequest.BACKEND_HOOK)
        fun worker(code: Int = 0, provider: String = "ghostlock") = JSONObject().apply {
            put("schema", "maplesu.ghostlock.worker.v1")
            put("provider", provider)
            put("bootId", "boot-a")
            put("attempt", "attempt-a")
            put("exitCode", code)
        }.toString()
        assertNull(GhostlockHandover.workerRefusal(worker(), request))
        assertEquals("GHOSTLOCK_WORKER_FAILED:64",
            GhostlockHandover.workerRefusal(worker(code = 64), request))
        assertEquals("GHOSTLOCK_WORKER_BINDING_MISMATCH",
            GhostlockHandover.workerRefusal(worker(provider = "maplesu_93260"), request))
        assertEquals("GHOSTLOCK_WORKER_EVIDENCE_INVALID",
            GhostlockHandover.workerRefusal("{", request))
    }

    @Test
    fun `maplesu93260 source receipt keeps the hook restore target`() {
        val request = request(JailbreakMethod.MAPLESU_93260, JailbreakRequest.BACKEND_HOOK)
        fun source(exit: Int = 0, before: Int = 1, final: Int = 1,
                   attempt: String = "attempt-a") = JSONObject().apply {
            put("schema", "maplesu.93260.source.v1")
            put("provider", "maplesu_93260")
            put("bootId", "boot-a")
            put("attempt", attempt)
            put("exitCode", exit)
            put("enforcingBefore", before)
            put("enforcingFinal", final)
        }.toString()
        assertNull(MapleSu93260Attempt.sourceRefusal(source(), request, 1))
        // Ultra must not end more permissive than it entered: the source may restore
        // the entry value but never claim a different one.
        assertEquals("MAPLESU_93260_RESTORE_FAILED",
            MapleSu93260Attempt.sourceRefusal(source(final = 0), request, 1))
        assertEquals("MAPLESU_93260_RESTORE_FAILED",
            MapleSu93260Attempt.sourceRefusal(source(before = 0), request, 1))
        assertEquals("MAPLESU_93260_SOURCE_BINDING_MISMATCH",
            MapleSu93260Attempt.sourceRefusal(source(attempt = "other"), request, 1))
        assertEquals("MAPLESU_93260_SOURCE_EVIDENCE_INVALID",
            MapleSu93260Attempt.sourceRefusal("{", request, 1))
    }
}
