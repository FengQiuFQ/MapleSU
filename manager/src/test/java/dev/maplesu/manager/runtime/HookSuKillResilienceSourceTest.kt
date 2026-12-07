package dev.maplesu.manager.runtime

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Static contract for the Hook route's kill-resilience split.
 *
 * <p>The delivered standard-SU client is the only component that knows both
 * paths: it talks to [HookSuEndpoint] through the same-UID app_process helper
 * (the authoritative per-request decision) and, only when that endpoint cannot be
 * reached, asks the L3 module directly (the boot-scoped allowlist the Manager
 * published). This test pins the shape that makes that order safe:
 *
 *  - the bootstrap writes {@code 'X'} exactly once, only for a discovery failure,
 *    and keeps {@code 'D'} for the endpoint's own {@code SecurityException}. A
 *    refusal the live Manager made can therefore never be re-labelled as
 *    "unavailable" and overruled by the kernel allowlist;
 *  - the client treats only {@code 'X'} as the kernel-fallback condition,
 *    {@code 'D'} returns denied, {@code 'U'} fails closed, and the fallback call
 *    exists once, after the endpoint transport scope;
 *  - the client's ABI constants are the same numbers the L3 source and the
 *    builder's L3_ABI table state, and the op-5 request carries no token.
 *
 * <p>No device, image or partition is involved. Device acceptance is in
 * `.debug/r30-jailbreak-permissions-fix-r1/fix-su-kill-resilience/DEVICE-RUNBOOK.md`.
 */
class HookSuKillResilienceSourceTest {

    private val repoRoot: File = sequenceOf(
        File("."), File(".."), File("../.."),
    ).map { it.absoluteFile.normalize() }
        .firstOrNull { File(it, "manager/src/main/java").isDirectory }
        ?: error("cannot locate the repository root from " + File(".").absolutePath)

    private val bootstrap = File(
        repoRoot,
        "manager/src/main/java/dev/maplesu/manager/runtime/NativeSuBootstrap.java",
    )
    private val client = File(repoRoot, "runtime/src/su_main.cpp")
    private val clientAbi = File(repoRoot, "runtime/src/l3_su_abi.h")
    private val kernel = File(
        repoRoot,
        "jailbreak-providers/root-loader/module/maplesu_l3.c",
    )
    private val builder = File(
        repoRoot,
        "jailbreak-providers/root-loader/build_root_module.py",
    )

    private fun text(file: File): String = file.readText(Charsets.UTF_8)

    /** Comments removed, so a design note cannot satisfy a code-shape assertion. */
    private fun stripComments(source: String): String =
        source.replace(Regex("/\\*.*?\\*/", RegexOption.DOT_MATCHES_ALL), " ")
            .replace(Regex("//[^\\n]*"), " ")

    private fun codeOf(file: File): String = stripComments(text(file))

    @Test
    fun `the endpoint-unavailable byte is written only by the discovery failure`() {
        val source = codeOf(bootstrap)
        assertEquals("one 'X' producer", 1, Regex("writeByte\\('X'\\)").findAll(source).count())
        // It sits in the catch of the discovery call, not in the session catch.
        val discovery = source.indexOf("service = discover(callerUid)")
        val xByte = source.indexOf("writeByte('X')")
        val sessionCatch = source.indexOf("error instanceof SecurityException ? 'D' : 'U'")
        assertTrue("the discovery call is before the X reply", discovery in 0 until xByte)
        assertTrue("the session classification is after the discovery reply",
            xByte < sessionCatch)
        // The classification must not discover a second time: one resolution per
        // request, so the byte and the session come from the same endpoint.
        assertEquals("one discovery call", 1,
            Regex("discover\\(callerUid\\)").findAll(source).count())
        assertTrue("the endpoint security refusal keeps its own byte",
            source.contains("error instanceof SecurityException ? 'D' : 'U'"))
    }

    @Test
    fun `the client falls back only on endpoint unavailability`() {
        val raw = text(client)
        val blockStart = raw.indexOf("MSU_KILL_RESILIENCE_BLOCK_START")
        val blockEnd = raw.indexOf("MSU_KILL_RESILIENCE_BLOCK_END")
        assertTrue("the resilience block is marked for the host tests",
            blockStart in 0 until blockEnd)
        // The markers are comments, so take the raw span and strip comments for
        // the code-shape checks.
        val rawNamespace = raw.substring(
            raw.indexOf("namespace maplesu {", blockStart),
            raw.indexOf("}  // namespace maplesu", blockStart) + "}  // namespace maplesu".length,
        )
        val block = stripComments(rawNamespace)
        assertTrue("the block defines the reply classification",
            block.contains("classify_endpoint_reply"))
        assertTrue("'R' is the streaming session",
            block.contains("if (reply == 'R') return EndpointReply::Ready;"))
        assertTrue("'D' is the authoritative refusal",
            block.contains("if (reply == 'D') return EndpointReply::Denied;"))
        assertTrue("'X' is the only unavailable answer",
            block.contains("if (reply == 'X') return EndpointReply::Unavailable;"))
        assertFalse("'U' must not map to Unavailable",
            block.contains("reply == 'U') return EndpointReply::Unavailable"))
        // The dispatch: denied and broken return before the kernel fallback.
        val source = codeOf(client)
        val denied = source.indexOf("case maplesu::EndpointReply::Denied:")
        val broken = source.indexOf("case maplesu::EndpointReply::Broken:")
        val fallback = source.indexOf("request_kernel_direct_root(caller_uid")
        assertTrue("denial returns", denied in 0 until source.length)
        assertTrue("a non-security failure returns", broken in 0 until source.length)
        assertTrue("the fallback is after the denial branch", denied < fallback)
        assertTrue("the fallback is after the broken branch", broken < fallback)
        assertEquals("exactly one kernel-direct call site", 1,
            Regex("request_kernel_direct_root\\(caller_uid").findAll(source).count())
        // The request carries no secret and runs nothing itself.
        for (needle in listOf("token", "suToken", "secret", "nonce")) {
            assertFalse("the kernel request carries no $needle",
                block.lowercase().contains(needle.lowercase()))
        }
        for (needle in listOf("execv(", "execl(", "system(", "fork(")) {
            assertFalse("the fallback only asks for credentials, no $needle",
                block.contains(needle))
        }
    }

    @Test
    fun `the client and kernel state the same ABI v3 numbers`() {
        val abi = text(clientAbi)
        val kernelSource = codeOf(kernel)
        val builderSource = text(builder)

        fun value(pattern: String, source: String): String {
            val match = Regex(pattern).find(source)
            requireNotNull(match) { "pattern not found: $pattern" }
            return match.groupValues[1]
        }

        val option = value("L3_PRCTL_OPTION\\s*=\\s*(\\d+)", abi)
        val op = value("L3_OP_APP_SU\\s*=\\s*(\\d+)u", abi)
        val tagLo = value("L3_APP_SU_TAG_LO\\s*=\\s*(0x[0-9a-fA-F]+)u", abi)
        val tagHi = value("L3_APP_SU_TAG_HI\\s*=\\s*(0x[0-9a-fA-F]+)u", abi)
        val opOrigin = value("L3_OP_CLAIM_ORIGIN\\s*=\\s*(\\d+)u", abi)
        val originLo = value("L3_ORIGIN_TAG_LO\\s*=\\s*(0x[0-9a-fA-F]+)u", abi)
        val originHi = value("L3_ORIGIN_TAG_HI\\s*=\\s*(0x[0-9a-fA-F]+)u", abi)
        val version = value("L3_ABI_VERSION\\s*=\\s*(\\d+)u", abi)
        assertEquals("PR_SET_DUMPABLE", "4", option)
        assertEquals("5", op)
        assertEquals("6", opOrigin)
        assertEquals(4, version.toInt())
        // Kernel source states the same constants.
        assertTrue("kernel option 4",
            kernelSource.contains("#define MAPLESU_L3_OPTION\t4u"))
        assertTrue("kernel op 5",
            kernelSource.contains("#define MAPLESU_L3_OP_APP_SU\t5u"))
        assertTrue("kernel tag lo",
            kernelSource.contains("#define MAPLESU_L3_APP_SU_TAG_LO\t0x53555041u"))
        assertTrue("kernel tag hi",
            kernelSource.contains("#define MAPLESU_L3_APP_SU_TAG_HI\t0x4d535533u"))
        assertTrue("kernel op 6",
            kernelSource.contains("#define MAPLESU_L3_OP_ORIGIN\t6u"))
        assertTrue("kernel origin tag lo",
            kernelSource.contains("#define MAPLESU_L3_ORIGIN_TAG_LO\t0x4f524947u"))
        assertTrue("kernel origin tag hi",
            kernelSource.contains("#define MAPLESU_L3_ORIGIN_TAG_HI\t0x2d33554du"))
        assertTrue("kernel ABI version 4",
            kernelSource.contains("#define MAPLESU_L3_ABI_VERSION\t4u"))
        assertEquals("0x53555041", tagLo)
        assertEquals("0x4d535533", tagHi)
        assertEquals("0x4f524947", originLo)
        assertEquals("0x2d33554d", originHi)
        // Builder table carries the same ABI record.
        assertTrue("builder schema v4",
            builderSource.contains("\"schema\": \"maplesu-l3-abi/4\""))
        assertTrue("builder op 5", builderSource.contains("\"opAppSu\": 5,"))
        assertTrue("builder op 6", builderSource.contains("\"opOrigin\": 6,"))
        assertTrue("builder option 5 tags",
            builderSource.contains("\"appSuTagLo\": 0x53555041,"))
        assertTrue("builder origin tags",
            builderSource.contains("\"originTagLo\": 0x4F524947,"))
        assertTrue("the builder names the boot-SDK authority",
            builderSource.contains("L3_APP_SU_ACCESSOR = \"msu_su_compat_uid_authorized\""))
    }

    @Test
    fun `the manager publishes the list and the client from one shared path`() {
        val compatibility = File(
            repoRoot,
            "manager/src/main/java/dev/maplesu/manager/runtime/HookSuCompatibility.kt",
        )
        val compat = File(
            repoRoot,
            "manager/src/main/java/dev/maplesu/manager/runtime/HookSuCompat.kt",
        )
        assertTrue("publication is part of the shared Hook prepare",
            text(compatibility).contains("HookSuCompat.publish(app)"))
        // One publication object, no carrier input in its signature.
        assertTrue("one publication entry",
            text(compat).contains("fun publish(context: Context): String?"))
        assertFalse("publication never takes a carrier",
            text(compat).contains("carrier"))
        // The delivered client is still the shipped runtime executable.
        val delivery = File(
            repoRoot,
            "manager/src/main/java/dev/maplesu/manager/runtime/SuDelivery.kt",
        )
        assertTrue("the client image is the packaged runtime executable",
            text(delivery).contains("libmaplesu_su.so"))
        // Every committed Hook decision refreshes the publication, so a revoke
        // (which the live endpoint already enforces per request) also replaces the
        // boot-scoped kernel list that the endpoint-independent fallback reads.
        val control = File(
            repoRoot,
            "manager/src/main/java/dev/maplesu/manager/runtime/authorization/SuperuserControl.kt",
        )
        val controlText = text(control)
        assertTrue("a committed decision redeploys the Hook publication",
            controlText.contains("RuntimeDeployment.start(context)"))
        assertTrue("the refresh is gated on the hook route",
            controlText.contains("HookRootExecutor.production(context).available()"))
    }
}
