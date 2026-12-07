package dev.maplesu.manager.runtime

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Cross-language contract for the Hook route's standard-SU publication, ABI v2.
 *
 * <p>The Manager half ([HookSuCompatCodec], [NativeSuControl], [SuDelivery],
 * [HookSuCompat]) and the kernel half (`boot_sdk_abi.h` + the `MSU_SU_COMPAT`
 * block in `maplesu_boot_sdk.c`) are two independent spellings of one wire
 * contract. Nothing at runtime compares them: a drift would show up on a device
 * as a publication that is accepted but never redirects. This test pins the
 * numbers and the shapes that make the device path work:
 *
 *  - the record version is 2 and one entry path is 256 bytes on both sides, and
 *    the JNI request buffer can carry the complete v2 record;
 *  - both exec entries are redirected (execve and path-based execveat), because
 *    Android launch paths can use either spelling;
 *  - delivery makes the client executable and names the failing stage, so
 *    "delivery failed" is never the whole receipt;
 *  - a delivered entry that exists but cannot execute is re-delivered instead of
 *    being published as if it were usable.
 *
 * <p>No device, image or partition is involved. Device acceptance is in
 * `.debug/r30-jailbreak-permissions-fix-r1/fix-hook-su-e2e/DEVICE-RUNBOOK.md`.
 */
class HookSuCompatV2SourceTest {

    private val repoRoot: File = sequenceOf(
        File("."), File(".."), File("../.."),
    ).map { it.absoluteFile.normalize() }
        .firstOrNull { File(it, "manager/src/main/java").isDirectory }
        ?: error("cannot locate the repository root from " + File(".").absolutePath)

    private val abiHeader = File(repoRoot, "jailbreak-providers/root-loader/boot_sdk_abi.h")
    private val kernelBlock = File(
        repoRoot, "jailbreak-providers/root-loader/module/maplesu_boot_sdk.c",
    )
    private val jni = File(repoRoot, "manager/src/main/cpp/maplesu_su.c")
    private val delivery = File(
        repoRoot, "manager/src/main/java/dev/maplesu/manager/runtime/SuDelivery.kt",
    )
    private val publication = File(
        repoRoot, "manager/src/main/java/dev/maplesu/manager/runtime/HookSuCompat.kt",
    )
    private val deployment = File(
        repoRoot, "manager/src/main/java/dev/maplesu/manager/runtime/RuntimeDeployment.kt",
    )

    private fun text(file: File): String {
        assertTrue("missing ${file.path}", file.isFile)
        return file.readText(Charsets.UTF_8)
    }

    private fun stripComments(source: String): String =
        source.replace(Regex("/\\*.*?\\*/", RegexOption.DOT_MATCHES_ALL), " ")
            .replace(Regex("//[^\\n]*"), " ")

    private fun codeOf(file: File): String = stripComments(text(file))

    private fun macroValue(source: String, name: String): String =
        Regex("#define\\s+$name\\s+([0-9]+)u").find(source)?.groupValues?.get(1)
            ?: error("missing #define $name")

    @Test
    fun `the record version and path bound are identical on both sides`() {
        val header = text(abiHeader)
        assertEquals("2", macroValue(header, "MSU_BOOT_SDK_SU_VERSION"))
        assertEquals("256", macroValue(header, "MSU_BOOT_SDK_SU_PATH_BYTES"))
        assertEquals(2, HookSuCompatCodec.SU_VERSION)
        assertEquals(256, HookSuCompatCodec.PATH_BYTES)
        assertEquals(
            "the kernel's entry struct is the codec's ENTRY_BYTES",
            4 + 4 + HookSuCompatCodec.PATH_BYTES,
            HookSuCompatCodec.ENTRY_BYTES,
        )
        assertEquals(
            "the kernel's record struct is the codec's COMPAT_BYTES",
            16 + 8 * HookSuCompatCodec.ENTRY_BYTES,
            HookSuCompatCodec.COMPAT_BYTES,
        )
    }

    @Test
    fun `the jni request buffer carries the complete v2 record`() {
        val source = codeOf(jni)
        val declared = Regex("#define\\s+MSU_CONTROL_REQUEST_MAX\\s+([0-9]+)u")
            .find(source)?.groupValues?.get(1)?.toInt()
            ?: error("MSU_CONTROL_REQUEST_MAX not found")
        val needed = HookSuCompatCodec.REQUEST_BYTES + HookSuCompatCodec.COMPAT_BYTES
        assertTrue("JNI buffer $declared must hold request+record $needed", declared >= needed)
        assertTrue(
            "the shim rejects a request shorter than the fixed envelope",
            source.contains("length < 88"),
        )
    }

    @Test
    fun `both exec spellings are redirected by the kernel block`() {
        val source = text(kernelBlock)
        val block = source.substring(
            source.indexOf("/* MSU_SU_COMPAT_BLOCK_START"),
            source.indexOf("/* MSU_SU_COMPAT_BLOCK_END */"),
        )
        val code = stripComments(block)
        assertTrue("execve redirect", code.contains("msu_su_compat_redirect("))
        assertTrue("execveat redirect", code.contains("msu_su_compat_redirect_execveat"))
        // execveat only redirects the path-based spelling and keeps the dirfd.
        assertTrue("AT_FDCWD gate", code.contains("MSU_SU_AT_FDCWD"))
        assertTrue("dirfd is never the substituted argument",
            code.contains("frame[0]") && code.contains("frame[4]"))
        // The second probe object and its registration live outside the extracted
        // block (they are boot-SDK bootstrap code), but both must exist.
        assertTrue("execveat probe object", source.contains("execveat_probe"))
        assertTrue("execveat symbol lookup", source.contains("\"__arm64_sys_execveat\""))
        assertTrue("the list is refused until both hooks are resident",
            code.contains("msu_su_hooks_ready"))
    }

    @Test
    fun `delivery makes the client executable and names the failing stage`() {
        val source = codeOf(delivery)
        assertTrue(
            "the client image must carry a DAC execute bit before publication",
            source.contains("chmod 0755"),
        )
        assertTrue(
            "the delivered target is verified executable",
            source.contains("test -x"),
        )
        assertTrue("the failing stage is echoed to stderr",
            source.contains("SU_DELIVER_FAILED stage="))
        for (stage in listOf(
            "stage=client-image-missing", "stage=source-image", "stage=target-directory",
            "stage=publish-link", "stage=verify",
        )) {
            assertTrue("stage $stage must name itself", source.contains(stage))
        }
        assertTrue("presence-of-link is not executability",
            source.contains("fun executablePresent("))
        // The hook route must not silently fall back to a transport it does not have.
        assertTrue("root transport is chosen from this boot's armed gate",
            source.contains("HookRootExecutor.production(context).available()"))
        assertTrue("the hook transport's stderr/detail is kept for the refusal reason",
            source.contains("RootRun(result.code, result.output, result.detail)"))
    }

    @Test
    fun `publication republishes an unexecutable image and reports the kernel's answer`() {
        val source = codeOf(publication)
        assertTrue(
            "an unexecutable delivered image is treated as not delivered",
            source.contains("SuDelivery.executablePresent("),
        )
        assertTrue(
            "the delivery failure reason carries the named stage",
            source.contains("HOOK_SU_COMPAT_DELIVER_FAILED:"),
        )
        assertTrue(
            "an older kernel's -EINVAL is the honest unsupported answer",
            source.contains("result == -22"),
        )
        assertTrue("the unsupported reason exists",
            source.contains("REASON_UNSUPPORTED"))
        val recordAt = source.indexOf("writeRecord(app, current)")
        val countAt = source.indexOf("lastPublishedCount = wanted.size")
        assertTrue(
            "the readiness count is published only after the list was accepted and recorded",
            recordAt >= 0 && countAt > recordAt,
        )
    }

    @Test
    fun `a deployment failure records its detail in the audit event`() {
        val source = codeOf(deployment)
        assertTrue(
            "the error audit line carries the bounded refusal detail",
            source.contains("decision = \"error\"") && source.contains("detail = message"),
        )
        assertTrue(
            "the reason keeps the stable leading code",
            source.contains("message.substringBefore(':')"),
        )
    }
}
