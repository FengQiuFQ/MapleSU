package dev.maplesu.manager.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Host test for the kernel standard-SU allowlist codec (ABI v2).
 *
 * <p>Covers the complete userspace contract the device path sends: entry/UID
 * validation, the bounded RESET/ADD/COMMIT sequence, the exact request bytes and
 * record version, the 256-byte per-entry path bound (a real nativeLibraryDir is
 * about 120 bytes), a fake kernel state machine that shows the authorised ->
 * denied -> revoked decision flow, and the fail-closed refusals (invalid entry,
 * duplicate UID, full list, wrong record version). The real kernel side is
 * driven by the C host test
 * (`jailbreak-providers/root-loader/tests/run_boot_sdk_sucompat_test.py`) and,
 * finally, by device acceptance.
 */
class HookSuCompatCodecTest {
    private fun entry(uid: Int, path: String = "/data/app/~~abc/dev.app-xyz/lib/arm64/su") =
        HookSuCompatCodec.Entry(uid, path)

    /** A path of exactly [total] ASCII bytes: absolute, no ambiguous segment, ends in /su. */
    private fun pathOfLength(total: Int): String {
        require(total >= 5)
        return "/" + "a".repeat(total - 4) + "/su"
    }

    @Test fun uidRangeMatchesTheKernelAbi() {
        assertTrue(HookSuCompatCodec.acceptedUid(10000))
        assertTrue(HookSuCompatCodec.acceptedUid(10123))
        assertTrue(HookSuCompatCodec.acceptedUid(99999))
        assertFalse(HookSuCompatCodec.acceptedUid(0))
        assertFalse(HookSuCompatCodec.acceptedUid(1000))
        assertFalse(HookSuCompatCodec.acceptedUid(9999))
        assertFalse(HookSuCompatCodec.acceptedUid(100000))
        assertFalse(HookSuCompatCodec.acceptedUid(-1))
    }

    @Test fun deliveredPathValidationIsTheKernelsRule() {
        assertTrue(HookSuCompatCodec.validEntry(entry(10123)))
        assertTrue(HookSuCompatCodec.validEntry(entry(10123, "/data/app/x/lib/arm64/su")))
        assertFalse("relative", HookSuCompatCodec.validEntry(entry(10123, "su")))
        assertFalse("no su component", HookSuCompatCodec.validEntry(entry(10123, "/data/app/x/sudo")))
        assertFalse("trailing slash", HookSuCompatCodec.validEntry(entry(10123, "/data/app/x/su/")))
        assertFalse("double slash", HookSuCompatCodec.validEntry(entry(10123, "/data/app//x/su")))
        assertFalse("dot segment", HookSuCompatCodec.validEntry(entry(10123, "/data/app/./x/su")))
        assertFalse("dotdot segment", HookSuCompatCodec.validEntry(entry(10123, "/data/app/../x/su")))
        assertFalse("control byte", HookSuCompatCodec.validEntry(entry(10123, "/data/app/x\u0000/su")))
        assertFalse("bad uid", HookSuCompatCodec.validEntry(entry(999)))
    }

    /**
     * ABI v2 carries the real installed library path. A modern install's
     * nativeLibraryDir path is about 120 bytes - the v1 96-byte field could not
     * carry it, which made every published entry a shortened, non-executable
     * fiction.
     */
    @Test fun realNativeLibraryDirPathFitsTheAbi() {
        val packageDirectory = "dev.maplesu.acceptance.su.arm64-" + "a".repeat(40) + "=="
        val real = "/data/app/~~" + "b".repeat(22) + "==/$packageDirectory/lib/arm64/su"
        assertTrue("real path length ${real.length}", real.length >= 120)
        assertTrue(real.length < HookSuCompatCodec.PATH_BYTES)
        assertTrue(HookSuCompatCodec.validEntry(entry(10678, real)))
        val requests = HookSuCompatCodec.replace(listOf(entry(10678, real)))!!
        assertEquals(real, requests.map(HookSuCompatCodec::decode)
            .flatMap { it.entries }.single().path)
    }

    @Test fun pathAtTheAbiBoundIsRefused() {
        assertTrue(HookSuCompatCodec.validEntry(
            entry(10123, pathOfLength(HookSuCompatCodec.PATH_BYTES - 1))))
        assertFalse("path at PATH_BYTES must not be representable",
            HookSuCompatCodec.validEntry(entry(10123, pathOfLength(HookSuCompatCodec.PATH_BYTES))))
        assertFalse("path over PATH_BYTES must not be representable",
            HookSuCompatCodec.validEntry(entry(10123, pathOfLength(HookSuCompatCodec.PATH_BYTES + 1))))
    }

    @Test fun emptyPublicationIsResetAndCommit() {
        val requests = HookSuCompatCodec.replace(emptyList())!!
        assertEquals(2, requests.size)
        val reset = HookSuCompatCodec.decode(requests[0])
        val commit = HookSuCompatCodec.decode(requests[1])
        assertEquals(HookSuCompatCodec.ACTION_RESET, reset.action)
        assertEquals(0, reset.count)
        assertEquals(HookSuCompatCodec.ACTION_COMMIT, commit.action)
        assertEquals(0, commit.count)
    }

    @Test fun publicationIsBoundedAndOrdered() {
        val entries = (0 until 9).map { entry(10100 + it) }.reversed()
        val requests = HookSuCompatCodec.replace(entries)!!
        assertEquals(4, requests.size) // RESET, ADD(8), ADD(1), COMMIT
        val decoded = requests.map(HookSuCompatCodec::decode)
        assertEquals(listOf(1, 2, 2, 3), decoded.map { it.action })
        assertEquals(listOf(0, 8, 1, 0), decoded.map { it.count })
        val published = decoded.flatMap { it.entries }
        assertEquals(entries.map { it.uid }.sorted(), published.map { it.uid })
        assertTrue(HookSuCompatCodec.replace((0 until 32).map { entry(10100 + it) }) != null)
        assertNull(HookSuCompatCodec.replace((0 until 33).map { entry(10100 + it) }))
    }

    @Test fun duplicateAndInvalidEntriesAreRefused() {
        assertNull(HookSuCompatCodec.replace(listOf(entry(10123), entry(10123))))
        assertNull(HookSuCompatCodec.replace(listOf(entry(10123, "relative/su"))))
        assertNull(HookSuCompatCodec.replace(listOf(entry(999))))
    }

    @Test fun requestBytesMatchTheKernelStructure() {
        val request = HookSuCompatCodec.request(
            HookSuCompatCodec.ACTION_ADD, listOf(entry(10123, "/data/app/x/su")),
        )
        assertEquals(
            HookSuCompatCodec.REQUEST_BYTES + HookSuCompatCodec.COMPAT_BYTES, request.size,
        )
        // 88-byte envelope + (16 + 8 * (8 + 256)) record.
        assertEquals(2216, request.size)
        val decoded = HookSuCompatCodec.decode(request)
        assertEquals(HookSuCompatCodec.ABI_VERSION, decoded.version)
        assertEquals(HookSuCompatCodec.SU_VERSION, decoded.compatVersion)
        assertEquals(2, HookSuCompatCodec.SU_VERSION)
        assertEquals(HookSuCompatCodec.COMMAND_SU_COMPAT, decoded.command)
        assertEquals(HookSuCompatCodec.ACTION_ADD, decoded.action)
        assertEquals(1, decoded.count)
        assertEquals(entry(10123, "/data/app/x/su"), decoded.entries.single())
        // The key field is never populated by this path and padding is zero.
        for (index in 32 until 88) assertEquals(0, request[index].toInt())
    }

    /**
     * A fake kernel: apply the exact published sequence (RESET drops the bank,
     * ADD fills it, COMMIT swaps it) and answer the exec decision. A record whose
     * version is not the v2 one is refused before it touches the bank - the same
     * fail-closed answer the real v1 kernel gives a v2 record.
     */
    private class FakeKernel {
        private var building = LinkedHashMap<Int, String>()
        private var published: Map<Int, String> = emptyMap()

        fun apply(request: ByteArray): Boolean {
            val decoded = HookSuCompatCodec.decode(request)
            if (decoded.compatVersion != HookSuCompatCodec.SU_VERSION) return false
            return when (decoded.action) {
                HookSuCompatCodec.ACTION_RESET -> {
                    building = LinkedHashMap()
                    true
                }
                HookSuCompatCodec.ACTION_ADD -> {
                    if (building.size + decoded.count > HookSuCompatCodec.MAX_ENTRIES) return false
                    for (item in decoded.entries) building[item.uid] = item.path
                    true
                }
                HookSuCompatCodec.ACTION_COMMIT -> {
                    published = HashMap(building)
                    true
                }
                else -> false
            }
        }

        /** The exec decision: does this UID get its client, and which path? */
        fun redirect(uid: Int): String? = published[uid]
    }

    @Test fun aWrongRecordVersionIsRefusedBeforeTheBankChanges() {
        val kernel = FakeKernel()
        val v1 = HookSuCompatCodec.request(
            HookSuCompatCodec.ACTION_RESET, emptyList(),
        )
        // Little-endian u32 record version lives right after the 88-byte envelope.
        v1[HookSuCompatCodec.COMPAT_OFFSET] = 1
        assertEquals(1, HookSuCompatCodec.decode(v1).compatVersion)
        assertFalse("a v1 record must be refused by a v2 kernel", kernel.apply(v1))
        assertTrue(kernel.apply(HookSuCompatCodec.request(
            HookSuCompatCodec.ACTION_RESET, emptyList())))
    }

    @Test fun grantedUidIsRedirectedAndUngrantedUidIsNot() {
        val kernel = FakeKernel()
        val granted = listOf(entry(10123), entry(10124))
        HookSuCompatCodec.replace(granted)!!.forEach { assertTrue(kernel.apply(it)) }
        assertEquals("/data/app/~~abc/dev.app-xyz/lib/arm64/su", kernel.redirect(10123))
        assertEquals("/data/app/~~abc/dev.app-xyz/lib/arm64/su", kernel.redirect(10124))
        assertNull(kernel.redirect(10125))
        assertNull(kernel.redirect(0))

        // Revoke 10123: a full replacement without it must remove the redirect.
        HookSuCompatCodec.replace(listOf(entry(10124)))!!.forEach { assertTrue(kernel.apply(it)) }
        assertNull(kernel.redirect(10123))
        assertEquals("/data/app/~~abc/dev.app-xyz/lib/arm64/su", kernel.redirect(10124))

        // Disabling every grant publishes the empty list: no UID is redirected.
        HookSuCompatCodec.replace(emptyList())!!.forEach { assertTrue(kernel.apply(it)) }
        assertNull(kernel.redirect(10124))
    }

    @Test fun anInterruptedPublicationLeavesThePublishedListInForce() {
        val kernel = FakeKernel()
        HookSuCompatCodec.replace(listOf(entry(10123)))!!.forEach { assertTrue(kernel.apply(it)) }
        assertEquals("/data/app/~~abc/dev.app-xyz/lib/arm64/su", kernel.redirect(10123))
        // Publication of the new list stops after RESET + ADD (the Manager aborts
        // on the first refusal). No COMMIT ran, so the old bank is what exec sees.
        val requests = HookSuCompatCodec.replace(listOf(entry(10124)))!!
        assertTrue(kernel.apply(requests[0])) // RESET
        assertTrue(kernel.apply(requests[1])) // ADD
        assertEquals("old publication survives an aborted replacement",
            "/data/app/~~abc/dev.app-xyz/lib/arm64/su", kernel.redirect(10123))
        assertNull(kernel.redirect(10124))
        // A complete replacement is what actually changes the answer.
        assertTrue(kernel.apply(requests[2])) // COMMIT
        assertNull(kernel.redirect(10123))
        assertEquals("/data/app/~~abc/dev.app-xyz/lib/arm64/su", kernel.redirect(10124))
    }

    @Test fun publicationIsDeterministic() {
        val entries = (0 until 5).map { entry(10100 + it) }
        assertEquals(
            HookSuCompatCodec.replace(entries)!!.map { it.toList() },
            HookSuCompatCodec.replace(entries.reversed())!!.map { it.toList() },
        )
    }

    @Test fun nativeResultIsSuccessOnlyOnZero() {
        assertTrue(NativeSuControl.applied(0))
        for (code in listOf(-22, -1, -5, -110, -13, 1, 126)) {
            assertFalse("code=$code", NativeSuControl.applied(code))
        }
    }

    @Test fun blockOwnsNoDurableArtefactOrLabel() {
        // The same no-trace contract the C host test asserts on the kernel block:
        // no mount, file, label or link may be created by the userspace half either.
        val source = java.io.File("manager/src/main/java/dev/maplesu/manager/runtime/HookSuCompatCodec.kt")
            .takeIf { it.isFile }
            ?: java.io.File("src/main/java/dev/maplesu/manager/runtime/HookSuCompatCodec.kt")
        assertTrue("codec source not found", source.isFile)
        val text = source.readText()
        for (token in listOf("mount(", "chcon", "security.selinux", "mkdir", "ln -s", "Symlink")) {
            assertFalse("codec must not create $token", text.contains(token))
        }
    }
}
