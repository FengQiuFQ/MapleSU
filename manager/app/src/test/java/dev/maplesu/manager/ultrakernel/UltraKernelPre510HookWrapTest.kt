package dev.maplesu.manager.ultrakernel

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UltraKernelPre510HookWrapTest {

    @Test
    fun isPre510StrictlySeparatesPre510From510To618() {
        for (rel in listOf("4.4.302-perf", "4.9.227-perf+", "4.14.190-perf", "4.19.157-perf+", "5.4.61-qgki-ga139308", "5.9.16")) {
            assertTrue("expected pre-5.10 for $rel", KernelSeries.isPre510(rel))
            assertTrue("expected dynamic range for $rel", KernelSeries.supportsDynamicRange(rel))
        }
        for (rel in listOf("5.10.237-android12-9", "5.15.194-android13-8", "6.1.118-android14", "6.6.89-android15", "6.12.23-android16", "6.18.0-android17")) {
            assertFalse("5.10–6.18 must never trigger pre-5.10 hook_wrap: $rel", KernelSeries.isPre510(rel))
            assertTrue("expected dynamic range for $rel", KernelSeries.supportsDynamicRange(rel))
        }
    }

    @Test
    fun relocateInstructionPreservesTargetsAcrossPcRelativeAndNonPcRelativeOps() {
        val origPc = 0x100000L
        val replayPc = 0x100400L

        // Non-PC-relative STP X29, X30, [SP, #-0x60]! stays identical
        val stp = 0xA9BA7BFD.toInt()
        assertEquals(stp, UltraKernelA64.relocateInstruction(stp, origPc, replayPc))
        assertTrue(UltraKernelA64Verify.isInstruction(stp))

        // B +0x200 -> exact original target (origPc + 0x200)
        val b = UltraKernelA64.encodeB(origPc, origPc + 0x200)
        val relB = UltraKernelA64.relocateInstruction(b, origPc, replayPc)
        assertEquals(UltraKernelA64.encodeB(replayPc, origPc + 0x200), relB)

        // BL +0x800 -> stays BL (bit 31 set) to exact original target
        val bl = UltraKernelA64.encodeBl(origPc, origPc + 0x800)
        val relBl = UltraKernelA64.relocateInstruction(bl, origPc, replayPc)
        assertEquals(UltraKernelA64.encodeBl(replayPc, origPc + 0x800), relBl)
        assertTrue(UltraKernelA64.isBl(relBl))

        // B.EQ +0x40
        val beq = UltraKernelA64.encodeBCond(UltraKernelA64.EQ, origPc, origPc + 0x40)
        val relBeq = UltraKernelA64.relocateInstruction(beq, origPc, replayPc)
        assertEquals(UltraKernelA64.encodeBCond(UltraKernelA64.EQ, replayPc, origPc + 0x40), relBeq)

        // CBZ X1, +0x80
        val cbz = UltraKernelA64.encodeCbz(1, origPc, origPc + 0x80, sf = true, nonZero = false)
        val relCbz = UltraKernelA64.relocateInstruction(cbz, origPc, replayPc)
        assertEquals(UltraKernelA64.encodeCbz(1, replayPc, origPc + 0x80, sf = true, nonZero = false), relCbz)

        // TBZ X0, #0, +0x80
        val tbz = 0x36000000 or ((0x80 / 4) shl 5) or 0
        val relTbz = UltraKernelA64.relocateInstruction(tbz, origPc, replayPc)
        assertTrue(UltraKernelA64Verify.isInstruction(relTbz))
        val expectedTbzTarget = origPc + 0x80
        val decodedTbzTarget = replayPc + UltraKernelA64.signExtend(((relTbz ushr 5) and 0x3FFF).toLong(), 14) * 4L
        assertEquals(expectedTbzTarget, decodedTbzTarget)

        // ADR X2, origPc + 0x100
        val adr = UltraKernelA64.encodeAdr(origPc, origPc + 0x100, 2)
        val relAdr = UltraKernelA64.relocateInstruction(adr, origPc, replayPc)
        assertEquals(origPc + 0x100, UltraKernelA64.decodeAdr(relAdr, replayPc))

        // ADRP X3, page(origPc + 0x20000)
        val adrp = UltraKernelA64.encodeAdrp(origPc, origPc + 0x20000, 3)
        val relAdrp = UltraKernelA64.relocateInstruction(adrp, origPc, replayPc)
        assertEquals(UltraKernelA64.encodeAdrp(replayPc, origPc + 0x20000, 3), relAdrp)

        // LDR X4, literal (+0x100)
        val ldrLit = 0x58000000 or ((0x100 / 4) shl 5) or 4
        val relLdrLit = UltraKernelA64.relocateInstruction(ldrLit, origPc, replayPc)
        assertTrue(UltraKernelA64Verify.isInstruction(relLdrLit))
        val decodedLdrTarget = replayPc + UltraKernelA64.signExtend(((relLdrLit ushr 5) and 0x7FFFF).toLong(), 19) * 4L
        assertEquals(origPc + 0x100, decodedLdrTarget)
    }

    @Test
    fun realNgki54BootImageGeneratesBaseHookWrapPlanIfPresent() {
        val ngki = listOf(File("../boot_research/NGKI/boot.img"), File("boot_research/NGKI/boot.img"))
            .firstOrNull { it.isFile } ?: return
        val kernel = UltraKernelPlan.readKernel(ngki)
        val release = UltraKernelSpec.releaseOf(kernel)
        assertTrue("expected 5.4 release, got $release", KernelSeries.isPre510(release))
        val plan = UltraKernelSpecGenerator().generate(kernel)
        assertEquals(release, plan.kernelRelease)
        assertTrue("expected non-empty patch records", plan.records.isNotEmpty())
        val execveHook = plan.records.firstOrNull { it.role == "do_execveat_common+0x0" }
        assertNotNull("expected execve hook record", execveHook)
        assertEquals(4, execveHook!!.replacement.size)
    }
}
