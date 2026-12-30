package dev.maplesu.manager.installer

import org.junit.Assert.assertThrows
import org.junit.Test

class VivoCompatibilityTest {
    @Test
    fun `ultra runtime verification accepts kernel-verified carrier without sysfs module param`() {
        val cleanModules = """
            maplesu_ultra_bridge 262144 1 - Live 0x0000000000000000
            vringh 32768 0 - Live 0x0000000000000000
        """.trimIndent()
        VivoCompatibilityStatus.requireActive("LITE", "KERNEL_VERIFIED", cleanModules)
    }

    @Test
    fun `ultra and normal runtime verification reject loaded vr module`() {
        val loadedVr = """
            vr 98304 0 - Live 0x0000000000000000
        """.trimIndent()
        assertThrows(IllegalStateException::class.java) {
            VivoCompatibilityStatus.requireActive("LITE", "KERNEL_VERIFIED", loadedVr)
        }
        assertThrows(IllegalStateException::class.java) {
            VivoCompatibilityStatus.requireActive(
                "KSU",
                "Feature: vr_filter (7)\nValue: 1\n",
                loadedVr,
            )
        }
    }

    @Test
    fun `ultra runtime verification rejects inactive status`() {
        assertThrows(IllegalStateException::class.java) {
            VivoCompatibilityStatus.requireActive("LITE", "INACTIVE", "")
        }
    }
}
