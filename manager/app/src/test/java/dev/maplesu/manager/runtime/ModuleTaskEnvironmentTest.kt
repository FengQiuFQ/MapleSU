package dev.maplesu.manager.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ModuleTaskEnvironmentTest {

    @Test
    fun exportsUapi7AndKernelVerCodeForZygiskNextCompatibility() {
        assertEquals(7, MapleSuRuntime.API_VERSION)

        val facts = ModuleTaskEnvironment.nonSdk(5, 2, 1, hook = false).toList()
        assertTrue(facts.contains("KSU=true"))
        assertTrue(facts.contains("KSU_UAPI_VER=7"))
        assertTrue(facts.contains("KSU_KERNEL_VER_CODE=32704"))
        assertTrue(facts.contains("KSU_VER_CODE=50201"))

        val env = linkedMapOf(
            "PATH" to "/system/bin",
            "KSU_UAPI_VER" to "0",
            "KSU_KERNEL_VER_CODE" to "0",
        )
        ModuleTaskEnvironment.replace(env, facts.toTypedArray())
        assertEquals("7", env["KSU_UAPI_VER"])
        assertEquals("32704", env["KSU_KERNEL_VER_CODE"])
        assertEquals("/system/bin", env["PATH"])
    }
}
