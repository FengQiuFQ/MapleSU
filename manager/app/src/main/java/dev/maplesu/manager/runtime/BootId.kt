package dev.maplesu.manager.runtime

import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files

object BootId {
    private val UUID_PATTERN = Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

    @JvmStatic
    fun isValid(value: String?): Boolean = value != null && UUID_PATTERN.matches(value)

    @JvmStatic
    fun read(): String? = try {
        val value = String(
            Files.readAllBytes(File("/proc/sys/kernel/random/boot_id").toPath()),
            StandardCharsets.US_ASCII,
        ).trim()
        if (isValid(value)) value
        else dev.maplesu.manager.runtime.ultra.UltraEnvironmentAutoSetup.hostBootIdFallback()
    } catch (_: IOException) {
        dev.maplesu.manager.runtime.ultra.UltraEnvironmentAutoSetup.hostBootIdFallback()
    }
}
