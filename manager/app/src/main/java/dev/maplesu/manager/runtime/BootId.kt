package dev.maplesu.manager.runtime

import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files

object BootId {
    private val UUID_PATTERN = Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

    @Volatile
    private var cachedProcBootId: String? = null

    @Volatile
    private var fallback: (() -> String?)? = null

    @JvmStatic
    fun registerFallback(provider: () -> String?) {
        fallback = provider
    }

    @JvmStatic
    fun isValid(value: String?): Boolean = value != null && UUID_PATTERN.matches(value)

    @JvmStatic
    fun readProc(): String? {
        cachedProcBootId?.let { return it }
        return try {
            val value = String(
                Files.readAllBytes(File("/proc/sys/kernel/random/boot_id").toPath()),
                StandardCharsets.US_ASCII,
            ).trim().lowercase()
            if (isValid(value)) {
                cachedProcBootId = value
                value
            } else {
                null
            }
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }

    @JvmStatic
    fun read(): String? = readProc()
        ?: fallback?.invoke()?.lowercase()?.takeIf(::isValid)
}
