package dev.maplesu.manager.installer

import android.net.Uri
import android.os.Build
import android.os.Parcelable
import dev.maplesu.image.LenovoAvbSigner
import kotlinx.parcelize.Parcelize

/** Immutable per-attempt choices. Fingerprint detection is a convenience, not a prerequisite. */
@Parcelize
data class LenovoSigningOptions(
    val enabled: Boolean = false,
    val aosp: Boolean = false,
    val useVbmetaSystem: Boolean = false,
    val vbmeta: Uri? = null,
    val recovery: Uri? = null,
    val vbmetaSystem: Uri? = null,
) : Parcelable {
    fun mode(partition: String): LenovoAvbSigner.Mode = when (partition) {
        "boot" -> if (aosp) LenovoAvbSigner.Mode.AOSP else LenovoAvbSigner.Mode.CHAINED
        "init_boot" -> LenovoAvbSigner.Mode.NON_CHAINED
        else -> error("LENOVO_AVB_PARTITION_INVALID")
    }

    fun nonChainedContainer(): String = if (useVbmetaSystem || (vbmeta == null && vbmetaSystem != null))
        "vbmeta_system" else "vbmeta"

    fun requiredImages(partition: String): List<String> = when {
        !enabled -> emptyList()
        mode(partition) == LenovoAvbSigner.Mode.AOSP -> listOf("recovery", "vbmeta_system", "vbmeta")
        mode(partition) == LenovoAvbSigner.Mode.NON_CHAINED ->
            listOf(if (useVbmetaSystem) "vbmeta_system" else "vbmeta")
        else -> emptyList()
    }

    fun uri(name: String): Uri? = when (name) {
        "vbmeta" -> vbmeta
        "recovery" -> recovery
        "vbmeta_system" -> vbmetaSystem
        else -> null
    }

    fun fileInputsReady(partition: String): Boolean = when {
        !enabled -> true
        partition !in setOf("boot", "init_boot") -> false
        mode(partition) == LenovoAvbSigner.Mode.NON_CHAINED ->
            if (useVbmetaSystem) vbmetaSystem != null else (vbmeta != null || vbmetaSystem != null)
        else -> requiredImages(partition).all { uri(it) != null }
    }
}

private val LENOVO_HARDWARE_PROPS = listOf(
    "ro.product.vendor.manufacturer",
    "ro.product.odm.manufacturer",
    "ro.product.vendor_dlkm.manufacturer",
    "ro.product.system_dlkm.manufacturer",
    "ro.product.vendor.brand",
    "ro.product.odm.brand",
)

internal fun readLenovoSystemProperty(key: String): String = runCatching {
    val clazz = Class.forName("android.os.SystemProperties")
    (clazz.getMethod("get", String::class.java, String::class.java).invoke(null, key, "") as? String).orEmpty().trim()
}.getOrDefault("")

internal fun isLenovoHardware(
    fingerprint: String? = null,
    manufacturer: String? = runCatching { Build.MANUFACTURER }.getOrNull(),
    brand: String? = runCatching { Build.BRAND }.getOrNull(),
    propReader: (String) -> String = ::readLenovoSystemProperty,
): Boolean {
    if (fingerprint?.startsWith("LENOVO", ignoreCase = true) == true) return true
    if (listOf(manufacturer, brand).any { it?.startsWith("lenovo", ignoreCase = true) == true }) return true
    if (LENOVO_HARDWARE_PROPS.any { propReader(it).startsWith("lenovo", ignoreCase = true) }) return true
    if (propReader("ro.vendor.config.lgsi.hw.version").isNotBlank()) return true
    return false
}

internal fun lenovoFingerprint(fingerprint: String?): Boolean =
    fingerprint?.startsWith("LENOVO", ignoreCase = true) == true || isLenovoHardware(fingerprint = fingerprint)
