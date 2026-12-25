package dev.maplesu.manager.compat

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Legacy storage keys and wire compatibility mappings retained for existing installations. */
object StoredInputs {
    const val RECOVERY_MAGIC = "MAPLESU-RK1"
    const val RECOVERY_SALT = "maplesu-pro-recovery-v1"
    const val CREDENTIAL_FILE = "skroot-credential.bin"
    const val CREDENTIAL_ALIAS_SUFFIX = ".skroot.credential.v1"
    const val BOOT_APK = "pairing.apk"
    const val BOOT_LIBRARY = "libmaplesu_pro_bridge.so"
    const val ENVIRONMENT_VERSION_FILE = "skroot.sdk.ver"
    const val CREDENTIAL_STEM = "skroot-credential"
    const val ENVIRONMENT_INPUT_TEST =
        "if [ -d /data/adb/maplesu ] || [ -e /data/adb/skroot_su_auth ] || ls -d /data/adb/*skroot* >/dev/null 2>&1; then echo YES; else echo NO; fi"
    const val IDENTITY_FAILURE_PREFIX = "(?:MAPLESU|SKROOT)"
    const val MODULE_TYPE = "SKROOT_PRO"
    const val ENVIRONMENT_GLOB = "/data/adb/*skroot*"
    const val ENVIRONMENT_NAME_PATTERN = "skroot"
    const val FLASH_DIRECTORY = "pro-flash"
    const val OPERATIONS_FILE = "pro-operations.jsonl"
    const val MODULE_EVIDENCE_FILE = "pro-module-evidence.jsonl"
    const val ACTIVATION_PREFIX = "pro-env-activation-"
    const val ACTIVATION_KIND = "pro-env-activation-evidence"

    val preferenceNames = mapOf(
        "maplesu-ultra" to "maplesu-pro",
        "maplesu-ultra-image-exports" to "maplesu-pro-image-exports",
        "maplesu-ultra-selfheal" to "maplesu-pro-selfheal",
        "ultra-auto-setup" to "pro-auto-setup",
        "ultra-env-identity" to "pro-env-identity",
        "ultra-env-upgrade" to "pro-env-upgrade",
        "ultra-idle-recovery" to "pro-idle-recovery",
        "ultra-identity-recovery" to "pro-identity-recovery",
    )

    private val sourceRoots = mapOf(
        "runtime/pro/" to "runtime/ultra/",
        "runtime/upstream-pro/" to "runtime/maplesu-sdk/",
    )

    fun sourcePath(value: String): String {
        val path = value.replace('\\', '/')
        val root = sourceRoots.keys.firstOrNull { path.startsWith(it) } ?: return path
        return sourceRoots.getValue(root) + path.removePrefix(root)
    }

    fun backend(value: String): String = when {
        value == "A_PRO" -> "A_ULTRA"
        value.startsWith("A_PRO:") -> "A_ULTRA:" + value.substringAfter(':')
        else -> value
    }

    fun receiptBackend(value: String): String = when (value) {
        "maplesu_pro", "skroot_pro" -> "maplesu_ultra"
        else -> value
    }

    fun error(value: String): String = when (value) {
        "ERR_SKROOT_ENV_NOT_INSTALL", "ERR_MAPLESU_ENV_NOT_INSTALL" -> "ERR_MAPLESU_ENV_UNPREPARED"
        else -> value
    }

    fun moduleType(value: String): String = if (value == MODULE_TYPE) "MAPLESU" else value

    fun operation(value: String): String =
        if (value.startsWith("PRO_")) "ULTRA_" + value.removePrefix("PRO_") else value

    fun control(raw: String): String {
        val root = Json.parseToJsonElement(raw) as? JsonObject ?: return raw
        return if (root.containsKey("transports") ||
            root.keys.containsAll(listOf("entries", "tombs", "policy", "revision"))
        ) normalize(root).toString() else raw
    }

    private fun normalize(element: JsonElement): JsonElement = when (element) {
        is JsonArray -> JsonArray(element.map(::normalize))
        is JsonObject -> {
            val transports = element.containsKey("a1") && element.containsKey("jailbreak")
            JsonObject(buildMap {
                for ((key, value) in element) {
                    val name = if (transports && key == "pro") "ultra" else key
                    if (name != key && element.containsKey(name)) continue
                    put(name, when {
                        key in setOf("backend", "writtenBy", "channel") && value is JsonPrimitive && value.isString ->
                            JsonPrimitive(backend(value.content))
                        key == "degraded" && value is JsonArray -> JsonArray(value.map { item ->
                            if (item is JsonPrimitive && item.isString) JsonPrimitive(backend(item.content))
                            else normalize(item)
                        })
                        else -> normalize(value)
                    })
                }
            })
        }
        else -> element
    }
}
