package dev.maplesu.manager.ultrakernel

import dev.maplesu.image.UltraInitBootProducer
import kotlinx.serialization.json.*
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.nio.file.Files

/** Target templates and reusable runtime components retain separate selection contracts. */
internal object UltraInitBootCatalog {
    private const val ROOT = "ultra-init-bridge"
    private val hash = Regex("[0-9a-f]{64}")
    private data class Entry(val manifest: String, val prefix: String, val target: String,
        val kernel: String, val proof: String, val proofHash: String)
    private data class ComponentEntry(val kmi: String, val architecture: String, val page: Int,
        val cfi: String, val manifest: String, val prefix: String, val generation: String)

    private val VENDOR_MODULE_DIRS = listOf(
        "/vendor/lib/modules",
        "/vendor_dlkm/lib/modules",
        "/system_dlkm/lib/modules",
        "/odm/lib/modules",
    )

    private fun normalizeKmi(value: String): String =
        value.trim().replace(Regex("-kg[0-9]+$"), "")

    fun detectVendorModulesKmi(open: (String) -> InputStream, dirs: List<String> = VENDOR_MODULE_DIRS): String? {
        val marker = "vermagic=".toByteArray(Charsets.US_ASCII)
        for (dirPath in dirs) {
            val files = runCatching {
                File(dirPath).listFiles()?.filter { it.isFile && it.name.endsWith(".ko") }
            }.getOrNull().orEmpty()
            for (ko in files.take(12)) {
                val matched = runCatching {
                    val bytes = ko.readBytes()
                    var idx = 0
                    var found: String? = null
                    outer@ while (idx <= bytes.size - marker.size) {
                        for (j in marker.indices) {
                            if (bytes[idx + j] != marker[j]) {
                                idx++
                                continue@outer
                            }
                        }
                        val start = idx + marker.size
                        var end = start
                        while (end < bytes.size && end - start < 160 && bytes[end] != 0.toByte()) end++
                        val token = String(bytes, start, end - start, Charsets.US_ASCII).trim().substringBefore(' ')
                        val parsed = dev.maplesu.image.KernelIdentity.kmiOfRelease(token)
                        if (parsed.isNotEmpty()) {
                            found = matchKmi(open, parsed) ?: normalizeKmi(parsed)
                            break@outer
                        }
                        idx = end + 1
                    }
                    found
                }.getOrNull()
                if (!matched.isNullOrEmpty()) return matched
            }
        }
        return null
    }

    @Suppress("UNUSED_PARAMETER")
    fun availableKmis(filesDir: File, open: (String) -> InputStream): List<String> =
        componentEntries(open).map { it.kmi }.distinct().sorted()

    fun matchKmi(open: (String) -> InputStream, releaseOrKmi: String): String? {
        val normalized = normalizeKmi(releaseOrKmi)
        if (normalized.isBlank()) return null
        val available = componentEntries(open).map { it.kmi }.distinct()
        if (available.isEmpty()) return null
        if (normalized.matches(Regex("android[0-9]+-[0-9]+\\.[0-9]+"))) {
            if (normalized in available) return normalized
            val series = normalized.substringAfter('-')
            return available.filter { it.substringAfter('-') == series }.singleOrNull()
        }
        val parsed = normalizeKmi(dev.maplesu.image.KernelIdentity.kmiOfRelease(normalized))
        if (parsed.isNotEmpty()) {
            if (parsed in available) return parsed
            val series = parsed.substringAfter('-')
            available.filter { it.substringAfter('-') == series }.singleOrNull()?.let { return it }
        }
        return available.filter { KernelSeries.same(normalized, it.substringAfter('-')) }.singleOrNull()
    }

    fun resolveKmi(filesDir: File, open: (String) -> InputStream, kmi: String,
        architecture: String? = null, pageSize: Int? = null, cfiMode: String? = null): UltraInitBootProducer.Artifact? {
        val normalized = normalizeKmi(kmi)
        check(normalized.matches(Regex("android[0-9]+-[0-9]+\\.[0-9]+"))) { "ULTRA_INIT_KMI_INVALID:$kmi" }
        val entries = componentEntries(open).filter {
            (architecture == null || it.architecture == architecture) &&
            (pageSize == null || it.page == pageSize) && (cfiMode == null || it.cfi == cfiMode)
        }
        val exact = entries.filter { it.kmi == normalized }
        val matches = exact.ifEmpty {
            val series = normalized.substringAfter('-')
            entries.filter { it.kmi.substringAfter('-') == series }
        }
        check(matches.size <= 1) { "ULTRA_INIT_KMI_COMPONENT_AMBIGUOUS:$kmi" }
        pruneStaleComponents(filesDir, entries)
        return matches.singleOrNull()?.let { loadComponent(filesDir, open, it) }
    }

    private fun pruneStaleComponents(filesDir: File, active: List<ComponentEntry>) {
        if (!filesDir.isDirectory) return
        val keep = active.map { "ultra-init-component-${it.manifest.ifEmpty { it.kmi }}" }.toSet()
        filesDir.listFiles()?.forEach { child ->
            if (child.name.startsWith("ultra-init-component-") && child.name !in keep) {
                runCatching { child.deleteRecursively() }
            }
        }
    }

    private fun componentEntries(open: (String) -> InputStream): List<ComponentEntry> {
        var legacyFallback = false
        val encoded = try { open("$ROOT/catalog-kmi.json").use { bounded(it, 262144) } }
            catch (_: FileNotFoundException) {
                legacyFallback = true
                try { open("$ROOT/catalog.json").use { bounded(it, 262144) } }
                catch (_: FileNotFoundException) { return emptyList() }
            }
        val catalog = json(encoded)
        if (legacyFallback && string(catalog, "schema") == "maplesu-init-bridge-catalog/1") return emptyList()
        check(string(catalog, "schema") == "maplesu-init-bridge-catalog/2") { "ULTRA_INIT_KMI_CATALOG_SCHEMA" }
        val generation = optionalDigest(catalog, "sourceGenerationSha256")
        val rows = catalog["components"] as? JsonArray ?: error("ULTRA_INIT_KMI_CATALOG_COMPONENTS")
        check(rows.size <= 64) { "ULTRA_INIT_KMI_CATALOG_COMPONENTS" }
        val identities = mutableSetOf<String>()
        val prefixes = mutableSetOf<String>()
        return rows.map { value ->
            val row = value as? JsonObject ?: error("ULTRA_INIT_KMI_CATALOG_ENTRY")
            val kmi = string(row, "kmi")
            val architecture = string(row, "architecture")
            val cfi = string(row, "cfiMode")
            val page = (row["pageSize"] as? JsonPrimitive)?.takeUnless { it.isString }?.intOrNull
                ?: error("ULTRA_INIT_KMI_CATALOG_PAGE")
            check(kmi.matches(Regex("android[0-9]+-[0-9]+\\.[0-9]+")) && architecture == "arm64" &&
                page in setOf(4096, 16384, 65536) && cfi in setOf("none", "kcfi", "legacy-lto-cfi")) {
                "ULTRA_INIT_KMI_CATALOG_IDENTITY"
            }
            val manifest = optionalDigest(row, "manifestSha256")
            val prefix = string(row, "prefix")
            check(prefix.matches(Regex("components/[A-Za-z0-9._-]+/"))) { "ULTRA_INIT_KMI_CATALOG_PREFIX" }
            check(identities.add("$kmi:$architecture:$page:$cfi") && prefixes.add(prefix)) {
                "ULTRA_INIT_KMI_CATALOG_DUPLICATE"
            }
            ComponentEntry(kmi, architecture, page, cfi, manifest, prefix, generation)
        }
    }

    private fun loadComponent(filesDir: File, open: (String) -> InputStream,
        entry: ComponentEntry): UltraInitBootProducer.Artifact {
        val directory = File(filesDir, "ultra-init-component-${entry.manifest.ifEmpty { entry.kmi }}")
        Files.createDirectories(directory.toPath())
        val mapped: (String) -> InputStream = { path ->
            check(path.startsWith("$ROOT/")) { "ULTRA_INIT_CATALOG_ASSET_PATH" }
            val relative = path.removePrefix("$ROOT/")
            val source = try { open("$ROOT/${entry.prefix}$relative") }
                catch (primary: FileNotFoundException) {
                    if (relative == "manifest.json") {
                        throw IOException("ULTRA_INIT_KMI_COMPONENT_ASSET_MISSING:${entry.prefix}$relative", primary)
                    }
                    try { open("$ROOT/$relative") }
                    catch (_: FileNotFoundException) {
                        throw IOException("ULTRA_INIT_KMI_COMPONENT_ASSET_MISSING:${entry.prefix}$relative", primary)
                    }
                }
            if (relative == "manifest.json" && entry.manifest.isNotEmpty()) {
                val bytes = source.use { bounded(it, 16384) }
                check(UltraKernelSpec.sha256(bytes) == entry.manifest) { "ULTRA_INIT_CATALOG_MANIFEST_HASH" }
                ByteArrayInputStream(bytes)
            } else source
        }
        val artifact = requireNotNull(UltraInitBootAssets.load(directory, mapped)) { "ULTRA_INIT_KMI_COMPONENT_MISSING" }
        val component = artifact.component
        check(artifact.isKmiComponent && component != null && component.kmi == entry.kmi &&
            component.architecture == entry.architecture && component.pageSize == entry.page && component.cfiMode == entry.cfi &&
            (entry.generation.isEmpty() || component.sourceGenerationSha256.isEmpty() ||
                component.sourceGenerationSha256 == entry.generation)) { "ULTRA_INIT_KMI_COMPONENT_IDENTITY" }
        return artifact
    }

    fun resolve(filesDir: File, open: (String) -> InputStream, pairedBoot: File,
        claimAssets: UltraKernelAssetSource? = null,
        resolver: (UltraInitBootProducer.Artifact, File, UltraKernelAssetSource?) -> UltraInitBootProducer.Artifact =
            UltraInitBootTargetResolver::resolve): UltraInitBootProducer.Artifact? {
        val encoded = try { open("$ROOT/catalog.json").use { bounded(it, 262144) } }
            catch (_: FileNotFoundException) { null }
        if (encoded == null) return UltraInitBootAssets.load(filesDir, open)?.let {
            resolver(it, pairedBoot, claimAssets)
        }
        val catalog = json(encoded)
        check(string(catalog, "schema") == "maplesu-init-bridge-catalog/1") { "ULTRA_INIT_CATALOG_SCHEMA" }
        val generation = optionalDigest(catalog, "sourceGenerationSha256")
        val default = digest(catalog, "defaultManifestSha256")
        val rows = catalog["variants"] as? JsonArray ?: error("ULTRA_INIT_CATALOG_VARIANTS")
        check(rows.size in 1..64) { "ULTRA_INIT_CATALOG_VARIANTS" }
        val entries = rows.map { value ->
            val row = value as? JsonObject ?: error("ULTRA_INIT_CATALOG_ENTRY")
            val rowGen = optionalDigest(row, "sourceGenerationSha256")
            check(generation.isEmpty() || rowGen.isEmpty() || rowGen == generation) { "ULTRA_INIT_CATALOG_GENERATION" }
            val manifest = digest(row, "manifestSha256")
            val prefix = string(row, "prefix")
            val proof = (row["proof"] as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()
            val proofHash = optionalDigest(row, "proofSha256")
            Entry(manifest, prefix, digest(row, "targetBootSha256"), digest(row, "kernelSha256"),
                proof, proofHash)
        }
        val targetHash = UltraKernelSpec.sha256(pairedBoot)
        val targetKernelHash = UltraKernelSpec.sha256(UltraKernelPlan.readKernel(pairedBoot))
        val ordered = entries.sortedWith(compareBy<Entry> { if (it.target == targetHash) 0 else 1 }
            .thenBy { if (it.kernel == targetKernelHash) 0 else 1 }
            .thenBy { if (it.manifest == default) 0 else 1 }.thenBy { it.manifest })
        val rejected = mutableListOf<String>()
        for (entry in ordered) {
            if (Thread.currentThread().isInterrupted) throw InterruptedIOException("ULTRA_INIT_CATALOG_CANCELLED")
            val privateDir = if (entry.prefix.isEmpty()) filesDir else File(filesDir, "ultra-init-catalog-${entry.manifest}")
            Files.createDirectories(privateDir.toPath())
            val mapped: (String) -> InputStream = { path ->
                check(path.startsWith("$ROOT/")) { "ULTRA_INIT_CATALOG_ASSET_PATH" }
                val relative = path.removePrefix("$ROOT/")
                val source = try { open("$ROOT/${entry.prefix}$relative") }
                    catch (error: FileNotFoundException) {
                        throw IOException("ULTRA_INIT_CATALOG_ASSET_MISSING:${entry.prefix}$relative", error)
                    }
                if (relative == "manifest.json") {
                    val bytes = source.use { bounded(it, 16384) }
                    check(UltraKernelSpec.sha256(bytes) == entry.manifest) { "ULTRA_INIT_CATALOG_MANIFEST_HASH" }
                    ByteArrayInputStream(bytes)
                } else source
            }
            val template = requireNotNull(UltraInitBootAssets.load(privateDir, mapped)) { "ULTRA_INIT_CATALOG_ARTIFACT_MISSING" }
            check(template.targetBootSha256 == entry.target && template.kernelSha256 == entry.kernel) {
                "ULTRA_INIT_CATALOG_TARGET_IDENTITY"
            }
            try {
                val resolved = resolver(template, pairedBoot, claimAssets)
                check(resolved.kernelSha256 == targetKernelHash) { "ULTRA_INIT_CATALOG_RESOLVED_KERNEL" }
                return resolved
            } catch (error: IllegalStateException) {
                val reason = error.message.orEmpty()
                if (!targetMismatch(reason)) throw error
                rejected += "${entry.manifest}:$reason"
            }
        }
        error("ULTRA_INIT_TARGET_ARTIFACT_UNAVAILABLE:" + rejected.joinToString(";"))
    }

    private fun targetMismatch(reason: String): Boolean = reason.startsWith("ULTRA_INIT_TARGET_") ||
        reason == "ULTRA_INIT_KEYLESS_TEMPLATE_REQUIRED" || reason.startsWith("ULTRA_INIT_TASK_PROFILE_TARGET_PROOFS:")

    private fun json(bytes: ByteArray): JsonObject = try {
        Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
    } catch (error: Exception) { throw IOException("ULTRA_INIT_CATALOG_JSON", error) }

    private fun string(row: JsonObject, name: String): String =
        (row[name] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: error("ULTRA_INIT_CATALOG_FIELD:$name")

    private fun digest(row: JsonObject, name: String): String = string(row, name).also {
        check(it.matches(hash)) { "ULTRA_INIT_CATALOG_HASH:$name" }
    }

    private fun optionalDigest(row: JsonObject, name: String): String {
        val raw = (row[name] as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf { it.isNotEmpty() } ?: return ""
        check(raw.matches(hash)) { "ULTRA_INIT_CATALOG_HASH:$name" }
        return raw
    }

    private fun bounded(input: InputStream, limit: Int): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(16384)
        while (true) {
            if (Thread.currentThread().isInterrupted) throw InterruptedIOException("ULTRA_INIT_CATALOG_CANCELLED")
            val count = input.read(buffer)
            if (count < 0) return output.toByteArray()
            if (count == 0 || count > limit - output.size()) throw IOException("ULTRA_INIT_CATALOG_SIZE")
            output.write(buffer, 0, count)
        }
    }
}
