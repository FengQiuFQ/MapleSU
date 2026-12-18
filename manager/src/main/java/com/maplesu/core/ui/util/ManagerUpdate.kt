package com.maplesu.core.ui.util

import com.maplesu.core.ui.util.module.LatestVersionInfo
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.URI
import java.time.Instant
import java.time.ZoneOffset

internal const val MANAGER_UPDATE_URL =
    "https://api.github.com/repos/ayyko-wewe/MapleSU/releases/latest"
internal const val MANAGER_NIGHTLY_UPDATE_URL =
    "https://github.com/ayyko-wewe/MapleSU/releases/download/update/update.json"

/** Beta follows the fixed Nightly pointer; unavailable metadata keeps the stable fallback. */
internal fun fetchLatestManagerVersion(client: OkHttpClient): LatestVersionInfo {
    for ((url, parser) in listOf(
        MANAGER_NIGHTLY_UPDATE_URL to ::parseManagerNightly,
        MANAGER_UPDATE_URL to ::parseManagerRelease,
    )) {
        val latest = runCatching {
            client.newCall(
                Request.Builder().url(url).header("Accept", "application/json").build(),
            ).execute().use { response ->
                if (response.isSuccessful) parser(response.body.string()) else LatestVersionInfo()
            }
        }.getOrDefault(LatestVersionInfo())
        if (latest.versionCode > 0) return latest
    }
    return LatestVersionInfo()
}

internal fun parseManagerNightly(body: String): LatestVersionInfo = runCatching {
    val manifest = JSONObject(body)
    require(manifest.opt("schemaVersion") == 1 && manifest.opt("channel") == "nightly")
    val code = manifest.opt("versionCode") as? Int ?: return@runCatching LatestVersionInfo()
    require(code > 0)
    val commit = manifest.getJSONObject("commit")
    val sha = commit.getString("sha")
    require(sha.matches(Regex("[0-9a-f]{40}")))
    val date = Instant.parse(manifest.getString("builtAtUtc")).atOffset(ZoneOffset.UTC).toLocalDate()
    val suffix = "$date-${sha.take(8)}"
    require(manifest.getString("releaseTag") == "nightly-$suffix")
    val versionName = manifest.getString("versionName")
    require(versionName == "Beta-$suffix")
    val apk = manifest.getJSONObject("apk")
    val name = apk.getString("name")
    require(name.endsWith(".apk") && name.length <= 255 &&
        name.none { it == '/' || it == '\\' || it.isISOControl() })
    val size = apk.opt("sizeBytes")
    require(size is Int && size > 0 || size is Long && size > 0)
    require(apk.getString("sha256").matches(Regex("[0-9a-f]{64}")))
    val url = apk.getString("downloadUrl")
    require(isManagerApkUrl(url))
    require(URI(url).path == "/ayyko-wewe/MapleSU/releases/download/nightly-$suffix/$name")
    val changelog = listOf(commit.optString("subject"), commit.optString("body"))
        .filter { it.isNotBlank() }.joinToString("\n\n")
    LatestVersionInfo(code, url, changelog, versionName)
}.getOrDefault(LatestVersionInfo())

private fun isManagerApkUrl(url: String): Boolean = runCatching {
    val uri = URI(url)
    val path = uri.path
    uri.scheme == "https" && uri.host.equals("github.com", ignoreCase = true) &&
        uri.rawUserInfo == null && uri.port == -1 && uri.rawQuery == null && uri.rawFragment == null &&
        path.startsWith("/ayyko-wewe/MapleSU/releases/download/") && path.endsWith(".apk") &&
        path.removePrefix("/ayyko-wewe/MapleSU/releases/download/").split('/').let {
            it.size == 2 && it.none { part -> part.isBlank() || part == "." || part == ".." }
        }
}.getOrDefault(false)

internal fun parseManagerRelease(body: String): LatestVersionInfo {
    val release = JSONObject(body)
    if (release.optBoolean("draft") || release.optBoolean("prerelease")) return LatestVersionInfo()
    val assets = release.optJSONArray("assets") ?: return LatestVersionInfo()
    val changelog = release.optString("body", "")
    val apkAssets = (0 until assets.length()).mapNotNull { assets.optJSONObject(it) }
        .filter { it.optString("name").endsWith(".apk") }
    // KSU publishes e.g. MapleSU_v5.1.10_50110-release.apk.
    for (asset in apkAssets) {
        val code = Regex("v(.+?)_(\\d+)-").find(asset.optString("name"))
            ?.groupValues?.get(2)?.toIntOrNull() ?: continue
        val url = asset.optString("browser_download_url")
        if (code > 0 && isManagerApkUrl(url)) return LatestVersionInfo(code, url, changelog)
    }
    // Also support plain manager-release.apk releases tagged with MapleSU's x.y.z version.
    val version = Regex("v?(\\d+)\\.(\\d+)\\.(\\d+)").matchEntire(release.optString("tag_name"))
        ?: return LatestVersionInfo()
    val (major, minor, patch) = version.destructured
    val parts = listOf(major, minor, patch).map { it.toLongOrNull() ?: return LatestVersionInfo() }
    if (parts[0] > Int.MAX_VALUE / 10_000 || parts[1] > 99 || parts[2] > 99) return LatestVersionInfo()
    val code = parts[0] * 10_000 + parts[1] * 100 + parts[2]
    if (code !in 1..Int.MAX_VALUE.toLong()) return LatestVersionInfo()
    val asset = apkAssets.firstOrNull { isManagerApkUrl(it.optString("browser_download_url")) }
        ?: return LatestVersionInfo()
    return LatestVersionInfo(code.toInt(), asset.getString("browser_download_url"), changelog)
}
