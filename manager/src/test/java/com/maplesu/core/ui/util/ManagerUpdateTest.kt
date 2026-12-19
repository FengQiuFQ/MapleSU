package com.maplesu.core.ui.util

import com.maplesu.core.KernelVersion
import com.maplesu.core.ui.screen.home.HomeUiState
import com.maplesu.core.ui.screen.home.SystemInfo
import com.maplesu.core.ui.util.module.LatestVersionInfo
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class ManagerUpdateTest {
    private val download = "https://github.com/ayyko-wewe/MapleSU/releases/download/v5.1.10/MapleSU.apk"

    @Test fun usesMapleSuReleaseEndpointAndReadsKsuStyleAsset() {
        val requests = mutableListOf<String>()
        val client = response(200, release()) { requestUrl ->
            requests += requestUrl
        }
        assertEquals(LatestVersionInfo(50110, download, "## Changes\nUpdate fixture"), fetchLatestManagerVersion(client))
        assertEquals(listOf(MANAGER_NIGHTLY_UPDATE_URL, MANAGER_UPDATE_URL), requests)
    }

    @Test fun betaUsesFixedNightlyPointerAndRealArchiveApk() {
        val requests = mutableListOf<String>()
        val client = response(200, nightly()) { requests += it }
        assertEquals(
            LatestVersionInfo(100101, nightlyDownload, "Nightly fixture\n\nActual commit body", "Beta-2026-12-05-abcdef01"),
            fetchLatestManagerVersion(client),
        )
        assertEquals(listOf(MANAGER_NIGHTLY_UPDATE_URL), requests)
    }

    @Test fun nightlyUsesStrictVersionCodeComparisonEvenForTheSameCommit() {
        val latest = parseManagerNightly(nightly())
        assertTrue(homeState(latest, 100100).hasUpdate)
        assertFalse(homeState(latest, 100101).hasUpdate)
        assertFalse(homeState(latest, 100102).hasUpdate)
        val higher = JSONObject(nightly()).put("versionCode", 100103).toString()
        assertTrue(homeState(parseManagerNightly(higher), 100101).hasUpdate)
    }

    @Test fun unavailableOrMalformedNightlyKeepsStableFallback() {
        for ((status, body) in listOf(404 to "{}", 403 to "{}", 500 to "{}", 200 to "not json", 200 to "{}")) {
            val client = OkHttpClient.Builder().addInterceptor { chain ->
                val isNightly = chain.request().url.toString() == MANAGER_NIGHTLY_UPDATE_URL
                Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                    .code(if (isNightly) status else 200).message("fixture")
                    .body((if (isNightly) body else release()).toResponseBody()).build()
            }.build()
            assertEquals(50110, fetchLatestManagerVersion(client).versionCode)
        }
    }

    @Test fun nightlyRejectsMissingMetadataAndUnsupportedSchema() {
        for (field in listOf("schemaVersion", "channel", "versionCode", "versionName", "releaseTag", "commit", "builtAtUtc", "apk")) {
            val manifest = JSONObject(nightly()).apply { remove(field) }
            assertEquals(field, LatestVersionInfo(), parseManagerNightly(manifest.toString()))
        }
        for ((field, value) in listOf("schemaVersion" to 2, "channel" to "stable", "versionCode" to 0,
            "versionCode" to -1, "versionCode" to "100101", "versionCode" to 100101.5,
            "versionCode" to 2147483648L, "builtAtUtc" to "not a date",
            "versionName" to "Beta-2026-12-05-12345678", "releaseTag" to "nightly-2026-12-04-abcdef01")) {
            assertEquals("$field=$value", LatestVersionInfo(),
                parseManagerNightly(JSONObject(nightly()).put(field, value).toString()))
        }
    }

    @Test fun nightlyRejectsMalformedCommitAndApkMetadata() {
        val commit = JSONObject(nightly()).apply { getJSONObject("commit").put("sha", "abcdef01") }
        assertEquals(LatestVersionInfo(), parseManagerNightly(commit.toString()))
        for ((field, value) in listOf("sizeBytes" to 0, "sizeBytes" to "123", "sizeBytes" to 1.5,
            "sha256" to "bad", "name" to "kernel.zip", "name" to "../MapleSU.apk")) {
            val manifest = JSONObject(nightly()).apply { getJSONObject("apk").put(field, value) }
            assertEquals("$field=$value", LatestVersionInfo(), parseManagerNightly(manifest.toString()))
        }
    }

    @Test fun nightlyOnlyUsesBoundArchiveAssetFromTheMapleSuRepository() {
        for (url in listOf("", nightlyDownload.replace("https:", "http:"),
            nightlyDownload.replace("github.com", "example.com"),
            nightlyDownload.replace("ayyko-wewe/MapleSU", "OTHER/MapleSU"),
            nightlyDownload.replace("nightly-2026-12-05-abcdef01", "nightly"),
            nightlyDownload.replace("MapleSU.apk", "other.apk"),
            "$nightlyDownload?redirect=other", "$nightlyDownload#fragment",
            nightlyDownload.replace("github.com", "user@github.com"))) {
            val manifest = JSONObject(nightly()).apply { getJSONObject("apk").put("downloadUrl", url) }
            assertEquals(url, LatestVersionInfo(), parseManagerNightly(manifest.toString()))
        }
    }

    @Test fun stableFallbackAlsoRejectsOffRepositoryOrNonApkDownloadUrls() {
        for (url in listOf(download.replace("github.com", "example.com"),
            download.replace("ayyko-wewe/MapleSU", "OTHER/MapleSU"),
            download.replace(".apk", ".zip"), "$download?redirect=other")) {
            assertEquals(LatestVersionInfo(), parseManagerRelease(release(url = url)))
        }
    }

    @Test fun newerSameAndOlderVersionCodesUseExistingHomeComparison() {
        val latest = parseManagerRelease(release())
        assertTrue(homeState(latest, 50109).hasUpdate)
        assertFalse(homeState(latest, 50110).hasUpdate)
        assertFalse(homeState(latest, 50111).hasUpdate)
    }

    @Test fun acceptsPlainManagerApkAndMapleSuSemanticReleaseTag() {
        assertEquals(50110, parseManagerRelease(release(name = "manager-release.apk")).versionCode)
        assertEquals(50110, parseManagerRelease(release(name = "MapleSU-5.1.10-release.apk", tag = "5.1.10")).versionCode)
    }

    @Test fun ksuAssetVersionCodeTakesPrecedenceOverReleaseTag() {
        assertEquals(50110, parseManagerRelease(release(tag = "v99.9.9")).versionCode)
    }

    @Test fun noReleaseRateLimitServerFailureAndMalformedResponseStaySilent() {
        for (code in listOf(404, 403, 500)) {
            assertEquals(LatestVersionInfo(), fetchLatestManagerVersion(response(code, "{}")))
        }
        assertEquals(LatestVersionInfo(), fetchLatestManagerVersion(response(200, "not json")))
        val client = OkHttpClient.Builder().addInterceptor { throw IOException("offline fixture") }.build()
        assertEquals(LatestVersionInfo(), fetchLatestManagerVersion(client))
    }

    @Test fun releaseWithoutApkOrUrlHasNoUpdate() {
        assertEquals(LatestVersionInfo(), parseManagerRelease(release(name = "kernel.zip")))
        assertEquals(LatestVersionInfo(), parseManagerRelease(release(url = "")))
        assertEquals(LatestVersionInfo(), parseManagerRelease("{}"))
    }

    @Test fun draftAndPrereleaseAreExcludedLikeTheLatestReleaseEndpoint() {
        for (flag in listOf("draft", "prerelease")) {
            val body = JSONObject(release()).put(flag, true).toString()
            assertEquals(LatestVersionInfo(), parseManagerRelease(body))
        }
    }

    @Test fun invalidAndOverflowingVersionTagsDoNotInventAnUpdate() {
        for (tag in listOf("latest", "v5.1", "v5.100.1", "v9999999999999999999.1.1")) {
            assertEquals(LatestVersionInfo(), parseManagerRelease(release(name = "manager-release.apk", tag = tag)))
        }
    }

    private fun response(code: Int, body: String, onRequest: (String) -> Unit = {}): OkHttpClient =
        OkHttpClient.Builder().addInterceptor { chain ->
            onRequest(chain.request().url.toString())
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                .code(code).message("fixture").body(body.toResponseBody()).build()
        }.build()

    private fun release(
        name: String = "MapleSU_v5.1.10_50110-release.apk",
        tag: String = "v5.1.10",
        url: String = download,
    ) = JSONObject().put("tag_name", tag).put("body", "## Changes\nUpdate fixture")
        .put("assets", JSONArray().put(JSONObject().put("name", name).put("browser_download_url", url)))
        .toString()

    private val nightlyDownload =
        "https://github.com/ayyko-wewe/MapleSU/releases/download/nightly-2026-12-05-abcdef01/MapleSU.apk"

    private fun nightly() = JSONObject()
        .put("schemaVersion", 1).put("channel", "nightly").put("branch", "main")
        .put("releaseTag", "nightly-2026-12-05-abcdef01")
        .put("versionName", "Beta-2026-12-05-abcdef01").put("versionCode", 100101)
        .put("builtAtUtc", "2026-12-05T02:00:00Z")
        .put("commit", JSONObject().put("sha", "abcdef01".repeat(5))
            .put("subject", "Nightly fixture").put("body", "Actual commit body"))
        .put("apk", JSONObject().put("name", "MapleSU.apk").put("downloadUrl", nightlyDownload)
            .put("sizeBytes", 123456).put("sha256", "a".repeat(64)))
        .toString()

    private fun homeState(latest: LatestVersionInfo, installed: Long) = HomeUiState(
        kernelVersion = KernelVersion(6, 1, 0), ksuVersion = null, lkmMode = null,
        isLkmBundled = false, isManager = false, isManagerPrBuild = false, isKernelPrBuild = false,
        requiresNewKernel = false, requiresNewManager = false, isRootAvailable = false,
        isSafeMode = false, isLateLoadMode = false, checkUpdateEnabled = true,
        latestVersionInfo = latest, currentManagerVersionCode = installed,
        kernelUAPIVersion = null, managerUAPIVersion = 1,
        systemInfo = SystemInfo("6.1.0", "5.1.9 (50109)", "fixture", "fixture", "Enforcing", 0),
    )
}
