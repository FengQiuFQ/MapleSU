package com.maplesu.core.data.repository

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.CancellationException
import dev.maplesu.manager.runtime.BoundedPageRead
import dev.maplesu.manager.runtime.PageReadDeadline
import com.maplesu.core.data.model.TemplateInfo
import com.maplesu.core.ksuApp
import com.maplesu.core.ui.util.getAppProfileTemplate
import com.maplesu.core.ui.util.listAppProfileTemplates
import com.maplesu.core.ui.util.setAppProfileTemplate
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject

class TemplateRepositoryImpl : TemplateRepository {

    companion object {
        private const val TAG = "TemplateRepository"
        private const val TEMPLATE_INDEX_URL = "https://kernelsu.org/templates/index.json"
        private const val TEMPLATE_URL = "https://kernelsu.org/templates/%s"
    }

    override suspend fun getTemplates(sync: Boolean): Result<List<TemplateInfo>> = withContext(Dispatchers.IO) {
        runCatching {
            val localTemplateIds = listAppProfileTemplates()
            Log.i(TAG, "localTemplateIds: $localTemplateIds")
            if (localTemplateIds.isEmpty() || sync) {
                fetchRemoteTemplates()
            }
            listAppProfileTemplates().mapNotNull { getTemplateInfoById(it) }
        }.onFailure { if (it is CancellationException) throw it }
    }

    override suspend fun importTemplates(jsonString: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val array = try {
                JSONArray(jsonString)
            } catch (e: Exception) {
                try {
                    val json = JSONObject(jsonString)
                    JSONArray().apply { put(json) }
                } catch (e: Exception) {
                    throw Exception("invalid templates: $jsonString")
                }
            }

            (0 until array.length()).forEach { i ->
                runCatching {
                    val template = array.getJSONObject(i)
                    val id = template.getString("id")
                    template.put("local", true)
                    setAppProfileTemplate(id, template.toString())
                }.onFailure { e ->
                    Log.e(TAG, "ignore invalid template: $array", e)
                }
            }
        }
    }

    override suspend fun exportTemplates(): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val templates = listAppProfileTemplates()
                .mapNotNull { getTemplateInfoById(it) }
                .filter { it.local }
            if (templates.isEmpty()) {
                throw Exception("No templates to export")
            }
            JSONArray(templates.map { it.toJSON() }).toString()
        }
    }

    override suspend fun getTemplate(id: String): Result<TemplateInfo> = withContext(Dispatchers.IO) {
        runCatching {
            getTemplateInfoById(id) ?: throw Exception("Template not found: $id")
        }
    }

    private suspend fun fetchRemoteText(url: String): String? = BoundedPageRead<String?>().read(url) {
        val call = ksuApp.okhttpClient.newCall(Request.Builder().url(url).build())
        call.timeout().deadlineNanoTime(PageReadDeadline.limitNanos(1_500L))
        call.execute().use { response ->
            if (response.isSuccessful) response.body.string() else null
        }
    }

    private suspend fun fetchRemoteTemplates() {
        runCatching {
            val indexJson = fetchRemoteText(TEMPLATE_INDEX_URL) ?: return
            val remoteTemplateIds = JSONArray(indexJson)
            Log.i(TAG, "fetchRemoteTemplates: $remoteTemplateIds")
            (0 until remoteTemplateIds.length()).forEach { i ->
                val id = remoteTemplateIds.getString(i)
                Log.i(TAG, "fetch template: $id")
                val templateJson = runCatching {
                    fetchRemoteText(TEMPLATE_URL.format(id))
                }.onFailure { if (it is CancellationException) throw it }
                    .getOrNull() ?: return@forEach
                Log.i(TAG, "template: $templateJson")

                // validate remote template
                runCatching {
                    val json = JSONObject(templateJson)
                    TemplateInfo.fromJSON(json)?.let {
                        // force local template
                        json.put("local", false)
                        setAppProfileTemplate(id, json.toString())
                    }
                }.onFailure {
                    Log.e(TAG, "ignore invalid template: $it", it)
                    return@forEach
                }
            }
        }.onFailure {
            if (it is CancellationException) throw it
            Log.e(TAG, "fetchRemoteTemplates: $it", it)
        }
    }

    private fun getTemplateInfoById(id: String): TemplateInfo? {
        return runCatching {
            TemplateInfo.fromJSON(JSONObject(getAppProfileTemplate(id)))
        }.onFailure {
            Log.e(TAG, "ignore invalid template: $it", it)
        }.getOrNull()
    }
}
