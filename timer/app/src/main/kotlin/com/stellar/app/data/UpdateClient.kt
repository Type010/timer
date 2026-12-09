package com.stellar.app.data

import android.content.Context
import com.stellar.app.domain.UpdateInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * Public update check: GET /license/version?product_code=&current=
 * It is independent of the removed card-key activation path.
 */
class UpdateClient(@Suppress("UNUSED_PARAMETER") private val context: Context) {
    suspend fun check(currentVersion: String): UpdateInfo = withContext(Dispatchers.IO) {
        val query = "product_code=" + URLEncoder.encode(PRODUCT, "UTF-8") +
            "&current=" + URLEncoder.encode(currentVersion, "UTF-8")
        val connection = URL("$API/license/version?$query")
            .openConnection() as HttpURLConnection
        connection.connectTimeout = 10_000
        connection.readTimeout = 15_000
        connection.requestMethod = "GET"
        connection.setRequestProperty("Accept", "application/json")
        try {
            val code = connection.responseCode
            val text = (if (code >= 400) connection.errorStream else connection.inputStream)
                ?.use { it.readBytes() }
                ?.toString(StandardCharsets.UTF_8)
                .orEmpty()
            val root = runCatching { JSONObject(text) }.getOrElse {
                throw IllegalStateException("更新接口返回无效数据 (HTTP $code)")
            }
            if (!root.optBoolean("ok", false)) {
                val error = root.optString("error", "HTTP $code")
                val message = root.optString("message", "")
                throw IllegalStateException(if (message.isEmpty()) error else "$error · $message")
            }
            val data = root.getJSONObject("data")
            UpdateInfo(
                currentVersion = data.optString("current_version", currentVersion),
                latestVersion = data.optString("latest_version", ""),
                hasUpdate = data.optBoolean("has_update", false),
                forceUpdate = data.optBoolean("force_update", false),
                downloadUrl = data.optString("download_url", ""),
                notes = data.optString("notes", ""),
                publishedAt = data.optLong("published_at", 0L),
            )
        } finally {
            connection.disconnect()
        }
    }

    private companion object {
        const val API = "https://auth.mooe.top/api/v1"
        const val PRODUCT = "54693"
    }
}
