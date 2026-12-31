package com.miawav

import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

class MiawAgent(
    private val serverUrl: String,
    private val sharedToken: String
) {
    fun analyzeMetadata(
        fileName: String,
        sha256: String,
        size: Long,
        magic: String,
        entropy: Double,
        indicators: List<String>,
        permissions: String,
        hasAccessibility: Boolean = false,
        hasSmsAndOverlay: Boolean = false
    ): String {
        val url = URL("$serverUrl/analyze")
        val conn = url.openConnection() as HttpURLConnection
        conn.requestMethod = "POST"
        conn.connectTimeout = 10000
        conn.readTimeout = 15000
        conn.setRequestProperty("Content-Type", "application/json")
        if (sharedToken.isNotBlank()) {
            conn.setRequestProperty("X-Miaw-Token", sharedToken)
        }
        conn.doOutput = true

        val payload = JSONObject().apply {
            put("file", fileName)
            put("sha256", sha256)
            put("size", size)
            put("magic", magic)
            put("entropy", entropy)
            put("indicators", JSONArray(indicators))
            put("permissions", permissions)
            put("has_accessibility", hasAccessibility)
            put("has_sms_and_overlay", hasSmsAndOverlay)
        }

        conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
        val stream = if (conn.responseCode in 200..299) conn.inputStream else conn.errorStream
        return stream.bufferedReader().use { it.readText() }
    }
}
