package com.miawav

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private val bridge = NativeScannerBridge()
    private lateinit var logView: TextView
    private lateinit var scroll: ScrollView
    private lateinit var urlInput: EditText
    private lateinit var tokenInput: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(36, 36, 36, 36)
        }

        val title = TextView(this).apply {
            text = "Miaw AV v2.0 (Native C++ + AI Gate)"
            textSize = 20f
        }

        urlInput = EditText(this).apply {
            hint = "URL Server Kali (cth: http://192.168.1.10:5000)"
            setText("http://192.168.1.10:5000")
            setSingleLine(true)
        }

        tokenInput = EditText(this).apply {
            hint = "MIAW_TOKEN (sama persis kayak di Kali)"
            setSingleLine(true)
        }

        val permBtn = Button(this).apply {
            text = "1. Izin Akses Semua File"
            setOnClickListener { requestAllFilesAccess() }
        }

        val scanBtn = Button(this).apply {
            text = "2. Scan Download & WA Docs"
            setOnClickListener { startScan() }
        }

        logView = TextView(this).apply {
            text = "Siap. Set URL & Token dulu, lalu kasih izin file.\n"
            textSize = 13f
            setPadding(0, 20, 0, 0)
        }

        scroll = ScrollView(this).apply {
            addView(logView)
        }

        root.addView(title)
        root.addView(urlInput)
        root.addView(tokenInput)
        root.addView(permBtn)
        root.addView(scanBtn)
        root.addView(scroll, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
        ))

        setContentView(root)
    }

    private fun log(msg: String) {
        runOnUiThread {
            logView.append("$msg\n")
            scroll.post { scroll.fullScroll(ScrollView.FOCUS_DOWN) }
        }
    }

    private fun requestAllFilesAccess() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            if (Environment.isExternalStorageManager()) {
                log("[OK] Izin akses semua file sudah aktif.")
                return
            }
            try {
                val intent = Intent(
                    Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                    Uri.parse("package:$packageName")
                )
                startActivity(intent)
            } catch (_: Exception) {
                startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
            }
        } else {
            log("[INFO] Android < 11, aktifkan izin Storage lewat Setelan Aplikasi.")
        }
    }

    private fun sha256File(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(16384)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    private fun startScan() {
        val serverUrl = urlInput.text.toString().trim()
        val token = tokenInput.text.toString().trim()
        val agent = MiawAgent(serverUrl, token)
        val targets = listOf(
            File("/sdcard/Download"),
            File("/sdcard/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents/Private")
        )
        val exts = setOf("apk", "dex", "sh")

        log("\n=== MULAI SCAN ===")
        thread {
            var count = 0
            for (dir in targets) {
                if (!dir.exists() || !dir.canRead()) {
                    log("[SKIP] Tidak bisa baca: ${dir.path}")
                    continue
                }
                dir.walkTopDown().maxDepth(4).forEach { file ->
                    if (!file.isFile) return@forEach
                    if (file.extension.lowercase() !in exts) return@forEach
                    count++
                    try {
                        val rawJson = bridge.scanFileSignature(file.absolutePath)
                        val obj = JSONObject(rawJson)
                        if (obj.has("error")) {
                            log("[ERR] ${file.name}: ${obj.optString("error")}")
                            return@forEach
                        }
                        val size = obj.optLong("size", 0L)
                        val magic = obj.optString("magic", "other")
                        val entropy = obj.optDouble("entropy", 0.0)
                        val isEmpty = obj.optBoolean("is_empty", false)
                        val isEicar = obj.optBoolean("is_eicar", false)
                        val indArr = obj.optJSONArray("indicators")
                        val indicators = mutableListOf<String>()
                        if (indArr != null) {
                            for (i in 0 until indArr.length()) {
                                indicators.add(indArr.optString(i))
                            }
                        }
                        val sha = sha256File(file)
                        log("\n[*] ${file.name} (${size}B, $magic, ent=$entropy)")

                        val resp = agent.analyzeMetadata(
                            fileName = file.name,
                            sha256 = sha,
                            size = size,
                            magic = magic,
                            entropy = entropy,
                            isEmpty = isEmpty,
                            isEicar = isEicar,
                            indicators = indicators
                        )
                        log("    -> $resp")
                    } catch (e: Exception) {
                        log("[ERR] ${file.name}: ${e.javaClass.simpleName}: ${e.message}")
                    }
                }
            }
            log("\n[✓] Selesai. Total file .apk/.dex/.sh dicek: $count")
        }
    }
}
