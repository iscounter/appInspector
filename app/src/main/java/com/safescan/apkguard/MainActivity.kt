package com.safescan.apkguard

import android.app.Activity
import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val pickApkRequest = 4102
    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var reportView: TextView
    private lateinit var scanButton: Button
    private lateinit var shareButton: Button
    private var latestReport: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildScreen()
    }

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun buildScreen() {
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(22), dp(18), dp(22))
            setBackgroundColor(0xFFF4F6FA.toInt())
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(content)

        content.addView(TextView(this).apply {
            text = "SafeAPK Inspector"
            textSize = 27f
            setTextColor(0xFF172033.toInt())
            setTypeface(typeface, Typeface.BOLD)
        })
        content.addView(TextView(this).apply {
            text = "Offline APK static analysis • no install • no execution • no upload"
            textSize = 14f
            setTextColor(0xFF526078.toInt())
            setPadding(0, dp(6), 0, dp(18))
        })

        scanButton = Button(this).apply {
            text = "Choose APK and scan archive contents"
            isAllCaps = false
            setOnClickListener { chooseApk() }
        }
        content.addView(scanButton, matchWrap())

        shareButton = Button(this).apply {
            text = "Share last report"
            isAllCaps = false
            isEnabled = false
            setOnClickListener { shareReport() }
        }
        content.addView(shareButton, matchWrap())

        content.addView(infoCard(
            "Privacy guarantee",
            "The app reads only the APK you select using Android's file picker. It does not install or launch the APK. It does not request internet, SMS, contacts, photos, microphone, camera, Accessibility, Device Admin, or broad installed-app access. Reports stay on this device unless you choose Share."
        ), matchWrap().apply { topMargin = dp(10) })

        content.addView(TextView(this).apply {
            text = "Analysis report"
            textSize = 19f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(0xFF172033.toInt())
            setPadding(0, dp(20), 0, dp(8))
        })
        reportView = TextView(this).apply {
            text = "No APK selected yet. The scanner checks the manifest metadata plus strings in DEX, XML, assets, native libraries, and other APK archive entries."
            textSize = 13.5f
            setTextColor(0xFF29364B.toInt())
            setBackgroundColor(0xFFFFFFFF.toInt())
            setPadding(dp(14), dp(14), dp(14), dp(14))
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        content.addView(reportView, matchWrap())

        content.addView(TextView(this).apply {
            text = "Quick device-safety settings"
            textSize = 18f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(0xFF172033.toInt())
            setPadding(0, dp(20), 0, dp(6))
        })
        content.addView(settingsButton("Review Accessibility services", Settings.ACTION_ACCESSIBILITY_SETTINGS))
        content.addView(settingsButton("Review Android security settings", Settings.ACTION_SECURITY_SETTINGS))
        content.addView(settingsButton("Review app settings", Settings.ACTION_APPLICATION_SETTINGS))

        content.addView(infoCard(
            "Important limits",
            "This is a static analyzer, not a runtime sandbox or antivirus verdict. It can find indicators such as Telegram-token-shaped strings, Firebase hosts, URLs, IP addresses, upload-like paths, embedded DEX/APK/native files, and lock/wipe API names. It cannot prove that data was transmitted. For behavior/network testing use a disposable emulator with no personal accounts or files. Android does not let an ordinary app silently stop every other app, intercept a volume-button shortcut globally in the background, bypass an activated Device Admin, unlock the phone, or block a factory reset."
        ), matchWrap().apply { topMargin = dp(14) })

        content.addView(TextView(this).apply {
            text = "If a phone may be compromised: use a trusted second device to secure email/banking accounts, revoke unknown sessions, preserve scam messages as evidence, and seek official device support before resetting. Do not pay an extortionist or install a random unlocker app."
            textSize = 13f
            setTextColor(0xFF75521C.toInt())
            setBackgroundColor(0xFFFFF2D9.toInt())
            setPadding(dp(14), dp(12), dp(14), dp(12))
            setLineSpacing(dp(2).toFloat(), 1f)
        }, matchWrap().apply { topMargin = dp(12) })

        content.addView(TextView(this).apply {
            text = "SafeAPK Inspector • v2.1.0"
            textSize = 12f
            setTextColor(0xFF768196.toInt())
            gravity = Gravity.CENTER
            setPadding(0, dp(20), 0, 0)
        })

        page.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(page)
    }

    private fun chooseApk() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("application/vnd.android.package-archive", "application/octet-stream"))
        }
        try {
            startActivityForResult(intent, pickApkRequest)
        } catch (_: Exception) {
            Toast.makeText(this, "Could not open Android's file picker.", Toast.LENGTH_LONG).show()
        }
    }

    @Deprecated("This keeps the app free of extra AndroidX dependencies.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != pickApkRequest || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        scanButton.isEnabled = false
        shareButton.isEnabled = false
        scanButton.text = "Scanning locally…"
        reportView.text = "Copying the selected APK into private temporary storage, then inspecting it offline. Nothing is uploaded or executed."

        executor.execute {
            val temp = File(cacheDir, "selected-${System.currentTimeMillis()}.apk")
            val result = try {
                copySelectedFile(uri, temp)
                ApkAnalyzer(packageManager).analyze(temp).reportText
            } catch (error: Exception) {
                "Scan failed: ${error.message ?: error.javaClass.simpleName}\n\nThe file may be invalid, encrypted, damaged, or larger than this app's safe scan limit."
            } finally {
                temp.delete()
            }
            runOnUiThread {
                latestReport = result
                reportView.text = result
                scanButton.isEnabled = true
                scanButton.text = "Choose another APK"
                shareButton.isEnabled = true
            }
        }
    }

    private fun copySelectedFile(uri: Uri, destination: File) {
        var total = 0L
        val maxBytes = 250L * 1024L * 1024L
        val input = contentResolver.openInputStream(uri)
            ?: throw IllegalStateException("The selected file could not be opened")
        input.use { source ->
            destination.outputStream().use { target ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val count = source.read(buffer)
                    if (count < 0) break
                    total += count
                    require(total <= maxBytes) { "APK is larger than the 250 MB app limit" }
                    target.write(buffer, 0, count)
                }
            }
        }
        require(total > 0) { "The selected file is empty" }
    }

    private fun shareReport() {
        val report = latestReport ?: return
        val share = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "SafeAPK Inspector report")
            putExtra(Intent.EXTRA_TEXT, report)
        }
        startActivity(Intent.createChooser(share, "Share security report"))
    }

    private fun settingsButton(label: String, action: String): Button = Button(this).apply {
        text = label
        isAllCaps = false
        setOnClickListener {
            try {
                startActivity(Intent(action))
            } catch (_: Exception) {
                Toast.makeText(this@MainActivity, "This settings page is not available on this device.", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun infoCard(title: String, message: String): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(14), dp(12), dp(14), dp(12))
        setBackgroundColor(0xFFE5F3EC.toInt())
        addView(TextView(this@MainActivity).apply {
            text = title
            textSize = 15f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(0xFF214D3B.toInt())
        })
        addView(TextView(this@MainActivity).apply {
            text = message
            textSize = 13f
            setTextColor(0xFF214D3B.toInt())
            setPadding(0, dp(5), 0, 0)
            setLineSpacing(dp(2).toFloat(), 1f)
        })
    }

    private fun matchWrap(): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()
}
