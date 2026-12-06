package com.safescan.apkguard

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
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
    private lateinit var deviceStatusView: TextView
    private lateinit var scanButton: Button
    private lateinit var shareButton: Button
    private var latestReport: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildScreen()
        refreshDeviceStatus()
        handleIncomingApk(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingApk(intent)
    }

    override fun onResume() {
        super.onResume()
        if (::deviceStatusView.isInitialized) refreshDeviceStatus()
    }

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun buildScreen() {
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(18))
            setBackgroundColor(0xFFF3F6FA.toInt())
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(content)

        content.addView(TextView(this).apply {
            text = "SAFEAPK INSPECTOR"
            textSize = 12f
            letterSpacing = 0.12f
            setTextColor(0xFF176B54.toInt())
            setTypeface(typeface, Typeface.BOLD)
        })
        content.addView(TextView(this).apply {
            text = "Protect your Android device"
            textSize = 27f
            setTextColor(0xFF142338.toInt())
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(4), 0, dp(4))
        })
        content.addView(TextView(this).apply {
            text = "Inspect suspicious APK files before installing them. Check powerful device access and review security settings."
            textSize = 14f
            setTextColor(0xFF5A687D.toInt())
            setPadding(0, 0, 0, dp(16))
            setLineSpacing(dp(2).toFloat(), 1f)
        })

        content.addView(sectionTitle("DEVICE SAFETY CHECK"))
        deviceStatusView = TextView(this).apply {
            text = "Checking enabled device services…"
            textSize = 13.5f
            setTextColor(0xFF24364B.toInt())
            setBackgroundColor(0xFFFFFFFF.toInt())
            setPadding(dp(14), dp(14), dp(14), dp(14))
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        content.addView(deviceStatusView, matchWrap())
        val refreshButton = secondaryButton("Refresh device check") { refreshDeviceStatus() }
        content.addView(refreshButton, matchWrap())

        content.addView(sectionTitle("REVIEW POWERFUL DEVICE ACCESS"))
        content.addView(settingsButton("Accessibility services", Settings.ACTION_ACCESSIBILITY_SETTINGS))
        content.addView(settingsButton("Device admin and security settings", Settings.ACTION_SECURITY_SETTINGS))
        content.addView(settingsButton("Notification access", Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        content.addView(settingsButton("VPN settings", Settings.ACTION_VPN_SETTINGS))
        content.addView(settingsButton("Special app access / installed apps", Settings.ACTION_APPLICATION_SETTINGS))
        content.addView(infoCard(
            "Why these settings matter",
            "A malicious app may ask the owner to enable Accessibility, Device Admin, notification access, or a VPN. This app can show currently enabled Accessibility services and active Device Admin components when Android exposes them. You must decide which entries you recognize and disable unwanted access in Android Settings."
        ), matchWrap().apply { topMargin = dp(8) })

        content.addView(sectionTitle("SCAN AN APK FILE"))
        scanButton = Button(this).apply {
            text = "Choose APK and run deep scan"
            isAllCaps = false
            setOnClickListener { chooseApk() }
        }
        content.addView(scanButton, matchWrap())
        shareButton = Button(this).apply {
            text = "Share scan report"
            isAllCaps = false
            isEnabled = false
            setOnClickListener { shareReport() }
        }
        content.addView(shareButton, matchWrap())

        content.addView(infoCard(
            "Private by design",
            "The scan runs on this device. The selected APK is never installed or launched. SafeAPK Inspector has no Internet permission and does not request SMS, contacts, photos, microphone, camera, Accessibility, Device Admin, or all-files access. Reports remain local unless you explicitly share them."
        ), matchWrap().apply { topMargin = dp(10) })

        content.addView(sectionTitle("APK ANALYSIS REPORT"))
        reportView = TextView(this).apply {
            text = "No APK selected. Choose an APK above, or use Share from a file manager and select SafeAPK Inspector. The scan checks Android manifest declarations and strings in DEX, XML, assets, native libraries, databases, and other archive entries."
            textSize = 13f
            setTextColor(0xFF29364B.toInt())
            setBackgroundColor(0xFFFFFFFF.toInt())
            setPadding(dp(14), dp(14), dp(14), dp(14))
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        content.addView(reportView, matchWrap())

        content.addView(infoCard(
            "What this scan cannot prove",
            "Static analysis finds indicators such as Telegram bot-token patterns, chat-ID-like values, Firebase endpoints, URLs/IPs, upload paths, Accessibility and Device Admin declarations, dynamic code loading, and embedded DEX/APK/native files. A match is not proof of malware or a real data upload; no match is not proof of safety. Confirm runtime behavior only in a disposable emulator with fake data."
        ), matchWrap().apply { topMargin = dp(12) })

        content.addView(infoCard(
            "If you are being extorted",
            "Do not pay or install a random unlocker. From a separate trusted device, secure your Google/email and banking accounts, revoke unknown sessions, preserve the extortion messages, and contact the device maker or a trusted repair/incident-response provider. Before a reset, consider whether evidence or local files need preserving."
        ), matchWrap().apply { topMargin = dp(10) })

        content.addView(TextView(this).apply {
            text = "SAFEAPK INSPECTOR • v2.2.0 • OFFLINE ANALYSIS"
            textSize = 11f
            setTextColor(0xFF768196.toInt())
            gravity = Gravity.CENTER
            setPadding(0, dp(20), 0, dp(8))
        })

        page.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(page)
    }

    private fun refreshDeviceStatus() {
        if (!::deviceStatusView.isInitialized) return
        val adminResult = runCatching {
            val manager = getSystemService(DEVICE_POLICY_SERVICE) as DevicePolicyManager
            manager.activeAdmins.orEmpty().map { it.flattenToShortString() }
        }
        val accessibilityRaw = runCatching {
            Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        }.getOrNull()
        val accessibility = accessibilityRaw.orEmpty()
            .split(':')
            .mapNotNull { ComponentName.unflattenFromString(it)?.flattenToShortString() }
            .distinct()

        val adminLines = when {
            adminResult.isFailure -> "Active Device Admins: Android did not expose this list to the app. Open Security settings to review it."
            adminResult.getOrNull().isNullOrEmpty() -> "Active Device Admins: none reported for this Android user."
            else -> "Active Device Admins (${adminResult.getOrNull()!!.size}):\n" + adminResult.getOrNull()!!.joinToString("\n") { "• $it" }
        }
        val accessibilityLines = when {
            accessibility.isEmpty() -> "Enabled Accessibility services: none reported."
            else -> "Enabled Accessibility services (${accessibility.size}):\n" + accessibility.joinToString("\n") { "• $it" }
        }
        deviceStatusView.text = buildString {
            appendLine("${Build.MANUFACTURER} ${Build.MODEL} • Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            appendLine()
            appendLine(adminLines)
            appendLine()
            appendLine(accessibilityLines)
            appendLine()
            append("This is a limited local check, not a full device malware scan. Android restricts what one app can inspect about other apps.")
        }
    }

    private fun chooseApk() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("application/vnd.android.package-archive", "application/octet-stream", "application/zip"))
        }
        try {
            startActivityForResult(intent, pickApkRequest)
        } catch (_: Exception) {
            Toast.makeText(this, "Could not open Android's file picker.", Toast.LENGTH_LONG).show()
        }
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != pickApkRequest || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        scanApkUri(uri)
    }

    @Suppress("DEPRECATION")
    private fun handleIncomingApk(incoming: Intent?) {
        val uri = when (incoming?.action) {
            Intent.ACTION_SEND -> if (Build.VERSION.SDK_INT >= 33) {
                incoming.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                incoming.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
            }
            else -> null
        }
        if (uri != null) scanApkUri(uri)
    }

    private fun scanApkUri(uri: Uri) {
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
                "Scan failed: ${error.message ?: error.javaClass.simpleName}\n\nThe file may not be a valid APK, may be encrypted or damaged, or may exceed this app's safe scan limit."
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

    private fun secondaryButton(label: String, action: () -> Unit): Button = Button(this).apply {
        text = label
        isAllCaps = false
        setOnClickListener { action() }
    }

    private fun sectionTitle(title: String): TextView = TextView(this).apply {
        text = title
        textSize = 12f
        letterSpacing = 0.08f
        setTypeface(typeface, Typeface.BOLD)
        setTextColor(0xFF176B54.toInt())
        setPadding(0, dp(18), 0, dp(8))
    }

    private fun infoCard(title: String, message: String): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(14), dp(12), dp(14), dp(12))
        setBackgroundColor(0xFFE7F3EE.toInt())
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
