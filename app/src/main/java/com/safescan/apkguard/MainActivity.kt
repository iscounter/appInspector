package com.safescan.apkguard

import android.app.admin.DevicePolicyManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AccessibilityNew
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Assessment
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.DataUsage
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Smartphone
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.io.File
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.Executors

private enum class MainTab(val label: String, val icon: ImageVector) {
    HOME("Home", Icons.Outlined.Dashboard),
    APPS("Apps", Icons.Outlined.Apps),
    DEVICE("Device", Icons.Outlined.Smartphone),
    REPORTS("Reports", Icons.Outlined.Assessment),
    TRAFFIC("Traffic", Icons.Outlined.DataUsage)
}

data class AppResultUi(
    val appName: String,
    val packageName: String,
    val versionName: String,
    val riskLevel: String,
    val findingCount: Int,
    val isSystemApp: Boolean,
    val apkBytes: Long,
    val sha256: String,
    val summary: String,
    val reportText: String
)

data class TrafficResultUi(
    val label: String,
    val packages: List<String>,
    val uid: Int,
    val sentBytes: Long,
    val receivedBytes: Long
)

data class DeviceSnapshot(
    val manufacturer: String = "Android device",
    val model: String = "",
    val androidVersion: String = "",
    val admins: List<String> = emptyList(),
    val accessibilityServices: List<String> = emptyList()
)

data class InspectorUiState(
    val consentAccepted: Boolean = false,
    val consentPromptDismissed: Boolean = false,
    val scanning: Boolean = false,
    val completed: Int = 0,
    val total: Int = 0,
    val currentApp: String = "Waiting for scan",
    val appResults: List<AppResultUi> = emptyList(),
    val includeSystemApps: Boolean = false,
    val lastScanAt: String = "Not scanned yet",
    val scanMessage: String = "Your installed apps will be checked on this device.",
    val selectedTitle: String? = null,
    val selectedReport: String? = null,
    val usageAccessGranted: Boolean = false,
    val trafficLoading: Boolean = false,
    val trafficResults: List<TrafficResultUi> = emptyList(),
    val trafficMessage: String = "Allow Usage Access to see Android's historical per-app sent and received byte totals."
)

class MainActivity : ComponentActivity() {
    private val executor = Executors.newSingleThreadExecutor()
    private var uiState by mutableStateOf(InspectorUiState())
    private var deviceSnapshot by mutableStateOf(DeviceSnapshot())

    private val apkPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scanSelectedApk(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val consented = getSharedPreferences("safeapk", MODE_PRIVATE).getBoolean("installed_scan_consent", false)
        uiState = uiState.copy(consentAccepted = consented, usageAccessGranted = runCatching { NetworkUsageScanner(this).hasUsageAccess() }.getOrDefault(false))
        refreshDeviceSnapshot()

        setContent {
            SafeApkTheme {
                SafeApkApp(
                    state = uiState,
                    device = deviceSnapshot,
                    onScanInstalledApps = { scanInstalledApps() },
                    onPickApk = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream", "application/zip")) },
                    onOpenReport = { title, report -> uiState = uiState.copy(selectedTitle = title, selectedReport = report) },
                    onCloseReport = { uiState = uiState.copy(selectedTitle = null, selectedReport = null) },
                    onConsent = { accepted ->
                        getSharedPreferences("safeapk", MODE_PRIVATE).edit().putBoolean("installed_scan_consent", accepted).apply()
                        uiState = uiState.copy(consentAccepted = accepted, consentPromptDismissed = true)
                        if (accepted) scanInstalledApps()
                    },
                    onIncludeSystemApps = { include ->
                        uiState = uiState.copy(includeSystemApps = include)
                        if (uiState.consentAccepted) scanInstalledApps()
                    },
                    onRefreshDevice = { refreshDeviceSnapshot() },
                    onRefreshTraffic = { refreshTrafficUsage() },
                    onGrantUsageAccess = { openAndroidSettings(Settings.ACTION_USAGE_ACCESS_SETTINGS) },
                    onOpenSettings = { action -> openAndroidSettings(action) },
                    onShareReport = { title, report -> shareReport(title, report) }
                )
            }
        }

        val incomingApk = intent?.action == Intent.ACTION_SEND || intent?.action == Intent.ACTION_VIEW
        if (incomingApk) {
            handleIncomingIntent(intent)
        } else if (consented) {
            scanInstalledApps()
        }
    }

    override fun onResume() {
        super.onResume()
        refreshDeviceSnapshot()
        uiState = uiState.copy(usageAccessGranted = runCatching { NetworkUsageScanner(this).hasUsageAccess() }.getOrDefault(false))
        showNewInstallScanNoticeIfAvailable()
    }

    private fun showNewInstallScanNoticeIfAvailable() {
        val preferences = getSharedPreferences("safeapk", MODE_PRIVATE)
        val time = preferences.getLong(NewInstallScanWorker.KEY_LAST_NOTICE_AT, 0L)
        val seen = preferences.getLong("last_auto_scan_notice_seen_at", 0L)
        if (time <= seen) return
        val data = runCatching {
            org.json.JSONObject(preferences.getString(NewInstallScanWorker.KEY_LAST_NOTICE, "{}") ?: "{}")
        }.getOrNull() ?: return
        val title = data.optString("title", data.optString("package", "New app"))
        val report = data.optString("report", "No report was saved.")
        val risk = data.optString("risk", "REVIEW")
        uiState = uiState.copy(
            scanMessage = "Automatic post-install scan: $title • $risk",
            selectedTitle = title,
            selectedReport = report
        )
        preferences.edit().putLong("last_auto_scan_notice_seen_at", time).apply()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun handleIncomingIntent(incoming: Intent?) {
        if (incoming == null) return
        val uri: Uri? = when (incoming.action) {
            Intent.ACTION_SEND -> if (Build.VERSION.SDK_INT >= 33) {
                incoming.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                incoming.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
            }
            Intent.ACTION_VIEW -> incoming.data
            else -> null
        }
        if (uri != null) scanSelectedApk(uri)
    }

    private fun scanInstalledApps() {
        if (uiState.scanning || !uiState.consentAccepted) return
        uiState = uiState.copy(
            scanning = true,
            completed = 0,
            total = 0,
            currentApp = "Preparing installed-app inventory…",
            appResults = emptyList(),
            scanMessage = "Checking installed APKs locally. Unchanged apps reuse their private cached report; updated/new APKs are rescanned. No app is launched and no sample data is uploaded."
        )
        val includeSystem = uiState.includeSystemApps
        executor.execute {
            val results = runCatching {
                InstalledAppScanner(this).scanAll(includeSystem) { completed, total, current ->
                    runOnUiThread {
                        uiState = uiState.copy(completed = completed, total = total, currentApp = current)
                    }
                }
            }
            runOnUiThread {
                if (results.isSuccess) {
                    val apps = results.getOrDefault(emptyList()).map { item ->
                        AppResultUi(
                            item.appName, item.packageName, item.versionName, item.riskLevel,
                            item.findingCount, item.isSystemApp, item.apkBytes, item.sha256,
                            item.summary, item.reportText
                        )
                    }.sortedWith(compareBy<AppResultUi> { riskPriority(it.riskLevel) }.thenBy { it.appName.lowercase() })
                    val high = apps.count { it.riskLevel == "HIGH" }
                    val review = apps.count { it.riskLevel == "REVIEW" }
                    uiState = uiState.copy(
                        scanning = false,
                        completed = apps.size,
                        total = apps.size,
                        currentApp = "Scan complete",
                        appResults = apps,
                        lastScanAt = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date()),
                        scanMessage = "${apps.size} apps checked • $high high-impact • $review need review • unchanged APK reports reused from local cache"
                    )
                } else {
                    uiState = uiState.copy(
                        scanning = false,
                        scanMessage = "Scan failed: ${results.exceptionOrNull()?.message ?: "unknown error"}"
                    )
                }
            }
        }
    }

    private fun refreshTrafficUsage() {
        if (uiState.trafficLoading) return
        val scanner = NetworkUsageScanner(this)
        if (!runCatching { scanner.hasUsageAccess() }.getOrDefault(false)) {
            uiState = uiState.copy(
                usageAccessGranted = false,
                trafficMessage = "Usage Access is not enabled. Open Settings and allow SafeAPK Inspector, then return and refresh."
            )
            return
        }
        uiState = uiState.copy(
            trafficLoading = true,
            usageAccessGranted = true,
            trafficMessage = "Reading Android's historical per-app network counters for the last 24 hours…"
        )
        executor.execute {
            val result = runCatching { scanner.scanLast24Hours() }
            runOnUiThread {
                if (result.isSuccess) {
                    val snapshot = result.getOrThrow()
                    val rows = snapshot.usage.map { item ->
                        TrafficResultUi(item.label, item.packages, item.uid, item.sentBytes, item.receivedBytes)
                    }.filter { it.sentBytes > 0L || it.receivedBytes > 0L }
                    val available = snapshot.availableTransports.joinToString().ifBlank { "none" }
                    val unavailable = snapshot.unavailableTransports.joinToString()
                    val transportNote = if (unavailable.isBlank()) "" else " Unavailable counters: $unavailable."
                    val emptyNote = if (snapshot.availableTransports.isEmpty()) {
                        " Android did not provide counters for any queried network type; this is not proof of zero traffic."
                    } else {
                        ""
                    }
                    uiState = uiState.copy(
                        trafficLoading = false,
                        trafficResults = rows,
                        trafficMessage = "${rows.size} app UID(s) had non-zero counters in the last 24 hours. Sources queried: $available.$transportNote$emptyNote Android statistics may be delayed or bucketed."
                    )
                } else {
                    uiState = uiState.copy(
                        trafficLoading = false,
                        trafficMessage = "Could not read network usage: ${result.exceptionOrNull()?.message ?: "unknown error"}"
                    )
                }
            }
        }
    }

    private fun scanSelectedApk(uri: Uri) {
        if (uiState.scanning) {
            uiState = uiState.copy(scanMessage = "Wait for the installed-app scan to finish, then scan this APK.")
            return
        }
        uiState = uiState.copy(scanning = true, currentApp = "Inspecting selected APK…", scanMessage = "Copying the file into private temporary storage…")
        executor.execute {
            val temp = File(cacheDir, "selected-${System.currentTimeMillis()}.apk")
            val scan = runCatching {
                copySelectedFile(uri, temp)
                ApkAnalyzer(packageManager).analyze(temp)
            }
            temp.delete()
            runOnUiThread {
                uiState = uiState.copy(scanning = false)
                if (scan.isSuccess) {
                    val report = scan.getOrThrow()
                    uiState = uiState.copy(
                        currentApp = "Selected APK scan complete",
                        selectedTitle = report.appName,
                        selectedReport = report.reportText,
                        scanMessage = "Selected APK inspected locally. It was not installed or executed."
                    )
                } else {
                    uiState = uiState.copy(
                        currentApp = "Scan error",
                        scanMessage = "Could not scan selected APK: ${scan.exceptionOrNull()?.message ?: "invalid file"}"
                    )
                }
            }
        }
    }

    private fun copySelectedFile(uri: Uri, destination: File) {
        var total = 0L
        val maxBytes = 250L * 1024L * 1024L
        val input = contentResolver.openInputStream(uri) ?: throw IllegalStateException("Selected file could not be opened")
        input.use { source ->
            destination.outputStream().use { target ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val count = source.read(buffer)
                    if (count < 0) break
                    total += count
                    require(total <= maxBytes) { "APK is larger than the 250 MB scan limit" }
                    target.write(buffer, 0, count)
                }
            }
        }
        require(total > 0L) { "Selected file is empty" }
    }

    private fun refreshDeviceSnapshot() {
        val admins = runCatching {
            val manager = getSystemService(DevicePolicyManager::class.java)
            manager.activeAdmins.orEmpty().map { it.flattenToShortString() }
        }.getOrDefault(emptyList())
        val accessServices = Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            .orEmpty().split(':').mapNotNull { android.content.ComponentName.unflattenFromString(it)?.flattenToShortString() }.distinct()
        deviceSnapshot = DeviceSnapshot(
            manufacturer = Build.MANUFACTURER,
            model = Build.MODEL,
            androidVersion = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
            admins = admins,
            accessibilityServices = accessServices
        )
    }

    private fun openAndroidSettings(action: String) {
        runCatching { startActivity(Intent(action)) }
            .onFailure { uiState = uiState.copy(scanMessage = "That Settings page is not available on this device.") }
    }

    private fun shareReport(title: String, report: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "SafeAPK Inspector — $title")
            putExtra(Intent.EXTRA_TEXT, report)
        }
        startActivity(Intent.createChooser(intent, "Share report"))
    }

    private fun riskPriority(level: String): Int = when (level) {
        "HIGH" -> 0
        "REVIEW" -> 1
        "LOW" -> 2
        "UNSCANNED" -> 3
        else -> 4
    }
}

@Composable
private fun SafeApkTheme(content: @Composable () -> Unit) {
    val colors = lightColorScheme(
        primary = Color(0xFF126B56),
        onPrimary = Color.White,
        primaryContainer = Color(0xFFD7F3E8),
        secondary = Color(0xFF476176),
        background = Color(0xFFF5F7FA),
        surface = Color.White,
        surfaceVariant = Color(0xFFEAF0F4),
        error = Color(0xFFB3261E)
    )
    MaterialTheme(colorScheme = colors, content = content)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SafeApkApp(
    state: InspectorUiState,
    device: DeviceSnapshot,
    onScanInstalledApps: () -> Unit,
    onPickApk: () -> Unit,
    onOpenReport: (String, String) -> Unit,
    onCloseReport: () -> Unit,
    onConsent: (Boolean) -> Unit,
    onIncludeSystemApps: (Boolean) -> Unit,
    onRefreshDevice: () -> Unit,
    onRefreshTraffic: () -> Unit,
    onGrantUsageAccess: () -> Unit,
    onOpenSettings: (String) -> Unit,
    onShareReport: (String, String) -> Unit
) {
    var currentTab by androidx.compose.runtime.remember { mutableStateOf(MainTab.HOME) }
    val highCount = state.appResults.count { it.riskLevel == "HIGH" }
    val reviewCount = state.appResults.count { it.riskLevel == "REVIEW" }
    val unscannedCount = state.appResults.count { it.riskLevel == "UNSCANNED" }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            NavigationBar(containerColor = Color.White, windowInsets = WindowInsets.navigationBars) {
                MainTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = currentTab == tab,
                        onClick = { currentTab = tab },
                        icon = { androidx.compose.material3.Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label, fontSize = 11.sp) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier.fillMaxSize().padding(innerPadding).verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Header()
            when (currentTab) {
                MainTab.HOME -> HomeScreen(
                    state, highCount, reviewCount, unscannedCount,
                    onScanInstalledApps, onPickApk, onOpenReport
                )
                MainTab.APPS -> AppsScreen(state, onScanInstalledApps, onIncludeSystemApps, onOpenReport)
                MainTab.DEVICE -> DeviceScreen(device, onRefreshDevice, onOpenSettings)
                MainTab.REPORTS -> ReportsScreen(state, onOpenReport)
                MainTab.TRAFFIC -> TrafficScreen(state, onRefreshTraffic, onGrantUsageAccess)
            }
            Text(
                "SAFEAPK INSPECTOR  •  v2.4.2  •  LOCAL ANALYSIS",
                style = MaterialTheme.typography.labelSmall,
                color = Color(0xFF8793A2),
                modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp)
            )
        }
    }

    if (!state.consentAccepted && !state.consentPromptDismissed) {
        AlertDialog(
            onDismissRequest = { onConsent(false) },
            icon = { androidx.compose.material3.Icon(Icons.Outlined.Shield, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
            title = { Text("Turn on installed-app protection?") },
            text = {
                Text("SafeAPK will read the installed-app inventory and inspect each visible app's APK files locally. This is sensitive device information. App names, package IDs, APK contents and reports stay on this phone; nothing is uploaded. You can decline and still scan individual APK files.")
            },
            confirmButton = { TextButton(onClick = { onConsent(true) }) { Text("Agree & scan") } },
            dismissButton = { TextButton(onClick = { onConsent(false) }) { Text("Not now") } }
        )
    }

    if (state.selectedReport != null) {
        ReportDialog(
            title = state.selectedTitle ?: "Security report",
            report = state.selectedReport,
            onClose = onCloseReport,
            onShare = { onShareReport(state.selectedTitle ?: "APK report", state.selectedReport) }
        )
    }
}


@Composable
private fun ReportDialog(title: String, report: String, onClose: () -> Unit, onShare: () -> Unit) {
    var showTechnicalDetails by androidx.compose.runtime.remember(report) { mutableStateOf(false) }
    val risk = when {
        report.contains("AGGREGATED RISK: HIGH") || report.contains("OVERALL: HIGH-IMPACT") -> "HIGH"
        report.contains("AGGREGATED RISK: REVIEW") || report.contains("OVERALL: REVIEW") -> "REVIEW"
        report.contains("AGGREGATED RISK: UNSCANNED") || report.contains("STATUS: Not scanned") -> "UNSCANNED"
        report.contains("AGGREGATED RISK: LOW") || report.contains("OVERALL: LOWER-RISK") -> "LOW"
        else -> "CLEAR"
    }
    val explanation = when (risk) {
        "HIGH" -> "High-impact indicators were found. Review the exact permissions and code indicators below. This is a warning for investigation, not proof the app stole data."
        "REVIEW" -> "Some sensitive capabilities or suspicious patterns need a closer look. They can be legitimate features, so compare them with what this app should do."
        "LOW" -> "Only lower-impact indicators matched. Keep the app updated and check whether the features are expected."
        "UNSCANNED" -> "The APK could not be fully inspected. Do not treat an incomplete scan as a clean result."
        else -> "No configured static rule matched this APK. This does not prove the app is safe or that it never sends data."
    }
    val nextStep = when (risk) {
        "HIGH" -> "Do not grant new special access to this app until you understand the findings. Review Accessibility, Device Admin, Notification access and VPN settings."
        "REVIEW" -> "Check whether the app genuinely needs the permissions and services shown in the technical report. Prefer official app stores and the publisher's official download."
        "UNSCANNED" -> "Get a fresh APK from a trusted official source or inspect it in a disposable emulator. Do not install an unknown replacement or unlocker."
        else -> "Keep Play Protect enabled, install updates, and continue reviewing apps you install from outside trusted stores."
    }
    val evidenceLine = report.lineSequence().firstOrNull {
        it.startsWith("AGGREGATED FINDINGS:") || it.startsWith("FINDINGS (")
    } ?: "Finding total: not available"
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text(title, maxLines = 2, overflow = TextOverflow.Ellipsis) },
        text = {
            Column(Modifier.fillMaxWidth().height(500.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    RiskPill(risk)
                    Text(evidenceLine, style = MaterialTheme.typography.labelMedium, color = Color(0xFF68798B))
                }
                Card(colors = CardDefaults.cardColors(containerColor = when (risk) {
                    "HIGH" -> Color(0xFFFFEFED)
                    "REVIEW" -> Color(0xFFFFF5E4)
                    "UNSCANNED" -> Color(0xFFEDEFF2)
                    else -> Color(0xFFE8F4ED)
                }), shape = RoundedCornerShape(16.dp)) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("What this means", fontWeight = FontWeight.Bold, color = Color(0xFF263A4E))
                        Text(explanation, style = MaterialTheme.typography.bodySmall, color = Color(0xFF536578), lineHeight = 19.sp)
                    }
                }
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Recommended next step", fontWeight = FontWeight.Bold, color = Color(0xFF263A4E))
                    Text(nextStep, style = MaterialTheme.typography.bodySmall, color = Color(0xFF536578), lineHeight = 19.sp)
                }
                TextButton(onClick = { showTechnicalDetails = !showTechnicalDetails }) {
                    Text(if (showTechnicalDetails) "Hide technical evidence" else "View technical evidence")
                    Spacer(Modifier.width(4.dp))
                    androidx.compose.material3.Icon(Icons.Outlined.ChevronRight, contentDescription = null)
                }
                if (showTechnicalDetails) {
                    HorizontalDivider(color = Color(0xFFE4E9EE))
                    Text(report, style = MaterialTheme.typography.bodySmall, color = Color(0xFF354A5F), lineHeight = 17.sp)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onShare) {
                androidx.compose.material3.Icon(Icons.Outlined.Share, contentDescription = null)
                Spacer(Modifier.width(6.dp)); Text("Share report")
            }
        },
        dismissButton = { TextButton(onClick = onClose) { Text("Done") } }
    )
}

@Composable
private fun Header() {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(
            modifier = Modifier.size(46.dp).clip(RoundedCornerShape(15.dp))
                .background(Brush.linearGradient(listOf(Color(0xFF0E6B56), Color(0xFF184C70)))),
            contentAlignment = Alignment.Center
        ) {
            androidx.compose.material3.Icon(Icons.Outlined.Shield, contentDescription = null, tint = Color.White, modifier = Modifier.size(27.dp))
        }
        Column(Modifier.weight(1f)) {
            Text("SafeAPK Inspector", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, color = Color(0xFF172B3E))
            Text("Mobile threat protection", style = MaterialTheme.typography.bodySmall, color = Color(0xFF667689))
        }
        Surface(shape = CircleShape, color = Color(0xFFE0F3EA)) {
            Row(Modifier.padding(horizontal = 10.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(7.dp).clip(CircleShape).background(Color(0xFF14845D)))
                Spacer(Modifier.width(6.dp))
                Text("OFFLINE", style = MaterialTheme.typography.labelSmall, color = Color(0xFF126B56), fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun HomeScreen(
    state: InspectorUiState,
    highCount: Int,
    reviewCount: Int,
    unscannedCount: Int,
    onScan: () -> Unit,
    onPickApk: () -> Unit,
    onOpenReport: (String, String) -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFF102F43)),
        shape = RoundedCornerShape(24.dp)
    ) {
        Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("DEVICE SECURITY", color = Color(0xFF9BE1C2), style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
                    Spacer(Modifier.height(5.dp))
                    Text(
                        when {
                            state.scanning -> "Checking your apps…"
                            highCount > 0 -> "$highCount high-impact alerts"
                            state.appResults.isNotEmpty() && unscannedCount > 0 -> "Some apps need review"
                            state.appResults.isNotEmpty() -> "Scan completed"
                            else -> "Protection starts here"
                        },
                        color = Color.White, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold
                    )
                }
                Box(Modifier.size(58.dp).clip(CircleShape).background(Color(0xFF1B4D5B)), contentAlignment = Alignment.Center) {
                    if (state.scanning) CircularProgressIndicator(color = Color(0xFF9BE1C2), strokeWidth = 3.dp, modifier = Modifier.size(32.dp))
                    else androidx.compose.material3.Icon(Icons.Outlined.Security, contentDescription = null, tint = Color(0xFF9BE1C2), modifier = Modifier.size(31.dp))
                }
            }
            Text(
                when {
                    state.scanning -> "${state.completed.coerceAtMost(state.total)} of ${state.total} • ${state.currentApp}"
                    state.appResults.isNotEmpty() -> "Last checked: ${state.lastScanAt}"
                    else -> "Scan installed apps for risky permissions, control services, hidden endpoints and suspicious APK contents."
                },
                color = Color(0xFFD0DFE7), style = MaterialTheme.typography.bodySmall, lineHeight = 19.sp
            )
            if (state.scanning && state.total > 0) {
                LinearProgressIndicator(
                    progress = { (state.completed.toFloat() / state.total.toFloat()).coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth().height(6.dp).clip(CircleShape),
                    color = Color(0xFF85DDB8), trackColor = Color(0xFF315568)
                )
            }
            Button(
                onClick = onScan,
                enabled = !state.scanning && state.consentAccepted,
                modifier = Modifier.fillMaxWidth().height(52.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF9BE1C2), contentColor = Color(0xFF103C35)),
                shape = RoundedCornerShape(15.dp)
            ) {
                androidx.compose.material3.Icon(Icons.Outlined.Refresh, contentDescription = null)
                Spacer(Modifier.width(8.dp)); Text(if (state.appResults.isEmpty()) "Scan installed apps" else "Scan again", fontWeight = FontWeight.Bold)
            }
            OutlinedButton(
                onClick = onPickApk,
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(15.dp),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = Color.White)
            ) {
                androidx.compose.material3.Icon(Icons.Outlined.FolderOpen, contentDescription = null)
                Spacer(Modifier.width(8.dp)); Text("Inspect an APK file")
            }
        }
    }

    if (state.appResults.isNotEmpty()) {
        Row(horizontalArrangement = Arrangement.spacedBy(9.dp)) {
            MetricCard("Scanned", state.appResults.size.toString(), Color(0xFF1B6A85), Modifier.weight(1f))
            MetricCard("High", highCount.toString(), Color(0xFFB54236), Modifier.weight(1f))
            MetricCard("Review", (reviewCount + unscannedCount).toString(), Color(0xFF9A6718), Modifier.weight(1f))
        }
    } else {
        Card(colors = CardDefaults.cardColors(containerColor = Color.White), shape = RoundedCornerShape(20.dp)) {
            Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                androidx.compose.material3.Icon(Icons.Outlined.CheckCircle, contentDescription = null, tint = Color(0xFF167A5B), modifier = Modifier.size(27.dp))
                Spacer(Modifier.width(12.dp))
                Column {
                    Text("Local-first protection", fontWeight = FontWeight.SemiBold, color = Color(0xFF263A4E))
                    Text("No background data upload. No APK is launched.", style = MaterialTheme.typography.bodySmall, color = Color(0xFF6B7C8E))
                }
            }
        }
    }

    SectionHeading("Latest app findings", "${state.appResults.size} apps")
    if (state.appResults.isEmpty()) {
        EmptyCard("No scan report yet", "Agree to the installed-app scan to check your apps automatically whenever you open SafeAPK.")
    } else {
        state.appResults.take(4).forEach { result -> AppResultCard(result) { onOpenReport(result.appName, result.reportText) } }
    }
    if (state.scanMessage.isNotBlank()) {
        Text(state.scanMessage, style = MaterialTheme.typography.bodySmall, color = Color(0xFF6A798A))
    }
    Text("A static scan identifies indicators; it cannot confirm whether an app actually sent data. No result is a guarantee of safety.", style = MaterialTheme.typography.bodySmall, color = Color(0xFF7A8795), lineHeight = 18.sp)
}

@Composable
private fun AppsScreen(
    state: InspectorUiState,
    onScan: () -> Unit,
    onIncludeSystem: (Boolean) -> Unit,
    onOpenReport: (String, String) -> Unit
) {
    ScreenTitle("Installed apps", "App inventory and offline static inspection")
    Card(colors = CardDefaults.cardColors(containerColor = Color.White), shape = RoundedCornerShape(18.dp)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Include system apps", fontWeight = FontWeight.SemiBold, color = Color(0xFF263A4E))
                    Text("System apps can be numerous and take longer to inspect.", style = MaterialTheme.typography.bodySmall, color = Color(0xFF718093))
                }
                Switch(checked = state.includeSystemApps, onCheckedChange = onIncludeSystem, enabled = !state.scanning)
            }
            Button(onClick = onScan, enabled = !state.scanning && state.consentAccepted, modifier = Modifier.fillMaxWidth()) {
                androidx.compose.material3.Icon(Icons.Outlined.Refresh, contentDescription = null)
                Spacer(Modifier.width(8.dp)); Text(if (state.scanning) "Scanning…" else "Scan installed apps now")
            }
            if (state.scanning) {
                LinearProgressIndicator(
                    progress = { if (state.total > 0) state.completed.toFloat() / state.total else 0f },
                    modifier = Modifier.fillMaxWidth()
                )
                Text("${state.completed} / ${state.total} • ${state.currentApp}", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
    Text("${state.appResults.size} scan results • Last scan: ${state.lastScanAt}", style = MaterialTheme.typography.bodySmall, color = Color(0xFF718093))
    if (state.appResults.isEmpty()) EmptyCard("No apps scanned", "The first scan begins automatically after you consent to local inventory inspection.")
    state.appResults.forEach { result -> AppResultCard(result) { onOpenReport(result.appName, result.reportText) } }
    Text("System-app inspection is optional. The app inventory never leaves the device.", style = MaterialTheme.typography.bodySmall, color = Color(0xFF7A8795))
}

@Composable
private fun DeviceScreen(device: DeviceSnapshot, onRefresh: () -> Unit, onOpenSettings: (String) -> Unit) {
    ScreenTitle("Device safety", "Review powerful Android access settings")
    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF102F43)), shape = RoundedCornerShape(20.dp)) {
        Column(Modifier.padding(18.dp)) {
            Text("THIS DEVICE", color = Color(0xFF9BE1C2), style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(8.dp))
            Text("${device.manufacturer} ${device.model}", color = Color.White, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(device.androidVersion, color = Color(0xFFD0DFE7), style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(12.dp))
            OutlinedButton(onClick = onRefresh, colors = ButtonDefaults.outlinedButtonColors(contentColor = Color.White)) {
                androidx.compose.material3.Icon(Icons.Outlined.Refresh, contentDescription = null); Spacer(Modifier.width(8.dp)); Text("Refresh status")
            }
        }
    }
    DeviceAccessCard(
        title = "Device Admin",
        count = device.admins.size,
        detail = if (device.admins.isEmpty()) "No active Device Admin component was reported." else device.admins.joinToString("\n"),
        icon = Icons.Outlined.Settings,
        onOpen = { onOpenSettings(Settings.ACTION_SECURITY_SETTINGS) }
    )
    DeviceAccessCard(
        title = "Accessibility services",
        count = device.accessibilityServices.size,
        detail = if (device.accessibilityServices.isEmpty()) "No enabled Accessibility service was reported." else device.accessibilityServices.joinToString("\n"),
        icon = Icons.Outlined.AccessibilityNew,
        onOpen = { onOpenSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS) }
    )
    SettingsShortcut("Notification access", "Check apps allowed to read notifications", Icons.Outlined.WarningAmber) {
        onOpenSettings(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
    }
    SettingsShortcut("VPN settings", "Review active VPN profiles", Icons.Outlined.Security) {
        onOpenSettings(Settings.ACTION_VPN_SETTINGS)
    }
    SettingsShortcut("App special access", "Review usage access, overlays and unknown-app installs", Icons.Outlined.Settings) {
        onOpenSettings(Settings.ACTION_APPLICATION_SETTINGS)
    }
    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFFFFF4DE)), shape = RoundedCornerShape(18.dp)) {
        Text(
            "SafeAPK cannot disable another app's Device Admin, revoke permissions automatically, unlock a phone, or stop every app. Open Android Settings and disable only entries you do not recognize.",
            modifier = Modifier.padding(16.dp), color = Color(0xFF74501B), style = MaterialTheme.typography.bodySmall, lineHeight = 19.sp
        )
    }
}

@Composable
private fun TrafficScreen(
    state: InspectorUiState,
    onRefresh: () -> Unit,
    onGrantAccess: () -> Unit
) {
    ScreenTitle("Network activity", "Per-app data sent and received — last 24 hours")
    Card(colors = CardDefaults.cardColors(containerColor = Color.White), shape = RoundedCornerShape(18.dp)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                if (state.usageAccessGranted) "Usage Access enabled" else "Usage Access required",
                fontWeight = FontWeight.Bold,
                color = if (state.usageAccessGranted) Color(0xFF176A4E) else Color(0xFF8A5A00)
            )
            Text(
                "Android can report historical bytes sent (TX) and received (RX) by app UID. This is real device traffic accounting, but it does not reveal the destination domain, Telegram bot, or contents of encrypted HTTPS uploads.",
                style = MaterialTheme.typography.bodySmall,
                color = Color(0xFF617386),
                lineHeight = 19.sp
            )
            if (!state.usageAccessGranted) {
                Button(onClick = onGrantAccess, modifier = Modifier.fillMaxWidth()) {
                    Text("Open Usage Access settings")
                }
            } else {
                Button(onClick = onRefresh, enabled = !state.trafficLoading, modifier = Modifier.fillMaxWidth()) {
                    if (state.trafficLoading) CircularProgressIndicator(modifier = Modifier.size(17.dp), strokeWidth = 2.dp)
                    else androidx.compose.material3.Icon(Icons.Outlined.Refresh, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text(if (state.trafficLoading) "Reading traffic…" else "Refresh network activity")
                }
            }
        }
    }
    if (state.trafficMessage.isNotBlank()) {
        Text(state.trafficMessage, style = MaterialTheme.typography.bodySmall, color = Color(0xFF68798B))
    }
    if (state.trafficResults.isEmpty()) {
        EmptyCard(
            if (!state.usageAccessGranted) "No network counters available" else "No non-zero traffic rows",
            if (!state.usageAccessGranted) "Grant Usage Access above. Android will ask you to enable it manually." else "The last query returned no non-zero app counters. Read the status message above: Android may not have provided counters for one or more network types."
        )
    } else {
        SectionHeading("Apps ranked by data sent", "TX ↓")
        state.trafficResults.take(100).forEach { row ->
            Card(colors = CardDefaults.cardColors(containerColor = Color.White), shape = RoundedCornerShape(15.dp)) {
                Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Text(row.label, fontWeight = FontWeight.SemiBold, color = Color(0xFF263A4E))
                    Text(row.packages.joinToString(), style = MaterialTheme.typography.labelSmall, color = Color(0xFF8291A0))
                    Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                        Text("Sent  ${formatTrafficBytes(row.sentBytes)}", color = Color(0xFFB54236), style = MaterialTheme.typography.labelMedium)
                        Text("Received  ${formatTrafficBytes(row.receivedBytes)}", color = Color(0xFF285E88), style = MaterialTheme.typography.labelMedium)
                    }
                    if (row.packages.size > 1) {
                        Text("Shared Android UID: counters may include more than one package.", style = MaterialTheme.typography.labelSmall, color = Color(0xFF9A6718))
                    }
                }
            }
        }
    }
    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFFFFF4DE)), shape = RoundedCornerShape(16.dp)) {
        Text(
            "Important: high sent bytes can be normal for backups, video, chat, or cloud sync. These totals do not prove data theft. Domain-level monitoring requires a separate user-approved network monitor; encrypted HTTPS payloads remain unreadable without risky interception, which SafeAPK does not perform.",
            modifier = Modifier.padding(15.dp), color = Color(0xFF74501B), style = MaterialTheme.typography.bodySmall, lineHeight = 19.sp
        )
    }
}

private fun formatTrafficBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val units = listOf("KB", "MB", "GB", "TB")
    var value = bytes.toDouble() / 1024.0
    var unit = 0
    while (value >= 1024.0 && unit < units.lastIndex) {
        value /= 1024.0
        unit++
    }
    return String.format(java.util.Locale.US, "%.1f %s", value, units[unit])
}

@Composable
private fun ReportsScreen(state: InspectorUiState, onOpenReport: (String, String) -> Unit) {
    ScreenTitle("Security reports", "Findings ranked by impact")
    if (state.appResults.isEmpty()) {
        EmptyCard("No reports saved", "Scan installed apps or choose an APK file from Home to create a report.")
    } else {
        val high = state.appResults.count { it.riskLevel == "HIGH" }
        val review = state.appResults.count { it.riskLevel == "REVIEW" }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            MetricCard("High impact", high.toString(), Color(0xFFB54236), Modifier.weight(1f))
            MetricCard("Review", review.toString(), Color(0xFF9A6718), Modifier.weight(1f))
        }
        state.appResults.forEach { result -> AppResultCard(result) { onOpenReport(result.appName, result.reportText) } }
    }
}

@Composable
private fun ScreenTitle(title: String, subtitle: String) {
    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(title, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, color = Color(0xFF172B3E))
        Text(subtitle, style = MaterialTheme.typography.bodySmall, color = Color(0xFF68798B))
    }
}

@Composable
private fun SectionHeading(title: String, trailing: String) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = Color(0xFF263A4E), modifier = Modifier.weight(1f))
        Text(trailing, style = MaterialTheme.typography.labelSmall, color = Color(0xFF78889A))
    }
}

@Composable
private fun MetricCard(title: String, value: String, accent: Color, modifier: Modifier = Modifier) {
    Card(modifier, colors = CardDefaults.cardColors(containerColor = Color.White), shape = RoundedCornerShape(17.dp)) {
        Column(Modifier.fillMaxWidth().padding(13.dp)) {
            Text(value, style = MaterialTheme.typography.headlineMedium, color = accent, fontWeight = FontWeight.Bold)
            Text(title, style = MaterialTheme.typography.labelSmall, color = Color(0xFF718093))
        }
    }
}

@Composable
private fun AppResultCard(result: AppResultUi, onClick: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = Color.White),
        shape = RoundedCornerShape(17.dp)
    ) {
        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(43.dp).clip(RoundedCornerShape(13.dp)).background(Color(0xFFE8F2F0)), contentAlignment = Alignment.Center) {
                Text(result.appName.take(1).uppercase(), color = Color(0xFF126B56), fontWeight = FontWeight.Bold, fontSize = 18.sp)
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(result.appName, fontWeight = FontWeight.SemiBold, color = Color(0xFF24384B), maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(result.packageName, style = MaterialTheme.typography.labelSmall, color = Color(0xFF8391A0), maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(result.summary, style = MaterialTheme.typography.bodySmall, color = Color(0xFF65778A), maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
            Spacer(Modifier.width(8.dp))
            Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(5.dp)) {
                RiskPill(result.riskLevel)
                Text("${result.findingCount} signals", style = MaterialTheme.typography.labelSmall, color = Color(0xFF8491A0))
            }
            Spacer(Modifier.width(4.dp))
            androidx.compose.material3.Icon(Icons.Outlined.ChevronRight, contentDescription = "Open report", tint = Color(0xFF98A5B3))
        }
    }
}

@Composable
private fun RiskPill(level: String) {
    val (background, foreground, label) = when (level) {
        "HIGH" -> Triple(Color(0xFFFCE8E6), Color(0xFFB3261E), "HIGH")
        "REVIEW" -> Triple(Color(0xFFFFF2D9), Color(0xFF8A5A00), "REVIEW")
        "LOW" -> Triple(Color(0xFFE6F1FB), Color(0xFF285E88), "LOW")
        "UNSCANNED" -> Triple(Color(0xFFEDEFF2), Color(0xFF566372), "NOT SCANNED")
        else -> Triple(Color(0xFFE1F3E9), Color(0xFF176A4E), "NO MATCH")
    }
    Surface(color = background, shape = RoundedCornerShape(50)) {
        Text(label, modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp), color = foreground, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, fontSize = 9.sp)
    }
}

@Composable
private fun DeviceAccessCard(title: String, count: Int, detail: String, icon: ImageVector, onOpen: () -> Unit) {
    Card(colors = CardDefaults.cardColors(containerColor = Color.White), shape = RoundedCornerShape(18.dp)) {
        Column(Modifier.padding(15.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                androidx.compose.material3.Icon(icon, contentDescription = null, tint = Color(0xFF126B56), modifier = Modifier.size(24.dp))
                Spacer(Modifier.width(10.dp))
                Text(title, fontWeight = FontWeight.SemiBold, color = Color(0xFF263A4E), modifier = Modifier.weight(1f))
                RiskPill(if (count > 0) "REVIEW" else "CLEAR")
            }
            Text("$count enabled", style = MaterialTheme.typography.labelMedium, color = Color(0xFF68798B))
            Text(detail, style = MaterialTheme.typography.bodySmall, color = Color(0xFF617386), lineHeight = 18.sp)
            TextButton(onClick = onOpen) { Text("Review in Android Settings") }
        }
    }
}

@Composable
private fun SettingsShortcut(title: String, subtitle: String, icon: ImageVector, onClick: () -> Unit) {
    Card(modifier = Modifier.fillMaxWidth().clickable(onClick = onClick), colors = CardDefaults.cardColors(containerColor = Color.White), shape = RoundedCornerShape(16.dp)) {
        Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically) {
            androidx.compose.material3.Icon(icon, contentDescription = null, tint = Color(0xFF476176), modifier = Modifier.size(23.dp))
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(title, fontWeight = FontWeight.SemiBold, color = Color(0xFF263A4E))
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = Color(0xFF7A8998))
            }
            androidx.compose.material3.Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = Color(0xFF98A5B3))
        }
    }
}

@Composable
private fun EmptyCard(title: String, detail: String) {
    Card(colors = CardDefaults.cardColors(containerColor = Color.White), shape = RoundedCornerShape(18.dp)) {
        Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text(title, fontWeight = FontWeight.SemiBold, color = Color(0xFF263A4E))
            Text(detail, style = MaterialTheme.typography.bodySmall, color = Color(0xFF718093), lineHeight = 18.sp)
        }
    }
}
