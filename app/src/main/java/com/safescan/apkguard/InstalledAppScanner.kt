package com.safescan.apkguard

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File

/**
 * Scans APK files already installed on this device, without launching them.
 * Broad package visibility is used only for the app's antivirus/security purpose.
 */
class InstalledAppScanner(private val packageManager: PackageManager) {
    data class AppResult(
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

    fun scanAll(
        includeSystemApps: Boolean,
        onProgress: (completed: Int, total: Int, currentApp: String) -> Unit
    ): List<AppResult> {
        val installed = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstalledApplications(0)
        }
        val targets = installed
            .filter { it.packageName != "com.safescan.apkguard" }
            .filter { includeSystemApps || !isCoreSystemApp(it) }
            .sortedBy { labelOf(it).lowercase() }

        val analyzer = ApkAnalyzer(packageManager)
        val results = ArrayList<AppResult>(targets.size)
        targets.forEachIndexed { index, appInfo ->
            val label = labelOf(appInfo)
            onProgress(index, targets.size, label)
            val baseApk = appInfo.sourceDir?.let(::File)
            if (baseApk == null || !baseApk.isFile || !baseApk.canRead()) {
                results += AppResult(
                    appName = label,
                    packageName = appInfo.packageName,
                    versionName = "Unknown",
                    riskLevel = "UNSCANNED",
                    findingCount = 0,
                    isSystemApp = isCoreSystemApp(appInfo),
                    apkBytes = 0,
                    sha256 = "Unavailable",
                    summary = "Android did not expose a readable base APK path.",
                    reportText = "APP: $label\nPACKAGE: ${appInfo.packageName}\nSTATUS: Not scanned\n\nAndroid did not expose a readable APK path. This is not a clean result."
                )
                return@forEachIndexed
            }

            val result = runCatching { analyzer.analyze(baseApk) }.getOrNull()
            if (result == null) {
                results += AppResult(
                    appName = label,
                    packageName = appInfo.packageName,
                    versionName = "Unknown",
                    riskLevel = "UNSCANNED",
                    findingCount = 0,
                    isSystemApp = isCoreSystemApp(appInfo),
                    apkBytes = baseApk.length(),
                    sha256 = "Unavailable",
                    summary = "APK could not be parsed safely; review manually.",
                    reportText = "APP: $label\nPACKAGE: ${appInfo.packageName}\nAPK: ${baseApk.absolutePath}\nSTATUS: Scan failed\n\nThe APK parser could not complete this scan."
                )
                return@forEachIndexed
            }

            // Base APK is always scanned. Split APKs are also included where Android exposes them.
            val splitReports = (appInfo.splitSourceDirs.orEmpty())
                .map(::File)
                .filter { it.isFile && it.canRead() }
                .mapNotNull { split -> runCatching { analyzer.analyze(split) }.getOrNull() }
            val allReports = listOf(result) + splitReports
            val highestRisk = allReports.maxByOrNull { riskWeight(it.riskLevel) }?.riskLevel ?: result.riskLevel
            val totalFindings = allReports.sumOf { it.findingCount }
            val totalBytes = baseApk.length() + appInfo.splitSourceDirs.orEmpty().sumOf { runCatching { File(it).length() }.getOrDefault(0L) }
            val report = buildString {
                appendLine("INSTALLED APP SECURITY REPORT")
                appendLine("APP: $label")
                appendLine("PACKAGE: ${appInfo.packageName}")
                appendLine("APK COMPONENTS SCANNED: ${allReports.size}")
                appendLine("TOTAL APK SIZE: $totalBytes bytes")
                appendLine("AGGREGATED RISK: $highestRisk")
                appendLine("AGGREGATED FINDINGS: $totalFindings")
                appendLine()
                allReports.forEachIndexed { part, item ->
                    appendLine("========== ${if (part == 0) "BASE APK" else "SPLIT APK ${part}"} ==========")
                    appendLine(item.reportText)
                    appendLine()
                }
                appendLine("Installed-app scan is static. The app was not launched and network traffic was not observed.")
            }
            results += AppResult(
                appName = label,
                packageName = appInfo.packageName,
                versionName = result.versionName,
                riskLevel = highestRisk,
                findingCount = totalFindings,
                isSystemApp = isCoreSystemApp(appInfo),
                apkBytes = totalBytes,
                sha256 = result.sha256,
                summary = summaryFor(highestRisk, totalFindings),
                reportText = report
            )
        }
        onProgress(targets.size, targets.size, "Scan finished")
        return results
    }

    private fun labelOf(info: ApplicationInfo): String =
        runCatching { info.loadLabel(packageManager).toString() }
            .getOrNull()?.takeIf { it.isNotBlank() } ?: info.packageName

    private fun isCoreSystemApp(info: ApplicationInfo): Boolean {
        val system = info.flags and ApplicationInfo.FLAG_SYSTEM != 0
        val updatedSystem = info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0
        return system && !updatedSystem
    }

    private fun riskWeight(level: String): Int = when (level) {
        "HIGH" -> 4
        "REVIEW" -> 3
        "LOW" -> 2
        "UNSCANNED" -> 1
        else -> 0
    }

    private fun summaryFor(level: String, count: Int): String = when (level) {
        "HIGH" -> "$count high-impact indicator(s) found. Review this app."
        "REVIEW" -> "$count item(s) need review. They are not proof of malware."
        "LOW" -> "$count lower-risk indicator(s) found."
        "UNSCANNED" -> "Could not complete analysis."
        else -> "No matching static indicators. Not a safety guarantee."
    }
}
