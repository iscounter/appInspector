package com.safescan.apkguard

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/**
 * Scans installed APKs without launching them. Unchanged package artifacts reuse a
 * private local report cache, so opening the app does not decompress every APK again.
 */
class InstalledAppScanner(private val context: Context) {
    private val packageManager: PackageManager = context.packageManager
    private val cacheDirectory = File(context.cacheDir, "installed-apk-reports")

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
            .filter { it.packageName != context.packageName }
            .filter { includeSystemApps || !isCoreSystemApp(it) }
            .sortedBy { labelOf(it).lowercase() }

        val analyzer = ApkAnalyzer(packageManager)
        val results = ArrayList<AppResult>(targets.size)
        targets.forEachIndexed { index, appInfo ->
            val label = labelOf(appInfo)
            onProgress(index, targets.size, label)
            val basePath = appInfo.sourceDir
            val baseApk = basePath?.let(::File)
            if (baseApk == null || !baseApk.isFile || !baseApk.canRead()) {
                results += unscanned(appInfo, label, "Android did not expose a readable base APK path.")
                return@forEachIndexed
            }

            val splitFiles = appInfo.splitSourceDirs.orEmpty().map(::File)
            val allFiles = listOf(baseApk) + splitFiles
            val fingerprint = fingerprint(appInfo.packageName, allFiles)
            val cached = loadCache(appInfo, label, fingerprint)
            if (cached != null) {
                results += cached
                onProgress(index + 1, targets.size, "$label (cached)")
                return@forEachIndexed
            }

            val baseReport = runCatching { analyzer.analyze(baseApk) }.getOrNull()
            if (baseReport == null) {
                results += unscanned(appInfo, label, "APK could not be parsed safely; review manually.", baseApk.length())
                return@forEachIndexed
            }

            val readableSplits = splitFiles.filter { it.isFile && it.canRead() }
            val splitReports = readableSplits.mapNotNull { split ->
                runCatching { analyzer.analyze(split) }.getOrNull()
            }
            val splitFailures = splitFiles.size - splitReports.size
            val allReports = listOf(baseReport) + splitReports
            val highestDetectedRisk = allReports.maxByOrNull { riskWeight(it.riskLevel) }?.riskLevel ?: baseReport.riskLevel
            val aggregateRisk = if (splitFailures > 0 && riskWeight(highestDetectedRisk) < riskWeight("HIGH")) {
                "UNSCANNED"
            } else {
                highestDetectedRisk
            }
            val totalFindings = allReports.sumOf { it.findingCount }
            val totalBytes = allFiles.sumOf { runCatching { it.length() }.getOrDefault(0L) }
            val report = buildString {
                appendLine("INSTALLED APP SECURITY REPORT")
                appendLine("APP: $label")
                appendLine("PACKAGE: ${appInfo.packageName}")
                appendLine("APK COMPONENTS SCANNED: ${allReports.size}/${allFiles.size}")
                appendLine("UNSCANNED SPLIT COMPONENTS: $splitFailures")
                appendLine("TOTAL APK SIZE: $totalBytes bytes")
                appendLine("AGGREGATED RISK: $aggregateRisk")
                appendLine("AGGREGATED FINDINGS: $totalFindings")
                appendLine()
                allReports.forEachIndexed { part, item ->
                    appendLine("========== ${if (part == 0) "BASE APK" else "SPLIT APK $part"} ==========")
                    appendLine(item.reportText)
                    appendLine()
                }
                if (splitFailures > 0) {
                    appendLine("WARNING: One or more split APK files could not be read or scanned. This result is incomplete, not clean.")
                }
                appendLine("Installed-app scan is static. The app was not launched. Live network destinations and encrypted upload contents were not observed.")
            }
            val result = AppResult(
                appName = label,
                packageName = appInfo.packageName,
                versionName = baseReport.versionName,
                riskLevel = aggregateRisk,
                findingCount = totalFindings,
                isSystemApp = isCoreSystemApp(appInfo),
                apkBytes = totalBytes,
                sha256 = baseReport.sha256,
                summary = summaryFor(aggregateRisk, totalFindings),
                reportText = report
            )
            results += result
            if (splitFailures == 0) saveCache(result, fingerprint)
            onProgress(index + 1, targets.size, label)
        }
        onProgress(targets.size, targets.size, "Scan finished")
        return results
    }

    private fun loadCache(appInfo: ApplicationInfo, label: String, fingerprint: String): AppResult? {
        val file = cacheFile(appInfo.packageName)
        if (!file.isFile || !file.canRead()) return null
        return runCatching {
            val json = JSONObject(file.readText())
            if (json.optString("scanner_version") != SCANNER_VERSION || json.optString("fingerprint") != fingerprint) {
                return@runCatching null
            }
            AppResult(
                appName = label,
                packageName = appInfo.packageName,
                versionName = json.optString("version_name", "Unknown"),
                riskLevel = json.optString("risk_level", "UNSCANNED"),
                findingCount = json.optInt("finding_count"),
                isSystemApp = isCoreSystemApp(appInfo),
                apkBytes = json.optLong("apk_bytes"),
                sha256 = json.optString("sha256", "Unavailable"),
                summary = json.optString("summary", "Cached static analysis"),
                reportText = json.optString("report_text", "Cached report unavailable") +
                    "\nSCAN CACHE: APK path/size/timestamp fingerprint unchanged; static analysis was reused."
            )
        }.getOrNull()
    }

    private fun saveCache(result: AppResult, fingerprint: String) {
        runCatching {
            if (!cacheDirectory.exists()) cacheDirectory.mkdirs()
            val json = JSONObject().apply {
                put("scanner_version", SCANNER_VERSION)
                put("fingerprint", fingerprint)
                put("version_name", result.versionName)
                put("risk_level", result.riskLevel)
                put("finding_count", result.findingCount)
                put("apk_bytes", result.apkBytes)
                put("sha256", result.sha256)
                put("summary", result.summary)
                put("report_text", result.reportText.take(MAX_CACHE_REPORT_CHARS))
                put("saved_at", System.currentTimeMillis())
            }
            val target = cacheFile(result.packageName)
            val temp = File(cacheDirectory, target.name + ".tmp")
            temp.writeText(json.toString())
            if (!temp.renameTo(target)) {
                target.writeText(json.toString())
                temp.delete()
            }
        }
    }

    private fun cacheFile(packageName: String): File = File(cacheDirectory, sha256(packageName) + ".json")

    private fun fingerprint(packageName: String, files: List<File>): String {
        val description = buildString {
            append(SCANNER_VERSION).append('|').append(packageName)
            files.forEach { file ->
                append('|').append(file.absolutePath)
                    .append(':').append(if (file.exists()) file.length() else -1L)
                    .append(':').append(if (file.exists()) file.lastModified() else -1L)
            }
        }
        return sha256(description)
    }

    private fun sha256(value: String): String = MessageDigest.getInstance("SHA-256")
        .digest(value.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }

    private fun unscanned(appInfo: ApplicationInfo, label: String, reason: String, bytes: Long = 0L): AppResult =
        AppResult(
            appName = label,
            packageName = appInfo.packageName,
            versionName = "Unknown",
            riskLevel = "UNSCANNED",
            findingCount = 0,
            isSystemApp = isCoreSystemApp(appInfo),
            apkBytes = bytes,
            sha256 = "Unavailable",
            summary = "Could not complete analysis.",
            reportText = "APP: $label\nPACKAGE: ${appInfo.packageName}\nSTATUS: Not fully scanned\n\n$reason\nThis is not a clean result."
        )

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
        "UNSCANNED" -> "Could not complete analysis; one or more APK parts were unreadable."
        else -> "No matching static indicators. Not a safety guarantee."
    }

    private companion object {
        const val SCANNER_VERSION = "2.4.2"
        const val MAX_CACHE_REPORT_CHARS = 80_000
    }
}
