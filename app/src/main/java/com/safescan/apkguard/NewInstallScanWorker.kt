package com.safescan.apkguard

import android.content.pm.PackageManager
import android.os.Build
import androidx.work.Worker
import androidx.work.WorkerParameters
import org.json.JSONObject
import java.io.File

/** Static-scans a newly installed APK after PackageManager announces installation. */
class NewInstallScanWorker(context: android.content.Context, params: WorkerParameters) : Worker(context, params) {
    override fun doWork(): Result {
        val preferences = applicationContext.getSharedPreferences("safeapk", android.content.Context.MODE_PRIVATE)
        if (!preferences.getBoolean("installed_scan_consent", false)) return Result.success()

        val packageName = inputData.getString(KEY_PACKAGE_NAME)?.takeIf { it.isNotBlank() } ?: return Result.failure()
        if (packageName == applicationContext.packageName) return Result.success()

        return try {
            val appInfo = if (Build.VERSION.SDK_INT >= 33) {
                applicationContext.packageManager.getApplicationInfo(
                    packageName,
                    PackageManager.ApplicationInfoFlags.of(0L)
                )
            } else {
                @Suppress("DEPRECATION")
                applicationContext.packageManager.getApplicationInfo(packageName, 0)
            }
            val apk = File(appInfo.sourceDir ?: return Result.retry())
            if (!apk.isFile || !apk.canRead()) return Result.retry()

            val analyzer = ApkAnalyzer(applicationContext.packageManager)
            val componentFiles = listOf(apk) + appInfo.splitSourceDirs.orEmpty().map(::File)
            val scannedReports = componentFiles.map { component ->
                if (!component.isFile || !component.canRead()) null
                else runCatching { analyzer.analyze(component) }.getOrNull()
            }
            val reports = scannedReports.filterNotNull()
            if (reports.isEmpty()) return Result.retry()
            val failedParts = scannedReports.size - reports.size
            val highestRisk = reports.maxByOrNull { riskWeight(it.riskLevel) }?.riskLevel ?: "UNSCANNED"
            val risk = if (failedParts > 0 && highestRisk != "HIGH") "UNSCANNED" else highestRisk
            val title = runCatching { appInfo.loadLabel(applicationContext.packageManager).toString() }
                .getOrDefault(packageName)
            val reportText = buildString {
                appendLine("AUTOMATIC POST-INSTALL STATIC SCAN")
                appendLine("APP: $title")
                appendLine("PACKAGE: $packageName")
                appendLine("APK COMPONENTS SCANNED: ${reports.size}/${componentFiles.size}")
                appendLine("UNSCANNED COMPONENTS: $failedParts")
                appendLine("AGGREGATED RISK: $risk")
                reports.forEachIndexed { index, item ->
                    appendLine("\n===== ${if (index == 0) "BASE APK" else "SPLIT APK $index"} =====")
                    appendLine(item.reportText)
                }
                if (failedParts > 0) appendLine("WARNING: This automatic scan is incomplete because one or more APK parts could not be scanned.")
            }
            val now = System.currentTimeMillis()
            val safeSummary = JSONObject().apply {
                put("package", packageName)
                put("title", title)
                put("risk", risk)
                put("findings", reports.sumOf { it.findingCount })
                put("sha256", reports.first().sha256)
                put("report", reportText.take(MAX_REPORT_CHARS))
                put("timestamp", now)
            }.toString()
            preferences.edit()
                .putString(KEY_LAST_NOTICE, safeSummary)
                .putLong(KEY_LAST_NOTICE_AT, now)
                .apply()
            Result.success()
        } catch (_: PackageManager.NameNotFoundException) {
            Result.retry()
        } catch (_: SecurityException) {
            Result.failure()
        } catch (_: Exception) {
            Result.failure()
        }
    }

    private fun riskWeight(level: String): Int = when (level) {
        "HIGH" -> 4
        "REVIEW" -> 3
        "LOW" -> 2
        else -> 0
    }

    companion object {
        const val KEY_PACKAGE_NAME = "package_name"
        const val TAG = "safeapk-new-install-scan"
        const val KEY_LAST_NOTICE = "last_auto_scan_notice"
        const val KEY_LAST_NOTICE_AT = "last_auto_scan_notice_at"
        const val MAX_REPORT_CHARS = 80_000
    }
}
