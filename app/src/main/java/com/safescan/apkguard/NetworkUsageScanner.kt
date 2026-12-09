package com.safescan.apkguard

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process

/**
 * Reads Android's historical per-UID network byte counters after the user grants
 * Usage Access in Settings. This does not inspect destinations or packet contents.
 */
class NetworkUsageScanner(private val context: Context) {
    data class Usage(
        val label: String,
        val packages: List<String>,
        val uid: Int,
        val sentBytes: Long,
        val receivedBytes: Long
    )

    data class ScanResult(
        val usage: List<Usage>,
        val availableTransports: List<String>,
        val unavailableTransports: List<String>,
        val startTimeMillis: Long,
        val endTimeMillis: Long
    )

    private data class Transport(val name: String, val type: Int)

    fun hasUsageAccess(): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= 29) {
            appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    fun scanLast24Hours(): ScanResult {
        check(hasUsageAccess()) { "Usage Access is not enabled. Open Android Settings and allow SafeAPK Inspector." }
        val manager = context.getSystemService(NetworkStatsManager::class.java)
            ?: throw IllegalStateException("Android network statistics service is unavailable.")
        val packageManager = context.packageManager
        val applications = installedApplications(packageManager)
            .filter { it.uid >= 0 && it.packageName != context.packageName }
            .groupBy { it.uid }

        val endTime = System.currentTimeMillis()
        val startTime = endTime - 24L * 60L * 60L * 1000L
        // Query each transport once for all UIDs. Calling queryDetailsForUid in a
        // loop can take several seconds per package on a phone with many apps.
        val transports = listOf(
            Transport("Mobile", ConnectivityManager.TYPE_MOBILE),
            Transport("Wi-Fi", ConnectivityManager.TYPE_WIFI),
            Transport("Ethernet", ConnectivityManager.TYPE_ETHERNET)
        )
        val totalsByUid = mutableMapOf<Int, Pair<Long, Long>>()
        val available = mutableListOf<String>()
        val unavailable = mutableListOf<String>()

        transports.forEach { transport ->
            val query = runCatching {
                manager.queryDetails(transport.type, null, startTime, endTime)
            }
            val stats = query.getOrNull()
            if (stats == null) {
                unavailable += transport.name
                return@forEach
            }
            try {
                val bucket = NetworkStats.Bucket()
                while (stats.hasNextBucket()) {
                    if (!stats.getNextBucket(bucket)) break
                    val previous = totalsByUid[bucket.uid] ?: (0L to 0L)
                    totalsByUid[bucket.uid] = (previous.first + bucket.txBytes) to (previous.second + bucket.rxBytes)
                }
                available += transport.name
            } catch (_: SecurityException) {
                unavailable += transport.name
            } catch (_: RuntimeException) {
                unavailable += transport.name
            } finally {
                runCatching { stats.close() }
            }
        }

        val usage = applications.map { (uid, packages) ->
            val totals = totalsByUid[uid] ?: (0L to 0L)
            val labels = packages.map { labelOf(it, packageManager) }.distinct().sorted()
            Usage(
                label = if (labels.size == 1) labels.single() else "${labels.firstOrNull() ?: "Shared UID"} (+${labels.size - 1} apps)",
                packages = packages.map { it.packageName }.sorted(),
                uid = uid,
                sentBytes = totals.first,
                receivedBytes = totals.second
            )
        }.sortedByDescending { it.sentBytes }

        return ScanResult(
            usage = usage,
            availableTransports = available,
            unavailableTransports = unavailable,
            startTimeMillis = startTime,
            endTimeMillis = endTime
        )
    }

    @Suppress("DEPRECATION")
    private fun installedApplications(packageManager: PackageManager): List<ApplicationInfo> =
        if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
        } else {
            packageManager.getInstalledApplications(0)
        }

    private fun labelOf(info: ApplicationInfo, packageManager: PackageManager): String =
        runCatching { info.loadLabel(packageManager).toString() }
            .getOrNull()?.takeIf { it.isNotBlank() } ?: info.packageName
}
