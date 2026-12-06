package com.safescan.apkguard

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf

/** Queues a local static check after Android reports that a package was installed or updated. */
class PackageChangeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val preferences = context.getSharedPreferences("safeapk", Context.MODE_PRIVATE)
        if (!preferences.getBoolean("installed_scan_consent", false)) return

        val packageName = intent.data?.schemeSpecificPart?.takeIf { it.isNotBlank() } ?: return
        if (packageName == context.packageName) return

        val request = OneTimeWorkRequestBuilder<NewInstallScanWorker>()
            .setInputData(workDataOf(NewInstallScanWorker.KEY_PACKAGE_NAME to packageName))
            .addTag(NewInstallScanWorker.TAG)
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            "safeapk-new-install-$packageName",
            ExistingWorkPolicy.KEEP,
            request
        )
    }
}
