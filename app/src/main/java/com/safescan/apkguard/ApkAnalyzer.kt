package com.safescan.apkguard

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipFile

/** Static, offline inspection of a user-selected APK. Never installs or executes the sample. */
class ApkAnalyzer(private val packageManager: PackageManager) {
    data class Finding(val severity: String, val title: String, val detail: String)

    data class Report(
        val appName: String,
        val packageName: String,
        val versionName: String,
        val targetSdk: String,
        val sha256: String,
        val findingCount: Int,
        val riskLevel: String,
        val reportText: String
    )

    private val urlRegex = Regex("""(?i)(?:https?|wss?)://[^\s"'<>]{3,512}""")
    private val knownHostRegex = Regex("""(?i)\b(?:api\.telegram\.org|telegram\.org|t\.me|telegram\.me|[a-z0-9-]+\.firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app|[a-z0-9-]+\.firebasestorage\.app|firebasestorage\.googleapis\.com|[a-z0-9-]+\.appspot\.com|[a-z0-9-]+\.firebaseapp\.com|firebaseinstallations\.googleapis\.com|firestore\.googleapis\.com)\b(?:/[^\s\'"<>]{0,256})?""")
    private val base64CandidateRegex = Regex("[A-Za-z0-9_+/-]{20,8192}={0,2}")
    private val telegramTokenRegex = Regex("(?i)(?:bot)?(\\d{6,12}:[A-Za-z0-9_-]{25,})")
    private val googleApiKeyRegex = Regex("\\bAIza[0-9A-Za-z_-]{35}\\b")
    private val awsKeyRegex = Regex("\\bAKIA[0-9A-Z]{16}\\b")
    private val ipv4Regex = Regex("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b")
    private val telegramIdRegex = Regex("(?i)[\"\\']?(?:chat[_-]?id|owner[_-]?id|bot[_-]?id)[\"\\']?\\s*[:=]\\s*[\"\\']?(-?\\d{4,20})")
    private val secretQueryRegex = Regex("(?i)([?&](?:token|access_token|auth|authorization|api_key|apikey|key|secret|password|signature|sig|bot_token|chat_id|owner_id|bot_id)=)[^&\\s]+")

    // APKs can be adversarial ZIP files. Bound both per-entry and aggregate decompression.
    private val maxEntryScanBytes = 24L * 1024L * 1024L
    private val maxTotalScanBytes = 220L * 1024L * 1024L
    private val maxFileCount = 20_000

    fun analyze(apk: File): Report {
        require(apk.isFile && apk.length() > 0) { "Selected file is empty or unavailable." }

        val info = getArchiveInfo(apk.absolutePath)
            ?: throw IllegalArgumentException("Android could not read this file as an APK.")
        val appInfo = info.applicationInfo
        appInfo?.let {
            it.sourceDir = apk.absolutePath
            it.publicSourceDir = apk.absolutePath
        }

        val appName = runCatching { appInfo?.loadLabel(packageManager)?.toString() }
            .getOrNull()?.takeIf { it.isNotBlank() } ?: "Unknown app"
        val packageName = info.packageName ?: "Unknown package"
        val permissions = info.requestedPermissions.orEmpty().toSet()
        val findings = mutableListOf<Finding>()

        addPermissionFindings(permissions, findings)
        addComponentFindings(info, findings)

        val content = scanArchiveContents(apk, findings)
        addCorrelationFindings(permissions, content, findings)

        val rank = mapOf("HIGH" to 3, "REVIEW" to 2, "INFO" to 1)
        val overall = when (findings.maxOfOrNull { rank[it.severity] ?: 0 } ?: 0) {
            3 -> "HIGH-IMPACT INDICATORS FOUND"
            2 -> "REVIEW INDICATORS FOUND"
            1 -> "LOWER-RISK INDICATORS FOUND"
            else -> "NO MATCHING INDICATORS FOUND"
        }

        val permissionLines = info.requestedPermissions.orEmpty().map { permission ->
            "• $permission [declared in APK; actual installed-device grant is not knowable from this file]"
        }

        val findingText = if (findings.isEmpty()) {
            "No matching rules fired. This is not proof that the APK is safe."
        } else {
            findings.distinctBy { "${it.severity}|${it.title}|${it.detail}" }
                .take(120)
                .mapIndexed { index, finding ->
                    "${index + 1}. [${finding.severity}] ${finding.title}\n   ${finding.detail}"
                }.joinToString("\n")
        }

        val urlLines = content.urls.distinct().take(80).map { "• $it" }
        val tokenLines = content.secretIndicators.distinct().take(50).map { "• $it" }
        val telegramIdLines = content.telegramIdHits.distinct().take(50).map { "• $it" }
        val codeLines = content.codeIndicators.distinct().take(80).map { "• $it" }
        val firebaseLines = content.firebaseHits.distinct().take(50).map { "• $it" }
        val uploadLines = content.uploadHits.distinct().take(50).map { "• $it" }
        val ipLines = content.ipv4Hits.distinct().take(50).map { "• $it" }
        val fileLines = content.suspiciousFiles.distinct().take(100).map { "• $it" }
        val inventoryLines = content.fileInventory.take(100).map { "• $it" }

        val reportText = buildString {
            appendLine("SAFEAPK INSPECTOR v2.4.2 — STATIC APK REPORT")
            appendLine("ANALYSIS ENGINE: ${content.engine}")
            appendLine("APP: $appName")
            appendLine("PACKAGE: $packageName")
            appendLine("VERSION: ${info.versionName}")
            appendLine("TARGET SDK: ${appInfo?.targetSdkVersion ?: "Unknown"}")
            appendLine("APK SIZE: ${apk.length()} bytes")
            appendLine("SHA-256: ${sha256(apk)}")
            appendLine("OVERALL: $overall")
            appendLine()
            appendLine("IMPORTANT: Static indicators only. No app was installed, launched, or allowed to access this device. A match is not proof of malicious activity; no match is not proof of safety.")
            appendLine()
            appendLine("FINDINGS (${findings.size})")
            appendLine(findingText)
            appendLine()
            appendLine("NETWORK ENDPOINTS / URL STRINGS (${content.urls.size})")
            appendLine(if (urlLines.isEmpty()) "No URL string matched the scan rules." else urlLines.joinToString("\n"))
            appendLine()
            appendLine("CREDENTIAL / TELEGRAM INDICATORS (${content.secretIndicators.size})")
            appendLine(if (tokenLines.isEmpty()) "No known token pattern matched." else tokenLines.joinToString("\n"))
            appendLine("Secret-like values and numeric Telegram identifiers are partially masked. Do not paste real tokens into public issue trackers.")
            appendLine()
            appendLine("TELEGRAM CHAT / OWNER / BOT ID INDICATORS (${content.telegramIdHits.size})")
            appendLine(if (telegramIdLines.isEmpty()) "No Telegram identifier pattern matched." else telegramIdLines.joinToString("\n"))
            appendLine()
            appendLine("CODE / BEHAVIOR INDICATORS (${content.codeIndicators.size})")
            appendLine(if (codeLines.isEmpty()) "No listed code indicator matched." else codeLines.joinToString("\n"))
            appendLine()
            appendLine("FIREBASE ENDPOINT INDICATORS (${content.firebaseHits.size})")
            appendLine(if (firebaseLines.isEmpty()) "No Firebase host string matched." else firebaseLines.joinToString("\n"))
            appendLine()
            appendLine("UPLOAD / SYNC PATH INDICATORS (${content.uploadHits.size})")
            appendLine(if (uploadLines.isEmpty()) "No upload-like path matched." else uploadLines.joinToString("\n"))
            appendLine()
            appendLine("IP ADDRESS STRINGS (${content.ipv4Hits.size})")
            appendLine(if (ipLines.isEmpty()) "No IPv4 string matched." else ipLines.joinToString("\n"))
            appendLine()
            appendLine("SUSPICIOUS / RELEVANT ARCHIVE FILES (${content.suspiciousFiles.size})")
            appendLine(if (fileLines.isEmpty()) "No listed file path matched." else fileLines.joinToString("\n"))
            appendLine()
            appendLine("APK FILE INVENTORY (${content.fileCount} entries; listing first ${inventoryLines.size})")
            appendLine(if (inventoryLines.isEmpty()) "No files listed." else inventoryLines.joinToString("\n"))
            if (content.fileCount > inventoryLines.size) appendLine("• … ${content.fileCount - inventoryLines.size} more entries omitted from this text report")
            appendLine("Scanned bytes (uncompressed, bounded): ${content.scannedBytes}")
            if (content.truncatedEntries > 0) appendLine("Entries partially or not scanned due to size limits: ${content.truncatedEntries}")
            appendLine()
            appendLine("DECLARED PERMISSIONS (${permissionLines.size})")
            appendLine(if (permissionLines.isEmpty()) "No requested permissions listed." else permissionLines.joinToString("\n"))
            appendLine()
            appendLine("SAFE RESPONSE")
            appendLine("If this app is already installed and you suspect abuse: stop using it; from Android Settings review Accessibility, Device admin apps, Notification access, VPN, Usage access, Install unknown apps, and All files access. Disable only entries you do not recognize. Use another trusted device to change important account passwords and revoke active sessions. Preserve evidence before uninstalling or resetting. Menu names vary by Android version and manufacturer.")
        }

        return Report(
            appName = appName,
            packageName = packageName,
            versionName = info.versionName ?: "Unknown",
            targetSdk = (appInfo?.targetSdkVersion ?: -1).toString(),
            sha256 = sha256(apk),
            findingCount = findings.size,
            riskLevel = when {
                overall.startsWith("HIGH") -> "HIGH"
                overall.startsWith("REVIEW") -> "REVIEW"
                overall.startsWith("LOWER") -> "LOW"
                else -> "CLEAR"
            },
            reportText = reportText
        )
    }

    @Suppress("DEPRECATION")
    private fun getArchiveInfo(path: String): PackageInfo? {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS
        return if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            packageManager.getPackageArchiveInfo(path, flags)
        }
    }

    private fun addPermissionFindings(permissions: Set<String>, findings: MutableList<Finding>) {
        val rules = listOf(
            Triple("android.permission.MANAGE_EXTERNAL_STORAGE", "HIGH", "All-files access requested"),
            Triple("android.permission.SYSTEM_ALERT_WINDOW", "HIGH", "Display-over-other-apps capability"),
            Triple("android.permission.REQUEST_INSTALL_PACKAGES", "HIGH", "Can request APK installation"),
            Triple("android.permission.READ_SMS", "HIGH", "Read SMS capability"),
            Triple("android.permission.RECEIVE_SMS", "HIGH", "Receive SMS capability"),
            Triple("android.permission.SEND_SMS", "HIGH", "Send SMS capability"),
            Triple("android.permission.READ_CALL_LOG", "HIGH", "Read call history capability"),
            Triple("android.permission.WRITE_SETTINGS", "REVIEW", "Modify system settings capability"),
            Triple("android.permission.PACKAGE_USAGE_STATS", "REVIEW", "Usage access capability"),
            Triple("android.permission.READ_CONTACTS", "REVIEW", "Read contacts capability"),
            Triple("android.permission.READ_PHONE_STATE", "REVIEW", "Phone state information capability"),
            Triple("android.permission.RECORD_AUDIO", "REVIEW", "Microphone capability"),
            Triple("android.permission.CAMERA", "REVIEW", "Camera capability"),
            Triple("android.permission.READ_EXTERNAL_STORAGE", "REVIEW", "Legacy shared-storage read capability"),
            Triple("android.permission.READ_MEDIA_IMAGES", "REVIEW", "Read images capability"),
            Triple("android.permission.READ_MEDIA_VIDEO", "REVIEW", "Read videos capability"),
            Triple("android.permission.READ_MEDIA_AUDIO", "REVIEW", "Read audio capability"),
            Triple("android.permission.ACCESS_FINE_LOCATION", "REVIEW", "Precise location capability"),
            Triple("android.permission.ACCESS_COARSE_LOCATION", "REVIEW", "Approximate location capability"),
            Triple("android.permission.RECEIVE_BOOT_COMPLETED", "INFO", "Start-after-reboot broadcast requested")
        )
        rules.forEach { (permission, severity, title) ->
            if (permission in permissions) {
                findings += Finding(severity, title, "$permission is declared. A declaration is not proof that the user granted it or that the app abused it.")
            }
        }
    }

    private fun addComponentFindings(info: PackageInfo, findings: MutableList<Finding>) {
        val accessibility = info.services.orEmpty().any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" }
        if (accessibility) findings += Finding(
            "HIGH", "Accessibility service declared",
            "The APK declares an Accessibility service. If the user enables it, the service may be able to inspect or interact with on-screen content, subject to Android controls."
        )
        val deviceAdmin = info.receivers.orEmpty().any { it.permission == "android.permission.BIND_DEVICE_ADMIN" }
        if (deviceAdmin) findings += Finding(
            "HIGH", "Device Admin receiver declared",
            "The APK declares a Device Admin receiver. Declaration is not activation. An activated admin may receive device-policy powers such as screen lock; wipe capability depends on policy, Android version, and user/owner status."
        )
        val notificationListener = info.services.orEmpty().any { it.permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" }
        if (notificationListener) findings += Finding(
            "REVIEW", "Notification listener service declared",
            "If manually enabled in Settings, this service may read notifications exposed by Android notification-listener access."
        )
        val vpnService = info.services.orEmpty().any { it.permission == "android.permission.BIND_VPN_SERVICE" }
        if (vpnService) findings += Finding(
            "REVIEW", "VPN service declared",
            "A user-approved VPN can route device traffic through the app. Review the provider and its privacy policy."
        )
    }

    private data class ContentScan(
        val engine: String,
        val fileCount: Int,
        val scannedBytes: Long,
        val truncatedEntries: Int,
        val fileInventory: List<String>,
        val suspiciousFiles: List<String>,
        val urls: List<String>,
        val secretIndicators: List<String>,
        val telegramIdHits: List<String>,
        val codeIndicators: List<String>,
        val firebaseHits: List<String>,
        val uploadHits: List<String>,
        val ipv4Hits: List<String>
    )

    private fun scanArchiveContents(apk: File, findings: MutableList<Finding>): ContentScan {
        val nativeReport = RustScanner.scanDetailed(apk)
        val content = nativeReport?.let(::contentScanFromRust) ?: scanArchiveContentsKotlin(apk)
        addContentFindings(content, findings)
        return content
    }

    private fun contentScanFromRust(json: JSONObject): ContentScan {
        fun strings(key: String): List<String> {
            val array = json.optJSONArray(key) ?: return emptyList()
            return buildList(array.length()) {
                for (index in 0 until array.length()) {
                    val value = array.optString(index, "")
                    if (value.isNotBlank()) add(value)
                }
            }
        }
        return ContentScan(
            engine = json.optString("engine", "Rust native DEX-aware scanner"),
            fileCount = json.optInt("archive_entries"),
            scannedBytes = json.optLong("scanned_bytes"),
            truncatedEntries = json.optInt("truncated_entries"),
            fileInventory = strings("file_inventory"),
            suspiciousFiles = strings("relevant_files"),
            urls = strings("urls"),
            secretIndicators = strings("secret_patterns_masked"),
            telegramIdHits = strings("telegram_ids_masked"),
            codeIndicators = strings("code_indicators"),
            firebaseHits = strings("firebase_hosts"),
            uploadHits = strings("upload_paths"),
            ipv4Hits = strings("ipv4_strings")
        )
    }

    private fun addContentFindings(content: ContentScan, findings: MutableList<Finding>) {
        if (content.secretIndicators.isNotEmpty()) findings += Finding(
            "HIGH", "Hard-coded token / API-key pattern",
            "A string resembles a Telegram bot token or common cloud API key. Values are masked in the report. A pattern match can be a placeholder or test value; verify carefully and rotate any exposed real credential."
        )
        if (content.firebaseHits.isNotEmpty()) findings += Finding(
            "REVIEW", "Firebase endpoint indicators",
            "Firebase host/configuration strings were found. Firebase is widely used by legitimate apps; inspect security rules, access patterns, and whether personal data is being written."
        )
        if (content.uploadHits.isNotEmpty()) findings += Finding(
            "REVIEW", "Upload / sync / collection path indicators",
            "Strings resembling upload, backup, transfer, or collection paths were found. This does not prove that files are sent; correlate with runtime network observation in a disposable lab."
        )
        if (content.urls.isNotEmpty()) findings += Finding(
            "INFO", "Embedded network URLs found",
            "The APK contains URL/host strings. Review the listed hosts and determine whether each is expected. Strings alone do not show that a connection occurred."
        )
        if (content.urls.any { it.contains("api.telegram.org", true) || it.contains("t.me", true) || it.contains("telegram.me", true) }) {
            findings += Finding(
                "REVIEW", "Telegram endpoint indicator",
                "A Telegram API or Telegram domain string was found in the APK. This may be a legitimate bot integration; inspect nearby code and runtime behavior."
            )
        }
        if (content.codeIndicators.any { it.contains("DevicePolicyManager", true) || it.contains("lockNow", true) || it.contains("wipeData", true) }) {
            findings += Finding(
                "HIGH", "Device lock / wipe API indicators",
                "Strings reference Android device-policy lock or wipe APIs. This may be library or dead code; it is not proof the app can or did lock/wipe this device."
            )
        }
        if (content.codeIndicators.any { it.contains("Accessibility", true) || it.contains("BIND_ACCESSIBILITY", true) }) {
            findings += Finding(
                "REVIEW", "Accessibility API indicators in APK content",
                "Accessibility-related class or component strings were found. Check manifest/service metadata to determine whether the service is declared and whether the user enabled it."
            )
        }
    }

    private fun scanArchiveContentsKotlin(apk: File): ContentScan {
        val inventory = mutableListOf<String>()
        val suspiciousFiles = mutableListOf<String>()
        val urls = linkedSetOf<String>()
        val secrets = linkedSetOf<String>()
        val telegramIds = linkedSetOf<String>()
        val code = linkedSetOf<String>()
        val firebase = linkedSetOf<String>()
        val upload = linkedSetOf<String>()
        val ipv4 = linkedSetOf<String>()
        var count = 0
        var scanned = 0L
        var truncated = 0
        var decodedBase64Total = 0

        val codeMarkers = listOf(
            "DevicePolicyManager", "lockNow", "wipeData", "setDeviceOwner", "BIND_DEVICE_ADMIN",
            "AccessibilityService", "AccessibilityEvent", "performGlobalAction", "BIND_ACCESSIBILITY_SERVICE",
            "MediaProjection", "MANAGE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_SMS", "READ_CALL_LOG",
            "BOOT_COMPLETED", "FirebaseStorage", "FirebaseDatabase", "UploadTask", "StorageReference", "getDownloadUrl", "putFile(",
            "OkHttpClient", "HttpURLConnection", "Retrofit", "MultipartBody", "sendMultipart",
            "getExternalStorageDirectory", "getExternalFilesDir", "requestInstallPackages", "Telegram", "api.telegram.org",
            "MediaStore", "sendDocument", "sendPhoto", "sendVideo", "sendMessage", "getUpdates", "TelegramBot", "BotApi", "sendMediaGroup", "uploadBytes", "uploadFile", "FileUpload", "DexClassLoader",
            "PathClassLoader", "InMemoryDexClassLoader", "loadDex", "Runtime.getRuntime",
            "getContentResolver", "FileInputStream", "FileOutputStream", "NotificationListenerService",
            "BIND_NOTIFICATION_LISTENER_SERVICE", "VpnService", "BIND_VPN_SERVICE"
        )

        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (entry.isDirectory) continue
                count++
                if (count > maxFileCount) {
                    truncated++
                    continue
                }
                val name = entry.name
                if (inventory.size < 500) inventory += name
                val lower = name.lowercase(Locale.ROOT)
                val fileFlags = mutableListOf<String>()
                if (lower.endsWith(".dex")) fileFlags += "DEX bytecode"
                if (lower.endsWith(".xml")) fileFlags += "XML resource/config"
                if (lower.endsWith(".json") || lower.endsWith(".properties") || lower.endsWith(".yaml") || lower.endsWith(".yml")) fileFlags += "app config/resource"
                if (lower.endsWith(".js") || lower.endsWith(".html")) fileFlags += "script/web asset"
                if (lower.endsWith(".so")) fileFlags += "native library"
                if (lower.endsWith(".apk")) fileFlags += "embedded APK"
                if (lower.endsWith(".db") || lower.endsWith(".sqlite") || lower.endsWith(".sqlite3")) fileFlags += "packaged database"
                if (lower.contains("firebase") || lower.contains("google-services")) fileFlags += "Firebase-related filename"
                if (lower.contains("telegram") || lower.contains("bot")) fileFlags += "Telegram/bot-related filename"
                if (fileFlags.isNotEmpty()) suspiciousFiles += "$name (${fileFlags.joinToString()})"

                val remaining = maxTotalScanBytes - scanned
                if (remaining <= 0L) {
                    truncated++
                    continue
                }
                val declaredSize = entry.size
                val entryLimit = minOf(maxEntryScanBytes, remaining)
                if (declaredSize > entryLimit) truncated++
                val bytes = zip.getInputStream(entry).use { input ->
                    val output = ByteArrayOutputStream()
                    val buffer = ByteArray(16 * 1024)
                    var total = 0L
                    while (total < entryLimit) {
                        val wanted = minOf(buffer.size.toLong(), entryLimit - total).toInt()
                        val n = input.read(buffer, 0, wanted)
                        if (n < 0) break
                        output.write(buffer, 0, n)
                        total += n
                    }
                    scanned += total
                    output.toByteArray()
                }
                if (bytes.isEmpty()) continue

                // DEX files have a structured string-id table. Extract real string constants
                // before matching so binary metadata does not drown out useful evidence.
                val primaryStrings = if (lower.matches(Regex("classes(\\d+)?\\.dex"))) {
                    DexStringExtractor.extract(bytes).ifEmpty { listOf(String(bytes, Charsets.ISO_8859_1)) }
                } else {
                    listOf(String(bytes, Charsets.ISO_8859_1))
                }
                val candidateStrings = ArrayList<String>(primaryStrings.size + 128)
                candidateStrings.addAll(primaryStrings)
                var decodedForFile = 0
                for (candidate in primaryStrings) {
                    val remaining = minOf(128 - decodedForFile, 512 - decodedBase64Total - decodedForFile)
                    if (remaining <= 0) break
                    val decoded = decodeBase64Candidates(candidate, remaining)
                    candidateStrings.addAll(decoded)
                    decodedForFile += decoded.size
                }
                decodedBase64Total += decodedForFile

                // DEX constants may store a Telegram identifier key and numeric
                // value in different string-id entries of the same classes*.dex.
                if (lower.matches(Regex("classes(\\d+)?\\.dex")) &&
                    primaryStrings.any { Regex("(?i)\\b(chat[_-]?id|bot[_-]?id|owner[_-]?id)\\b").containsMatchIn(it) }
                ) {
                    primaryStrings.filter { Regex("-?\\d{6,20}").matches(it.trim()) }.take(12).forEach { numeric ->
                        telegramIds += "Possible Telegram ID-like numeric constant in $name: ${maskIdentifier(numeric.trim())}"
                    }
                }

                candidateStrings.forEach { strings ->
                    urlRegex.findAll(strings).forEach { match ->
                        val value = redactUrl(match.value.trimEnd('.', ',', ';', ')', ']', '}'))
                        if (value.length <= 512 && !value.contains("schemas.android.com", true) && !value.contains("www.w3.org/", true)) urls += "$value [file: $name]"
                    }
                    knownHostRegex.findAll(strings).forEach { match ->
                        val value = redactUrl(match.value.trimEnd('.', ',', ';', ')', ']', '}'))
                        if (value.length <= 512) urls += "$value [file: $name]"
                    }
                    telegramTokenRegex.findAll(strings).forEach { match -> secrets += "Telegram bot-token-shaped value in $name: ${mask(match.groupValues[1])}" }
                    googleApiKeyRegex.findAll(strings).forEach { match -> secrets += "Google API-key-shaped value in $name: ${mask(match.value)}" }
                    awsKeyRegex.findAll(strings).forEach { match -> secrets += "AWS access-key-shaped value in $name: ${mask(match.value)}" }
                    telegramIdRegex.findAll(strings).forEach { match -> telegramIds += "Telegram chat/owner/bot ID-like value in $name: ${maskIdentifier(match.groupValues[1])}" }
                    if (Regex("(?i)\\b(chat[_-]?id|bot[_-]?id|telegram[_-]?token|owner[_-]?id)\\b").containsMatchIn(strings) && telegramIdRegex.findAll(strings).none()) {
                        telegramIds += "Telegram bot/chat/owner identifier keyword in $name; no simple numeric value extracted"
                    }
                    codeMarkers.forEach { marker ->
                        if (strings.contains(marker, ignoreCase = true)) code += "$marker in $name"
                    }
                    if (strings.contains("firebaseio.com", true) || strings.contains("firebasestorage.googleapis.com", true) || strings.contains("firebasestorage.app", true) || strings.contains("firebaseapp.com", true) || strings.contains("firebasedatabase.app", true) || strings.contains("appspot.com", true)) {
                        firebase += "Firebase endpoint/domain string in $name"
                    }
                    if (Regex("(?i)/(?:upload|uploads|exfil|backup|sync|transfer|collect|media|photos?|files?|sendDocument|sendPhoto)(?:[/?#.]|\\b)").containsMatchIn(strings)) {
                        upload += "Upload/sync/collection-like path string in $name"
                    }
                    ipv4Regex.findAll(strings).forEach { match ->
                        val octets = match.value.split('.').mapNotNull { it.toIntOrNull() }
                        if (octets.size == 4 && octets.all { it in 0..255 }) ipv4 += "${match.value} in $name"
                    }
                }
            }
        }

        return ContentScan(
            engine = "Kotlin DEX-string fallback (Rust unavailable or scan failed)",
            fileCount = count,
            scannedBytes = scanned,
            truncatedEntries = truncated,
            fileInventory = inventory,
            suspiciousFiles = suspiciousFiles,
            urls = urls.toList(),
            secretIndicators = secrets.toList(),
            telegramIdHits = telegramIds.toList(),
            codeIndicators = code.toList(),
            firebaseHits = firebase.toList(),
            uploadHits = upload.toList(),
            ipv4Hits = ipv4.toList()
        )
    }

    private fun decodeBase64Candidates(value: String, maxResults: Int): List<String> =
        base64CandidateRegex.findAll(value).mapNotNull { decodeBase64Text(it.value) }.take(maxResults).toList()

    private fun decodeBase64Text(value: String): String? {
        val candidate = value.trim()
        if (!base64CandidateRegex.matches(candidate) || candidate.length % 4 == 1) return null
        val flags = Base64.DEFAULT or Base64.URL_SAFE
        val decoded = runCatching { Base64.decode(candidate, flags) }.getOrNull() ?: return null
        if (decoded.isEmpty() || decoded.size > 16 * 1024) return null
        val printable = decoded.count { byte ->
            val valueByte = byte.toInt() and 0xff
            valueByte == 9 || valueByte == 10 || valueByte == 13 || valueByte in 0x20..0x7e
        }
        if (printable.toDouble() / decoded.size.toDouble() < 0.88) return null
        return String(decoded, Charsets.ISO_8859_1)
    }

    private fun addCorrelationFindings(permissions: Set<String>, content: ContentScan, findings: MutableList<Finding>) {
        val personalData = setOf(
            "android.permission.READ_SMS", "android.permission.READ_CONTACTS", "android.permission.READ_CALL_LOG",
            "android.permission.READ_EXTERNAL_STORAGE", "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO", "android.permission.READ_MEDIA_AUDIO",
            "android.permission.RECORD_AUDIO", "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION"
        )
        if ("android.permission.INTERNET" in permissions && permissions.any { it in personalData }) {
            findings += Finding(
                "REVIEW", "Internet + personal-data permission combination",
                "Network access and one or more personal-data permissions are both declared. This combination deserves scrutiny but does not demonstrate exfiltration."
            )
        }
        val hasUploadPath = content.uploadHits.isNotEmpty() || content.codeIndicators.any {
            it.contains("sendDocument", true) || it.contains("sendPhoto", true) || it.contains("putFile(", true)
        }
        if ("android.permission.INTERNET" in permissions && permissions.any { it in personalData } && hasUploadPath) {
            findings += Finding(
                "HIGH", "Potential personal-data transfer path",
                "The APK combines network access, personal-data permissions and upload/transfer-related strings. This is a stronger review signal, but it does not prove that user data was read or transmitted."
            )
        }
        if (content.urls.any { it.contains("api.telegram.org", true) } || content.secretIndicators.any { it.contains("Telegram", true) }) {
            findings += Finding(
                "HIGH", "Telegram bot integration indicator",
                "Telegram API or bot-token-shaped strings were found. Some apps legitimately integrate Telegram; investigate whether the bot is controlled by the developer and whether it receives user data."
            )
        }
    }

    private fun mask(value: String): String {
        if (value.length <= 10) return "[redacted]"
        return value.take(5) + "…" + value.takeLast(3)
    }

    private fun maskIdentifier(value: String): String {
        val digits = value.removePrefix("-")
        if (digits.length <= 6) return "[masked ID]"
        return digits.take(3) + "…" + digits.takeLast(3)
    }

    private fun redactUrl(value: String): String {
        var safe = telegramTokenRegex.replace(value) { match ->
            if (match.value.startsWith("bot", ignoreCase = true)) "bot[REDACTED]" else "[REDACTED]"
        }
        safe = secretQueryRegex.replace(safe) { match -> match.groupValues[1] + "[REDACTED]" }
        return safe
    }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
