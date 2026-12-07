//! Offline, bounded APK archive scanner exposed to Android through JNI.
//! It never extracts files, executes code, opens network connections, or emits raw secrets.

use jni::objects::{JClass, JString};
use jni::EnvUnowned;
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Take};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use zip::ZipArchive;

const MAX_ENTRIES: usize = 20_000;
const MAX_ENTRY_BYTES: u64 = 24 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 220 * 1024 * 1024;
const MAX_ITEMS_PER_CATEGORY: usize = 160;

#[derive(Serialize)]
struct ScanReport {
    engine: &'static str,
    archive_entries: usize,
    scanned_bytes: u64,
    truncated_entries: usize,
    urls: Vec<String>,
    secret_patterns_masked: Vec<String>,
    telegram_ids_masked: Vec<String>,
    code_indicators: Vec<String>,
    firebase_hosts: Vec<String>,
    upload_paths: Vec<String>,
    ipv4_strings: Vec<String>,
    relevant_files: Vec<String>,
    error: Option<String>,
}

impl ScanReport {
    fn empty() -> Self {
        Self {
            engine: "Rust native archive scanner",
            archive_entries: 0,
            scanned_bytes: 0,
            truncated_entries: 0,
            urls: Vec::new(),
            secret_patterns_masked: Vec::new(),
            telegram_ids_masked: Vec::new(),
            code_indicators: Vec::new(),
            firebase_hosts: Vec::new(),
            upload_paths: Vec::new(),
            ipv4_strings: Vec::new(),
            relevant_files: Vec::new(),
            error: None,
        }
    }
}

fn push_unique(set: &mut BTreeSet<String>, value: String) {
    if set.len() < MAX_ITEMS_PER_CATEGORY {
        set.insert(value);
    }
}

fn mask_secret(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 10 {
        return "[REDACTED]".to_string();
    }
    let head: String = chars.iter().take(5).collect();
    let tail: String = chars
        .iter()
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

fn mask_url(raw: &str, token_re: &Regex, secret_query_re: &Regex) -> String {
    let token_masked = token_re.replace_all(raw, |caps: &regex::Captures<'_>| {
        let raw_token = caps.get(0).map(|m| m.as_str()).unwrap_or_default();
        let token = raw_token.strip_prefix("bot").or(raw_token.strip_prefix("BOT")).unwrap_or(raw_token);
        format!("bot{}:[REDACTED]", token.split(':').next().unwrap_or(""))
    });
    secret_query_re.replace_all(&token_masked, "$1[REDACTED]").to_string()
}

fn relevant_file_label(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".dex") {
        Some("DEX bytecode")
    } else if lower.ends_with(".so") {
        Some("native library")
    } else if lower.ends_with(".apk") {
        Some("embedded APK")
    } else if lower.ends_with(".sqlite") || lower.ends_with(".db") || lower.ends_with(".realm") {
        Some("packaged database")
    } else if lower.ends_with(".xml") {
        Some("XML configuration or resource")
    } else if lower.ends_with(".json") || lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".properties") {
        Some("configuration or data file")
    } else if lower.contains("firebase") || lower.contains("google-services") {
        Some("Firebase-related file")
    } else {
        None
    }
}

fn scan_apk(path: &Path) -> ScanReport {
    let mut report = ScanReport::empty();
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            report.error = Some(format!("Cannot open APK: {error}"));
            return report;
        }
    };
    let mut archive = match ZipArchive::new(file) {
        Ok(archive) => archive,
        Err(error) => {
            report.error = Some(format!("Not a readable APK/ZIP archive: {error}"));
            return report;
        }
    };

    let url_re = Regex::new(r#"(?i)\b(?:https?|wss?)://[^\s"'<>]{3,512}"#).expect("valid URL regex");
    let telegram_token_re = Regex::new(r"(?i)(?:bot)?(\d{6,12}:[A-Za-z0-9_-]{25,})").expect("valid token regex");
    let telegram_id_re = Regex::new(r#"(?i)["']?(?:chat[_-]?id|owner[_-]?id|bot[_-]?id)["']?\s*[:=]\s*["']?(-?\d{4,20})"#).expect("valid id regex");
    let secret_re = Regex::new(r#"(?i)([?&](?:token|access_token|auth|authorization|api_key|apikey|key|secret|password|passwd|signature|sig|bot_token|chat_id|owner_id|bot_id)=)[^&\s"']+"#).expect("valid query regex");
    let key_patterns = [
        ("Google API-key-shaped value", Regex::new(r"\bAIza[0-9A-Za-z_-]{30,}\b").unwrap()),
        ("AWS access-key-shaped value", Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap()),
        ("JWT-shaped value", Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b").unwrap()),
        ("GitHub token-shaped value", Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b").unwrap()),
        ("Slack token-shaped value", Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b").unwrap()),
    ];
    let ip_re = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap();
    let firebase_re = Regex::new(r"(?i)(?:[a-z0-9-]+\.)?(?:firebaseio\.com|firebasestorage\.app|appspot\.com|firebaseapp\.com|firebase\.googleapis\.com)").unwrap();
    let upload_re = Regex::new(r"(?i)/(?:upload|uploads|exfil|backup|sync|transfer|collect|media|photos?|files?|sendDocument|sendPhoto|sendVideo)(?:[/?#.]|\b)").unwrap();
    let code_markers = [
        "DevicePolicyManager",
        "lockNow",
        "wipeData",
        "setDeviceOwner",
        "BIND_DEVICE_ADMIN",
        "AccessibilityService",
        "AccessibilityEvent",
        "performGlobalAction",
        "BIND_ACCESSIBILITY_SERVICE",
        "NotificationListenerService",
        "BIND_NOTIFICATION_LISTENER_SERVICE",
        "VpnService",
        "BIND_VPN_SERVICE",
        "MediaProjection",
        "MANAGE_EXTERNAL_STORAGE",
        "READ_MEDIA_IMAGES",
        "READ_SMS",
        "READ_CALL_LOG",
        "BOOT_COMPLETED",
        "FirebaseStorage",
        "FirebaseDatabase",
        "UploadTask",
        "putFile(",
        "uploadBytes",
        "sendDocument",
        "sendPhoto",
        "sendVideo",
        "OkHttpClient",
        "HttpURLConnection",
        "Retrofit",
        "MultipartBody",
        "sendMultipart",
        "ContentResolver",
        "MediaStore",
        "getExternalStorageDirectory",
        "requestInstallPackages",
        "api.telegram.org",
        "DexClassLoader",
        "PathClassLoader",
        "InMemoryDexClassLoader",
        "loadDex",
        "System.loadLibrary",
        "requestIgnoreBatteryOptimizations",
    ];

    let mut urls = BTreeSet::new();
    let mut secrets = BTreeSet::new();
    let mut telegram_ids = BTreeSet::new();
    let mut code = BTreeSet::new();
    let mut firebase = BTreeSet::new();
    let mut upload = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut relevant = BTreeSet::new();

    let count = archive.len().min(MAX_ENTRIES);
    report.archive_entries = count;
    if archive.len() > MAX_ENTRIES {
        report.truncated_entries += archive.len() - MAX_ENTRIES;
    }

    for index in 0..count {
        if report.scanned_bytes >= MAX_TOTAL_BYTES {
            report.truncated_entries += count - index;
            break;
        }
        let entry = match archive.by_index(index) {
            Ok(entry) => entry,
            Err(_) => {
                report.truncated_entries += 1;
                continue;
            }
        };
        let name = match entry.name() {
            Ok(name) => name.into_owned(),
            Err(_) => {
                report.truncated_entries += 1;
                continue;
            }
        };
        if let Some(label) = relevant_file_label(&name) {
            push_unique(&mut relevant, format!("{label}: {name}"));
        }

        let declared_size = entry.size();
        if declared_size == 0 {
            continue;
        }
        let remaining = MAX_TOTAL_BYTES.saturating_sub(report.scanned_bytes);
        let limit = declared_size.min(MAX_ENTRY_BYTES).min(remaining);
        if limit == 0 {
            report.truncated_entries += 1;
            continue;
        }
        let mut buffer = Vec::with_capacity(limit.min(1024 * 1024) as usize);
        let mut reader: Take<_> = entry.take(limit);
        if reader.read_to_end(&mut buffer).is_err() {
            report.truncated_entries += 1;
            continue;
        }
        report.scanned_bytes += buffer.len() as u64;
        if declared_size > limit {
            report.truncated_entries += 1;
        }

        // DEX and native binaries often contain useful ASCII/UTF-8 strings among binary bytes.
        let text = String::from_utf8_lossy(&buffer);
        for capture in url_re.find_iter(&text) {
            let raw = capture.as_str().trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | ')' | ']' | '}'));
            push_unique(&mut urls, mask_url(raw, &telegram_token_re, &secret_re));
        }
        for capture in telegram_token_re.find_iter(&text) {
            push_unique(&mut secrets, format!("Telegram bot-token-shaped value: {}", mask_secret(capture.as_str())));
        }
        for capture in telegram_id_re.captures_iter(&text) {
            if let Some(id) = capture.get(1) {
                let raw = id.as_str();
                let digits = raw.trim_start_matches('-');
                let masked = if digits.len() <= 6 { "[REDACTED]".to_string() } else { format!("{}…{}", &digits[..3], &digits[digits.len() - 3..]) };
                push_unique(&mut telegram_ids, format!("Telegram ID-like value: {masked}"));
            }
        }
        for (label, regex) in &key_patterns {
            if regex.is_match(&text) {
                push_unique(&mut secrets, format!("{label}: [REDACTED]"));
            }
        }
        for capture in firebase_re.find_iter(&text) {
            push_unique(&mut firebase, capture.as_str().to_ascii_lowercase());
        }
        for capture in upload_re.find_iter(&text) {
            push_unique(&mut upload, capture.as_str().to_string());
        }
        for capture in ip_re.find_iter(&text) {
            push_unique(&mut ips, capture.as_str().to_string());
        }
        let lower_text = text.to_ascii_lowercase();
        for marker in &code_markers {
            let lower_marker = marker.to_ascii_lowercase();
            if text.contains(*marker) || lower_text.contains(lower_marker.as_str()) {
                push_unique(&mut code, (*marker).to_string());
            }
        }
    }

    report.urls = urls.into_iter().collect();
    report.secret_patterns_masked = secrets.into_iter().collect();
    report.telegram_ids_masked = telegram_ids.into_iter().collect();
    report.code_indicators = code.into_iter().collect();
    report.firebase_hosts = firebase.into_iter().collect();
    report.upload_paths = upload.into_iter().collect();
    report.ipv4_strings = ips.into_iter().collect();
    report.relevant_files = relevant.into_iter().collect();
    report
}

fn json_error(message: &str) -> String {
    serde_json::json!({ "engine": "Rust native archive scanner", "error": message }).to_string()
}

/// JNI entry point called by `com.safescan.apkguard.RustScanner.scanApk(path)`.
#[allow(non_snake_case)]
#[no_mangle]
pub extern "system" fn Java_com_safescan_apkguard_RustScanner_scanApk<'caller>(mut unowned_env: EnvUnowned<'caller>, _class: JClass<'caller>, path: JString<'caller>) -> JString<'caller> {
    unowned_env
        .with_env(|env| -> jni::errors::Result<JString<'caller>> {
            let path_value = path.try_to_string(env)?;
            let output = match catch_unwind(AssertUnwindSafe(|| scan_apk(Path::new(&path_value)))) {
                Ok(report) => serde_json::to_string(&report)
                    .unwrap_or_else(|_| json_error("Could not serialize scan report")),
                Err(_) => json_error("Native scanner stopped safely after an internal panic"),
            };
            JString::new(env, output)
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    #[test]
    fn masks_secret_values_in_urls_and_tokens() {
        let token_re = Regex::new(r"(?i)(?:bot)?(\d{6,12}:[A-Za-z0-9_-]{25,})").unwrap();
        let query_re = Regex::new(r"(?i)([?&](?:token|api_key|chat_id)=)[^&\s]+").unwrap();
        let output = mask_url("https://api.telegram.org/bot123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890/sendDocument?token=private-value", &token_re, &query_re);
        assert!(output.contains("bot123456:[REDACTED]"));
        assert!(output.contains("token=[REDACTED]"));
        assert!(!output.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"));
        assert!(!output.contains("private-value"));
    }

    #[test]
    fn scans_archive_without_extracting_and_masks_telegram_secrets() {
        let path = std::env::temp_dir().join(format!("safeapk-rust-test-{}.apk", std::process::id()));
        let file = File::create(&path).unwrap();
        let mut zip = ZipWriter::new(file);
        let options = SimpleFileOptions::default();
        zip.start_file("classes.dex", options).unwrap();
        zip.write_all(b"https://api.telegram.org/bot123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890/sendDocument DevicePolicyManager lockNow").unwrap();
        zip.start_file("assets/settings.json", options).unwrap();
        zip.write_all(br#"{"chat_id":"123456789", "endpoint":"https://example.test/upload?api_key=secret-value"}"#).unwrap();
        zip.finish().unwrap();

        let report = scan_apk(&path);
        let output = serde_json::to_string(&report).unwrap();
        assert!(!report.secret_patterns_masked.is_empty());
        assert!(report.code_indicators.iter().any(|item| item == "DevicePolicyManager"));
        assert!(report.urls.iter().any(|item| item.contains("[REDACTED]")));
        assert!(!output.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"));
        assert!(!output.contains("secret-value"));
        let _ = std::fs::remove_file(path);
    }
}
