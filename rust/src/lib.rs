//! Offline, bounded APK archive scanner exposed to Android through JNI.
//! It never extracts files, executes code, opens network connections, or emits raw secrets.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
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
const MAX_DEX_BYTES: u64 = 64 * 1024 * 1024;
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
    file_inventory: Vec<String>,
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
            file_inventory: Vec::new(),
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
    let tail: String = chars.iter().rev().take(3).collect::<Vec<_>>().into_iter().rev().collect();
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

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_uleb128(bytes: &[u8], start: usize, limit: usize) -> Option<usize> {
    let mut cursor = start;
    let mut shift = 0u32;
    for _ in 0..5 {
        if cursor >= limit || cursor >= bytes.len() {
            return None;
        }
        let value = bytes[cursor];
        cursor += 1;
        if value & 0x80 == 0 {
            return Some(cursor);
        }
        shift += 7;
        if shift >= 35 {
            return None;
        }
    }
    None
}

/// Extracts DEX string constants from string_ids/string_data. It does not load code.
fn extract_dex_strings(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.len() < 0x70 || !bytes.starts_with(b"dex\n") || bytes.get(7) != Some(&0) {
        return None;
    }
    let file_size = read_u32_le(bytes, 32)? as usize;
    let header_size = read_u32_le(bytes, 36)? as usize;
    let string_count = read_u32_le(bytes, 56)? as usize;
    let string_ids_off = read_u32_le(bytes, 60)? as usize;
    if header_size != 0x70 || file_size > bytes.len() || file_size < 0x70 || string_count > 250_000 {
        return None;
    }
    let table_bytes = string_count.checked_mul(4)?;
    if string_ids_off < 0x70 || string_ids_off.checked_add(table_bytes)? > file_size {
        return None;
    }

    let mut strings = Vec::with_capacity(string_count.min(8192));
    let mut total_string_bytes = 0usize;
    for index in 0..string_count {
        let item_offset = string_ids_off.checked_add(index.checked_mul(4)?)?;
        let data_offset = read_u32_le(bytes, item_offset)? as usize;
        if data_offset < 0x70 || data_offset >= file_size {
            continue;
        }
        let mut cursor = match read_uleb128(bytes, data_offset, file_size) {
            Some(value) => value,
            None => continue,
        };
        let end_limit = cursor.saturating_add(32 * 1024).min(file_size);
        let start = cursor;
        while cursor < end_limit && bytes[cursor] != 0 {
            cursor += 1;
        }
        if cursor >= end_limit || bytes[cursor] != 0 {
            continue;
        }
        let length = cursor - start;
        if length == 0 || total_string_bytes.saturating_add(length) > 24 * 1024 * 1024 {
            continue;
        }
        total_string_bytes += length;
        // MUTF-8's ASCII subset is identical to UTF-8; lossy decode is sufficient for
        // IOC patterns (hosts, tokens, paths) while safely handling other characters.
        let value = String::from_utf8_lossy(&bytes[start..cursor]).into_owned();
        if !value.trim().is_empty() {
            strings.push(value);
        }
    }
    Some(strings)
}

fn is_dex_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "classes.dex"
        || (lower.starts_with("classes") && lower.ends_with(".dex")
            && lower[7..lower.len() - 4].chars().all(|ch| ch.is_ascii_digit()))
}

fn decode_base64_candidate(value: &str) -> Option<String> {
    let candidate = value.trim();
    if candidate.len() < 20
        || candidate.len() > 8192
        || candidate.len() % 4 == 1
        || !candidate
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=_-".contains(&byte))
    {
        return None;
    }
    let decoded = STANDARD
        .decode(candidate)
        .or_else(|_| URL_SAFE.decode(candidate))
        .or_else(|_| STANDARD_NO_PAD.decode(candidate))
        .or_else(|_| URL_SAFE_NO_PAD.decode(candidate))
        .ok()?;
    if decoded.is_empty() || decoded.len() > 16 * 1024 {
        return None;
    }
    let printable = decoded
        .iter()
        .filter(|byte| matches!(**byte, b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
        .count();
    if (printable as f64) / (decoded.len() as f64) < 0.88 {
        return None;
    }
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

/// Decode bounded Base64 tokens embedded in larger string constants, not just
/// strings that consist entirely of Base64. This catches simple config wrappers
/// such as `endpoint=<base64>` while avoiding binary-heavy outputs.
fn decode_base64_candidates(value: &str) -> Vec<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::new();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        while cursor < bytes.len()
            && !(bytes[cursor].is_ascii_alphanumeric() || b"+/_-".contains(&bytes[cursor]))
        {
            cursor += 1;
        }
        let start = cursor;
        while cursor < bytes.len()
            && (bytes[cursor].is_ascii_alphanumeric() || b"+/_-".contains(&bytes[cursor]))
        {
            cursor += 1;
        }
        let core_end = cursor;
        while cursor < bytes.len() && bytes[cursor] == b'=' && cursor - core_end < 2 {
            cursor += 1;
        }
        let length = cursor.saturating_sub(start);
        if (20..=8192).contains(&length) {
            if let Some(decoded_value) = decode_base64_candidate(&value[start..cursor]) {
                decoded.push(decoded_value);
            }
        }
    }
    decoded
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
    let host_re = Regex::new(
        r#"(?i)\b(?:api\.telegram\.org|telegram\.org|t\.me|telegram\.me|[a-z0-9-]+\.firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app|[a-z0-9-]+\.firebasestorage\.app|firebasestorage\.googleapis\.com|[a-z0-9-]+\.appspot\.com|[a-z0-9-]+\.firebaseapp\.com|firebaseinstallations\.googleapis\.com|firestore\.googleapis\.com)\b(?:/[^\s"']{0,256})?"#,
    )
    .expect("valid host regex");
    let telegram_token_re = Regex::new(r"(?i)(?:bot)?(\d{6,12}:[A-Za-z0-9_-]{25,})").expect("valid token regex");
    let telegram_id_re = Regex::new(r#"(?i)["']?(?:chat[_-]?id|owner[_-]?id|bot[_-]?id)["']?\s*[:=]\s*["']?(-?\d{4,20})"#).expect("valid id regex");
    let telegram_id_key_re = Regex::new(r"(?i)\b(?:chat[_-]?id|owner[_-]?id|bot[_-]?id)\b").expect("valid ID key regex");
    let numeric_constant_re = Regex::new(r"^-?\d{4,20}$").expect("valid numeric constant regex");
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
        "StorageReference",
        "getDownloadUrl",
        "putFile(",
        "uploadBytes",
        "uploadFile",
        "FileUpload",
        "sendDocument",
        "sendPhoto",
        "sendVideo",
        "sendMessage",
        "getUpdates",
        "TelegramBot",
        "BotApi",
        "sendMediaGroup",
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
    let mut inventory = Vec::new();

    let count = archive.len().min(MAX_ENTRIES);
    let mut decoded_base64_total = 0usize;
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
        if inventory.len() < 500 {
            inventory.push(name.clone());
        }
        if let Some(label) = relevant_file_label(&name) {
            push_unique(&mut relevant, format!("{label}: {name}"));
        }

        let declared_size = entry.size();
        if declared_size == 0 {
            continue;
        }
        let remaining = MAX_TOTAL_BYTES.saturating_sub(report.scanned_bytes);
        let entry_cap = if is_dex_entry(&name) { MAX_DEX_BYTES } else { MAX_ENTRY_BYTES };
        let limit = declared_size.min(entry_cap).min(remaining);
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

        // Prefer DEX string constants over noisy binary-byte scanning. Other archive
        // entries are inspected as raw text/ASCII-compatible bytes.
        let dex_strings = if is_dex_entry(&name) { extract_dex_strings(&buffer) } else { None };
        let candidates: Vec<String> = match dex_strings.filter(|items| !items.is_empty()) {
            Some(strings) => strings,
            None => vec![String::from_utf8_lossy(&buffer).into_owned()],
        };

        let mut decoded_candidates = Vec::new();
        for text in &candidates {
            let remaining = 512usize.saturating_sub(decoded_base64_total + decoded_candidates.len());
            if remaining == 0 || decoded_candidates.len() >= 128 {
                break;
            }
            decoded_candidates.extend(
                decode_base64_candidates(text)
                    .into_iter()
                    .take(remaining.min(128usize.saturating_sub(decoded_candidates.len()))),
            );
        }
        decoded_base64_total = decoded_base64_total.saturating_add(decoded_candidates.len());
        let has_telegram_id_key = is_dex_entry(&name)
            && candidates.iter().any(|text| telegram_id_key_re.is_match(text));
        if has_telegram_id_key {
            // DEX stores string constants separately. Some apps keep `chat_id` and
            // the numeric constant in distinct string-id entries, so report a
            // masked possible ID when both appear in the same DEX file.
            for candidate in candidates
                .iter()
                .filter(|candidate| {
                    let value = candidate.trim();
                    numeric_constant_re.is_match(value) && value.trim_start_matches('-').len() >= 6
                })
                .take(12)
            {
                let digits = candidate.trim().trim_start_matches('-');
                let masked = if digits.len() <= 6 {
                    "[REDACTED]".to_string()
                } else {
                    format!("{}…{}", &digits[..3], &digits[digits.len() - 3..])
                };
                push_unique(
                    &mut telegram_ids,
                    format!("Possible Telegram ID-like numeric constant in {name}: {masked}"),
                );
            }
        }
        let scan_candidates = candidates.iter().chain(decoded_candidates.iter());
        for text in scan_candidates {
            for capture in url_re.find_iter(text) {
                let raw = capture.as_str().trim_end_matches(['.', ',', ';', ')', ']', '}']);
                push_unique(&mut urls, format!("{} [file: {name}]", mask_url(raw, &telegram_token_re, &secret_re)));
            }
            for capture in host_re.find_iter(text) {
                let raw = capture.as_str().trim_end_matches(['.', ',', ';', ')', ']', '}']);
                push_unique(&mut urls, format!("{} [file: {name}]", mask_url(raw, &telegram_token_re, &secret_re)));
            }
            for capture in telegram_token_re.find_iter(text) {
                push_unique(&mut secrets, format!("Telegram bot-token-shaped value in {name}: {}", mask_secret(capture.as_str())));
            }
            for capture in telegram_id_re.captures_iter(text) {
                if let Some(id) = capture.get(1) {
                    let raw = id.as_str();
                    let digits = raw.trim_start_matches('-');
                    let masked = if digits.len() <= 6 { "[REDACTED]".to_string() } else { format!("{}…{}", &digits[..3], &digits[digits.len() - 3..]) };
                    push_unique(&mut telegram_ids, format!("Telegram ID-like value in {name}: {masked}"));
                }
            }
            for (label, regex) in &key_patterns {
                if regex.is_match(text) {
                    push_unique(&mut secrets, format!("{label} in {name}: [REDACTED]"));
                }
            }
            for capture in firebase_re.find_iter(text) {
                push_unique(&mut firebase, format!("{} in {name}", capture.as_str().to_ascii_lowercase()));
            }
            for capture in upload_re.find_iter(text) {
                push_unique(&mut upload, format!("{} in {name}", capture.as_str()));
            }
            for capture in ip_re.find_iter(text) {
                push_unique(&mut ips, format!("{} in {name}", capture.as_str()));
            }
            let lower_text = text.to_ascii_lowercase();
            for marker in &code_markers {
                let lower_marker = marker.to_ascii_lowercase();
                if text.contains(*marker) || lower_text.contains(lower_marker.as_str()) {
                    push_unique(&mut code, format!("{marker} in {name}"));
                }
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
    report.file_inventory = inventory;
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
                Ok(report) => serde_json::to_string(&report).unwrap_or_else(|_| json_error("Could not serialize scan report")),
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

    fn dex_with_string(value: &str) -> Vec<u8> {
        let payload = value.as_bytes();
        assert!(payload.len() < 128, "test DEX fixture uses a single-byte ULEB128 length");
        let data_offset = 0x74usize;
        let file_size = data_offset + 1 + payload.len() + 1;
        let mut dex = vec![0u8; file_size];
        dex[..8].copy_from_slice(b"dex\n039\0");
        dex[32..36].copy_from_slice(&(file_size as u32).to_le_bytes());
        dex[36..40].copy_from_slice(&(0x70u32).to_le_bytes());
        dex[56..60].copy_from_slice(&(1u32).to_le_bytes());
        dex[60..64].copy_from_slice(&(0x70u32).to_le_bytes());
        dex[0x70..0x74].copy_from_slice(&(data_offset as u32).to_le_bytes());
        dex[data_offset] = payload.len() as u8;
        dex[data_offset + 1..data_offset + 1 + payload.len()].copy_from_slice(payload);
        dex[file_size - 1] = 0;
        dex
    }

    fn dex_with_two_strings(first: &str, second: &str) -> Vec<u8> {
        let values = [first.as_bytes(), second.as_bytes()];
        assert!(values.iter().all(|value| value.len() < 128));
        let ids_offset = 0x70usize;
        let first_data = ids_offset + values.len() * 4;
        let first_item_len = 1 + values[0].len() + 1;
        let second_data = first_data + first_item_len;
        let file_size = second_data + 1 + values[1].len() + 1;
        let mut dex = vec![0u8; file_size];
        dex[..8].copy_from_slice(b"dex\n039\0");
        dex[32..36].copy_from_slice(&(file_size as u32).to_le_bytes());
        dex[36..40].copy_from_slice(&(0x70u32).to_le_bytes());
        dex[56..60].copy_from_slice(&(2u32).to_le_bytes());
        dex[60..64].copy_from_slice(&(ids_offset as u32).to_le_bytes());
        dex[ids_offset..ids_offset + 4].copy_from_slice(&(first_data as u32).to_le_bytes());
        dex[ids_offset + 4..ids_offset + 8].copy_from_slice(&(second_data as u32).to_le_bytes());
        dex[first_data] = values[0].len() as u8;
        dex[first_data + 1..first_data + 1 + values[0].len()].copy_from_slice(values[0]);
        dex[first_data + first_item_len - 1] = 0;
        dex[second_data] = values[1].len() as u8;
        dex[second_data + 1..second_data + 1 + values[1].len()].copy_from_slice(values[1]);
        dex[file_size - 1] = 0;
        dex
    }

    #[test]
    fn extracts_real_dex_string_id_table() {
        let expected = "https://api.telegram.org/bot123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890/sendDocument";
        let strings = extract_dex_strings(&dex_with_string(expected)).unwrap();
        assert_eq!(strings, vec![expected.to_string()]);
    }

    #[test]
    fn decodes_base64_endpoint_string() {
        let decoded = decode_base64_candidate("aHR0cHM6Ly9hcGkudGVsZWdyYW0ub3Jn");
        assert_eq!(decoded.as_deref(), Some("https://api.telegram.org"));
        let embedded = decode_base64_candidates("endpoint=aHR0cHM6Ly9hcGkudGVsZWdyYW0ub3Jn;mode=upload");
        assert_eq!(embedded, vec!["https://api.telegram.org".to_string()]);
    }

    #[test]
    fn flags_split_telegram_id_key_and_numeric_dex_constant() {
        let path = std::env::temp_dir().join(format!("safeapk-rust-id-test-{}.apk", std::process::id()));
        let file = File::create(&path).unwrap();
        let mut zip = ZipWriter::new(file);
        let options = SimpleFileOptions::default();
        // DEX stores string constants separately; exercise a key and ID in
        // different string-id entries.
        let dex = dex_with_two_strings("chat_id", "123456789");
        zip.start_file("classes.dex", options).unwrap();
        zip.write_all(&dex).unwrap();
        zip.finish().unwrap();
        let report = scan_apk(&path);
        assert!(report.telegram_ids_masked.iter().any(|item| item.contains("123…789")));
        let _ = std::fs::remove_file(path);
    }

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
        zip.write_all(&dex_with_string("https://api.telegram.org/bot123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890/sendDocument DevicePolicyManager lockNow")).unwrap();
        zip.start_file("assets/settings.json", options).unwrap();
        zip.write_all(br#"{"chat_id":"123456789", "endpoint":"https://example.test/upload?api_key=secret-value"}"#).unwrap();
        zip.finish().unwrap();

        let report = scan_apk(&path);
        let output = serde_json::to_string(&report).unwrap();
        assert!(!report.secret_patterns_masked.is_empty());
        assert!(report.code_indicators.iter().any(|item| item.contains("DevicePolicyManager") && item.contains("classes.dex")));
        assert!(report.urls.iter().any(|item| item.contains("[REDACTED]")));
        assert!(!output.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"));
        assert!(!output.contains("secret-value"));
        let _ = std::fs::remove_file(path);
    }
}
