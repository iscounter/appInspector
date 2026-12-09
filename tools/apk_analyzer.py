"""Offline defensive APK static analyzer. Never installs, launches, or network-connects to samples."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ANDROID_PERMISSION = f"{{{ANDROID_NS}}}name"
ANDROID_COMPONENT_PERMISSION = f"{{{ANDROID_NS}}}permission"

URL_RE = re.compile(r"(?i)\b(?:https?|wss?)://[^\s\"'<>]{3,512}")
KNOWN_HOST_RE = re.compile(r"(?i)\b(?:api\.telegram\.org|telegram\.org|t\.me|telegram\.me|[a-z0-9-]+\.firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app|[a-z0-9-]+\.firebasestorage\.app|firebasestorage\.googleapis\.com|[a-z0-9-]+\.appspot\.com|[a-z0-9-]+\.firebaseapp\.com|firebaseinstallations\.googleapis\.com|firestore\.googleapis\.com)\b(?:/[^\s\"'<>]{0,256})?")
BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9_+/-]{20,8192}={0,2}")
# Telegram tokens are commonly embedded in paths like /bot123456:ABC.../sendDocument.
# Do not require a word boundary before the numeric ID because it follows the word "bot".
TELEGRAM_TOKEN_RE = re.compile(r"(?i)(?:bot)?(\d{6,12}:[A-Za-z0-9_-]{25,})")
TELEGRAM_ID_RE = re.compile(
    r"(?i)[\"']?(?:chat[_-]?id|owner[_-]?id|bot[_-]?id)[\"']?\s*[:=]\s*[\"']?(-?\d{4,20})"
)
GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
UPLOAD_RE = re.compile(
    r"(?i)/(?:upload|uploads|exfil|backup|sync|transfer|collect|media|photos?|files?|sendDocument|sendPhoto|sendVideo)(?:[/?#.]|\b)"
)
TELEGRAM_ID_KEY_RE = re.compile(r"(?i)\b(?:chat[_-]?id|bot[_-]?id|telegram[_-]?token|owner[_-]?id)\b")
SENSITIVE_QUERY_KEYS = {
    "token", "access_token", "auth", "authorization", "api_key", "apikey",
    "key", "secret", "password", "passwd", "signature", "sig", "bot_token",
    "chat_id", "owner_id", "bot_id",
}

CODE_MARKERS = (
    # Device control / coercion surfaces.
    "DevicePolicyManager", "lockNow", "wipeData", "setDeviceOwner", "BIND_DEVICE_ADMIN",
    "AccessibilityService", "AccessibilityEvent", "performGlobalAction", "BIND_ACCESSIBILITY_SERVICE",
    "NotificationListenerService", "BIND_NOTIFICATION_LISTENER_SERVICE", "VpnService", "BIND_VPN_SERVICE",
    # Data collection and network upload surfaces.
    "MediaProjection", "MANAGE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_SMS", "READ_CALL_LOG",
    "BOOT_COMPLETED", "FirebaseStorage", "FirebaseDatabase", "UploadTask", "StorageReference", "getDownloadUrl",
    "putFile(", "uploadBytes", "uploadFile", "FileUpload", "sendDocument", "sendPhoto", "sendVideo",
    "sendMessage", "getUpdates", "TelegramBot", "BotApi", "sendMediaGroup", "OkHttpClient", "HttpURLConnection",
    "Retrofit", "MultipartBody", "sendMultipart", "ContentResolver", "MediaStore",
    "getExternalStorageDirectory", "requestInstallPackages", "api.telegram.org",
    # Dynamic code loading / persistence indicators.
    "DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader", "loadDex", "System.loadLibrary",
    "Runtime.getRuntime", "BOOT_COMPLETED", "requestIgnoreBatteryOptimizations",
)

PERMISSION_RULES = {
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("HIGH", "All-files access capability"),
    "android.permission.SYSTEM_ALERT_WINDOW": ("HIGH", "Display-over-other-apps capability"),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("HIGH", "Can request APK installation"),
    "android.permission.READ_SMS": ("HIGH", "Read SMS capability"),
    "android.permission.RECEIVE_SMS": ("HIGH", "Receive SMS capability"),
    "android.permission.SEND_SMS": ("HIGH", "Send SMS capability"),
    "android.permission.READ_CALL_LOG": ("HIGH", "Read call history capability"),
    "android.permission.WRITE_SETTINGS": ("REVIEW", "Modify system settings capability"),
    "android.permission.PACKAGE_USAGE_STATS": ("REVIEW", "Usage access capability"),
    "android.permission.QUERY_ALL_PACKAGES": ("REVIEW", "Broad installed-app visibility capability"),
    "android.permission.READ_CONTACTS": ("REVIEW", "Read contacts capability"),
    "android.permission.READ_PHONE_STATE": ("REVIEW", "Phone state information capability"),
    "android.permission.RECORD_AUDIO": ("REVIEW", "Microphone capability"),
    "android.permission.CAMERA": ("REVIEW", "Camera capability"),
    "android.permission.READ_EXTERNAL_STORAGE": ("REVIEW", "Legacy shared-storage read capability"),
    "android.permission.READ_MEDIA_IMAGES": ("REVIEW", "Read images capability"),
    "android.permission.READ_MEDIA_VIDEO": ("REVIEW", "Read videos capability"),
    "android.permission.READ_MEDIA_AUDIO": ("REVIEW", "Read audio capability"),
    "android.permission.ACCESS_FINE_LOCATION": ("REVIEW", "Precise location capability"),
    "android.permission.ACCESS_COARSE_LOCATION": ("REVIEW", "Approximate location capability"),
    "android.permission.RECEIVE_BOOT_COMPLETED": ("INFO", "Start-after-reboot broadcast requested"),
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": ("REVIEW", "Requests exemption from battery optimizations"),
}


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    evidence: list[str]


class ApkScanError(Exception):
    """Raised when the selected file is not a safe, readable APK/ZIP input."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def mask_secret(value: str) -> str:
    if len(value) <= 10:
        return "[redacted]"
    return f"{value[:5]}…{value[-3:]}"


def mask_identifier(value: str) -> str:
    """Partially mask numeric Telegram chat/owner identifiers in reports."""
    digits = value.lstrip("-")
    if len(digits) <= 6:
        return "[masked ID]"
    return f"{digits[:3]}…{digits[-3:]}"


def redact_url(value: str) -> str:
    """Remove bot tokens, URL credentials, and secret-like query parameter values."""
    value = TELEGRAM_TOKEN_RE.sub(lambda m: f"{m.group(0)[:3]}[REDACTED]" if m.group(0).lower().startswith("bot") else "[REDACTED]", value)
    try:
        parts = urlsplit(value)
        # Drop any username/password embedded in a URL authority.
        hostname = parts.hostname or ""
        if parts.port:
            hostname = f"{hostname}:{parts.port}"
        query: list[tuple[str, str]] = []
        for key, item in parse_qsl(parts.query, keep_blank_values=True):
            if key.lower() in SENSITIVE_QUERY_KEYS or TELEGRAM_TOKEN_RE.search(item):
                item = "[REDACTED]"
            query.append((key, item))
        safe_query = urlencode(query).replace("%5BREDACTED%5D", "[REDACTED]")
        return urlunsplit((parts.scheme, hostname, parts.path, safe_query, parts.fragment))
    except ValueError:
        return value


def safe_decode(data: bytes) -> str:
    # Latin-1 preserves ASCII strings in DEX/native/binary XML blobs for pattern scanning.
    return data.decode("latin-1", errors="ignore")


def extract_dex_strings(data: bytes) -> list[str]:
    """Extract bounded DEX string-id/string-data values without loading code."""
    if len(data) < 0x70 or not data.startswith(b"dex\n") or data[7:8] != b"\0":
        return []
    try:
        file_size = int.from_bytes(data[32:36], "little")
        header_size = int.from_bytes(data[36:40], "little")
        string_count = int.from_bytes(data[56:60], "little")
        string_ids_offset = int.from_bytes(data[60:64], "little")
    except (IndexError, ValueError):
        return []
    if header_size != 0x70 or file_size < 0x70 or file_size > len(data) or string_count > 250_000:
        return []
    table_end = string_ids_offset + string_count * 4
    if string_count == 0 or string_ids_offset < 0x70 or table_end > file_size:
        return []

    values: list[str] = []
    total_string_bytes = 0
    for index in range(string_count):
        item_offset = string_ids_offset + index * 4
        data_offset = int.from_bytes(data[item_offset:item_offset + 4], "little")
        if data_offset < 0x70 or data_offset >= file_size:
            continue
        cursor = data_offset
        for _ in range(5):
            if cursor >= file_size:
                break
            current = data[cursor]
            cursor += 1
            if current & 0x80 == 0:
                break
        else:
            continue
        end = data.find(b"\0", cursor, min(file_size, cursor + 32 * 1024))
        if end < 0:
            continue
        size = end - cursor
        if size == 0 or total_string_bytes + size > 24 * 1024 * 1024:
            continue
        total_string_bytes += size
        value = data[cursor:end].decode("latin-1", errors="ignore")
        if value.strip():
            values.append(value)
    return values


def decode_base64_candidate(value: str) -> str | None:
    candidate = value.strip()
    if not 20 <= len(candidate) <= 8192 or len(candidate) % 4 == 1:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_+/=-]+", candidate):
        return None
    padded = candidate + "=" * ((4 - len(candidate) % 4) % 4)
    decoded: bytes | None = None
    for altchars in (None, b"-_"):
        try:
            decoded = base64.b64decode(padded, altchars=altchars, validate=True)
            break
        except (ValueError, binascii.Error):
            continue
    if not decoded or len(decoded) > 16 * 1024:
        return None
    printable = sum(byte in (9, 10, 13) or 0x20 <= byte <= 0x7E for byte in decoded)
    if printable / len(decoded) < 0.88:
        return None
    return decoded.decode("latin-1", errors="ignore")


def decode_embedded_base64(value: str, max_results: int = 128) -> list[str]:
    """Decode bounded Base64 tokens even when wrapped in config/code text."""
    decoded: list[str] = []
    for match in BASE64_TOKEN_RE.finditer(value):
        item = decode_base64_candidate(match.group(0))
        if item is not None:
            decoded.append(item)
            if len(decoded) >= max_results:
                break
    return decoded


def parse_manifest_with_androguard(path: Path) -> dict[str, Any]:
    """Decode Android binary XML when optional Androguard is installed."""
    try:
        from androguard.core.apk import APK  # type: ignore
    except ImportError:
        return {"available": False, "reason": "Install requirements.txt to decode binary AndroidManifest.xml."}

    try:
        apk_obj = APK(str(path))
        manifest = apk_obj.get_android_manifest_xml()
        if manifest is None:
            return {"available": False, "reason": "Androguard did not return a decoded manifest."}
        permissions: list[str] = []
        components: list[dict[str, str]] = []
        for element in manifest.iter():
            tag = element.tag.split("}")[-1]
            if tag in {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}:
                name = element.attrib.get(ANDROID_PERMISSION) or element.attrib.get("name")
                if name:
                    permissions.append(name)
            if tag in {"service", "receiver", "activity", "provider"}:
                permission = element.attrib.get(ANDROID_COMPONENT_PERMISSION) or element.attrib.get("permission")
                component_name = element.attrib.get(ANDROID_PERMISSION) or element.attrib.get("name") or "unknown"
                if permission:
                    components.append({"type": tag, "name": component_name, "permission": permission})
        return {
            "available": True,
            "package": apk_obj.get_package(),
            "app_name": str(apk_obj.get_app_name() or "Unknown app"),
            "version_name": str(apk_obj.get_androidversion_name() or "Unknown"),
            "target_sdk": str(apk_obj.get_target_sdk_version() or "Unknown"),
            "permissions": sorted(set(permissions or apk_obj.get_permissions() or [])),
            "components": components,
        }
    except Exception as exc:  # noqa: BLE001 - untrusted APK parser boundary; keep fallback string scan available.
        return {"available": False, "reason": f"Manifest decoder error: {type(exc).__name__}: {exc}"}


def parse_plain_manifest(data: bytes) -> dict[str, Any]:
    """Fallback parser for unpacked text XML manifests and test fixtures."""
    try:
        root = ET.fromstring(data)
    except (ET.ParseError, ValueError):
        return {"available": False, "reason": "Manifest is binary XML or could not be parsed as text XML."}
    permissions: list[str] = []
    components: list[dict[str, str]] = []
    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag.startswith("uses-permission"):
            name = elem.attrib.get(ANDROID_PERMISSION) or elem.attrib.get("name")
            if name:
                permissions.append(name)
        if tag in {"service", "receiver", "activity", "provider"}:
            permission = elem.attrib.get(ANDROID_COMPONENT_PERMISSION) or elem.attrib.get("permission")
            name = elem.attrib.get(ANDROID_PERMISSION) or elem.attrib.get("name") or "unknown"
            if permission:
                components.append({"type": tag, "name": name, "permission": permission})
    return {
        "available": True,
        "package": root.attrib.get("package", "Unknown"),
        "app_name": "Unknown app",
        "version_name": root.attrib.get(f"{{{ANDROID_NS}}}versionName", "Unknown"),
        "target_sdk": "Unknown",
        "permissions": sorted(set(permissions)),
        "components": components,
    }


def _file_flags(name: str) -> list[str]:
    lower = name.lower()
    flags: list[str] = []
    if lower == "androidmanifest.xml":
        flags.append("Android manifest XML")
    if re.fullmatch(r"classes\d*\.dex", lower):
        flags.append("DEX bytecode")
    if lower.endswith(".xml"):
        flags.append("XML resource/config")
    if lower.endswith((".json", ".properties", ".yaml", ".yml", ".toml", ".ini")):
        flags.append("app config/resource")
    if lower.endswith((".js", ".html", ".htm")):
        flags.append("script/web asset")
    if lower.endswith(".so"):
        flags.append("native library")
    if lower.endswith((".apk", ".apks", ".xapk")):
        flags.append("embedded APK/package")
    if lower.endswith((".db", ".sqlite", ".sqlite3")):
        flags.append("packaged database")
    if lower.endswith((".jar", ".aar")):
        flags.append("packaged Java/Android library")
    if "firebase" in lower or "google-services" in lower:
        flags.append("Firebase-related filename")
    if "telegram" in lower or "bot" in lower:
        flags.append("Telegram/bot-related filename")
    if "accessibility" in lower:
        flags.append("Accessibility-related filename")
    if "device_admin" in lower or "deviceadmin" in lower:
        flags.append("Device Admin-related filename")
    return flags


def analyze_apk(path: Path, max_uncompressed_mb: int = 512, max_entry_mb: int = 64) -> dict[str, Any]:
    path = path.expanduser().resolve()
    if not path.is_file():
        raise ApkScanError(f"File not found: {path}")
    if max_uncompressed_mb < 1 or max_entry_mb < 1:
        raise ApkScanError("Scan limits must be positive.")
    if not zipfile.is_zipfile(path):
        raise ApkScanError("Input is not a readable APK/ZIP archive.")

    max_total = max_uncompressed_mb * 1024 * 1024
    max_entry = max_entry_mb * 1024 * 1024
    inventory: list[dict[str, Any]] = []
    suspicious_files: list[str] = []
    urls: set[str] = set()
    secret_indicators: set[str] = set()
    telegram_ids: set[str] = set()
    code_indicators: set[str] = set()
    firebase_indicators: set[str] = set()
    upload_indicators: set[str] = set()
    ip_indicators: set[str] = set()
    raw_manifest: bytes | None = None
    scanned_bytes = 0
    decoded_base64_total = 0
    truncated_entries: list[str] = []

    try:
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > 50_000:
                raise ApkScanError("Archive contains more than 50,000 entries; scan stopped for safety.")
            for info in infos:
                if info.is_dir():
                    continue
                name = info.filename
                flags = _file_flags(name)
                inventory.append({
                    "path": name,
                    "compressed_size": info.compress_size,
                    "uncompressed_size": info.file_size,
                    "compression_ratio": round(info.file_size / max(info.compress_size, 1), 2),
                })
                if flags:
                    suspicious_files.append(f"{name} ({', '.join(flags)})")

                if name == "AndroidManifest.xml":
                    try:
                        with archive.open(info, "r") as manifest_handle:
                            raw_manifest = manifest_handle.read(min(max_entry, max(info.file_size, 1)) + 1)[:max_entry]
                    except (OSError, RuntimeError, zipfile.BadZipFile):
                        raw_manifest = None

                if scanned_bytes >= max_total:
                    truncated_entries.append(name)
                    continue
                allowed = min(info.file_size, max_entry, max_total - scanned_bytes)
                if info.file_size > allowed:
                    truncated_entries.append(name)
                try:
                    with archive.open(info, "r") as handle:
                        data = handle.read(allowed + 1)
                except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                    truncated_entries.append(f"{name} [read error: {type(exc).__name__}]")
                    continue
                if len(data) > allowed:
                    data = data[:allowed]
                    truncated_entries.append(name)
                scanned_bytes += len(data)
                if not data:
                    continue
                if re.fullmatch(r"classes\d*\.dex", name.lower()):
                    primary_strings = extract_dex_strings(data) or [safe_decode(data)]
                else:
                    primary_strings = [safe_decode(data)]
                candidates = list(primary_strings)
                decoded_candidates: list[str] = []
                for text in primary_strings:
                    remaining = min(128 - len(decoded_candidates), 512 - decoded_base64_total - len(decoded_candidates))
                    if remaining <= 0:
                        break
                    decoded_candidates.extend(decode_embedded_base64(text, max_results=remaining))
                decoded_base64_total += len(decoded_candidates)
                candidates.extend(decoded_candidates)

                # DEX constants are separate string-id entries. Some apps store a
                # Telegram ID key and its numeric value as separate literals.
                if re.fullmatch(r"classes\d*\.dex", name.lower()) and any(
                    TELEGRAM_ID_KEY_RE.search(text) for text in primary_strings
                ):
                    numeric_candidates = 0
                    for text in primary_strings:
                        numeric = text.strip()
                        if re.fullmatch(r"-?\d{6,20}", numeric):
                            telegram_ids.add(
                                f"Possible Telegram ID-like numeric constant in {name}: {mask_identifier(numeric)}"
                            )
                            numeric_candidates += 1
                            if numeric_candidates >= 12:
                                break
                for strings in candidates:
                    for match in URL_RE.finditer(strings):
                        raw_url = match.group(0).rstrip(".,;:)]}")
                        if len(raw_url) <= 512 and not any(host in raw_url.lower() for host in (
                            "schemas.android.com", "www.w3.org/", "xml.org/",
                        )):
                            urls.add(f"{redact_url(raw_url)} [file: {name}]")
                    for match in KNOWN_HOST_RE.finditer(strings):
                        raw_host = match.group(0).rstrip(".,;:)]}")
                        if len(raw_host) <= 512:
                            urls.add(f"{redact_url(raw_host)} [file: {name}]")
                    for match in TELEGRAM_TOKEN_RE.finditer(strings):
                        secret_indicators.add(
                            f"Telegram bot-token-shaped value in {name}: {mask_secret(match.group(1))}"
                        )
                    for match in GOOGLE_KEY_RE.finditer(strings):
                        secret_indicators.add(f"Google API-key-shaped value in {name}: {mask_secret(match.group(0))}")
                    for match in AWS_KEY_RE.finditer(strings):
                        secret_indicators.add(f"AWS access-key-shaped value in {name}: {mask_secret(match.group(0))}")
                    for match in JWT_RE.finditer(strings):
                        secret_indicators.add(f"JWT-shaped value in {name}: {mask_secret(match.group(0))}")
                    for match in GITHUB_TOKEN_RE.finditer(strings):
                        secret_indicators.add(f"GitHub-token-shaped value in {name}: {mask_secret(match.group(0))}")
                    for match in SLACK_TOKEN_RE.finditer(strings):
                        secret_indicators.add(f"Slack-token-shaped value in {name}: {mask_secret(match.group(0))}")
                    for match in TELEGRAM_ID_RE.finditer(strings):
                        telegram_ids.add(f"Telegram chat/owner/bot ID-like value in {name}: {mask_identifier(match.group(1))}")
                    if TELEGRAM_ID_KEY_RE.search(strings) and not TELEGRAM_ID_RE.search(strings):
                        telegram_ids.add(f"Telegram bot/chat/owner identifier keyword in {name}; no simple numeric value extracted")

                    lower_strings = strings.lower()
                    for marker in CODE_MARKERS:
                        if marker.lower() in lower_strings:
                            code_indicators.add(f"{marker} in {name}")
                    if any(host in lower_strings for host in (
                        "firebaseio.com", "firebaseapp.com", "firebasestorage.googleapis.com",
                        "firebasedatabase.app", "googleapis.com/firebase", "firebaseinstallations.googleapis.com",
                        "firestore.googleapis.com",
                    )):
                        firebase_indicators.add(f"Firebase endpoint/domain string in {name}")
                    if UPLOAD_RE.search(strings):
                        upload_indicators.add(f"Upload/sync/collection-like path string in {name}")
                    for match in IP_RE.finditer(strings):
                        octets = [int(part) for part in match.group(0).split(".")]
                        if all(0 <= part <= 255 for part in octets):
                            ip_indicators.add(f"{match.group(0)} in {name}")
    except zipfile.BadZipFile as exc:
        raise ApkScanError(f"Invalid ZIP/APK archive: {exc}") from exc

    manifest = parse_manifest_with_androguard(path)
    if not manifest.get("available") and raw_manifest:
        text_manifest = parse_plain_manifest(raw_manifest)
        if text_manifest.get("available"):
            manifest = text_manifest

    findings: list[Finding] = []
    permissions = set(manifest.get("permissions", []))
    for permission, (severity, title) in PERMISSION_RULES.items():
        if permission in permissions:
            findings.append(Finding(severity, title, f"{permission} is declared. Declaration does not prove that it was granted or abused.", [permission]))

    components = manifest.get("components", [])
    accessibility_components = [c for c in components if c.get("permission") == "android.permission.BIND_ACCESSIBILITY_SERVICE"]
    admin_components = [c for c in components if c.get("permission") == "android.permission.BIND_DEVICE_ADMIN"]
    notification_components = [c for c in components if c.get("permission") == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"]
    vpn_components = [c for c in components if c.get("permission") == "android.permission.BIND_VPN_SERVICE"]
    if accessibility_components or any("Accessibility" in x or "BIND_ACCESSIBILITY" in x for x in code_indicators):
        findings.append(Finding("HIGH", "Accessibility service indicator", "The APK declares or contains Accessibility service markers. If the user enables the service, it may inspect or interact with screen content.", [c.get("name", "") for c in accessibility_components] or [x for x in code_indicators if "Accessibility" in x]))
    if admin_components or any("BIND_DEVICE_ADMIN" in x for x in code_indicators):
        findings.append(Finding("HIGH", "Device Admin indicator", "The APK declares or contains Device Admin markers. Declaration is not activation; actual policy capability depends on Android version and admin/owner status.", [c.get("name", "") for c in admin_components] or [x for x in code_indicators if "BIND_DEVICE_ADMIN" in x]))
    if notification_components:
        findings.append(Finding("REVIEW", "Notification listener indicator", "The APK declares a notification-listener service. If enabled, it may read notifications that Android exposes to notification listeners.", [c.get("name", "") for c in notification_components]))
    if vpn_components:
        findings.append(Finding("REVIEW", "VPN service indicator", "The APK declares a VPN service. A user-approved VPN can route device traffic through the app; inspect the provider and configuration.", [c.get("name", "") for c in vpn_components]))

    personal_permissions = {
        "android.permission.READ_SMS", "android.permission.READ_CONTACTS", "android.permission.READ_CALL_LOG",
        "android.permission.READ_EXTERNAL_STORAGE", "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO", "android.permission.READ_MEDIA_AUDIO",
        "android.permission.RECORD_AUDIO", "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION",
    }
    if "android.permission.INTERNET" in permissions and permissions.intersection(personal_permissions):
        findings.append(Finding("REVIEW", "Internet + personal-data permission combination", "Network access and personal-data capability are both declared. This deserves scrutiny but does not demonstrate exfiltration.", sorted(permissions.intersection(personal_permissions))))
        if upload_indicators or any("sendDocument" in marker or "sendPhoto" in marker or "putFile(" in marker for marker in code_indicators):
            findings.append(Finding("HIGH", "Potential personal-data transfer path", "The APK combines network access, personal-data permissions, and upload/transfer-related strings. This is a stronger triage signal, but static strings still do not prove that user data was read or transmitted.", sorted(permissions.intersection(personal_permissions))))
    if any("api.telegram.org" in url.lower() for url in urls) or (secret_indicators and any("Telegram" in item for item in secret_indicators)):
        findings.append(Finding("REVIEW", "Telegram bot integration indicator", "Telegram API or bot-token-shaped strings were found. A Telegram endpoint alone may be a legitimate integration; treat a token plus upload/data-access indicators as a stronger signal.", sorted([u for u in urls if "api.telegram.org" in u.lower()] + [s for s in secret_indicators if "Telegram" in s])))
    if secret_indicators:
        findings.append(Finding("HIGH", "Hard-coded token / API-key patterns", "A string matches a common Telegram, Google, AWS, GitHub, Slack, or JWT-like credential pattern. Values are masked. Rotate any genuine exposed secret.", sorted(secret_indicators)))
    if telegram_ids:
        findings.append(Finding("REVIEW", "Telegram chat / owner ID indicator", "Telegram bot/chat/owner identifiers or configuration keys were found. Numeric IDs are partially masked in this report.", sorted(telegram_ids)))
    if firebase_indicators:
        findings.append(Finding("REVIEW", "Firebase endpoint indicators", "Firebase host/configuration strings were found. Firebase is common in legitimate apps; inspect database/storage security rules and observed access.", sorted(firebase_indicators)))
    if upload_indicators:
        findings.append(Finding("REVIEW", "Upload / sync / collection path indicators", "Strings resembling upload, backup, transfer, or collection paths were found. A string alone does not prove transmission.", sorted(upload_indicators)))
    if urls:
        findings.append(Finding("INFO", "Embedded network URL strings", "The package contains network URL strings. Secret-like URL values are masked; embedded URLs do not prove that connections were made.", sorted(urls)))
    if any(any(marker in item for marker in ("DevicePolicyManager", "lockNow", "wipeData")) for item in code_indicators):
        findings.append(Finding("HIGH", "Device lock / wipe API indicators", "The package contains references to Android device-policy lock or wipe APIs. This is not proof of execution or successful control of a device.", sorted(x for x in code_indicators if any(m in x for m in ("DevicePolicyManager", "lockNow", "wipeData")))))
    if any(any(marker in item for marker in ("DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader", "loadDex")) for item in code_indicators):
        findings.append(Finding("REVIEW", "Dynamic code-loading indicators", "The APK references dynamic DEX/class loading. This can be used legitimately, but it may hide code that is downloaded or loaded after installation.", sorted(x for x in code_indicators if any(m in x for m in ("DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader", "loadDex")))))

    ranks = {"HIGH": 3, "REVIEW": 2, "INFO": 1}
    overall = max((item.severity for item in findings), key=lambda severity: ranks.get(severity, 0), default="NONE")
    report = {
        "tool": "SafeAPK Inspector",
        "version": "2.4.3",
        "file": path.name,
        "file_size": path.stat().st_size,
        "sha256": sha256_file(path),
        "overall_severity": overall,
        "manifest": manifest,
        "findings": [asdict(finding) for finding in findings],
        "archive": {
            "file_count": len(inventory),
            "scanned_uncompressed_bytes": scanned_bytes,
            "truncated_entries": truncated_entries,
            "inventory": inventory,
            "suspicious_files": sorted(set(suspicious_files)),
        },
        "indicators": {
            "urls": sorted(urls),
            "secret_patterns_masked": sorted(secret_indicators),
            "telegram_ids_masked": sorted(telegram_ids),
            "code_markers": sorted(code_indicators),
            "firebase_hosts": sorted(firebase_indicators),
            "upload_like_paths": sorted(upload_indicators),
            "ipv4_strings": sorted(ip_indicators),
        },
        "limitations": [
            "Static analysis only: the APK was not installed, executed, or network-connected.",
            "Indicators are not proof of malicious behavior; their absence is not proof of safety.",
            "Obfuscation, encryption, reflection, dynamically fetched code, or native packing can hide behavior.",
            "A URL or credential string does not prove that it was used or that personal data was sent.",
            "The inventory lists APK archive entries, not arbitrary files on the phone or private data belonging to other apps.",
        ],
    }
    return report


def markdown_report(report: dict[str, Any]) -> str:
    manifest = report.get("manifest", {})
    indicators = report["indicators"]
    findings = report["findings"]
    lines = [
        "# SafeAPK Inspector report", "",
        f"- **File:** `{report['file']}`",
        f"- **Package:** `{manifest.get('package', 'Unknown')}`",
        f"- **Version:** `{manifest.get('version_name', 'Unknown')}`",
        f"- **SHA-256:** `{report['sha256']}`",
        f"- **Overall severity:** **{report['overall_severity']}**",
        f"- **Manifest parser:** {'Androguard decoded' if manifest.get('available') else 'Not fully decoded'}", "",
        "> Static triage only. This report is not a malware verdict. The sample was not installed, executed, or uploaded.",
        "", "## Findings",
    ]
    if findings:
        for finding in findings:
            lines += [f"### [{finding['severity']}] {finding['title']}", finding["detail"], ""]
            if finding.get("evidence"):
                lines += ["Evidence:"] + [f"- `{item}`" for item in finding["evidence"][:50]] + [""]
    else:
        lines += ["No configured rules matched. This does not establish safety.", ""]
    sections = [
        ("Permissions", manifest.get("permissions", [])),
        ("URLs (sensitive values redacted)", indicators["urls"]),
        ("Masked credential patterns", indicators["secret_patterns_masked"]),
        ("Masked Telegram identifiers", indicators["telegram_ids_masked"]),
        ("Code markers", indicators["code_markers"]),
        ("Firebase hosts", indicators["firebase_hosts"]),
        ("Upload-like paths", indicators["upload_like_paths"]),
        ("IP address strings", indicators["ipv4_strings"]),
        ("Suspicious archive files", report["archive"]["suspicious_files"]),
    ]
    for heading, values in sections:
        lines += [f"## {heading}"]
        lines += ([f"- `{value}`" for value in values] if values else ["- No matches."])
        lines += [""]
    lines += ["## Archive inventory", f"- Entries: {report['archive']['file_count']}", f"- Uncompressed bytes scanned: {report['archive']['scanned_uncompressed_bytes']}", f"- Truncated entries: {len(report['archive']['truncated_entries'])}", ""]
    lines += ["## Limitations"] + [f"- {item}" for item in report["limitations"]]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline static scanner for Android APK files")
    parser.add_argument("apk", type=Path, help="APK file to inspect")
    parser.add_argument("--json", dest="json_path", type=Path, help="Write full JSON report")
    parser.add_argument("--markdown", dest="markdown_path", type=Path, help="Write Markdown report")
    parser.add_argument("--max-uncompressed-mb", type=int, default=512, help="Maximum total uncompressed bytes to scan (default: 512)")
    parser.add_argument("--max-entry-mb", type=int, default=64, help="Maximum bytes to scan from one archive entry (default: 64)")
    args = parser.parse_args(argv)
    if args.max_uncompressed_mb < 1 or args.max_entry_mb < 1:
        parser.error("scan limits must be positive")
    try:
        report = analyze_apk(args.apk, args.max_uncompressed_mb, args.max_entry_mb)
    except ApkScanError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - CLI boundary prevents untrusted files causing raw tracebacks.
        print(f"ERROR: unexpected scan failure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3

    print(f"SafeAPK Inspector: {report['file']}")
    print(f"SHA-256: {report['sha256']}")
    print(f"Overall severity: {report['overall_severity']}")
    print(f"Findings: {len(report['findings'])}")
    print(f"URLs: {len(report['indicators']['urls'])}; masked secret patterns: {len(report['indicators']['secret_patterns_masked'])}; archive entries: {report['archive']['file_count']}")
    for finding in report["findings"]:
        print(f"[{finding['severity']}] {finding['title']}: {finding['detail']}")
    if args.json_path:
        args.json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"JSON report: {args.json_path}")
    if args.markdown_path:
        args.markdown_path.write_text(markdown_report(report), encoding="utf-8")
        print(f"Markdown report: {args.markdown_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
