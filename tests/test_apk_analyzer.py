from __future__ import annotations

import json
import zipfile
from pathlib import Path

from apk_analyzer import analyze_apk, markdown_report

ROOT = Path(__file__).resolve().parents[1]


def make_test_apk(path: Path) -> None:
    manifest = b'''<?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.test">
      <uses-permission android:name="android.permission.INTERNET" />
      <uses-permission android:name="android.permission.READ_MEDIA_IMAGES" />
      <application>
        <service android:name=".SpyService" android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE" />
        <receiver android:name=".AdminReceiver" android:permission="android.permission.BIND_DEVICE_ADMIN" />
      </application>
    </manifest>'''
    fake_dex_strings = (
        b"https://api.telegram.org/bot123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890/sendDocument "
        b"https://example-project-default-rtdb.firebaseio.com/photos/upload "
        b"FirebaseStorage DevicePolicyManager lockNow wipeData AccessibilityService "
        b"chat_id=123456789 "
        b"https://example.org/upload/file "
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as apk:
        apk.writestr("AndroidManifest.xml", manifest)
        apk.writestr("classes.dex", fake_dex_strings)
        apk.writestr("assets/config.json", b'{"databaseURL":"https://demo.firebaseio.com"}')
        apk.writestr("assets/cache.db", b"test database")
        apk.writestr("assets/nested.apk", b"not-an-apk-test-fixture")
        apk.writestr("lib/arm64-v8a/libtest.so", b"native-library-fixture")


def test_scanner_detects_known_static_indicators(tmp_path: Path) -> None:
    apk_path = tmp_path / "sample.apk"
    make_test_apk(apk_path)

    report = analyze_apk(apk_path)

    assert report["sha256"]
    assert report["version"] == "2.3.5"
    assert report["manifest"]["package"] == "org.example.test"
    assert "android.permission.READ_MEDIA_IMAGES" in report["manifest"]["permissions"]
    assert any("Telegram bot-token-shaped" in item for item in report["indicators"]["secret_patterns_masked"])
    assert any("api.telegram.org" in url for url in report["indicators"]["urls"])
    assert report["indicators"]["firebase_hosts"]
    assert report["indicators"]["upload_like_paths"]
    assert any("DevicePolicyManager" in item for item in report["indicators"]["code_markers"])
    assert any("embedded APK" in item for item in report["archive"]["suspicious_files"])
    assert any("packaged database" in item for item in report["archive"]["suspicious_files"])
    assert any(f["title"] == "Accessibility service indicator" for f in report["findings"])
    assert any(f["title"] == "Device Admin indicator" for f in report["findings"])
    assert any(f["title"] == "Telegram bot integration indicator" for f in report["findings"])


def test_markdown_report_is_created(tmp_path: Path) -> None:
    apk_path = tmp_path / "sample.apk"
    make_test_apk(apk_path)
    report = analyze_apk(apk_path)
    rendered = markdown_report(report)
    assert "SafeAPK Inspector report" in rendered
    assert "Static triage only" in rendered
    assert "SHA-256" in rendered


def test_secrets_are_masked_not_emitted_in_raw_form(tmp_path: Path) -> None:
    apk_path = tmp_path / "sample.apk"
    make_test_apk(apk_path)
    report = analyze_apk(apk_path)
    flattened = json.dumps(report)
    assert "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890" not in flattened
    assert "Telegram bot-token-shaped value" in flattened


def test_invalid_file_is_rejected(tmp_path: Path) -> None:
    from apk_analyzer import ApkScanError
    bad = tmp_path / "not.apk"
    bad.write_text("not a zip", encoding="utf-8")
    try:
        analyze_apk(bad)
    except ApkScanError as exc:
        assert "APK/ZIP" in str(exc)
    else:
        raise AssertionError("expected ApkScanError")


def test_telegram_token_is_found_but_never_leaked_in_url_or_report(tmp_path: Path) -> None:
    apk_path = tmp_path / "token.apk"
    token = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as apk:
        apk.writestr("classes.dex", f"https://api.telegram.org/bot{token}/sendDocument".encode())

    report = analyze_apk(apk_path)
    flattened = json.dumps(report)

    assert any("Telegram bot-token-shaped" in item for item in report["indicators"]["secret_patterns_masked"])
    assert any("api.telegram.org/bot[REDACTED]" in url for url in report["indicators"]["urls"])
    assert token not in flattened


def test_chat_id_is_detected_and_partially_masked(tmp_path: Path) -> None:
    apk_path = tmp_path / "chatid.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as apk:
        apk.writestr("assets/settings.json", b'{"chat_id": "123456789", "owner_id": -987654321}')

    report = analyze_apk(apk_path)
    ids = " ".join(report["indicators"]["telegram_ids_masked"])

    assert "123…789" in ids
    assert "987…321" in ids
    assert "123456789" not in ids
    assert "987654321" not in ids


def test_sensitive_url_query_values_are_redacted(tmp_path: Path) -> None:
    apk_path = tmp_path / "query.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as apk:
        apk.writestr("assets/config.xml", b"https://example.org/upload?api_key=supersecret123&mode=sync")

    report = analyze_apk(apk_path)
    flattened = json.dumps(report)

    assert "api_key" in flattened
    assert "[REDACTED]" in flattened
    assert "supersecret123" not in flattened


def test_nested_apk_dex_native_and_database_inventory(tmp_path: Path) -> None:
    apk_path = tmp_path / "nested.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as apk:
        apk.writestr("classes2.dex", b"some dex strings")
        apk.writestr("lib/arm64-v8a/libpayload.so", b"native bytes")
        apk.writestr("assets/backup.sqlite", b"database bytes")
        apk.writestr("assets/other.apk", b"embedded package")

    report = analyze_apk(apk_path)
    files = " ".join(report["archive"]["suspicious_files"])

    assert "DEX bytecode" in files
    assert "native library" in files
    assert "packaged database" in files
    assert "embedded APK" in files


def test_android_app_requests_only_package_inventory_permission() -> None:
    import xml.etree.ElementTree as ET

    manifest = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
    uses_permissions = [node.get("{http://schemas.android.com/apk/res/android}name") for node in manifest if node.tag.endswith("uses-permission")]
    assert uses_permissions == ["android.permission.QUERY_ALL_PACKAGES"]
    assert "android.permission.INTERNET" not in uses_permissions
    assert "android.permission.READ_SMS" not in uses_permissions
    assert "android.permission.MANAGE_EXTERNAL_STORAGE" not in uses_permissions


def test_scanner_rejects_non_positive_scan_limits(tmp_path: Path) -> None:
    from apk_analyzer import ApkScanError

    apk_path = tmp_path / "empty-archive.apk"
    with zipfile.ZipFile(apk_path, "w"):
        pass
    try:
        analyze_apk(apk_path, max_uncompressed_mb=0)
    except ApkScanError as exc:
        assert "positive" in str(exc)
    else:
        raise AssertionError("expected scan-limit validation error")
