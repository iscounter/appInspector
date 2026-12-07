import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def test_manifest_declares_launcher_and_icon():
    manifest = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
    app = manifest.find("application")
    assert app is not None
    assert app.get(ANDROID_NS + "icon") == "@mipmap/ic_launcher"
    activity = app.find("activity")
    assert activity is not None
    assert activity.get(ANDROID_NS + "exported") == "true"
    categories = [
        node.get(ANDROID_NS + "name")
        for node in activity.findall("intent-filter/category")
    ]
    actions = [
        node.get(ANDROID_NS + "name")
        for node in activity.findall("intent-filter/action")
    ]
    assert "android.intent.category.LAUNCHER" in categories
    assert "android.intent.action.MAIN" in actions


def test_launcher_icon_resources_exist():
    assert (ROOT / "app/src/main/res/mipmap/ic_launcher.xml").is_file()
    assert (ROOT / "app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml").is_file()
    assert (ROOT / "app/src/main/res/mipmap-anydpi-v33/ic_launcher.xml").is_file()
    assert (ROOT / "app/src/main/res/drawable/ic_launcher_foreground.xml").is_file()


def test_app_requests_only_the_inventory_permission_needed_for_antivirus():
    manifest = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
    permissions = [child.get(ANDROID_NS + "name") for child in manifest.findall("uses-permission")]
    assert permissions == ["android.permission.QUERY_ALL_PACKAGES"]
    forbidden = {
        "android.permission.INTERNET", "android.permission.READ_SMS",
        "android.permission.READ_CONTACTS", "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO", "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.BIND_DEVICE_ADMIN",
    }
    assert not forbidden.intersection(permissions)


def test_installed_app_inventory_is_declared_for_security_scan():
    manifest = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
    permissions = [child.get(ANDROID_NS + "name") for child in manifest.findall("uses-permission")]
    assert "android.permission.QUERY_ALL_PACKAGES" in permissions


def test_modern_compose_ui_and_installed_scan_are_wired():
    app_gradle = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
    main_activity = (ROOT / "app/src/main/java/com/safescan/apkguard/MainActivity.kt").read_text(encoding="utf-8")
    scanner = (ROOT / "app/src/main/java/com/safescan/apkguard/InstalledAppScanner.kt").read_text(encoding="utf-8")
    assert "buildFeatures" in app_gradle and "compose = true" in app_gradle
    assert "Scan installed apps" in main_activity
    assert "installed_scan_consent" in main_activity
    assert "getInstalledApplications" in scanner
    assert "splitSourceDirs" in scanner
    receiver = (ROOT / "app/src/main/java/com/safescan/apkguard/PackageChangeReceiver.kt").read_text(encoding="utf-8")
    worker = (ROOT / "app/src/main/java/com/safescan/apkguard/NewInstallScanWorker.kt").read_text(encoding="utf-8")
    assert "PACKAGE_ADDED" in (ROOT / "app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")
    assert "NewInstallScanWorker" in receiver and "ApkAnalyzer" in worker


def test_rust_native_engine_is_present_and_privacy_bounded():
    cargo_manifest = ROOT / "rust/Cargo.toml"
    rust_source = ROOT / "rust/src/lib.rs"
    jni_bridge = ROOT / "app/src/main/java/com/safescan/apkguard/RustScanner.java"
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert cargo_manifest.is_file() and rust_source.is_file() and jni_bridge.is_file()
    code = rust_source.read_text(encoding="utf-8")
    assert "MAX_ENTRY_BYTES" in code and "MAX_TOTAL_BYTES" in code
    assert "[REDACTED]" in code and "ZipArchive" in code
    assert "EnvUnowned" in code and ".with_env(" in code
    assert "path.try_to_string(env)" in code and "JString::new(env, output)" in code
    assert "entry.name()" in code and "name.into_owned()" in code
    assert "cargo ndk" in workflow and "libsafeapk_rust.so" in workflow
    assert workflow.count("working-directory: rust") >= 2
    assert "-o ../app/src/main/jniLibs" in workflow
    assert "test -s ../app/src/main/jniLibs/arm64-v8a/libsafeapk_rust.so" in workflow


def test_agp9_uses_builtin_kotlin_without_duplicate_android_plugin():
    root_gradle = (ROOT / "build.gradle.kts").read_text(encoding="utf-8")
    app_gradle = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
    assert 'id("org.jetbrains.kotlin.android")' not in root_gradle
    assert 'id("org.jetbrains.kotlin.android")' not in app_gradle
    assert 'id("org.jetbrains.kotlin.plugin.compose")' in root_gradle
    assert 'id("org.jetbrains.kotlin.plugin.compose")' in app_gradle
    assert 'versionName = "2.3.6"' in app_gradle
    assert 'versionCode = 11' in app_gradle
    assert 'minSdk = 24' in app_gradle
    assert 'androidx.work:work-runtime:2.12.0' in app_gradle
    assert 'compileSdk = 37' in app_gradle
    assert 'compileSdkMinor = 2' in app_gradle
    assert 'buildToolsVersion = "37.0.0"' in app_gradle
    assert 'targetSdk = 36' in app_gradle
    assert 'version "9.4.1"' in root_gradle
    assert 'version "2.5.0"' in root_gradle


def test_rust_jni_summary_reports_url_count_not_a_missing_key():
    bridge = (ROOT / "app/src/main/java/com/safescan/apkguard/RustScanner.java").read_text(encoding="utf-8")
    assert 'length(json, "urls")' in bridge
    assert 'urlsLength' not in bridge


def test_rust_jni_entrypoint_is_exported_with_expected_java_name():
    rust = (ROOT / "rust/src/lib.rs").read_text(encoding="utf-8")
    assert "#[allow(non_snake_case)]" in rust
    assert "Java_com_safescan_apkguard_RustScanner_scanApk" in rust
    assert "EnvUnowned" in rust and ".with_env(" in rust
    assert "JString::new(env, output)" in rust
    assert "env.new_string(" not in rust
    assert "catch_unwind" in rust


def test_ci_installs_the_same_stable_android_platform_as_compile_sdk():
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert workflow.count("platforms;android-37.2") == 2
    assert "platforms;android-36" not in workflow
    assert workflow.count("--platform 24") == 2
    assert workflow.count("build-tools;37.0.0") == 2
    assert "build-tools/37.0.0/aapt" in workflow
    assert "build-tools/37.0.0/apksigner" in workflow


def test_dependabot_allows_workmanager_matching_api24_minimum():
    config = (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    assert 'dependency-name: "com.android.application"' in config
    assert 'versions: [">=9.5.0"]' in config
    assert 'dependency-name: "androidx.work:work-runtime"' not in config
    app_gradle = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
    assert "androidx.work:work-runtime:2.12.0" in app_gradle


def test_python_analyzer_uses_python_module_entrypoint_and_pytest_pythonpath():
    analyzer = (ROOT / "tools/apk_analyzer.py").read_text(encoding="utf-8")
    config = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert not analyzer.startswith("#!")
    assert 'pythonpath = ["tools"]' in config


def test_minimum_sdk_matches_material3_workmanager_and_native_build():
    app_gradle = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    rust = (ROOT / "rust/src/lib.rs").read_text(encoding="utf-8")
    assert "minSdk = 24" in app_gradle
    assert "androidx.work:work-runtime:2.12.0" in app_gradle
    assert workflow.count("--platform 24") == 2
    assert "trim_end_matches(['.', ',', ';', ')', ']', '}'])" in rust
    assert "tools:overrideLibrary" not in (ROOT / "app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")
