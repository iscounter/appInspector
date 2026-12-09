# SafeAPK Inspector 2.4.3

SafeAPK Inspector is an Android anti-malware triage app with an offline APK scanner, a Rust native archive-analysis core, and a Python CLI for deeper static analysis. It is defensive software: it never installs or launches samples, uploads device data, or attempts to take control of the phone.

> **Build status:** this archive contains source code and CI build instructions. It is not itself an installable APK. The GitHub Actions workflow builds and verifies the APK, including its Rust JNI libraries. This workspace did not have Android SDK, Gradle, or Rust installed, so a device-install test has not been claimed.

## What is new in 2.4.3

- Replaced Rust 2024-only `if let` chain syntax with nested Rust 2021-compatible conditionals so both rustfmt and Android NDK compilation can parse the crate. Added a regression test.

- Extracted native Rust findings into the on-screen report (earlier builds discarded the Rust result and repeated the archive pass).
- Actual DEX string-id parsing is used, with bounded Base64 token extraction inside configuration-like literals and a cautious heuristic for separate Telegram ID key/value constants.
- URL, host, credential, Telegram ID, Firebase, upload-path and code-marker evidence now includes the archive filename that contained it.
- Traffic statistics now report which Android transports returned counters and distinguish unavailable counters from a genuine zero-traffic result.
- Updated scanner cache version and report version so v2.4.0/v2.4.1 cached results are rescanned.
- Matched the Rust aggregate decompression budget to the Kotlin fallback (220 MiB) to avoid spending longer on the native path than the fallback.
- Kept Telegram endpoint-only findings at REVIEW; hard-coded bot tokens and combinations with sensitive-data/upload indicators receive stronger severity.

- Fixed Ruff `RUF021`, migrated the Rust JNI bridge to `jni 0.22`, and handled the fallible `zip 9` entry-name API.
- Run Android `cargo ndk` steps from the `rust/` crate directory and corrected the native-library output paths.
- Added CI regression checks for Rust/JNI and updated the native build configuration.

- Fixed the AGP 9 build configuration to use built-in Kotlin rather than applying the removed/duplicate Android Kotlin plugin.
- Fixed Rust JNI report output so the native engine reports the URL indicator count correctly.
- Fixed the Rust Clippy `manual_pattern_char_comparison` lint using a char-array pattern.
- Updated the app version to 2.4.3 (version code 15).
- Updated compile SDK to Android 17 QPR2 / API 37.2 for Compose 2026.12.00 and AndroidX dependencies requiring API 37.1+. The app continues to target API 36.
- Raised `minSdk` to API 24 (Android 7.0) because Material 3 Ripple 1.5.0 declares API 24 as its minimum. WorkManager is now 2.12.0 and the Rust NDK build targets API 24. Android 6.0 / API 23 is no longer supported.

- Material 3 Jetpack Compose interface with Home, Apps, Device, and Reports screens.
- Installed-app inventory scan after a one-time prominent disclosure and consent.
- User-installed apps are scanned by default; system apps are optional.
- Android package-added and package-replaced events queue a local post-install static scan through WorkManager, after the user has consented.
- Base APK and split APK files are included when Android exposes readable paths; unscanned splits are explicitly called out.
- Rust JNI is now the primary archive scanner; its DEX-string, URL, Telegram, Firebase, upload-path, credential and code-indicator arrays are consumed directly by the Kotlin report. This removes the previous second full archive pass whose counts were displayed but whose findings were discarded.
- Both Rust and Kotlin fallback scan actual DEX string-id/string-data entries rather than treating the entire DEX binary as plain text. A limited printable Base64 decode pass catches some encoded literals.
- The installed-app scanner caches reports privately using a fingerprint of each base/split APK path, size and modification time. Unchanged APKs reuse the previous static report; changed APKs are rescanned. The cache is local and may be cleared by Android.
- New-install/update background checks now include readable split APKs and mark incomplete scans as `UNSCANNED` rather than presenting them as clean.
- Optional Network activity page uses Android's Usage Access to show historical sent/received byte totals by app UID over the last 24 hours. It does **not** reveal the remote host, Telegram bot, URL or HTTPS content.
- The app has no `INTERNET`, SMS, contacts, media, camera, microphone, Accessibility, Device Admin, or all-files permission. `PACKAGE_USAGE_STATS` is a special, manually granted Android Usage Access capability and is only used for the traffic totals page.
- Reports use clear risk labels, plain-language summaries, evidence counts, and explicit limitations.

## Android app behavior

### Automatic installed-app inspection

On the first launch, the app explains why installed-app visibility is needed and asks for consent. If accepted, SafeAPK enumerates apps visible to the security scanner and inspects their installed APK files locally. User-installed apps are checked by default. A switch can include system apps, which may make a full scan substantially slower.

When Android reports a new package installation or package replacement, a non-exported receiver queues a WorkManager job. The worker inspects that package's APK after installation; it does not block installation or stop the app from opening. The result is stored locally and shown in the app the next time it resumes.

The app checks the full inventory each time SafeAPK is opened after consent. For an unchanged APK, it reuses a private cached report rather than re-reading and decompressing the same archive. The cache fingerprint includes APK component paths, sizes and modification times; an install/update or changed artifact invalidates it. Users can start a scan manually at any time.

### Selected APK inspection

Users can choose an APK from Android's file picker or share an APK from a file manager. The app copies the selected file into private temporary storage, scans it offline, and deletes the temporary copy. It does not install or execute the selected sample.

### Network activity page (opt-in)

The Traffic tab opens Android's Usage Access settings. After the user explicitly allows SafeAPK Inspector, it queries Android's historical per-UID network statistics for mobile, Wi-Fi and Ethernet over the last 24 hours. It batches by transport instead of querying every installed package separately and groups packages that share a UID. The page shows bytes sent (TX) and received (RX), which can help identify apps with unexpectedly high outbound volume.

These counters do not show which hostname or IP received the data, do not attribute bytes to Telegram/Firebase specifically, and do not expose request bodies or HTTPS content. Android may delay or bucket the counters, and some manufacturers expose incomplete statistics. High TX can be normal for video, backup, sync or chat; it is not proof of theft. SafeAPK does not include a VPN service or TLS interception in this version.

### Device-safety page

The app provides a limited view of active Device Admin entries and enabled Accessibility services where Android exposes them. It links to Android Settings pages for Device Admin/security, Accessibility, Notification access, VPN, and app special access. Android may restrict visibility of some settings and services.

SafeAPK cannot silently stop all apps, revoke another app's Device Admin privilege, unlock a locked device, block a factory reset, intercept arbitrary volume-key shortcuts, or bypass Android security controls.

## Static inspection coverage

- **Manifest and permissions:** SMS, contacts, call log, media, microphone, camera, fine/coarse location, all-files, overlays, package installation, usage access and special capabilities.
- **Privileged components:** Accessibility services, Device Admin receivers, notification listeners, VPN services.
- **Network indicators:** URLs, WebSocket URLs, IPv4 strings, common Firebase hosts, upload/sync paths.
- **Telegram indicators:** bot API URLs, bot-token-shaped strings, chat/owner/bot ID-like values. Secret-like values and IDs are masked in reports.
- **Credentials:** common Google API-key-shaped, AWS, GitHub, Slack and JWT-shaped patterns; matched values are masked.
- **Code markers:** device lock/wipe APIs, Accessibility APIs, data access APIs, network upload libraries, dynamic DEX loading, boot receivers and related strings.
- **Archive inventory:** DEX, XML, JSON/config, native `.so`, databases, nested APKs and other relevant entries.

Static indicators are heuristics. A Firebase host, upload URL, camera permission, or Device Admin declaration is not proof of abuse. Encrypted strings, reflection, obfuscation, native code and remotely downloaded payloads can hide behavior. Static scanning cannot prove whether personal data was actually transmitted. The scanner is bounded: it limits archive entries and uncompressed bytes, and lists truncation in the report. Nested APKs are inventoried as embedded packages but are not recursively unpacked in this version.

## Privacy and permissions

The Android manifest requests `android.permission.QUERY_ALL_PACKAGES` for the core antivirus/security function: discovering installed applications so their APKs can be inspected. It also declares the protected `android.permission.PACKAGE_USAGE_STATS` capability. The latter is not silently granted; users must open Android's Usage Access settings and explicitly allow SafeAPK Inspector before the Traffic page can read historical UID byte totals. The app does not request the `INTERNET` permission and does not send inventory or reports to a server or Telegram bot.

`QUERY_ALL_PACKAGES` is a restricted permission on Google Play. Antivirus/security apps can be eligible when broad visibility is core functionality, but a Play publication requires an accurate Permissions Declaration Form and compliance with the User Data and prominent-disclosure rules. Review the policy before publishing.

## Build requirements

- JDK 17
- Android Gradle Plugin 9.4.1 (AGP built-in Kotlin; Compose compiler plugin 2.5.0)
- Android SDK Platform 37.2 (`platforms;android-37.2`)
- Android Build Tools 37.0.0
- Android NDK 28.2.13676358
- Gradle 9.7.0 (AGP 9.4.1 requires at least 9.6.0; KGP 2.5.0 supports Gradle through 9.8.1)
- Rust stable toolchain with Android targets
- `cargo-ndk`

### Build Rust JNI libraries

Install Rust stable and targets:

```bash
rustup toolchain install stable
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk --locked
```

Set `ANDROID_NDK_HOME` to the installed NDK directory, then run the build from the Rust crate directory. `cargo-ndk` discovers Cargo metadata from its current directory, so `--manifest-path` on a root-level invocation is not sufficient:

```bash
cd rust
cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  --platform 24 \
  -o ../app/src/main/jniLibs \
  build --release
cd ..
```

### Build Android APK

Open the project in Android Studio after the SDK and NDK are installed, then sync Gradle and run `:app:assembleDebug`. Or install Gradle 9.7.0 and run:

```bash
gradle --no-daemon :app:assembleDebug
```

The debug APK will be at `app/build/outputs/apk/debug/app-debug.apk`. This is a test build signed with the debug key. For a public release, configure a persistent signing key and build the release variant.

## Python CLI

Requirements: Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\\Scripts\\activate
python -m pip install -r requirements.txt
python tools/apk_analyzer.py /path/to/sample.apk --json scan.json --markdown scan.md
```

Development checks:

```bash
python -m pip install -r requirements-dev.txt
ruff check tools tests
pytest -q
```

The Python scanner is independent of the Android app. It scans bounded ZIP entries, does not extract files, and never runs or network-connects to the sample.

## GitHub Actions CI/CD

See [CI_REMEDIATION_2.4.2.md](CI_REMEDIATION_2.4.2.md) for the API 37.2 / AAR metadata build fix and [CI_REMEDIATION_2.4.3.md](CI_REMEDIATION_2.4.3.md) for the Rust 2021 syntax compatibility fix. Previous JNI, Rust ZIP API, Ruff and formatting fixes are documented in [CI_REMEDIATION_2.3.4.md](CI_REMEDIATION_2.3.4.md).

`.github/workflows/ci.yml` runs:

1. Python lint and tests on Python 3.11, 3.12 and 3.13.
2. Rust format, unit tests and Clippy.
3. Rust cross-compilation for Android ABIs using the NDK.
4. Android debug build, package/launcher/icon/permission/native-library checks and APK signature verification.
5. A version-tag release workflow when `v*` is pushed.

The debug APK is uploaded as the `safeapk-inspector-debug-apk` artifact for 14 days. To create a release APK with a stable signing identity, configure these repository Actions secrets:

- `ANDROID_SIGNING_KEYSTORE_BASE64`
- `ANDROID_SIGNING_STORE_PASSWORD`
- `ANDROID_SIGNING_KEY_ALIAS`
- `ANDROID_SIGNING_KEY_PASSWORD`

Do not commit a keystore or passwords. Keep the same signing key for future updates. Without the secrets, the tag release is explicitly labelled as a debug/test APK.

## Install from GitHub Actions

1. Push this project to your GitHub repository.
2. Open **Actions** and wait for **CI and Android security build** to pass.
3. Download the `safeapk-inspector-debug-apk` artifact from that run.
4. Extract the artifact ZIP and install `app-debug.apk` on Android.
5. On first launch, read and accept the installed-app inventory disclosure to enable automatic scans.

If installation says a package is signed with a different certificate, uninstall the old test build first. This removes its local data. Never install APKs from unknown sources.

## Hardening expectations

Release builds use R8 code shrinking/obfuscation and the JNI scanner is built as a native library. GitHub Actions verifies the APK package, launcher icon, signature and Rust ABI payload. A persistent release signing key should be stored only in GitHub Actions secrets. No Android client can be made uncrackable: local APKs can be reverse-engineered or repackaged by a determined attacker. These controls raise effort and improve release integrity; they do not guarantee tamper-proofing.

## Dependabot

Dependabot checks GitHub Actions, Gradle, Cargo crates and Python packages every Monday at 09:00 Asia/Dhaka. Major version bumps are reviewed separately; merge only after CI passes and release notes have been checked.

## Safe response if a phone may be compromised

1. Stop entering passwords or banking data on the suspect phone.
2. From a separate trusted device, secure the primary email/Google account and financial accounts; revoke unknown sessions.
3. Review Accessibility, Device Admin apps, Notification access, VPN, Usage access, Install unknown apps and All files access in Android Settings.
4. Preserve extortion messages, Telegram handles, payment demands, times and screenshots. Do not pay or install an unknown "unlocker".
5. Contact the device maker/carrier or a reputable incident-response provider before resetting if evidence or local data matters.

See [SECURITY.md](SECURITY.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and [docs/DYNAMIC_SANDBOX_DESIGN.md](docs/DYNAMIC_SANDBOX_DESIGN.md).
