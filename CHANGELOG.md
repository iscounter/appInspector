## 2.4.3 — Rust 2021 syntax compatibility
- Replaced the edition-2024 `if let` chain in the Base64 candidate scanner with nested `if` / `if let`, keeping the crate on Rust edition 2021.
- Added a CI regression test to prevent edition-incompatible let-chain syntax from returning.
- Bumped the app/report/cache version to 2.4.3 (Android versionCode 15) so installed reports refresh with this scanner build.

# Changelog

## 2.4.2 —
- Fixed a stale report banner that still labeled APK results as v2.4.0.
- Bumped app version to 2.4.2 / version code 14 and cache scanner version so all installed APKs are rescanned with the corrected report.
- Aligned Rust aggregate uncompressed scan budget to 220 MiB, matching Kotlin fallback bounds.
- Classified a Telegram endpoint by itself as REVIEW instead of HIGH; token-shaped credentials remain HIGH, reducing false-positive severity for legitimate Telegram integrations.

## 2.4.1 — DEX-aware Rust scan integration, scan cache and network-usage view

- Fixed the core integration bug: Rust's detailed JSON findings are now consumed in the Kotlin report; the previous count-only second pass was removed.
- Added DEX string-id/string-data extraction in both Rust and Kotlin fallback scanners, improving detection of literal Telegram/Firebase URLs and token strings stored in real DEX files.
- Added bounded printable Base64 literal decoding to the Rust and Kotlin scanners.
- Added a local installed-APK report cache keyed by package APK paths, file sizes and modification timestamps; unchanged APKs are not decompressed and rescanned on each launch.
- Added split-APK handling to the post-install worker and explicit `UNSCANNED` status if any component could not be inspected.
- Added an opt-in Traffic page backed by Android Usage Access and batched `NetworkStatsManager` per-UID byte counters for mobile, Wi-Fi and Ethernet over the last 24 hours. It does not claim to know the destination domain, Telegram bot, or HTTPS payload.
- Added unit tests for DEX string extraction and a CI step to run Android local unit tests before packaging.
- Bumped app version to 2.4.1 (version code 12).

## 2.3.6 — Clippy and API-24 dependency-floor fix

- Replaced the manual character comparison closure with a Rust character-array pattern to satisfy Clippy with warnings denied.
- Raised `minSdk` from 23 to 24 because Material 3 Ripple 1.5.0 declares API 24 as its minimum; no manifest override is used.
- Updated `cargo ndk --platform` to 24 so native libraries match the application minimum.
- Updated WorkManager to 2.12.0, matching the API-24 minimum, and removed the obsolete Dependabot ignore rule.
- Updated app/report version to 2.3.6 (version code 11), documentation, and CI regression assertions.

## 2.3.5 — Android 17 QPR2 compile SDK alignment (superseded by 2.3.6)

- Updated `compileSdk` to API 37.2 to satisfy AndroidX AAR metadata requiring API 37.1 or newer.
- Updated CI SDK installation to the exact `platforms;android-37.2` package and Build Tools 37.0.0.
- Updated `aapt` and `apksigner` verification paths to Build Tools 37.0.0.
- Kept `targetSdk` at 36 and `minSdk` at 23; compile SDK changes do not opt the app into API 37 target behavior changes.
- Bumped app version to 2.3.5 (version code 10) and aligned the in-app/offline report version labels.
- Added regression checks for compile SDK minor version, CI SDK package and Build Tools paths.


## 2.3.4 — Rust JNI and CI follow-up

- Applied the exact `rustfmt` layout reported by Actions for `mask_secret` and the JNI JSON serialization branch.
- Fixed Ruff RUF021 by explicitly grouping the Telegram-indicator boolean condition.
- Migrated the native entry point to the jni 0.22 `EnvUnowned::with_env` API and create Java strings with `JString::new`.
- Handled the fallible `zip 9` entry-name API without aborting a scan on malformed archive metadata.
- Run `cargo ndk` from the `rust/` crate directory so Cargo can resolve `Cargo.toml`; native library checks use paths relative to that working directory.
- Added regression tests for the JNI and `cargo-ndk` workflow setup.
- Updated app version to 2.3.4 (version code 9).

## 2.3.2 — CI repair and compatible Android toolchain

- Fixed Ruff import, noqa, bytes literal and shebang/executable lint failures.
- Fixed Rust formatting drift and duplicate Telegram ID reporting.
- Switched CI and compileSdk to Android API 36, matching targetSdk and avoiding the missing API-37 SDK package.
- Aligned AGP 9.4.1, Kotlin/Compose plugin 2.5.0 and Gradle 9.7.0.
- Added Dependabot constraints for AGP and WorkManager compatibility.

- Replaced the legacy View layout with a Material 3 Compose dashboard and bottom navigation.
- Added a consent-first installed-app inventory scan; user apps are scanned by default and system apps are optional.
- Added post-install/post-update package event handling with a local WorkManager scan job.
- Added split APK inspection when Android exposes readable split paths.
- Added Rust JNI archive scanner with bounded archive reads, DEX/config/native file inspection and secret masking.
- Kept Kotlin static analysis as a safe fallback when a Rust library is not present in a local/non-CI build.
- Added readable risk explanations and expandable technical evidence in reports.
- Added Cargo dependency update monitoring and Rust formatting, test and Clippy jobs in CI.
- Updated Python analyzer report version to 2.3.2.

## 2.2.1 — Dependency and CI maintenance

- Added Dependabot updates for GitHub Actions, Gradle and Python.
- Updated pytest and Ruff pins, plus GitHub Actions versions.
- Corrected Android launcher icon resources and improved APK sharing/install documentation.
