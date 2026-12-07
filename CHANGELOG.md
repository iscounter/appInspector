# Changelog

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
