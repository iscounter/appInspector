# Changelog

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
