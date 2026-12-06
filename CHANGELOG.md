# Changelog

## 2.3.1 — Build compatibility, JNI fix and 2.3.0 feature maintenance

- Replaced the legacy View layout with a Material 3 Compose dashboard and bottom navigation.
- Added a consent-first installed-app inventory scan; user apps are scanned by default and system apps are optional.
- Added post-install/post-update package event handling with a local WorkManager scan job.
- Added split APK inspection when Android exposes readable split paths.
- Added Rust JNI archive scanner with bounded archive reads, DEX/config/native file inspection and secret masking.
- Kept Kotlin static analysis as a safe fallback when a Rust library is not present in a local/non-CI build.
- Added readable risk explanations and expandable technical evidence in reports.
- Added Cargo dependency update monitoring and Rust formatting, test and Clippy jobs in CI.
- Updated Python analyzer report version to 2.3.1.

## 2.2.1 — Dependency and CI maintenance

- Added Dependabot updates for GitHub Actions, Gradle and Python.
- Updated pytest and Ruff pins, plus GitHub Actions versions.
- Corrected Android launcher icon resources and improved APK sharing/install documentation.
