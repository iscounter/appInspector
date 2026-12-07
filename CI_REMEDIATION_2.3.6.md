# GitHub Actions remediation — v2.3.6

The latest Actions run showed two independent issues:

1. **Rust Clippy** rejected a manual `char` predicate in `trim_end_matches`. It is now `trim_end_matches(['.', ',', ';', ')', ']', '}'])`, matching Clippy's suggested `Pattern` form.
2. **Android manifest merge** rejected `minSdk 23` because `androidx.compose.material3:material3-ripple-android:1.5.0` declares `minSdk 24`. The app minimum is therefore raised to API 24 (Android 7.0). Do not use `tools:overrideLibrary` to suppress this check.

The NDK build now uses `cargo ndk --platform 24`, WorkManager is updated to 2.12.0 to match the new app floor, and Dependabot no longer ignores that dependency. The app still targets API 36 and compiles against API 37.2.

**Compatibility impact:** Android 6.0 / API 23 devices can no longer install this build. Android 7.0 / API 24 and newer are supported by the declared minimum, subject to normal device and ABI compatibility.

CI must confirm `cargo clippy`, Android manifest merge, APK packaging, and installation. This source update is not a claim that a new APK has already been built.
