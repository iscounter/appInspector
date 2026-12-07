# GitHub Actions remediation — v2.3.5 (Android 37.2 SDK alignment)

The supplied Android build log for Actions run `47762718802` shows that Kotlin compilation completes, then `:app:checkDebugAarMetadata` fails with 13 AAR metadata issues. The common cause is that the app compiles against API 36 while the dependency set resolved from Compose BOM `2026.12.00` requires compile API 37.0 or 37.1.

## Source changes

- Set `compileSdk = 37` and `compileSdkMinor = 2` in `app/build.gradle.kts`. Android 17 QPR2 (SDK 37.2) was released to AOSP on 3 December 2026. AGP 9.4.1 supports API 37.2.
- Install the exact SDK package `platforms;android-37.2` in both the debug CI job and tag-release job. API 37 uses minor-qualified SDK package names; the bare `platforms;android-37` package is not the correct package identifier.
- Pin Build Tools 37.0.0 and update `aapt` / `apksigner` verification paths to the matching directory.
- Keep `targetSdk = 36` and `minSdk = 23`. A compile SDK upgrade is independent of the target SDK and does not, by itself, opt the app into API 37 runtime behavior changes.
- Bump app metadata and offline scan-report version to 2.3.5 (versionCode 10).
- Add regression checks to ensure the Gradle compile SDK/minor, CI-installed SDK package, Build Tools and artifact verification paths stay aligned.

## Verification boundary

The supplied log is evidence that all 13 AAR metadata errors are compile SDK metadata mismatches, not Kotlin source errors. Local checks validate the updated configuration and tests. This workspace does not have Android SDK/Gradle available, so the actual Android build and APK installation must be confirmed by the next GitHub Actions run.
