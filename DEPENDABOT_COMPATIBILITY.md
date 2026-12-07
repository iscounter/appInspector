# Dependency compatibility — 2.3.6

- Python development pins: `pytest==9.2.0` and `ruff==0.17.6`.
- GitHub Actions uses the action majors configured in `.github/workflows/ci.yml`; major upgrades remain reviewable pull requests.
- Android Gradle Plugin 9.4.1 is paired with the Compose compiler/Kotlin Gradle plugin 2.5.0. The Kotlin compatibility matrix lists KGP 2.5.0 as fully supported with AGP through 9.4.1 and Gradle through 9.8.1.
- CI uses Gradle 9.7.0; AGP 9.4 requires Gradle 9.6.0 or newer.
- The app compiles against Android API 37.2 (`compileSdk = 37`, `compileSdkMinor = 2`) because the Compose 2026.12.00 dependency set includes AndroidX artifacts requiring API 37.1 or later. CI installs `platforms;android-37.2`.
- The app targets API 36 and now has `minSdk = 24` (Android 7.0). Material 3 Ripple 1.5.0 declares API 24 as its minimum; the manifest merger rejected API 23. The app deliberately does not use `tools:overrideLibrary`, which could mask a real runtime incompatibility.
- WorkManager is updated to 2.12.0, matching the API-24 app floor. Dependabot is allowed to propose subsequent compatible WorkManager updates.
- SDK Build Tools 37.0.0 and NDK 28.2.13676358 are used by Android CI. Rust native libraries use `cargo ndk --platform 24`.
- Compose dependencies use Compose BOM 2026.12.00 and `activity-compose` 1.13.0.
- Dependabot ignores AGP 9.5.0+ until the Kotlin compatibility matrix includes that pairing.

Major version updates should remain separate and require review. CI must pass before merging. This compatibility snapshot is not a promise that future releases are automatically compatible; review each upstream release's official notes.

References:
- Kotlin/Gradle/AGP compatibility: https://kotlinlang.org/docs/gradle-configure-project.html
- AGP release and Gradle requirements: https://developer.android.com/build/releases/about-agp
- Android 17 SDK setup and minor API levels: https://developer.android.com/about/versions/17/setup-sdk
- Compose BOM: https://developer.android.com/develop/ui/compose/bom
- WorkManager releases: https://developer.android.com/jetpack/androidx/releases/work
- SDK Manager packages: https://developer.android.com/tools/sdkmanager
