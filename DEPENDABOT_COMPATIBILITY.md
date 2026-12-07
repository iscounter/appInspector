# Dependency compatibility — 2.3.2

- Python development pins: `pytest==9.2.0` and `ruff==0.17.6`.
- GitHub Actions uses the current action majors in `.github/workflows/ci.yml`; major upgrades remain reviewable pull requests.
- Android Gradle Plugin 9.4.1 is paired with the Compose compiler/Kotlin Gradle plugin 2.5.0. The published Kotlin compatibility matrix lists KGP 2.5.0 as fully supported with AGP through 9.4.1 and Gradle through 9.8.1.
- CI uses Gradle 9.7.0; AGP 9.4 requires Gradle 9.6.0 or newer.
- `compileSdk` and the installed SDK platform are both API 36. The app targets API 36, so CI does not need the API-37 platform package. This removes the missing `platforms;android-37` failure.
- SDK Build Tools 36.0.0 and NDK 28.2.13676358 are used by the AGP 9.4 toolchain.
- Compose dependencies use Compose BOM 2026.12.00 and `activity-compose` 1.13.0.
- WorkManager stays at 2.11.2 to retain minSdk 23 compatibility. WorkManager 2.12.0 raises minSdk to 24, so Dependabot ignores 2.12.0+ until the project deliberately drops Android 6/API 23 support.
- Dependabot ignores AGP 9.5.0+ until the Kotlin compatibility matrix includes that pairing. The latest AGP release is not automatically a compatible release for every Kotlin/Compose plugin version.

Major version updates should remain separate and require review. CI must pass before merging. This compatibility snapshot is not a promise that future releases are automatically compatible; review each upstream release's official notes.

References:
- Kotlin/Gradle/AGP compatibility: https://kotlinlang.org/docs/gradle-configure-project.html
- AGP release and Gradle requirements: https://developer.android.com/build/releases/about-agp
- Compose BOM: https://developer.android.com/develop/ui/compose/bom
- WorkManager releases: https://developer.android.com/jetpack/androidx/releases/work
- SDK Manager packages: https://developer.android.com/tools/sdkmanager
