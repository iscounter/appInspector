# Dependency compatibility — 2.3.1

- Python development pins: `pytest==9.2.0` and `ruff==0.17.6`.
- GitHub Actions uses the updated action versions in `.github/workflows/ci.yml`; major bumps remain reviewable PRs.
- Android Gradle Plugin 9.3.1 uses AGP's built-in Kotlin support. AGP 9.5.3 from the proposed update was not selected because the currently pinned Compose/Kotlin plugin 2.4.21 compatibility matrix lists AGP only through 9.3.1. The `org.jetbrains.kotlin.android` plugin is intentionally not applied, avoiding the duplicate Kotlin extension error on AGP 9+.
- `org.jetbrains.kotlin.plugin.compose` 2.4.21 aligns the Kotlin Gradle Plugin to 2.4.21. The published compatibility matrix lists KGP 2.4.20–2.4.21 as compatible with AGP through 9.3.1 and Gradle through 9.7.0.
- CI uses Gradle 9.7.0; AGP 9.3 requires Gradle 9.5.0 or newer.
- Compose dependencies use Compose BOM 2026.11.01 and `activity-compose` 1.13.0.
- WorkManager uses 2.11.2 to retain minSdk 23 compatibility; WorkManager 2.12.0 raises minSdk to 24.
- Rust dependencies are declared in `rust/Cargo.toml`; Dependabot checks the Cargo ecosystem weekly.

Major version updates should remain separate and require review. CI must pass before merging. This compatibility snapshot is not a promise that future releases are automatically compatible; review each upstream release's official notes.

References:
- Kotlin/Gradle/AGP compatibility: https://kotlinlang.org/docs/gradle-configure-project.html
- AGP built-in Kotlin migration: https://developer.android.com/build/migrate-to-built-in-kotlin
- Android Gradle Plugin compatibility: https://developer.android.com/build/releases/about-agp
- Compose setup: https://developer.android.com/develop/ui/compose/setup-compose-dependencies-and-compiler
- WorkManager releases: https://developer.android.com/jetpack/androidx/releases/work
