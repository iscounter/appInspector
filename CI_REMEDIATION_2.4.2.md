# SafeAPK Inspector 2.4.2 — scanner/report consistency and CI notes

## What changed

- Corrected the on-device static report banner, which still displayed `v2.4.0` even while the app and scanner were at 2.4.1.
- Bumped Android versionName to `2.4.2`, versionCode to `14`, Kotlin scanner/cache version to `2.4.2`, Python CLI report version to `2.4.2`, and the home-screen label to `2.4.2`.
- Changed the cache version so installed APK reports produced by earlier scanner versions are regenerated once after upgrade.
- Aligned the Rust aggregate scan budget to the Kotlin fallback (220 MiB) and made an endpoint-only Telegram match REVIEW rather than HIGH; exposed token-shaped credentials remain HIGH.
- Added regression assertions that the Gradle package version, Kotlin report banner, Kotlin cache key, Python report and home-screen version label stay synchronized.

## Scanner path correction from 2.4.1

The previous native integration invoked Rust for a summary/count pass but did not consume the native evidence arrays in the Kotlin report. That caused a duplicate archive pass and meant DEX-aware native indicators were not visible to the user. The current path calls `RustScanner.scanDetailed()`, maps its JSON arrays to the Kotlin `ContentScan` model, and only uses the Kotlin DEX-aware scanner if the native library is unavailable or returns an error.

The app scans base APKs and readable split APKs, extracts DEX string-id/string-data values, checks bounded Base64 candidates, and lists the archive file that contained each endpoint/indicator. It does not execute the app or observe runtime connections.

## Traffic page limitation

The Traffic page uses Android Usage Access and NetworkStatsManager to show historical per-UID TX/RX byte totals. It does not identify the remote host, Telegram bot, Firebase project, DNS request, or HTTPS request body. A high TX count is a triage hint, not proof of data theft. This version has no local VPN/DNS capture service.

## Verification boundary

The source archive includes Python tests and Android unit tests, and GitHub Actions is configured to run Python lint/tests, Rust format/tests/Clippy, Android native cross-compilation, Android unit tests, APK build, package/launcher/icon/signature/native-library checks.

This authoring environment does not include Cargo/Rust, Android SDK/NDK, or Gradle. Therefore no claim is made here that the Rust crate compiles, Clippy passes, the APK builds, or the APK installs on a physical phone. A successful run of the repository's GitHub Actions workflow is required for those claims.
