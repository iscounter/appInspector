# GitHub Actions failure remediation — 2.3.2

This note maps the failure messages from Actions run `47690956794` to the source changes in this revision.

## Python static analyzer (Python 3.11, 3.12, 3.13)

| Reported rule | Root cause | Change made |
|---|---|---|
| `I001` in `tests/test_android_packaging.py` | Standard-library imports were out of isort order. | Reordered `xml.etree.ElementTree` before `pathlib`. |
| `RUF100` in `tests/test_apk_analyzer.py` | `# noqa: E402` became unused after the test import path was configured. | Removed the runtime `sys.path` mutation and unused suppression; added `pythonpath = ["tools"]` to pytest config. |
| `UP012` in `tests/test_apk_analyzer.py` | A constant string was encoded to UTF-8 at runtime. | Replaced it with adjacent byte literals. |
| `EXE001` in `tools/apk_analyzer.py` | File had a shebang but CI checked it out without the executable bit. | Removed the shebang. Invoke it as `python tools/apk_analyzer.py ...`. |
| `I001` in `tools/apk_analyzer.py` | XML import appeared after `zipfile`. | Reordered imports. |
| `BLE001` around Androguard import | Optional dependency import caught every exception. | Narrowed this to `ImportError`. |
| `BLE001` at the manifest parser and CLI boundaries | These are intentional catch-and-fallback boundaries for untrusted APK parsing and CLI reporting. | Kept the catch-all behavior with a specific `BLE001` suppression and rationale comment. |

`pyproject.toml` explicitly enables the rule families visible in the Actions output, so local and CI lint selection stays consistent.

## Rust native scanner

- Applied each formatting change shown by `cargo fmt --check` in the supplied log.
- Removed a duplicate insertion of the same masked Telegram ID finding.
- CI still runs `cargo fmt --check`, `cargo test`, and `cargo clippy -D warnings`.

## Android build

The module declared `compileSdk = 37` and CI attempted to install `platforms;android-37`, but `sdkmanager` on the runner reported that package was not found. The app targets API 36 and does not use API-37-only compile APIs, so both the module and CI now use the stable API-36 SDK package (`platforms;android-36`), with Build Tools 36.0.0 and NDK 28.2.13676358.

The toolchain is aligned to AGP 9.4.1 + Kotlin/Compose plugin 2.5.0 + Gradle 9.7.0. The Kotlin compatibility table lists KGP 2.5.0 as fully supported through AGP 9.4.1 and Gradle 9.8.1; AGP 9.4 requires Gradle 9.6.0 or newer.

## Dependabot proposals

- **AGP 9.5.3:** held by Dependabot because KGP 2.5.0's fully supported AGP range ends at 9.4.1. Revisit when the official Kotlin compatibility table expands.
- **WorkManager 2.12.0:** held because it raises `minSdk` from API 23 to API 24, while this app intentionally keeps API 23 support.
- **Compose BOM 2026.12.00:** adopted in the app dependency declaration; it is compatible with the current Android API 36 build target according to the published BOM guidance.
- **GitHub Actions minor/patch updates:** continue through Dependabot and are validated by CI.

Dependabot ignore rules affect future proposals; they do not necessarily close already-open PRs. Close/rebase stale open AGP 9.5.3 and WorkManager 2.12.0 PRs after this source revision is pushed.

## Verification boundaries

Local checks in this build workspace: Python `pytest -q` passes 22 tests; Python bytecode compilation passes; GitHub Actions and Dependabot YAML parse; Android XML resources parse; `compileSdk` matches the CI SDK package.

This workspace does not have Ruff 0.17.6, Cargo/rustfmt, Android SDK/NDK or Gradle installed, and external package downloads are unavailable. Therefore the exact Ruff 0.17.6 run, Rust format/test/Clippy jobs, and Android APK build must still be confirmed by a fresh GitHub Actions run. No claim is made that a new APK has already been built or installed.
