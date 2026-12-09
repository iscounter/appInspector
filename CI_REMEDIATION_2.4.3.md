# SafeAPK Inspector 2.4.3 — Rust edition compatibility fix

The supplied GitHub Actions run failed in both `cargo fmt --check` and Android NDK compilation because `rust/src/lib.rs` used an `if` let-chain while `rust/Cargo.toml` declares Rust edition 2021. Let chains are edition-2024 syntax.

The bounded Base64 candidate decoder now uses nested `if` and `if let` blocks. This preserves the same length check, decoding behavior, and output while remaining valid Rust 2021. The project edition is intentionally unchanged.

The app, report, Python CLI, scanner cache, and visible UI labels are bumped to 2.4.3 / Android versionCode 15, forcing installed APK reports to be refreshed. A Python regression test asserts that Rust 2021 source does not contain the incompatible let-chain form.

Local checks: Python tests and project YAML/XML checks should be run from CI. This workspace does not provide rustfmt, rustc, Cargo, Android SDK, or Gradle, so Rust compilation/formatting and APK packaging remain to be confirmed by GitHub Actions.
