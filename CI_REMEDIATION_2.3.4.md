# GitHub Actions remediation — v2.3.4

This revision addresses the newly supplied CI run `47758682519`.

## Python lint (Python 3.11, 3.12 and 3.13)

- Ruff `RUF021` at the Telegram integration condition: the `and` subexpression is now parenthesized. The behavior is unchanged; operator precedence is explicit.

## Rust native scanner

The log shows the repository resolving `jni 0.22.4` and `zip 9.9.0`, whose APIs differ from earlier releases:

- `jni 0.22` splits the FFI-safe native-method argument (`EnvUnowned`) from the API environment (`Env`). The JNI entry point now uses `EnvUnowned` and calls JNI operations inside `with_env`. It converts the incoming Java path with `JString::try_to_string` and creates the output using `JString::new`. `with_env` also provides a panic boundary and its `EnvOutcome` is resolved with `ThrowRuntimeExAndDefault`.
- `zip 9` makes `ZipFile::name()` fallible and returns a `ZipResult<Cow<str>>`. The scanner now handles a malformed entry-name error as a truncated entry instead of calling `to_string()` on a `Result`.

## Android JNI build step

`cargo ndk` could not find `Cargo.toml` because the workflow invoked it from the repository root while the crate lives in `rust/Cargo.toml`. Both Android debug and tag-release build steps now set `working-directory: rust`, invoke `cargo ndk ... build --release` from that crate directory, and write native libraries to `../app/src/main/jniLibs`. File-existence checks use the same working-directory-relative paths.

## Version and regression checks

- App version: 2.3.4 (version code 9).
- Added a regression assertion for the Telegram integration finding when the embedded Telegram API URL is present.
- Added source-level checks for the JNI 0.22 API migration and both `cargo ndk` working-directory declarations.

## Verification boundary

The supplied CI log is the authoritative evidence for the original failures. This workspace can run the Python tests and syntax/config checks but does not have Cargo/rustfmt, Ruff 0.17.6, or the Android SDK/NDK installed. Therefore these changes are prepared in source, not claimed as a successful Rust compilation or installable APK. Push this revision and check a fresh Actions run; any remaining compiler diagnostic should be handled from that new log.


## Follow-up: Rust formatting-only failure (Actions run 47762718802)

The next Rust job reported only two `cargo fmt --check` diffs in `rust/src/lib.rs`: the chained iterator that builds the final three characters of a masked value, and the `serde_json::to_string(...).unwrap_or_else(...)` match arm. Both lines have now been changed to the exact formatting shown by the runner. No scan behavior or JNI behavior changes in this follow-up.

The local workspace does not include `rustfmt`, so the formatter itself could not be executed here. The patch mirrors both diffs printed by the GitHub runner; run `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` in the next Actions run to confirm.
