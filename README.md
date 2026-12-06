# SafeAPK Inspector 2.2.0

Privacy-first Android APK static-analysis project. It includes an Android app and
an offline Python CLI. It is designed to help users triage suspicious APKs such
as repackaged/modded apps that may ask for Accessibility, Device Admin, broad
file access, or attempt to send files to Telegram/Firebase/other endpoints.

**It is not a full runtime sandbox or a guarantee that an app is safe.** Neither
scanner installs or launches the APK. Runtime behavior needs a separate,
disposable emulator lab.

**This repository ZIP is source code, not an installable APK.** Build the APK in
Android Studio or download `app-debug.apk` from the GitHub Actions artifact after
the workflow completes. See [INSTALL_TROUBLESHOOTING.md](INSTALL_TROUBLESHOOTING.md).

## Project features

### Android app

- Has a launcher activity and custom adaptive/fallback app icon.
- Accepts APK files from Android's file picker or from another app's Share menu.
- Shows a limited local device-safety snapshot: active Device Admin components (where Android exposes them) and enabled Accessibility services.
- Provides shortcuts to Android settings for reviewing powerful access.
- Runs offline and has no `INTERNET` permission.
- Reads APK metadata, package name, version, target SDK and declared permissions.
- Checks Accessibility service and Device Admin receiver declarations.
- Searches archive entries such as DEX, XML, JSON/config, assets, native libraries,
  databases and nested APKs for URL/IP strings and suspicious code indicators.
- Looks for Telegram bot-token-shaped values, chat/owner/bot ID-like values,
  common Google/AWS keys, Firebase hosts, upload/sync paths, and references to
  screen capture, dynamic code loading, device lock/wipe, and boot persistence.
- Masks token-like values and Telegram numeric identifiers in its report.
- Calculates SHA-256 and offers an explicit share action for the report.
- Requests no SMS, contacts, camera, microphone, broad storage, Accessibility,
  Device Admin, or installed-app inventory permissions.

### Python offline CLI

- Scans APK ZIP entries with configurable decompression limits.
- Produces JSON and Markdown reports.
- Records a SHA-256 hash and a complete archive-entry inventory (within the
  maximum 50,000-entry safety limit).
- Optionally decodes binary Android manifest XML using Androguard.
- Masks Telegram bot tokens, chat/owner IDs, common Google/AWS/GitHub/Slack/JWT
  credential-like patterns, and sensitive URL query values.
- Never installs, launches, extracts to disk, or makes network requests to the APK.

## Scan an APK with Python

Requirements: Python 3.11+.

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
source .venv/bin/activate
python -m pip install -r requirements.txt
python tools/apk_analyzer.py /path/to/suspicious.apk \
  --json scan-report.json \
  --markdown scan-report.md
```

For tests and linting:

```bash
python -m pip install -r requirements-dev.txt
ruff check tools tests
pytest -q
```

The optional Androguard parser improves binary `AndroidManifest.xml` decoding.
If it is unavailable or fails, string and archive scanning continues, but the
manifest may be reported as not fully decoded.

## Build Android APK

Requirements: Android Studio, Android SDK Platform 35, Build Tools 35.0.0, and
JDK 17.

1. Install Gradle 8.9 (the GitHub workflow provisions it automatically).
2. From the project root, generate a local Gradle wrapper once:
   `gradle wrapper --gradle-version 8.9`.
3. Open this project folder in Android Studio and allow Gradle sync.
4. Select an emulator or test phone, then press **Run**.
5. To build locally, run `./gradlew :app:assembleDebug` (Windows:
   `gradlew.bat :app:assembleDebug`) or use Android Studio's APK build menu.
6. The debug APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

This source archive does not bundle the binary Gradle wrapper JAR. Generating the
wrapper with the installed Gradle 8.9 creates the standard wrapper files locally;
the CI workflow uses the Gradle setup action and does not need a checked-in
wrapper to run this project.

The Android app has no internet permission. It reads only the APK selected by
the user. The selected file is copied into private temporary storage, scanned
with bounded archive reads, and deleted after the scan. The app itself can be
found in the launcher as **SafeAPK Inspector**; it does not need to be set as
the default APK installer.

## Install on a real Android phone

Do not try to install the source ZIP or the GitHub Actions artifact ZIP. They
are containers, not Android packages. Extract the Actions artifact ZIP and tap
`app-debug.apk` inside it. The app supports Android 6.0 (API 23) and newer.

1. Push the source folder to your GitHub repository and wait for the **CI and
   Android build** workflow to finish successfully.
2. Open the workflow run, download the `safeapk-debug-apk` artifact, and
   extract the downloaded ZIP.
3. On the phone, open `app-debug.apk`. When Android asks, permit your browser or
   file manager to install unknown apps, then approve the system installer.
4. Look for **SafeAPK Inspector** in the app launcher. Its icon is a green
   shield with a check mark.

If Android says the package conflicts with an existing app signed by a
*different key*, uninstall the older test build first, then install this APK.
Uninstalling removes that app's local data. A debug APK is for testing and is
not a Play Store release. Never install an APK if its source or checksum is
unknown.

## GitHub Actions CI/CD

The workflow is in `.github/workflows/ci.yml`.

- On pushes, pull requests, and manual runs it runs the Python tests/linter and
  builds the Android debug APK.
- The debug APK is checked with Android's `aapt` for package name, launcher activity, and icon, then verified with `apksigner`.
- The debug APK is uploaded as a workflow artifact for 14 days.
- Pushing a version tag such as `v2.1.0` triggers a GitHub Release with an APK.
- Without release-signing secrets, the Release asset is a **debug/test APK**.
  It is installable for testing but is not a Play Store production build.

### Publish your own repository

1. Create an empty repository on GitHub.
2. Extract this ZIP and open a terminal in the `safeapk-inspector` folder.
3. Run:

```bash
git init
git add .
git commit -m "Initial SafeAPK Inspector project"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPOSITORY.git
git push -u origin main
```

4. Open the repository's **Actions** tab. GitHub Actions should run automatically.
5. To publish a version release after the workflow passes:

```bash
git tag v2.1.0
git push origin v2.1.0
```

### Optional production signing for tag releases

For a persistent, signed release build, create your own Android upload/release
keystore and store these four values under **Repository → Settings → Secrets and
variables → Actions → New repository secret**:

- `ANDROID_SIGNING_KEYSTORE_BASE64` — base64-encoded `.jks` file
- `ANDROID_SIGNING_STORE_PASSWORD`
- `ANDROID_SIGNING_KEY_ALIAS`
- `ANDROID_SIGNING_KEY_PASSWORD`

Keep the keystore and passwords private and backed up. Never commit them to Git.
The workflow signs `assembleRelease` only when all four secrets are present;
otherwise it publishes the debug build with an explicit warning. Do not use a
throwaway key for production because future updates must be signed with the
same key.

## What the scanner looks for

| Area | Examples |
|---|---|
| Permissions | SMS, contacts, call log, media, microphone, camera, precise location, all-files access, overlay, unknown-app installation, usage access |
| Privileged components | Accessibility service, Device Admin receiver, notification listener, VPN service |
| Telegram | `api.telegram.org`, bot-token-shaped strings, chat/owner/bot ID-like values |
| Backend endpoints | Firebase Realtime Database, Firebase Storage, Firebase App hosts, general URLs/IPs |
| Data-transfer hints | `upload`, `sendDocument`, `sendPhoto`, `backup`, `sync`, `transfer`, multipart/network APIs |
| Persistence/control | boot receiver markers, DevicePolicyManager, `lockNow`, `wipeData`, Accessibility APIs |
| Hidden payload hints | secondary DEX, dynamic class loading, native `.so`, embedded APK, database/config files |

These are heuristics. A normal app may use Firebase, upload files, or request
media permissions for legitimate reasons. An APK may also hide behavior through
obfuscation, encrypted strings, reflection, native code, or code downloaded
later. A URL/token string does not prove that a connection happened or that
personal data was sent.

## Android safety boundaries

A regular Android app cannot silently stop every other app, take over a global
volume-button sequence while in the background, revoke another app's active
Device Admin privilege, unlock a locked phone, or prevent a factory reset.
Android reserves relevant controls for the user, system, or authorized
enterprise/device-owner management context. SafeAPK Inspector deliberately does
not attempt to bypass these protections. It provides shortcuts to Android
Settings so the device owner can review permissions and special access.

## If a phone may already be compromised

1. Stop entering passwords or banking details on the suspect phone.
2. From a separate trusted device, secure the main email/Google account and
   financial accounts; revoke unknown sessions and enable stronger sign-in.
3. Review Accessibility, Device admin apps, Notification access, VPN, Usage
   access, Install unknown apps, and All files access in Android Settings.
4. Preserve extortion messages, Telegram handles, payment demands, timestamps,
   and screenshots. Do not pay or install a random unlocker.
5. Contact the device maker/carrier or a reputable incident-response service
   before resetting if evidence or data recovery matters.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [SECURITY.md](SECURITY.md).
