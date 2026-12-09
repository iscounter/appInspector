# Threat model and scanner coverage

## Purpose

SafeAPK Inspector is a consent-based defensive Android app inspection tool. It statically inspects installed APK files, package metadata and user-selected APKs. Samples are never installed or launched by the scanner, and no device inventory, APK, report or credential is uploaded.

## Assets and trust boundaries

- The installed-app inventory is personal/sensitive device information. It is read only after a prominent first-run disclosure and consent, and stays in app-private storage/memory.
- APK archives are untrusted hostile inputs. ZIP entry counts, per-entry decompression and aggregate scan bytes are bounded. Files are not extracted to arbitrary paths.
- Rust JNI is treated as a separate parser boundary. It returns structured JSON and catches panics before returning to Kotlin. Kotlin static analysis remains available if the native library cannot load.
- WorkManager receives only a package name after the OS reports installation/update. It reads that package's APK source path when Android exposes it and stores a local report.
- The app has no Internet permission. Reports are exported only after an explicit user share action.
- The optional Traffic page uses the user-granted Usage Access AppOp to read Android historical per-UID sent/received byte totals. It does not inspect network destinations, domain names, DNS or HTTPS payloads.
- Installed APK reports are cached in the app-private cache directory using a fingerprint of component APK paths, sizes and modification times. A changed artifact is rescanned.

## What is inspected

- App inventory: package name, user-facing label, APK source path/size and app version where available.
- Base APK and split APK paths exposed by Android PackageManager.
- `AndroidManifest.xml` declarations, requested permissions, Accessibility service declarations and Device Admin receiver declarations.
- `classes.dex`, secondary DEX files, XML resources, JSON/config files, assets, native `.so` libraries, packaged databases, nested APK/JAR/AAR path indicators, and other archive entries within limits.
- URL, WebSocket, IPv4, Firebase host, Telegram Bot API, upload/sync path and credential-shaped string indicators.
- Code markers associated with data access, network upload libraries, Accessibility, Device Admin, notification listeners, VPN services, screen capture, dynamic code loading, device lock/wipe APIs and boot persistence.
- SHA-256 hashes and archive-entry inventory.

The Python CLI optionally uses Androguard to decode Android binary XML. The Android app uses PackageManager for package metadata and manifest declarations, then Kotlin and Rust static scanners for archive contents.

## Installed-app visibility and Play policy

The app declares `QUERY_ALL_PACKAGES` because enumerating installed packages is part of its core antivirus/security purpose. It shows a prominent disclosure and asks for consent before scanning. Google Play restricts this permission; eligibility and declaration requirements must be checked before Play publication. The app must not repurpose inventory for analytics, advertising, profiling or sale.

## What the scanner cannot inspect or prove

Android's application sandbox prevents an ordinary third-party app from reading other apps' private databases, internal files, memory or account data. SafeAPK inspects installed APK code/resources that Android exposes—not the private `/data/data/<package>` contents of other apps.

A string, manifest permission, receiver, service, token-shaped value, Firebase URL or endpoint is not proof the app used it or sent data. Some legitimate apps contain these indicators. Obfuscation, encryption, runtime-generated strings, reflection, code downloaded later, native code, and server-side feature flags can hide behavior. Static analysis cannot observe actual file reads at runtime or server-side behavior. The Traffic page adds only historical per-UID byte totals; it cannot say whether bytes went to Telegram, Firebase or another host. Android may delay or bucket those totals. A no-match report is not a clean bill of health.

## Automatic scan behavior

- Full installed-app scan: runs on app launch after one-time consent; user-installed apps are default, system apps are optional.
- New installs and updates: a package event queues a WorkManager static scan after installation. It does not block the installer, and it cannot stop the app from opening before the deferred job completes.
- A post-install report is stored locally and shown when SafeAPK next resumes.

## Safe runtime-analysis model

For behavioral testing, use a separate disposable Android emulator snapshot with no personal account, SIM, private files, trusted-device pairing or production network credentials. Start with network disabled. If network monitoring is necessary, route traffic only through a controlled lab gateway and use synthetic test data. Do not add remote-control, silent persistence, lock, wipe or data-collection features to the scanner itself.

## Platform boundaries

An ordinary Android app cannot silently stop every other app, globally intercept volume-button sequences while in the background, revoke another app's active Device Admin privilege, unlock a device or block a factory reset. Android requires the user or an authorized enterprise/device-owner management context for relevant controls. SafeAPK Inspector only provides links to Android Settings for user review; it does not attempt to bypass these controls.
