# Threat model and scanner coverage

## Purpose

SafeAPK Inspector is a defensive, offline triage tool. It inspects one APK file
that the user explicitly chooses. It does not analyze every file on the phone,
read other apps' private data, or execute the sample.

## What is inspected

The Android app and the Python CLI inspect APK archive entries, including:

- `AndroidManifest.xml` declarations and selected service/receiver permission gates
- `classes.dex`, secondary DEX files, XML resources, JSON/config files, assets,
  native `.so` libraries, packaged databases, nested APKs, JAR/AAR files, and
  other entries as bounded by scanner limits
- URL and IP string indicators
- Telegram bot-token-shaped strings, Telegram chat/owner/bot ID-like values,
  and common Google, AWS, GitHub, Slack, and JWT-like token formats
- Firebase host/configuration references
- strings associated with upload/sync, file collection, Accessibility,
  Device Admin, notification listeners, VPN services, screen capture, dynamic
  code loading, device lock/wipe APIs, and boot persistence
- SHA-256 hash and archive inventory

The Python CLI optionally uses Androguard to decode Android binary XML. Without
that optional dependency, it still inspects strings and supports a plain-text
manifest fallback used by tests. The Android app uses Android's package parser
for APK metadata and scans archive entries directly.

## What the scanner cannot establish

A string, manifest permission, receiver, service, token-shaped value, Firebase
URL, or endpoint is not proof that the APK used it or sent data. Some legitimate
apps contain these indicators. Obfuscation, encryption, runtime-generated
strings, reflection, native code, split APK delivery, downloaded code, and
server-side feature flags can hide activity. Static analysis cannot observe
actual traffic, file reads, runtime permission grants, or server behavior.

## Safe runtime-analysis model

For behavioral testing, use a separate disposable Android emulator snapshot with
no personal account, SIM, private files, trusted-device pairing, or production
network credentials. Start with network disabled. If network monitoring is
necessary, route traffic only through a controlled lab gateway and use synthetic
test data. Do not add remote-control, silent persistence, lock, wipe, or data
collection features to the scanner itself.

## Platform boundaries

An ordinary Android app cannot silently stop every other app, globally intercept
volume-button sequences while in the background, revoke another app's active
Device Admin privilege, unlock a device, or block a factory reset. Android
requires the user or an authorized enterprise/device-owner management context
for relevant controls. SafeAPK Inspector only provides links to Android Settings
for user review; it does not attempt to bypass these controls.
