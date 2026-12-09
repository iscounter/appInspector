# Future dynamic sandbox extension (design only)

SafeAPK Inspector 2.4.2 performs static APK analysis on the phone and can show Android historical per-UID sent/received byte counters after the user grants Usage Access. It does **not** execute APKs in a sandbox, capture live packets, identify destination domains, inspect app memory or prove what data an app actually uploads. The design below describes a separate lab component; it is not implemented in this Android app.

## Separate analysis service

Run the dynamic component on a dedicated CI worker or isolated Linux host, never inside the consumer-facing Android app and never against the user's everyday phone. Keep the Android app offline. The service should accept only explicitly submitted APK files and produce sanitized, signed reports.

## Suggested disposable test flow

1. Validate the submitted APK as an archive, calculate SHA-256 and keep it in a quarantine directory. Do not auto-run an untrusted file when uploaded.
2. Provision a fresh Android Emulator image from a known-good snapshot. Do not sign in to Google or social accounts, attach a SIM, pair trusted devices or copy personal files into the emulator.
3. Populate only synthetic test data (dummy contacts, dummy photos, fake documents and non-production credentials) when a scenario requires it.
4. Install the APK inside that disposable emulator using an explicit lab operator action. Grant only scenario-required permissions and record each grant.
5. Observe the app's process lifecycle, Android permission/AppOps state, logcat events, file-system changes within the emulator, DNS requests and outbound connection metadata through a controlled lab gateway.
6. If protocol-level inspection is needed, use test endpoints and traffic that the lab owns. Do not bypass certificate pinning or intercept production user traffic. TLS encryption may prevent reading payload contents; report that limitation instead of pretending the bytes were understood.
7. Compare before/after emulator snapshots and event logs. Mark evidence with timestamps and identify which event was observed versus inferred.
8. Destroy the emulator and temporary storage after preserving only the authorized, sanitized report. Never transfer synthetic or personal data to a Telegram bot or unknown server.

## Runtime report fields

A later runtime report could include sample hash, emulator image/API level, scenario steps, permission grants, services/receivers started, AppOps changes, file paths touched inside the synthetic emulator, DNS names, destination IPs, ports/protocols, bytes transferred and reset status. It should not label a network destination malicious solely because it is Telegram, Firebase or a cloud provider; ownership and behavior need context.

## Non-goals

The consumer app will not silently stop other apps, hook global volume buttons, lock/unlock a phone, wipe data, disable another app's Device Admin, read private data owned by unrelated apps or monitor private content on the user's device. Those features either violate Android's security model or make the protection tool itself dangerous.
