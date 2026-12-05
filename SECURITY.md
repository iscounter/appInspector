# Security policy

## Reporting a vulnerability

Please do not publish working exploit details, real Telegram bot tokens, API keys,
chat IDs, private APK samples, or private user data in a public issue.

For a private report, contact the repository owner through the private security
reporting feature on GitHub (when enabled) or another private channel they publish.
Include the affected version, a concise impact description, reproducible steps,
and a sanitized sample where possible.

## Safe handling of APK samples

- Analyze unknown APKs offline first.
- Never install samples on a personal or production device.
- Use a disposable emulator with no personal accounts, SIM, files, or paired devices
  for any separately performed runtime analysis.
- Do not upload private APKs or reports to public scanning services without the
  owner's consent.
- Treat detected URLs, identifiers, and permission declarations as indicators,
  not proof of malicious behavior.

## Project security design

The Android app intentionally has no `INTERNET` permission and does not request
Accessibility, Device Admin, SMS, contacts, broad storage, camera, microphone,
or installed-app inventory access. The selected APK is inspected as an archive;
it is never installed or executed by SafeAPK Inspector.
