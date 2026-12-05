# Changelog

## 2.1.0 — 2026-12-05

- Expanded APK archive inventory and indicators for XML/config files, native
  libraries, databases, nested APKs, DEX, Telegram, Firebase, upload paths,
  dynamic code loading, and Android device-control APIs.
- Added Telegram chat/owner/bot ID pattern detection with partial masking.
- Fixed Telegram bot-token detection when the token appears directly after
  `/bot` in a URL.
- Redacted Telegram bot tokens and sensitive query parameters from URL reports.
- Added correlation finding for network permission + personal-data permission
  + upload-related indicators.
- Added Python JSON/Markdown CLI report coverage and GitHub Actions CI/CD.
- Documented Android security boundaries and the proposed isolated runtime-lab
  architecture.
