# SafeAPK Inspector 2.4.3 — বাংলা গাইড

SafeAPK Inspector একটি Android anti-malware triage app। এতে Material 3 আধুনিক UI, Rust native archive scanner, installed-app scan এবং Python offline APK analyzer রয়েছে। এটি কোনো APK install বা run করে না, এবং ফোনের তথ্য server বা Telegram-এ পাঠায় না।

> **গুরুত্বপূর্ণ:** এই ZIP-এ source code আছে, installable APK নেই। GitHub Actions Android APK ও Rust JNI library build এবং verify করবে। এই workspace-এ Android SDK, Gradle এবং Rust toolchain না থাকায় physical phone-এ install পরীক্ষা করা হয়নি।

## 2.4.3-তে নতুন পরিবর্তন

- Rust edition 2021-এর সঙ্গে অসামঞ্জস্যপূর্ণ `if let` chain সরিয়ে nested `if let` ব্যবহার করা হয়েছে; এতে Rust formatter ও Android NDK compiler একই source parse করতে পারবে। Regression test যোগ হয়েছে।

- AGP 9 built-in Kotlin ব্যবহার করা হয়েছে; duplicate `kotlin-android` plugin conflict সরানো হয়েছে।
- Rust JNI রিপোর্টে URL count দেখানোর bug ঠিক করা হয়েছে।
- Rust Clippy-এর manual character comparison lint ঠিক করা হয়েছে।
- Material 3 Ripple 1.5.0-এর minimum API 24 হওয়ায় minSdk 24 (Android 7.0) করা হয়েছে; Android 6 / API 23 আর support করে না।
- WorkManager 2.12.0 এবং Rust native build platform 24-এ align করা হয়েছে।
- App version 2.4.3, version code 15।
- Compose 2026.12.00-এর AndroidX dependency API 37.1 বা পরের compile SDK চায়, তাই Android API 37.2 compile SDK ব্যবহার করা হয়েছে। targetSdk 36 এবং minSdk 24 অপরিবর্তিত।

- আধুনিক Material 3 UI: Home, Apps, Device, Reports।
- প্রথমবার স্পষ্ট disclosure ও সম্মতির পর installed apps scan স্বয়ংক্রিয়ভাবে শুরু হবে।
- ডিফল্টভাবে user-installed apps scan হবে; চাইলে system apps-ও scan করা যাবে।
- নতুন app install বা update হলে Android package event থেকে WorkManager দিয়ে local post-install scan queue হবে।
- Android যেসব split APK path দেখায়, সেগুলোও scan করা হবে।
- Rust JNI scanner DEX, XML, assets, native library, URL, IP, Telegram token/ID pattern, Firebase host, upload path এবং suspicious code marker বিশ্লেষণ করে।
- Rust native library না থাকলে Kotlin scanner fallback হিসেবে কাজ করবে।
- report সহজ risk label, plain-language summary এবং বিস্তারিত evidence দেখায়।

## Automatic scan কীভাবে কাজ করবে?

প্রথমবার অ্যাপ চালালে installed app inventory পড়ার কারণ জানিয়ে consent চাইবে। সম্মতি দিলে SafeAPK ফোনে দৃশ্যমান installed apps-এর APK file scan করবে। ডিফল্টে user-installed apps scan হয়। system apps scan করলে সময় বেশি লাগতে পারে।

Android নতুন package install/update হয়েছে বলে জানালে receiver WorkManager-এ scan job queue করবে। এটি install block করে না, app চালানো বন্ধও করে না; install হওয়ার পর APK static scan করে। report ফোনেই থাকবে এবং SafeAPK পরেরবার সামনে এলে দেখাবে। SafeAPK খুললেও সম্মতির পর installed app inventory আবার scan হয়।

## Network activity কী দেখাবে?

Traffic tab-এ Usage Access চালু করলে Android-এর historical per-app UID counters থেকে mobile, Wi-Fi এবং Ethernet-এর গত ২৪ ঘণ্টার sent (TX) ও received (RX) bytes দেখাবে। এটি app বেশি data পাঠাচ্ছে কি না triage করতে সাহায্য করে। কিন্তু কোন domain/IP-তে পাঠিয়েছে, Telegram bot-এ পাঠিয়েছে কি না, বা HTTPS request-এর ভেতরের data কী ছিল—সেটি দেখাতে পারে না। Android counter দেরিতে update হতে পারে বা কিছু ফোনে অসম্পূর্ণ হতে পারে। বেশি TX bytes data theft-এর প্রমাণ নয়। এই version-এ VPN/DNS traffic monitor বা TLS interception নেই।

## কী কী খুঁজবে?

- SMS, Contacts, Call Log, Camera, Microphone, Location, Media, All Files, Overlay এবং install-package permission declaration।
- Accessibility Service, Device Admin, Notification Listener, VPN service declaration।
- Telegram Bot API URL, bot-token pattern, chat/owner ID pattern (mask করা হয়)।
- Firebase Database/Storage host, URL, IP, upload/sync path।
- DEX, XML, JSON/config, `.so`, database এবং nested APK।
- `lockNow`, `wipeData`, Accessibility API, dynamic DEX loading এবং boot persistence-এর মতো code marker।

এসব static indicator—malware-এর চূড়ান্ত প্রমাণ নয়। Firebase বা upload URL বৈধ app-এও থাকতে পারে। Static scan দিয়ে নিশ্চিত হওয়া যায় না যে data সত্যিই upload হয়েছে কি না। Embedded APK filename inventory-তে দেখানো হয়, কিন্তু এই version-এ nested APK recursive unpack করে scan করা হয় না।

## Privacy এবং Android permission

Android manifest-এ `QUERY_ALL_PACKAGES` permission installed apps inventory এবং APK inspect করার জন্য ব্যবহৃত হয়। `PACKAGE_USAGE_STATS`-ও declare করা হয়েছে, কিন্তু এটি special Usage Access; user-কে Android Settings থেকে আলাদাভাবে অনুমতি দিতে হয়। এটি শুধু Traffic screen-এ Android-এর historical per-app TX/RX counter পড়ার জন্য। অ্যাপের `INTERNET`, SMS, Contacts, Camera, Microphone, Accessibility, Device Admin বা All Files permission নেই এবং কোনো data server-এ পাঠায় না।

Google Play-তে `QUERY_ALL_PACKAGES` restricted permission। Antivirus/security app যোগ্য হতে পারে, কিন্তু Play Console-এ Permissions Declaration Form এবং user data/disclosure policy মানতে হবে।

## Build করতে যা লাগবে

- JDK 17
- Android Gradle Plugin 9.4.1 (built-in Kotlin, Compose compiler plugin 2.5.0)
- Android SDK Platform 37.2 (`platforms;android-37.2`)
- Build Tools 37.0.0
- Android NDK 28.2.13676358
- Gradle 9.7.0
- Rust stable + Android targets
- cargo-ndk

Rust library build:

```bash
rustup toolchain install stable
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk --locked
```

`ANDROID_NDK_HOME` সেট করে আগে `rust` directory-তে ঢুকে চালাও। `cargo-ndk` প্রথমে বর্তমান directory থেকে Cargo metadata খোঁজে, তাই root থেকে `--manifest-path` দিলেই সবসময় কাজ করে না:

```bash
cd rust
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 24 -o ../app/src/main/jniLibs build --release
cd ..
```

তারপর Android Studio থেকে Gradle Sync করে `:app:assembleDebug` চালাও। অথবা Gradle 9.7.0 থাকলে:

```bash
gradle --no-daemon :app:assembleDebug
```

APK পাওয়া যাবে `app/build/outputs/apk/debug/app-debug.apk`-এ। এটি debug/test APK। Production release-এর জন্য নিজের persistent signing key লাগবে।

## GitHub Actions

Android 37.2 / AAR metadata CI fix-এর জন্য [CI_REMEDIATION_2.3.6.md](CI_REMEDIATION_2.3.6.md) পড়ো।

`Actions` workflow Python tests, Rust formatting/tests/Clippy, Android ABI-র জন্য Rust cross-compile, Android APK build, launcher/icon/permission/native-library/signature verification চালায়। v2.3.4-এ Ruff RUF021, jni 0.22 JNI bridge, zip 9 entry-name API এবং `cargo ndk` working-directory failure সংশোধন করা হয়েছে। v2.4.2-এ API 37.2 compile SDK ও Build Tools 37.0.0 যোগ হয়েছে। Build সফল হলে `safeapk-inspector-debug-apk` artifact download করা যাবে। `v2.4.3`-এর মতো tag push করলে Release তৈরি হবে। স্থায়ী release signing key-এর জন্য README.md-এর GitHub Secrets নির্দেশনা অনুসরণ করো।

## App hardening

Release build-এ R8 code shrinking/obfuscation চালু থাকে, Rust scanner native library হিসেবে build হয় এবং CI APK package, launcher icon, signature ও native ABI verify করে। Release signing key শুধু GitHub Actions secrets-এ রাখতে হবে। কোনো Android app-কে ১০০% uncrackable করা যায় না; attacker local APK reverse-engineer বা repackage করতে পারে। এই ব্যবস্থা আক্রমণের খরচ বাড়ায়, absolute protection দেয় না।

## Dependabot

প্রতি সোমবার 09:00 Asia/Dhaka-তে GitHub Actions, Gradle, Cargo এবং Python dependency update PR তৈরি হবে। Major update আলাদা review হবে। CI pass এবং release note review করার পর merge করবে।

## ফোন compromised বা extortion হলে

1. সন্দেহজনক ফোনে password বা banking তথ্য লেখা বন্ধ করো।
2. অন্য trusted device থেকে Google/email/banking account secure করো, অচেনা session revoke করো।
3. Android Settings-এ Accessibility, Device Admin, Notification access, VPN, Usage access, Install unknown apps এবং All Files Access দেখো।
4. extortion message, Telegram ID, টাকা দাবির তথ্য ও screenshot সংরক্ষণ করো। অচেনা unlocker install বা টাকা পাঠিও না।
5. data বা evidence দরকার হলে reset করার আগে device maker/carrier বা trusted incident-response specialist-এর পরামর্শ নাও।

আরও তথ্য: [README.md](README.md), [SECURITY.md](SECURITY.md), [Threat model](docs/THREAT_MODEL.md)।


সাম্প্রতিক scanner/report version ও build remediation-এর বিস্তারিত: [CI_REMEDIATION_2.4.3.md](CI_REMEDIATION_2.4.3.md)।
