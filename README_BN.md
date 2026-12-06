# SafeAPK Inspector 2.2.0

এটি একটি privacy-first Android APK static-analysis project। এতে Android app এবং
offline Python CLI—দুটি অংশ আছে। Mod/repacked APK-তে Accessibility, Device Admin,
All Files Access, Telegram/Firebase endpoint বা upload-related indicator আছে কি না
তা পরীক্ষা করতে সাহায্য করবে।

**এটি পূর্ণ runtime sandbox বা ১০০% malware detector নয়।** কোনো APK install/run
করে না। আসল runtime behavior পরীক্ষা করতে আলাদা disposable emulator lab দরকার।

## Android app-এর কাজ

- Android-এর system file picker দিয়ে ব্যবহারকারী একটি APK নির্বাচন করবেন।
- App offline চলে; `INTERNET` permission নেই।
- APK থেকে package name, version, target SDK এবং declared permissions পড়ে।
- Accessibility Service এবং Device Admin receiver declaration পরীক্ষা করে।
- DEX, XML, JSON/config, assets, native library, database, nested APK-সহ archive
  entry-এর string পরীক্ষা করে।
- URL/IP, Telegram bot-token pattern, chat/owner/bot ID, Google/AWS key pattern,
  Firebase host, upload/sync path এবং device lock/wipe/dynamic code loading marker খোঁজে।
- Token এবং Telegram numeric ID report-এ আংশিক mask করে।
- SHA-256 hash তৈরি করে; ব্যবহারকারী চাইলে report share করতে পারেন।
- SMS, Contacts, Camera, Microphone, broad storage, Accessibility, Device Admin,
  internet বা installed-app inventory permission চায় না।

## Python CLI দিয়ে APK scan

প্রয়োজন: Python 3.11 বা তার বেশি।

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
source .venv/bin/activate
python -m pip install -r requirements.txt
python tools/apk_analyzer.py /path/to/suspicious.apk \
  --json scan-report.json \
  --markdown scan-report.md
```

Test এবং lint চালাতে:

```bash
python -m pip install -r requirements-dev.txt
ruff check tools tests
pytest -q
```

Binary `AndroidManifest.xml` ভালোভাবে decode করার জন্য optional Androguard ব্যবহার হয়।
এটি না থাকলে বা decode করতে না পারলে archive/string scan চলবে, তবে manifest
সম্পূর্ণ decode নাও হতে পারে।

## Android APK build

প্রয়োজন: Android Studio, Android SDK Platform 35, Build Tools 35.0.0 এবং JDK 17।

1. Gradle 8.9 install করুন (GitHub workflow নিজে এটি provision করে)।
2. Project root-এ একবার `gradle wrapper --gradle-version 8.9` চালিয়ে local
   Gradle wrapper তৈরি করুন।
3. Android Studio-তে project folder Open করে Gradle Sync করুন।
4. Emulator বা test phone বেছে Run চাপুন।
5. Command line থেকে `./gradlew :app:assembleDebug` চালান (Windows-এ
   `gradlew.bat :app:assembleDebug`)।
6. APK পাওয়া যাবে `app/build/outputs/apk/debug/app-debug.apk` ফোল্ডারে।

এই source ZIP-এ binary Gradle wrapper JAR নেই। Local Gradle 8.9 দিয়ে wrapper
তৈরি করতে হবে; GitHub CI workflow নিজে Gradle setup action ব্যবহার করে।

App কেবল ব্যবহারকারীর নির্বাচিত APK scan করে। APK private temporary storage-এ কপি
হয়, সীমিত archive read করে scan হয়, পরে temporary copy delete হয়।

## ফোনে ইনস্টল করার নিয়ম

Source ZIP বা GitHub Actions artifact ZIP সরাসরি install করা যাবে না। এগুলো ZIP container, Android APK নয়। Artifact ZIP extract করে ভেতরের `app-debug.apk` ফাইলটি install করতে হবে। অ্যাপটি Android 6.0 (API 23) বা পরের সংস্করণে চলার জন্য তৈরি।

1. Source folder নিজের GitHub repository-তে push করো এবং **CI and Android build** workflow সফল হওয়া পর্যন্ত অপেক্ষা করো।
2. GitHub Actions run খুলে `safeapk-debug-apk` artifact download করো এবং ZIP extract করো।
3. ফোনে `app-debug.apk` খুলে browser/file manager-কে unknown apps install করার অনুমতি দাও, এরপর Android installer-এর prompt approve করো।
4. App launcher-এ **SafeAPK Inspector** খুঁজে নাও। Icon সবুজ shield ও check mark।

আগের test build অন্য signing key দিয়ে install করা থাকলে Android package conflict দেখাতে পারে। পুরোনো test app uninstall করে নতুন APK install করো। Uninstall করলে ওই app-এর local data মুছে যাবে। Debug APK শুধু test-এর জন্য; Play Store release নয়। অজানা source-এর APK install করো না।

## GitHub Actions CI/CD

Workflow: `.github/workflows/ci.yml`

- Push, pull request ও manual run-এ Python lint/test এবং Android debug build চলে।
- Debug APK workflow artifact হিসেবে ১৪ দিন রাখা হয়।
- `v2.1.0`-এর মতো version tag push করলে GitHub Release তৈরি হয়।
- Release signing secret না থাকলে Release-এ **debug/test APK** দেওয়া হবে; এটি Play Store production build নয়।

### নিজের GitHub repository-তে upload

1. GitHub-এ একটি empty repository তৈরি করুন।
2. ZIP extract করে `safeapk-inspector` folder-এ Terminal খুলুন।
3. নিচের command চালান:

```bash
git init
git add .
git commit -m "Initial SafeAPK Inspector project"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPOSITORY.git
git push -u origin main
```

4. Repository-এর **Actions** tab খুলুন; workflow চলবে।
5. Workflow pass হলে Release তৈরি করতে:

```bash
git tag v2.1.0
git push origin v2.1.0
```

### Production signing (ঐচ্ছিক)

নিজের Android release keystore তৈরি করে Repository → Settings → Secrets and
variables → Actions-এ এই চারটি secret যোগ করুন:

- `ANDROID_SIGNING_KEYSTORE_BASE64` — base64-encoded `.jks` file
- `ANDROID_SIGNING_STORE_PASSWORD`
- `ANDROID_SIGNING_KEY_ALIAS`
- `ANDROID_SIGNING_KEY_PASSWORD`

Keystore ও password private রাখুন এবং backup করুন। কখনো Git-এ commit করবেন না।
চারটি secret থাকলেই workflow signed release APK build করবে; না থাকলে debug APK
প্রকাশ করবে। Production update-এর জন্য ভবিষ্যতের সব APK একই signing key দিয়ে
sign করতে হবে।

## কী কী indicator খোঁজে

- Permission: SMS, Contacts, Call Log, media, microphone, camera, location,
  All Files Access, overlay, unknown-app installation, usage access।
- Privileged service: Accessibility, Device Admin, Notification Listener, VPN।
- Telegram: `api.telegram.org`, bot token pattern, chat/owner/bot ID।
- Backend: Firebase Realtime Database/Storage/App endpoint, URL ও IP।
- Data transfer: upload, `sendDocument`, `sendPhoto`, backup, sync, transfer,
  multipart/network API marker।
- Persistence/control: boot receiver, DevicePolicyManager, `lockNow`, `wipeData`।
- Hidden payload: secondary DEX, dynamic class loading, native `.so`, nested APK,
  database/config file।

এগুলো heuristic। বৈধ app-এও Firebase, file upload বা media permission থাকতে পারে।
Obfuscation, encrypted string, reflection, native code বা পরে download করা code scan-এ
ধরা নাও পড়তে পারে। URL বা token string পাওয়া মানেই data upload হয়েছে—এমন নয়।

## Android-এর সীমাবদ্ধতা

সাধারণ Android app গোপনে অন্য সব app stop করতে পারে না, background-এ global volume
button sequence ধরে রাখতে পারে না, অন্য app-এর active Device Admin revoke করতে পারে
না, phone unlock করতে পারে না বা factory reset আটকাতে পারে না। এই control Android
user/system/authorized enterprise management-এর জন্য সংরক্ষিত। SafeAPK Inspector
এসব protection bypass করার চেষ্টা করে না; Android Settings খোলার shortcut দেয় যাতে
device owner নিজে permission পরীক্ষা করতে পারেন।

## ফোন compromise হয়ে থাকতে পারে মনে হলে

1. সন্দেহজনক ফোনে password বা banking তথ্য লেখা বন্ধ করুন।
2. অন্য trusted device থেকে email/Google/banking account secure করুন এবং অচেনা
   session revoke করুন।
3. Android Settings-এ Accessibility, Device admin apps, Notification access, VPN,
   Usage access, Install unknown apps এবং All files access পরীক্ষা করুন।
4. Telegram message, username, payment demand, timestamp ও screenshot evidence রাখুন।
   টাকা দেবেন না; random unlocker APK install করবেন না।
5. Data recovery বা evidence দরকার হলে reset করার আগে device maker/carrier বা বিশ্বস্ত
   incident-response সহায়তা নিন।

আরও: [Threat model](docs/THREAT_MODEL.md) এবং [Security](SECURITY.md)।


## জরুরি কথা

এই repository ZIP source code, installable APK নয়। Android Studio দিয়ে APK build করতে হবে অথবা GitHub Actions সফল হওয়ার পর artifact ZIP extract করে `app-debug.apk` নিতে হবে। বিস্তারিত: `INSTALL_TROUBLESHOOTING.md`।
