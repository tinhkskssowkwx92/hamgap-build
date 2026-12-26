# Telegram custom test APK — build kit

Builds the official Telegram Android 13.4.6 source, patched to connect to
the public test MTProto server `web.owpengram.org:2398` (DC 2) instead of
Telegram's servers, and produces a standalone arm64-v8a debug APK
(package `org.telegram.messenger.web`, installs alongside Telegram).

## GitHub Actions (recommended)
1. Create a new GitHub repository and push the contents of this folder
   (including `.github/workflows/build-apk.yml`) to its `main` branch.
2. Open the repo's **Actions** tab and run **Build custom Telegram test APK**
   (it also runs automatically on push to `main`).
3. When it finishes, download the `telegram-custom-test-apk` artifact.

## Local build
Requirements: JDK 17, Android SDK platform 36, build-tools 36.0.0,
NDK 27.2.12479018, CMake 3.22.1, Git, Python 3.

```bash
git clone --recursive --shallow-submodules https://github.com/DrKLO/Telegram.git Telegram
cd Telegram && git checkout 4a0740dc2a41e53bbb563eee9dafdcf3999bb8d7
git submodule update --init --recursive --depth=1 && cd ..
python3 apply-test-patch.py Telegram
cd Telegram && ./gradlew :TMessagesProj_AppStandalone:assembleAfatDebug
```

## Notes
- Test build only: shipped dummy `BuildVars` APP_ID/APP_HASH are used.
  Replace them with your own api_id/api_hash before any real release.
- To point the client at your own server later, edit HOST/PORT/DC and the
  RSA key lines at the top of `apply-test-patch.py`.
- Telegram source is GPL-2.0; publishing a modified APK requires
  publishing the modified source.
