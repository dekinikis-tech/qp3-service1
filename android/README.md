# VPN Scout 0.96 — Android project

Reconstructed, buildable project from `VPN-Scout-0.96-source.zip`
(baseline-0.85 + changes-0.96 merged, resources and native libraries taken
from the 0.96 APK). See `FIXES-0.96.md` for the list of defects found in the
snapshot and fixed in this tree.

## Layout

- `app/src/main/java/com/example/networkscanner/` — app code (33 Java files):
  scanner UI, Xray probe/speed test, `VpnTunnelService`, DPI auto-selection
  (YouTube/Discord/Telegram/Instagram), journal.
- `app/src/main/java/hev/htproxy/TProxyService.java` — JNI binding for
  `libhev-socks5-tunnel.so`. **Do not rename/repackage this class**: the
  prebuilt library registers its natives to exactly `hev.htproxy.TProxyService`.
- `app/src/main/java/org/flowseal/tgwsproxy/proxy/` — Kotlin Telegram WS bridge
  (upstream tgwsproxy, Scout integration in `ScoutBridge.kt`).
- `app/src/main/jniLibs/arm64-v8a/` — `libxray.so`, `libbyedpi.so`,
  `libbyedpi_probe.so`, `libscoutfast.so`, `libhev-socks5-tunnel.so`.
  arm64-v8a only. The app executes the first four from `nativeLibraryDir`,
  which is why `app/build.gradle` uses legacy JNI packaging
  (`useLegacyPackaging = true`) plus `extractNativeLibs=true`.
- `app/libs/` — vendored `okhttp.jar` / `okio.jar` (3.6.0) used by the bridge.
- `app/src/main/assets/dpi-xray.json` — Xray config template for the local
  DPI mode (SOCKS 19991, HTTP 19992, upstream SOCKS 19993).

## Build

Prerequisites: JDK 17, Android SDK with platform 35 and build-tools 35.

```bash
cd android
# The Gradle wrapper jar is not vendored in this snapshot; generate it once
# with any Gradle 8.9+ install, or simply open the project in Android Studio
# and let it sync (it creates the wrapper itself).
gradle wrapper --gradle-version 8.9
./gradlew assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

Signing: the snapshot contains no release keystore. Debug builds use the
standard debug key; for release, configure your own signing in
`app/build.gradle` (`signingConfigs`) — do not reuse anyone else's key.

## Notes

- `minSdk 29`, `targetSdk 35`, `versionName 0.96` / `versionCode 96`
  (matches the 0.96 APK).
- No AndroidX dependencies: the app is framework-only plus OkHttp/Okio.
- The giant `if (false && dpiMode …)` auto-selection block in
  `VpnTunnelService.runTunnel()` (preview/gateway/Discord/Telegram startup
  tuning) is intentionally disabled, exactly as in 0.96. Re-enabling it
  needs on-device testing; the classes it calls are kept and compile.

## Verification before sending an APK anywhere

```bash
python3 scripts/verify_project.py        # pins, resources, manifest classes
python3 scripts/verify_apk.py app/build/outputs/apk/debug/app-debug.apk
```

`DEPENDENCIES.md` pins every native library and jar by SHA-256;
`TESTING.md` describes unit tests, the separate TUN test app
(`../test-app/`) and the device/carrier checks that remain manual.
CI (`.github/workflows/android.yml`) runs all of this on every push/PR
touching `android/` or `test-app/`.

Release signing uses a long-lived keystore supplied through
`KEYSTORE_PATH` / `KEYSTORE_PASSWORD` / `KEY_ALIAS` / `KEY_PASSWORD`
environment variables (CI secrets) — never commit a keystore. Reusing the
same key is what lets updates install over the previous version.
