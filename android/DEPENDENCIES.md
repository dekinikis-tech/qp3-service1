# Pinned dependencies and native engines

Everything that goes into the APK is pinned either by version or by SHA-256.
`scripts/verify_project.py` re-checks these hashes on every build; a hash
change means a binary was replaced without updating this file — stop and
investigate before shipping.

## Native libraries (`app/src/main/jniLibs/arm64-v8a/`)

| File | SHA-256 | Upstream | License (in `assets/`) |
|---|---|---|---|
| `libxray.so` (33.6 MB) | `dbfe83c136ebb58635f5ad4e21d1df077473aa6fc4bfa1b7ee193516d0af8255` | Xray-core, <https://github.com/XTLS/Xray-core> | MPL-2.0, see `third-party-notices.txt` |
| `libhev-socks5-tunnel.so` | `1131f5b80dc3e85e90f8868077b70abfe1b9b7de6a10d3dc5c21392c48b6a703` | hev-socks5-tunnel, <https://github.com/heiher/hev-socks5-tunnel> — JNI class must stay `hev.htproxy.TProxyService` | MIT, `hev-socks5-tunnel-LICENSE.txt` |
| `libbyedpi.so` | `072192bd669bd9f9910c1e52e0fcacd466b6f96e33168031c36fcf26ecf4d6f9` | ByeDPI (hufrea), <https://github.com/hufrea/byedpi> | MIT, `BYEDPI-LICENSE.txt` |
| `libbyedpi_probe.so` | `efceb0e521ee998afed9e5abb9ab582a819e9be5c31221fc4478d41c65e81999` | ByeDPI probe build (same upstream) | MIT, `BYEDPI-LICENSE.txt` |
| `libscoutfast.so` | `4a18ca1accb8ffb6df21a14f1f637c1d479d9e8771eaadcdfe08fee642e9e9d4` | Custom fork of ByeDPI ("scout-109-upstream-plus", build paths embedded in the binary) | MIT, `licenses/byedpi-plus-MIT.txt` |

**Known gap (step 1 of the plan, explicitly not hidden):** the exact version
strings are not embedded in these binaries, and the snapshot does not contain
the C/Go sources they were built from — in particular `libscoutfast.so` is a
custom fork whose source is not in this repository. The SHA-256 pins above
are therefore the identity of record: these exact binaries are what is tested
and shipped. Before the next native rebuild, vendor the sources at a pinned
tag/commit (Xray-core release, hev-socks5-tunnel release, ByeDPI fork) under
`native-src/` with build scripts, rebuild, and update the hashes here in the
same commit. Do not silently swap binaries.

## Java/Kotlin libraries

| Artifact | Version / pin | SHA-256 |
|---|---|---|
| `app/libs/okhttp.jar` | OkHttp 4.x (vendored) | `b1050081b14bb7a3a7e55a4d3ef01b5dcfabc453b4573a4fc019767191d5f4e0` |
| `app/libs/okio.jar` | Okio 3.6.0 (vendored, `Bundle-Version` in its manifest) | `67543f0736fc422ae927ed0e504b98bc5e269fda0d3500579337cb713da28412` |
| Kotlin stdlib | 2.0.21 (via Kotlin Gradle plugin) | from Maven Central, pinned by plugin version |
| JUnit (unit tests only) | 4.13.2 (`testImplementation`) | from Maven Central |

Kotlin bridge sources (`org.flowseal.tgwsproxy.proxy`, upstream tg-ws-proxy
adaptation, MIT — `assets/LICENSE-tgws-proxy.txt`) are vendored as source in
`app/src/main/java/`, including the Scout-specific `ScoutBridge.kt` /
`ScoutRouteDiagnostics.kt`.

## Build toolchain (pinned in Gradle files)

- Gradle 8.9 (`gradle/wrapper/gradle-wrapper.properties`)
- Android Gradle Plugin 8.7.3, Kotlin 2.0.21 (root `build.gradle` `plugins`)
- JDK 17, compileSdk/targetSdk 35, minSdk 29 (`app/build.gradle`)

## Signing

The release keystore is **not** in the repository (and must never be committed).
CI signs with the keystore supplied through secrets; locally, point
`KEYSTORE_PATH`/`KEYSTORE_PASSWORD`/`KEY_ALIAS`/`KEY_PASSWORD` at your
long-lived release keystore (see `app/build.gradle` → `signingConfigs`).
Using the same key for every release is what allows installs to update over
the previous version without losing app data.
