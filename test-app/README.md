# Scout TUN Test

Tiny, separate Android app (`com.example.networkscanner.tuntest`) used to
verify the path *other* apps take through VPN Scout's tunnel. Scout excludes
only its own package from its VPN, so this app's traffic really goes through
TUN → HEV → Xray → ByeDPI when the VPN is on.

Build it like the main app (JDK 17, Android SDK 35; generate the Gradle
wrapper once with `gradle wrapper --gradle-version 8.9` or open in Android
Studio), install it, start Scout's emergency mode, then press
"Запустить проверки" here. Each stage (environment, DNS resolve, UDP DNS,
TCP, TLS, HTTPS) is reported separately with timings and a failure class —
"name did not resolve" is therefore distinguishable from "resolved but the
connection failed". The report is saved to `scout-tun-test.txt` and can be
shared from the UI. No device addresses, accounts or payloads are logged.

Passing here proves the network path for *this* app only. Real YouTube /
Discord / Telegram behaviour (playback, login, voice, calls) still requires
manual checks on a device — see `../android/TESTING.md`.
