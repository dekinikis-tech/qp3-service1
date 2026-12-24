# Testing: what is proven where, and what is not

Governing rule (from the plan): a green local-proxy check, a green
"VPN включён" status or a successful build proves **nothing** about the real
apps. Proof is a completed action inside the real app on a real device.
This file states, per layer, what is actually verified and what is not.

## Layer 1 — automated in CI (`.github/workflows/android.yml`, every push/PR)

- `scripts/verify_project.py` — source tree completeness: manifest classes
  exist, every executed `.so` is shipped and matches its SHA-256 pin in
  `DEPENDENCIES.md`, jars match pins, `R.drawable.*` resolve, no binary AXML
  in `res/`, `dpi-xray.json` still has the layout the code assumes.
- `:app:testDebugUnitTest` — pure-logic unit tests with fake probes:
  `FinalChainSelector` (pair search, install limit, cancellation, -1 = not
  tested), `ServiceSelector` (independent per-service winners, fastest wins,
  timeout flag), `GatewayRecovery` (rollback to the original method),
  `LateProbeRetry` (fresh long re-check only after a late HTTP stall; early
  failures are not retried into a false success).
- `assembleDebug` (+ signed `assembleRelease` when the `KEYSTORE_*` secrets
  are configured) and `scripts/verify_apk.py` on the produced APK. The
  emulator smoke job installs the separate `smoke` build type (same code/UI
  with native libraries stripped) because x86_64 emulators cannot install
  the arm64-only real APK; it proves install + main-screen launch + relaunch
  only, never VPN functionality.

Honest limits: CI has no device and no carrier network. These tests verify
selection logic, budgets and build integrity — not any network path. Linux
unit tests are never a substitute for a mobile-network test.

## Layer 2 — independent TUN-path test (`../test-app`, step 2/3 of the plan)

Scout's own diagnostics run inside Scout, which is excluded from its own VPN
(`addDisallowedApplication` in `VpnTunnelService`), so they only prove the
local proxies answer. `test-app/` is a separate application
(`com.example.networkscanner.tuntest`) that is **not** excluded, so with
Scout's VPN on, its traffic traverses the real chain
other-app → TUN → HEV → Xray → ByeDPI → network. It reports, per stage:
environment (VPN/cellular/Wi‑Fi, validated), system DNS resolution,
raw UDP DNS to 1.1.1.1 and to the active network's DNS server (rcode/answer
count), TCP connect, TLS handshake with hostname verification, and HTTPS
with manual redirect following and body-size read for YouTube, Discord,
Telegram Web and a 256 KiB image. It logs no device addresses and no
credentials, and it writes `scout-tun-test.txt`.

How to use it: build/install the test app, start Scout's emergency mode,
run the test, then read Scout's journal: TUN tx/rx counters must grow during
the run (`Диагностика VPN` button). Repeat with VPN off to compare.
A stage failure localises the break: "DNS … НЕ РАЗРЕШИЛОСЬ" vs "TCP … НЕТ
СОЕДИНЕНИЯ" vs "TLS … НЕ ЗАВЕРШЁН" vs "HTTP … ОСТАНОВКА НА HTTPS" are
different failures and must be reported as such. Note: when Android
"Private DNS" is enabled with a custom hostname, app DNS behaviour can
diverge from this test — record the Private DNS setting in every report.

Still **not** covered by the test app: the real YouTube/Discord/Telegram
apps, QUIC/UDP-blocked fallback behaviour inside those apps, long-lived
connections and packet loss, mid-run network switching, sleep/wake. Those
are Layer 3.

## Layer 3 — devices and carrier networks (manual; still required)

No Android device and no Russian carrier network are available in the
environment where this code was written, so none of the following has been
verified there yet. Do not present Layer 1/2 results as Layer 3 proof.

Device matrix to fill in before any release claim: several Android versions
and OEMs; mobile data (RU carriers) and Wi‑Fi; IPv4-only, IPv6 and NAT64
networks; Private DNS on/off; sleep/wake, cellular↔Wi‑Fi switch with VPN on,
VPN off/on again. Record per run: build version (now written into the
journal at startup, e.g. `сборка 0.96 (96)`), network type, time, and a
separate verdict per service/direction. Repeat runs — one success is not
stability.

Per-service readiness criteria (a "done" claim needs the real app):
- **YouTube**: page + final redirect target, API/manifest, a large
  googlevideo fragment, then in the app: playback, seek, quality switch,
  and behaviour when UDP/443 is blocked and the client must fall back to TCP.
  The 256 KiB image in the test app is not a video proof.
- **Discord**: site + API, gateway WS greeting/heartbeat (Scout probes this
  unauthenticated in `GatewayAuto`; login is manual), media (GIF probe in
  selection), the real app incl. login, and voice as a *separate* verdict —
  nothing automatic verifies voice today (`VoiceTraceCounts` only counts
  UDP shapes in the engine log).
- **Telegram**: startup auto-check remains off by design in emergency mode
  (`skip_tg_startup`); the manual path is the Telegram dialog's bridge
  start/`Проверить мост` diagnostics. The test app only proves TCP to a DC
  bootstrap address. Messages, file downloads, DC switching and calls are
  separate manual checks; no third-party servers are used in the main mode,
  and a public-VPN profile, if ever enabled, stays a separate explicit mode.

## Journal reading (step 8)

The journal now starts each run with the build version, and separates
"туннель поднят" from "рабочий способ подтверждён": if the final combined
chain did not confirm a service, both the notification detail and the main
screen say `способ не подтверждён` instead of implying success. Entries
distinguish page/media/gateway checks and name the stage that failed;
export is via the journal dialog's copy/share buttons. No tokens, secrets,
message contents or device addresses are written.
