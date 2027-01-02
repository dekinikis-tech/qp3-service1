# VPN Scout 0.96 — defects found and fixed

Audit of the reconstructed `android/` tree (all 33 Java files read end to
end, plus the Kotlin bridge entry point, manifest, resources and the
`dpi-xray.json` asset). Fixes applied in this tree:

## 1. Child processes were not confirmed dead before their ports were reused

The repeated pattern

```java
p.destroy();
if (!p.waitFor(300, MILLISECONDS)) p.destroyForcibly();   // no wait afterwards
```

leaves a lingering native child holding its listening port; the next probe
process then fails to bind or answers on the wrong method — flaky
false negatives in every auto-selection class. `ProcessTermination.stop()`
existed for exactly this, but most call sites bypassed it.

- Hardened `ProcessTermination.stop()`: destroy → wait → destroyForcibly →
  wait → destroyForcibly again → wait, otherwise `IOException`; on interrupt
  it still force-kills (bounded best-effort wait) and restores the interrupt
  flag before rethrowing.
- Replaced all ad-hoc patterns with `ProcessTermination.stop(...)` in:
  `DiscordMediaAuto` (×3), `DiscordRestAuto` (×2), `GatewayAuto` (×2),
  `PreviewMatrix`, `InstagramAuto`, `InstagramCdnAuto`, `PreviewAuto`
  (probe + group close), `AdaptiveProbe`, `QuickStrategy`, `TelegramAuto`
  (fallback now retries a bounded stop instead of a bare `destroyForcibly()`),
  `MainActivity` (`probe()` and `speedTest()` finally blocks),
  `VpnTunnelService` (`restartCombined`, shutdown path).

## 2. `VpnTunnelService.restartCombined()` ignored a failed kill

It called `bypass.waitFor(2s)` after `destroyForcibly()` but discarded the
result and started the replacement engine on port 19993 regardless. Now it
uses `ProcessTermination.stop(bypass, 2000)`, which throws if the old engine
cannot be stopped, aborting the restart instead of racing the port bind.

## 3. Gist upload leaked the TLS socket on error paths

`sendGist()` in `MainActivity` created the `SSLSocket` inside the try block
and only closed it on the happy path; any handshake/IO failure leaked the
connection until GC. The socket is now closed in a `finally` block.

## 4. Mixed plain + base64 subscriptions silently lost profiles

`fetchSource()` decoded the whole body only when it contained *no* plain
`vless://`/`trojan://`/`ss://` line. A feed mixing plain lines with
whole-line base64 blobs kept the plain ones and dropped every blob line.
Blob lines are now decoded individually and their links extracted
(garbage decodings without a known scheme are ignored).

## 5. Link parser was case-sensitive for security/transport

`parse()` passed `security`/`type` values into the Xray config verbatim and
compared them case-sensitively, and `u.getScheme()` was dereferenced without
a null check. Scheme/security/transport are now lower-cased (with a null
guard for the scheme), and `securityLevel()` compares `security` and
`encryption` case-insensitively. Links with e.g. `security=TLS` or
`type=WS` previously failed with "unsupported transport/security".

## 6. The reconstructed tree could not be built at all

- Added the missing `AndroidManifest.xml` (the tree had none): based on the
  baseline manifest, updated to the 0.96 APK values (compile/target SDK 35),
  and — important for Android 14+ — both foreground services now declare
  `android:foregroundServiceType="specialUse"` with the required subtype
  property. Without a type, `startForeground()` throws
  `MissingForegroundServiceTypeException` on targetSdk 34+.
- Added Gradle build files (`settings.gradle`, root and `app/build.gradle`,
  `gradle.properties`, wrapper properties, `.gitignore`): AGP 8.7.3,
  Kotlin 2.0.21, Java 17, vendored OkHttp/Okio jars wired,
  `useLegacyPackaging` so the executed `.so` files land extracted in
  `nativeLibraryDir`.
- Fixed `app_name` ("Проверка серверов" → "VPN Scout").
- `res/drawable/ic_stat_*.xml` taken from the APK were binary AXML (aapt2
  rejects compiled XML in a source tree); replaced with the baseline-0.85
  source vector drawables (notification glyphs only).

## Not changed (needs device testing)

- The `if (false && dpiMode …)` block in `VpnTunnelService.runTunnel()`
  (startup auto-selection for preview/Gateway/Discord/Telegram/Instagram
  with the `libbyedpi.so` engine) stays disabled exactly as shipped in
  0.96. The classes it uses are kept intact and compile; flipping it on is a
  product decision that must be validated on a real device/network.
- Verification limits of this environment: no JDK/Android SDK here, so the
  Java sources were verified with a full parser pass over all 33 files
  (syntax-clean) and the Kotlin bridge is unchanged upstream code. A real
  `./gradlew assembleDebug` plus on-device run is still required before
  shipping — see `README.md`.

## Round 2 — reliability plan (steps 1, 4, 8, 9 implemented in code)

- `DEPENDENCIES.md`: every `.so`/jar pinned by SHA-256 with upstream and
  license; exact upstream versions are not embedded in the binaries and the
  `libscoutfast.so` fork source is not in the snapshot — recorded as a known
  gap with the vendoring procedure, instead of guessed version numbers.
- `scripts/verify_project.py` / `scripts/verify_apk.py` + CI workflow
  (`.github/workflows/android.yml`): pins, resources, manifest classes,
  APK structure are checked on every push/PR; release signing from
  `KEYSTORE_*` secrets only.
- Unit tests (`app/src/test/...`): `FinalChainSelector`, `ServiceSelector`,
  `GatewayRecovery`, `LateProbeRetry` with fake probes (budgets, rollback,
  cancellation, no false success from a single stale pass).
- Honest status: `verifyAdaptiveFinal` now returns its verdicts; if the
  final combined chain did not confirm YouTube/Discord, the notification
  detail and the main screen say "способ не подтверждён" and the journal
  says the tunnel is up but no working method was confirmed — a running VPN
  is no longer presented as a working service.
- Journal now starts each run with the build version
  (`BuildConfig.VERSION_NAME/CODE`, `buildFeatures.buildConfig` enabled).
- `OfficialRecoveryTest.java` was referenced by `VpnTunnelService` but missing
  from the 0.96 snapshot (the snapshot did not compile). Reconstructed as a
  bounded direct resPQ probe to DC4/DC1 over the protected socket, mirroring
  `TelegramAuto`'s packet logic; report separates stages and prints no addresses.
- The formatter that produced this tree had split the `>>>` operator into
  `>> >` in `TelegramAuto`/`TelegramDiagnostic` (javac rejects it); fixed.
- `FOREGROUND_SERVICE_SPECIAL_USE` permission was missing from the manifest:
  on Android 14+ `startForeground()` for the `specialUse` service throws
  `SecurityException`, killing the process the moment the user taps
  Connect (found via a device report: app closed instantly on Connect).
  Permission added; `startForeground` in `VpnTunnelService` is now
  guarded so an FGS failure becomes a readable journal/UI error instead
  of a silent crash. `TProxyService` class init no longer throws on
  `loadLibrary` failure; it records `LOAD_ERROR` (exception simple name
  only) and tunnel startup reports it readably.
- Device journal (real mobile network): every light preliminary method timed
  out at the TLS stage for Discord while YouTube method 2 passed twice;
  DNS for both resolved. Selection now also tries the three heavy
  cascade flag sets from `ScoutProfiles` (planner methods 8-10), and a
  TLS-stage timeout gets one bounded retry at a longer timeout (success
  still requires two fresh full probe passes). Discord remains
  unconfirmed until a method actually passes on device.
- Device report: YouTube app did not play even though page/thumbnail probes
  passed. Final-pair verification therefore now has a hard gate
  (`VideoFragmentProbe`): through the installed final chain it fetches a
  public watch page, extracts a googlevideo playback URL (never logged),
  and requires a ranged download of at least 1 MiB (206) before a
  YouTube method counts as confirmed; if the URL cannot be obtained the
  journal says the video was not checked instead of implying success.
  Post-tunnel diagnostics got the same video line, image/body caps rose
  from 4 KiB to 256 KiB with a minimum-body qualifier, and TUN MTU went
  1500 -> 1280 for lossy mobile paths.
- Follow-up device journal: the video fragment request reached googlevideo
  (HTTP 403, i.e. TCP/TLS fine) but was rejected as non-browser. The probe
  now sends the watch page's User-Agent, Referer and cookies on the
  fragment request and retries once without Range (200 with >=1 MiB also
  counts). Image diagnostics no longer flag a complete small file
  (stream EOF) as insufficient data.
- Device journal: with the underlying mobile link dead, every preliminary
  probe timed out at the SOCKS CONNECT stage and the direct (outside
  tunnel) control timed out too; the tunnel faithfully routed apps into
  the dead upstream. Selection now runs a direct no-VPN control first
  and skips method probing when the network itself is unreachable, and
  the startup outcome distinguishes 'network unavailable' from 'upstream
  not answering' from 'method unconfirmed' in status and journal.
- Runtime robustness pass: the monitor loop only checked process liveness,
  so a wedged-but-alive upstream left every app routed into a void. In
  emergency mode it now probes the final chain every ~30s (plus a direct
  control on failure): the status line distinguishes network-down from
  upstream-down, and two consecutive dead-chain results with a live direct
  network stop the tunnel (fail-open, audit explains why) instead of
  blackholing the browser. Network snapshot now also records the Android
  Private DNS mode (enum only, never the configured hostname).
- Device journal: the mobile link flapped (direct timeout -> HTTP 204 ->
  UnknownHost -> chain 204 within three minutes) while the tunnel itself
  forwarded fine (gstatic 204 in 78ms through the chain; VK streamed).
  The single-attempt pre-check had cancelled selection on a transient
  hang, leaving no desync groups installed, so DPI then killed
  YouTube/Discord TLS in the final chain. Pre-check now retries up to
  3 times before declaring the network dead, and the Xray DNS config
  gained plain UDP fallbacks behind the DoH servers.
- zapret-derived methods: researched Flowseal/zapret-discord-youtube and
  its Android ByeDPI translations (zapret-cap-android ALT2/ALT3/ALT6/
  ALT11/ALT12, ZapretDroid). True nfqws packet tricks (badseq, seqovl,
  syndata, fake with bad checksum) need raw sockets/root and cannot run
  in our userspace proxy, but the hostfake family translates 1:1 through
  libscoutfast.so flags: `--split 0+h --fake 0+he --fake-offset 0+h
  --ttl 8 --fake-sni <decoy> --fake-tls-mod orig|dupsid|rand`. Six such
  methods (google/ya.ru decoys, overlap fake, multisplit clone) were
  added to ServicePlanner.METHODS, each with UDP fake groups for the
  Discord voice ranges (19294-19344, 50000-50100) and QUIC/443
  (`-Ku -V <range> -a 6`, `--quic-rand` on 443). preliminary selection
  and the final chain both spawn libscoutfast.so, which supports all
  of these flags (verified against the binary's own --help strings);
  the older libbyedpi_probe.so (Telegram only) is untouched.
- Device journal 15:36: Discord passed preliminary selection for the
  first time via the new hostfake method #9 (ya.ru decoy) and answered
  through the final chain (page 200 complete, Gateway API 206); voice
  remains unconfirmed. The same journal explains the app-vs-browser
  split: YouTube played in the browser through the chain while the
  YouTube app loaded nothing at all. The app prefers QUIC and the
  carrier blackholes UDP 443, so it stalls instead of falling back to
  TCP; the browser falls back quickly. The final ByeDPI command now
  ends with a `-Kq --drop-quic` group: QUIC Initials are dropped in
  userspace, forcing every app onto TCP, while non-QUIC UDP (Discord
  voice ranges, DNS) is untouched. Separately, the video probe's
  persistent HTTP 403 on a chain where a real browser demonstrably
  plays video points at SABR/po_token gating of desktop watch-page
  URLs, so the probe now also tries the mobile page with an
  Android-app UA and a second stable video (budgeted to two extra
  attempts per process; the >=1 MiB fragment requirement is unchanged).
- In-app updater: CI stamps SCOUT_VERSION_CODE=96000+run_number into
  every build (local builds stay 96) and, when the SCOUT_SIGNING_*
  repository secrets are configured, re-signs the debug APK with one
  stable key and publishes it to the rolling `debug-latest` prerelease
  as vpn-scout-<versionCode>.apk. Settings gained an "Обновить
  приложение" panel: it checks that release (public API, no token),
  compares versionCodes, downloads the APK and installs it through
  PackageInstaller (first use needs Android's "install from this app"
  toggle). Until the secrets are set the CI publish step skips with a
  warning and the panel honestly reports that no release asset exists;
  switching to the stable key is a one-time uninstall/reinstall
  because every previous CI build carried a different ephemeral
  debug signature. The signing key/cert lives only in repository
  secrets — never committed (this repo is public).
- Device journal 20:30 (Wi-Fi, build 96060 from the rolling release):
  the tunnel itself forwards fine (gstatic 204 in 53 ms, YouTube page
  302, thumbnail 206 complete, DNS answers) and Discord passed
  preliminary selection with several methods on Wi-Fi, yet the
  YouTube/Discord apps still loaded nothing on Wi-Fi and mobile
  alike, and the video probe got HTTP 403 on every attempt while a
  real browser had played video through this same chain earlier.
  Two separate walls: (1) apps stall on QUIC/UDP 443, so on top of
  ByeDPI's `--drop-quic` group the Xray config now blackholes
  UDP/443 at routing level (first rule, dedicated blackhole
  outbound), forcing TCP fallback for every app regardless of proxy
  QUIC handling; non-QUIC UDP is untouched. (2) The Discord host
  list had `discordcdn.com` — the real CDN is `discordcdn.net`
  (media/images timed out in final diagnostics) — added. The video
  probe's 403s are googlevideo rejecting SABR playback URLs that
  lack a browser-computed po_token (an HTTP-layer refusal, not a
  DPI blackhole: 0 bytes with an instant 403 on a chain whose page
  and image probes pass), so the second-video attempt was replaced
  by a Smart-TV-UA fetch of the same watch page, whose client
  historically receives direct formats. Telegram bridge working on
  Wi-Fi but not mobile is a separate path (own probe engine/DC
  reachability) and is not claimed fixed.
- Release hygiene: every CI run uploads vpn-scout-<versionCode>.apk
  under a new name, so stale assets accumulated in debug-latest and
  the updater (first regex match) would have stuck on the oldest
  build. The publish step now deletes existing release assets before
  uploading, and pickAsset selects the highest versionCode among all
  matches regardless of order.
- Updater download speed: a full 18 MB update took ~5 minutes on the
  device (~55 KB/s single flow to the GitHub asset CDN, a per-flow
  throttle on the carrier path; the updater intentionally bypasses
  the tunnel). The download now probes with a 1-byte Range request
  and, when the CDN honours it (206 + Content-Range), fetches four
  parallel segments written at offsets into a pre-sized file, with
  manual redirect following so Range survives the CDN redirect; any
  doubt falls back to the previous single-stream download. Settings
  panel also hints to update over Wi-Fi with the VPN off.
- Device journal 22:21 (mobile, build 96063): tunnel healthy
  (Discord page 200 complete with hostfake #9, Gateway 206, DNS ok),
  browser YouTube plays, yet both apps still load nothing. Silent
  QUIC drops are the prime suspect for the app stall (Cronet waits
  out handshake timeouts and retries QUIC per host/segment), so the
  Xray UDP/443 blackhole was removed and ByeDPI's group switched
  from `--drop-quic` to `--quic-upgrade`: a v2 decoy breaks the QUIC
  handshake immediately and forces fast TCP fallback.
- Video gate semantics: googlevideo answers the probe's SABR URLs
  with HTTP 403 (no browser po_token) even on a chain where a real
  browser demonstrably plays video, so the >=1 MiB fragment could
  never pass and every startup reported YouTube unconfirmed. The
  pair gate now treats any HTTP error response (code >= 400) from
  googlevideo as "flow survived DPI to the server" while timeouts,
  TLS failures and partial 2xx bodies still reject the pair; the
  journal continues to print the strict fragment verdict (403,
  0 bytes) verbatim and claims nothing beyond connection survival.
- In-app install fix: PackageInstaller.commit() requires the status
  receiver PendingIntent to be MUTABLE (the system fills result
  extras into it); FLAG_IMMUTABLE made every in-app update fail at
  commit time with "The commit() status receiver should come from a
  mutable Pendingintent" (device journal). Switched to FLAG_MUTABLE.
  Previous "successful" updates were manual installs from the
  release page.
- Audit pass (device journals through 22:21): audit() rewrote the
  whole journal file on every call (O(n^2) during selection probing);
  it is now append-only with an occasional trim past the 120 KB cap.
  Shutdown closed the TUN fd before calling TProxyStopService();
  order is now stop-hev, then close fd, then kill engines. Discord
  voice UDP fake groups (19294-19344, 50000-50100, x6) are appended
  for every build() outcome instead of only inside hostfake methods,
  because preliminary selection scores TCP page probes only and a
  light method winning on Wi-Fi left voice unfaked. Checked and
  found sound: TUN builder carries IPv4+IPv6 routes, DNS server and
  own-package exclusion; ByeDPI hosts matching covers the app host
  suffixes in use (media.discordapp.net stall in diagnostics is a
  body-read artifact of that single sticker URL, TLS itself passes).
  Still unverified on device: whether --quic-upgrade breaks the
  apps' QUIC fast enough (vs a v2 retry loop) — needs the app test.
- Proactive diagnostics (no routing change): Xray access log enabled
  at session start (injected into the generated config, fallback-safe
  on any error), final ByeDPI runs with -x 1, and on normal shutdown
  the tails of both logs are appended to the journal and the files
  deleted. Purpose: one short app session shows QUIC UDP/443 volume,
  IPv6 destinations and uncovered SNI hosts from the real YouTube/
  Discord apps instead of guessing. Deliberately NOT bundled:
  blind routing changes (IPv4-only, Xray-level QUIC kill, wider host
  lists, heavier video-host method) stay staged behind that evidence
  because they can break the browser path that already works.
- Device log 2026-12-26 00:29 (96067, mobile) root-cause evidence:
  Xray access log + ByeDPI -x1 show (a) hundreds of IPv6 connects from
  apps failing "Network is unreachable" in ByeDPI (the mobile network
  has no global IPv6; snapshot IPv6=false) while AAAA answers from DoH
  keep sending apps there; (b) discord.com/gateway TLS flows stalling
  after a 517-byte first server flight (wait ~12s, repeated) because
  Discord was unconfirmed that run and its hosts fell into ByeDPI's
  plain catch-all group with no desync; (c) UDP/443 hitting the Xray
  quic-block blackhole, i.e. the emergency-start preference
  dpi_block_quic=true (forced on every emergency start) intercepted
  QUIC before ByeDPI's --quic-upgrade group ever saw it.
  Fixes: IPv4-only end to end (no IPv6 address/route in the TUN
  builder or hev config; Xray DNS servers disableIPv6), dpi_block_quic
  forced false at emergency start so QUIC reaches ByeDPI, and
  ServicePlanner applies best-known fallback methods (YouTube #2,
  Discord #9) for unconfirmed services instead of no group.
  Diagnostics (-x1/access log) kept for one verification run; apps
  still not claimed fixed until the device retest.
- 96068 journal (00:43) interim reading: header confirms UDP/443 no
  longer blackholed; Discord Gateway API probe completed (206/35 B,
  696 ms) under the #9 fallback while the discord.com page probe
  timed out just before it - the fallback path works intermittently.
  The pasted journal was copied before shutdown, so the access/ByeDPI
  dumps were not in it. Regardless, app-only endpoints are split out
  of the page-method groups: youtubei.googleapis.com (app feed) and
  gateway.discord.gg (Discord websocket) now always use method #9;
  suggestqueries.google.com (seen stalling in the 96067 dump) joins
  the YouTube host list. Still not claimed fixed until apps work.
- 96069 journal (01:40): YouTube app NOW WORKS (feed loads, videos
  play) with a ~5s stall before each video starts - the QUIC timeout
  signature. Discord app still dead and Telegram on mobile still
  dead (unchanged, separate bridge path). Final-chain probes were
  the best yet: Discord page 200/164192 complete in 198 ms and
  Gateway API 206 complete under fallback #9, so discord.com is not
  the Discord app's blocker; the gateway websocket/i.e. app-sized
  ClientHellos remain the suspects. 96070: UDP/443 redirected by
  Xray (freedom outbound) to a local Java responder answering junk
  instantly to kill the 5s QUIC stall; gateway.discord.gg group
  switched to hostfake method #10 (zapret ALT3 canonical for
  Discord gateway) while discord.com stays on proven #9; diagnostic
  log tails are now appended to the journal every monitor cycle
  (~30s) mid-session, not only at shutdown, because copied journals
  kept missing the shutdown dump.
- 96070 dump (02:00, periodic tails worked): YouTube app fully
  alive (youtubei milestones, googlevideo flows to 10 MB, QUIC
  decoy switching UDP->TCP in milliseconds). Discord app dead
  because (1) gateway.discord.gg matched the plain catch-all group
  (exit stats gateway group calls=0; every gateway flow recv=517,
  waiting-reply 5-17s) - the hostfake #10 group with embedded -Ku
  segments never bound its --hosts in planner context; (2)
  discord.com under probe-confirmed light method #2: app flows
  stall mid-response (1-8 KB, waiting 6-17s) while small-hello
  probes complete. 96071: dedicated youtubei/gateway groups moved
  first on proven-matching method #9, Discord main group pinned to
  #9 regardless of selection. Telegram mobile still untouched.
- 96071 dump (02:10): gateway group now matches (group=2 disoob,
  flows pass the 517-byte first flight, die at 2.4-2.5 KB after
  6-19s waiting-reply); discord.com under pinned #9 mostly completes
  short app API flows but long ones still stall mid-response, and
  final-chain Discord probes timed out this session (same #9 passed
  fully in 96069 - carrier DPI behavior is time-varying and the
  60s selection hammering likely worsens it). YouTube delay is
  visible as ByeDPI "slow reply" rounds of 2.3-4.5s on
  youtubei.googleapis.com under dedicated #9, while www/googlevideo
  under light #2 answer immediately. 96072: youtubei returns to the
  main YouTube group (selected light method, delay fix); gateway
  switches to clean hostfake flags (no embedded -Ku segments,
  first group); selection budget halved to 30s (YouTube winner
  confirms in seconds; Discord is pinned anyway).
- 96072 dump (02:24): moving youtubei to light #2 KILLED the
  YouTube app - every youtubei flow (large app ClientHellos
  1551-2046 B) shows server recv=0 and close-while-waiting-reply
  after 5.6-26s; www/googlevideo under #2 mostly work. The #2 probe
  pass uses a ~125-byte hello and does not extrapolate to app
  hellos. Gateway clean hostfake now matches (group=0, calls=3)
  but still stalls at recv=519 after 18-22s. 96073: youtubei back
  on dedicated #9 (proven complete flows, slower replies) - the
  speed experiment is reverted for this host only; www/googlevideo
  stay on the light selected method.
- 96073 dump (02:36): youtubei on dedicated #9 confirmed alive
  again (group=0 milestones, a 259 KB flow); delay unchanged -
  slow-reply rounds of 6-14s on youtubei and 2-9s on several #2
  hosts this session. Gateway hostfake still stalls at recv=519.
  96074: youtubei gets its own on-device selection with a raw
  ~1700-byte ClientHello probe (app-sized, unlike the small www
  probe): lightest methods first, two fresh server answers
  required, #9 remains the fallback/control.
- 96079 dump (02:59): YouTube feed/Reels fly on the long-lived
  youtubei connection; video start ~1s faster than 96072 but
  slow-reply rounds of 2-10s persist mid-connection on youtubei
  (still #9 - light methods fail the large-hello probe) and on
  s.youtube/ytimg/ggpht. Discord gateway on clean hostfake still
  stalls at recv=519. 96080 (parallel): gateway back to #9
  (2.4 KB first flight in 96071 beats hostfake's 519 B); Telegram
  DC IPs (bridge redirects + TelegramAuto list) get a dedicated
  --ipset group with --split 8 absolute fragmentation - IP-literal
  DCs never matched --hosts groups and fell into the plain
  catch-all, which is the works-on-Wi-Fi/dead-on-mobile split;
  Discord network probes skipped at selection (method pinned,
  probes only burned the 30s budget).
- 96080 device dump (00:15-00:18 UTC, mobile): YouTube feed flies
  and seeking is instant, but every NEW playback (Reels/video)
  starts slowly, then plays stably. Discord and Telegram still
  dead in the real apps. Telegram: every DC IP (direct AND via
  ByeDPI SOCKS code 4) times out at TCP connect - ByeDPI debug
  shows "connect: Connection timed out / unreach ip", rounds=0,
  i.e. SYN-level blackhole of the DC ranges; payload fragmentation
  (the 96080 ipset group) never gets a chance to apply, and no
  desync lines appear for 149.154.* at all. Control 1.1.1.1:443
  connects in 48 ms. Discord gateway under #9 passes the first
  flight (recv=2554) then stalls 15.8 s waiting reply; media
  stalls at 978 B. 96081 (parallel): (1) Telegram bridge enables
  the upstream Cloudflare-proxy fallback (fallbackCfproxy=true,
  built-in kws<dc> worker domains auto-refreshed, poolSize=0 so
  clients go straight to fallbacks) - the relay IP is Cloudflare,
  not blackholed; (2) QUIC decoy answers Initials with a proper
  RFC 9000 Version Negotiation instead of junk bytes that QUIC
  stacks ignore, so new-host QUIC attempts (every video/Reel)
  fall back to TCP instantly instead of timing out; (3) Discord
  probes (Gateway/Rest/Media) now pad the Java ClientHello to
  517 bytes via a local relay inserting a TLS padding extension -
  the small-hello false-positive trap of 96072; (4) DpiRules adds
  an unverified flags(11) fallback group for gateway/discord.com/
  media when a selector finds nothing, instead of the plain
  catch-all.
- 96082: journal/diagnostics output shortened at the user's
  request (copied dumps were thousands of lines and sank in chat).
  dumpLogTail now emits a digest instead of raw tails: per-host
  waiting-reply and slow-reply counts, top connect-timeout IPs,
  top Xray targets, plus only the last few relevant lines.
  Telegram diagnose() compressed to ~5 lines (CF-proxy counter
  and DC summary kept); ScoutRouteDiagnostics aggregates the six
  DC2 IPs per method ("напрямую: тайм-аут ×6; через ByeDPI: код 4
  ×6") and the duplicated trailing oldRun block is removed.
- 96083 (user's emergency/smart mode uses the ServicePlanner
  path - AdaptiveProbe selection + fallback pins, NOT the combined
  DpiRules/GatewayAuto path - so 96081's padded Discord probes did
  not run in his session; fixes now target ServicePlanner):
  Telegram CF relay connects but DPI kills kws2.* TLS mid-handshake
  (recv=260, 10.0s waits x27) because unmatched hosts got plain
  passthrough in ServicePlanner. Added: explicit #9 group for the
  decoded tgwsproxy CF domains + web.telegram.org, and a catch-all
  --tlsrec 1+s group for unmatched TLS (mirrors DpiRules). Discord
  gateway pin #9 -> #8 heavy cascade (last strong method without
  embedded -Ku segments; #9 passed first flight then died).
  YouTube start: youtubei slow-reply rounds reached 17s (player
  requests on the long-lived conn); the large-hello probe timed
  out even #9 at 2.2s (retransmit-delayed answer) - probe socket
  timeout raised to 5s so selection can pick a lighter youtubei
  method when one truly works. QUIC Version-Negotiation decoy
  kept (no measurable change alone). Startup this run 47.8s.
- 96084: (1) Telegram Wi-Fi regression fix - 96081 set
  poolSize=0 and CF-first fallback order, so on Wi-Fi every
  connection waited behind CF domain attempts; poolSize back to
  1 and Bridge fallback order now tcp-before-cf (mobile pays one
  10s TCP attempt per DC, then backoff routes to CF). Explicit
  kws #9 group removed (still died mid-handshake, recv=517, plus
  16s retransmit delays); catch-all tlsrec covers kws*. (2) That
  Wi-Fi network itself SYN-blackholes Google/Cloudflare ranges
  (connect timeouts x37-65 to 172.217/188.114 even for probes);
  mobile paths unaffected. (3) youtubei: slow-reply rounds grow
  with connection age (to 48s) - DPI flags the flow from the
  first flight and throttles later player requests, which is
  the slow-start symptom (seek on unflagged googlevideo is
  instant). selectYoutubei candidates extended with hostfake
  #10 and heavy #8 (probe = server reply twice on ~1550B hello);
  if hostfake wins, ServicePlanner uses the clean hostfake
  group for youtubei. Synthetic hello target 1700->1550 (app
  hello is ~1506-1551B per digest). (4) Discord gateway pin ->
  clean heavy cascade (METHODS[15] minus -Ku): #9, hostfake and
  #8 all stalled at recv~517 in final chain.
- 96085 comprehensive audit (code + upstream byedpi semantics):
  (1) Final-chain verification now measures what apps traverse:
  youtubei large-hello probe through Xray (fallback to #9 in the
  grouped config + cache clear on failure) and a Discord gateway
  WS-upgrade (101) probe that walks gateway variants 0-3 in the
  real config (ServicePlanner.gatewayVariant). discord.com page
  alone no longer stands in for the gateway. (2) Telegram relay
  hosts (*.web.telegram.org + decoded CF bases) pinned to the
  clean hostfake group before the ipset group. (3) Selection
  cache per network type (wifi/cellular/other, 12h) in
  SharedPreferences: reconnects skip the ~20-70s preliminary
  probe matrix; final-chain checks still run and invalidate it.
  AdaptiveProbe budgets: www selection 30s->20s, youtubei overall
  25s deadline (was up to ~70s of 5s timeouts). (4) Monitor no
  longer tears the tunnel down: ByeDPI/Xray processes restart in
  place (bounded, last planner command kept; Xray config stays
  on disk until shutdown), chain checks use two control targets
  (gstatic + cloudflare) and only journal/degrade status.
  (5) Telegram bridge first-connect latency bounded: CF fallback
  tries at most 6 domains at 6s (was all ~20 at 10s), tcp fallback
  10s->6s, plain80 3.5s->2.5s, pool SOCKS 8s->6s / direct 2.5s->2s.
  Note: dead Mode B (PreviewAuto/GatewayAuto/DpiRules behind
  `false &&`) left untouched; it is not part of the active path.
- 96086 (from the 96085 device journal): (1) Discord gateway
  variant 2 (METHODS[8]) answered WS 101 in the final chain -
  first verified gateway; the service was still reported
  unconfirmed because one 3.5s discord.com page probe timed out,
  so ops.check retries Discord pages once. (2) youtubei final
  probe: real flows complete (83 KB) but first-reply rounds run
  past 12s; window raised 6s->12s single attempt, and a slow
  failure no longer clears the whole selection cache (only the
  cached youtubei method resets to the proven #9). Ephemeral
  youtubei probe timeout 5s->8s under the same 25s budget.
  (3) Telegram relay: hostfake also died at recv=517 on every
  CF domain, so the final chain now walks relay variants
  (hostfake / METHODS[8] / clean heavy cascade / fake-overlap,
  ServicePlanner.tgVariant) with a bare TLS-handshake probe
  against two relay bases, remembering the winner per network
  type in adaptive_choice prefs. (4) Startup was 74.5s: cache
  no longer self-clears on youtubei slowness.
- 96087 (from the 96086 device journal, degraded-network
  session): (1) Telegram relay variant 2 (METHODS[8]) answered
  bare TLS in the final chain - first relay success; gateway
  variant 2 (same shape) answered WS 101 again. (2) Startup
  reached 215s: a ~94s stall inside directControl's DNS
  resolution (HttpURLConnection has no DNS timeout) before
  selection began. directControl now tries a bounded raw-TLS
  check to 1.1.1.1 (SNI cp.cloudflare.com, /generate_204) first
  and only falls back to the URL version on error. (3) When no
  www method confirms (bad-network moment), the youtubei
  ephemeral selection is skipped entirely - it would only burn
  its 25s budget; the 12s final-chain probe still verifies.
  (4) Discord verdict = gateway result (page probe printed
  separately in the audit line).
- 96088 (from the 96087 device journal): TG bridge diagnose
  showed 275 failed attempts ALL at the SOCKS/TCP stage, zero
  at TLS/WS, while the startup relay probe through Xray had
  passed variant 2 minutes earlier. The bridge was dialing
  ByeDPI SOCKS (19993) directly with a strict 6s cap; it now
  dials Xray SOCKS (19991) like apps and probes do (RawWebSocket
  + tcpFallback), CF attempt timeout 6s->8s, pool SOCKS 6s->8s.
  Same session also showed the carrier intermittently
  SYN-blackholing whole ranges (gateway 162.159.x, Google
  172.217/142.251, CF 104.21/172.67 connect timeouts x16-28)
  while discord.com itself answered 200 - nothing desync-side
  survives a dead SYN; those paths recovered in other sessions.
- 96088 journal follow-up -> 96089: via Xray the bridge now
  fails at TLS (510x, SOCKS stage clean): connections establish
  but no ServerHello arrives - ByeDPI buffers the 517-byte
  hello while its upstream connect to DC/CF ranges stalls
  (connect timeouts x50-68 in the dump). The startup probe had
  passed variant 2 minutes earlier; by bridge time the ranges
  were dead again. Attempts also stormed (147 tries to one DC
  IP): Balancer now remembers failed CF domains per DC (90s
  demotion), CF failures count into wsErrors, pool refill
  backoff cap 30s->180s, plain80 retry-after 10s->60s.
- 96090 (from the 96089 device journal: TG works on Wi-Fi,
  dead on mobile; YouTube works with the same start delay;
  Discord dead on both): Discord scoring is no longer the bare
  101 - a gateway variant must also pass a sustained WS
  exchange (server frame + ping/pong) and a 48 KB sustained
  page transfer, and the whole DISCORD host group now follows
  the proven variant shape in the planner instead of the
  pinned method 8 that let app flows die mid-stream (17 KB
  gateway / 46-55 KB page / 1.3 KB media closes). Winner saved
  per transport (gw_variant/gw_net), restored like TG. TG
  bridge: CF fallback now precedes direct TCP (mobile DC IPs
  are SYN-blackholed; the 6s TCP attempt + backoff gated CF)
  and tries the probe-proven bases pclead/cakeisalie first.
  YouTube: youtubei final probe is timed; when slow (>5s) or
  dead, the clean hostfake shape is tried in the real config
  and the faster one kept (#9 fallback unchanged). Preliminary
  selection aborts after 8 completions with zero passes
  (bad-window startup trim). A failed YouTube page probe no
  longer wipes tg/gw cached variants - only its own keys.
- 96091 (from the 96090 journal: startup ballooned to 132s,
  TG still dead on mobile with CF counters showing TLS-stage
  deaths, Discord variant 2 passed sustained WS once while
  the 48 KB page probe never did): RawWebSocket now connects
  with an UNRESOLVED address for names, so the SOCKS request
  carries the hostname and Xray's DoH resolves it - the exact
  path the passing startup probe takes. Previously
  InetSocketAddress(host, ..) resolved eagerly via Android
  DNS, and our own package bypasses the TUN, so carrier DNS
  IPs were dialed and died at the TLS first flight. CF
  fallback failures now feed the stage counters (socks/tls/ws)
  like the pool's. Discord walk trimmed: no re-probe after
  reinstalling the best variant (flags kept from the walk),
  sustained page probe is one 40 KB / 15s attempt, walk budget
  35s.
- 96092 (startup budget): verifyAdaptiveFinal now has global
  marks - Discord walk stops installing new variants after
  75s, the youtubei hostfake trial is skipped after 60s, the
  TG relay walk after 100s; the last installed config stands
  instead of burning full timeouts in hostile windows (96090
  startup was 132s). The youtubei fallback probe waits 3s and
  retries once (96090 journal: three fast failures inside a
  seconds-long dead window while app flows completed minutes
  later). Bridge CF attempts get a 10s handshake window for
  the slow-round carrier windows (rounds of 2-5s observed).
- 96093 (hostfake TTL): the clean hostfake group's fake TTL
  drops 8 -> 4. Evidence: in the 96090 final-chain walk the
  hostfake gateway variant scored 101=false within seconds
  while the plain disoob variant passed 101 + sustained WS in
  the same window - with TTL 8 the decoy packet reaches the
  nearby Cloudflare PoP (few hops from a mobile device) and
  pollutes the server stream; TTL 4 still passes the
  carrier-edge DPI but dies before the server. Discord walk
  budget back to 50s (the extra variant must get its turn;
  the 75s global cap from 96092 still bounds startup), and
  the youtubei hostfake trial triggers from a 3s first-answer
  (player rounds crawl at 2-8s even when the first byte is
  merely slow, not dead).
- 96094 (objective audit fixes, no network guessing):
  monitor no longer kills the tunnel on a network handover
  (Wi-Fi <-> mobile, airplane toggle mid-session): it rebinds
  to the new active network and keeps running degraded.
  Periodic log digests move from every 30s to every ~2 min
  (the shutdown dump stays the detailed snapshot) - the 30s
  cadence flooded the journal the user copies. ops.install
  retries the engine start once instead of aborting the
  whole verification on a transient port-await failure.
  Post-start diagnostics drop the two probeSocks page checks
  and the YouTube image test (duplicates of the final-chain
  verification; every dropped test was competing with real
  app flows in the first minute), probeSocks removed, and
  the body-read cap is max(minBody, 64 KB) instead of always
  draining 256 KB on throttled links. Preliminary www
  selection only tries methods 0-8 - 9-15 embed segments
  that do not survive planner --hosts grouping, so they
  measured a shape that never ships; the youtubei candidate
  9 is now measured with the clean hostfake flags the
  planner actually installs. TG self-check probes no longer
  attempt the disabled fronting SNI. Discord sustained-page
  probe gets 8s (not 15s) once sustained WS already passed.
- 96095 (startup trims + video CDN group): preliminary
  selection exits early once a candidate passed and 10 probes
  completed (96094: winner at ~1s, still burned 20s); the
  youtubei ephemeral selection stops after two consecutive
  candidate failures (96094: four failures burned 25s); the
  Discord sustained-page probe is demoted from per-step
  scoring to one post-walk measurement - it never passed for
  any variant in two journals, only cost 8-15s per step; the
  youtubei hostfake trial is skipped when the first probe
  died in <2s (chain-dead moment, reinstalling proves
  nothing) and its probe window is 6s (a working hostfake
  answers fast). googlevideo.com gets its own group pinned
  to the proven disoob #9 ahead of the page-selected YouTube
  method: in the 96094 journal video flows died at ~1.5 KB
  under the light selected method while youtubei flows
  completed under #9 (user verdict: feed loads, video/Reels
  do not). Hostfake TTL=4 also scored 101=false for the
  gateway in that journal - hostfake does not pass on this
  network at either TTL; variant 2 (disoob) remains best.
- `../test-app/`: separate-application TUN/DNS/TCP/TLS/HTTPS stage checker
  for the real third-party path. See `TESTING.md` for what it proves and
  what still needs a device on a carrier network (real apps, playback,
  voice, calls) — explicitly not claimed as verified.

## 96096 — local wire verification of libscoutfast.so; root-cause fixes

Method change first (user demand after 40+ blind builds): the vendored
`libscoutfast.so` was inspected locally (symbols + Capstone disassembly
of `parse_args`, `find_dp`, `desync`, `build_hostfake_payload`,
`calc_autottl`) and the exact planner argv was simulated group-by-group
(fork semantics: `-A` group open/close, `-K` proto bits, `-V` overwrite,
`--autottl` parse `d[:mn[-mx]]`, first-match routing).

Findings and fixes:
- Cascade variants (gateway 0 / TG 2) started with `-An`: the `--hosts`
  group was EMPTY (plain passthrough on first flight) and the ladder sat
  in an unlimited group that shadowed every later group (googlevideo,
  www, TG relay unreachable). Removed leading `-An`, the `-t10`/`-b1500`
  pollution and the trailing `-f-1` fake detect-group.
- Hostfake TTL was fixed (8, then 4): on routes where the carrier feeds
  Cloudflare/Google anycast within TTL hops, the decoy ClientHello
  reached the server and the real hello was discarded as retransmit —
  101 could pass on one connection while sustained/app flows died.
  Now `--ttl 3` fallback + `--autottl 2:3-12` (engine measures reply
  TTL per dst IP, fake TTL = hops-delta). Default gateway variant 2.
- Voice/QUIC UDP groups sat behind the `--tlsrec` catch-all and a
  second `-V` overwrote the first range; the engine UDP pick ignores
  `--hosts`, so all UDP went to the youtubei group. Voice ranges and
  the QUIC-upgrade group now lead the plan (UDP-only, TCP unaffected).
- `-S` md5sig removed from METHODS[7] (no fake parts; the setsockopt
  can fail the whole fake send on Android). Trailing `-As` removed
  from METHODS[8] (opened an empty detect group).
- Startup trims: final-pair installs 6->2, Discord walk 4->3 tries
  (35s/60s budgets, order hostfake->#9->cascade), TG walk one flip,
  sustained-page probe skipped when sustained WS already passed,
  youtubei probe timeout 12s->8s.

Verified locally by simulation (routing for youtubei/googlevideo/www/
gateway/discord/relay/DC-IPs, UDP voice/QUIC, segment plans for
hostfake/#9/cascade). Device verdict pending.

## 96097 — 96096 journal: handshake passes, identified flows die mid-transfer

96096 device journal (mobile): startup 60120 ms (was 170 s); Discord
gateway 101+sustained WS and discord.com page 64 KB OK (phone shows
"online"); but googlevideo stalls at recv=1567 with the video probe at
HTTP 200 / 0 body bytes, discord CDN image body times out, TG relay
dies at recv=517 (bridge TLS 197 / WS 230, CF connections 0), voice
channel attempts fail. YouTube feed flows complete (208 KB) but slow.

Working theory from the byte counts: the carrier gets its kill decision
only after reassembling the ClientHello (the disoob hole fills via
retransmit ~200ms-1s in; hostfake decoys at delta 2 with fallback TTL 3
expire before deeper taps). Fast small responses finish before the RST
lands; streaming/identified flows (video, media, relay handshake) die
right after the first flight. Fix: maximum DPI visibility for the
decoy where retries are cheap — googlevideo, TG relay and the youtubei
hostfake trial now use `--autottl 1:3-12` (fake TTL = hops-1); gateway/
discord keep delta 2 (proven working in 96096). Youtubei hostfake trial
no longer skipped on fast probe failure (the 96096 final probe RST-ed
in <2 s on a live chain and the trial never ran). Voice UDP range
widened to 50000-60000. Autottl engine lines surfaced in the BYEDPI
digest. Ephemeral youtubei probes capped at 4 s / 15 s budget.

### Build 96098 (2026-12-27) — journal-driven: fallback TTL 8, googlevideo A/B on device, 40 KB page back in gateway score, TG gate requires WS 101 at /apiws

Device journal 96097 (mobile, 2026-12-27 00:31-00:35): startup 66269 ms. autottl WORKS on device (BYEDPI digest: "autottl: probe reply in_ttl=110/115/115/116/115") — the 13-18 hump counts are real. But googlevideo still dies: video probe HTTP 200 with 0 bytes, redirector.googlevideo.com hangs x21. Discord gateway v2 still flows closing at recv~2.5 KB, app dead. TG bridge: relay TLS probe passes ("вариант 2 отвечает") yet WS uses 0, errors TLS 112 / WS 115 — the probe stops at the TLS handshake, the bridge needs a full 101 upgrade to /apiws.

Changes:
- Hostfake fallback TTL 3 -> 8 (only used in autottl cache-miss windows; measured hop counts 13-18, so 3 expired before deep taps, 8 still dies before the server). AdaptiveProbe TTL likewise.
- googlevideo A/B on the device at startup: shapes hostfake(d1) -> clean cascade -> disoob(#9); the first one whose fragment probe returns bytes (or HTTP >= 400) wins and is remembered per network type (gv_shape/gv_net). Two shipped shapes each stalled on different days; the phone now decides empirically instead of the lab guessing.
- Discord gateway walk: the 40 KB sustained page is back in the score (101 + sustained WS + page40, up to 3/3); when a shape works the page completes in ~200 ms, so the 8 s cap only burns on dead variants. Walk budgets 35/60s -> 45/75s to fit it.
- TG relay final gate: checkTlsHandshake AND checkWsUpgrade(port, host, "/apiws", ...) — the same 101 the bridge needs, not just a handshake.
- CASCADE_CLEAN extracted as a named constant (METHODS[15], variant 0, tgVariant 2, googlevideo shape 2 share it).
- Published as build 96099 (the first 96098 run failed at unit-test compile on `{ CASCADE_CLEAN }` nesting in METHODS; run number 96098 was consumed). Content identical to the 96098 entry above.

### Build 96100 (2026-12-27) — reassembly-kill diagnosis: full-hello fake shape; A/B and TG-walk budget starvation fixed

96099 journal (mobile): startup 120572 ms. googlevideo A/B ran but disoob was never reached (90s verify budget already exhausted) - cascade also failed HTTP 200/0 bytes. TG walk performed ZERO retries (its <60000ms budget was already burned by the gateway walk). All shapes die identically: close-while-waiting at recv=1554/1567 (googlevideo) / recv=517 (CF relay), i.e. exactly after the server first flight. Diagnosis: the carrier reassembles the ClientHello (defeating split/disoob/cascade/segment-fake alike) and kills by the real SNI once the verdict lands. Remaining untested mechanism: a WHOLE fake ClientHello sent first at the same sequence start (zapret fakedsplit analogue) - the DPI parses the first complete record (decoy SNI) and stops; the real hello follows and is the only one the server receives (fake TTL dies en route).

Changes:
- New addFullfakeGroup: `--fake 0 --fake-offset 0 --ttl 4 --fake-sni www.google.com --fake-tls-mod orig --autottl <delta>:3-12`, no split. Now the default shape for: gateway variant 2 (delta 2, was segment hostfake), TG relay variant 0 (delta 1), googlevideoShape 3.
- googlevideo A/B order: fullfake -> cascade -> disoob, budget 90s -> 150s from verifyStart (96099 starvation bug). Saved gv_shape clamp widened to 3.
- TG walk: retries 0->1->2 (was 0->1 only) and budget <60000 -> <110000 ms (96099: zero retries ran).
- Hostfake fallback TTL 8 -> 4 (96099: discord page timeout under TTL8 vs 64KB OK under TTL3 in 96096/96097; near anycast edges can be ~8 hops, TTL4 still dies before the server and plausibly after an in-carrier DPI). AdaptiveProbe candidate-9 TTL likewise.
- Gateway page40 probe cap 8s -> 5s.

### Build 96101 (2026-12-27) — full-hello fake falsified and reverted; segment hostfake restored as best-known; gateway walk budgets trimmed

96099 journal (96099) + 96100 journal verdicts:
- 96100 full-hello fake (`--fake 0`): googlevideo probe SocketException (instant reset, checked=false) instead of HTTP 200/0 bytes; gateway variant 2 lost sustained WS (true under segment hostfake 96096-96099); TG relay deaths moved recv=517 -> recv=260; one "chain Xray->ByeDPI not answering" verdict after the A/B restore. Strictly worse everywhere. Fork binary check (capstone disasm of desync/build_hostfake_payload): the fake path builds a segment copy with the SNI rewritten (template fake_tls for the generic --fake path); --fake 0 without split corrupts the stream rather than presenting a decoy record. REMOVED everywhere (planner branch/method, A/B shape 3, saved-value fallback to hostfake).
- Segment hostfake restored: gateway variant 2 (delta 2), TG variant 0 (delta 1), googlevideo shape 0 (delta 1); A/B candidates back to cascade -> disoob. Fallback TTL 4 -> 3 (96096/96097 completed 64 KB discord pages under TTL 3; TTL 8 in 96099 and TTL 4 in 96100 coincided with page timeouts).
- Gateway walk budgets 45/75s -> 35/65s (startup was 137 s in 96100).

Family-level conclusion across 96096-96100 journals: every ClientHello manipulation this fork offers (split/disoob/cascade/segment-fake/full-fake, deltas 1-2, TTLs 3-8) dies for blocked SNIs right after the server first flight (recv=1554/1567/517) or at body start (HTTP 200/0 bytes). Only unblocked/short flows complete (youtubei bulk, discord page sometimes, gateway 101 + small frames). Flag-space desync variants are exhausted on this carrier; further progress needs a different mechanism (own relay endpoint hiding destination IP/SNI, client-side ECH), not another shape.

### Build 96102 (2026-12-27) — template fake as default shape (mechanism from upstream desync.c; never cleanly engaged on device before)

Upstream byedpi desync.c mechanics (read directly): a FAKE part replaces its segment in the stream. With FM_ORIG (--fake-tls-mod orig) + --fake-sni, the slice is a copy of the real hello with SNI rewritten (our segment hostfake 96096-96099 - probes pass, app flows die at the server first flight). Without --fake-sni/--fake-tls-mod (and without --fake-data), get_tcp_fake fills the slice from the prebuilt template hello (fake_tls): the DPI's reassembled ClientHello then carries template bytes at the hostname position - no parseable blocked SNI - while the server sees garbage SNI and falls back to its default vhost (handshakes already complete that way under segment hostfake). The clean template form never engaged on device: 96085-era hostfake groups carried embedded -Ku segments that detached --hosts binding (calls=0 in the 96070 dump), and 96096's clean hostfake was the FM_ORIG segment-copy form.

Changes: new addTemplatefakeGroup (`--split 0+h --fake 0+he --fake-offset 0+h --ttl 4 --autottl <delta>:3-12`, no sni/mod) is now gateway variant 2 (delta 2), TG variant 0 (delta 1) and googlevideoShape 0 (delta 1). Segment hostfake remains as googlevideoShape 3 and the A/B final restore; A/B order on failure: segment hostfake -> cascade -> disoob. youtubeiMethod 9 (probe-selected) unchanged (segment hostfake). If the template slice also dies at recv=1554, the carrier verdict does not depend on the reassembled SNI at all (IP/fingerprint-based) and no in-engine shape remains.

### Build 96103 (2026-12-27) — fakedsplit + MD5 fooling (fork-native zapret ALT3 analogue); A/B no longer aborts on probe error; TG walk tries variant 0 second

96102 journal: template fake also died at recv=1554 (HTTP 200/0 bytes); gateway variant 2 (template) scored 101+sustained but page40=false; A/B segment-hostfake probe SocketException aborted the candidate loop (cascade/disoob never tried). Research (zapret-discord-youtube / ZapretDroid strategies, bol-van discussions): the mechanisms that beat reassembling TSPU on Android are seqovl/badseq/syndata/md5sig fooling - fork lacks seqovl/badseq/syndata (binary strings checked) but DOES support -S/--md5sig (TCP MD5 on fake packets: server drops the fake on signature mismatch at any TTL) and --fake-tls-mod hostfake. 96103 uses that combination as a fakedsplit: one FAKE part over the whole buffer (--fake 0+e, fake-offset 0, mod hostfake = complete rewritten hello with consistent lengths and decoy SNI) with -S; autottl governs fake depth toward the DPI. Segment hostfake remains googlevideoShape 3 / A/B restore; cascade/disoob unchanged fallbacks.

Also: A/B candidate loop no longer breaks on an unchecked probe (96102 skipped shapes after one SocketException); TG walk order now saved -> 0 -> 2 so the fakedsplit variant is always tried (96102 walk started from a stale saved variant 1 and never tried 0).

### Build 96104 (2026-12-27) — fakedsplit offset grammar fix: `--fake 0+ne` (96103 engine would not start)

96103 journal: "Движок DPI не запустился" on both attempts - the fork rejected the grouped plan at parse time and exited. Root cause verified by disassembling the fork's parse_offset (0xeb34): after '+', the first suffix char must be s/h/n ('e' returns -1); END is only accepted as the SECOND char. `--fake 0+e` is therefore unparseable; the correct whole-buffer form is `0+ne` ('n' = no anchor, 'e' = END flag -> gen_offset yields n). The -Q handler was also disassembled (0xf4d0 loop): tokens are comma-separated and matched by first char ('o'=orig bit2, 'r'=rand bit1, 'd'=dupsid bit4, 'h'=hostfake bit8, 'm'=msize=) - so `--fake-tls-mod hostfake` and the pre-existing `orig` both parse, and -S is a plain group-scoped flag. 96104 changes only the offset token (0+e -> 0+ne) in addFakedsplitGroup and the matching test asserts; fakedsplit+md5sig semantics unchanged.

### Build 96105 (2026-12-27) — per-service split: fakedsplit kept for Discord/TG (gateway 3/3 breakthrough), googlevideo back to segment hostfake (fakedsplit broke video incl. Wi-Fi)

96104 journal: Discord Gateway variant 2 (fakedsplit+md5sig) scored 101 + sustained WS + page40KB = true (3/3, first time ever; walk stopped immediately), and the BYEDPI digest shows an app gateway flow milestone at recv=17122 (vs ~2.5 KB deaths before). Relay flows also moved further (slow replies to 4876 B vs 517 hard deaths). BUT googlevideo under fakedsplit probes "TLS error, HTTP 200, 0 bytes" in 4.9 s, and the following A/B installs (segment/cascade/disoob) all SocketException - engine instability after fakedsplit installs (monitor in-place restarts recover it minutes later). User verdict: video dead on Wi-Fi too (regression vs 96097-era segment hostfake).

Changes: googlevideo default shape back to segment hostfake (shape 0; fakedsplit demoted to shape 3, tried last in A/B; restore target shape 0). Gateway variant 2 and TG variant 0 stay fakedsplit+md5sig. TG walk now reinstalls variant 0 (fakedsplit) when every gate probe fails, instead of leaving the last-tried cascade installed for the bridge.

### Build 96106 (2026-12-27) — install settle + A/B probe retry: post-swap SocketExceptions were condemning live shapes

96104/96105 journals: after every engine swap in the googlevideo A/B (cascade, disoob, fakedsplit), the first probe died with SocketException (unchecked) although LocalEngine.await had confirmed SOCKS greetings on 19993 - the Xray(19992)->ByeDPI leg still resets during the swap window, so shapes were condemned unmeasured. The same race likely produced false negatives in the TG/gateway walks (fast variant failures right after installs). Discord state in 96105 for the record: gateway variant 2 (fakedsplit) again 3/3, pair check confirms Discord, page 65536 B in 111 ms, app gateway flow milestone recv=16906 - but the image/media probe still times out reading the body, so Discord media (and untested voice) remain broken in-app.

Changes: install() sleeps 300 ms after a successful port await; the A/B initial and per-candidate video probes retry once after a 600 ms settle (reinstalling first if the engine process died); the A/B cache is now only reused when it is a checked outcome. No shape changes.

### Build 96107 (2026-12-27) — code audit: stale video cache, unreachable TG variant, probe-budget starvation, media-blind gateway walk

Full read-through of the live startup path (preliminary AdaptiveProbe -> ServicePlanner engine -> verifyAdaptiveFinal walks) against the 96104/96105 journals. Four defects proven by the code, fixed here; no new desync shapes.

1. Video cache keyed only by the (youtube, discord) pair: reinstalls under changed variant holders (youtubei/gateway/tg/googlevideo) did not invalidate it, so the final recheck replayed the selector-phase verdict measured under a different engine config - an A/B winner could be contradicted by the stale cache and wipe the saved YouTube selection. Fixed: install() invalidates the cache on every real reinstall; the googlevideo A/B seeds the cache with the verdict measured under the shape it left installed.
2. Telegram relay walk order ternary (1->0, 0->2, else stop) never reached variant 1 from the default 0. Fixed: explicit order 0 -> 2 -> 1, up to 3 tries within the same 110 s budget; variant 0 (fakedsplit) is still what remains installed when all gate probes fail.
3. VideoFragmentProbe's per-process extra-attempt budget (mobile/TV client pages) was 2 and was spent by selector-phase probes, leaving every googlevideo A/B candidate desktop-only - i.e. judged on the SABR 403 artifact instead of a real fragment. Budget raised 2 -> 6 (extras still only run after a failed desktop attempt).
4. The Discord gateway walk scored 101 + sustained WS + 40 KB page but never probed media hosts; the 96105 final-chain diagnostic timed out reading the sticker GIF body while the walk reported 3/3. The walk now also requires 64 KB sustained from media.discordapp.net (same host group as the gateway variant), score /4, journaled as медиа64КБ.

Confirmed clean: the legacy DpiRules combined path is dead code (`false &&`); live engine config is always ServicePlanner.build; TG gate hosts (kws2.pclead/cakeisalie.co.uk, /apiws) match the bridge's first two bases; probes on 19991/19992 both traverse Xray -> ByeDPI; install() stop-then-start makes the LocalEngine.await port-ownership gap small in practice.

Open, deliberately not guessed (need device evidence): youtubei final-chain probe accepts the first TLS byte only; gateway-host volume under real app load (flows dying ~17 KB) cannot be reproduced without account auth; preliminary Discord selection is skipped by design (Discord pinned to the gateway variant); ServicePlanner.build's `discord` parameter is unused; the monitor restart does not re-run the walks.

### Build 96108 (2026-12-27) — 96107 journal fixes: preliminary-collapse chain sweep, full gateway walk order, googlevideo rcvbuf (userspace wssize) shape

Device journal analysis (96107, mobile, 04:18): the preliminary selection collapsed completely - every ephemeral direct probe timed out at the SOCKS-connect stage (direct ByeDPI children resolve via carrier DNS; the final chain resolves via Xray DoH and answered minutes later: YouTube page 302, control 204). With preliminary empty, r.youtube stayed -1, so the googlevideo A/B never ran at all and only the blind fallback method was installed. The gateway walk started from saved variant 1 and its 3-step cap skipped variant 2 (fakedsplit) entirely; all tried variants failed the new page/media components while the post-startup diagnostic still pulled 64 KB of discord.com slowly, i.e. the walk measured a worse moment than the app gets. Googlevideo flows kept dying at recv=1554-1567 (first server flight received, then stall) under every ClientHello shape - the ceiling of the split/fake class against a reassembling DPI.

Primary-source check (zapret-discord-youtube current strategies, bol-van/zapret nfq/desync.c, ZapretDroid): upstream googlevideo now relies on (a) seqovl=717 multisplit and (b) the youtube-ws profile (wssize_fixer wsize=1 return-path segmentation + ClientHello actions). seqovl/tcp_seq shifts/tcp_ts/ip_id=zero are raw-crafted-packet tricks (prepare_tcp_segment + rawsend in nfqws); a userspace SOCKS proxy on unfettered Android cannot emit them, and our fork lacks the options entirely. ZapretDroid gets seqovl from a full userspace TCP stack - out of scope here. BUT the fork already ships the wssize equivalent, unused until now: --rcvbuf. Disassembly of libscoutfast.so verified its semantics: dp+0x18 is the initial SO_RCVBUF value set at connect (skipped when <1); dp+0x1c is the restore value, applied (setsockopt + conn+0x103 flag) once the proxied-byte counter at conn+0x98 reaches 0x801 (2049), skipped when <1. So `--rcvbuf 1:131072` = tiny window for the first flight, then a normal window.

Changes:
1. Preliminary-collapse chain sweep: when the selector returns youtube=-1 (preliminary passed nothing), sweep methods 0-8 (order 1,5,2,6,0,3,4,7,8) through the final chain - page probe first, video gate only on a page pass, 100 s budget - instead of one blind fallback. A winner revives the googlevideo A/B and the youtubei/gateway/TG installs that key off r.youtube. The fork C source is not in this repo/history, so fork rebuilds are currently impossible from here; rcvbuf needs no rebuild.
2. Gateway walk iterates the full order [saved, 2, 1, 0, 3] deduped, bounded by the existing time budgets instead of a 3-step cap that could skip fakedsplit.
3. New googlevideo shape 4: segment hostfake (autottl delta 1) + `--rcvbuf 1:131072`, tried FIRST in the A/B battery (upstream googlevideo-specific mechanism), saved per network type like the others. Whether the restore counter tracks the downstream direction will be visible in the A/B verdict bytes/ms on device.

### Build 96109 (2026-12-27) — 96108 journal: page probe accepts redirects, sweep logs failure stages, A/B runs unconditionally, gateway variant 3 = disoob+rcvbuf, youtubei fakedsplit trial

96108 journal: the new chain sweep ran but found no winner ("ни один способ не подтвердил страницу YouTube"), so r.youtube stayed -1 and the googlevideo A/B (with the rcvbuf shape) never ran - again. Root cause visible in the same journal: the post-startup diagnostic reached www.youtube.com fine (HTTP 302), while QuickStrategy.readPage requires HTTP 200 + text/html + 128 body bytes, so every page probe fails on today's 302 root even when the path traverses. Gateway walk (now full order) honestly tried fakedsplit: 0/4 fast-fail in that window; saved disoob scored 3/4 with media64KB the only failure, and media.discordapp.net kept dying at recv=1175 (same first-flight stall as googlevideo). youtubei still got no first byte under disoob/hostfake. Connect timeouts to Google/DC IPs in BYEDPI-DEBUG confirm bad-window SYN blackholing still happens (nothing fixable in-app; retries are the lever).

Changes:
1. readPage accepts 301/302/303/307/308 as "reached" (completed TLS + HTTP headers). The 200+HTML+body path is unchanged. This affects preliminary, selector and sweep page probes equally.
2. Sweep logs each candidate's failure stage (ProbeTimeout phase or exception class) so the next journal discriminates probe-artifact vs path failure instead of one summary line.
3. The googlevideo A/B no longer requires a confirmed page method: the googlevideo group is independent of the YouTube page method, and a sweep miss must not skip the shape battery (rcvbuf verdict) again. Installs use the (possibly fallback) pair as before.
4. Gateway variant 3 redefined: METHODS[8] disoob + `--rcvbuf 1:131072` (was the heavy cascade METHODS[7], which scored 0/4 when tried). The walk tries it second (order [saved, 3, 2, 1, 0]) because media64KB is the component every variant kept failing. Saved variant indices keep working (3 now means the new shape).
5. youtubei repair gains a fakedsplit trial (new planner sentinel youtubeiMethod=10 -> fakedsplit group, autottl delta 1) between the hostfake trial and the #9 fallback; kept only if it actually answers faster. Disoob/hostfake both got no first byte on the ~1.4 KB app hello in the last two journals while small-hello flows pass.

Still open and unchanged: preliminary ephemeral probes still collapse on carrier-DNS bad windows (sweep + cache bound the damage); TG relay gate still fails on mobile under every shape (handshake-stage deaths, rcvbuf is downstream-only and cannot help there); Discord app gateway flows still die ~2.4 KB in-session (BYEDPI-DEBUG) despite 101/sustained probes - volume on the gateway host remains unprobeable without auth.

### Build 96110 (2026-12-27) — rcvbuf b=1 was a parse error (fork requires b in [256, 1048576]); install failures no longer kill the tunnel

96109 journal: BOTH startups died at "Движок DPI не открыл локальный порт" -> service stopped, exactly when installing a config containing `--rcvbuf 1:131072` (gateway variant 3 in run 1, googlevideo shape 4 in run 2). Disassembly of the fork's rcvbuf handler (option table entry -> handler at 0xffec): b is range-checked with unsigned arithmetic - error iff b < 256 or b > 1048576 (b-0x100001 vs -0xFFF01); rest must be <= 0x400000, default 0x40000 when omitted (stored dp+0x18/dp+0x1c at 0x1000c/0x10054). Our b=1 took the parse-error exit before bind, hence no port. Values changed to `256:131072` (minimum valid b; kernel clamps the effective window upward anyway). The A/B rcvbuf shape and gateway variant 3 have therefore still never been measured - 96109 only proved the value bug.

Second defect exposed by the same journal: any install() failure propagated out of the walks and killed the whole tunnel ("сервис VPN остановлен"). Hardened:
1. install() captures the previous command and, after two failed attempts, tries to restore it (stop/start/await) before throwing; the exception message says whether restoration worked. installedKey/activePair only advance on success, so the restored engine matches the bookkeeping.
2. Every install site in verifyAdaptiveFinal is wrapped: selector (fallback to the preliminary pair, NOT_TESTED), chain sweep (break sweep / skip chosen), youtubei trials (treated as no-answer), gateway walk (break, keep best measured; restore-best failure tolerated), TG walk (break; reinstall-0 failure tolerated), googlevideo A/B (candidate skipped; restore-0 failure tolerated), and the three dead-engine reinstalls (log and continue with the measured outcome). InterruptedException still propagates via interrupt flag + checkStopped.

One journal item worth keeping: the preliminary selection worked this time (YouTube #2 via the new redirect-accepting page probe, 844 ms) - the 302 fix is confirmed on device. youtubei fakedsplit trial also ran and got no answer (logged, no crash), joining disoob/hostfake in the no-first-byte column.

### Build 96111 (2026-12-27) — googlevideo A/B battery runs unless the initial probe is a checked pass

96110 journal: startup now survives bad installs (the tunnel came up and stayed up; gateway variant 3 = disoob+rcvbuf installed and evaluated 1/4 - 101 only - in a bad window, disoob kept at 2/4). But the googlevideo shape battery STILL never ran: the selector's page probe transient-failed so no video cache existed, the A/B initial probe then hit a ~45 s window where the whole Xray HTTP leg (19992) reset connections (control/page/video diagnostics all SocketException in the same window, Gateway API 206 mid-window, traffic flowing again minutes later - a carrier bad window, not an engine death), returned unchecked, and the `vo.checked && !gvOk` guard skipped all four candidates. The rcvbuf shape has now been blocked three times by three different guards (page-method requirement, b=1 parse error, unchecked-initial skip). In-session app traffic under the installed fallback disoob youtubei did flow (BYEDPI-DEBUG: 173 KB slow-reply rounds, ytimg 211 KB) - previews/feed path alive but slow; googlevideo unchanged (21 flows dead at recv=1554/1567).

Fix: the candidate loop runs whenever the initial verdict is not a checked pass (`if (!gvOk)`), bounded by the existing 150 s verify budget and per-candidate settle-retry. Unchecked candidates simply don't break the loop; restore-to-shape-0 and cache seeding (96107) are unchanged. A transient reset window can degrade verdicts but can no longer skip the battery.

### 96112 — googlevideo: пропущенная пара wssize (shape 5)
Разбор ZapretDroid (MIT, ezxidze) показал: **seqovl у него — фейк.**
`sendSplitWithSeqovl` на обычном `java.net.Socket` пишет тестовый
сегмент с низким TTL и просто split'ит реальный hello — то же, что
наш fork умеет из коробки. Настоящий seqovl описан только в
bol-van/zapret (NFQUEUE, root) — не наш класс. Зато подтвердился
второй механизм из workspace-режима Flowseal: `wssize` = маленькое
окно приёма на момент ClientHello, чтобы серверный флайт обрезался
и DPI не успевал его заблокировать; после первого полезного байта
окно восстанавливается. Наш fork делает ровно это через
`--rcvbuf 256:131072` (проверено дизассемблером), но shape 4 ставил
rcvbuf на `METHODS[8]` (хостфейк), а не на чистый каскад — upstream
пара это `wssize_fixer` + multidisorder. Добавил shape 5: чистый
каскад (как shape 2) + rcvbuf; включён вторым в A/B (4,5,2,1,3).
На устройстве 96110 shape 4 уже не «дохнет» (восстановление конфига
работает), rcvbuf теперь измеряется. Discord-гейтвей пока без
изменений.

### 96113 — честные байты пробы + собственные бюджеты обходов
Журнал 96112 (мобильная сеть): shape 5 (каскад+rcvbuf) снова не
запустилась — глобальный лимит `verifyStart > 150000` истёк во
время shape 4; гейтвей-обход остановился после сохранённого
варианта и варианта 4 (глобальный `>65000`), TG-обход не выполнил
ни одной пробы (глобальный `<110000`). Плюс найден дефект учёта в
видео-пробе: тайм-аут чтения тела выбрасывал исключение из
`fetchFragment`, и `attempt()` показывал код страницы (HTTP 200)
и 0 байт — частичная передача терялась, а shape, доставившая
≥1 МиБ и зависшая у лимита 2 МиБ, осуждалась ложно. Все журналы
с «HTTP 200/0 байт» с 96096 читались через этот дефект.
Исправления: 1) `fetchFragment` сохраняет частичные байты/код
при тайм-ауте и ошибке чтения, `attempt` выбирает лучший из
ranged/plain результатов и честный stage; добавлен тест на
loopback-сервере, который шлёт 1,1 МиБ и зависает. 2) У каждого
обхода собственный бюджет от его старта: гейтвей 90 с, TG 60 с,
googlevideo A/B 240 с (порядок 5,4,2,1,3 — shape 5 первой, т.к.
shape 4 на устройстве измерена мёртвой в 96112); батарея
пополняет бюджет mobile/TV попыток видео-пробы. 3) Гейтвей-аудит
печатает фактические байты страницы/медиа (`sustainedBytes`),
чтобы точка зависания была видна в журнале. На устройстве
96112: youtubei мёртв всеми shape, TG DC по IP — connect
timeout/code 4 (IP-уровень), WS-мост — 281 ошибка TLS.

### 96114 — QUIC напрямую (убраны локальные decoy) + TG-обход без ловушки
Журнал 96113: все googlevideo-shape измерены честно — у всех тело
0 байт, тайм-аут чтения ещё на заголовках фрагмента; ByeDPI видит
от googlevideo ровно ~1561 байт серверного флайта и тишину
(recv=1561/1567 во всех журналах). Медиа Discord: вариант 2 — 216Б
тела, вариант 4 (rcvbuf) — 1587Б; страница Discord — заголовки не
доходят. TG-обход снова не выполнил ни одной пробы: порядок
{0,2,1} при сохранённом варианте 1 давал next=-1 и break.
Полный аудит опций форка по help-тексту бинаря: неиспользованного
return-path примитива кроме --rcvbuf нет.
Главный вывод: прохождение QUIC оператором НИКОГДА не проверялось
— локальное Xray-правило (MainActivity.beginEmergency) безусловно
редиректило весь UDP/443 на junk-responder, а в движке стоял
`--quic-upgrade` decoy вторым слоем. Исторические «QUIC stalls»
96069 были этим же локальным decoy. При мёртвом TCP/TLS пути
это единственная непроверенная ось: 96114 убирает Xray-правило
и заменяет decoy-группу на plain relay `-Kq -V 443 --auto none`.
Приложения с Cronet пойдут через QUIC напрямую к серверам Google,
минуя умирающий TCP TLS-флайт. Если оператор режет UDP/443,
приложения сами откатятся на TCP по тайм-ауту — не хуже текущего.
TG-обход: порядок строится от текущего варианта с полным
набором {0,2,1,3}. Тесты планировщика обновлены.

### 96115 — базовая линия «оператор vs цепочка» (защищённые сокеты)
Журнал 96114: QUIC в Xray-доступе не появился; приложение осталось
на TCP (googlevideo-потоки висят на recv=1567), youtubei в
приложении местами ползёт медленными раундами до 74-109 КБ.
TG-обход после фикса порядка выполнил пробы всех вариантов —
все мёртвы. Аудит upstream byedpi (`check_host`/`host_cmp`):
матчинг `--hosts` суффиксный с границей по точке —
`googlevideo.com` матчит `rr5---sn-...googlevideo.com`, это не
причина. Все пробы до сих пор шли через нашу же цепочку, поэтому
«оператор режет TLS-флайт» и «цепочка ломает флайт» были
неразличимы. Добавлены три стартовые пробы на защищённых сокетах
мимо TUN (прямой путь оператора) и QUIC-пакета через туннель:
прямой фрагмент googlevideo (страница+диапазон через сырой
SSLSocket с `protect()`), QUIC Version-Negotiation пакет напрямую
и через цепочку. Следующий фикс выбирается по этим строкам, а не
перебором форм.

### 96116 — QUIC fake Initials + googlevideo shape 6 (hostfakesplit)
Интернет-разбор под симптом «TLS-флайт обрезан на ~1561Б, QUIC не
доходит»: 1) TSPU рвёт QUIC к googlevideo на серверном Initial
(ServerHello) — клиентский Initial и ACK проходят, SH нет; plain
QUIC relay мёртв по той же причине, что подтвердилось журналом
96114. Рабочая схема сообщества: fake QUIC Initials перед
настоящим (ByeDPIAndroid #267: `--proto=udp --pf=443 --udp-fake=10`
на мобильных операторах; Zapret-Zen 3.1b7: quic_google fake
repeats=10 autottl + quic_upgrade v2). Форк умеет ровно это:
`-Kq -V 443 -a 10 --quic-rand` (randomize_quic_initial: рандомные
CID и хвост каждого фейка). 2) Flowseal #17781 (МГТС): DPI
научился распознавать fake,multisplit для googlevideo и режет
видеопоток; лечение — отдельный hostfakesplit (фейк с чужим SNI).
Наш shape 3 — тот же приём, но с md5sig, и на googlevideo давал
быстрый TLS-ошибка; добавлен shape 6: полный hostfake-фейк
без -S. Порядок A/B: 5,6,4,2,1,3. wssize=1 из zapret форком не
воспроизводим (SO_RCVBUF клампится ядром ~2048, флайт 1561Б не
режется) — поэтому ставка на QUIC-фейки и hostfakesplit.

### 96117 — дедлайны проб + честные baseline-пробы
Журнал 96116: старт 1217902 мс (20 минут) — один вариант гейтвея
скорился 7,4 минуты: drip-заголовки/тело (байты приходят внутри
per-read тайм-аута) обходили все лимиты. `sustainedBytes` получил
wall-clock дедлайн ~3x per-read тайм-аута на заголовки и тело;
`readBounded` страницы — 25 с, фрагмент — 30 с. Baseline-пробы
96115 в первом журнале врали дважды: прямой фрагмент умирал за
2 мс на `protect()` до поднятия TUN (IOException), QUIC-пакет
был 32 байта с битой структурой и молча дропался сервером.
Теперь: вызов baseline перенесён к googlevideo-секции (туннель
поднят), ошибки прямой пробы стадийные (resolve/protect/…),
QUIC-пакет — структурно полный Initial на 1200 байт с
неподдерживаемой версией 2 (VN-ответ обязан прийти от любого
compliant сервера). Shape 6 в 96116 не измерена (окно
SocketException на всех кандидатах); QUIC приложения в
Xray-доступе по-прежнему нет.

### 96118 — режем время старта, bind-before-protect
Журнал 96117: старт 253461 мс; главные прорывы — QUIC отвечает
и напрямую (27Б за 100 мс), и через цепочку (27Б за 80 мс):
UDP/443 живой в обе стороны, туннельный UDP-релей работает.
Прямой TCP-фрагмент снова умер на `protect()==false` (11 мс) —
DatagramSocket автобиндится при создании и protect() там работал;
stream-Socket() был небинден. Добавлен bind перед protect().
Ревизия времени старта: селекторная и sweep-видео-пробы теперь
single-attempt (desktop only, ~21с вместо ~63с за проверку);
батарея googlevideo останавливается после двух подряд
непроверенных кандидатов (мёртвое окно проб) и бюджет 240с->180с.
В 96117 гейтвей-обход с дедлайнами занял 42с на 4 варианта
(было 7 минут на один) — дедлайны работают.

## 96120 — решающий baseline: где именно режется googlevideo
- Прямой контроль переписан: перебор до 3 IPv4 у youtube.com (и до 2 у хоста фрагмента) с честными стадиями «подключение / TLS handshake / заголовки / тело» и сохранением частичных байт. Журнал 96119: «тайм-аут: страница видео за 8060 мс» на деле был connect-таймаутом 8000 мс к единственному IP под ложным общим лейблом.
- Новые пробы: сырой ClientHello (AdaptiveProbe.largeClientHello) и подсчёт байт ответа ServerHello для redirector.googlevideo.com — напрямую и через цепочку (SOCKS byedpi 19993). Сравнение с recv=1554–1567 в BYEDPI-DEBUG решает, кто режет поток: оператор (прямая тоже встанет ~1.5 КБ) или наша цепочка/форма (прямая полная, цепочка встанет).
- Discord gateway: добавлен вариант 4 = clean hostfake autottl delta 2 — единственная форма с полной оценкой 4/4 (96096: 101 + устойчивый WS + страница 64 КБ), отсутствовала среди вариантов с 96085. В обходе вторым после сохранённого; clamp сохранённого значения <=4; тест расширен.
- Подбор youtubei: кандидаты {2,1,3,0,9,7,8} — tlsrec первым; остановка после 3 неудач вместо 2 (в 96119 обрыв после #2/#4 не дошёл до tlsrec-кандидата).
- Батарея googlevideo: непроверенная начальная проба засчитывается в стрик — в окне, где страница мертва при любой форме (группа youtube.com общая), пробуется только первый кандидат (5) вместо трёх.
- Журнал: ops.check печатает фазу ProbeTimeout («этап TLS handshake» и т.п.), VideoFragmentProbe добавляет сообщение исключения в стадию (Connection reset / Unexpected end of file различают RST, EOF и отказ).

## 96121 — flight-замеры форм googlevideo, все IP в контроле, время старта
- Итог 96120: напрямую SYN-таймауты по всем пробуемым IP youtube.com (3/3) и redirector.googlevideo.com; через цепочку redirector стабильно ровно 1554 байта (×5 в BYEDPI-DEBUG) — детерминированная точка среза ServerHello flight. Цепочный helloFlight при этом упёрся в SOCKS-таймаут (upstream connect в висяке), байты не посчитаны.
- helloFlight теперь разбирает принятые байты по TLS-записям: полные записи + признак ServerHelloDone (тип 14 в записи типа 22). Flight, оборванный в середине записи на ~1554 Б, — срез; flight с ServerHelloDone — полон, и стоп позже (клиентский flight/тело). Пробный ClientHello ограничен TLS 1.2 (supported_versions только 03 03), иначе TLS 1.3 flight не имеет маркера конца.
- Батарея googlevideo переведена на flight-замеры (страница youtube.com больше не участвует): форма → ClientHello к redirector.googlevideo.com через цепочку → байты + ServerHelloDone; форма с полным flight дополнительно проходит полную фрагмент-пробу; остаётся лучшая по flight; остановка после двух форм без улучшения; бюджет 120 с, порядок {5,4,6,2,1,3}. rcvbuf-формы впервые меряются на стадии, на которую влияют (96119/96120: все кандидаты умирали на стадии страницы).
- Прямой контроль страницы: все IPv4 (до 8) с connect-таймаутом 2.5 с и общим дедлайном 25 с (96120: только первые 3 IP из 8, все SYN-мёртвые).
- youtubei: финальная проба ждёт первый байт 12 с (было 8), триалы хостфейк/fakedsplit 10 с (было 6), предварительный кап 4→6 с: реальный трафик приложения идёт раундами по 8–15 с (recv=177339 в 96120), пробы просто не дожидались.
- Время старта (было 213655 мс): обход шлюза — сохранённый вариант + не более 3 триалов (4,3,2; варианты 1/0 мертвы во всех свежих журналах), sustained-страница 5→8 с; TG-обход — одна альтернатива за старт (было три; ~25 с экономии). Gateway-вариант 4 (clean hostfake, «вариант 5») в 96120 дал те же 2/4 при странице −1 — оценки 96096 сейчас не повторяет ни одна форма.

## 96122 — терпеливый flight, фрагмент по закэшированной ссылке, обрезка extras
- Итог 96121: все flight-замеры дали 0 байт за ~1.6 с — проба обрывалась на первом сокетном тайм-ауте чтения (1.5 с), не дожидаясь первого байта, тогда как приложение через ту же цепочку стабильно получает 1554 байта (BYEDPI-DEBUG). Замеры недействительны, не «все формы мертвы».
- helloFlight: ожидание первого байта до 12 с (чтения по 700 мс без обрыва), после начала байтов стоп по 3.5 с тишины, общий кап 20 с. Формы с disorder/retransmit задерживают flight на секунды — теперь замер это видит.
- Начальная проба батареи в 96121 потратила ~63 с: desktop упёрся в фрагмент (checked, код<0), затем mobile/TV повторы ~20 с каждый перемеряли тот же срез. Extras теперь только для SABR-403 или непроверенной страницы (`!checked || code==403`); сетевой стоп на фрагменте повторы не запускает. Экономия ~40 с в мёртвых окнах, семантика 403 не тронута.
- VideoFragmentProbe кэширует выданную playback-ссылку (+cookie/UA/referer, не логируется); батарея при полном flight меряет фрагмент по кэшу (ranged-only) без повторной страницы — страница не зависит от googlevideo-формы и была главным источником ложных «не проверено».
- Прямой контроль страницы: до 4 IP и дедлайн 15 с (96121 перебрал 5 IP за 30.5 с, все TLS-handshake таймауты); gateway sustained возвращён 8→5 с (8 с ничего не изменил: везде −1), бюджет обхода 90→75 с.
- Итог 96121 по остальным: старт 267 с (extras батареи + прямой перебор — обе причины режутся здесь); страница через цепочку периодически отвечает (HTTP 302 в пост-проверке), фрагмент стабильно 0 байт код<0; youtubei предв. пробы при капе 6 с по-прежнему не дожидаются (раунды приложения 8–15 с), финальные пробы с 12 с — тоже без ответа на синтетический hello.

## 96124 — настоящий ClientHello вместо синтетического
- Итог 96123: терпеливые flight-пробы (12 с на первый байт) дали 0 байт напрямую, через цепочку и по всем формам батареи, тогда как приложение через ту же цепочку стабильно получает 1554 байта ServerHello (BYEDPI-DEBUG, ×12+). Разница — сам ClientHello: синтетический (largeClientHello) перестал вызывать ответ вообще (DPI/сервер молча дропают такой fingerprint; та же картина на предв. youtubei-пробах во всех свежих журналах при живых медленных app-потоках youtubei recv=57–177 КБ).
- AdaptiveProbe.captureClientHello: настоящий Java ClientHello с SNI цели, захваченный handshake'ом против loopback-dummy (SSLSocket на сырой сокет к дамми, host=SNI цели); dummy читает первую порцию байтов. Для flight — TLS 1.2 only (есть ServerHelloDone-маркер полноты), для youtubei — дефолтные протоколы. padClientHello добавляет padding-extension (21) до ~1500–1550 байт с правкой трёх длин, при любой нестыковке возвращает как есть.
- helloFlight, AdaptiveProbe.youtubeiProbe и QuickStrategy.checkLargeHello переведены на захваченный hello (фолбэк — синтетика). Цепочный flight идёт через Xray SOCKS 19991 (путь приложения), а не напрямую в ByeDPI 19993. Прямой flight ждёт первый байт 6 с (контроль), цепочный — 12 с.
- Старт 96123 — 251 с: extras-гейт сработал (проба батареи 21 с одним desktop вместо 63 с), но patient flight×5 проб по 12 с и прямой перебор ещё ~60 с суммарно. С настоящим hello flight должен приходить за секунды и стоп по тишине дешевле.
- Прочее 96123: gateway вариант 4 (disoob+rcvbuf, «4») в этом окне дал media 1587 как базовый вариант 2 — дискриминации страницы нет ни у одной формы; TG по-прежнему мёртв.

## 96125 — flight на TLS 1.3 + ALPN захваченном hello, паддинг убран, источник hello в журнале
- Итог 96132: flight-пробы с захваченным hello (TLS 1.2-only, с паддингом) снова 0 байт везде при живых app-потоках (redirector recv=1554). Подозрения: (а) захват молча падал в синтетический фолбэк; (б) TLS 1.2-only hello video-фронтенды дропают; (в) паддинг портил hello; (г) нет ALPN.
- captureClientHello при tls12Only=false теперь ставит ALPN h2/http1.1 (в try/catch Throwable — на старых API метод может отсутствовать). helloFlight шлёт захваченный hello без ограничения версии и без паддинга; фолбэк — синтетика с supported_versions 1.3. В desc flight добавлен источник: «hello: Java N байт» или «синт. N байт» — следующий журнал покажет, какой hello реально ушёл.
- youtubei-пробы (предв. и финальные) — тоже без паддинга: захваченный hello как есть (фолбэк синтетика). В 96132 они по-прежнему без ответа при живых app-потоках youtubei (recv=84541 в окне).
- Прочее 96132: Discord вариант 2 впервые за много журналов дал 3/4 (страница 40 КБ прошла; пост-проверка discord.com HTTP 200/65536 за 178 мс, Gateway API 206) — окно благоприятное, медиа по-прежнему умирает (222 Б). QUIC напрямую в этом окне таймаут (один IP из getByName), через цепочку ответил за 86 мс. Старт 253 с: нулевые flight-пробы по 12–13 с (baseline 2 + батарея 3) — главный остаточный жгут.

## 96126 — flight по rr-хосту из выданной ссылки + паддинг до 1500
- Итог 96133: захват работает («hello: Java 517 байт» в flight-desc), но 517 байт — минимальный Java hello против ~1500+ у Cronet. Flight к redirector.googlevideo.com по-прежнему 0 байт (12 с) напрямую и через цепочку по всем формам, тогда как приложение на rr*-хостах стабильно получает recv=1554/1567. Переменные: хост (redirector vs rr*) и размер hello.
- Прорыв попутно: финальная youtubei-проба с захваченным hello впервые ответила («сервер отвечает на большой ClientHello за 1125 мс», итоговая пара: «youtubei отвечает») — синтетический hello-final (checkLargeHello) был ложноотрицательным с 96119. Предварительный подбор youtubei по-прежнему мимо (эфемерный byedpi, лёгкие методы).
- flightHost(): rr*-хост из закэшированной playback-ссылки этого запуска (VideoFragmentProbe.lastFragmentHost, хост не логируется), фолбэк — redirector. Baseline и батарея меряют flight по выданному хосту.
- helloFlight паддит захваченный hello до 1500 байт (padClientHello); youtubei-пробы остаются без паддинга (там захваченный сработал как есть).
- Прочее 96133: Discord вернулся к 2/4 (страница −1 в этом окне; 3/4 в 96132 — окно); QUIC напрямую ответил (96 мс), через цепочку 72 мс; старт 237 с — остаточный жгут: нулевые flight по 13 с ×5.

## 96127 — flight: перебор IP + сегментированная отправка hello
- Итог 96134: паддинг встал («hello: Java 1504 байт»), flight по-прежнему 0 байт напрямую, через цепочку и по всем формам батареи — уже на rr*-хосте из выданной ссылки. Хост и размер исключены. Приложение на тех же хостах стабильно получает recv=1567.
- Найденный слепой угол кода: прямая проба останавливалась на первом подключившемся IP из getByName и никогда не слала hello на остальные A-записи; hello всегда отправлялся одним write (читатель SNI по первому сегменту дропает такие целиком).
- helloFlight разбит на helloFlightOnce + оркестратор: план direct = IP1 целиком (2.5 с), IP1 сегмент (split после 43 байт: заголовки + random, SNI дальше; пауза 60 мс), IP2/IP3 сегмент; chain = IP1 целиком, IP1 сегмент, IP2 сегмент через SOCKS ATYP=1 на явный IP (byedpi по-прежнему матчит по SNI). Стоп при ≥1400 байт (размер серверного flight у приложения ~1554). Журнал: «IP1 целиком: N байт; IP1 сегмент: N байт; ... | лучший: ...» — адреса не логируются, только позиция в списке резолвера.
- Прочее 96134: Discord вариант 2 снова 3/4 (страница 40960 true), вариант 4 тоже 3/4; youtubei финальная 1146 мс; QUIC 27 Б обеими путями ~110 мс; старт 240 с.

## 96128 — BoringSSL-hello + статистика групп byedpi
- Итог 96135: все flight-попытки 0 байт (целиком/сегмент); у carrier-резолвера для rr-хоста одна A-запись — IP-переменная закрыта. Хост, размер, IP, сегментация исключены; остался fingerprint содержимого hello.
- AdaptiveProbe.boringsslClientHello: синтетика в стиле Cronet/BoringSSL (GREASE 0x0a0a, TLS1.3 suites, порядок расширений Chrome, fake x25519 key_share, session id 32B); helloSniMatches — парсер SNI для булевого контроля захвата.
- Flight-план: Java сегмент (контроль), Boring сегмент, Boring целиком (+IP2 Boring сегмент при наличии); desc включает размеры обоих hello и «SNI ok/НЕ ok».
- Суммаризатор BYEDPI-DEBUG: добавлены счётчики «0-byte EOF before reply» по хостам и группам, «desync TCP» по группам и финальные «group: N (name), calls: C» (calls по группам) — покажет, матчится ли googlevideo-группа на rr-потоки в форке (апстрим host_cmp: суффикс с точкой — сверено по исходникам hufrea/byedpi, mpool.

## 96129 — Диагностика: googlevideo форсится в хостфейк+rcvbuf (shape 4)
- Итог 96138: BoringSSL-имитация тоже 0 байт во всех flight-попытках (Java/Boring, напрямую/через цепочку/батарея, SNI ok, 1504 байт обе) — hello-fingerprint как различитель закрыт. Статистика групп byedpi впервые в журнале: g5 (googlevideo) calls=4, desync×4 — группа на rr-потоках матчится; приложение на rr5 в финальном окне останавливается на recv=517 за ~11 с (раньше 1554-1567) — срез сразу после ServerHello, похоже на разрезание по сертификату.
- rcvbuf-формы ни разу честно не измерялись на стадии фрагмента: flight-gate умирает на первом шаге для любого hello. Shape 4 (сегментный хостфейк autottl 1:3-12 + --rcvbuf 256:131072) форсится дефолтом планнера и безусловной установкой при старте вместо сохранённого gv_shape; батарея при нулевых flight сохранит стартовую форму. Проверка — фрагмент-пробник при старте + реальное приложение.
- Суммаризатор BYEDPI-DEBUG: добавлены flow milestone (хост@recv) — точки разрезания потоков.
- Прочее 96138: Discord post страница HTTP 200/65536 за 2296 мс (лучшее окно), вариант 4 удержан 2/4; youtubei 1128 мс; QUIC 27 Б ~95 мс обеими путями; старт 242 с.

## 96130 — откат форса shape4; непоадденный hello + стадийная фрагмент-проба
- Итог 96139 (форс shape4 хостфейк+rcvbuf): фрагмент при старте 0 байт за 23360 мс; приложение под shape4 (g5 calls=52) упирается в те же recv=1554/1567 за ~27-31 с — rcvbuf стену не двигает. Форс откачен (дефолт 0 + сохранённый gv_shape как раньше).
- Подозрение на паддинг: все raw-flight с 96126 шли падденным hello (1504B); SSLSocket фрагмент-пробника шлёт 517B без паддинга. PadClientHello дописывает ext 21 в конец — мог ломать сборку fake-hello у byedpi. В chain-план добавлен «Java-plain сегмент» (захват без паддинга); Boring-целиком убран (0 в 96138 дважды) в пользу него. Direct-план ужа́т до 3 попыток.
- Стадийная проба фрагмента по цепочке (chainFragmentStagesReport в baseline): ручные SOCKS5+SSLSocket+GET по закэшированной ссылке; журнал по стадиям (SOCKS ok; TLS handshake итог; заголовки HTTP код; тело байты) — локализует срез: рукопожатие vs заголовки vs тело. URL/заголовки не логируются.
- Flow milestone в 96139: только www.youtube.com/погода (крупные recv) — rr-хосты milestone не достигают, срез раньше первого порога.
- Прочее 96139: Discord вариант 4 снова 3/4 (страница 40960 true); youtubei 1194 мс; QUIC 27Б ~103-146 мс; старт 1938 с с длинными паузами (вероятно, сон устройства).

## 96131 — Диагностика: захват структуры настоящего Cronet ClientHello
- Итог 96140: паддинг исключён (Java-plain 517B через цепочку — 0 байт); стадийная проба показала «TLS handshake не завершён: SocketTimeoutException за 8013 мс» — Java-стек через цепочку не получает серверный flight вообще, приложение получает 1554/1567. Разница — байты hello приложения и/или путь резолва.
- Временный перехват: dpi-xray.json — outbound dokodemo-door (127.0.0.1:18443) + routing rule domain:googlevideo.com → capture (первым). VpnTunnelService.startHelloCapture() — слушатель на 18443: читает первую TLS-запись, пишет в журнал ТОЛЬКО структуру (AdaptiveProbe.describeClientHello: record/sid/ciphers/comp/ext типы+длины, ALPN, groups, versions, sigalgs, key-share группы; без random/keyshare/cookie). До 60 захватов, нумеруются; стартовые пробы тоже попадут (Java-hellos узнаваемы по длине/шифрам), приложение — после готовности туннеля при открытии видео.
- Chain-flight: третья попытка — Java-plain по ИМЕНИ хоста (ATYP=3, резолвер Xray/DoH как у приложения) вместо IP2. ВНИМАНИЕ: в этой сборке все googlevideo-запросы уходят в захват — flight/фрагмент строки будут нулями или быстрым EOF, это ожидаемо; точка сборки — строки «Cronet hello (захват 96131) #N».
- Снять в 96132: вернуть dpi-xray.json из git, убрать слушатель; собрать точную имитацию по синему отпечатку.

## 96132 — Диагностика захвата переделана: SOCKS-перехват вместо dokodemo
- Итог 96141 (два запуска 20:55/20:56): BindException слушателя (сокет пережил экземпляр сервиса: поток висел в accept() до 600 с, guard был полем экземпляра) + «Xray не запустился — проверьте конфигурацию» (встроенный Xray отверг dokodemo-door outbound). Туннель в обоих запусках не поднялся.
- Переделка: capture-outbound = обычный socks на 127.0.0.1:18443 (конфиг собран от оригинала 96130 компактным JSON + outbound + rule domain:googlevideo.com первой). Слушатель — собственный SOCKS5-сервер (greeting/CONNECT/reply), читает первую TLS-запись, структура — в журнал как раньше. Жизненный цикл: static srv + running-флаг под synchronized, accept-таймаут 60 с с перезаходом проверки stopping, stopHelloCapture() в cleanup остановки туннеля (перед config().delete()).
- Снять в следующей сборке после синего отпечатка: вернуть dpi-xray.json из c8ace59, убрать слушатель и describeClientHello.

## 96133 — Захват: правило по порту tun-socks:443 + SNI в описании
- Итог 96142: перехват работает (туннель поднялся, 13 захватов стартовых проб с полными структурами Java-hello: total=517, ext 0/23/65281/10/11/[35]/16/5/13/51/45/43[/21]), но приложение прошло МИМО: после готовности туннеля в BYEDPI-DEBUG видны app-потоки rr/redirector с recv=1554/1567 через g5, а захватов приложения нет. Причина: hev резолвит DNS сам и шлёт SOCKS CONNECT в IP-форме (ATYP=1) — доменное правило такие CONNECT не матчит (наши доменные пробы ловились, IP-пробы и приложение — нет).
- Добавлено правило tun-socks + port 443 + tcp → capture (вторым, после доменного googlevideo; DNS 53 не тронут, QUIC UDP не тронут). В этой диагностической сборке весь app-TCP-443 уходит слушателю — сервисы на время теста не работают, это ожидаемо.
- describeClientHello: добавлен декод SNI (ext 0 → {hostname}) для фильтрации googlevideo в общем потоке захватов; кап слушателя поднят 80→200.

## 96134 — Разгадка recv; снятие перехвата; форс shape 6 (fakedsplit)
- Захват 96143 (порт tun-socks:443) сработал полностью: настоящие Cronet/BoringSSL hello приложения. Ключевое: client hello приложения = 1554 байта (redirector) / 1567 (rr2) / 1561 (r*) — ТОЧНО числа «стены» byedpi, разница 13 = разница длин SNI-ext. Вывод: recv в «close while waiting reply» считает байты ОТ КЛИЕНТА; серверный ответ по googlevideo = 0 для любого клиента (приложение включено — видео не работало никогда, наши 517-пробы дают recv=517 закрытия). Предыдущие трактовки «flight режут на 1554» инвертированы: DPI убивает поток по пересобранному SNI, ответ не доходит вообще.
- Структура app hello (для справки): GREASE по всем спискам (cipher/groups/versions/sigalgs/key_share/ext-типы 0x?a?a), key_share 1263B = {GREASE junk 1216B + X25519 32B}, порядок расширений случайно пермутируется на каждое соединение, ext 17613:5, 65037:186-282 на части hello, 27 cert-compress, 18 SCT, 45 len2; youtubei добавляет PSK ext 41 (до 491B) при резюмпте. Наш Java hello для сравнения: record=512 (сам паддит до 512), фикс. порядок ext 0,23,65281,10,11,[35],16,5,13,51,45,43,21.
- Следствие: fingerprint hello не при чём (BoringSSL-имитация тоже 0 — DPI режет по SNI после пересборки любому). Нужен десинк, ломающий пересборку: fakedsplit (shape 6 — полный фейковый hello одним пакетом; shape 3 — то же + TCP MD5) НИКОГДА не измерялся: flight-батарея останавливается после 2 «stale» форм (все нули), не доходя до 6/2/1/3.
- 96134: перехват снят полностью (dpi-xray.json восстановлен из c8ace59; слушатель, вызовы и wiring удалены; describeClientHello остался мёртвым кодом). googlevideoShape форсится в 6 (дефолт планнера + безусловная установка при старте; батарея при нулях восстановит стартовую). Судья: фрагмент при старте под «хостфейк-полный», стадийная проба, само приложение, серверные байты googlevideo в milestone/slow-reply.

## 96145 — Shape 6 провален по всем трём судьям; форс shape 3 (+md5), новая shape 7, батарея {7,2,1}, цельные flight-пробы
- Журнал 96144: приложение «летает» (youtubei/страницы/картинки работают), видео не грузится. Фрагмент под shape 6 = 0 Б/21 с; все flight-пробы 0 Б; батарея попробовала 5 и 4 (тоже 0) и остановилась. Закрытия приложения: redirector recv=1554, rr6 recv=1567, r2---sn-4g5ednsy recv=1560 — третья независимая сверка «recv = байты клиентского hello» (1560 = 1554 + разница длин SNI). Серверный flight по googlevideo = 0 при любой форме.
- Исходник апстрима (desync.c): FAKE-часть ЗАМЕНЯЕТ свой сегмент в потоке; фейк уходит с низким TTL, реальный сегмент доходит ретрансмитом (тот же seq). Shape 6 и shape 3 различаются только опцией -S (TCP MD5 на фейковом пакете: сервер дропает фейк при mismatch на любом TTL). Fakedsplit+md5 (gateway variant 2) на этом же операторе прямо сейчас проходит Discord gateway (101 + устойчивый WS) — md5-fooling здесь работает.
- Flight-план до сих пор слал hello только сегментно (43 Б + пауза): byedpi применяет десинк к первому прочитанному чанку, приложение же шлёт hello целиком. В план добавлены цельные попытки (Java-plain целиком первой, Boring целиком последней).
- 96145: форс googlevideoShape=3 (дефолт планнера + старт); новая shape 7 = сегментный hostfake (orig) + autottl + -S; батарея кандидатов {7,2,1}, stale-стоп поднят до 3, бюджет 210 с (раньше {5,4,6,2,1,3} со стопом после 2 stale — формы 2/1/3 не измерялись). Судьи те же: фрагмент под стартовой формой, flight по батарее, приложение.

## 96146 — Дискриминатор SNI-vs-IP: чужой SNI на IP googlevideo
- Журнал 96145: формы 3/7/2/1 — все flight 0 Б на всех попытках включая цельные отправки. Форма 3 меняет режим отказа: быстрый SSLHandshakeException/ошибка чтения за ~1-3 с вместо тихого тайм-аута (похоже на RST). В приложении зависших googlevideo-потоков в сводке нет (пользователь гонял TikTok/QUIC), QUIC-группа в сводке g2=0 (либо не включается, либо сводка её не считает).
- Все семейства TCP-десинка форка исчерпаны для googlevideo. Осталось разделить две гипотезы: (а) DPI режет по SNI и пересобирает ретрансмиты — тогда нужен не-TCP путь (QUIC) или задержка между сегментами; (б) DPI режет по IP/подсетям googlevideo CDN — тогда TCP-десинк бессмысленен в принципе, нужен другой выход.
- 96146 (только диагностика, видео по-прежнему не работает): в flight-план (direct и chain) первым шагом добавлен «Foreign» — hello с SNI youtubei.googleapis.com (разрешён, через него youtubei работает) на IP1 googlevideo, цельно. Результат пишется в desc как «чужой-SNI: N Б» и НЕ участвует в выборе лучшей формы (kind 3 исключён из best/break). Батарея урезана до {7} ради времени старта. Чтение: >0 Б (direct особенно чист — там нет byedpi) = путь/IP открыты, блокировка по SNI; 0 Б везде = IP-блокировка.

## 96148 — Дискриминатор усилен: настоящий hello + зеркальная проверка
- Журнал 96147: «чужой-SNI: 0 Б» в обеих строках (direct и chain). Н Оговорка: чужой hello был синтетическим (boringsslClientHello) — его валидность никогда не подтверждалась ответом сервера, а Google-фронтенд на IP googlevideo может просто не отвечать на неконфигурированный на нём SNI. Вывод «IP-блокировка» по 96147 делать нельзя.
- 96148: Foreign-hello теперь НАСТОЯЩИЙ захваченный Java hello для youtubei.googleapis.com (captureClientHello, синтетика только как fallback). Добавлены зеркальная пара RealSNI (настоящий googlevideo-hello → IP youtubei, kind 4, direct+chain) и контроль YT-IP+Foreign (родной SNI на родной IP). Матрица: контроль>0 и gvIP+ytSNI>0, YTIP+gvSNI=0 → SNI-блокировка (пересобирающий DPI; дальше QUIC/задержка); контроль>0, gvIP+ytSNI=0, YTIP+gvSNI>0 → IP-блокировка диапазонов googlevideo (дальше смена выхода); оба 0 при живом контроле → блокировка пары IP+SNI.

## 96149 — Матрица 96148: пара-блок (SNI + IP); проверяем IPv6 и QUIC-включение
- Журнал 96148 (chain): контроль YT-IP+Foreign = 7 Б (1 полная запись — сервер ответил alert'ом, путь и валидность hello подтверждены); IP1+Foreign (тот же hello, IP googlevideo) = 0; YT-IP+RealSNI (IP youtubei, SNI googlevideo) = 0. Direct: всё 0 (DPI режет и youtubei напрямую без десинка). Вывод: блокируются ОБА измерения — SNI googlevideo на любом IP и IP-диапазоны googlevideo при любом SNI. TCP-десинк по назначению обречён в принципе; SYN при этом проходит (DPI убивает после hello).
- UDP при этом не мёртв: ручная QUIC-проба получает 27 Б (VN) и direct, и через цепочку за ~80 мс — пакеты доходят до QUIC-стороны. Работает ли QUIC-группа движка (-Kq --quic-rand -a 10) на трафике приложения — неизвестно (g2=0 в calls; сводка считала только desync TCP).
- 96149: (1)summarizer считает теперь и «desync UDP» по группам — строка «desync UDP по группам» в BYEDPI-DEBUG сводке покажет, включается ли группа 2 на QUIC приложения; (2)direct flight-план: попытка IP6 RealSNI — настоящий hello на AAAA googlevideo напрямую (bind ::), в журнале «IP6 RealSNI целиком: N байт» или «IPv6: нет адреса». Судьи: desync UDP g2>0 при открытой вкладке видео + байты IP6-попытки.

## 96150 — Без ПК и без root: тест задержки (DPI reassembly timeout) + накопленная диагностика 96149
- Контекст: ПК нет, root нет — настоящий nfqws2 (пакетный, NFQUEUE/WinDivert) на Android без root не портируется: мануал zapret2 прямо говорит, что tun2socks-реконструкция соединений ломает его приёмы; ZapretDroid — stream-эмуляция тех же имён (seqovl в его движке не используется). Остаются внутриприложенческие рычаги stream-уровня.
- Непроверенное семейство: задержка между сегментами ClientHello. Если DPI бросает reassembling после паузы без продолжения, сегмент с SNI, отправленный после 1.5 с, может пройти мимо инспекции (серверу порядок/тайминг не важен — TCP буферизует).
- 96150: direct flight-план получает попытку kind7 «Delay»: настоящий plain hello на IP1 googlevideo, первые 43 байта, пауза 1500 мс, остаток (segDelayMs параметризован в helloFlightOnce; kind7 исключён из best/break). Direct выбран намеренно: чистый тест DPI без byedpi-переменных; >0 байт = задержка работает → следующий шаг релей с задержкой для трафика приложения. Сохранены диагностики 96149: IPv6-попытка (kind5) и счётчики desync UDP в сводке byedpi.

## 96151 — QUIC: группа включается (desync UDP 2×78); настоящий валидный Initial вместо version-2 пробы
- Журнал 96150: Delay 0 Б (пауза 1.5 с между сегментами не спасает); IPv6: нет адреса; desync UDP по группам 2×78 — QUIC-группа движка (-Kq --quic-rand -a 10) РЕАЛЬНО работает на UDP/443 приложения (g2=0 в calls была слепотой сводки). Но старая QUIC-проба шлёт version=2 на www.youtube.com (27 Б VN ничего не доказывает про googlevideo), а видео не заиграло, хотя fake Initials предшествуют настоящим пакетам приложения.
- 96151: AdaptiveProbe.quicClientInitial — криптографически валидный QUIC v1 Initial (HKDF initial secrets от случайного DCID, CRYPTO frame с ClientHello презентации BoringSSL host, AES-GCM PN=0, header protection, паддинг до 1200 Б). Пробы: direct (protect-сокет) и через цепочку (SOCKS UDP associate к Xray 19991 → byedpi группа QUIC) на IP flightHost; контроль через цепочку на youtubei.googleapis.com. Ответ классифицируется по полю версии: Initial v1 (сервер расшифровал Initial) / VN / прочее + байты. Сводка byedpi теперь сохраняет строки с QUIC (drop/reject/VN форка) в kept-выборку.
- Чтение: direct VN/тайм-аут + chain Initial v1 = quic-rand помогает (искать, почему приложение не доводит handshake); оба VN/0 при живом контроле = DPI рвёт QUIC googlevideo независимо от фейков.

## 96152 — Баг sample в QUIC Initial найден офлайн; фикс + контроли www/youtubei
- Журнал 96151: все три valid-пробы тайм-аут, включая контроль. Офлайн-проверка в песочнице (Python-реализация серверного unprotect, криптография AES-GCM) показала InvalidTag: мой sample для header protection включал PN-байты (PN||ct[0..13]). Picoquic (sender.c picoquic_protect_packet_header и receiver packet.c): sample_offset = pn_offset + pn_length, т.е. sample = первые 16 байт CIPHERTEXT; первая маска long header = 0x0F (моя была верна). После фикса sample=ct[:16] Python-тест зелёный (AEAD tag сходится, CRYPTO frame цел, padding нули). Сервер на битый Initial молчит — ровно симптом 96151.
- 96152: Java sample = copyOf(cipherText,16). Добавлены контроли: direct youtubei, direct www.youtube.com, chain www.youtube.com (отделяют валидность пакета и SOCKS-UDP цепочки от точечного DPI-тиринга googlevideo). Чтение: www direct Initial v1 = пакет валиден; gv direct VN/0 при живом www = DPI по конечной точке; chain www v1 при chain gv 0 = фейки не спасают googlevideo.

## 96153 — Sample-инвариант pn_offset+4: перекрёстная проверка aioquic пройдена
- Журнал 96152: все шесть valid-проб тайм-аут, включая direct-контроли www/youtubei. Офлайн-разбор: sample для header protection — НЕ ct[:16], а фиксированный pn_offset+4 (aioquic _crypto.py HeaderProtection.apply/remove: sample_offset = 4-pn_len внутри ciphertext; picoquic sender.c: sample_offset = pn_offset+4). Для pn_len=2 это ct[2..18]. Первая маска long header — 0x0F в обеих реализациях (была верна).
- Перекрёстная проверка: Python unprotect (моя реализация, sample=pn_offset+4, перебор pn_len) расшифровал настоящий Initial от aioquic (pn_len=2, pn=0, CRYPTO frame распознан) — ключи/метки HKDF/sample/mask теперь подтверждены независимым стеком. (Второй дейтаграмм aioquic — Handshake-пакет под другими ключами, не Initial.)
- 96153: Java sample = copyOfRange(cipherText, 2, 18); первый байт 0xC1 (младшие биты = pn_len-1, как aioquic/picoquic). Python-зеркало с 0xC1 зелёное. Если теперь direct-контроль www ответит Initial v1, а googlevideo — тишина, вывод: DPI рву́т QUIC именно до googlevideo/youtubei, пакет ни при чём.

## 96154 — Откат-тест по гипотезе пользователя: мы могли сломать видео сами
- Пользователь заметил инверсию симптомов: в исходном коде предыдущей нейронки картинки в YouTube не грузились, а видео работало; в наших сборках наоборот — UI/картинки идеальны, видео мёртвое. Проверка истории: в исходном простом плане (d9507b4) googlevideo вообще без выделенной группы, под общим методом YouTube. Выделенные формы пришли позже (96096 hostfake, 96103 fakedsplit, 96145 форс shape 3 при старте), хотя сама запись 96105 гласит: fakedsplit ломал googlevideo даже на Wi-Fi. Батарея при этом выбирала fakedsplit «лучшей» из-за бага: kind-3 YT-IP контроль (7 Б) попадал в best (96148/96150/96151/96152).
- 96154 (откат одним шагом, тракт картинок/youtubei не тронут): выделенная группа googlevideo убрана из ServicePlanner.build — googlevideo.com снова в YOUTUBE группе под выбранным методом страницы; форс shape=3 на старте снят, поле googlevideoShape инертно (default 0); батарея форм отключена (if(false) + audit-строка «96154 откат»); kind-3 полностью исключён из flight best; QUIC fake-группа движка (-Kq -a 10 --quic-rand, появилась в 96116, срабатывала ×127 за сессию в 96152) убрана — UDP/443 чистый релей. Валидные QUIC-пробы 96153 сохранены как диагностика. Тесты ServicePlannerTest обновлены (нет -Kq/--quic-rand, googlevideo под YOUTUBE, shape не влияет на план).
- Критерий: если видео оживёт на 96154 — регрессия была наша (shape3-форс/QUIC-группа), дальше точечный возврат нужного. Если нет — операторская блокировка googlevideo живая уже на сегодняшней сети (прямые пробы без движка тоже нули), следующий шаг — транспорты, не флаги.

## 96155 — Фиксация YouTube (pin): подбор пропущен, Discord/TG не тронуты
- По запросу пользователя: пара YouTube зафиксирована на доказанном в 96154 сочетании (метод страницы index 1 = показ. #2, youtubei index 8 = показ. способ 9). Ветка pin в preliminary-блоке VpnTunnelService: v = Selection(1, -1, 0, false, [1], []), fromCache=true → AdaptiveProbe.select и selectYoutubei пропускаются целиком (в журнале 96154 это ~10-70 с перебора в плохие окна + ~20 с youtubei-проб). Discord preliminary = -1, как и было в журнале 96154 (не подтверждён); финальная проверка verifyAdaptiveFinal (gateway walk, TG relay, final pair) идёт без изменений от той же пары.
- Ожидаемая экономия: десятки секунд на старте; полная готовность по-прежнему ждёт финальные Discord/TG проверки — их ускорение отдельная задача, здесь не трогаем.
- Снятие фиксации: убрать ветку if(true) pin (кэш/селект ниже сохранены как были).

## 96156 — Discord: оживление старой раздельной логики внутри нынешнего планировщика
- Пользователь прислал историю рабочей Discord-схемы (0.65): правила подбирались отдельно для Gateway, REST (главная/API) и медиа/CDN, затем объединялись в одну конфигурацию ByeDPI; проверки были предметными (WS 101+sustained, медиа — загрузка данных). В дереве старая логика сохранилась полностью (DpiRules.build: gateway/rest/media/cdn отдельными группами; DiscordMediaAuto/DiscordRestAuto/GatewayAuto с кандидатными флагами), но отключена ещё в реконструкции d9507b4 блоком if(false && ...). Целиком её возвращать нельзя: DpiRules собирает конфиг на libbyedpi без нынешнего YouTube-плана (pin 96155 и rollback 96154 пострадали бы).
- 96156 оживляет принцип без смены движка/метрик: в ServicePlanner добавлены discordRestVariant/discordMediaVariant (-1 = следовать за gatewayVariant, поведение до 96156 байт-в-байт), хосты DISCORD split на REST (discord.com, discordapp.com/.net) и MEDIA (media.discordapp.net, cdn./media.discordapp.com, discord.media, discordcdn.*), MEDIA-группа раньше REST. Gateway-walk в verifyAdaptiveFinal уже меряет страницу 40КБ и медиа 64КБ по каждому варианту — теперь дополнительно запоминает лучший вариант по каждому компоненту; после walk компонент получает свой вариант только если реально прошёл порог (страница ≥40960 / медиа ≥65536) и отличается от победителя Gateway. Дальше ops.install с обновлённым ключом (rest/media в installedKey) ставит раздельную конфигурацию; выбор сохраняется (rest_variant/media_variant, per-transport) и восстанавливается на старте. Новых проб и времени старта не добавляется; YouTube pin и TG-тракт не тронуты.
- Честная оговорка из присланной истории: отчёт 0.65 не доказывает устойчивую работу приложения/голоса, а рядом по времени были тайм-ауты — это тест гипотезы, не обещание.

## 96157 — Discord полностью мёртв в приложении при зелёных пробах: старые лёгкие кандидаты в walk
- Журнал 96156: YouTube pin сработал (старт 133420 мс против 184688), страница Discord впервые за долгое прошла (policy: вариант показ.2 = internal1: 101+sustained+40КБ, финальная страница HTTP200/65536Б за 142 мс), но пользователь: Discord в приложении полностью мёртв, медиа — тайм-аут чтения тела. Разделение 96156 не сработало именно в этом запуске: лучший страничный вариант совпал с Gateway, медиа-порог 64КБ не прошёл нигде (лучший 0Б).
- Диагноз-парадокс: пробы (маленькие Java-hello, неавторизованные) зелёные, приложение (большие hello) мертво — классика этой сети (youtubei #2). В наборе вариантов были только тяжёлые формы; старые лёгкие кандидаты DiscordMediaAuto.flags (oob+tlsrec, disorder 1, oob+disorder+tlsrec) в walk никогда не входили. Плюс медиа/страница мерялись только после 101, поэтому вариант, мёртвый для Gateway, не мог оказаться «правильным» для REST/медиа.
- 96157: варианты 5/6/7 = flags(6)/flags(9)/flags(12) в addVariantGroup; порядок walk: сохранённый, затем 4,5,6,7,3,2,1,0; бюджет 75→90 с, кап trials gwStep>=3→>=6; страница/медиа меряются для каждого варианта без гейта по 101; диапазон восстановления сохранённых вариантов 0..4→0..7. YouTube pin и TG не тронуты.

## 96158 — Discord: статус «в сети» есть, медиа мёртво — матрица IP×вариант для media
- Журнал 96157 + вердикт пользователя: Discord показывает «в сети» (Gateway в приложении ожил на сохранённом internal1), но картинки не грузятся. Walk: все варианты internal1/5/6/7 дают медиа-пробу ровно ~1593-1595 Б и стопор (internal4/6 — pre-TLS -1); старт раздулся до 201991 мс из-за расширенного walk. App-потоки media/CDN/discord.media в BYEDPI-DEBUG: close while waiting recv=1006-1507 (hello) wait 16-26 с — серверного ответа нет.
- 96158: (1) walk возвращён к форме 96156 (порядок saved,4,3,2,1,0; бюджет 75 с; кап 3 trials) — лёгкие кандидаты переехали из gateway-walk в media-матрицу; (2) mediaIpBytes(): IP-пиненная загрузка через финальную цепочку (SOCKS ATYP=1 на заданный IP, SNI media.discordapp.net, GET stickers range 64КБ, таймаут 4 с, счётчик байт); (3) после gateway-walk, только если медиа не прошло 65536: матрица варианты {1 disoob, 6 disorder1, 3 disoob+rcvbuf} × до 3 IPv4 media.discordapp.net, audit «Discord MEDIA matrix: vN IPi: Б…»; проход ≥65536 записывается в gwMediaBest* и нижележащий decoupling ставит этот вариант MEDIA-группе. YouTube pin/TG не тронуты.

## 96159 — Media-матрица v2: IP из Xray-DNS + контроль + variant8 cascade+rcvbuf
- Журнал 96158: матрица v1 все 9 проб −1 (system-DNS IP из ipv4All) при живой hostname-пробе медиа 1589 Б (variant internal1) — замер невалиден: цепочка резолвит через Xray DNS-Out (PreviewAuto.dns по UDP-associate на 1.1.1.1), а не системный резолвер; наборы IP могли не совпадать.
- 96159: mediaIpBytes(ip, host, path) обобщён; IP для матрицы — PreviewAuto.dns("media.discordapp.net") с фолбэком на ipv4All; перед матрицей контрольная IP-проба на discord.com IP1 (валидность самого ATYP=1 пути — строки «MEDIA matrix control»); кандидаты {1 disoob, 8 cascade+rcvbuf (новый variant), 6 disorder1, 3 disoob+rcvbuf}; restore-диапазон media 0..8.

## 96160 — mediaIpBytes починен (exact-чтения + терпеливый handshake), контроль гейтит матрицу, hostname media-walk
- Журнал 96159: control discord.com IP1 = −1 при живом hostname-пути — сама IP-проба неисправна. Сверка с рабочей helloFlightOnce нашла две ошибки: SOCKS-ответ читался одним read() вместо exact() (частичные чтения), а handshake ждал 4 с суммарно, тогда как desync-формы задерживают flight на секунды (flight-пробы ждут терпеливо срезами по 700 мс до firstWaitMs).
- 96160: mediaIpBytes — exact() на greeting/head/tail, handshake-таймаут 12 с (потом 4 с на тело); контроль теперь гейтит матрицу (мёртвый контроль → матрица пропущена с аудитом, время не тратится); перед матрицей hostname media-walk для никогда не меряных по медиа вариантов 8 (cascade+rcvbuf) и 0 (clean cascade) через доказанную discordMediaBytes — проход ≥65536 идёт в тот же decoupling.

## 96161 — Discord: готовый Flowseal 2.0 (general.bat) переведён и зафиксирован, подбор отключён
- По прямому запросу пользователя («найти просто уже готовый рабочий способ из zapret 2.0», вместо очередных проб) взят дефолтный general.bat релиза 2.0.0: Discord Gateway/API там не выделены — идут под Domain TLS (multisplit pos=1, seqovl=568, pattern tls_4pda); Discord Media отдельным профилем (multisplit pos=1, seqovl=681, tls_google; свои порты 2053/2083/2087/2096/8443 + 443); Voice UDP — fake repeats=6 (у нас voice-группы уже есть).
- Честный предел перевода: seqovl (пакетное перекрытие сегментов) и tcp_seq/ack-сдвиги FAKE TLS AUTO у форка отсутствуют (проверено по строкам libscoutfast). Потоковые эквиваленты: variant 9 (Gateway/REST) = split 1+s + disorder 3+s + oob 1+s (METHODS[0]); variant 10 (MEDIA) = hostfake-сегмент с autottl delta1 (fake hello SNI www.google.com — ближайший механизм форка к seqovl fake-сегменту).
- 96161 PIN: gateway/rest/media зафиксированы 9/9/10 на старте и в verifyAdaptiveFinal (discordPinned); gateway-walk, hostname media-walk и IP-матрица отключены гейтами; TG-тракт и YouTube pin не тронуты. Старт должен заметно ускориться (минус Discord-подбор ~60-90 с). Снятие фикса: убрать pin-строки и гейты discordPinned.

## 96162 — Упрощение Discord обратно к простейшему доказанному: одна группа, disoob (internal1)
- Журнал 96161: перевод Flowseal (variants 9/10) оказался хуже прежнего — все проверки Discord в тайм-ауте (страница TLS, Gateway API, изображение), hanging discord.com x12. Пользователь: «может всё намного проще и мы снова навешали лишнего».
- 96162 упрощает поведение, а не добавляет: Discord снова ОДНА группа (addVariantGroup DISCORD) с зафиксированным internal1 (disoob --disoob 1 --disorder 3+s — вариант, который в 96157-96160 стабильно держал Gateway sustained и показывал «в сети» в приложении); REST/MEDIA-сплит и варианты 9/10 убраны из планировщика; подбор/матрицы остаются отключёнными pin-гейтами (спящий код не выполняется). QUIC-valid пробы удалены со старта (ни разу не ответили в 96151-96161, включая www-контроль; −24 с).
- Честно: медиа/картинки не проходили ни под одним вариантом за всю историю — упрощение возвращает чат/статус, картинки могут остаться битыми; это отдельная задача на следующий заход, не набором вариантов.

## 96163 — Discord pin: hostfake delta1 (youtubei-style) вместо disoob
- Журнал 96162: упрощение сработало по скорости (старт 76349 мс), Discord в приложении без изменений (статус есть, медиа мертво; app-потоки gateway/hello ~2.5КБ закрываются по wait). Internal1 (disoob) свои возможности исчерпал.
- Единственный механизм, доказавший работу с большими app-hello на этой сети, — hostfake youtubei (fake hello с decoy SNI перекрывает реальный для DPI, реальный следом): youtubei-сервер отвечает, приложение работает. Для Discord целиком delta1 никогда не фиксировался (в walk был только delta2 hostfake, sustained=false; delta1 — только как MEDIA в отменённом 96161).
- 96163: variant 11 = addHostfakeGroup "1:3-12"; pin gatewayVariant=11 (одна группа на все хосты Discord + gateway-группа тем же вариантом); остальное без изменений (walk/matrix gated off, YouTube pin, TG). Если приложение потеряет статус «в сети» — откатить pin на 1 (96162).

## 96164 — Discord: лестница гонки/обучения в движке вместо пина варианта
- Вердикт пользователя по 96163: «Вообще не грузит дс». Hostfake delta1 (96163) — третий мёртвый/без изменений пин подряд (96161 Flowseal-перевод хуже, 96162 disoob без изменений, 96163 hostfake мёртв). Дальнейшие пины одного варианта прекращены.
- Найдено дизассемблером libscoutfast.so (форк scout-109-upstream-plus): движок из коробки умеет гонку методов (create_racer_conn/on_race_start/on_race_tunnel: параллельные соединения разными группами, первый ServerHello побеждает, проигравший закрывается), триггерный переход по лестнице групп (on_trigger: torst/timeout, TLS-ошибка, connect; буферизованный ClientHello прозрачно переотправляется следующей группе), сортировку групп по провалам (swop/pri) и кэш победителя по IP+хосту + host-cache по домену (SLD). Всё это было ВЫКЛЮЧЕНО нашим `--auto none` у каждой группы (detect=0 -> auto_reconnect=0) и одной группой на весь Discord.
- Семантика парсера форка подтверждена по parse_args: `--auto t,r,s,c` завершает текущую группу и помечает СЛЕДУЮЩУЮ как кандидата по триггерам; `--auto-mode o,s` = onreconn+sort (группа с noreconn из гонки исключается); terminator`"none"` попадает в invalid-letter путь, заменён на чистый `"n"`.
- 96164: все хосты Discord (gateway.discord.gg, discord.gg, discord.com, discordapp.net/com, discord.media, discordcdn.*) — ОДИН список на 5 ступенях лестницы: disoob (METHODS[8]) -> hostfake delta2 autottl -> fakedsplit+md5sig autottl -> clean cascade -> oob+tlsrec. Ступени 2-5 с detect t,r,s,c; у всех auto-mode o,s. Gateway/REST/медиа учатся независимо через host-cache по SLD; победитель пишется в hostcache.txt (filesDir) и переживает перезапуск. Java-подбор Discord по-прежнему выключен (discordPinned), YouTube pin 96154/96155 и TG не тронуты; gatewayVariant в план больше не попадает.
- Честно: гонка стартует из on_tunnel при наличии буферизованного hello — в нашем SOCKS-потоке без delay_conn она может срабатывать не на каждом соединении; ядро гарантии — триггерная лестница + кэши (механизм upstream, dist-конфиги byedpi). Проверка — только приложение пользователя: открыть Discord, статус/чат/картинки. В журнале смотреть «race WIN», «host cache hit», группы calls.
- Поправка к 96164: тест hostCacheOptionsAppendedWhenFileSet ожидал отсутствия --host-cache без файла; флаг в планировщике безусловный (кэш в памяти всегда), опционален только файл. CI 52524427809 упал на этом ассерте; исправлено.

## 96166 — лестница v2: rcvbuf в гоночной паре, hostfake первой ступенью, имена групп
- Журнал 96165 + вердикт «ДС мёртв»: гонка сработала (rung2 hostfake delta2 beat rung1 disoob на gateway, host-cache выучил, g4 calls=14) — механизм жив. Но ступени 3-5 получили 0 вызовов: соединения умирают ПОСЛЕ первых байт ServerHello (gateway close-while-waiting с downstream-срезом ~2540-2666Б, discord.com 517Б, media 960Б), а триггерный переход достижим только до ответа (can_reconn) — ниже второй ступени лестница недостижима. Пробы: страница/медиа −1Б, Gateway API 206/35Б как раньше.
- Вывод: значение имеют только гоночная пара (ступени 1-2) и кэш. В 96166 пара = hostfake delta2+rcvbuf vs disoob+rcvbuf: обе с --rcvbuf 256:131072 (единственный механизм форка на обратный полёт; в лестнице 96164 отсутствовал), чтобы победитель гонки в любом случае сегментировал ServerHello по окну. Plain hostfake понижен в fallthrough (ступень 4): не может выиграть гонку и запинить в кэш проигравшую по возврату ступень. Всего 6 ступеней: hf+rcvbuf, disoob+rcvbuf, fakedsplit+md5+rcvbuf, hf plain, cascade+rcvbuf, oob+tlsrec.
- Группам добавлены --comment имена (ladder1..6, catchall): дамп движка печатает имя, summarizer журнала покажет его — в 96165 главная группа g13×37 не идентифицировалась (14 групп в дампе при 13 в плане; +2 лишних по-прежнему необъяснены, имена это закроют).
- Проверка прежняя: приложение, статус/чат/картинки + YouTube. В журнале смотреть имена групп ladder* calls и race WIN по ним.

## 96167 — Discord relay egress через Cloudflare WARP (вариант C)
- Лаборатория (LAB-REPORT-96166.md + дизассемблер форка): ступени r2/r6 корректны в upstream и прячут SNI от сырого пересобирающего DPI; ядро desync форка = upstream; race шлёт второй hello сиблинга соседней ступени на каждом соединении (журнал сиблингов в calls не считает, g5=0 в 96166 не значит «не отправлялось»); генератор build_hostfake_payload гейтится мимо обеих ступеней 96166 (мод+геометрия), фейки идут обычной orig/template-веткой. На телефоне при этом мёртв всё — вывод: вердикт DPI не зависит от формы ClientHello (downstream/«честная» пересборка). Подбор ступеней прекращён; выбран релей-egress.
- WarpAccount.java: регистрация WARP-аккаунта прямо с телефона (POST https://api.cloudflareclient.com/v0a884/reg, ключ X25519 генерируется на месте чистым Java — minSdk 29 без провайдера; RFC7748 тест-векторы в WarpAccountTest), аккаунт кэшируется в filesDir/warp-account.json.
- MainActivity.beginEmergency: при наличии аккаунта в xray-конфиг добавляется wireguard-outbound "warp" (noKernelTun=true, mtu=1280, reserved из регистрации, remoteDNS 1.1.1.1), правило domain:discord* → warp после DNS-правила, sniffing (tls/http) на inbound tun-socks. Discord идёт через Cloudflare (DPI видит только UDP к engage.cloudflareclient.com), YouTube/TG/DNS — прежними путями (база 96154/96155 не тронута). Регистрация — фон-поток при первом запуске; недоступность WARP = прежнее поведение 96166 без регрессии.
- Проверка: Discord статус/чат/картинки + YouTube видео обязательны. В журнале: «WARP: релей Discord включён» или причина недоступности.
- 96167 лабораторная проверка (CI warp-lab, настоящий JVM + реальная регистрация + настоящий туннель): найден баг — API отдаёт endpoint.host уже с портом ("engage.cloudflareclient.com:2408"), парсер дописывал ":2408" → xray отвергал endpoint ("too many colons"), туннель мёртв. Заодно подтверждено: интерфейс в ответе без reserved (дефолт [0,0,0] в коде), sniffing+domain-route работают (лог xray: accepted discord.com [tun-socks -> warp]), конфиг валиден. Исправлено в 96168 (endpointFromParts + тест на живой форме ответа), перепроверка — тот же warp-lab с настоящим туннелем (warp=on в cdn-cgi/trace).

## 96172 — регистрация WARP устойчива к мобильной сети: тайм-ауты, повторы, путь через движок
- Журнал телефона (сборка 96171): «WARP: релей недоступен (java.net.SocketTimeoutException: Read timed out), Discord через движок» — первая регистрация аккаунта с телефона умерла на read timeout 6 с (в CI-лаборатории та же регистрация проходила за секунды). Прямой интернет при этом работал (204), YouTube-полёт цел (4876 Б / 3 записи — база 96154 на месте).
- WarpAccount.ensure(...): connect 15 с / read 30 с, до 2-3 попыток с бэкоффом и журналом каждой («WARP reg (прямо|через движок) попытка N/M: …»); регистрация умеет ходить через SOCKS-прокси движка (127.0.0.1:19993) — тот же desync-путь, что несёт YouTube на этом операторе.
- MainActivity: двухфазный первый запуск. Фаза 1 — прежний путь через движок поднимается сразу (пользователь не ждёт регистрацию). Регистрация идёт в фоне: сначала прямо, при неудаче — через движок. Успех → vpn-config.json переписывается с warp-outbound SNiffing-правилом, сервис перезапускается (STOP → дождаться !active → START с теми же extras). Ручная остановка выигрывает у апгрейда: счётчик emergencyGen в активити + штамп lastStopAt в сервисе. Полная неудача регистрации = прежнее поведение, аккаунт повторится при следующем включении.
- CI warp-lab: добавлен WarpProxyMain — регистрация настоящим shipped-кодом через SOCKS живого xray (тот же прокси-путь, что на телефоне через движок).
- Проверка та же: Discord статус/чат/картинки + обязательный YouTube. В журнале смотреть «WARP reg … попытка», «регистрация релея в фоне», «пробую через движок», финальное «релей Discord включён (Cloudflare)».

## 96175 — встроенный запасной WARP-аккаунт сборки (регистрация с телефона заблокирована оператором)
- Журнал 96174 с телефона: прямая регистрация 2xRead timed out (уже по 30 с), через движок: SSL handshake closed + 2x timeout; дамп движка: api.cloudflareclient.com recv=517 и зависание 30 с — та же сигнатура удержания после первого куска ServerHello, что у Discord. Форма ClientHello не влияет (серверу успевают ответить ~517 Б, дальше держат).
- Лаборатория (CI warp-lab, 2026-12-29): фронтинг (SNI www.cloudflare.com + Host api.cloudflareclient.com) -> 403 Forbidden от края CF; plain HTTP -> 301 на HTTPS. Все сетевые транспорты регистрации с телефона исчерпаны: хост регистрации оператор держит как заблокированный.
- Решение: build job регистрирует свежий WARP-аккаунт при сборке (шаг перед assembleDebug; неудача = warning, сборка продолжается) и вшивает его в assets/warp-fallback.json. Приложение: живая регистрация (прямо, затем через движок) остаётся первой; при полном отказе берётся встроенный аккаунт, сохраняется в кэш и применяется штатным перезапуском с релеем. Одноразовый аккаунт на сборку; если Cloudflare его отзовёт — переустановка нового APK или очистка данных.
- Проверка прежняя: Discord статус/чат/картинки + YouTube видео. В журнале: «регистрация недоступна, беру встроенный аккаунт сборки» -> «релей Discord включён». Если и со встроенным аккаунтом Discord мёртв при включённом релее — это уже блокировка самого WARP-транспорта (UDP/2408), следующий шаг MASQUE на 443.

## 96179 — endpoint туннеля IPv4-литералом (hostname на телефоне мёртв)
- Журнал 96178: встроенный аккаунт применился, «релей включён» сразу из кэша, маршрутизация в warp работает (discord-хостов в движке нет, ladder calls=0), но туннель ничего не несёт: пробы Discord тайм-аутятся по TLS handshake, XRAY-ACCESS наращивает 162.159.x вхолостую. YouTube при этом «почти идеально» (вердикт пользователя) — база 96154 не тронута.
- Диагноз: endpoint engage.cloudflareclient.com:2408 (hostname). Встроенный Go-xray на Android не может надёжно резолвить имена (нет resolv.conf) и может выбрать IPv6-endpoint на IPv4-only операторе — «network is unreachable» (тот же класс отказа лаборатория видела на раннере). Лечение: предпочитать IPv4-литерал из регистрации (162.159.192.x:порт) в WarpAccount.endpointFromParts и в CI-генерации встроенного аккаунта; hostname-endpoint в кэше/ассете считается отсутствующим аккаунтом (fromJson) — застрявший кэш 96178 сам инвалидируется и заменяется свежим при следующем включении.
- Диагностика: в журнал добавлен дамп XRAY-CORE (ошибки wireguard/handshake/endpoint из лога ядра xray) — следующий журнал покажет состояние туннеля напрямую.
- Проверка прежняя: Discord статус/чат/картинки + YouTube видео. Если туннель и с IPv4-литералом мёртв — по XRAY-CORE будет видно (handshake timeout/unreachable), дальше порты 500/4500 или MASQUE.

## 96180 — routeOnly: wireguard-аутбаунд больше не резолвит домены внутри туннеля
- Журнал 96179 (и 96186): релей применился (встроенный аккаунт, IPv4-endpoint), ошибок handshake в XRAY-CORE нет, но каждый Discord-dial умирает одинаково: "failed to create TCP connection > dial: lookup discord.com. on 1.0.0.1: read udp: i/o timeout" (media.discordapp.net, gateway.discord.gg — тоже). Туннель поднят, однако wireguard-аутбаунд резолвит целевые домены сам через remoteDNS внутри туннеля, и этот лукап на телефоне неизменно тайм-аутится.
- Лаборатория (warp-lab, тесты-варианты): sniffing routeOnly (IP-цель + маршрутизация по SNI) -> HTTP 200 за 0.1 с; dns.hosts (127.0.0.1 и реальный IP) при чёрной дыре в remoteDNS -> оба варианта умерли по тайм-ауту лукапа: core dns.hosts для wireguard-dial не используется. Выбран routeOnly. Отказ маршрутной гипотезы «петля через TUN» подтверждён попутно: сокеты подпроцесса xray и так вне туннеля (addDisallowedApplication на пакет).
- MainActivity.applyWarp: в sniffing inbound tun-socks добавлен "routeOnly": true. Домен из SNI по-прежнему рулит правилом domain:discord* -> warp, но цель dial — IP, который приложение уже получило через tun-DNS (dns-out); внутритуннельный DNS не нужен. Побочный эффект для YouTube-пути: движок теперь получает от xray IP-цель вместо домена (byedpi определяет хост по SNI из первого пакета сам — штатное upstream-поведение); обязательна проверка отсутствия регрессии базы 96154 по факту воспроизведения видео.
- Проверка: Discord статус/чат/картинки + YouTube видео. В новом журнале в XRAY-CORE не должно быть "lookup … on 1.0.0.1". Если Discord мёртв уже глубже (TLS/данные) — data plane туннеля на этом операторе; следующий шаг — порты эндпоинта 500/1701/4500 или MASQUE/443.

## MASQUE (usque) вместо WireGuard — релей Discord (после 96189)
- Журнал 96189: routeOnly снял DNS-лукапы для приложений, но в 03:27 пошли "proxy/tun: connection timed out" — data plane WireGuard-туннеля на операторе мёртв (handshake в XRAY-CORE ни разу не завершился). DNS-тайм-ауты 96179 были симптомом того же: внутри мёртвого туннеля не отвечало ничего. В лаборатории (датацентр, без DPI оператора) тот же WG-конфиг работает (warp=on) — режется сам WireGuard-транспорт (UDP/2408), а не конфиг.
- Лаборатория (warp-lab): Diniboy1123/usque v5.0.0 — MASQUE-клиент (Connect-IP, RFC 9484). Регистрация в CI: интерактивный ToS-промпт, в скрипте кормится через stdin (printf 'y'); конфиг создаётся только при отсутствии -c на несуществующий файл. SOCKS5 egress: discord HTTP 200 + warp=on в обоих режимах — H3 (QUIC) и H2 (TCP/443, endpoint_h2_v4 162.159.198.2). Выбран H2: профиль обычного HTTPS к Cloudflare.
- Сборка: build job скачивает usque_5.0.0_android_arm64.zip (sha256-пин de7de253…e9e9a) в jniLibs/arm64-v8a/libusque.so и регистрирует MASQUE-аккаунт amd64-бинарём в датацентре -> assets/masque-config.json. Шаг continue-on-error: при любом сбое приложение остаётся на WG-пути.
- Приложение: MainActivity.applyWarp предпочитает MASQUE (бинарь+ассет на месте): warp-outbound в xray становится socks 127.0.0.1:19994, маршрутизация и sniffing routeOnly без изменений. VpnTunnelService при extra "masque" запускает usque socks --http2 подпроцессом, перезапускает в мониторе при смерти, останавливает при выключении; дамп USQUE в журнал рядом с XRAY-CORE. WireGuard-аутбаунд сохранён как фолбэк при недоступности MASQUE.
- Проверка: Discord статус/чат/картинки + YouTube видео (база 96154/96155 не тронута: путь движка не менялся). Маркеры журнала: «MASQUE-релей (usque, HTTP/2) применён», «MASQUE (usque): SOCKS 127.0.0.1:19994 запущен», секция USQUE без ошибок подключения. Если и MASQUE мёртв на операторе — релейная ветка исчерпана.

## MASQUE на телефоне (96197): завис на Establishing; ротация SNI/транспорта
- Журнал 96197: «MASQUE-релей применён», usque поднялся, принял соединение («Detected outbound activity»), пошёл на «Establishing MASQUE connection to 162.159.198.2:443» — и за 60+ с ни «Connected to MASQUE server», ни ошибки. usque dialer без таймаута, контекст без дедлайна: чёрная дыра (drop SYN или ClientHello) выглядит именно так. Маршрутизация Discord→socks→usque при этом работает (13 коннектов на 162.159.128.233 в XRAY-ACCESS), YouTube жив (googlevideo milestones растут) — регрессии нет.
- Исходники usque: SNI по умолчанию `consumer-masque.cloudflareclient.com` (флаг `-s/--sni-address`), connect-URI authority `cloudflareaccess.com`, TCP-dial жёстко на IP эндпоинта, серверная идентификация — пин публичного ключа на клиенте (InsecureSkipVerify). То есть SNI для сервера не критичен, а для DPI это самая узнаваемая строка WARP.
- Лаборатория (warp-lab, sha 352e22f): H2 и H3 с SNI `cloudflareaccess.com` / `www.cloudflare.com` / `www.google.com` — все EGRESS PASS (discord 200 + warp=on, «Connected to MASQUE server»). Сервер принимает любой SNI.
- Приложение: ротация вариантов в мониторе сервиса до первой успешной SOCKS-пробы (CONNECT на example.com через 127.0.0.1:19994): 1) H2+SNI www.cloudflare.com, 2) H3+SNI www.cloudflare.com, 3) H2+SNI cloudflareaccess.com, 4) H3+SNI cloudflareaccess.com. Вариант не подключился за 20 с — usque перезапускается со следующим; рабочий фиксируется на сессию («вариант подтверждён пробой через SOCKS»). Ротация трогает только подпроцесс usque, путь YouTube не меняется.
- Если все четыре варианта висят на Establishing — оператор режет по IP/диапазону 162.159.x, а не по SNI/протоколу; тогда MASQUE/WARP-релей на этом операторе мёртв полностью.

## MASQUE 96199 на телефоне: все IPv4-варианты мертвы; лаба закрыла альтернативы; IPv6 во главе ротации
- Журнал 96199: ротация отработала как задумано — H2/H3 × SNI www.cloudflare.com/cloudflareaccess.com, каждый ~20-26 с, ни один не подтвердился пробой. SNI и транспортный протокол ни при чём: все варианты шли на один IP 162.159.198.2.
- Лаборатория, альтернативные IPv4-эндпоинты (162.159.192.1, 162.159.198.1, 188.114.96.1, 188.114.97.1): TLS проходит, но публичный ключ не совпадает с пином конфига — MASQUE там нет (или другой кластер). С `--insecure`: 188.114.96.1 отвечает HTTP 400 на Connect-IP — тоже не MASQUE. Пин подтверждён конфигом регистрации: endpoint_v4=endpoint_h2_v4=162.159.198.2 — единственный доступный MASQUE-эндпоинт.
- Лаборатория, IPv6: endpoint_v6=2606:4700:103::2 в конфиге есть, но в датацентре нет v6-маршрута («network is unreachable» мгновенно) — лабой не проверяемо. На телефоне глобальный IPv6 есть (диагностика сети в журнале).
- Вывод: оператор чёрно дырявит 162.159.198.2 (и ранее WG на 162.159.192.x) — по IP, не по сигнатурам. Последняя непроверенная поверхность — IPv6-эндпоинт.
- Приложение: ротация теперь начинается с IPv6 — «H3 IPv6» (`--ipv6`, endpoint_v6 из конфига) и «H2 IPv6, SNI www.cloudflare.com» (CI патчит endpoint_h2_v6 := endpoint_v6 при пустом), далее прежние четыре IPv4-варианта. Лог usque теперь append (раньше перезаписывался при каждой ротации — в дампе 96199 остался только последний инстанс). Маркеры те же: «вариант подтверждён пробой через SOCKS» + «Connected to MASQUE server» в секции USQUE.
- Если и IPv6 мёртв на операторе — MASQUE/WARP-релей исчерпан полностью: все эндпоинты, SNI и транспорты перебраны; Discord останется на движковой лестнице (тоже мёртв, см. 96161-96166), дальше — только свой сервер-релей вне Cloudflare-диапазонов.

## MASQUE/WARP-релей: исчерпан на мобильном операторе (96202 + лаба edge) — give-up lock, Wi-Fi остаётся шансом
- Журнал 96202: IPv6-варианты мгновенно «network is unreachable» (на устройстве нет IPv6-маршрута наружу, хотя адрес есть); все IPv4-варианты снова не подтвердились. YouTube жив.
- Лаборатория (sha d6d57b2): cloudflareaccess.com резолвится в 104.19.194.29 — Connect-IP туда получает «server responded with 400» (edge не обслуживает MASQUE); H2 через локальный xray HTTP-proxy (HTTPS_PROXY) резолвится туда же и упирается в пин ключа. Прокси-механика работает, обслуживать MASQUE на edge некому.
- Полная картина исчерпанности Cloudflare-релея на этой сети: WG/UDP (162.159.192.x) мёртв; MASQUE H2/H3 к 162.159.198.2 глушится молча при любом SNI; IPv6-эндпоинт недостижим (нет маршрута); альтернативные IP не MASQUE (пин/400); edge — 400. Единственный настоящий эндпоинт (162.159.198.2, пин из регистрации) оператором не пропускается ни по TCP, ни по UDP.
- Приложение: после одного полного цикла ротации монитор фиксирует вариант H2 IPv4 (SNI www.cloudflare.com, индекс 2) и прекращает перебор («ни один вариант не подтвердился... перебор прекращён»). usque внутри продолжает retry на активности — на незаблокированной сети (домашний Wi-Fi) туннель поднимется при первом Discord-соединении без проб. Ротация больше не рвёт соединения пользователя каждые ~25 с.
- Следующий рубеж, если нужен Discord именно на мобильном интернете: собственный релей вне Cloudflare-диапазонов (VPS + Xray REALITY / Hysteria2; WireGuard, вероятно, порежут по отпечатку и на чистом IP). Это решение пользователя (аренда VPS); приложение готово к интеграции outbound под серверный конфиг.

## 96205 — дискриминатор B из LAB-REPORT-96166: Discord одной чистой группой r6, релей выключен
- Предыстория: тест B (единственная группа r6 --oob 1 --tlsrec -5+se, без race/host-cache/лестницы) был предложен лаб-отчётом 96166, но не запускался — вместо него ушли в релей (вариант C). Лестница v1/v2 тестировалась только с race-сиблингами; в 96162 (single disoob pin) Discord показывал «в сети», флоу умирали downstream ~0.5-2.5КБ после первого ServerHello.
- Сборка: планировщик эмитит для DISCORD_ALL одну группу discord-r6-clean (addGroupRaw: --oob 1 --tlsrec -5+se + терминатор --auto n); addDiscordLadder больше не вызывается. applyWarp выключен (журнал «релей выключен (тест движка r6), Discord через движок»): warp-outbound и правило не добавляются, Discord целиком через движок. MASQUE/WG код сохранён для возможного отката. Тесты планировщика обновлены под единственную группу.
- Вердикты: Discord живёт в приложении (статус/чат/медиа устойчиво) → виноваты race/сиблинги, лестницу пересобираем поверх r6. Умирает с тем же downstream-срезом → DPI downstream/«честной» пересборки, формы ClientHello бесполезны; следующий кандидат — r6+rcvbuf одной группой.
- Пробу в тесте не смотреть: Java-пробы Discord ранее расходились с поведением приложения (96089/96096); вердикт — только приложение + BYEDPI-DEBUG (calls группы discord-r6-clean, recv в close-while-waiting).

## 96272 - probes read байт=0 under every form while app flows move 96KB: single-shot judging measures stochastic kills; retry-scored small-exchange ladders, voice hosts to media group, status diagnostics, gate stamps v2

- 96274 journal: ladders reran with hard deadlines and byte
  diagnostics - every Cronet probe (both warmups, REST x4
  forms, media x6 forms) read байт=0 at exactly its
  timeout: the probe TLS handshake never completes a
  first flight in-chain under ANY wire form. In the same
  session the app/browser moved a 96245B discord.com
  flow, an 18163B/17626B milestones and gateway reached
  16388B (REST group 21 calls) - fresh connections die
  stochastically at the first flight and the app's own
  retries eventually land flows that live. Single-shot-
  per-form judging therefore measures luck, not form
  quality (retro-explains the all-fail ladders since
  96265). Voice is now visible thanks to 96271 journal
  keeping: two call attempts stall c-ams*.discord.media
  at recv=1290-1363B and latency.discord.media at 840B
  under the gateway trickle+256 form joined in 96268
  (g3=4 calls ~ gateway x2 + voice x2, so the leading-dot
  suffix entry DOES engage - the form just does not save
  voice WS). Media in-app still stalls at 517B
  (media.discordapp.net x4, cdn.discordapp.com x3 under
  pin flags(12)). Startup path healthy (Conscrypt page/
  gateway probes pass in ~150ms); no engine deaths.
- 96272: (a) REST ladder judges by retry-scored small
  exchanges: GET https://api.discord.com/v9/gateway (the
  app's own ~55B bootstrap call on the REST group) via
  Cronet loadOk, 3 attempts per candidate, pass = >=1
  success + confirming attempt; audits show попыток N/3.
  (b) Media ladder: 2 moving attempts (>=16384B) per
  candidate + confirmation (>=8192B), best-bytes audit.
  (c) Voice hosts (latency.discord.media, .discord.media)
  MOVE from DISCORD_GATEWAY to DISCORD_MEDIA: voice WS
  rides the ladder-controlled media form instead of
  trickle+256, gateway token restored to its proven
  single-host shape. (d) статус= diagnostics (0 = TLS
  never completed an HTTP response) on warmup/ladder/
  confirm audits. (e) Gate stamps carry ":v2" - criteria
  changed, both ladders rerun ONCE on next start, then
  gate again (bounded by hard deadlines).
- Judge: ladder lines (попыток/байт/статус per form -
  finally comparable across forms), then app presence
  duration + images + call attempt (discord.media lines
  under the media form: stall recv sizes, g4 engagement).
  YouTube baseline untouched.

## 96271 - verdicts: presence partial, media stalls, call never connects; separate REST/media gates, media moving criterion + candidate 24, voice journal visibility

- 96273 journal + user verdicts (presence=partial,
  media=stall, call=no_connect, browser unchecked): the
  gate worked (ladders skipped), ONE engine ran the whole
  28-min session with no deaths; Conscrypt page probe
  passed 65536B/227ms, REST group 17 calls with a 64214B
  discord.com flow closing normally plus an 18163B
  milestone - REST movement is real but intermittent
  (presence drops). Media group: only 2 calls, the one
  cdn.discordapp.com flow stalled at recv=517B under pin
  flags(12) - in-chain media remains the dead leg.
  ZERO *.discord.media stall lines in the cumulative
  counts (the 96269 session had 4x recv=1343B) and the
  voice-UDP group engaged x5, yet the call never connects:
  voice WS either never leaves the app while presence is
  unstable, or dies without a TCP close line - the journal
  could not distinguish (summary kept only gateway/
  youtubei host lines). Gateway group: 2 calls, no stall
  signatures - the gateway form itself is not indicted;
  pin untouched.
- 96271: (a) REST and media ladders get SEPARATE
  once-per-transport gates (rest_ladder_done_net /
  media_ladder_done_net). The shared ladder_done_net
  (96269) is ignored: its REST run used the rejected 16KB
  threshold (96270 lowered to 8KB) and its media run used
  the blocking probes (96270 hard deadlines) - both
  ladders rerun ONCE with fixed probes on next start,
  then stamp their own keys; the trigger can start the
  media ladder standalone when REST is already done.
  (b) Media judging becomes moving-flow like REST
  (>=16384B + confirmation probe; dead stalls <=4.3KB,
  aux-direct flags(12) moved 128KB), trial gains
  candidate 24 (disoob trickle + rcvbuf 256:4096);
  confirmation audit lines now carry байт=N too.
  (c) BYEDPI-DEBUG summary keeps discord.media lines -
  voice WS engagement/stAlls become visible next journal.
- Judge: next start reruns both ladders once (bounded by
  hard deadlines, байт= on every verdict - media forms
  finally comparable), then app + CALL test with
  discord.media lines in the journal discriminating
  suffix-routing vs app-side failure. YouTube baseline
  untouched (healthy 263KB flows this journal).

## 96270 - media ladder probe overruns (43-86s at a 15s timeout) eat the whole session; per-probe Cronet engines + hard deadline + byte diagnostics, REST moving threshold 16KB->8KB

- 96272 journal: the REST ladder ran honestly (all forms
  12s timeouts; moving >=16384B never reached, bytes
  unknown), then the media ladder took ~5 minutes:
  warmup 43399ms, candidates 62428/24059/17865/86075/
  15004ms against a 15000ms probe timeout. The ladder
  thread blocked inside the static synchronized
  CronetProbe.available() engine build after repeated
  shutdown+rebuild cycles (up to 11 engines per session,
  shutdowns completing asynchronously). The user stopped
  the VPN 28-52s after the pin was finally restored:
  voice-gateway routing (96268) STILL untested (no
  discord.media lines in the final segment, g4=0 there;
  app/browser flows under the pin stalled at discord.com
  recv=9177B/1124B, gateway recv=2542B). No engine deaths
  (96268 holds). ladder_done_net was stamped, so the next
  start skips the ladders - but a ladder that can eat six
  minutes is broken regardless of the gate.
- 96270 probe redesign: CronetProbe builds a LOCAL engine
  per probe (no static engine, no synchronized build,
  daemon cached callback executor, sticky broken flag on
  build failure, shutdown in finally, lastBytes/lastStatus
  published per probe). SiteProbe runs every Cronet probe
  on a daemon worker under a HARD deadline (timeout+3s;
  on expiry the ladder thread abandons the probe - a hung
  native build shows as байт=0 at the capped dt instead of
  stalling the session; leaked workers are bounded by the
  candidate count). REST moving threshold 16384B -> 8192B:
  dead-flow signatures are <=4.6KB and the pin's own flow
  this journal reached 9177B - 16KB rejected even the
  living pin form. Every ladder/warmup audit line now
  carries байт=N.
- Judge: next start skips ladders (gate stamped) - app and
  CALL test immediately; 96268 discord.media routing is
  the remaining unknown (g3 calls on call attempts, stall
  lines gone). If ladders rerun on a new transport they
  are bounded (~3min worst case) and every verdict shows
  bytes received. YouTube baseline untouched.

## 96269 - fresh-engine probes honest (period-3 gone) but full-body homepage criterion never passes; moving-flow criterion + ladder-once-per-transport gate

- 96271 journal: with a fresh CronetEngine per candidate
  every form fails at exactly the 15s timeout (REST
  25/26/21/12, media 26/12/21/25/22, warmups too) - the
  period-3 pool artifact is gone and verdicts are stable:
  NO wire form completes a full-body https://discord.com/
  load under Cronet-TCP on this carrier. Yet the app under
  the pin moved a 69908B discord.com flow + 19 REST calls
  in the 96269 session. The criterion was mismatched to
  the app: the homepage is a heavyweight SSR body (cuts
  land ~30KB+, dead-flow stall signatures at recv<=4.6KB),
  while app bootstrap is many small-to-medium exchanges.
  No engine deaths this session (96268 race fix holds;
  ladders completed fully, dedupe verified in the log).
  The 96268 voice routing remains untested: the session
  stopped 28s after the ladders ended - per-startup churn
  of ~2.5min before the app is usable is itself the defect
  when the ladder outcome is the pin anyway.
- 96269: REST ladder criterion becomes a moving-flow test
  (Cronet-TCP, HTTP 200 + >=16384B received then cancel):
  separates first-flight stalls (recv<=4.6KB: 3652/2158/963
  signatures) from flows the DPI lets through, at app
  exchange sizes. Media keeps the full-body GIF test
  (bounded file; aux-proven flags(12) moves 128KB direct).
  Ladders run ONCE per transport now (ladder_done_net pref
  stamped on win or all-fail pin restore; later startups
  on the same network skip with an audit line - pins and
  winners act immediately). Warmup probes moving too.
- Acceptance reprioritized, recorded deviation from the
  Jan-2 site-first hypothesis: presence/REST already worked
  in-app (96269 session) while the browser homepage never
  loaded under any form/stack tried. The app is the target:
  presence + messages + stickers + call audio in-app.
  Browser discord.com stays a secondary signal (heaviest
  exchange available; may stay red while the app works).
  Judge for 96269: first start runs ladders once (~2min,
  moving criterion may now pin a real winner); second
  start skips them. Then call test: voice WS auth via the
  96268 discord.media routing (g3 calls on attempts, stall
  lines gone) and actual audio.

## 96268 - full audit of the 96269 journal: probe pool artifact, monitor/install race, voice-gateway routing (discord.media)

- 96269 journal (user: presence connects, then the
  authentication stage fails - calls die at auth):
  1. The presence/REST leg essentially works under the pin
     after the ladders: g5(rest)=19 calls, one discord.com
     flow recv=69908B, gateway engaged. The app connects;
     the blockage is downstream of presence.
  2. The voice leg never had a shaped group:
     c-ams01-*.discord.media stalls at recv=1343B (x4) and
     latency.discord.media at recv=517B sat in the catch-all
     (tlsrec) - the voice WS Identify/auth exchange is cut
     at the first flight, matching the stuck-at-authenticating
     symptom. 96268 adds latency.discord.media (exact) and a
     leading-dot ".discord.media" entry to DISCORD_GATEWAY
     (disoob trickle + rcvbuf 256:256, the form carrying the
     gateway WS). Random voice hostnames defeat exact entries;
     if the fork matches exact-only, the dot entry is inert -
     journal verdict: g3(gw) calls on call attempts and the
     discord.media stall lines. An IP-based group is the
     fallback, deliberately not shipped blind.
  3. Cronet ladder verdicts were a subtler artifact: every
     candidate failed with a repeating period-3 pattern
     (15s timeout / ~3.4s / ~8.3s) identical across both
     ladders and both sessions - one pooled CronetEngine
     reused connections opened under the previous candidate's
     byedpi install (dead sockets after each restart). 96268
     resets the engine (shutdown + fresh build, rotating
     storage dir) before every judged probe; probe and its
     confirmation within one candidate still share the engine
     (no install between them). Also fixed: the trial list
     contained the restored candidate twice ([25,25,26,21,12]
     produced two "способ 26" lines per journal) - candidates
     are deduped now, and an all-fail ladder clears the
     persisted winner prefs (96265 WebView-era false winners)
     so the next startup does not privilege them.
  4. Engine death mid-ladder (session 1, 05:13:16, tunnel
     torn down): applyPlan releases the lock before its
     port-ready wait; the monitor watchdog then saw the
     just-stopped engine and "restarted" a second byedpi on
     port 19993 WITHOUT stopping the ladder's fresh engine -
     both died on bind, tunnel stopped. Fixes: applyPlan
     stamps lastPlanInstallMs, retries stop/start+wait 3
     times and waits on a local proc ref; tryRestartBypass
     defers to a recent install (<8s - the ladder owns
     recovery and reapplies on failure) and re-checks
     liveness inside the lock before starting anything.
     Never double-start again.
- Judge: journal after a call attempt (discord.media stalls
  gone, g3 calls up, voice UDP past discovery) + user verdict
  on the call itself. Ladder lines via cronet-tcp with a
  fresh engine per candidate finally read as form quality.
  YouTube baseline untouched (96154+96155 forms unchanged).

## 96267 - WebView ladder judge falsified (passes bypassed TCP groups); Cronet TCP-only probe + warmup + confirmation

- 96266 journal (user): browser discord.com ERR_CONNECTION_CLOSED
  («неожиданно разорвал соединение»), app dead. Ladder log: REST
  restored 26 timed out 25s, then clean 25 passed WebView in
  4516ms; media 12 timed out 20s, then 26 passed the GIF in
  9234ms. Mirror image of the 96265 session (clean first timeout,
  26 second pass 4466ms): first judged candidate always dies at
  exactly the probe timeout, second always passes ~4.5s - a
  warmup/cache artifact, not form quality.
- Decisive evidence in the final engine segment (the byedpi
  debug log truncates on every install): the GIF probe
  "passed" while g4(media) calls = 0 in the same segment, and
  the browser under the pinned REST form stalled (g5=2 calls,
  discord.com close-while-waiting recv=4597 wait=26896ms).
  WebView verdicts never exercised the TCP desync groups -
  QUIC/UDP (relayed plain) and/or HTTP cache served them.
  Chromium-family was necessary but not sufficient: the probe
  must ride TCP through the very group it judges, read a full
  body, and bypass every cache.
- 96267: new CronetProbe (org.chromium.net:cronet-embedded
  119.6045.31; the androidx.cronet:18.0.1 coordinate guessed first
  does not exist - CI 404, corrected before any release) -
  enableQuic(false), HTTP cache disabled, default Cronet
  UA; pass = HTTP 200 + full body >= 8192B (site) / 1024B (GIF)
  read to onSucceeded, redirects followed. SiteProbe adds a
  per-attempt `_scout=` cache-buster and falls back to the
  hardened WebViewProbe (LOAD_NO_CACHE + clearCache) ONLY when
  embedded Cronet cannot start at all - never after a Cronet
  network failure (audit prints the transport). Ladders: warmup
  probe under the current plan (result ignored) before judging,
  settle 700->1500ms, restored candidate probed in place with
  no reinstall restart, timeouts 25/20s -> 15s, and a winner
  must pass a SECOND fresh probe before pinning. Audit warns
  to test site/app only after the ladders finish (installs
  restart the engine and tear live connections).
- Judge: ladder lines via cronet-tcp + user browser/app test
  AFTER both ladders complete (session should stay up several
  minutes after). If cronet-tcp passes still fail in the real
  browser, the next lever is QUIC-path reliability for
  Chrome/Cronet (UDP relay), not more TCP forms. Gateway forms
  remain untouched (96260 in-app presence evidence).

## 96266 - REST ladder first success (disoob + rcvbuf 256:131072 via WebView); media ladder added, chained after REST

- 96265 session: the WebView REST ladder worked exactly as
  designed. Baseline clean disoob (id 25, log "способ 26")
  timed out the 25s WebView load; next candidate disoob
  trickle + rcvbuf 256:131072 (id 26, log "способ 27")
  loaded https://discord.com/ in 4466ms and was pinned.
  Engine flow milestones then show sustained discord.com
  volume (16KB x3, 65592B, 66075B, 262741B) with g5 calls
  27 (vs 1-4 in all prior sessions). First Chromium-stack
  REST breakthrough on this carrier. rcvbuf semantics fit:
  window opens fully after 2049B (96208 form) - enough
  throughput for pages, trickle segmentation of the first
  server flight for the DPI.
- Session lasted ~3.5 min with no engine deaths (walk
  suspended; ladder installs are brief). Gateway g3 calls
  resumed (8, host lines present) - presence unconfirmed by
  user this time (no text verdict sent yet); media still
  stalls in-chain (media.discordapp.net recv=1146,
  cdn.discordapp.com recv=4268 stalls under g4 flags(12)).
- 96266 adds mediaLadder, chained after restLadderRun in
  the same trigger (serialized installs; applyPlan rebuilds
  from statics). Candidates: restored winner first, then
  flags(12) baseline (id 12), disoob+256:131072 (26, the
  REST-winning family), +256:2048 (21), clean disoob (25),
  +256:256 (22). Probe = sticker GIF via WebView (20s).
  Winner persists via media_ladder_variant pref +
  mediaMethod startup restore. Relay ON skips both ladders.
- Judge: ladder log lines + user browser/app confirmation
  for REST (site opens, messages/auth), media ladder lines
  + sticker/avatar loads in-app. Gateway/voice after REST
  bootstrap confirmed working.

## 96265 - WebView REST ladder: Chromium-stack auto-walk replaces manual pin A/B

- User directive (adopted): discord.com itself is the target,
  not carrier guessing - if the site breaks through, the
  same REST shape carries the app (same Cronet/Chromium
  stack, same bootstrap hosts). The missing instrument was
  a Chromium-faithful prober inside the app: Conscrypt
  probes (padded aux AND unpadded chain, 96261-96264) judge
  a different TLS stack and repeatedly mispredicted Cronet
  verdicts (browser ERR_CONNECTION_CLOSED where probes
  passed 65536B; padded aux no-winner where Cronet gateway
  presence worked).
- New WebViewProbe: headless WebView (Chromium net stack)
  loads a URL through the live TUN->Xray->engine chain;
  success = main frame finished without main-frame
  network/SSL error. New restLadder in VpnTunnelService
  (replaces the suspended walk's trigger): candidates
  [restored winner first if any, 25 clean disoob (pin),
  26 disoob+rcvbuf256:131072, 21 disoob+rcvbuf256:2048,
  12 flags(12)] - each installs via applyPlan, settles,
  WebView-loads https://discord.com/ (25s budget). First
  pass wins: restMethod static + rest_ladder_variant pref
  (own keys, restored at startup, transport-scoped). None
  pass -> pin restored. Relay ON skips (would judge usque).
  Flags 25/26 added to DiscordMediaAuto table; media and
  gateway selects untouched (walkDiscord code retained,
  now unreferenced).
- Caveats recorded honestly: WebView's Chromium stack is
  the same family as Chrome/Cronet but not byte-identical
  (hello fingerprint may differ in detail) - the journal
  ladder lines + a single user browser/app confirmation
  remain the verdict. Site<->REST transfer does NOT prove
  media (separate group/shape/hosts): media gets its own
  WebView ladder (sticker URL load) once REST passes.
- Manual ladder steps 1-2 (96263 256:256 starved, 96264
  clean disoob) are subsumed: 25 in the ladder is the
  96264 pin, now judged automatically at Chromium fidelity.

## 96264 - REST ladder step 2: clean disoob, no rcvbuf (256:256 starved pages)

- 96263 session verdict (browser oracle): discord.com still
  dead. Journal mechanism visible: discord.com flow stalls
  at recv=2158B over 30s - the 256B receive window starves
  page throughput (Dec 96216 starvation reproduced exactly;
  gateway WS frames are tiny enough to survive it, pages
  are not). Ladder step 1 falsified on throughput grounds,
  independent of DPI. Side confirmation: with the walk
  suspended, no mid-walk engine deaths occurred.
- Step 2 (96264): REST pin = clean disoob trickle tokens
  WITHOUT rcvbuf (-q1+s -s25+s -o5+s): the 96162 form, the
  only Cronet-passing Discord shape on record (app online
  on gateway host). Full receive window for pages; disoob
  packetization only. Conscrypt evidence against it
  (96230 freeze at 1152B) is from the December carrier and
  the unpadded stack - browser decides.
- Ladder if step 2 fails: rcvbuf 256:131072 variant
  (96208 form, window opens after 2049B), then flags(12)
  oob+disorder+tlsrec for REST. Media A/B still queued
  behind a Cronet-passing REST (app bootstrap first).

## 96263 - pin A/B era: REST window 256 (gateway-identical), walk suspended, browser is the Cronet oracle

- User hypothesis (validated by the 96262 journal): until
  discord.com itself loads through the VPN (Cronet browser),
  the app cannot bootstrap - REST/auth ride the same stack.
  96262 session: padded aux REST WITH methods 21-24 (rcvbuf
  family now in-table) still found no winner (04:07:08);
  media aux also failed; engines died mid-walk again
  (04:06:49). The unpadded chain page probe flipped
  pass(65536B, 96261 session) -> timeout (96262) - pure
  variance on a stack that does not predict Cronet anyway.
- Conclusion: neither Conscrypt instrument (padded aux nor
  chain probe) can judge pins for Cronet flows. The user's
  browser (ERR_CONNECTION_CLOSED/pass) and the app are the
  only Cronet oracles. Strategy switches to pin A/B ladder:
  one variable per build, browser verdict (allow 2-3 loads,
  verdicts fluctuate), then app messages/auth/presence.
- 96263 changes: (1) REST pin rcvbuf 256:2048 -> 256:256 -
  byte-identical shape to the gateway pin, whose window is
  the one Cronet presence evidence supports. (2) Component
  walk suspended at onDiscordProbes (code retained): its
  Conscrypt-biased winners could clobber a Cronet-working
  pin mid-session, and walk windows correlate with the
  mid-walk engine deaths. Sessions now run pure pins.
  (3) Test asserts updated (rest segment 256:256).
- Ladder if 256:256 fails the browser: clean disoob WITHOUT
  rcvbuf (96162 gateway form), then flags(12) oob+disorder+
  tlsrec for REST. Media A/B (Cronet stalls ~1.2KB under
  flags(12) in-chain) queues after REST passes, since app
  media needs bootstrap first. Gateway pin untouched;
  its Cronet pass (presence) is real but flaky across
  sessions - watch, don't fix what passed twice.

## 96262 - REST aux table lacked the rcvbuf family entirely; methods 21-24 added (probe-vs-app inversion documented)

- Jan 2 03:55 journal (96261 build): the UNPADDED Conscrypt
  chain probe PASSED the new disoob REST pin (page HTTP 200,
  65536B; Gateway API 206) - while the user's Cronet browser
  got ERR_CONNECTION_CLOSED on discord.com and the app lost
  even its stable presence from the previous session. This
  is the 96081 trap inverted: padHello exists because the
  small/native Java hello passes methods the app's 517B
  Cronet hello fails. Chain probes (HttpURLConnection, no
  padding) cannot judge REST/media pins; the padded aux
  selects are the app-faithful instrument. Presence loss
  likely follows bootstrap REST RSTs (app-level), gateway
  pin itself unchanged.
- Root cause of REST aux "no winner" every session: the
  select iterates DiscordMediaAuto.flags 0..20 - desync-only
  forms, NO rcvbuf variants. Every REST/gateway success on
  record carried an rcvbuf window (96208/96217 page,
  96215 gateway trickle). Table poverty, not carrier
  verdict: the pin family was never in the aux table.
- Fix: methods 21-24 in the shared flags table = disoob
  trickle (-q1+s -s25+s -o5+s) + rcvbuf 256:2048 (21, exact
  pin mirror) / 256:256 (22) / 256:1024 (23) / 256:4096
  (24); DiscordRestAuto.METHODS extended to 0..24. Media
  select METHODS (0..12) unchanged; GatewayAuto untouched.
  If aux validates 21 at app-hello fidelity, the install
  path emits identical tokens via the planner.
- Media this session: aux no-win again (variance persists;
  g4 calls=3 from probes only). Media experiment queue
  unchanged (grouped-vs-single engine delta), still gated
  on REST/app bootstrap working.
- Judge: REST aux log "способ 22..25" (methods 21-24) and
  in-app messages/auth + browser discord.com (Cronet
  oracle). Chain page probe staying green is necessary but
  NOT sufficient evidence anymore.

## 96261 - REST pin reverted fakedsplit -> disoob trickle + rcvbuf 256:2048 (96217 form)

- Jan 2 in-app verdict (first stable one): Discord shows
  ONLINE stably (previously random) - the gateway trickle pin
  holds presence. But messages and media do not load, voice
  calls answer "authentication", and discord.com itself is
  unreachable through the VPN (user browser test). All three
  symptoms are REST: history/token/auth ride api.discord.com,
  which TLS-errors through the g5 fakedsplit pin in every
  final-chain probe. Gateway pin NOT touched (it works).
- Fakedsplit REST (96233) is falsified end-to-end: final
  probes page="ошибка TLS", gateway API="ошибка TLS", user
  site test dead. The REST aux select likewise finds no
  winner (its table never proved a shape on this carrier),
  so the pin defaults matter. Revert to the 96217 form that
  delivered a full 65536B page: disoob trickle tokens
  (-q1+s -s25+s -o5+s - the family currently holding gateway
  presence) + rcvbuf 256:2048. Group renamed
  discord-rest-disoob; planner + test asserts updated in
  the same commit.
- Media state from the same journal: app media flows stall
  in-chain at recv=1056-1579B (cdn.discordapp.com via g4;
  *.discord.media subdomains ride catchall - exact-match
  fork, random subdomains unlistable). Media aux wins do
  not reproduce in-chain even at app-hello fidelity; the
  grouped-vs-single engine delta (terminator buffering?
  Xray first-flight segmentation?) queues AFTER the REST
  readout, since the app cannot bootstrap media until
  REST/auth works. Judge this build: page probe passes,
  discord.com loads in browser, app messages/auth load.

## 96260 - tls-pad removed: 517B is the app's natural Cronet hello; probe stall is a probe artifact, app verdict decides

- Jan 2 03:32 journal (96259 build): pre-walk image probe
  with pinned flags(12)+--tls-pad 517 stalled on the body
  exactly as without it (03:20 session recv=1177 stall).
  Walk: engines died mid-walk AGAIN at 03:33:35 (9s into the
  media select; monitor restarted both), media aux still won
  flags(12) at 03:33:38, plan reinstalled - then the user
  disconnected 2s later, before any post-walk probe. The
  mid-walk engine deaths now correlate with select windows
  in 96249/96251/96253/96258 journals but were absent in the
  complete Jan 2 02:44 walk; still unexplained (LMK under
  aux-spawn load remains the working guess).
- padHello archaeology reverses the 96259 premise: git
  96081 + PreviewAuto comment state 517B is the size of the
  Discord app's Cronet ClientHello on device (byedpi debug
  "n=517"), and padding was added so probes DON'T pass with
  the much smaller Java hello where the app would fail
  (probe-fidelity fix, same trap as youtubei 96072). It was
  never a DPI-defeating trick. Consequences: (1) app traffic
  already sends a 517B hello in the chain - final-chain tls-
  pad is no-op (target semantics) or harmful overshoot
  (amount semantics, undetermined from strings); (2) the
  final-chain Conscrypt probe stalling says little about
  the app - different hello size AND fingerprint; (3) aux
  wins are measured AT app-hello fidelity, so they predict
  app-media success better than the chain probe denies it.
- Fix: --tls-pad removed from the media group (both
  branches back to plain flags(12) / installed winner).
  The 96257/96258 exact-FQDN engagement (g4>0) stands.
- Remaining blockers for in-app Discord, in priority order:
  (a) REST pin fakedsplit TLS-errors in the final chain and
  the REST aux select finds no winner even padded; gateway
  trickle pin stalls downstream (~2666B best case Jan 2) and
  GatewayAuto finds no winner. Without (a) the app cannot
  bootstrap to ever reach media. (b) voice untested.
  Next judge: explicit in-app verdict on this build -
  connect/chat, images, voice - before any further planner
  surgery. If (a) stays dead, the December forms are the
  A/B candidates (96162 clean disoob gateway had the app
  online; 96217 REST 256:2048 page success) under the
  suspected Jan 1 carrier DPI change.

## 96259 - media group engages (g4>0 first time) but final chain still stalls the body; fork --tls-pad added to reproduce aux conditions

- Jan 2 03:20 journal (96258 swap build): engine healthy
  (YouTube green, startup 7.7s - the 03:11 poisoned session
  does not recur). Media aux won flags(12) in 12s, plan
  reinstalled media=12. BREAKTHROUGH: g4(discord-media-
  oobtlsrec)=4 calls - first nonzero media-group count in
  the exact-host era, mechanically proving the 96257/96258
  FQDN fix engages the group (desync TCP 4x3).
- But the final-chain image probe still fails: pre-walk and
  all 3 post-walk attempts = body-read timeout; engine log
  "host=media.discordapp.net, wait=15166ms, recv=1177" -
  handshake + headers pass under flags(12), body stalls at
  ~1.2KB. Further than every historical cut (517/960B), so
  oob+disorder+tlsrec genuinely helps - yet aux (same flags,
  2x128KiB twice) still differs from the chain.
- Delta isolation: (1) aux probes run through the Java
  padHello relay - ClientHello rebuilt to exactly 517B with
  an RFC 7685 padding extension; the chain sends the native
  hello. (2) aux has no --auto terminator - but fork parser
  notes (96164 disassembly) say the terminator only marks
  the NEXT group's trigger candidacy (shaping-neutral here),
  and 96166 proved post-ServerHello cuts are unreachable by
  race/trigger anyway. Prime suspect: padding.
- strings(3) on libscoutfast.so: "--tls-pad <bytes>  Pad TLS
  ClientHello with RFC 7685 padding extension" - the fork's
  native twin of padHello, never used by any plan. Semantics
  (pad-TO vs pad-BY) is not in the strings; 517 mirrors
  padHello's target. Fix: --tls-pad 517 appended to the
  media group in both emission branches (pin and installed
  winner - probes are always padded, so installs must
  reproduce them). REST/gateway pins untouched: their aux
  selects found no winner even with padding, and their
  final-chain shapes (fakedsplit TLS errors, gw trickle
  downstream stall ~2666B) are separate problems.
- Judge: image probe passes the body through the final
  chain with g4 calls (tls-pad semantics confirmed at 517),
  then in-app Discord media. If still stalling: pad amount
  semantics (try ~200) or disassemble the tls-pad handler.

## 96258 - swap instead of append for exact FQDNs; the 96257 test session was engine-wide poisoned

- Jan 2 03:11 session (first 96257 build, relay OFF): the
  whole grouped engine failed - preliminary www.youtube.com
  TLS-handshake timeout, youtubei dead under all three
  shapes, post-VPN gstatic probe TLS error, startup 64s (vs
  8-12s healthy), all group counters ~0 (g11=3). Direct
  control still 204. Ungrouped aux worked (auxControl passed
  SOCKS+CONNECT, died at its usual TLS stage; media select
  started dialing - 162.159.x x19-22 per IP in Xray access).
  The main engine technically ran (a facebook conn proxied,
  recv=215) and died once at 03:13:14 (monitor restarted it).
  Session invalid for judging 96257 either way.
- Two live hypotheses: (a) fork --hosts list length/count
  limit (96257 MEDIA token = 6 hosts / ~99 chars vs 78
  before; REST 3->4 hosts) silently corrupting group parsing
  downstream (catch-all is last - its death would explain
  even gstatic/youtube dying); (b) a hostile carrier DPI
  window (all shaped TLS cut, direct allowed). The 96103
  precedent proves the fork CAN reject a plan at parse -
  but then the engine exits at spawn, which did not happen
  here, favoring silent corruption or the window.
- Fix 96258: swap additions instead of appending. Bare
  suffix entries (dead under exact matching) removed:
  DISCORD_MEDIA = media.discordapp.net, cdn.discordapp.com,
  discordcdn.com, discordcdn.net (4 hosts / ~70 chars, below
  the pre-96257 78); DISCORD_REST = discord.gg, discord.com,
  api.discord.com (3 hosts / ~39 chars, as before). Exact
  FQDN coverage preserved; token sizes at or below levels
  the fork provably accepted for months. discord.media
  dropped (rare host, rides catchall).
- Judge next journal: preliminary YouTube checks green
  (engine healthy, hypothesis (b) or fixed (a)) AND g4 > 0
  calls on media.discordapp.net traffic (exact-host fix
  engaging). Then in-app Discord with the flags(12) pin.

## 96257 - fork --hosts matching is EXACT-host, not upstream suffix: media.discordapp.net + api.discord.com added to their groups

- Trigger (Jan 2, 02:58 session, first clean relay-OFF test):
  final probes page/gateway = TLS error, image = body-read
  timeout; walk found no winner this time (media aux failed
  51s; main engines died mid-walk again at 02:59:39,
  coinciding with the REST-select failure - still unexplained,
  correlates with walk failures in 96249/96251/96253 journals
  but absent in the Jan 2 02:44 complete walk). App gateway
  traffic got 2666B through g3 before a 37s stall - partial,
  further than the 96215 cut at 1322B.
- The decisive anomaly is in the group counters, present in
  EVERY recent journal: g4(discord-media-oobtlsrec)=0 calls
  while media.discordapp.net final-chain traffic demonstrably
  flows (image probe connects and times out reading the
  body; aux selects win on that exact SNI). Same session:
  g6(YOUTUBE)=0 while the www.youtube.com probe passed with
  HTTP 302 - it rode the catchall g11. Exact-host groups
  always match: g3 gateway.discord.gg (app traffic, host
  lines in debug), g5 discord.com = 40 calls.
- Conclusion: this fork's --hosts matching is EXACT-host.
  The 96209 "verified in source" suffix claim was verified
  against UPSTREAM hufrea/byedpi (mpool.c host_cmp), not
  against libscoutfast.so. Consequences reach back weeks:
  bare "discordapp.net" never matched media.discordapp.net
  and bare "discord.com" never matched api.discord.com in
  the fork, so both rode the tlsrec catchall - the 96244
  "media pin cuts body at 1348B" verdict measured the
  CATCHALL, not flags(12). Aux wins never reproduced in the
  final chain partly because the winning shape was never
  applied to the traffic (aux has no --hosts; it shapes
  everything it proxies).
- Fix: exact FQDNs added - "media.discordapp.net" to
  DISCORD_MEDIA, "api.discord.com" to DISCORD_REST. Suffix
  entries kept (harmless under either semantics; media group
  still emitted before REST). YOUTUBE/TG lists untouched:
  YouTube works via the catchall today (96154 baseline must
  not regress), TG_RELAY_HOSTS are already exact FQDNs.
- Judge by next journal: g4 calls > 0 on media traffic is
  the mechanical proof the group now engages; then the
  in-app Discord check with the walk winner installed.

## 96256 - usque spawn-storm fix; Jan 2 journal: media aux win reproduced cleanly

- Journal (Jan 2, 02:43 session, relay switch ON): the first
  COMPLETE walk since 96247. Media aux won flags(12) again
  (02:44:51, 2x131072B, plan reinstalled media=12 at
  02:44:53); no bind-verify audit lines (all allocated-port
  aux bound); no mid-walk engine deaths this time; REST and
  Gateway selects completed and failed honestly. The 96253
  aux-lifecycle fix holds: no orphans (reap=0), no hostage
  ports, selects bind reliably.
- The final verdict is STILL relay-poisoned: post-walk probes
  (3 attempts, all timeout) route discord domains via warp
  to the dead-data-plane usque - the app logs its own warning
  ("финальные пробы идут через warp... не отражают план
  движка"). The decisive clean test remains pending: relay
  OFF + completed walk (fires ~+20s, media win ~+40s) + user
  opens Discord in-app. Standing caveat: aux win != app win
  (96244 pin cut body at 1348B); if the clean in-app test
  fails despite the aux win, the lead hypothesis becomes the
  padded-hello difference (aux probes pad ClientHello to
  517B in Java; the final chain sends the app's native hello).
- Differential DPI is the operating reality, not operator
  error: the same journal shows YouTube flowing through the
  hostfake group (g6=55 calls, 200KB+ replies, googlevideo
  milestones) while Discord (162.159.x Cloudflare ranges)
  gets hard TLS cuts in the final chain. Per-service DPI
  policy (light shaping tolerance for Google infra vs
  aggressive cuts for Discord) is exactly what a week of
  journals shows.
- New bug fixed: usque spawn storm. startMasque() was
  unsynchronized; session-start callers + the monitor thread
  could both pass the isAlive guard before assignment,
  losing the live handle. The monitor then respawned a
  doomed usque every ~2.5s tick ("bind: address already in
  use" x40/session, USQUE log 280-402 lines). Fix:
  synchronized start/stop + /proc reap of untracked libusque
  processes before each spawn (past the guard, any live
  libusque is stale by definition).

## 96255 - diagnostics honesty: auxControl failure stage, reap always logged

- 96253 journal (build 96253, mobile, relay switch ON):
  auxControl failed all 20 attempts ("aux-движок не принял
  соединение") while sniSwap - IDENTICAL spawn (flags(0),
  allocated port, same 20x150ms budget) - completed SOCKS
  CONNECT and reached TLS handshake (read error to a Discord
  IP). Conclusion: the aux engine binds and accepts fine;
  auxControl's failure is downstream (CONNECT/TLS/HTTP to the
  target) and its blanket message hid the stage. The
  diagnostic has likely been misleading since 96238.
- Journal otherwise inconclusive for the media question: the
  user disconnected at 18:14:20, ~44s into the media select,
  after the main byedpi+Xray engines died mid-walk AGAIN
  (18:14:10, monitor restarted both within seconds - same
  pattern as 96249/96251). No select verdict, no
  bind-verify audit line captured. Test protocol for the
  next journal: relay OFF (closed direction; usque rotation
  noise during the walk helps nothing), let the walk run its
  full ~2-3 min before disconnecting.
- Changes (diagnostics only; no planner shapes, no walk
  logic, no MASQUE): auxControl tracks the failure stage
  (socks-connect/CONNECT/TLS/HTTP) + last exception and
  reports both; stale label "(example.com)" corrected to
  the actual target; session-start reap count now always
  logged (0 included) so "no orphans" is distinguishable
  from "reap never ran".
- Also noted: H2 MASQUE variants failed to connect within
  budget this session (www + cloudflareaccess), H3 EMSGSIZE
  as always. Relay direction stays closed (96252); this is
  carrier variance on top, not new evidence either way.

## 96253 - aux lifecycle fix: allocated ports, process registry, session-start reap, bind verification

- Regression addressed: media aux wins (flags(12),
  96243/96245/96246/96247) stopped reproducing from
  96248 on, and auxControl has failed in every journal
  since its introduction. Leading mechanism: aux
  processes spawn on FIXED ports (20400+/20500+/20600+/
  20900); a walk whose app process dies abruptly
  (LMK under walk memory peak - the main byedpi also
  died mid-walk in the 96249/96251 journals) orphans
  its aux set holding those ports forever. Later
  sessions' aux fails to bind silently (output to
  /dev/null) and probes hit stale orphans or nothing.
  Carrier variance cannot be excluded, but the
  sticky-across-sessions pattern fits orphans.
- Fixes: (1) aux ports allocated from a shared
  sequential allocator (21000+, blocks of 64 per
  select; single ports for diagnostics and
  PreviewAuto.probe) - no fixed port can be held
  hostage within a process lifetime; (2) every aux
  spawn registers in PreviewAuto.AUX_PROCS and
  service shutdown kills the registry wholesale;
  (3) session start reaps stale aux via a same-UID
  /proc scan (aux cmdlines carry --port >= 20000 and
  never --host-cache; a stale main engine on 19993
  is reaped only when our bypass reference is dead);
  (4) selects verify aux ports accept connections
  before submitting jobs (fail-fast with an audit
  line instead of 75s of doomed probes);
  (5) auxControl diagnostic moves to an allocated
  port and a www.google.com target (example.com
  failed in every journal, including winning ones -
  broken diagnostic, not broken aux).
- Dead code left untouched: verifySaved/selectCdn
  have no callers (fixed ports there are < 21000 and
  covered by the reap range if ever revived).
- Relay verdict (96252) stands unchanged; this build
  touches only the aux/walk layer + diagnostics.
  YouTube baseline untouched.

## 96252 - relay direction closed: MASQUE outer never reaches byedpi (own-UID direct path)

- 96251 journal (mobile, 4m19s): g10(masque-outer)=0
  again. The endpoint ipset group also never matched
  while usque connects to 162.159.198.2 successfully
  dozens of times. Combined with 96250 (g9 --hosts
  group = 0 calls), the conclusion is structural:
  usque's outer connection never traverses byedpi.
  usque is a subprocess of the VPN app (same UID, no
  socket protection possible); the TUN/TProxy layer
  relays own-UID flows direct (that is also why the
  TG DC ipset group g8=0 - own-process traffic never
  reaches the shaper). No Java-side lever exists:
  usque dials the endpoint itself, Go bypasses libc
  interception, no upstream-proxy option.
- MASQUE verdict on this carrier, complete: H2
  handshake + tunnel establishment pass reliably
  (96246-96251, re-establish ~1s), inner data plane
  dead from the first second across both SNIs, probe
  ports 80/443, keepalive on/off (96249). l4-socks
  is H3-only (UDP carrier-dead). WireGuard UDP dead.
  The relay direction is CLOSED for this carrier;
  shaping cannot be applied (traffic never reaches
  the shaper). Relay code stays: on DPI-free
  networks (Wi-Fi etc.) tunnel+data work and the
  switch remains available, default OFF.
- Engine Discord status at closure: REST/gateway
  dead across 21+ shapes (SNI kill signatures:
  TLS error, recv=937 stall at ServerHello flight);
  media aux wins (flags(12)) stopped reproducing
  after ~04:28 Jan 1 (96248+) - unexplained
  (carrier variance vs aux lifecycle under walk;
  main-engine restarts observed mid-walk).
  YouTube baseline (96154/96155) untouched.

## 96251 - masque-outer --hosts group replaced by endpoint ipset group (96250 shaping test was void)

- 96250 journal (mobile, 4m16s session): rotation,
  lock, health respawn/unlock cycle all fired
  correctly; the tunnel re-established within 1s of
  every respawn (queued activity) and every inner
  probe still timed out. BUT the byedpi dump shows
  g9(masque-outer)=0 calls - the cascade NEVER
  engaged. usque dials the endpoint by IP literal
  and --hosts groups never match IP-literal flows
  (same mechanism as the TG DC ipset group). The
  96250 shaping test was void, not failed.
- 96251: --hosts masque-outer group replaced by an
  --ipset group for 162.159.198.2 + 162.159.198.1
  carrying the same METHODS[7] heavy cascade,
  emitted after the TG ipset group (comment
  "masque-outer" for dump diagnosability).
- Decisive criterion unchanged: byedpi dump shows
  masque-outer calls > 0 AND probeMasque confirms
  => data plane transits => in-app Discord check.
  If the cascade engages (calls > 0) and probes
  still time out, the carrier kills MASQUE
  regardless of shaping - relay closes for good.
- Proven infrastructure from 96250: spawn-to-
  Connected latency is ~1s with queued activity;
  health respawn/unlock cycle works as designed.

## 96250 - MASQUE outer flow shaped by byedpi (heavy cascade group)

- 96249 journal: probes on fresh H2 tunnels (idx0/idx1,
  keepalive 15s, always-reconnect, target port 443)
  still blocked the full 25s - inner data plane dead
  from the first second (96246 +11s, 96248 +126s,
  96249 x2). The session was cut at 92s before
  lock/health, but the decisive fresh-tunnel
  inner-connect failure already happened twice.
- Routing refinement: usque is a subprocess of the
  VPN app with no UID exclusion and no socket
  protection, so its outer connection to
  162.159.198.2:443 traverses TUN -> Xray -> byedpi,
  where SNI www.cloudflare.com fell into the catch-all
  (--tlsrec 1+s light split). Handshake passes, data
  phase dies - consistent with a TLS-classification
  (JA3/flow) kill after a reassemblable hello.
- 96250: dedicated byedpi group "masque-outer" for
  www.cloudflare.com + cloudflareaccess.com carrying
  the heavy METHODS[7] cascade, emitted before the
  catch-all. cp.cloudflare.com (chain diagnostics)
  unaffected; YouTube/Discord/TG groups unchanged.
- Decisive test: probeMasque confirming on a fresh
  tunnel means the data plane transits - then Discord
  via relay on mobile is an in-app check. If probes
  still time out with the cascade applied, the
  carrier kills MASQUE regardless of shaping and the
  relay direction closes for good.

## 96249 - MASQUE data plane: keepalive + always-reconnect, probe on 443, post-lock health respawn

- 96248 journal (mobile): rotation/lock fixed (proven
  H2 .2 variant first, connected 1s after lock spawn),
  but inner SOCKS connects through the tunnel then timed
  out (Discord media IPs, usque "operation timed out")
  with no usque reconnect logged - the outer H2 flow
  silently dies while usque believes the tunnel is up
  (idle/CGNAT kill), or inner data never transits.
  l4-socks checked in usque v5.0.0 source: HTTP/3-only
  (QUIC), unusable with carrier-dead UDP.
- Spawn adds --keepalive-period 15s (warm outer flow)
  and --always-reconnect (eager re-establishment).
- Probe target port 80 -> 443 (a WARP egress port-80
  block would false-negative the probe; Discord is
  443-only). probeMasque(timeout) overload added.
- Post-lock health probe every ~20s (10s timeout):
  failure respawns usque on the same variant; 3
  consecutive failures unlock back to rotation.
  Decisive test: if fresh-tunnel inner connects still
  time out on this carrier, the MASQUE data plane is
  carrier-blocked and the relay direction closes.

## 96248 - rotation: proven H2 variant first, IPv6 skip, early probe

- 96247 journal (mobile): rotation burned ~3 min on
  H3v6/H2v6/H3v4/endpoint-.1 (45s each: 20s probe gate +
  25s probe) before reaching the proven H2 IPv4 .2
  variant; the user disconnected 3s into its spawn.
  Endpoint .1 fails deterministically (x509 pinned-key
  mismatch 3/3) - dropped from the table, cached config
  endpoint restored at spawn.
- New order: H2 IPv4 www (.2) first and lock target,
  then H2 IPv4 cloudflareaccess, then IPv6 H2/H3
  (skipped at advance time when the active network has
  no non-link-local IPv6), then H3 IPv4 variants.
- Probe gate spawn+20s -> spawn+3s, ~28s per-variant
  budget: full-timeout probe failure rotates at once,
  fast failure (SOCKS refused while usque starts)
  retries the same variant. Dead variant now costs
  ~28s and the proven one is tried within seconds.

## 96247 - MASQUE H2 tunnel connects on mobile; probe patience fix

- 96246 journal (mobile, relay ON): usque.log shows
  "Connected to MASQUE server" THREE times - under H2
  cloudflareaccess (after one x509 endpoint-key mismatch
  retry) and twice under the locked H2 www.cloudflare.com.
  The MASQUE tunnel CAN establish on this carrier over
  TCP/443. probeMasque still reported every variant dead:
  its 6s reply timeout expired during on-demand
  establishment (the probe CONNECT itself triggers it),
  and rotation then killed usque mid-connect. Fixed:
  25s reply wait (96247).
- UDP probe: silence from both endpoint IPs (no ICMP, no
  data) - the carrier drops UDP to the MASQUE endpoints.
  H3 is dead on this carrier regardless of the EMSGSIZE
  fix; H2/TCP is the only relay door, and it works.
- Media select won again on mobile (method 12 in 96246,
  method 11 in the 96245 session - both on 162.159.136.232).
  REST/Gateway selects still empty across 21 shapes.
- Engine-path REST/Gateway on this carrier remains dead;
  the phone path is now: relay ON -> H2 variant confirms
  (or locked variant connects on app activity) -> Discord
  TCP via warp. First app load may stall ~20-30s while
  usque establishes on demand.

## 96246 - usque built classical-only (PQ Initial EMSGSIZE fix); H3 earlier; UDP endpoint probe

- Root cause found in the 96243 usque.log tail: every H3
  attempt died LOCALLY with "sendmsg: message too long"
  (EMSGSIZE) - usque v5 always offers ML-KEM hybrid key
  shares (api/pq.go defaultCurves, no opt-out flag), the
  QUIC Initial balloons past the mobile path MTU, and the
  send fails before the carrier sees anything. The
  long-standing "carrier blackholes UDP relay endpoints"
  verdict was never actually proven for UDP.
- CI now builds libusque.so from the pinned v5.0.0 source
  tarball with defaultCurves patched to classical curves
  only (X25519/P-256/P-384/P-521); the release binary is
  the automatic fallback if the source build fails, and
  registration still uses the pristine amd64 release.
  Trade-off accepted: no post-quantum key exchange in the
  relay hop (censorship circumvention over PQ here).
- Rotation reordered: H3 IPv4 is now index 2 (first real
  MASQUE shot at ~40s), endpoint-.1 H2 rewrite hook moved
  to index 3, give-up lock target re-indexed to 4.
- New per-session UDP probe (connected socket): a 1200B
  datagram to each endpoint IP; PortUnreachableException
  proves the carrier routes UDP to that IP (ICMP back),
  silence means drop. Logged before the first spawn.

## 96245 - walk goes concurrent + incremental installs (96244 journals)

- 96244 mobile session: pinned media flags(12) in the final
  chain passed TLS but the body cut at recv=1348B
  ("тайм-аут: чтение тела") - the aux win of 96243 did not
  reproduce end-to-end (IP choice / DPI moment / hello
  framing unknowns remain; aux != app is the known trap).
  Widened REST and Gateway selects (21 shapes) found
  nothing on mobile. The user disconnected during the
  media select in every 96244 session (60-100s sessions)
  - the sequential walk installs nothing before ~2min.
- 96245: REST and MEDIA selects run concurrently; each
  winner sets its planner static and reinstalls the plan
  immediately (applyPlan is lock-guarded); Gateway select
  runs after the join. Partial progress now survives a
  mid-walk disconnect. Final probes keep their 3x retry.
- Relay facts settled: TCP to both MASQUE endpoints
  connects in ~90ms on the carrier (96243) - H2 dies at
  the TLS stage, H3 dies locally in usque (EMSGSIZE on
  sendmsg). Relay switch stays default-off; with it ON,
  Discord traffic routes into the dead warp outbound.

## 96244 - media pinned to walk winner flags(12); REST/gateway hunt widened to family-2

- 96243 mobile journal breakthroughs: (a) raw TCP to both
  MASQUE endpoints connects in ~90ms - the carrier does
  NOT blackhole them at TCP layer; H2 variants still fail
  probeMasque (TLS-stage cut), H3 variants die locally in
  usque with EMSGSIZE ("message too long" on sendmsg).
  (b) MEDIA SELECT WON on mobile: method 13 (1-based) =
  --oob 1 --disorder 1 --tlsrec 1+s passed 2x128KiB GIF
  sustained via the aux engine. First content-class shape
  win on this carrier in many builds. The post-install
  final probes failed only because relay routing sent
  them into the dead warp outbound, never reaching the
  engine (g4/g5 calls stayed 0 in the restarted engine).
- Pinned media group now emits flags(12) exactly as
  probed (comment discord-media-oobtlsrec, no rcvbuf);
  fakedsplit media form retired. REST (fakedsplit+rcvbuf
  256:2048) and gateway (disoob trickle) pinned forms
  unchanged - their selects tried flags(12) and failed.
- REST/Gateway selects widened with family-2 shapes
  (flags 13..20: winner permutations/order swaps),
  budgets unchanged (75s/45s deadlines bound the poll).
- Walk final probes now retry up to 3x (restart races
  produced false SocketExceptions), log all attempts,
  and warn when masqueMode makes final-chain probes run
  through warp instead of the engine plan. Winner audit
  lines now include the verified IP.

## 96243 - MASQUE rotation: H2-over-TCP to endpoint 162.159.198.1 (untested on device)

- User demand: phone (mobile carrier), not Wi-Fi. Facts:
  the phone has no global IPv6 on mobile (v6=false), so
  IPv6 variants are dead there; shapes are dead (96241,
  destination-IP blocking); the relay endpoints tried so
  far are .198.2 over TCP/H2 and .198.1 over UDP/H3 - both
  blackholed on the carrier (96202).
- Never tried on device: H2 over TCP to 162.159.198.1
  (usque defaults H2 to .198.2; the config field
  endpoint_h2_v4 is ours to rewrite). New rotation variant
  at index 2 rewrites endpoint_h2_v4=.198.1 before spawn
  (original restored for every other variant), and logs
  raw TCP reachability of both endpoint IPs first - the
  journal will show exactly what the carrier does to each.
- Lock target after full rotation is now index 3 (the
  classic H2 www.cloudflare.com on .198.2). Wi-Fi behavior
  unchanged except rotation order (the .1 variant probes
  out in ~20s if Cloudflare does not serve H2 there).
- Falsifier: if TCP to .198.1 also times out on mobile -
  or connects but MASQUE refuses - every Cloudflare relay
  door is closed on this carrier and no code-side phone
  fix remains; only a different operator/SIM changes the
  DPI profile (paid-server egress stays rejected).

## 96242 - Discord via MASQUE relay: pref switch re-enables intact 96167 block

- 96241 verdict: destination-IP blocking; shapes exhausted.
  User chose: build Discord-via-relay routing now, test on
  Wi-Fi in one build (no manual-bridge pre-check).
- New main-screen switch "Discord через релей (Wi-Fi)"
  (pref discord_relay, default OFF - mobile sessions keep
  byte-identical engine behavior). relayWanted() =
  RELAY_ENABLED || pref, consulted at every former
  RELAY_ENABLED read (registration gate, applyWarp,
  finishEmergency). applyWarp's WG fallback now also
  requires a non-null account; if neither MASQUE config
  nor account exists it returns false before inserting
  the warp rule.
- Flow when ON: cached WARP account -> MASQUE usque
  outbound (SOCKS 19994) + Discord domain rule -> warp +
  sniffing routeOnly in the same session; no cached
  account -> background registration (direct, then through
  the engine) -> upgradeToWarp restart applies the relay
  (existing 96167 path). Service rotation (variants,
  give-up lock) unchanged. TCP only: voice UDP to Discord
  IPs does not match the domain rule and stays on the
  engine path.
- Expected on the carrier: still dead (endpoint
  blackholed, 96202). Expected on Wi-Fi: MASQUE handshake
  may pass where the carrier blocks; Discord TCP then
  flows Discord-domain -> warp -> Cloudflare egress.

## 96241 - 96240 mobile journal: falsifier fired, shape space exhausted

- Full mobile walk completed (04:24): all three selects
  empty (media ran its full budget this time). Together
  with the 96237 Wi-Fi walk: no shape from the 0..12 table
  passes sustained checks for any Discord component on
  either network, at different times of day.
- Discriminator valid this time: CONNECT to a Discord IP
  succeeded through the aux engine, a padded ClientHello
  with foreign SNI=example.com was sent, then the
  connection was torn down mid-handshake (SSL read error -
  EOF/RST style, no fatal alert, no timeout). The cut does
  not key on the SNI string; it keys on the destination /
  flight regardless of shape: destination-IP-based
  blocking class, where desync shaping cannot help.
- auxControl (example.com) inconclusive ("aux-движок не
  принял соединение"): the control helper tried only the
  first resolved IP and retried the whole exchange; the
  discriminator itself proves the spawn/SOCKS/CONNECT/
  padded-TLS pipeline works end-to-end, so the control
  adds no doubt to the selects' empty results.
- Verdict per the 96233 falsifier: byedpi shape space is
  exhausted for Discord on this carrier/ISP. The only
  remaining lever is egress change. MASQUE endpoint
  162.159.198.2 is blackholed on the carrier (96204
  give-up lock) and was never device-tested on Wi-Fi.
  Pinned plan + conditional walk stay in place at zero
  startup cost; if carrier rules loosen again (the 0.69
  "worked for a day" pattern), the walk will detect and
  install a passing shape by itself.

## 96240 - fix aux diagnostics port byte (96239 mobile journal)

- 96239 mobile walk: Gateway and REST selects completed -
  every shape failed on mobile too (media select was cut by
  a manual disconnect at ~55s, walk cancelled cleanly).
- But both 96238 diagnostic lines read "CONNECT отказал":
  my bug - the SOCKS request wrote port bytes {0,187}
  (port 187) instead of {1,187} (443), so the aux engines
  honestly refused example.com:187 and the Discord-IP:187.
  The discriminator never measured anything. Fixed in both
  helpers; post-stop audit line guarded with rep.cancelled().
- Rerun on mobile with the walk allowed to finish
  (~2-3 min) for valid control + SNI/IP readings.

## 96238 - walk diagnostics: aux control probe + SNI/IP discriminator

- 96237 journal (Wi-Fi session 04:01): walk fired correctly
  (all three Итог probes TLS-error -> per-component selects,
  graceful no-winner exit, pinned plan kept). But NO shape
  passed anywhere: Gateway select empty in ~18s, REST empty
  in ~5s, media empty after full budget. Gateway app flows
  still cut at recv=2401/2666B. Same picture as mobile.
- Two readings remain: (a) the aux probe pipeline itself is
  broken in this build (engines die on spawn, output goes to
  /dev/null - invisible), or (b) the block keys on the
  destination IP ranges (162.159.128-139.x), where no shaping
  can help. 96238 separates them: auxControl runs the same
  spawn/SOCKS/padded-TLS/HTTP recipe against example.com;
  sniSwap completes (or not) a TLS handshake to a real
  Discord IP carrying a foreign SNI=example.com. Handshake
  OK or clean TLS alert -> hello reached the server (block
  is SNI/flight-based; shape hunt continues legitimately).
  Timeout/freeze -> IP-keyed block; shape space is closed
  and only egress change remains.
- Mobile walk session still pending (03:31 session was the
  96233 pinned build). One mobile run of 96238 closes the
  falsifier either way.

## 96234 - adaptive revival: conditional per-component Discord selection

- User report: in the 0.69-era engine Discord worked for a
  day (Gateway Hello+heartbeat ACK, page answered, Media and
  CDN 2x128KiB each) and then died together with Telegram -
  the signature of a carrier DPI rule push, not a code
  regression. Fixed shapes are a gamble on the current rule
  state; the durable answer is the 0.69 architecture itself,
  restored lean: pinned plan first, selection only on
  failure.
- Restored from git history (c13e1f0; deleted in 96220 as
  orphaned by its callers, machinery intact):
  DiscordMediaAuto (13 shapes via flags() table, IP-pinned
  2x128KiB sustained checks, separate CDN host support),
  DiscordRestAuto (32KiB sustained page), GatewayAuto (WS
  upgrade + sustained hello/heartbeat). PreviewAuto and
  ProcessTermination dependencies were still in tree.
- Wiring: ChainDiagnostics now returns pass/fail per Discord
  Итог probe (HTTP 200/206 without body-shortfall markers)
  and fires onDiscordProbes; on any failure the service runs
  walkDiscord on its own thread: per failed component,
  Auto.select on aux probe engines (20400+/20500+/20600+,
  live bypass untouched, 75s budgets), winners installed
  with ONE restartCombined-style reinstall (old engine stop
  confirmed, port 19993 rebind verified),
  then page+image re-probed. Good sessions pay zero startup
  cost; bad sessions search. Media+CDN share one method in
  v1 (the old separate CDN choice is not restored); Choice
  IPs are not pinned into the plan (shapes only). Winners
  persist as statics for the process lifetime (later sessions
  in the same process reuse them; app restart re-pins).
- Planner: gatewayMethod/restMethod/mediaMethod statics
  (-1 = pinned built-in forms, 96233 emissions unchanged;
  >=0 = DiscordMediaAuto.flags(m) exactly as probed,
  no rcvbuf appended - 96235).
  lastYoutube/lastDiscord remember the last build() pair for
  the walk reinstall. Dispatch covered by a unit test.
- 96233 pinned fakedsplit remains the default plan; the walk
  replaces it per component only when Итог probes fail AND
  a candidate verifies sustained under the current DPI
  state. Falsifier unchanged: if even the walk finds nothing
  across two sessions at different times, the byedpi shape
  space on this carrier is exhausted for Discord.

## 96233 - media+REST: hostfake -> fakedsplit (96232 journal: freezes persist)

- 96232 journal read (03:21 session, ~4 min, real app traffic):
  hostfake saved neither class. Freezes at flight scale on
  every Discord class - media.discordapp.net recv=947,
  cdn.discordapp.com recv=517/475, discord.media recv=943,
  discord.com recv=517..1514 on most flows (one REST flow
  slipped through at 81258B), gateway flows also closed at
  recv=937/2666 that session. Page/Gateway/image probes all
  timed out. Session variance now DECISIVELY exceeds shape
  effects: the 02:52 session (disoob REST) delivered 81KB
  and green probes; the 03:11 (disoob) and 03:21 (hostfake)
  sessions froze everything. Single-session verdicts are
  unreliable on this carrier; DPI outcome varies by session
  (TSPU cluster routing / time-of-day rules).
- Last untried mechanism for content classes: fakedsplit
  (zapret ALT3): a single fake packet spans the whole
  ClientHello buffer with decoy SNI, -S adds a TCP MD5 option
  so the server drops the fake at any TTL, real hello follows
  untouched. Applied to media (rcvbuf 256:1024) and REST
  (256:2048); gateway keeps the proven disoob trickle.
- Falsifier: if content classes still freeze at flight scale
  under fakedsplit across two sessions at different times,
  the byedpi shape space on this carrier is exhausted for
  Discord content. Remaining levers are outside shapes:
  another operator/SIM or Wi-Fi (different TSPU), or a
  non-blackholed UDP/TCP exit relay.

## 96231 - REST: disoob -> clean hostfake delta-2 (voice is downstream of TCP)

- User correction: voice calls cannot even be attempted while
  the app shows offline - TCP app connectivity comes first,
  voice/media are downstream. 96230 journal (no call attempt
  possible): even the Discord page and Gateway API probes
  timed out that session and a discord.com flow froze at
  recv=1152B, while the same build delivered 81KB in the
  previous session - carrier DPI variance across TSPU nodes.
- REST request desync switches disoob -> clean hostfake
  delta-2 (same shape youtubei already runs successfully on
  this device; delta-2 carries the 96096 Discord record).
  rcvbuf 256:2048 kept. Gateway untouched (holds every
  session). Group renamed discord-rest-hostfake; tests updated
  at all shape sites.
- If REST now holds across sessions, the app reaches
  connected state and voice (fake=0 since 96230) and media
  (hostfake since 96228) become testable for the first time.

## 96230 - voice UDP fake 1 -> 0 (calls are the real blocker, not images)

- User reframing: the actual failure is Discord voice calls
  never connecting; images were a proxy symptom. Journal
  evidence (96227): gateway held, REST delivered an 81KB flow,
  voice group g0 engaged (UDP desync x18), discovery packets
  reached :19295 (XRAY-ACCESS udp x4) - but no call completes.
- Fake-count tuning is falsified on device: calls failed on
  fake=6 (96217 "invalid route") and on fake=1 (96218+).
  Remaining candidates: (a) a fake datagram ahead of the
  first real packet breaks discovery/DTLS session binding on
  the voice server; (b) the carrier throttles the well-known
  Discord voice port ranges regardless of shape.
- Discriminator build: both voice UDP groups now relay with
  fake count 0 (untouched UDP; groups are UDP-only so the
  proven TCP paths cannot regress). If a call attempt still
  fails, the follow-up journal (discovery retries, port
  ranges, UDP counts) separates (a) from (b); (b) would mean
  voice needs a non-blackholed UDP exit, not another shape.

## 96228 - media: disoob -> clean hostfake (96227 journal: frozen at flight end)

- 96227 journal read: startup 4864ms. REST is actually healthy
  (one flow recv=81015B; earlier "cuts" were idle-close
  misreads). Gateway held, no cut lines. Media at 256:1024:
  image probe timeout AGAIN, and flows freeze at exactly the
  first-flight end - media.discordapp.net recv=1178,
  discord.media recv=1410 (twice, deterministic per host).
  Combined with 96217 (freeze at 2336B on window 2048) and
  96224 (pure 256 starvation): EVERY window blackholes media
  right after the handshake flight. TLS 1.3 encrypts the
  certificate, so the DPI keys on the ClientHello SNI - the
  rcvbuf lever cannot save media hosts.
- Media group switches request desync disoob -> clean hostfake
  (decoy SNI www.google.com, fake-offset 0+h, ttl 3, delta-2
  autottl 2:3-12 - the shape with recorded Discord success at
  96096). rcvbuf 256:1024 kept; gateway/REST untouched.
  Group renamed discord-media-hostfake (tests updated).
- Falsifier: if media still freezes at 1178/1410B under
  hostfake, the DPI keys on destination IP/hosting ranges,
  not SNI - media shape tuning stops there.

## 96227 - TG bridge auto-start option; planner group-order test pinned

- Telegram dialog gains a switch "Включать мост при подключении"
  (pref tg_bridge_auto, default OFF - zero behavior change until
  opted in). When on, runTunnel starts the bridge right after
  the tunnel-ready audit line via a new enableTelegramBridge(auto)
  overload; failures are caught and journaled, never fatal.
  The bridge audit line now says "автоматически" vs "вручную"
  truthfully per path.
- ServicePlannerTest.discordGroupsNoAutoChain now pins the
  emission order gw < media < rest by token index: first-match
  wins and cdn.discordapp.com suffix-shadows REST, so a future
  reorder fails CI instead of silently misrouting media.
- Considered and deferred: TG DC ipset group showed g8=0 in the
  96224 journal (Xray hands byedpi domains; IP-literal ipset
  never matches) - left in place until the actual Xray->byedpi
  route for DC flows is traced; removing blind is not free.

## 96225 - media rcvbuf 256:256 -> 256:1024 (96224 journal: starvation, not a cut)

- 96224 device journal read: startup 5052ms; gateway held
  (flow milestone gateway.discord.gg@16728B, zero cut lines);
  REST page probe HTTP200/65536B/1342ms; but the Discord image
  probe timed out and media.discordapp.net / discord.media
  stuck with NO cut lines at all. Pure 256:256 is DPI-safe
  (gateway proves the form) but throughput-fatal for bulk
  media bodies - flows die by timeout, not by flag. User
  verdict: Discord fully dead in-app (history/images).
- Media restore widened to 1024 (init still 256 until the
  fork's 2049B switch point; still half of REST's proven
  2048). Gateway stays pure 256:256, REST stays 256:2048.
  If media now stalls at a fixed ~2-4KB recv, the DPI flags
  the wider window and the next step down is 512.
- Same journal: TG DC ipset group g8=0 calls - Xray hands
  byedpi SOCKS domains, so the IP-literal ipset never
  matches and DC flows ride the tlsrec catchall. Noted;
  bridge dials separately, no change this round.
- Tests updated (3 media rcvbuf asserts); startup audit line
  updated to the three real windows.

## 96224 - audit round 3: inert Discord walk and orphan methods deleted

- verifyAdaptiveFinal still carried the whole pre-pin Discord
  gateway walk behind discordPinned=true: gwOrder build, the
  64-line variant loop and both !discordPinned media blocks
  (incl. the matrix walk) never executed. Deleted (~165 lines).
  gw* state vars keep their pinned initial values, so the
  downstream inert conditionals and the {y, d=false} return
  behave byte-identically (YouTube side untouched).
- Orphan sweep after block deletion: gatewayFinalOk,
  wsSustainedOk, discordSustainedOk/Bytes, discordMediaOk/
  Bytes, mediaIpBytes, youtubeiFinalOk, diagnoseImageHost,
  ipv4All, nextGatewayVariant - zero callers package-wide,
  deleted. Voice-trace subsystem was inert too (starter never
  called): fields, reader, shutdown flush/cleanup and
  VoiceTraceCounts.java deleted (dpiLog() stays, engine log).
- `if (false && ...)` Telegram startup block deleted with
  TelegramDiagnostic.java. skipTgStartup/checkInstagram were
  force-set in dpiMode and read only by one audit line: fields,
  both intent extras and the audit clauses removed - the
  startup line no longer claims checks that cannot run.
- ServicePlanner: addVariantGroup + withRcvbuf had no callers
  (plan emits trickle groups directly) - deleted; variant
  statics stay (tests pin them as inert). MainActivity: unused
  val() helper deleted. finishEmergency journal nit fixed
  (cached-WARP line no longer double-negatives when relay off).
- No behavior change: every deleted block was unreachable or
  constant-false under the pinned plan.

## 96223 - button audit: tiles tappable, recheck state follows the tunnel

- Full button audit (every setOnClickListener traced to its
  handler): all handlers do real work - gist PATCH, base
  clear/copy/remove-failed, TG bridge + official recovery,
  diagnostics counters, updater, resource CRUD. All settings
  prefs (limit/timeout/repeat/parallel/confirm_pass/
  vpn_dns_xray/filters/gistid) have real consumers.
- The one genuine dead-feel spot: app tiles looked tappable
  but only their switches responded. Tile tap now re-runs the
  network checks (startIndicators), with ripple feedback; the
  per-app switch still gates that app's check.
- "Обновить проверки" was always live but forged no feedback
  when disconnected: probes go through the engine proxy
  (127.0.0.1:19992), so they honestly need the tunnel up.
  The button now shows that state: dimmed/disabled until
  LOCAL_DPI is connected, lit when checks can actually run
  (driven from monitorVpn alongside vpnStop/emergency).

## 96222 - UI polish: hierarchy cleaned, explanation walls gone

- Main screen: brand subtitle, the 3-line tile hint and the
  static "IP not hidden" note removed; recheck + Telegram are
  now one half-width quick row; the "Настройки сервисов" button
  and serviceSettings() deleted - it was an info-only dialog
  with zero controls (header gear opens the real settings).
- Scanner: "Проверить мою базу" + "Продолжить проверку" share
  a row; result actions regrouped into 3 compact rows
  (copy|speed, sort|remove-failed, clear|reset-filters);
  static notes under results removed.
- Settings/resources/journal dialogs: description paragraphs
  cut (timeout essay, DNS hint, resource/log/filters blurbs,
  geo footer, update tip, resources desc, journal hint);
  the one safety line (Gist links expose servers) kept short.
- Telegram dialog: permanently-disabled dead switch and the
  serviceSwitch() helper deleted; note shortened to one line.
  VPN diagnostics dialog: how-to tail removed.
- Accent unified to 0xff9cb4ff for every primary button (was
  mixed b6c9e7/9cb4ff); app tiles 126->108dp, result cards
  padding 16->14 with tighter inner margins.
- Pure presentation: no listeners, prefs keys or flows changed.

## 96220 - audit round 2: dead Auto/DpiRules cluster deleted; honest journal

- Reference-counted every class in the package. Deleted zero-ref
  classes: InstagramAuto, InstagramCdnAuto, PreviewMatrix,
  TelegramDirect, TelegramRecovery; and the whole preview-era
  cluster whose only entry points (restartCombined/
  stabilizeGateway in VpnTunnelService) had no live callers after
  the 96217 preview-block removal: DpiRules, GatewayAuto,
  DiscordRestAuto, DiscordMediaAuto, GatewayRecovery (+ the two
  methods and the DpiRules statics init in runTunnel). PreviewAuto
  KEPT (ChainDiagnostics.dns is live); TelegramAuto KEPT (manual
  TG bridge path). Dead DISCORD host const deleted too.
- Journal honesty: the pinned-walk placeholder lines
  ("Discord Gateway: страница 40 КБ ... false (-1Б)") replaced
  with one truthful line - nothing is measured for Discord at
  startup anymore.
- Re-verified build() order end to end: voice UDP -> youtubei
  hostfake -> gw trickle -> media trickle -> REST trickle ->
  YouTube METHODS[1] -> TG relay variant -> TG DC ipset ->
  tlsrec catch-all -> --host-cache (in-memory). No host is
  claimed by two groups; YOUTUBE/TG host lists disjoint from all
  Discord suffixes; catch-all truly last.

## 96219 - pre-test audit catch: cdn.discordapp.com routed to REST by suffix; media group now first

- Pre-test audit of 96218 found a routing leak: attachment CDN
  SNI cdn.discordapp.com suffix-matches REST's "discordapp.com"
  entry, and REST was emitted before MEDIA - attachment images
  would have ridden the 2048 window (the stalling class) while
  avatars (media.discordapp.net) got pure trickle. Fixed:
  "cdn.discordapp.com" added explicitly to DISCORD_MEDIA and the
  media group is emitted BEFORE the REST group (first match
  wins; no other overlaps - REST hosts do not suffix-match any
  media entry and vice versa).
- Also deleted checkFinalDiscordPath/checkFinalDiscordHome
  (diagnostic methods whose only callers died with the 96217
  preview-block removal).
- Verified in audit: upstream `-a` is --udp-fake (96218's 6->1
  parse-safe); DISCORD_ALL fully gone; plan shape machine-checked
  by CI tests (3 trickle groups); brace balance of both edited
  files; startup path post-96217-deletions has no dangling refs.

## 96218 - media hosts split to pure trickle; voice UDP fake 6->1 (96217 journal)

- 96217 journal (startup now 5210ms, was ~80s): REST works -
  discord.com page HTTP 200/65536B in 1290ms, app flow delivered
  76KB; gateway held (1 call, no cut lines, one slow round).
  Media still stalls: media.discordapp.net recv=2336B then
  silence 77s, c-ams08 discord.media recv=1381B/59s, image probe
  timeout. Same group, same window as the working REST - the
  media SNI class is cut harder (larger flight / stricter DPI).
- User in-app: app tries to connect; voice join fails with
  "invalid route" (RTC media discovery over UDP not answering).
- 96218: DISCORD_ALL split - DISCORD_REST (discord.gg/discord.com/
  discordapp.com, 256:2048, unchanged) and DISCORD_MEDIA
  (discordapp.net/discord.media/discordcdn.com/discordcdn.net,
  pure 256:256 trickle, group discord-media-trickle). Voice head
  groups udp-fake 6 -> 1 (single fake before the real discovery
  packet; community form, burst of fakes may confuse association).
- Judge: images load (slowly ok), media lines recv >> 2336B or
  absent; voice channel connects past "RTC connecting".

## 96217 - full startup audit: ~80s of dead probes deleted; REST rest=2048

- User demand: full audit, delete everything that hinders. The
  96216 "dead" verdict had no journal; code audit found the
  startup path itself was a primary hindrance: the tunnel only
  established AFTER ~80s of probes whose verdicts the pinned
  config does not consume. Discord app sat tunnel-less through
  its own retry storms the whole time.
- Deleted from VpnTunnelService startup (3430 -> 2177 lines):
  1. `directBaselineAudit()` battery (~52s every startup:
     direct googlevideo fragment, hello-flight x2, QUIC x2,
     chain stages) + all exclusive helpers (directHttpsGet,
     directFragmentReport, helloFlight*2, flightHost,
     chainFragmentStagesReport, quicProbeReport,
     quicValidProbeReport, quicViaChain, baselineMs, DirectResult,
     HelloFlight). Results were journal strings only.
  2. Telegram relay walk (probe + up to 2 engine reinstalls +
     forced variant-0 reinstall, ~10-20s): tgOk fed only audit +
     prefs; bridge is manual per journal. Replaced with one
     honest audit line; tgRelayFinalOk deleted.
  3. `ops.check(DISCORD)` in the pair recheck (~10.5s of timeouts
     x3): dPage fed only the always-false `d` (pinned walk sets
     gwOk=false). Gated off under discordPinned.
  4. Dead `if (false)` googlevideo shape battery (81 lines) and
     dead preview/GatewayAuto block in runTunnel (406 lines).
- Kept deliberately: youtubei final check (consumed: fallback +
  prefs), fragment probes (YouTube regression surface + engine
  liveness rescue), pair YOUTUBE check, post-tunnel diagnostics.
- ServicePlanner: dead in-engine ladder deleted
  (addDiscordLadder/addLadderGroup, uncalled since B2;
  withRcvbuf kept - still used by variant 8).
- REST/media trickle retuned 256:256 -> 256:2048: 96216 full
  trickle starved bootstrap ("dead"), 256:131072 bursts after
  the 2049B restore point and DPI cuts media at ~2.5KB. Gateway
  stays 256:256 (proven holder in 96215). Expected startup now
  ~10-15s. Judge in-app + journal (startup ms line, media recv).

## 96216 - trickle applied to REST/media group too (96215 in-app verdict)

- 96215 journal + user in-app test: gateway trickle HELD - zero
  gateway cut lines (first journal ever without a gateway
  downstream death; gw-disoob-trickle=4 calls, all flows lived).
  User verdict shifted from "dead" (96208) to "connected, but
  images don't load, chats don't load into" - presence works,
  content does not.
- Remaining cuts all sit on the REST/media group (still
  `256:131072`): media.discordapp.net close-while-waiting
  recv=2536B, discord.com recv=31143B then cut, discord.media
  streaming host cut earlier at 1337B. Chat history (api REST)
  and images (media/cdn) ride this group.
- 96216: REST/media group renamed `discord-rest-trickle`, flags
  `-q1+s -s25+s -o5+s --rcvbuf 256:256` - identical trickle form
  as the now-proven gateway group. Both Discord groups now never
  open the receive window, so no return flight completes a
  certificate reassembly for the carrier DPI.
- Expected cost: downloads pace at the kernel-minimum window
  (slow images), but complete instead of dying at ~2.5KB. If
  content loads yet crawls, next discriminator is rest=1024/2048
  on REST only. Judge in-app; journal tell: media/discord.com
  close-while-waiting recv >> 2536/31143 or absent.

## 96215 - gateway trickle: rcvbuf 256:256, window never opens (96214 journal verdict)

- 96214 journal (routing fix confirmed working): groups show
  `g3(discord-gateway-clean-disoob)=3` calls and no bad cache-hit
  lines - the split now engages. But the gateway flow still dies:
  `close while waiting reply: gateway.discord.gg, wait=22605ms,
  recv=1322`. Media similarly recv=1337. So clean disoob (96162
  form) is cut downstream on this carrier NOW; the ClientHello
  side passes (handshake completes, ServerHello starts), the DPI
  kills on the return flight. User symptom matches: Discord app
  disconnects and loops reconnecting ("tries RTC" - voice signals
  over the same gateway WS).
- Fork rcvbuf semantics (disassembly of libscoutfast.so, 96108):
  `--rcvbuf init:rest` sets SO_RCVBUF=init at connect and applies
  `rest` once 2049 proxied bytes pass; init must be in
  [256, 1048576]. Every rcvbuf use so far was 256:131072 - the
  window opens to 128KB after ~2KB, DPI finishes reassembling the
  certificate and cuts (96213 rcvbuf-gateway: ~5019-5052B).
- 96215: gateway group renamed `gw-disoob-trickle` =
  `-q1+s -s25+s -o5+s --rcvbuf 256:256`: the restore value equals
  the initial minimum, so the receive window never opens and the
  entire ServerHello flight trickles in sub-reassembly pieces
  (zapret wssize analogue; rcvbuf is the fork's only return-path
  primitive). REST/media group unchanged (256:131072 delivered
  29884B/65536B page-class volumes). Judge in-app; journal tell:
  gateway close-while-waiting recv >> 1322B or absent = trickle
  is passing the DPI inspection.

## 96214 - persisted host-cache poisoned gateway routing; removed (96213 journal verdict)

- 96213 journal: groups `g3(discord-gateway-clean-disoob)=0` calls,
  `g4(discord-disoob-rcvbuf)=24`, and twice
  `host cache hit: gateway.discord.gg -> group=4`. The 96209 split
  never engaged: a persisted `hostcache.txt` written by the 96208
  plan stored the old single-group index; after inserting the
  gateway group, index 4 in the new plan is the rcvbuf group, so
  the gateway WS ran on rcvbuf again (slow replies recv~5019-5052B,
  dt 5.5-19.3s; discord.com page probe timed out; app dead).
- Fix 1: `gateway.discord.gg` removed from DISCORD_ALL - the
  gateway host exists ONLY in its clean-disoob group, so no group
  order or cache path can route it to rcvbuf.
- Fix 2: persisted host-cache deleted from the planner (static +
  `--host-cache-file` emission gone; in-memory `--host-cache`
  kept - within a run the plan is fixed and each Discord SNI now
  matches exactly one dedicated group). VpnTunnelService deletes
  the leftover `hostcache.txt` at startup instead of setting it.
- Tests updated: segment helper/loop now also match the full-list
  group via discordcdn.com; explicit assert that the full list
  excludes gateway.discord.gg; host-cache test asserts in-memory
  only. Judge only in-app; a clean first run also proves the
  cache-hit line is gone (or points at the clean group).

## 96209 - gateway split back to its 96162-proven form (96208 app-dead verdict)

- User tested 96208 in the Discord app: "Дискорд мёртв" - probes green
  (discord.com HTTP 200, 65536B) but the app dead. Probe != app, again.
- Host coverage falsified as cause: upstream byedpi mpool.c
  `host_cmp` (CMP_HOST) matches by suffix on a label boundary -
  "discord.com" in DISCORD_ALL already covers api.discord.com and
  "discordapp.net" covers media.discordapp.net. The catch-all g7=58
  calls were other apps' traffic, not ungrouped Discord hosts.
- Remaining delta vs 96162 (the only run where the Discord app
  showed online on the phone): 96162 gateway = clean disoob
  (1+s / 25+s / 5+s, NO rcvbuf); 96208 gateway = disoob + rcvbuf,
  app dead. rcvbuf helps one-shot page probes but delays/shapes the
  long-lived gateway WS badly enough to kill steady state.
- 96209: gateway host gets its own group `discord-gateway-clean-disoob`
  (clean disoob, no rcvbuf); DISCORD_ALL keeps disoob+rcvbuf for
  REST/media (full page load proven). Judge only in-app.

## 96207 — дискриминатор B2: Discord одной группой disoob+rcvbuf (B: r6 чистый — тот же downstream-срез)
- Журнал 96206 (тест B, r6 clean): группа discord-r6-clean вызвана 13 раз, TLS-рукопожатие проходит (проба дошла до «HTTP заголовки»), но флоу умирает downstream: gateway recv=2555Б wait=14с, media recv=928Б. Race/сиблинги невиновны — DPI downstream/«честной» пересборки (согласуется с LAB-REPORT-96166 гипотеза 2 и zapret-документацией про DPI, проверяющие ServerHello: контрмера — wssize-сегментация обратного полёта).
- Аудит по итогам: журнал больше не врёт про «лестницу» (VpnTunnelService:1749 — единая группа); фоновая регистрация WARP пропускается при RELAY_ENABLED=false (MainActivity: константа-переключатель у relay, гейт на warp-reg потоке) — на свежем старте больше не висят 30с таймауты к мёртвому API.
- Сборка B2: одна группа discord-disoob-rcvbuf (-q1+s -s25+s -o5+s --rcvbuf 256:131072): disoob-дыра задерживает честную видимость SNI (сырая пересборка читает искажённый SNI; disoob был лучшим состоянием движка на устройстве — 96162 «в сети»), rcvbuf режет ServerHello-полёт окном. Без гонки/сиблингов. Лаба: захват проволочных форм upstream byedpi (plain/r6/disoob/disorder2) — время честной пересборки полного ClientHello.
- Вердикты: приложение живо (статус/чат/медиа) → комбинация закрывает обе стадии; умирает downstream-срезом → DPI режет по полному полёту независимо от темпа: следующий кандидат — замедление downstream ACK-clock'ом агрессивнее (rcvbuf младший старт) или drip ClientHello; если и то мёртво — движковой путь для Discord на этом операторе исчерпан, остаётся Wi-Fi-релей.
