package com.example.networkscanner;
import java.util.*;
/** Laboratory plan, no server addresses or credentials. Each group is an atomic method. */ public final class ServicePlanner {
    static final String[] YOUTUBE = {
        "youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "ggpht.com", "suggestqueries.google.com" };
    static final String[] TG_RELAY_HOSTS = {
        "web.telegram.org", "pclead.co.uk", "offshor.co.uk", "cakeisalie.co.uk", "noskomnadzor.co.uk", "lovetrue.co.uk", "sorokdva.co.uk", "pyatdesyatdva.co.uk", "kartoshka.co.uk", "sorokodin.co.uk", "pyatdesyatodin.co.uk", "notelega.co.uk", "ebally.co.uk", "nebally.co.uk", "havegreatday.co.uk", "pomogite.co.uk", "fixtelega.co.uk", "sadnews.co.uk", "onedaychamp.co.uk", "stopblocking.co.uk", "nothingthere.co.uk" };
    // Method for youtubei.googleapis.com, set by the large-hello
    // probe in AdaptiveProbe (default 8 = #9, the proven fallback).
    static volatile int youtubeiMethod = 8;
    // Telegram relay desync variant, repaired against the final
    // chain by VpnTunnelService (96086): 0=fakedsplit+md5sig (96103),
    // 1=METHODS[8], 2=clean heavy cascade, 3=fake-overlap.
    static volatile int tgVariant = 0;
    // Discord gateway desync variant, repaired against the final
    // chain by VpnTunnelService (96085): 0=clean heavy cascade,
    // 1=METHODS[8] disoob, 2=fakedsplit+md5sig (96103+),
    // 3=disoob + --rcvbuf userspace wssize (96109: the media
    // component every variant kept failing; same return-path
    // segmentation as googlevideo shape 4).
    // 4=clean hostfake autottl delta 2 (96120: the only gateway
    // shape with a recorded full score - 96096 journal
    // 101+sustained WS+64KB page - absent from the variant list
    // since 96085; variants 0-3 kept failing page/media).
    // Default 2. Upstream mechanics (desync.c get_tcp_fake): a
    // FAKE part replaces its segment in the stream; with FM_ORIG
    // the slice is a copy of the real hello with SNI rewritten
    // (segment hostfake, 96096-96099: probes pass, app flows die
    // at the server flight - the carrier reassembles and still
    // extracts the blocked SNI). Without --fake-sni/--fake-tls-mod
    // the slice comes from the prebuilt template hello instead:
    // the reassembled hello then carries template bytes at the
    // hostname position and no parseable blocked SNI. The clean
    // template form never actually engaged on device before
    // (96085-era groups were detached by embedded -Ku segments).
    // 96102 device verdict: template fake also died at
    // recv=1554 (HTTP 200/0 bytes). 96103: zapret ALT3 analogue
    // the fork supports natively - hostfake-mod whole-hello
    // fake (__fake 0+ne__, offset 0) + -S md5sig so the server
    // drops the fake on MD5 mismatch at any TTL; the real
    // hello follows untouched.
    static volatile int gatewayVariant = 2;
    // 96156: Discord components decoupled (old DpiRules separate
    // selection revived in the current planner): REST hosts and
    // media/CDN hosts may follow their own variants, chosen by
    // the final-chain walk's per-component measurements. -1 =
    // follow gatewayVariant (pre-96156 behaviour).
    static volatile int discordRestVariant = -1;
    static volatile int discordMediaVariant = -1;
    // 96234: adaptive revival. -1 = pinned built-in form (96233
    // emissions); >=0 = candidate method index into
    // DiscordMediaAuto.flags (shared table 0..12), installed by
    // the conditional Discord walk in VpnTunnelService when the
    // Итог probes for that component fail. last* remember the
    // youtube/discord ints of the most recent build() so the
    // walk can reinstall the same plan with new Discord shapes.
    static volatile int gatewayMethod = -1, restMethod = -1, mediaMethod = -1;
    static volatile int lastYoutube = 1, lastDiscord = 1;
    // googlevideo desync shape, A/B-tested on the device at
    // startup (96098): 0=segment hostfake delta1 (default,
    // 96105: fakedsplit broke googlevideo even on Wi-Fi - TLS
    // error probe - while scoring Discord gateway 3/3),
    // 1=METHODS[8] disoob, 2=clean cascade, 3=fakedsplit,
    // 4=segment hostfake + --rcvbuf, 5=clean cascade + --rcvbuf,
    // 6=full-hello hostfake without md5sig (96116, Flowseal
    // #17781 hostfakesplit analogue for googlevideo)
    // 7=segment hostfake orig + md5sig fooling (96145).
    // (userspace wssize pair, 96108/96112: upstream youtube-ws
    // is wssize_fixer + multidisorder; shapes 4/5 are its two
    // fork-translatable halves):
    // upstream zapret-discord-youtube youtube-ws profile splits
    // the server flight so the DPI never sees a whole TLS record
    // on the return path; the fork's rcvbuf sets an initial
    // SO_RCVBUF and restores the rest value after ~2 KB).
    // All ClientHello-only shapes stalled the fragment
    // probe at HTTP 200/0 bytes on different days; the phone
    // picks empirically and remembers per network type.
    static volatile int googlevideoShape = 0; // 96154 rollback: dedicated shapes retired, field kept for saved-choice compatibility; was: fakedsplit+md5sig (shape 6 sans -S: fragment/flight/app all-zero in 96144)
    // Clean cascade (fake-free, server-safe at any TTL): the
    // ladder lives in the FIRST group - the 96096 leading -An had
    // left the --hosts group empty. Detect subgroups engage only
    // on reconnect after torst/redirect/ssl_err.
    static final String[] CASCADE_CLEAN = { "-d1", "-s0+s", "-d3+s", "-s6+s", "-d9+s", "-s12+s", "-d15+s", "-s20+s", "-d25+s", "-s30+s", "-d35+s", "-At,r,s", "-s1", "-q1", "-At,r,s", "-s5", "-o25000+s" };
    static final String[] [] METHODS = {
        {
            "--split", "1+s", "--disorder", "3+s", "--oob", "1+s" }, {
            "--oob", "1", "--tlsrec", "-5+se" }, {
            "--tlsrec", "0+sm" }, {
            "--disoob", "1", "--disorder", "3+s" }, {
            "--disorder", "1", "--tlsrec", "1+s" }, {
            "--split", "1+s", "--disorder", "3+s" }, {
            "--oob", "3+s" }, {
            // Heavy cascades copied from ScoutProfiles.FLAGS. On a real mobile
            // network every light method above timed out at the TLS stage for
            // Discord (YouTube passed with method 2), so selection gets these
            // stronger variants too; the search stays bounded by the thread
            // and 60s caps in ServiceSelector/AdaptiveProbe.
            "-d1", "-d3+s", "-s6+s", "-d9+s", "-s12+s", "-d15+s", "-s20+s", "-d25+s", "-s30+s", "-d35+s", "-r1+s", "-a1", "-As", "-d1", "-d3+s", "-s6+s", "-d9+s", "-s12+s", "-d15+s", "-s20+s", "-d25+s", "-s30+s", "-d35+s", "-a1" }, {
            "-q1+s", "-s25+s", "-o5+s" }, {
            // zapret hostfake (ALT3 translation): split at Host start, send
            // fake ClientHello copy spanning the Host segment with SNI
            // rewritten to a decoy (www.google.com) and orig TLS random/key
            // fields. The DPI sees a decoy allowed SNI; the server reassembles
            // the real ClientHello. TTL 8 dies beyond the DPI.
            "--split", "0+h", "--fake", "0+he", "--fake-offset", "0+h", "--ttl", "8", "--fake-sni", "www.google.com", "--fake-tls-mod", "orig", "-Ku", "-V", "19294-19344", "-a", "6", "-Ku", "-V", "50000-50100", "-a", "6", "-Ku", "-V", "443", "-a", "6", "--quic-rand" }, {
            // ALT3 with ya.ru decoy (same shape, Russian-allowed decoy SNI).
            "--split", "0+h", "--fake", "0+he", "--fake-offset", "0+h", "--ttl", "8", "--fake-sni", "ya.ru", "--fake-tls-mod", "orig", "-Ku", "-V", "19294-19344", "-a", "6", "-Ku", "-V", "50000-50100", "-a", "6", "-Ku", "-V", "443", "-a", "6", "--quic-rand" }, {
            // zapret fake-with-overlap (ALT2/ALT6 translation): fake the whole
            // first part with a decoy-SNI ClientHello copy; real bytes follow.
            "--split", "1", "--fake", "-1", "--fake-offset", "1", "--ttl", "8", "--fake-sni", "www.google.com", "--fake-tls-mod", "orig", "-Ku", "-V", "19294-19344", "-a", "6", "-Ku", "-V", "50000-50100", "-a", "6", "-Ku", "-V", "443", "-a", "6", "--quic-rand" }, {
            // hostfake + dupsid: duplicate session id in the fake separates it
            // from the original at the server (zapret FAKE TLS AUTO / ALT9).
            "--split", "0+h", "--fake", "0+he", "--fake-offset", "0+h", "--ttl", "8", "--fake-sni", "www.google.com", "--fake-tls-mod", "dupsid", "-Ku", "-V", "19294-19344", "-a", "6", "-Ku", "-V", "50000-50100", "-a", "6", "-Ku", "-V", "443", "-a", "6", "--quic-rand" }, {
            // hostfake with randomized TLS fields (rand) + google decoy.
            "--split", "0+h", "--fake", "0+he", "--fake-offset", "0+h", "--ttl", "8", "--fake-sni", "www.google.com", "--fake-tls-mod", "rand", "-Ku", "-V", "19294-19344", "-a", "6", "-Ku", "-V", "50000-50100", "-a", "6", "-Ku", "-V", "443", "-a", "6", "--quic-rand" }, {
            // multisplit-disorder clone (Flowseal ALT6: split+disorder at
            // seqovl-like offsets inside SNI).
            "--split", "1+s", "--disorder", "1+s", "-Ku", "-V", "19294-19344", "-a", "6", "-Ku", "-V", "50000-50100", "-a", "6", "-Ku", "-V", "443", "-a", "6", "--quic-rand" }, CASCADE_CLEAN
        };
    static void addGroup(ArrayList < String > out, String[] hosts, int method) {
        if (method < 0) return;
        out.add("--hosts");
        out.add(":" + String.join(" ", hosts));
        Collections.addAll(out, METHODS[ method]);
        Collections.addAll(out, "--auto", "n");
        }
    // Clean hostfake group (no embedded -Ku segments): a fake
    // ClientHello with decoy SNI spans the real SNI at the DPI
    // while its low TTL keeps it from the server, which then
    // reassembles the untouched real ClientHello.
    // Fixed TTL kept arriving at carrier-nearby anycast edges
    // (TTL 8 in 96090, TTL 4 in 96093/96094: 101 passed, sustained
    // flows died - the decoy reached Cloudflare on the lucky
    // routes and the server answered the google.com copy).
    // 96096: fallback TTL 3 plus the fork's --autottl
    // (delta 2, clamp 3..12): the engine measures the reply TTL
    // per destination IP and sets fake TTL = hops-2, so the fake
    // dies just before the server on any route length. When the
    // measurement is unavailable the engine falls back to TTL 3.
    static void addHostfakeGroup(ArrayList < String > out, String[] hosts) {
        addHostfakeGroup(out, hosts, "2:3-12");
        }
    // Delta 1 (googlevideo/relay/youtubei): fake TTL = hops-1 puts
    // the decoy in front of the deepest DPI taps that still spare
    // the server. The rare ECMP route one hop shorter lets the
    // fake arrive and kills that one connection; apps retry with
    // the next host/range, which video/relay stacks do anyway.
    // Delta 2 (gateway/discord, 96096 journal: 101+sustained+64KB
    // page OK) keeps a wider safety margin for long-lived WS.
    static void addHostfakeGroup(ArrayList < String > out, String[] hosts, String autottl) {
        addGroupRaw(out, hosts, "--split", "0+h", "--fake", "0+he", "--fake-offset", "0+h", "--ttl", "3", "--fake-sni", "www.google.com", "--fake-tls-mod", "orig", "--autottl", autottl);
        }
    // Fakedsplit + MD5 fooling (96103, zapret ALT3 analogue):
    // one FAKE part spanning the whole buffer (__fake 0+ne__),
    // fake-offset 0, --fake-tls-mod hostfake builds a complete
    // rewritten hello (decoy SNI, consistent lengths) sent as
    // its own packet; -S adds a TCP MD5 option so the server
    // drops the fake on signature mismatch at any TTL (autottl
    // only governs how deep the fake travels), and the real
    // hello follows in the stream untouched.
    static void addFakedsplitGroup(ArrayList < String > out, String[] hosts, String autottl) {
        addGroupRaw(out, hosts, "--fake", "0+ne", "--fake-offset", "0", "--fake-sni", "www.google.com", "--fake-tls-mod", "hostfake", "-S", "--ttl", "4", "--autottl", autottl);
        }
    // One desync shape per gateway variant (96090): applied to the
    // gateway hosts AND the whole DISCORD array. The 96089 journal
    // shows the handshake probe passing while app flows died
    // mid-stream on discord.com/media under the old pinned method,
    // so the final-chain walk now governs every Discord host with
    // the variant it proves (sustained WS + sustained page bytes).
    // 96217: the 96164 in-engine race ladder (addDiscordLadder) was deleted
    // 96209: host coverage is NOT the gap - upstream host_cmp
    // (mpool.c, CMP_HOST) matches by suffix on a label boundary,
    // so "discord.com" in this list covers api.discord.com and
    // "discordapp.net" covers media.discordapp.net (verified in
    // source 2026-12-30; the 96208 app-dead verdict therefore
    // cannot be an ungrouped-app-hosts effect).
    // 96214: gateway.discord.gg REMOVED from this list - in the
    // 96213 journal the gateway group got ZERO calls while the
    // summarizer showed "host cache hit: gateway.discord.gg ->
    // group=4": a persisted host-cache entry written by the 96208
    // plan (single discord group) pointed at group index 4, which
    // in the 96209 split is the rcvbuf group, so the gateway WS
    // silently ran on rcvbuf again and the split never engaged.
    // The gateway host now lives ONLY in DISCORD_GATEWAY, and the
    // persisted cache is gone entirely (below), so no stale index
    // or group-order path can steal it.
    // 96218 split: REST hosts (2048 window proven by the full
    // 65536B page in 96217) vs media/CDN hosts (pure 256:256
    // trickle - media.discordapp.net stalled at recv=2336B and
    // discord.media at 1381B under 2048 while discord.com
    // delivered 76KB on the same group).
    // 96257 CORRECTION to the 96209 note above: upstream suffix
    // host_cmp does NOT hold in this fork. Journal counters:
    // g4(media)=0 in every recent session while media.discordapp
    // .net final-chain traffic demonstrably flows (image-probe
    // body timeouts); g6(YOUTUBE)=0 in a session where the
    // www.youtube.com probe passed (HTTP 302) - it rode the
    // catchall. Exact-host groups always match (g3
    // gateway.discord.gg, g5 discord.com). The fork --hosts
    // matching is EXACT-host: bare "discordapp.net"/"discord.com"
    // never covered their subdomains here, so media.discordapp
    // .net and api.discord.com rode the tlsrec catchall all
    // along and the 96244 media pin verdict measured the
    // catchall, not the pin. Exact FQDNs added below; suffix
    // entries kept (harmless under either semantics).
    // 96258: swap, don't append. The first build with both
    // additions (96257: MEDIA token 6 hosts / ~99 chars, REST
    // 4 hosts) coincided with an engine-wide failure session
    // (Jan 2 03:11: YouTube probes all dead too, startup 64s,
    // every group ~0 calls while the engine technically ran
    // and ungrouped aux worked). Hypotheses: fork --hosts list
    // length/count limit silently corrupting later groups, or
    // a hostile carrier window. Either way, hold token size at
    // pre-96257 levels: bare suffix entries are dead weight
    // under exact matching, so they make room for the exact
    // FQDNs. Judge: YouTube probes green = engine healthy;
    // g4 > 0 on media traffic = the group engages.
    static final String[] DISCORD_REST = {
        "discord.gg", "discord.com", "api.discord.com" };
    static final String[] DISCORD_MEDIA = {
        "media.discordapp.net", "cdn.discordapp.com",
        "discordcdn.com", "discordcdn.net" };
    // 96209 gateway split: 96162 in-app presence worked with the
    // gateway on CLEAN disoob (disorder 1+s split 25 OOB) and no
    // rcvbuf; 96208 put the gateway on disoob+rcvbuf and the app
    // died although probes went green. So the gateway WS got its
    // proven 96162 form back in 96209, while the REST/media hosts
    // kept disoob+rcvbuf (full 65536B page load in 96208).
    // 96215 verdicts: 96213 split never engaged (stale persisted
    // host-cache, fixed in 96214); 96214 journal shows the clean
    // group engaged (g3=3 calls) yet gateway still cut downstream
    // at recv=1322B - the 96162 form is NOT sufficient on this
    // carrier anymore. Fork rcvbuf semantics (disassembly, 96108):
    // initial SO_RCVBUF at connect, restore value applied after
    // 2049 proxied bytes; 256:131072 therefore opens the window
    // to 128KB right after the first flight fragment and the DPI
    // completes the certificate reassembly -> cut (~5KB in 96213).
    // 96215: restore value 256 too - the window NEVER opens, the
    // whole ServerHello flight trickles below reassembly size.
    // 96268: voice hosts join the gateway group. Random
    // *.discord.media voice servers and latency.discord.media
    // previously fell into the catch-all and stalled at
    // recv=1343B/517B during call auth (96269 journal: presence
    // up, voice Identify/auth exchange cut at the first
    // flight). The leading-dot entry tests fork suffix matching
    // - if the fork is exact-only it stays inert and the exact
    // latency host still engages. Judge: g3 calls on call
    // attempts + discord.media stall lines gone.
    static final String[] DISCORD_GATEWAY = { "gateway.discord.gg", "latency.discord.media", ".discord.media" };
    // Flags + userspace-wssize rcvbuf appended (96112): the fork
    // validates the initial window b in [256, 1048576] and the
    // restore value <= 4194304 (handler disassembly, 96110).
    static void addGroupRaw(ArrayList < String > out, String[] hosts, String... flags) {
        out.add("--hosts");
        out.add(":" + String.join(" ", hosts));
        Collections.addAll(out, flags);
        Collections.addAll(out, "--auto", "n");
        }
    // 96234/96235: install a verified Auto shape EXACTLY as
    // probed (old DpiRules did the same) - no rcvbuf appended,
    // the probe never saw one.
    static void addShapedGroup(ArrayList < String > out, String[] hosts, String comment, String[] flags) {
        ArrayList < String > all = new ArrayList < > ();
        all.add("--comment");
        all.add(comment);
        all.addAll(Arrays.asList(flags));
        addGroupRaw(out, hosts, all.toArray(new String[0]));
        }
    public static ArrayList < String > build(String engine, int port, int youtube, int discord) {
        if (engine == null || engine.isEmpty() || port < 1 || port > 65535 || youtube < - 1 || youtube >= METHODS.length || discord < - 1 || discord >= METHODS.length) throw new IllegalArgumentException();
        lastYoutube = youtube; lastDiscord = discord;
        ArrayList < String > out = new ArrayList < > (Arrays.asList(engine, "--ip", "127.0.0.1", "--port", Integer.toString(port)));
        // Discord voice UDP fakes come
        // FIRST (96096): the engine's UDP group pick takes the
        // first group passing layer-3/4 checks and never consults
        // --hosts, so any earlier proto=0 group (youtubei etc.)
        // silently stole every UDP flow and the tail voice blocks
        // below the catch-all never engaged (simulated). These
        // groups are UDP-only (IS_UDP bit), so TCP routing below
        // is unaffected.
        // 96218: voice UDP fake count 6 -> 1 (96217 RTC verdict
        // "invalid route": discovery may be confused by a burst
        // of fakes ahead of the real packet; community form is 1).
        // 96230: fake 1 -> 0. User verdict: calls never connect
        // (96217 on fake=6, 96218+ on fake=1) while the 19294
        // group engages (96227 journal: UDP desync g0x18,
        // discovery to :19295). Count tuning is falsified as the
        // fix; remaining candidates are a fake datagram ahead of
        // discovery/DTLS breaking server session binding, or a
        // carrier port-range throttle. Discriminator: relay
        // voice UDP untouched (UDP-only groups, TCP unaffected).
        // If calls still fail with discovery retries in the
        // journal, it is the port-range wall, not the shape.
        out.add("-Ku"); out.add("-V"); out.add("19294-19344"); out.add("-a"); out.add("0"); out.add("--auto"); out.add("n");
        out.add("-Ku"); out.add("-V"); out.add("50000-60000"); out.add("-a"); out.add("0"); out.add("--auto"); out.add("n");
        // 96154 ROLLBACK TEST: the 96116 QUIC fake-Initial group
        // (-Kq -a 10 --quic-rand) is retired - QUIC/443 now
        // relays plain, as before 96116. The group engaged on
        // every app UDP/443 flow (desync UDP x127 in the 96152
        // journal) while video stayed dead, and the user reports
        // video worked in the pre-96116-era builds. Whether
        // endpoints answer real Initials is still measured by
        // the valid-QUIC probe in VpnTunnelService.
        // Evidence 2026-12-26 00:29 (96067 journal): when Discord stayed
        // unconfirmed, its hosts fell through to ByeDPI's catch-all group
        // with no desync at all; the carrier let TCP and the first server
        // flight through (recv=517) then stalled every discord.com and
        // gateway.discord.gg TLS flow for ~12s. An unconfirmed service
        // therefore gets its best-known method as an unverified fallback
        // (YouTube #2, Discord #9) instead of no group. Pair verification
        // through Xray then also exercises the fallback.
        // Dedicated app-endpoint groups come FIRST and Discord's main
        // group is pinned to #9: the 96070 dump shows the previous
        // arrangement failing twice over - gateway.discord.gg fell
        // into the plain catch-all group (exit stats: the hostfake
        // gateway group had calls=0, every gateway flow stalled after
        // a 517-byte first flight for 5-17s), and discord.com under a
        // probe-confirmed light method #2 passed our small-hello
        // probes while the app's own flows stalled mid-response
        // (1-8 KB received, then waiting-reply timeouts of 6-17s).
        // The hostfake method #10 embeds -Ku segments that appear to
        // detach the --hosts binding in planner context. Reordering
        // the groups first + disoob #9 (96071) made the gateway match
        // and pass the first flight, but flows still died at
        // 2.4-2.5 KB after 6-19s waits - hence clean hostfake above.
        // Discord selection still runs
        // and is journaled, but the final engine no longer trusts a
        // light Discord confirmation.
        // Gateway: variant from gatewayVariant (96085 final-chain
        // WS repair). Default 0 = clean heavy cascade (METHODS[15]
        // without -Ku segments, which detach --hosts binding).
        // Earlier trials: #9 passed the first flight (2.4-2.5 KB)
        // then died; clean hostfake and heavy cascade #8 stalled
        // at recv~519.
        // youtubei.googleapis.com (app feed/player API) back on #9:
        // 96072 moved it to light #2 for speed and every app flow
        // died - large ClientHellos (1551-2046 B) reached the server
        // with recv=0 and closed waiting-reply after 5.6-26s, while
        // the small probe hello to www.youtube.com passes #2 fine.
        // #9 answers slower (slow-reply rounds, retransmit-based
        // disorder) but is the only method with observed complete
        // youtubei flows on device (96069-96071). Working slowly
        // beats not working at all.
        if (youtubeiMethod == 9) {
            // Clean hostfake (no embedded -Ku segments, which detach
            // the --hosts binding): a fake ClientHello with decoy SNI
            // spans the real SNI and its TTL 8 dies before the server.
            // A DPI that reassembles the stream flags the decoy, so
            // later player/feed flights on this connection are not
            // throttled (96083: slow-reply rounds grew to 48s).
            addHostfakeGroup(out, new String[] { "youtubei.googleapis.com" }, "1:3-12");
            }
        else if (youtubeiMethod == 10) addFakedsplitGroup(out, new String[] { "youtubei.googleapis.com" }, "1:3-12");
        else addGroup(out, new String[] { "youtubei.googleapis.com" }, youtubeiMethod);
        // Discriminator B verdict (96206 journal): the clean r6
        // group engaged (13 calls) and flows still died after the
        // first ServerHello flight (gateway recv=2555B, then stall)
        // - race/sibling poisoning is ruled out; the carrier DPI
        // reassembles honestly and cuts downstream (zapret docs:
        // a DPI that checks the ServerHello is countered by
        // wssize-style return-flight segmentation). Test B2
        // (96207): ONE clean disoob+rcvbuf group - disoob's seq
        // hole delays honest ClientHello visibility (raw
        // reassembly reads a corrupted SNI, LAB-REPORT-96166 wire
        // table; disoob was also the best engine state on device,
        // 96162 status-online) and --rcvbuf 256:131072 window-
        // splits the ServerHello flight so it completes slowly.
        // No race, no ladder, no siblings. Relay stays disabled
        // (MainActivity.applyWarp), Discord reaches the engine.
        // 96215: gateway = disoob + rcvbuf 256:256 (window never
        // opens; see DISCORD_GATEWAY comment). REST/media group
        // 96216: REST/media group gets the same trickle - the
        // 96215 in-app verdict was "connected, but images and
        // chat history do not load" on 256:131072 (media cut at
        // recv=2536B, discord.com after ~31KB), while the gateway
        // trickle held with zero cut lines.
        if (gatewayMethod < 0) addGroupRaw(out, DISCORD_GATEWAY, "--comment", "gw-disoob-trickle", "-q1+s", "-s25+s", "-o5+s", "--rcvbuf", "256:256");
        else addShapedGroup(out, DISCORD_GATEWAY, "gw-disoob-trickle", DiscordMediaAuto.flags(gatewayMethod));
        // 96219: MEDIA group emitted BEFORE REST - cdn.discordapp.com
        // (attachment CDN) also suffix-matches REST's discordapp.com;
        // first match wins, so the explicit media entry must come first.
        // 96225: media restore 256 -> 1024. 96224 journal: pure
        // 256:256 starves bulk bodies (image probe timeout, media
        // hosts stuck) with NO cut lines, while the gateway on the
        // identical form passed a 16728B milestone - the form is
        // DPI-safe, the window is throughput-fatal for media
        // payloads. Init stays 256; only the post-2049B restore
        // widens (still 2x below REST's proven 2048).
        // 96228: the 96227 journal freezes media at exactly the
        // first-flight end (media.discordapp.net recv=1178,
        // discord.media recv=1410 twice) at EVERY window tried
        // (256 starved, 1024 frozen, 2048 froze at 2336 in 96217)
        // while REST delivered 81KB on one flow. TLS 1.3 encrypts
        // the certificate, so the DPI can only key on the
        // ClientHello SNI - the return window is irrelevant for
        // media. Media switches to clean hostfake (decoy SNI
        // www.google.com, delta-2 autottl, the shape with recorded
        // Discord success at 96096); rcvbuf 256:1024 stays.
        // 96233: fakedsplit (zapret ALT3 analogue): one fake
        // packet spans the whole ClientHello buffer (decoy SNI),
        // -S MD5 makes the server drop it at any TTL; the real
        // hello follows untouched. Last untried mechanism for
        // content classes after hostfake froze at flight scale
        // across every class in the 96232 journal. FALSIFIED on
        // device (96237/96240/96243 journals: TLS errors).
        // 96244: media switches to the walk-verified winner from
        // the 96243 mobile journal - DiscordMediaAuto.flags(12)
        // (--oob 1 --disorder 1 --tlsrec 1+s) passed 2x128KiB
        // sustained on media.discordapp.net straight from the
        // aux probe engine. Installed exactly as probed (no
        // rcvbuf). REST/gateway keep their pinned forms; the
        // widened family-2 hunt (flags 13..20) runs only via
        // the conditional walk.
        // 96260: --tls-pad REMOVED (was 96259). padHello archaeology
        // (96081, PreviewAuto comment): 517B is the size of the
        // Discord app's own Cronet ClientHello on device (byedpi
        // debug "n=517"); padding was introduced so PROBES match
        // the app's hello size (small Java hellos passed methods
        // that then failed the app) - probe fidelity, not a DPI
        // trick. So app traffic in the chain already sends a
        // 517B hello unaided; the fork --tls-pad can only no-op
        // (target semantics) or overshoot to ~1034B (amount
        // semantics) on app flows. Empirically the 96259 build's
        // pre-walk image probe (Conscrypt hello through the chain)
        // stalled on the body exactly as without tls-pad. The
        // probe stall is a probe-hello artifact; the judge is
        // the app itself (aux wins AT app-hello fidelity).
        if (mediaMethod < 0) addGroupRaw(out, DISCORD_MEDIA, "--comment", "discord-media-oobtlsrec", "--oob", "1", "--disorder", "1", "--tlsrec", "1+s");
        else addShapedGroup(out, DISCORD_MEDIA, "discord-media-oobtlsrec", DiscordMediaAuto.flags(mediaMethod));
        // 96217: REST rest=2048 (effective window ~4KB) - 256:256
        // starved bootstrap (96216 "dead" verdict), 256:131072
        // bursts after 2049B and the DPI cuts (~2.5KB media).
        // 96231: REST request desync disoob -> clean hostfake
        // delta-2 (96230 journal: even the page/Gateway probes
        // timed out that session and discord.com froze at
        // recv=1152B - same flight-end freeze as media, while
        // youtubei already runs this exact hostfake shape
        // successfully on this device). rcvbuf 256:2048 kept.
        // 96233: REST follows media to fakedsplit (see above);
        // rcvbuf 256:2048 kept, gateway untouched.
        // 96261: fakedsplit REST falsified end-to-end (Jan 2
        // in-app verdict: gateway presence now STABLE online via
        // the trickle pin, but messages/media/auth dead and
        // discord.com itself unreachable through the VPN - the
        // page probe TLS-errors through g5 in every session).
        // Revert REST to the 96217 form: disoob trickle tokens
        // (the family currently holding gateway presence) +
        // rcvbuf 256:2048. Gateway pin untouched (works).
        // 96263: window 2048 -> 256 (gateway-identical trickle).
        // 96262 session: padded aux REST WITH the rcvbuf family
        // (methods 21-24) still found no winner, and the unpadded
        // chain probe flipped pass(65536B)->timeout between
        // sessions. Both Conscrypt instruments fail to predict
        // Cronet (browser ERR_CONNECTION_CLOSED on discord.com
        // while probes passed). The browser is the REST oracle
        // now; A/B ladder by pin, one variable per build. First
        // candidate: the 256:256 window - the exact window the
        // gateway pin uses for the Cronet flows that DO pass
        // (presence). Walk suspended in the same build (below in
        // VpnTunnelService) so Conscrypt-biased installs cannot
        // clobber a Cronet-working pin mid-session.
        // 96264: rcvbuf DROPPED for REST (ladder step 2). Step 1
        // (256:256, 96263) starved the page: journal shows
        // discord.com recv=2158B over a 30s hang - throughput
        // death, same as Dec 96216. Gateway survives 256:256
        // because WS frames are tiny; pages are not. Step 2 =
        // clean disoob with NO rcvbuf: the 96162 form, the only
        // Cronet-passing Discord evidence on record (app
        // online). Browser discord.com remains the oracle.
        if (restMethod < 0) addGroupRaw(out, DISCORD_REST, "--comment", "discord-rest-disoob", "-q1+s", "-s25+s", "-o5+s");
        else addShapedGroup(out, DISCORD_REST, "discord-rest-disoob", DiscordMediaAuto.flags(restMethod));
        // 96154 ROLLBACK TEST: no dedicated googlevideo group.
        // The original simple planner (d9507b4) carried
        // googlevideo.com inside YOUTUBE under the page-selected
        // method; dedicated shapes arrived later (96096 segment
        // hostfake, 96103 fakedsplit, 96145 forced shape 3 at
        // startup despite 96105 recording that fakedsplit broke
        // googlevideo even on Wi-Fi) while the UI/image path
        // (youtubei #9, catch-all) was being repaired - video
        // dead, images perfect. googlevideo.com stays in the
        // YOUTUBE hosts below and falls under that group again;
        // googlevideoShape no longer reaches the plan (the
        // startup battery is disabled with this rollback).
        addGroup(out, YOUTUBE, youtube < 0 ? 1 : youtube);
        // (Discord hosts are fully covered by the ladder above;
        // no second Discord group - duplicate hosts would shadow
        // ladder rungs in find_dp order.)
        // Telegram relay hosts (bridge pool SNI *.web.telegram.org
        // and CF-proxy kws* base domains): variant from tgVariant
        // (96086 final-chain TLS repair). Hostfake (96085) and the
        // #9 group (96083) both still died at recv=517 on the
        // device, so the startup walk tries the other shapes in
        // the real grouped config. Refreshed CF domains not in
        // this list are covered by the catch-all below.
        if (tgVariant == 1) addGroup(out, TG_RELAY_HOSTS, 8);
        else if (tgVariant == 2) addGroupRaw(out, TG_RELAY_HOSTS, CASCADE_CLEAN);
        else if (tgVariant == 3) addGroupRaw(out, TG_RELAY_HOSTS,
            "--split", "1", "--fake", "-1", "--fake-offset", "1", "--ttl", "8", "--fake-sni", "www.google.com", "--fake-tls-mod", "orig");
        else addFakedsplitGroup(out, TG_RELAY_HOSTS, "1:3-12");
        // Telegram CF-relay domains (kws<dc>.<domain>) are NOT
        // pinned to a strong group here: the #9 disoob trial
        // (96083) still died mid-handshake with retransmit delays,
        // and the plain catch-all (96082) died at recv=260. They
        // fall into the light tlsrec catch-all below; overriding
        // the bridge order (direct TCP before CF) matters more.
        // Telegram DCs are reached by IP literal (bridge dcRedirects
        // and the official app's hardcoded DCs), so --hosts groups
        // never match them and they fall into the plain catch-all
        // with no desync. That is why the bridge works on Wi-Fi
        // (no DPI) and dies on mobile. This ipset group fragments
        // the first packet at byte 8 regardless of protocol
        // (TelegramAuto candidate shape) for the DC IPs this app
        // actually uses.
        out.add("--ipset");
        out.add(":149.154.174.100 149.154.167.220 149.154.170.100 149.154.175.50 149.154.167.51 95.161.76.100 149.154.175.100 149.154.167.91 149.154.171.5 91.108.56.130 149.154.167.50");
        out.add("--split");
        out.add("8");
        out.add("--auto");
        out.add("n");
        // 96251: MASQUE endpoint ipset group. Replaces the 96250
        // --hosts masque-outer group, which got ZERO calls in the
        // 96250 journal: usque dials the endpoint by IP literal
        // (config IPs), and --hosts groups never match IP-literal
        // flows - the same reason the TG DC group above is ipset.
        // The heavy cascade rides the outer ClientHello to
        // 162.159.198.2/.1 so the carrier cannot reassemble or
        // fingerprint it; under the light catch-all split the
        // data phase died in every 96246-96250 session.
        out.add("--ipset");
        out.add(":162.159.198.2 162.159.198.1");
        Collections.addAll(out, METHODS[7]);
        out.add("--comment");
        out.add("masque-outer");
        out.add("--auto");
        out.add("n");
        // App-specific endpoints get the strong disoob cascade (#9)
        // regardless of the page-selected method. The browser-proven
        // light YouTube method (#2) is only probe-evidenced for
        // www.youtube.com; the app home feed goes to
        // youtubei.googleapis.com and Discord chat rides the
        // gateway.discord.gg websocket, both with large app
        // ClientHellos the light methods were never measured against
        // (96067 dump: suggestqueries/redirector flows stalling in
        // the catch-all group, gateway recv=517 stalls). #9 is the
        // only method with observed full final-chain successes
        // (Discord page 200 at 22:21, Gateway API 206 in the 96068
        // journal), so it is the evidenced strong choice here; the
        // hostfake methods #10-#14 never passed a probe on device
        // for discord.com - but the gateway websocket is the one
        // endpoint zapret's Discord strategy (ALT3) targets with
        // hostfake, and the 96069 final chain proves discord.com
        // itself is fine under #9 (page 200 complete, Gateway API
        // 206) while the app still cannot connect, so the gateway
        // (Superseded by the 96070 dump evidence above: that hostfake
        // gateway group never matched a single flow.)
        // The carrier blackholes UDP 443 and the YouTube/Discord apps
        // prefer QUIC. Silent drops (carrier blackhole, ByeDPI
        // --drop-quic, an Xray blackhole rule) left the apps hanging:
        // journals 20:30/22:21 show the tunnel healthy and the browser
        // playing while both apps load nothing on Wi-Fi and mobile.
        // A v2-upgrade decoy instead breaks the QUIC handshake
        // immediately, so Cronet-style stacks fall back to TCP fast.
        // Non-QUIC UDP (Discord voice ranges, DNS) matches other
        // groups and is unaffected.
        // Catch-all for unmatched TLS hosts (refreshed Telegram
        // CF domains, rotated googlevideo, ...): light record
        // split instead of plain passthrough - a visible SNI gets
        // the flow killed mid-handshake (96082 kws2 evidence).
        // Mirrors the DpiRules catch-all; TLS only, other protocols
        // unaffected, earlier groups still win.
        // (96250 masque-outer --hosts group replaced in 96251 by
        // the endpoint ipset group above: usque dials by IP
        // literal, --hosts never matches - it got 0 calls.)
        out.add("--tlsrec");
        out.add("1+s");
        out.add("--comment");
        out.add("catchall");
        out.add("--auto");
        out.add("n");
        // (Voice/QUIC UDP groups sit at the head of build() since 96096;
        // here only the TCP catch-all remains, last by design.)
        // 96164: per-domain winner cache (SNI -> group).
        // 96214: IN-MEMORY ONLY - the persisted --host-cache-file
        // variant is removed. A cache file written under an older
        // plan stores bare group indices; after the 96209 split
        // inserted a group, the stale index routed gateway flows
        // into the rcvbuf group (96213 journal: g3 calls=0,
        // "host cache hit: gateway.discord.gg -> group=4").
        // Within one run the plan never changes, so the in-memory
        // cache can only learn the single matching group per host.
        out.add("--host-cache");
        // Debug level 1: per-connection lines (SNI/host, group, QUIC
        // reject/drop events) into the captured engine log. Level 2 is
        // per-packet and deliberately not used. Voice counters match
        // exact SCOUT_VOICE_TRACE lines and ignore this output.
        out.add("-x");
        out.add("1");
        return out;
        }
    }
