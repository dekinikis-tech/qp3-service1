package com.example.networkscanner;
import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.*;
import hev.htproxy.TProxyService;
/** Experimental VPN: Xray SOCKS inbound + HEV tun2socks. */ public final class VpnTunnelService extends VpnService {
    public static final String START = "com.example.networkscanner.VPN_START", STOP = "com.example.networkscanner.VPN_STOP";
    public static volatile String state = "Отключён", detail = "", selectedKey = "";
    public static volatile boolean active = false;
    public static volatile long lastStopAt = 0;
    public static volatile VpnTunnelService current = null;
    private volatile int selectedProfile = - 1;
    private volatile boolean stopping = false;
    private volatile boolean xrayDnsMode = true;
    private volatile boolean dpiMode = false;
    private volatile boolean dpiPreviewFix = false;
    private volatile boolean dpiDiscordFix = false;
    private volatile int dpiStrategy = 0;
    private volatile int sessionStartId;
    private volatile Thread connectThread;
    private final Object lock = new Object(), stopLock = new Object();
    private ParcelFileDescriptor tun;
    private java.lang.Process core, bypass, masqueProc;
    private volatile boolean masqueMode = false;
    // MASQUE transport rotation (96197 phone journal: usque hung at
    // "Establishing MASQUE connection" with the stock SNI
    // consumer-masque.cloudflareclient.com; warp-lab proved the
    // endpoint accepts arbitrary SNI - routing is by IP and the cert
    // is key-pinned client-side). Until one SOCKS probe through usque
    // succeeds, the monitor rotates variants (H2/TCP443 vs H3/QUIC,
    // innocuous SNIs); a proven variant is locked for the session.
    // Rotation only restarts the usque subprocess - the YouTube
    // engine path is untouched.
    // 96199: all four IPv4 variants failed the probe on the phone;
    // warp-lab rejected every alternate IPv4 endpoint (key pin) and
    // --insecure got HTTP 400 - 162.159.198.2 is the only pinned
    // MASQUE endpoint and the carrier blackholes it. The IPv6
    // endpoint (2606:4700:103::2) leads the rotation now: the lab
    // cannot test it (no v6 route in the datacenter), the phone
    // has global IPv6; without a v6 route usque errors fast and the
    // probe rotates on as usual.
    // 96202 + warp-lab edge tests: the carrier blackholes
    // 162.159.198.2 outright (all SNI/transport variants), edge IPs
    // answer 400 to Connect-IP, alt IPs fail the key pin - the
    // Cloudflare relay is unreachable on this mobile network, full
    // stop. After one full rotation cycle the monitor therefore
    // locks variant 2 (H2 IPv4, SNI www.cloudflare.com - lab-proven)
    // and stops rotating: usque keeps retrying on its own, so on an
    // unblocked network (e.g. home Wi-Fi) the tunnel still comes up
    // on first Discord activity without another probe cycle.
    // 96243: the endpoint-.1 H2 variant rewrites endpoint_h2_v4
    // to 162.159.198.1 before spawn (see startMasque).
    // 96246: H3 IPv4 moved to index 2. The shipped usque binary
    // is now built from source with classical-only TLS curves
    // (no ML-KEM keyshare): the stock binary's QUIC Initial
    // exceeds the mobile path MTU and dies locally with
    // sendmsg EMSGSIZE before any carrier involvement
    // (96243 journal usque.log). Lock target was index 4.
    // 96248: rotation reordered by journal evidence. Only
    // H2 IPv4 (.2) ever connected on the mobile carrier
    // (96246: 3x Connected); IPv6 variants burn a full probe
    // budget each on a phone with no routable IPv6, H3 dies
    // to carrier-dead UDP, and the endpoint-.1 hook variant
    // fails deterministically (.1 presents a different
    // pinned TLS key - 3/3 x509 failures in the 96247
    // journal). .1 is dropped; the lock target is now
    // index 0 and rotation starts there, so the proven
    // variant is probed within seconds of session start.
    // IPv6 variants are skipped when the active network has
    // no non-link-local IPv6. Probe gate moved spawn+20s ->
    // spawn+3s with a ~28s per-variant budget (see monitor):
    // the probe's own CONNECT triggers establishment, and a
    // dead variant previously cost 20s wait + 25s probe.
    private static final String[][] MASQUE_VARIANT_ARGS = {
        {"--http2", "-s", "www.cloudflare.com"},
        {"--http2", "-s", "cloudflareaccess.com"},
        {"--http2", "--ipv6", "-s", "www.cloudflare.com"},
        {"--ipv6"},
        {"-s", "www.cloudflare.com"},
        {"-s", "cloudflareaccess.com"},
        };
    private static final String[] MASQUE_VARIANT_NAMES = {
        "H2 IPv4, SNI www.cloudflare.com",
        "H2 IPv4, SNI cloudflareaccess.com",
        "H2 IPv6, SNI www.cloudflare.com", "H3 IPv6",
        "H3 IPv4, SNI www.cloudflare.com",
        "H3 IPv4, SNI cloudflareaccess.com",
        };
    // 96248: fallback lock after a full unsuccessful cycle.
    private static final int MASQUE_LOCK_VARIANT = 0;
    private volatile int masqueVariant = 0;
    private String masqueEndpointBackup = null;
    private volatile boolean masqueUdpProbed = false;
    private volatile long masqueStartedAt = 0;
    private volatile long masqueLastProbeAt = 0;
    private volatile boolean masqueLocked = false;
    private volatile int masqueHealthFails = 0;
    private volatile java.util.ArrayList < String > lastDpiCmd;
    // 96268: last applyPlan install start; the monitor watchdog
    // defers engine restarts briefly after an install (ladder
    // installs own recovery - a watchdog double-start on port
    // 19993 killed the tunnel mid-ladder in the 96269 journal).
    private volatile long lastPlanInstallMs;
    private volatile int engineRestarts;
    private org.flowseal.tgwsproxy.proxy.ScoutBridge telegramBridge;
    private final java.util.concurrent.atomic.AtomicBoolean officialTestRunning = new java.util.concurrent.atomic.AtomicBoolean(false);
    public String checkOfficialRecovery() {
        if (!active || stopping || !dpiMode || !"LOCAL_DPI".equals(selectedKey)) return "Сначала включите экстренное подключение Scout.";
        if (!officialTestRunning.compareAndSet(false, true)) return "Эта проверка уже выполняется.";
        try {
            audit("Официальный резерв Telegram: начинаю краткую проверку DC4; не меняю настройки.");
            String report = OfficialRecoveryTest.run(socket -> protect(socket));
            audit("ОФИЦИАЛЬНЫЙ РЕЗЕРВ TELEGRAM: НАЧАЛО\n" + report + "\nОФИЦИАЛЬНЫЙ РЕЗЕРВ TELEGRAM: КОНЕЦ");
            return report;
            } catch (Throwable e) {
            audit("Официальный резерв Telegram: ошибка " + e.getClass().getSimpleName());
            return "Не удалось завершить проверку (" + e.getClass().getSimpleName() + ").";
            } finally {
            officialTestRunning.set(false);
            }
        }
    public String enableTelegramBridge() throws Exception {
        return enableTelegramBridge(false);
        }
    public String enableTelegramBridge(boolean auto) throws Exception {
        synchronized (lock) {
            if (!active || stopping || !dpiMode || bypass == null || !bypass.isAlive() || !state.equals("Экстренный режим включён")) throw new IOException("Сначала запустите экстренный режим и дождитесь подключения");
            if (telegramBridge == null) {
                android.content.SharedPreferences p = getSharedPreferences("tg_bridge_private", MODE_PRIVATE);
                String secret = p.getString("secret", null);
                if (secret == null || !secret.matches("[0-9a-f]{32}")) {
                    byte[] b = new byte[ 16];
                    new java.security.SecureRandom().nextBytes(b);
                    StringBuilder h = new StringBuilder();
                    for (byte x : b) h.append(String.format(java.util.Locale.ROOT, "%02x", x & 255));
                    secret = h.toString();
                    if (!p.edit().putString("secret", secret).commit()) throw new IOException("Не удалось сохранить секрет");
                    }
                org.flowseal.tgwsproxy.proxy.ScoutBridge bridge = new org.flowseal.tgwsproxy.proxy.ScoutBridge(secret, socket -> !stopping && active && protect(socket));
                try {
                    bridge.start();
                    telegramBridge = bridge;
                    } catch (Throwable e) {
                    try {
                        bridge.stop();
                        } catch (Throwable ignored) {
                        }
                    throw new IOException("Не удалось запустить локальный мост");
                    }
                audit("Telegram WS: локальный мост включён " + (auto ? "автоматически" : "вручную") + ", TLS с проверкой сертификата; доступ Telegram не проверен");
                }
            return telegramBridge.link();
            }
        }
    public String checkTelegramBridge() {
        org.flowseal.tgwsproxy.proxy.ScoutBridge b;
        synchronized (lock) {
            b = telegramBridge;
            if (b == null || stopping) return "Мост не запущен. Сначала нажмите «Подключить Telegram».";
            }
        try {
            return b.diagnose();
            } catch (Throwable e) {
            return "Не удалось проверить мост (" + e.getClass().getSimpleName() + ")";
            }
        }
    public String checkTelegramBridgeDetailed() {
        org.flowseal.tgwsproxy.proxy.ScoutBridge b;
        synchronized (lock) {
            b = telegramBridge;
            if (b == null || stopping) return "Мост не запущен. Сначала нажмите «Подключить Telegram».";
            }
        try {
            String data = networkDiagnosticSnapshot() + "\n" + b.diagnoseDetailed();
            audit("ДИАГНОСТИКА TELEGRAM НАЧАЛО\n" + data + "\nДИАГНОСТИКА TELEGRAM КОНЕЦ");
            return data;
            } catch (Throwable e) {
            audit("диагностика Telegram: ошибка " + e.getClass().getSimpleName());
            return "Не удалось проверить мост (" + e.getClass().getSimpleName() + ")";
            }
        }
    private String networkDiagnosticSnapshot() {
        try {
            android.net.ConnectivityManager cm = (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return "Сети: данные недоступны";
            StringBuilder out = new StringBuilder("Физические сети (без адресов и имени оператора):");
            int count = 0;
            for (android.net.Network n : cm.getAllNetworks()) {
                android.net.NetworkCapabilities c = cm.getNetworkCapabilities(n);
                if (c == null || c.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) continue;
                android.net.LinkProperties p = cm.getLinkProperties(n);
                boolean v4 = false, v6 = false;
                if (p != null) for (android.net.LinkAddress a : p.getLinkAddresses()) {
                    java.net.InetAddress x = a.getAddress();
                    if (x instanceof java.net.Inet4Address && !x.isLoopbackAddress() && !x.isLinkLocalAddress()) v4 = true;
                    if (x instanceof java.net.Inet6Address && !x.isLoopbackAddress() && !x.isLinkLocalAddress() && !x.isSiteLocalAddress() && !x.isMulticastAddress()) v6 = true;
                    }
                String nat = "неизвестно";
                if (android.os.Build.VERSION.SDK_INT >= 30 && p != null) {
                    android.net.IpPrefix pref = p.getNat64Prefix();
                    nat = pref == null ? "не сообщён" : "/" + pref.getPrefixLength();
                    }
                String kind = c.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) ? "мобильная" : c.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) ? "Wi-Fi" : "другая";
                out.append("\n").append(kind).append(": IPv4=").append(v4).append(", нелокальный IPv6=").append(v6).append(", NAT64=").append(nat).append(", internet=").append(c.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)).append(", validated=").append(c.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED));
                count ++;
                }
            if (count == 0) out.append(" не обнаружены или недоступны");
            return out.toString();
            } catch (Throwable e) {
            return "Сети: ошибка снимка (" + e.getClass().getSimpleName() + ")";
            }
        }
    private void audit(String entry) {
        synchronized (MainActivity.journalLock) {
            try {
                File target = new File(getFilesDir(), "journal.txt");
                String now = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.ROOT).format(new java.util.Date());
                // Append-only fast path: selection audits per probe, and
                // rewriting the whole (up to 120 KB) journal on every call
                // was O(n^2) flash churn during startup. Trimming to the
                // cap happens only once the file grows past it.
                try(FileOutputStream out = new FileOutputStream(target, true)) {
                    out.write((now + "  VPN: " + entry + "\n").getBytes(StandardCharsets.UTF_8));
                    }
                if (target.length() > 120000) {
                    StringBuilder data = new StringBuilder();
                    try(BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(target), StandardCharsets.UTF_8))) {
                        String l;
                        while ((l = r.readLine()) != null) data.append(l).append('\n');
                        }
                    while (data.length() > 120000) {
                        int k = data.indexOf("\n");
                        if (k < 0) {
                            data.setLength(0);
                            break;
                            }
                        data.delete(0, k + 1);
                        }
                    File temp = new File(getFilesDir(), "journal.tmp");
                    try(FileOutputStream out = new FileOutputStream(temp)) {
                        out.write(data.toString().getBytes(StandardCharsets.UTF_8));
                        }
                    temp.renameTo(target);
                    }
                } catch (Exception ignored) {
                }
            }
        }
    private File dpiLog() {
        return new File(getCacheDir(), "dpi-engine.log");
        }
    private File config() {
        return new File(getCacheDir(), "vpn-config.json");
        }
    private File xlog() {
        return new File(getCacheDir(), "vpn-core.log");
        }
    private File ulog() {
        return new File(getCacheDir(), "usque.log");
        }
    private File xaccess() {
        return new File(getCacheDir(), "xray-access.log");
        }
    private File tunconfig() {
        return new File(getCacheDir(), "vpn-tun.yml");
        }
    // Diagnostic logging capture (additive only; tunnel routing is NOT
    // changed). Xray writes an access log naming every inbound
    // connection (destination IP/host, TCP/UDP, port, outbound tag);
    // at normal shutdown the tails of that log and of the ByeDPI log
    // are appended to the journal so one app-test session shows what
    // YouTube/Discord actually attempted (QUIC UDP/443 volume, IPv6
    // destinations, uncovered hosts) instead of guessing. Failure of
    // the injection falls back to the stock config silently.
    private void enableXrayAccessLog() {
        try {
            xaccess().delete();
            org.json.JSONObject conf = new org.json.JSONObject(new String(java.nio.file.Files.readAllBytes(config().toPath()), StandardCharsets.UTF_8));
            org.json.JSONObject log = conf.optJSONObject("log");
            if (log == null) {
                log = new org.json.JSONObject();
                conf.put("log", log);
                }
            log.put("access", xaccess().getAbsolutePath());
            log.put("loglevel", "info");
            try(FileOutputStream f = new FileOutputStream(config())) {
                f.write(conf.toString().getBytes(StandardCharsets.UTF_8));
                f.getFD().sync();
                }
            audit("диагностика: журнал соединений Xray включён локально, маршруты не изменены");
            } catch (Exception ignored) {
            }
        }
    private java.net.DatagramSocket quicDecoySocket;
    // Local QUIC decoy: answers a QUIC Initial redirected here by
    // the Xray freedom outbound with a proper Version Negotiation
    // packet, so QUIC clients abort the handshake immediately and
    // fall back to TCP (the carrier silently drops UDP/443; waiting
    // that out cost ~5s per YouTube video start in the 96069 journal,
    // and a junk-bytes reply was silently ignored by such stacks).
    private void startQuicDecoy() {
        try {
            java.net.DatagramSocket socket = new java.net.DatagramSocket(14444, java.net.InetAddress.getByName("127.0.0.1"));
            quicDecoySocket = socket;
            Thread t = new Thread(() -> {
                byte[] buf = new byte[2048];
                while (!socket.isClosed()) {
                    try {
                        java.net.DatagramPacket packet = new java.net.DatagramPacket(buf, buf.length);
                        socket.receive(packet);
                        byte[] vn = versionNegotiation(packet.getData(), packet.getOffset(), packet.getLength());
                        if (vn != null) socket.send(new java.net.DatagramPacket(vn, vn.length, packet.getAddress(), packet.getPort()));
                        } catch (java.io.IOException e) {
                        if (socket.isClosed()) return;
                        }
                    }
                }, "quic-decoy");
            t.setDaemon(true);
            t.start();
            } catch (Exception ignored) {
            }
        }
    // RFC 9000 Version Negotiation answer to a QUIC Initial: echoes
    // the client's connection IDs and lists only a version nobody
    // offered, so QUIC stacks abort at once and fall back to TCP.
    private static byte[] versionNegotiation(byte[] data, int off, int len) {
        try {
            if (len < 7 || (data[off] & 0xc0) != 0xc0 || (data[off] & 0x30) != 0) return null;
            int dcidLen = data[off + 5] & 255;
            int scidAt = off + 6 + dcidLen;
            if (scidAt >= off + len) return null;
            int scidLen = data[scidAt] & 255;
            if (scidAt + 1 + scidLen > off + len) return null;
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            out.write(0xc0);
            out.write(new byte[] { 0, 0, 0, 0 });
            out.write(scidLen);
            out.write(data, scidAt + 1, scidLen);
            out.write(dcidLen);
            out.write(data, off + 6, dcidLen);
            out.write(new byte[] { 0x12, 0x34, 0x56, 0x78 });
            return out.toByteArray();
            } catch (Exception e) {
            return null;
            }
        }
    private void dumpLogTail(File f, String label, int maxBytes) {
        try {
            if (f == null || !f.isFile() || f.length() == 0) return;
            int window = Math.min(262144, Math.max(maxBytes, 65536));
            java.util.ArrayList<String> lines = new java.util.ArrayList<>();
            try(RandomAccessFile r = new RandomAccessFile(f, "r")) {
                long start = Math.max(0, r.length() - window);
                r.seek(start);
                if (start > 0) r.readLine(); // drop the partial first line
                String line;
                while ((line = r.readLine()) != null) lines.add(line);
                }
            if (lines.isEmpty()) return;
            StringBuilder data = new StringBuilder();
            data.append(label).append(" (сводка, строк ").append(lines.size()).append("):\n");
            if ("BYEDPI-DEBUG".equals(label)) {
                java.util.LinkedHashMap<String, Integer> waitByHost = new java.util.LinkedHashMap<>();
                java.util.LinkedHashMap<String, Integer> slowByHost = new java.util.LinkedHashMap<>();
                java.util.LinkedHashMap<String, Integer> timeoutByIp = new java.util.LinkedHashMap<>();
                java.util.ArrayList<String> kept = new java.util.ArrayList<>();
                java.util.ArrayList<String> autoLines = new java.util.ArrayList<>();
                java.util.LinkedHashMap<String, Integer> eofByHost = new java.util.LinkedHashMap<>();
                java.util.LinkedHashMap<String, Integer> eofByGroup = new java.util.LinkedHashMap<>();
                java.util.LinkedHashMap<String, Integer> desyncByGroup = new java.util.LinkedHashMap<>();
                java.util.LinkedHashMap<String, Integer> desyncUdpByGroup = new java.util.LinkedHashMap<>();
                java.util.TreeMap<Integer, Integer> groupCalls = new java.util.TreeMap<>();
                java.util.TreeMap<Integer, String> groupNames = new java.util.TreeMap<>();
                java.util.LinkedHashMap<String, Integer> milestoneByHostRecv = new java.util.LinkedHashMap<>();
                for (String line : lines) {
                    if (line.contains("0-byte EOF before reply")) {
                        incr(eofByHost, between(line, "host=", ","));
                        incr(eofByGroup, between(line, "group=", ","));
                        } else if (line.contains("desync TCP:")) {
                        incr(desyncByGroup, between(line, "group=", ","));
                        } else if (line.contains("desync UDP:")) {
                        incr(desyncUdpByGroup, between(line, "group=", ","));
                        } else if (line.contains("group: ") && line.contains("calls:")) {
                        String gi = between(line, "group: ", " (");
                        String cv = between(line, "calls: ", "\n");
                        int ci = 0;
                        while (ci < cv.length() && Character.isDigit(cv.charAt(ci))) ci++;
                        try {
                            int gidx = Integer.parseInt(gi);
                            groupCalls.put(gidx, Integer.parseInt(cv.substring(0, ci)));
                            groupNames.put(gidx, between(line, "(", ")"));
                            } catch (Exception ignored) { }
                        } else if (line.contains("flow milestone")) {
                        incr(milestoneByHostRecv, between(line, "host=", ",") + "@" + between(line, "recv=", "\n"));
                        } else if (line.contains("close while waiting reply")) {
                        incr(waitByHost, between(line, "host=", ","));
                        kept.add(line);
                        } else if (line.contains("slow reply")) {
                        incr(slowByHost, between(line, "host=", ","));
                        kept.add(line);
                        } else if (line.contains("Connection timed out (addr=")) {
                        incr(timeoutByIp, between(line, "addr=", ")"));
                        } else if (line.contains("QUIC")) {
                        kept.add(line);
                        } else if (line.contains("gateway.discord.gg") || line.contains("youtubei.googleapis.com") || line.contains("discord.media")) {
                        kept.add(line);
                        } else if (line.contains("autottl") && autoLines.size() < 8) {
                        autoLines.add(line);
                        }
                    }
                appendCounts(data, "зависших ответов по хостам", waitByHost, 6);
                appendCounts(data, "медленных раундов по хостам", slowByHost, 6);
                appendCounts(data, "тайм-аутов connect по IP", timeoutByIp, 6);
                appendCounts(data, "0-байт EOF по хостам", eofByHost, 6);
                appendCounts(data, "0-байт EOF по группам", eofByGroup, 10);
                appendCounts(data, "desync TCP по группам", desyncByGroup, 10);
                appendCounts(data, "desync UDP по группам", desyncUdpByGroup, 10);
                appendCounts(data, "flow milestone хост@recv", milestoneByHostRecv, 8);
                if (!groupCalls.isEmpty()) {
                    StringBuilder gb = new StringBuilder("группы byedpi (calls): ");
                    boolean firstG = true;
                    for (java.util.Map.Entry<Integer, Integer> ge : groupCalls.entrySet()) {
                        if (!firstG) gb.append(", ");
                        firstG = false;
                        gb.append("g").append(ge.getKey());
                        String gn = groupNames.get(ge.getKey());
                        if (gn != null && !gn.isEmpty()) gb.append("(").append(gn.length() > 28 ? gn.substring(0, 28) : gn).append(")");
                        gb.append("=").append(ge.getValue());
                        }
                    data.append(gb).append('\n');
                    }
                if (!autoLines.isEmpty()) {
                    data.append("autottl: ");
                    for (int i = 0; i < autoLines.size(); i++) { if (i > 0) data.append(" | "); data.append(autoLines.get(i)); }
                    data.append('\n');
                    }
                int from = Math.max(0, kept.size() - 12);
                for (int i = from; i < kept.size(); i++) data.append(kept.get(i)).append('\n');
                }
            else if ("XRAY-CORE".equals(label)) {
                // Tunnel health from the core log: wireguard handshake /
                // endpoint errors (96178: clients routed to warp but the
                // tunnel carried nothing; the access log cannot say why).
                java.util.ArrayList<String> kept = new java.util.ArrayList<>();
                for (String line : lines) {
                    String low = line.toLowerCase(java.util.Locale.ROOT);
                    if (line.contains("[Error]") || low.contains("wireguard") || low.contains("handshake") || low.contains("endpoint")) kept.add(line);
                    }
                int from = Math.max(0, kept.size() - 15);
                for (int i = from; i < kept.size(); i++) data.append(kept.get(i)).append('\n');
                if (kept.isEmpty()) data.append("(нет строк wireguard/handshake/error)\n");
                }
            else if ("USQUE".equals(label)) {
                // MASQUE relay (usque) subprocess log: connection state.
                java.util.ArrayList<String> kept = new java.util.ArrayList<>();
                for (String line : lines) {
                    String low = line.toLowerCase(java.util.Locale.ROOT);
                    if (low.contains("connected") || low.contains("masque") || low.contains("error") || low.contains("fail") || low.contains("listen") || low.contains("socks") || low.contains("warp") || low.contains("handshake") || low.contains("connect")) kept.add(line);
                    }
                int from = Math.max(0, kept.size() - 15);
                for (int i = from; i < kept.size(); i++) data.append(kept.get(i)).append('\n');
                if (kept.isEmpty()) data.append("(нет строк MASQUE)\n");
                }
            else {
                java.util.LinkedHashMap<String, Integer> targets = new java.util.LinkedHashMap<>();
                java.util.ArrayList<String> kept = new java.util.ArrayList<>();
                for (String line : lines) {
                    String t = targetOf(line);
                    if (t != null) incr(targets, t);
                    if (line.contains("149.154.") || line.contains("194.221.")) kept.add(line);
                    }
                appendCounts(data, "топ направлений", targets, 8);
                int from = Math.max(0, kept.size() - 6);
                for (int i = from; i < kept.size(); i++) data.append(kept.get(i)).append('\n');
                }
            audit(data.toString().trim());
            } catch (Exception ignored) {
            }
        }
    private static void incr(java.util.LinkedHashMap<String, Integer> map, String key) {
        Integer c = map.get(key);
        map.put(key, c == null ? 1 : c + 1);
        }
    private static String between(String s, String from, String to) {
        int i = s.indexOf(from);
        if (i < 0) return "?";
        int j = s.indexOf(to, i + from.length());
        return (j < 0 ? s.substring(i + from.length()) : s.substring(i + from.length(), j)).trim();
        }
    private static String targetOf(String line) {
        int i = line.indexOf("accepted ");
        if (i < 0) return null;
        String rest = line.substring(i + 9).trim();
        int sp = rest.indexOf(' ');
        return sp < 0 ? rest : rest.substring(0, sp);
        }
    private static void appendCounts(StringBuilder data, String title, java.util.LinkedHashMap<String, Integer> map, int n) {
        if (map.isEmpty()) return;
        java.util.ArrayList<java.util.Map.Entry<String, Integer>> e = new java.util.ArrayList<>(map.entrySet());
        e.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        data.append(title).append(": ");
        for (int i = 0; i < Math.min(n, e.size()); i++) {
            if (i > 0) data.append(", ");
            data.append(e.get(i).getKey()).append("×").append(e.get(i).getValue());
            }
        data.append('\n');
        }
    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? "" : intent.getAction();
        if (STOP.equals(action)) {
            synchronized (stopLock) {
                sessionStartId = startId;
                }
            lastStopAt = System.currentTimeMillis();
            requestShutdown(false);
            return START_NOT_STICKY;
            }
        if (!START.equals(action)) {
            stopSelf();
            return START_NOT_STICKY;
            }
        synchronized (stopLock) {
            if (active) return START_NOT_STICKY;
            sessionStartId = startId;
            dpiMode = intent.getBooleanExtra("dpi_mode", false);
            selectedProfile = intent.getIntExtra("scout_profile", - 1);
            if (selectedProfile < - 1 || selectedProfile >= ScoutProfiles.FLAGS.length) selectedProfile = - 1;
            dpiPreviewFix = intent.getBooleanExtra("dpi_preview_fix", false);
            dpiDiscordFix = intent.getBooleanExtra("dpi_discord_fix", false);
            dpiStrategy = Math.max(0, Math.min(6, intent.getIntExtra("dpi_strategy", 0)));
            xrayDnsMode = dpiMode || intent.getBooleanExtra("dns_xray", true);
            masqueMode = intent.getBooleanExtra("masque", false);
            masqueVariant = 0;
            masqueLocked = false;
            masqueHealthFails = 0;
            masqueUdpProbed = false;
            active = true;
            current = this;
            // 96253: reap aux orphans from a previous session whose
            // app process died mid-walk (their finally blocks never
            // ran; fixed aux ports stayed held and silently
            // poisoned every later walk - the 96248+ media
            // regression). A stale main engine on 19993 is reaped
            // only when our own bypass reference is already dead.
            int reapedAux = PreviewAuto.reapStaleAux(new File(getApplicationInfo().nativeLibraryDir, "libscoutfast.so").getAbsolutePath(), bypass == null || !bypass.isAlive());
            audit("подбор: убрано осиротевших aux-процессов движка: " + reapedAux);
            stopping = false;
            state = "Подключение…";
            detail = dpiMode ? "Запускаю локальный обход DPI" : "Проверяю сервер";
            try {
                startForeground(105, notification());
                } catch (Throwable e) {
                audit("Запуск остановлен на этапе foreground-сервиса (" + e.getClass().getSimpleName() + "); туннель не запускался");
                state = "Ошибка VPN";
                detail = "Не удалось запустить foreground-сервис (" + e.getClass().getSimpleName() + ")";
                active = false;
                current = null;
                stopSelf(startId);
                return START_NOT_STICKY;
                }
            connectThread = new Thread(this :: runTunnel, "vpn-connect");
            connectThread.start();
            return START_NOT_STICKY;
            }
        }
    private Notification notification() {
        String ch = "vpn_connection";
        NotificationManager m = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        m.createNotificationChannel(new NotificationChannel(ch, "Подключение VPN", NotificationManager.IMPORTANCE_LOW));
        Intent open = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent view = PendingIntent.getActivity(this, 10, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Intent stop = new Intent(this, VpnTunnelService.class).setAction(STOP);
        PendingIntent end = PendingIntent.getService(this, 11, stop, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this, ch).setSmallIcon(R.drawable.ic_stat_vpn).setColor(0xff9cb4ff).setOnlyAlertOnce(true).setContentTitle("VPN Scout · " + state).setContentText(detail.isEmpty() ? "Нажмите для управления" : detail).setOngoing(true).setContentIntent(view).addAction(new Notification.Action.Builder(null, "Отключить", end).build()).build();
        }
    public String diagnose() {
        try {
            if (!active || stopping || !TProxyService.TProxyIsRunning()) return "Туннель не работает или отключается.";
            long[] x = TProxyService.TProxyGetStats();
            if (x == null || x.length < 4) return "Счётчики туннеля недоступны.";
            String value = "Пакеты TUN: отправлено " + x[ 0] + " (" + x[ 1] + " байт), получено " + x[ 2] + " (" + x[ 3] + " байт).";
            audit("диагностика: TUN tx=" + x[ 0] + " пакетов/" + x[ 1] + " байт, rx=" + x[ 2] + " пакетов/" + x[ 3] + " байт; интернет приложений не проверен");
            return value;
            } catch (Throwable e) {
            audit("диагностика: счётчики недоступны");
            return "Не удалось получить счётчики туннеля.";
            }
        }
    private void updateNotification() {
        try {
            ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).notify(105, notification());
            } catch (Exception ignored) {
            }
        }
    private void checkStopped() throws IOException {
        if (stopping) throw new IOException("Подключение остановлено");
        }
    private java.lang.Process startDpi(java.util.ArrayList < String > cmd) throws IOException {
        lastDpiCmd = new java.util.ArrayList < String > (cmd);
        ProcessBuilder builder = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(dpiLog()));
        if (dpiDiscordFix && dpiStrategy == 1) {
            builder.environment().put("SCOUT_VOICE_FAKE", "1");
            builder.environment().put("SCOUT_VOICE_TRACE", "1");
            }
        return builder.start();
        }
    private void waitPort(int port, long timeout) throws Exception {
        long end = SystemClock.elapsedRealtime() + timeout;
        while (SystemClock.elapsedRealtime() < end) {
            checkStopped();
            if (core == null || !core.isAlive()) throw new IOException("Xray не запустился — проверьте конфигурацию");
            try(Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", port), 200);
                return;
                } catch (IOException e) {
                Thread.sleep(80);
                }
            }
        throw new IOException("Xray не открыл локальный порт");
        }
    private void restartCore(File exe) throws Exception {
        synchronized (lock) {
            checkStopped();
            ProcessTermination.stop(core, 2000);
            checkStopped();
            core = new ProcessBuilder(exe.getAbsolutePath(), "run", "-c", config().getAbsolutePath()).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(xlog())).start();
            }
        }
    private synchronized void stopMasqueProc() {
        if (masqueProc != null) {
            try {
                ProcessTermination.stop(masqueProc, 1000); } catch (Exception ignored) {
                }
            masqueProc = null;
            }
        }
    // 96248: true when a MASQUE table variant targets the IPv6
    // endpoint (--ipv6 in its args).
    private boolean isIpv6Variant(int idx) {
        for (String a : MASQUE_VARIANT_ARGS[idx]) if ("--ipv6".equals(a)) return true;
        return false;
        }
    // 96248: routable IPv6 on a non-VPN network (any non-link-local
    // Inet6Address in link addresses - same test as the startup
    // network diagnostic). Without it usque --ipv6 dials fail
    // instantly with "network is unreachable", burning a full
    // probe budget per variant for nothing.
    private boolean hasRoutableIpv6() {
        try {
            android.net.ConnectivityManager cm = (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return false;
            for (android.net.Network net : cm.getAllNetworks()) {
                android.net.NetworkCapabilities nc = cm.getNetworkCapabilities(net);
                if (nc != null && nc.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) continue;
                android.net.LinkProperties lp = cm.getLinkProperties(net);
                if (lp != null) for (android.net.LinkAddress la : lp.getLinkAddresses())
                    if (la.getAddress() instanceof java.net.Inet6Address && !la.getAddress().isLinkLocalAddress()) return true;
                }
            } catch (Exception ignored) {
            }
        return false;
        }
    // One SOCKS5 CONNECT through usque to a neutral host (93.184.216.34
    // is example.com): proves the MASQUE tunnel itself is up. usque
    // queues connections while establishing, so a blackholed dial
    // surfaces here as a timeout, not an error.
    // 96247: reply wait 6s -> 25s. The 96246 journal shows the H2
    // tunnel DID establish on the mobile carrier (usque.log
    // "Connected to MASQUE server" x3) but the 6s probe timed out
    // during establishment and rotation killed usque mid-connect.
    // The probe's own CONNECT is the activity that triggers
    // on-demand establishment, so the wait must cover it.
    // 96249: probe target port 80 -> 443 (93.184.216.34:443) -
    // a WARP egress port-80 block would false-negative every
    // probe; Discord is 443-only anyway. The probeMasque(timeout)
    // overload serves the post-lock health checks (monitor).
    private boolean probeMasque() {
        return probeMasque(25000);
        }
    private boolean probeMasque(int soTimeoutMs) {
        try (java.net.Socket s = new java.net.Socket()) {
            s.connect(new java.net.InetSocketAddress("127.0.0.1", 19994), 3000);
            s.setSoTimeout(soTimeoutMs);
            java.io.OutputStream out = s.getOutputStream();
            java.io.InputStream in = s.getInputStream();
            out.write(new byte[]{5, 1, 0});
            out.flush();
            if (in.read() != 5) return false;
            in.read();
            out.write(new byte[]{5, 1, 0, 1, 93, (byte) 184, (byte) 216, 34, 1, (byte) 187});
            out.flush();
            return in.read() == 5 && in.read() == 0;
            } catch (Exception e) {
                return false;
                }
        }
    private String udpProbe(String ip, int port) {
        try (DatagramSocket s = new DatagramSocket()) {
            s.connect(InetAddress.getByName(ip), port);
            s.setSoTimeout(2000);
            s.send(new DatagramPacket(new byte[1200], 1200));
            byte[] buf = new byte[64];
            DatagramPacket p = new DatagramPacket(buf, buf.length);
            s.receive(p);
            return "ответ " + p.getLength() + " байт";
            } catch (java.net.SocketTimeoutException e) {
            return "тишина за 2с (дроп или нет ответа)";
            } catch (Exception e) {
            return "ошибка приёма " + e.getClass().getSimpleName() + " (ICMP = маршрут до IP есть)";
            }
        }
    private String tcpProbe(String ip, int port, int timeoutMs) {
        long t0 = System.nanoTime();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(ip, port), timeoutMs);
            return "достижим за " + ((System.nanoTime() - t0) / 1000000) + " мс";
            } catch (Exception e) {
            return "недостижим (" + e.getClass().getSimpleName() + ")";
            }
        }
    private void rewriteMasqueEndpointH2(String ip) {
        try {
            File cfg = new File(getCacheDir(), "usque-config.json");
            org.json.JSONObject conf = new org.json.JSONObject(new String(java.nio.file.Files.readAllBytes(cfg.toPath()), StandardCharsets.UTF_8));
            if (masqueEndpointBackup == null) masqueEndpointBackup = conf.optString("endpoint_h2_v4", "");
            conf.put("endpoint_h2_v4", ip);
            try (FileOutputStream out = new FileOutputStream(cfg)) {
                out.write(conf.toString().getBytes(StandardCharsets.UTF_8));
                out.getFD().sync();
                }
            audit("MASQUE (usque): endpoint_h2_v4 переписан на " + ip + " (был: " + (masqueEndpointBackup.isEmpty() ? "пусто (по умолчанию 162.159.198.2)" : masqueEndpointBackup) + ")");
            } catch (Exception e) {
            audit("MASQUE (usque): не удалось переписать endpoint_h2_v4 (" + e + ")");
            }
        }
    private void restoreMasqueEndpointH2() {
        if (masqueEndpointBackup == null) return;
        try {
            File cfg = new File(getCacheDir(), "usque-config.json");
            org.json.JSONObject conf = new org.json.JSONObject(new String(java.nio.file.Files.readAllBytes(cfg.toPath()), StandardCharsets.UTF_8));
            conf.put("endpoint_h2_v4", masqueEndpointBackup);
            try (FileOutputStream out = new FileOutputStream(cfg)) {
                out.write(conf.toString().getBytes(StandardCharsets.UTF_8));
                out.getFD().sync();
                }
            audit("MASQUE (usque): endpoint_h2_v4 возвращён (" + (masqueEndpointBackup.isEmpty() ? "пусто" : masqueEndpointBackup) + ")");
            } catch (Exception e) {
            audit("MASQUE (usque): не удалось вернуть endpoint_h2_v4 (" + e + ")");
            }
        masqueEndpointBackup = null;
        }
    private synchronized void startMasque() {
        if (!masqueMode) return;
        try {
            if (masqueProc != null && masqueProc.isAlive()) return;
            // 96256: reap untracked libusque holders of 19994. The
            // unsynchronized double-spawn race (session-start
            // callers + monitor thread passing the isAlive guard
            // before assignment) lost the live handle: the monitor
            // then respawned a doomed usque every tick - dozens of
            // "address already in use" deaths per session (Jan 2
            // journal). Past the guard, any live libusque is by
            // definition untracked/stale.
            try {
                File[] entries = new File("/proc").listFiles();
                if (entries != null) for (File e : entries) {
                    if (!e.getName().matches("[0-9]+")) continue;
                    try {
                        String cmdline = new String(java.nio.file.Files.readAllBytes(new File(e, "cmdline").toPath()), StandardCharsets.UTF_8);
                        if (cmdline.contains("libusque.so")) android.os.Process.killProcess(Integer.parseInt(e.getName()));
                        } catch (Exception ignored) {
                        }
                    }
                } catch (Exception ignored) {
                }
            File exe = new File(getApplicationInfo().nativeLibraryDir, "libusque.so");
            File cfg = new File(getCacheDir(), "usque-config.json");
            if (!exe.canExecute() || !cfg.isFile()) {
                audit("MASQUE: бинарь usque или конфиг отсутствуют — релей недоступен");
                return;
                }
            if (!masqueUdpProbed) {
                masqueUdpProbed = true;
                audit("MASQUE (usque): UDP 162.159.198.1:443 " + udpProbe("162.159.198.1", 443) + "; 162.159.198.2:443 " + udpProbe("162.159.198.2", 443));
                }
            // 96248: endpoint-.1 hook variant dropped (.1 presents
            // a different pinned TLS key; every attempt fails
            // x509). Keep the registered endpoint_h2_v4 in force
            // and clear any stale rewrite an older build/session
            // may have left in the cached config.
            restoreMasqueEndpointH2();
            java.util.ArrayList<String> cmd = new java.util.ArrayList<>(java.util.Arrays.asList(exe.getAbsolutePath(), "-c", cfg.getAbsolutePath(), "socks", "-b", "127.0.0.1", "-p", "19994"));
            cmd.addAll(java.util.Arrays.asList(MASQUE_VARIANT_ARGS[masqueVariant % MASQUE_VARIANT_ARGS.length]));
            // 96249: tunnel keepalives + eager reconnect. The 96248
            // journal: the H2 tunnel established (1s after lock
            // spawn) but inner SOCKS connects timed out ~2 min
            // later with no usque reconnect logged - the outer flow
            // silently dies idle while usque believes it is up.
            // A 15s keepalive keeps the outer TCP flow warm;
            // always-reconnect re-establishes eagerly instead of
            // waiting for outbound activity.
            cmd.add("--keepalive-period");
            cmd.add("15s");
            cmd.add("--always-reconnect");
            masqueProc = new ProcessBuilder(cmd)
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.appendTo(ulog())).start();
            masqueStartedAt = System.currentTimeMillis();
            masqueLastProbeAt = 0;
            audit("MASQUE (usque): SOCKS 127.0.0.1:19994 запущен (" + MASQUE_VARIANT_NAMES[masqueVariant % MASQUE_VARIANT_NAMES.length] + ")");
            } catch (Exception e) {
                audit("MASQUE (usque): запуск не удался (" + e + ")");
                }
        }
    private void verifyProxy() throws Exception {
        boolean passed = false;
        for (String target : new String[] {
            "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204" }) {
            checkStopped();
            HttpURLConnection c = null;
            try {
                c = (HttpURLConnection) new URL(target).openConnection(new java.net.Proxy(java.net.Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", 19992)));
                c.setConnectTimeout(5000);
                c.setReadTimeout(5000);
                c.setInstanceFollowRedirects(false);
                if (c.getResponseCode() == 204) {
                    passed = true;
                    break;
                    }
                } catch (IOException ignored) {
                } finally {
                if (c != null) c.disconnect();
                }
            }
        if (!passed) throw new IOException("Сервер не прошёл проверку HTTPS; выберите другой");
        }
    // Final-chain probes (96085): preliminary selection measures
    // ephemeral engines with ungrouped flags; these verify the real
    // grouped config that applications will actually traverse.
    // Timed youtubei first-answer probe (96090): -1 on failure,
    // else ms to the server's first flight. One attempt with a 12s
    // window (96086): real youtubei flows complete but with
    // first-reply rounds past 12s sometimes.
    private long youtubeiLastMs = -1;
    private long youtubeiProbeMs(int timeoutMs) {
        if (stopping) return -1;
        long started = System.nanoTime();
        try(FastProbe.Group group = new FastProbe.Group()) {
            if (QuickStrategy.checkLargeHello(19991, "youtubei.googleapis.com", group, timeoutMs)) {
                youtubeiLastMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
                return youtubeiLastMs;
                }
            } catch (Exception e) {
            }
        youtubeiLastMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        return -1;
        }
    private long youtubeiProbeMs() {
        return youtubeiProbeMs(12000);
        }


    private String currentTransport() {
        try {
            android.net.ConnectivityManager cm = (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            android.net.Network n = cm == null ? null : cm.getActiveNetwork();
            android.net.NetworkCapabilities c = n == null ? null : cm.getNetworkCapabilities(n);
            if (c == null) return "other";
            if (c.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)) return "wifi";
            if (c.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)) return "cellular";
            return "other";
            } catch (Exception e) {
            return "other";
            }
        }
    // In-place engine recovery (96085). The monitor used to tear the
    // whole tunnel down on the first dead process or two failed
    // control checks; a restartable engine is now restarted where
    // it stands, and only repeated failure fails the session. The
    // Xray config therefore stays on disk until shutdown.
    private boolean tryRestartBypass() {
        if (lastDpiCmd == null || stopping) return false;
        if (bypass != null && bypass.isAlive()) return true;
        // 96268: a plan install is in flight - applyPlan owns
        // engine recovery (its callers reapply on failure);
        // restarting here double-starts byedpi on 19993.
        if (lastPlanInstallMs > 0 && SystemClock.elapsedRealtime() - lastPlanInstallMs < 8000) return true;
        if (++engineRestarts > 6) {
            audit("мониторинг: движок DPI не удаётся перезапустить после нескольких попыток; останавливаю туннель");
            return false;
            }
        try {
            audit("мониторинг: движок DPI остановился, перезапускаю на месте (попытка " + engineRestarts + ")");
            synchronized (lock) {
                checkStopped();
                if (bypass != null && bypass.isAlive()) return true;
                bypass = startDpi(new java.util.ArrayList < String > (lastDpiCmd));
                }
            boolean ready = LocalEngine.await(bypass, 19993, 5000, () -> stopping);
            if (ready && bypass.isAlive()) {
                engineRestarts = 0;
                audit("мониторинг: движок DPI перезапущен");
                return true;
                }
            audit("мониторинг: перезапущенный движок DPI не открыл локальный порт");
            return false;
            } catch (Throwable e) {
            audit("мониторинг: перезапуск движка DPI не удался (" + e.getClass().getSimpleName() + ")");
            return false;
            }
        }
    private boolean tryRestartCore() {
        if (stopping || !config().isFile()) return false;
        if (++engineRestarts > 6) {
            audit("мониторинг: Xray не удаётся перезапустить после нескольких попыток; останавливаю туннель");
            return false;
            }
        try {
            audit("мониторинг: Xray остановился, перезапускаю на месте (попытка " + engineRestarts + ")");
            File exe = new File(getApplicationInfo().nativeLibraryDir, "libxray.so");
            restartCore(exe);
            waitPort(19991, 5000);
            waitPort(19992, 5000);
            startMasque();
            engineRestarts = 0;
            audit("мониторинг: Xray перезапущен");
            return true;
            } catch (Throwable e) {
            audit("мониторинг: перезапуск Xray не удался (" + e.getClass().getSimpleName() + ")");
            return false;
            }
        }
    // 96234: conditional per-component Discord selection (the
    // 0.69 architecture, lean form). Runs ONLY when a Discord
    // Итог probe failed; the pinned plan stays untouched on
    // good sessions (zero startup cost). Each Auto.select runs
    // its own probe engines on aux ports (20400+/20500+/20600+)
    // with IP-pinned sustained checks (128KiB media/CDN twice,
    // 32KiB REST page, WS hello+heartbeat) and never touches
    // the live bypass; winners install incrementally (96245:
    // REST+MEDIA concurrent, each winner restarts the plan at
    // once, gateway after - phone sessions end at 60-100s).
    // Media and CDN share one method in the plan (lean v1: the
    // media select also resolved CDN IPs; old separate CDN
    // selection is not restored). Probe IPs from Choice are not
    // pinned in the plan (shapes only), as in the pinned era.
    // 96265: REST ladder (96267 judge: Cronet TCP-only probes -
    // WebView passes bypassed the TCP groups via QUIC/cache, see
    // CronetProbe) loads of
    // https://discord.com/ through the live chain - the user's
    // browser is the same stack family, and Conscrypt probes of both
    // kinds (padded aux, unpadded chain) proved unfaithful for
    // Cronet verdicts (96261-96264). Each candidate installs via
    // applyPlan (planner restMethod static), settles, then loads.
    // First pass wins and persists (rest_ladder_variant pref +
    // restMethod restored at startup). None pass -> pin restored.
    // Media/gateway untouched here: site<->REST is the transferable
    // leg (same hosts the app bootstraps on); media is its own
    // ladder afterwards. Relay ON skips (chain probes via warp
    // would judge usque, not the engine plan).
    private void restLadder(final int gen, final boolean imageOk) {
        restLadderRun(gen);
        if (!imageOk && !stopping && current == this && gen == sessionStartId) {
            audit("подбор Discord: запускаю медиа-лестницу (Cronet-пробы, 96267)");
            new Thread(() -> mediaLadder(gen), "scout-media-ladder").start();
            }
        }
    // 96267: one throwaway probe under the currently installed
    // plan (result ignored) so the first judged candidate does
    // not take the cold-start hit. Both ladder sessions showed
    // first-candidate timeouts at exactly the probe timeout and
    // second-candidate passes in ~4.5s on opposite forms.
    private void awaitSiteProbeWarmup(String url, int minBytes) {
        try {
            long t0 = System.currentTimeMillis();
            SiteProbe.reset();
            boolean ok = SiteProbe.loadMovingOk(getApplicationContext(), url, 10000, minBytes);
            audit("подбор Discord: прогрев пробы (" + SiteProbe.lastVia + ") - " + (ok ? "прошёл" : "не прошёл") + ", байт=" + SiteProbe.lastBytes + ", статус=" + SiteProbe.lastStatus + " (" + (System.currentTimeMillis() - t0) + " мс), результат не учитывается");
            } catch (Exception ignored) {
            }
        }
    // 96266: media ladder (judge updated in 96267, see restLadder). Chained
    // after the REST ladder - installs must serialize because
    // applyPlan rebuilds the whole engine from statics. Probe URL
    // is the aux sticker GIF; WebView main-frame finish means the
    // Chromium stack sustains media flows under the candidate.
    // First candidate is the flags(12) baseline (aux-proven at
    // Conscrypt fidelity, Cronet-stalling in-chain), then the
    // REST-winning disoob family. Winner persists like REST.
    private void mediaLadder(final int gen) {
        if (stopping || current != this || gen != sessionStartId) return;
        if (masqueMode) {
            audit("подбор Discord (медиа-лестница): релей включён - лестница пропущена");
            return;
            }
        if ((currentTransport() + ":v2").equals(getSharedPreferences("adaptive_choice", MODE_PRIVATE).getString("media_ladder_done_net", ""))) {
            audit("подбор Discord (медиа-лестница): уже выполнена для этой сети - пропуск");
            return;
            }
        final String engine = new File(getApplicationInfo().nativeLibraryDir, "libscoutfast.so").getAbsolutePath();
        final int restored = ServicePlanner.mediaMethod;
        final int[] trial = restored >= 0
            ? new int[] { restored, 12, 26, 21, 24, 25, 22 }
            : new int[] { 12, 26, 21, 24, 25, 22 };
        try {
            awaitSiteProbeWarmup("https://media.discordapp.net/stickers/1216467563744198836.gif", 1024);
            final java.util.ArrayList<Integer> triedList = new java.util.ArrayList<>();
            boolean firstTrial = true;
            for (int cand : trial) {
                if (stopping || current != this || gen != sessionStartId) return;
                if (triedList.contains(cand)) continue;
                triedList.add(cand);
                if (!(firstTrial && cand == restored)) {
                    ServicePlanner.mediaMethod = cand;
                    applyPlan(engine, ServicePlanner.lastYoutube, ServicePlanner.lastDiscord);
                    Thread.sleep(1500);
                    }
                firstTrial = false;
                long t0 = System.currentTimeMillis();
                // 96272: 2 moving attempts per candidate (see the
                // REST ladder rationale); best byte count audited.
                int attemptOk = 0;
                int bestBytes = 0;
                for (int attempt = 0; attempt < 2; attempt++) {
                    if (stopping || current != this || gen != sessionStartId) return;
                    if (SiteProbe.loadMovingOk(getApplicationContext(), "https://media.discordapp.net/stickers/1216467563744198836.gif", 8000, 16384)) attemptOk++;
                    if (SiteProbe.lastBytes > bestBytes) bestBytes = SiteProbe.lastBytes;
                    }
                long dt = System.currentTimeMillis() - t0;
                boolean ok = attemptOk >= 1;
                audit("подбор Discord (медиа-лестница): способ " + (cand + 1) + " - " + (ok ? "GIF передаёт поток (" + SiteProbe.lastVia + ")" : "не прошёл") + ", попыток=" + attemptOk + "/2, байт=" + bestBytes + ", статус=" + SiteProbe.lastStatus + " (" + dt + " мс)");
                if (ok) {
                    boolean confirm = SiteProbe.loadMovingOk(getApplicationContext(), "https://media.discordapp.net/stickers/1216467563744198836.gif", 8000, 8192);
                    audit("подбор Discord (медиа-лестница): способ " + (cand + 1) + " - " + (confirm ? "подтверждён повторной пробой" : "повторная проба не прошла, способ отклонён") + ", байт=" + SiteProbe.lastBytes + ", статус=" + SiteProbe.lastStatus);
                    if (!confirm) continue;
                    }
                if (ok) {
                    getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit()
                        .putInt("media_ladder_variant", cand)
                        .putString("media_ladder_net", currentTransport())
                        .putString("media_ladder_done_net", currentTransport() + ":v2").apply();
                    audit("подбор Discord (медиа-лестница): способ " + (cand + 1) + " закреплён за медиа");
                    return;
                    }
                }
            ServicePlanner.mediaMethod = -1;
            applyPlan(engine, ServicePlanner.lastYoutube, ServicePlanner.lastDiscord);
            getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit().remove("media_ladder_variant").remove("media_ladder_net").putString("media_ladder_done_net", currentTransport() + ":v2").apply();
            audit("подбор Discord (медиа-лестница): ни один способ не прошёл пробу; возвращён пин");
            } catch (Exception e) {
            if (!stopping && current == this && gen == sessionStartId) audit("подбор Discord (медиа-лестница): ошибка (" + e.getClass().getSimpleName() + "); прежний режим может требовать переподключения");
            try {
                ServicePlanner.mediaMethod = restored;
                applyPlan(engine, ServicePlanner.lastYoutube, ServicePlanner.lastDiscord);
                } catch (Exception ignored) {
                }
            }
        }
    private void restLadderRun(final int gen) {
        if (stopping || current != this || gen != sessionStartId) return;
        if (masqueMode) {
            audit("подбор Discord (REST-лестница): релей включён - пробы идут через warp, лестница пропущена");
            return;
            }
        final String engine = new File(getApplicationInfo().nativeLibraryDir, "libscoutfast.so").getAbsolutePath();
        final int restored = ServicePlanner.restMethod;
        final int[] trial = restored >= 0
            ? new int[] { restored, 25, 26, 21, 12 }
            : new int[] { 25, 26, 21, 12 };
        try {
            audit("подбор Discord (REST-лестница): установки плана перезапускают движок и рвут соединения приложений; проверяйте сайт и приложение после завершения лестниц");
            awaitSiteProbeWarmup("https://api.discord.com/v9/gateway", 1);
            final java.util.ArrayList<Integer> triedList = new java.util.ArrayList<>();
            boolean firstTrial = true;
            for (int cand : trial) {
                if (stopping || current != this || gen != sessionStartId) return;
                if (triedList.contains(cand)) continue;
                triedList.add(cand);
                if (!(firstTrial && cand == restored)) {
                    ServicePlanner.restMethod = cand;
                    applyPlan(engine, ServicePlanner.lastYoutube, ServicePlanner.lastDiscord);
                    Thread.sleep(1500);
                    }
                firstTrial = false;
                long t0 = System.currentTimeMillis();
                // 96272: retry-scored small exchanges. Single-shot
                // probes read байт=0 under every form (96274
                // journal) while app flows moved 96KB in the same
                // session - fresh-connection first flights die
                // stochastically, so one attempt measures luck.
                // /v9/gateway is the app's own ~55B bootstrap call
                // on the REST group; 3 attempts per candidate.
                int attemptOk = 0;
                for (int attempt = 0; attempt < 3; attempt++) {
                    if (stopping || current != this || gen != sessionStartId) return;
                    if (SiteProbe.loadOk(getApplicationContext(), "https://api.discord.com/v9/gateway", 5000, 1)) attemptOk++;
                    }
                long dt = System.currentTimeMillis() - t0;
                boolean ok = attemptOk >= 1;
                audit("подбор Discord (REST-лестница): способ " + (cand + 1) + " - " + (ok ? "api.discord.com отвечает (" + SiteProbe.lastVia + ")" : "не прошёл") + ", попыток=" + attemptOk + "/3, байт=" + SiteProbe.lastBytes + ", статус=" + SiteProbe.lastStatus + " (" + dt + " мс)");
                if (ok) {
                    boolean confirm = SiteProbe.loadOk(getApplicationContext(), "https://api.discord.com/v9/gateway", 5000, 1);
                    audit("подбор Discord (REST-лестница): способ " + (cand + 1) + " - " + (confirm ? "подтверждён повторной пробой" : "повторная проба не прошла, способ отклонён") + ", байт=" + SiteProbe.lastBytes + ", статус=" + SiteProbe.lastStatus);
                    if (!confirm) continue;
                    }
                if (ok) {
                    getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit()
                        .putInt("rest_ladder_variant", cand)
                        .putString("rest_ladder_net", currentTransport())
                        .putString("rest_ladder_done_net", currentTransport() + ":v2").apply();
                    audit("подбор Discord (REST-лестница): способ " + (cand + 1) + " закреплён за REST");
                    return;
                    }
                }
            ServicePlanner.restMethod = -1;
            applyPlan(engine, ServicePlanner.lastYoutube, ServicePlanner.lastDiscord);
            getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit().remove("rest_ladder_variant").remove("rest_ladder_net").putString("rest_ladder_done_net", currentTransport() + ":v2").apply();
            audit("подбор Discord (REST-лестница): ни один способ не прошёл пробу; возвращён пин");
            } catch (Exception e) {
            if (!stopping && current == this && gen == sessionStartId) audit("подбор Discord (REST-лестница): ошибка (" + e.getClass().getSimpleName() + "); прежний режим может требовать переподключения");
            try {
                ServicePlanner.restMethod = restored;
                applyPlan(engine, ServicePlanner.lastYoutube, ServicePlanner.lastDiscord);
                } catch (Exception ignored) {
                }
            }
        }
    private void walkDiscord(final boolean pageOk, final boolean gwOk, final boolean imageOk, final int gen) {
        if (stopping || current != this || gen != sessionStartId) return;
        final String engine = new File(getApplicationInfo().nativeLibraryDir, "libscoutfast.so").getAbsolutePath();
        PreviewAuto.Reporter rep = new PreviewAuto.Reporter() {
            public void log(String m) {
                if (!stopping && current == VpnTunnelService.this && gen == sessionStartId) audit("подбор Discord: " + m);
                }
            public boolean cancelled() {
                return stopping || current != VpnTunnelService.this || gen != sessionStartId;
                }
            };
        if (!rep.cancelled()) {
            audit("подбор Discord: контроль aux-движка (www.google.com): " + auxControl(engine));
            if (!rep.cancelled()) audit("подбор Discord: дискриминатор SNI/IP (TLS к Discord-IP с чужим SNI): " + sniSwap(engine));
            }
        final boolean[] changed = { false };
        try {
            Thread restThread = pageOk ? null : new Thread(() -> {
                try {
                    DiscordRestAuto.Choice c = DiscordRestAuto.select(engine, rep);
                    if (c != null && !rep.cancelled()) {
                        ServicePlanner.restMethod = c.method;
                        changed[0] = true;
                        applyPlan(engine, ServicePlanner.lastYoutube, ServicePlanner.lastDiscord);
                        audit("подбор Discord: REST/API способ " + (c.method + 1) + ", IP " + c.ip + " — план переустановлен");
                        }
                    } catch (Exception e) {
                    if (!rep.cancelled()) audit("подбор Discord: REST: установка не удалась (" + e.getMessage() + ")");
                    }
                }, "scout-walk-rest");
            Thread mediaThread = imageOk ? null : new Thread(() -> {
                try {
                    DiscordMediaAuto.Choice c = DiscordMediaAuto.select(engine, rep);
                    if (c != null && !rep.cancelled()) {
                        ServicePlanner.mediaMethod = c.method;
                        changed[0] = true;
                        applyPlan(engine, ServicePlanner.lastYoutube, ServicePlanner.lastDiscord);
                        audit("подбор Discord: медиа/CDN способ " + (c.method + 1) + ", IP " + c.ip + " — план переустановлен");
                        }
                    } catch (Exception e) {
                    if (!rep.cancelled()) audit("подбор Discord: медиа: установка не удалась (" + e.getMessage() + ")");
                    }
                }, "scout-walk-media");
            if (restThread != null) restThread.start();
            if (mediaThread != null) mediaThread.start();
            if (restThread != null) restThread.join();
            if (mediaThread != null) mediaThread.join();
            if (!gwOk && !rep.cancelled()) {
                GatewayAuto.Choice c = GatewayAuto.select(engine, rep);
                if (c != null) {
                    ServicePlanner.gatewayMethod = c.method;
                    changed[0] = true;
                    applyPlan(engine, ServicePlanner.lastYoutube, ServicePlanner.lastDiscord);
                    audit("подбор Discord: Gateway способ " + (c.method + 1) + ", IP " + c.ip + " — план переустановлен");
                    }
                }
            } catch (Exception e) {
            if (!rep.cancelled()) audit("подбор Discord: ошибка подбора (" + e.getClass().getSimpleName() + "); прежний план сохранён");
            return;
            }
        if (!changed[0]) {
            if (!rep.cancelled()) audit("подбор Discord: проходящего способа не нашлось; прежний план сохранён");
            return;
            }
        if (rep.cancelled()) return;
        try {
            audit("подбор Discord: применён план (gw=" + (ServicePlanner.gatewayMethod < 0 ? "прежний" : Integer.toString(ServicePlanner.gatewayMethod + 1)) + ", rest=" + (ServicePlanner.restMethod < 0 ? "прежний" : Integer.toString(ServicePlanner.restMethod + 1)) + ", media=" + (ServicePlanner.mediaMethod < 0 ? "прежний" : Integer.toString(ServicePlanner.mediaMethod + 1)) + ")");
            if (masqueMode) audit("подбор Discord: релей включён — финальные пробы идут через warp; при нерабочем usque они не отражают план движка");
            for (int attempt = 1; attempt <= 3; attempt ++) {
                if (rep.cancelled()) return;
                String page = ChainDiagnostics.check("https://discord.com/", 200, true, 19992, 128);
                String image = ChainDiagnostics.check("https://media.discordapp.net/stickers/1216467563744198836.gif", 200, true, 19992, 65536);
                audit("После подбора (попытка " + attempt + ") · Discord страница: " + page);
                audit("После подбора (попытка " + attempt + ") · Discord изображение: " + image);
                if (ChainDiagnostics.passed(page) && ChainDiagnostics.passed(image)) break;
                try { Thread.sleep(1500); } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); return; }
                }
            } catch (Exception e) {
            audit("подбор Discord: установка плана не удалась (" + e.getMessage() + "); туннель может потребовать переподключения");
            }
        }
    private void applyPlan(String engine, int youtube, int discord) throws Exception {
        // 96268: retry the stop/start pair (rapid ladder installs
        // can hit a still-closing listener): confirm the old
        // engine gone before rebinding port 19993, stamp the
        // install for the monitor watchdog, wait on a LOCAL
        // proc ref so a watchdog restart cannot hijack the wait.
        for (int attempt = 1; attempt <= 3; attempt++) {
            java.lang.Process proc;
            synchronized (lock) {
                checkStopped();
                lastPlanInstallMs = SystemClock.elapsedRealtime();
                if (bypass != null) {
                    ProcessTermination.stop(bypass, 2000);
                    }
                bypass = startDpi(ServicePlanner.build(engine, 19993, youtube, discord));
                proc = bypass;
                lastPlanInstallMs = SystemClock.elapsedRealtime();
                }
            long deadline = SystemClock.elapsedRealtime() + 2500;
            while (SystemClock.elapsedRealtime() < deadline) {
                checkStopped();
                if (proc == null || !proc.isAlive()) break;
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress("127.0.0.1", 19993), 200);
                    return;
                    } catch (IOException e) {
                    Thread.sleep(80);
                    }
                }
            if (attempt < 3) Thread.sleep(300);
            }
        throw new IOException("Движок обхода не запустился");
        }
    // 96238 diagnostics (96237 Wi-Fi journal: walk fired correctly
    // but all 13 shapes failed every component). auxControl
    // proves the probe-engine pipeline itself (spawn, SOCKS,
    // padded TLS, HTTP) against a neutral host. sniSwap
    // separates SNI-keyed cuts from destination-IP-keyed cuts:
    // a completed handshake (or a clean TLS alert) to a Discord
    // IP carrying a foreign SNI means the hello reached the
    // server; a timeout/freeze there means IP-keyed blocking,
    // where no shaping can help and only egress change remains.
    private static String auxError(Exception e) {
        String m = e.getMessage();
        String first = m == null ? "" : ": " + m.split("\n")[0];
        if (first.length() > 120) first = first.substring(0, 120);
        return e.getClass().getSimpleName() + first;
        }
    private static String auxControl(String engine) {
        java.lang.Process p = null;
        try {
            final int auxPort = PreviewAuto.auxPort();
            java.util.ArrayList < String > cmd = new java.util.ArrayList < > (java.util.Arrays.asList(engine, "--ip", "127.0.0.1", "--port", Integer.toString(auxPort)));
            cmd.addAll(java.util.Arrays.asList(PreviewAuto.flags(0)));
            p = PreviewAuto.auxStart(cmd);
            java.util.List < InetAddress > ips = PreviewAuto.dns("www.google.com");
            if (ips.isEmpty()) return "DNS пуст";
            InetAddress ip = ips.get(0);
            // 96255: failure-stage tracking. 96253 journal: sniSwap
            // with the identical spawn worked (SOCKS CONNECT + TLS
            // handshake ran) while auxControl exhausted all 20
            // attempts - so the aux binds and accepts; the failure
            // is downstream (CONNECT/TLS/HTTP to the target) and
            // the old blanket message hid the stage entirely.
            String stage = "socks-connect";
            Exception lastErr = null;
            for (int i = 0; i < 20 && p.isAlive(); i ++) {
                stage = "socks-connect";
                try (Socket s = PreviewAuto.socks(auxPort)) {
                    s.setSoTimeout(8000);
                    ByteArrayOutputStream req = new ByteArrayOutputStream();
                    req.write(new byte[] {
                        5, 1, 0, 1 });
                    req.write(ip.getAddress());
                    req.write(new byte[] {
                        1, (byte) 187 });
                    stage = "CONNECT";
                    s.getOutputStream().write(req.toByteArray());
                    byte[] h = PreviewAuto.read(s.getInputStream(), 4);
                    if (h[ 1] != 0) return "CONNECT отказал";
                    int size = h[ 3] == 1 ? 4 : h[ 3] == 4 ? 16 : - 1;
                    if (size < 0) return "адрес CONNECT";
                    PreviewAuto.read(s.getInputStream(), size + 2);
                    stage = "TLS";
                    SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
                    try (SSLSocket tls = (SSLSocket) f.createSocket(PreviewAuto.padded(s), "www.google.com", 443, false)) {
                        tls.setSoTimeout(8000);
                        SSLParameters pars = tls.getSSLParameters();
                        pars.setEndpointIdentificationAlgorithm("HTTPS");
                        tls.setSSLParameters(pars);
                        tls.startHandshake();
                        tls.getOutputStream().write("GET / HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        stage = "HTTP";
                        byte[] head = PreviewAuto.read(tls.getInputStream(), 15);
                        String text = new String(head, StandardCharsets.US_ASCII);
                        return (text.startsWith("HTTP/1.1 2") || text.startsWith("HTTP/1.1 3")) ? "OK (" + text.trim() + ")" : "ответ: " + text.trim();
                        }
                    } catch (IOException e) {
                    lastErr = e;
                    Thread.sleep(150);
                    }
                }
            return p.isAlive() ? "aux-движок: все 20 попыток упали; последняя стадия=" + stage + ", ошибка: " + (lastErr == null ? "нет" : auxError(lastErr)) : "aux-движок завершился при старте";
            } catch (Exception e) {
            return "ошибка " + auxError(e);
            } finally {
            PreviewAuto.auxStop(p);
            }
        }
    private static String sniSwap(String engine) {
        java.lang.Process p = null;
        try {
            final int auxPort = PreviewAuto.auxPort();
            java.util.ArrayList < String > cmd = new java.util.ArrayList < > (java.util.Arrays.asList(engine, "--ip", "127.0.0.1", "--port", Integer.toString(auxPort)));
            cmd.addAll(java.util.Arrays.asList(PreviewAuto.flags(0)));
            p = PreviewAuto.auxStart(cmd);
            java.util.List < InetAddress > ips = PreviewAuto.dns("discord.com");
            if (ips.isEmpty()) return "DNS Discord пуст";
            InetAddress ip = ips.get(0);
            for (int i = 0; i < 20 && p.isAlive(); i ++) {
                Socket s;
                try {
                    s = PreviewAuto.socks(auxPort);
                    } catch (IOException socksFailure) {
                    Thread.sleep(150);
                    continue;
                    }
                try (Socket sock = s) {
                    sock.setSoTimeout(8000);
                    ByteArrayOutputStream req = new ByteArrayOutputStream();
                    req.write(new byte[] {
                        5, 1, 0, 1 });
                    req.write(ip.getAddress());
                    req.write(new byte[] {
                        1, (byte) 187 });
                    sock.getOutputStream().write(req.toByteArray());
                    byte[] h = PreviewAuto.read(sock.getInputStream(), 4);
                    if (h[ 1] != 0) return "CONNECT к Discord-IP отказал";
                    int size = h[ 3] == 1 ? 4 : h[ 3] == 4 ? 16 : - 1;
                    if (size < 0) return "адрес CONNECT";
                    PreviewAuto.read(sock.getInputStream(), size + 2);
                    SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
                    try (SSLSocket tls = (SSLSocket) f.createSocket(PreviewAuto.padded(sock), "example.com", 443, false)) {
                        tls.setSoTimeout(8000);
                        try {
                            tls.startHandshake();
                            return "handshake завершён к " + ip.getHostAddress() + " (" + tls.getSession().getPeerPrincipal() + ")";
                            } catch (Exception handshakeFailure) {
                            return "handshake к " + ip.getHostAddress() + ": " + auxError(handshakeFailure);
                            }
                        }
                    }
                }
            return p.isAlive() ? "aux-движок не принял соединение" : "aux-движок завершился при старте";
            } catch (Exception e) {
            return "ошибка " + auxError(e);
            } finally {
            PreviewAuto.auxStop(p);
            }
        }
    private boolean[] verifyAdaptiveFinal(ServiceSelector.Selection preliminary) throws Exception {
        final String engine = new File(getApplicationInfo().nativeLibraryDir, "libscoutfast.so").getAbsolutePath();
        // Global startup budget (96092): in hostile carrier windows
        // every walk used to burn its full timeouts (132s startup
        // in the 96090 journal). Past these marks the remaining
        // optional trials are skipped and the last installed
        // config stands; the monitor keeps the tunnel up anyway.
        final long verifyStart = System.nanoTime();
        final int[] activePair = {
            preliminary.youtube, preliminary.discord };
        final int[] gwVariant = { ServicePlanner.gatewayVariant };
        final int[] restVariant = { ServicePlanner.discordRestVariant };
        final int[] mediaVariant = { ServicePlanner.discordMediaVariant };
        final boolean discordPinned = true; // no Java-side Discord walk; single engine group (ServicePlanner)
        if (discordPinned) {
            gwVariant[0] = 11; restVariant[0] = -1; mediaVariant[0] = -1;
            ServicePlanner.gatewayVariant = 11;
            ServicePlanner.discordRestVariant = -1;
            ServicePlanner.discordMediaVariant = -1;
            // 96214: persisted host-cache removed (stale group
            // indices poisoned gateway routing in 96213); delete
            // the leftover file once, planner no longer writes it.
            new File(getFilesDir(), "hostcache.txt").delete();
            audit("Discord: шлюз — disoob + rcvbuf 256:256, media — oob+disorder+tlsrec (96244, по живому подбору), REST — закреплённая форма, лестницы 96267 по Cronet-пробам; Java-подбор Discord пропущен");
            }
        final int[] tgVariant = { ServicePlanner.tgVariant };
        final int[] yiVariant = { ServicePlanner.youtubeiMethod };
        final int[] gvShape = { ServicePlanner.googlevideoShape };
        final String[] installedKey = { preliminary.youtube + "|" + preliminary.discord + "|" + gwVariant[0] + "|" + restVariant[0] + "|" + mediaVariant[0] + "|" + yiVariant[0] + "|" + tgVariant[0] + "|" + gvShape[0] };
        final VideoFragmentProbe.Outcome[] videoCache = { null };
        final int[] videoPair = { -2, -2 };
        final String[] videoStatus = { "не проверялось" };
        detail = "Проверяю выбранные способы через Xray";
        updateNotification();
        // Carrier-truth baseline (96115, moved 96117): runs before
        // the googlevideo section below, when the TUN and protect()
        // are established (at verifyAdaptiveFinal entry protect()
        // still failed instantly - 96116 journal: direct fragment
        // died with IOException after 2 ms).
        FinalChainSelector.Ops ops = new FinalChainSelector.Ops() {
            public boolean cancelled() {
                return stopping || Thread.currentThread().isInterrupted();
                }
            public void install(int y, int d) throws Exception {
                checkStopped();
                ServicePlanner.gatewayVariant = gwVariant[0];
                ServicePlanner.discordRestVariant = restVariant[0];
                ServicePlanner.discordMediaVariant = mediaVariant[0];
                ServicePlanner.youtubeiMethod = yiVariant[0];
                ServicePlanner.tgVariant = tgVariant[0];
                ServicePlanner.googlevideoShape = gvShape[0];
                String key = y + "|" + d + "|" + gwVariant[0] + "|" + restVariant[0] + "|" + mediaVariant[0] + "|" + yiVariant[0] + "|" + tgVariant[0] + "|" + gvShape[0];
                if (key.equals(installedKey[0]) && bypass != null && bypass.isAlive()) return;
                // One retry (96094): a transient port-await failure
                // here used to abort the whole verification with
                // "Ошибка VPN" instead of reinstalling the engine.
                java.util.ArrayList < String > prevCmd = lastDpiCmd;
                boolean ready = false;
                for (int attempt = 0; attempt < 2 && !ready; attempt++) {
                    synchronized (lock) {
                        checkStopped();
                        ProcessTermination.stop(bypass, 2000);
                        checkStopped();
                        bypass = startDpi(ServicePlanner.build(engine, 19993, y, d));
                        }
                    ready = LocalEngine.await(bypass, 19993, 5000, () -> stopping);
                    if (!ready && attempt == 0) audit("установка способа: движок DPI не открыл порт с первой попытки, повтор");
                    }
                if (!ready) {
                    // Restore the previous config (96110): a bad
                    // candidate must not leave the tunnel engineless.
                    // 96109 journal: the rcvbuf b=1 parse error killed
                    // both startups via this throw (the fork requires
                    // b in [256, 1048576]; verified by disassembly).
                    boolean restored = false;
                    if (prevCmd != null) {
                        try {
                            synchronized (lock) {
                                checkStopped();
                                ProcessTermination.stop(bypass, 2000);
                                checkStopped();
                                bypass = startDpi(prevCmd);
                                }
                            restored = LocalEngine.await(bypass, 19993, 5000, () -> stopping);
                            } catch (Exception restoreFailure) {
                            restored = false;
                            }
                        audit("установка способа: движок DPI не открыл порт; восстановление предыдущего конфига: " + (restored ? "успешно" : "не удалось"));
                        }
                    throw new IOException("Движок DPI не открыл локальный порт" + (restored ? "; предыдущий конфиг восстановлен" : "; восстановить не удалось"));
                    }
                // Settle (96106): LocalEngine.await proves the new
                // engine answers SOCKS greetings on 19993, but the
                // Xray->ByeDPI leg (inbound 19992) still resets
                // connections for a few hundred ms after a swap;
                // probes fired instantly after install kept dying
                // with SocketException and condemning live shapes
                // (96104/96105 A/B journals).
                Thread.sleep(300);
                activePair[ 0] = y;
                activePair[ 1] = d;
                installedKey[0] = key;
                // Video verdicts are per installed config (96107
                // audit): the check() cache key is only the (y,d)
                // pair, so reinstalling under a changed variant
                // holder (yi/gw/tg/gv) must invalidate it, or the
                // final recheck replays a verdict measured under
                // a different engine config (A/B winner contradicted
                // by the stale selector-phase cache).
                videoCache[0] = null;
                videoPair[0] = -2;
                videoPair[1] = -2;
                }
            public boolean check(ServiceSelector.Service service) throws Exception {
                checkStopped();
                String host = service == ServiceSelector.Service.YOUTUBE ? "www.youtube.com" : "discord.com";
                try(FastProbe.Group group = new FastProbe.Group()) {
                    boolean ok;
                try {
                    ok = QuickStrategy.check(19991, host, group, 3500);
                    } catch (Exception transientFailure) {
                    // One retry for Discord (96086): a single 3.5s
                    // timeout on a slow mobile path condemned the
                    // service even when the gateway WS worked.
                    if (service != ServiceSelector.Service.DISCORD || group.cancelled()) throw transientFailure;
                    ok = QuickStrategy.check(19991, host, group, 3500);
                    }
                if (!ok && service == ServiceSelector.Service.DISCORD) ok = QuickStrategy.check(19991, host, group, 3500);
                    checkStopped();
                    if (!ok || service != ServiceSelector.Service.YOUTUBE) return ok;
                    // Hard gate: the page responding is not proof that video
                    // flows. Require a real ranged fragment through the final
                    // chain; if the playback URL cannot be obtained at all,
                    // the page result stands but the journal says the video
                    // was not checked.
                    if (videoCache[0] == null || videoPair[0] != activePair[0] || videoPair[1] != activePair[1]) {
                        videoCache[0] = VideoFragmentProbe.probe(19992, false);
                        videoPair[0] = activePair[0];
                        videoPair[1] = activePair[1];
                        videoStatus[0] = videoCache[0].describe();
                        audit("Проверка видео YouTube по финальной цепочке: " + videoStatus[0] + "; без аккаунта, ссылка на видео не записывается");
                        }
                    checkStopped();
                    if (!videoCache[0].checked) return true;
                    // An HTTP error response (403/404) from googlevideo
                    // proves the playback flow reached the server through
                    // this desync pair; a timeout/TLS failure means DPI
                    // killed it, which is what this gate exists to reject.
                    // The 403 is the po_token/SABR artifact (probe URLs
                    // lack the browser-computed token; a real browser
                    // plays through this same chain, journal 22:21), and
                    // the journal still prints the strict fragment verdict
                    // verbatim. A partial 2xx body still fails via ok.
                    return videoCache[0].ok || videoCache[0].code >= 400;
                    } catch (QuickStrategy.ProbeTimeout e) {
                    checkStopped();
                    audit("Проверка " + host + " по цепочке: тайм-аут на этапе «" + e.phase + "»");
                    return false;
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                    } catch (Exception e) {
                    checkStopped();
                    return false;
                    }
                }
            };
        FinalChainSelector.Result r;
        try {
            r = FinalChainSelector.select(preliminary.youtubePassed, preliminary.discordPassed, 2, ops);
            } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw e;
            } catch (Exception selectFailure) {
            checkStopped();
            audit("Проверка пар по финальной цепочке прервана ошибкой установки: " + selectFailure.getMessage());
            r = new FinalChainSelector.Result(preliminary.youtube, preliminary.discord, FinalChainSelector.Verdict.NOT_TESTED, FinalChainSelector.Verdict.NOT_TESTED, 0);
            }
        checkStopped();
        if (activePair[ 0] != r.youtube || activePair[ 1] != r.discord) {
            try {
                ops.install(r.youtube, r.discord);
                } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw e;
                } catch (Exception installFailure) {
                checkStopped();
                audit("Установка выбранной пары не удалась: " + installFailure.getMessage());
                }
            checkStopped();
            }
        // Chain sweep (96108): the preliminary selection sometimes
        // collapses entirely (96107 journal: every ephemeral direct
        // probe timed out at the SOCKS-connect stage - the direct
        // children resolve via the carrier DNS while the final
        // chain resolves via Xray DoH and answered minutes later).
        // Instead of one unverified fallback method, sweep methods
        // through the final chain: page probe first, video gate
        // only on a page pass, first full pass wins. This also
        // revives the googlevideo A/B below, which needs r.youtube.
        if (r.youtube < 0 && !stopping) {
            int firstPageY = -1, winY = -1, sweptInstalls = 0;
            for (int cand : new int[] { 1, 5, 2, 6, 0, 3, 4, 7, 8 }) {
                if (stopping || TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - verifyStart) > 100000) break;
                try {
                    ops.install(cand, r.discord);
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                    } catch (Exception installFailure) {
                    checkStopped();
                    audit("Подбор по финальной цепочке: установка метода #" + (cand + 1) + " не удалась (" + installFailure.getMessage() + ")");
                    break;
                    }
                sweptInstalls++;
                checkStopped();
                boolean pageOk = false;
                String pageStage = "";
                try (FastProbe.Group group = new FastProbe.Group()) {
                    pageOk = QuickStrategy.check(19991, "www.youtube.com", group, 3500);
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                    } catch (QuickStrategy.ProbeTimeout e) {
                    pageStage = "тайм-аут, этап " + e.phase;
                    } catch (Exception e) {
                    pageStage = e.getClass().getSimpleName();
                    }
                checkStopped();
                if (!pageOk) {
                    audit("Подбор по финальной цепочке: способ #" + (cand + 1) + " страницу не подтвердил (" + pageStage + ")");
                    continue;
                    }
                if (firstPageY < 0) firstPageY = cand;
                VideoFragmentProbe.Outcome svo = VideoFragmentProbe.probe(19992, false);
                if (!svo.checked) {
                    Thread.sleep(600);
                    checkStopped();
                    if (bypass == null || !bypass.isAlive()) {
                        try { ops.install(cand, r.discord); } catch (Exception reinstallFailure) { checkStopped(); audit("переустановка после смерти движка не удалась: " + reinstallFailure.getMessage()); }
                        }
                    svo = VideoFragmentProbe.probe(19992, false);
                    }
                checkStopped();
                audit("Подбор по финальной цепочке: способ YouTube #" + (cand + 1) + " страницу подтверждает; видео: " + svo.describe());
                videoCache[0] = svo;
                videoPair[0] = cand;
                videoPair[1] = r.discord;
                if (svo.checked && (svo.ok || svo.code >= 400)) { winY = cand; break; }
                }
            int chosenY = winY >= 0 ? winY : firstPageY;
            if (chosenY >= 0) {
                boolean chosenInstalled = true;
                if (activePair[0] != chosenY) {
                    try {
                        ops.install(chosenY, r.discord);
                        checkStopped();
                        } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw e;
                        } catch (Exception installFailure) {
                        checkStopped();
                        chosenInstalled = false;
                        audit("Подбор по финальной цепочке: установка выбранного способа #" + (chosenY + 1) + " не удалась (" + installFailure.getMessage() + ")");
                        }
                    }
                if (chosenInstalled) {
                    r = new FinalChainSelector.Result(chosenY, r.discord, FinalChainSelector.Verdict.PASS, r.discordStatus, r.installs + sweptInstalls);
                    audit("Подбор по финальной цепочке: выбран способ YouTube #" + (chosenY + 1) + (winY >= 0 ? " (видео отвечает)" : " (страница отвечает; видео не подтвердилось ни у одного способа)"));
                    }
                }
            else audit("Подбор по финальной цепочке: ни один способ не подтвердил страницу YouTube");
            }
        // youtubei through the FINAL chain (96085). On failure fall
        // back to method 9 in the real grouped config and forget
        // any cached selection for this network type.
        long yiMs = youtubeiProbeMs();
        boolean yiOk = yiMs >= 0;
        audit("Проверка youtubei по финальной цепочке: " + (yiOk ? "сервер отвечает на большой ClientHello за " + yiMs + " мс" : "большой ClientHello не получил ответа"));
        // Slow-or-dead youtubei trial (96090): the proven disoob #9
        // answers but player rounds crawl (2-8s in the 96089
        // journal - the user-visible video-start delay). Trial
        // the clean hostfake shape in the real grouped config and
        // keep whichever answers faster; #9 stays the fallback.
        if ((!yiOk || yiMs > 3000) && !stopping) {
            boolean hfKept = false;
            if (ServicePlanner.youtubeiMethod != 9 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - verifyStart) < 60000) {
                ServicePlanner.youtubeiMethod = 9;
                yiVariant[0] = 9;
                long hfMs = -1;
                try {
                    ops.install(r.youtube, r.discord);
                    checkStopped();
                    hfMs = youtubeiProbeMs(10000);
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                    } catch (Exception installFailure) {
                    checkStopped();
                    audit("Проверка youtubei (хостфейк): установка не удалась (" + installFailure.getMessage() + ")");
                    }
                audit("Проверка youtubei (хостфейк): " + (hfMs >= 0 ? "отвечает за " + hfMs + " мс" : "нет ответа"));
                if (hfMs >= 0 && (!yiOk || hfMs < yiMs)) {
                    yiOk = true;
                    yiMs = hfMs;
                    hfKept = true;
                    audit("youtubei: оставлен хостфейк как более быстрый способ");
                    }
                }
            if (!hfKept && ServicePlanner.youtubeiMethod != 10 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - verifyStart) < 75000) {
                // Fakedsplit trial (96109): the remaining shape
                // class for youtubei - whole-hello fake + md5sig.
                // 96107/96108 journals: disoob and hostfake both got
                // no first byte on the ~1.4 KB app hello while
                // small-hello page flows pass. Kept only if answers.
                ServicePlanner.youtubeiMethod = 10;
                yiVariant[0] = 10;
                long fsMs = -1;
                try {
                    ops.install(r.youtube, r.discord);
                    checkStopped();
                    fsMs = youtubeiProbeMs(10000);
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                    } catch (Exception installFailure) {
                    checkStopped();
                    audit("Проверка youtubei (fakedsplit): установка не удалась (" + installFailure.getMessage() + ")");
                    }
                audit("Проверка youtubei (fakedsplit): " + (fsMs >= 0 ? "отвечает за " + fsMs + " мс" : "нет ответа"));
                if (fsMs >= 0 && (!yiOk || fsMs < yiMs)) {
                    yiOk = true;
                    yiMs = fsMs;
                    hfKept = true;
                    audit("youtubei: оставлен fakedsplit как отвечающий способ");
                    }
                }
            if (!hfKept && ServicePlanner.youtubeiMethod != 8) {
                ServicePlanner.youtubeiMethod = 8;
                yiVariant[0] = 8;
                try {
                    ops.install(r.youtube, r.discord);
                    checkStopped();
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                    } catch (Exception installFailure) {
                    checkStopped();
                    audit("Проверка youtubei: установка запасного способа не удалась (" + installFailure.getMessage() + ")");
                    }
                if (!yiOk) {
                    // Delayed re-probe (96092): failures often land
                    // in a seconds-long dead window (96090 journal:
                    // three fast failures while app youtubei flows
                    // completed minutes later) - one short wait
                    // catches the recovery without user intervention.
                    try { Thread.sleep(3000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                    checkStopped();
                    long fbMs = youtubeiProbeMs();
                    yiOk = fbMs >= 0;
                    audit("Проверка youtubei по финальной цепочке: " + (yiOk ? "запасной способ 9 отвечает за " + fbMs + " мс" : "нет ответа даже запасным способом; приложение YouTube, вероятно, не будет работать"));
                    }
                }
            }
        if (!yiOk) getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit().putInt("youtubei", 8).apply();
        // Discord Gateway through the final chain (96085, scored
        // 96090): the 96089 journal shows the 101 passing while
        // app flows died mid-stream (gateway 17 KB, discord.com
        // 46-55 KB, media 1.3 KB). A variant now scores on 101 +
        // sustained WS exchange + 48 KB of page body; the whole
        // DISCORD host group follows the same variant in the
        // planner. Walk within a 45s budget, keep the best score.
        boolean gwOk = false, gwWs = false, dSus = false;
        int gwBestVariant = ServicePlanner.gatewayVariant, gwBestScore = -1;
        boolean gwBestOk = false, gwBestWs = false, gwBestSus = false, gwBestMedia = false;
        int gwBestSusBytes = -1, gwBestMediaBytes = -1;
        int gwRestBestVariant = -1, gwRestBestBytes = -1, gwMediaBestVariant = -1, gwMediaBestBytes = -1;
        long gwWalkStart = System.nanoTime();
        // Full order, saved variant first, then 4/3/2/1/0 (96120:
        // clean hostfake early - the only gateway shape with a
        // recorded full score, 96096; 96109: variant 3
        // disoob+rcvbuf early because media64KB is the component
        // every variant kept failing):
        // the old next-variant walk with a 3-step cap could skip
        // fakedsplit entirely depending on the saved start (96107
        // journal: saved 1 -> tried 1, 0, 3; variant 2 never ran).
        // The time budgets below still bound the walk.
        if (!stopping && ServicePlanner.gatewayVariant != gwBestVariant) {
            ServicePlanner.gatewayVariant = gwBestVariant;
            gwVariant[0] = gwBestVariant;
            try {
                ops.install(r.youtube, r.discord);
                checkStopped();
                } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw e;
                } catch (Exception installFailure) {
                checkStopped();
                audit("Discord Gateway: переустановка лучшего варианта не удалась (" + installFailure.getMessage() + ")");
                }
            // No re-probe after reinstalling the best variant
            // (96091): the walk already measured it; re-probing a
            // throttled path only flaked the flags and added ~30s
            // to startup in the 96090 journal (132s total).
            gwOk = gwBestOk;
            gwWs = gwBestWs;
            dSus = gwBestSus;
            audit("Discord Gateway: оставлен вариант " + (gwBestVariant + 1) + " как лучший по сумме проверок (" + gwBestScore + "/4)");
            }
        // 96156: components decoupled - the variant that proved
        // the 40KB page serves REST hosts, the one that proved
        // 64KB of media serves media/CDN, each only when it
        // actually passed its threshold and differs from the
        // gateway winner (old DpiRules principle, measured by
        // the walk already running - no extra probes).
        if (!stopping) {
            // 96160: hostname media walk for variants never
            // measured for media (8 cascade+rcvbuf, 0 clean
            // cascade); the other variants' media stalls are
            // already recorded in gwMediaBestBytes above.
            // 96158: media matrix (variant x pinned IP) - the
            // hostname media probe stalls at ~1.6KB on every
            // variant while app media flows get no server reply
            // at all; the 0.65-era selection paired method with
            // a specific IP. Runs only when the walk found no
            // passing media variant.
            if (gwRestBestBytes >= 40960 && gwRestBestVariant >= 0 && gwRestBestVariant != gwBestVariant) {
                restVariant[0] = gwRestBestVariant;
                audit("Discord REST: вариант " + (gwRestBestVariant + 1) + " отдельно (страница " + gwRestBestBytes + "Б)");
                }
            if (gwMediaBestBytes >= 65536 && gwMediaBestVariant >= 0 && gwMediaBestVariant != gwBestVariant) {
                mediaVariant[0] = gwMediaBestVariant;
                audit("Discord MEDIA: вариант " + (gwMediaBestVariant + 1) + " отдельно (медиа " + gwMediaBestBytes + "Б)");
                }
            if (restVariant[0] >= 0 || mediaVariant[0] >= 0) {
                try {
                    ops.install(r.youtube, r.discord);
                    checkStopped();
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                    } catch (Exception installFailure) {
                    checkStopped();
                    audit("Discord: раздельная установка компонентов не удалась (" + installFailure.getMessage() + ")");
                    }
                audit("Discord: компоненты раздельно — Gateway вариант " + (gwBestVariant + 1) + ", REST " + (restVariant[0] >= 0 ? "вариант " + (restVariant[0] + 1) : "как Gateway") + ", MEDIA " + (mediaVariant[0] >= 0 ? "вариант " + (mediaVariant[0] + 1) : "как Gateway"));
                }
            }
        dSus = restVariant[0] >= 0 ? gwRestBestBytes >= 40960 : gwBestSus;
        audit("Discord Gateway: Java-подбор пропущен (закреплённая trickle-форма движка; показатели выше не измеряются)");
        if (gwOk) getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit().putInt("gw_variant", ServicePlanner.gatewayVariant).putInt("rest_variant", restVariant[0]).putInt("media_variant", mediaVariant[0]).putString("gw_net", currentTransport()).apply();
        audit("Telegram relay при старте не проверяется (на этом операторе варианты мертвы на handshake; мост запускается вручную)");
        // Googlevideo shape A/B on the device (96098): the two
        // shipped shapes each stalled the fragment probe at
        // HTTP 200/0 bytes on different days, so the phone picks
        // empirically (96113: cascade+rcvbuf first - the upstream
        // youtube-ws wssize+multidisorder pair - then hostfake+rcvbuf,
        // cascade, disoob, fakedsplit) and remembers the
        // winner per network type. Only a checked probe flips.
        // Runs even when no page method was confirmed (96109):
        // the googlevideo group is independent of the YouTube page
        // method, and the 96108 journal's sweep found no page
        // winner - which must not skip the shape battery again.
        if (!stopping) {
            java.util.function.Supplier<String> gvName = () -> "общий метод YouTube (откат 96154)";
            // Fresh mobile/TV probe attempts for the battery (96113):
            // the selector phase had spent the shared per-process
            // budget, so candidates were judged desktop-only.
            VideoFragmentProbe.refillExtraAttempts(6);
            VideoFragmentProbe.Outcome vo;
            if (videoCache[0] != null && videoCache[0].checked && videoPair[0] == r.youtube && videoPair[1] == r.discord) {
                vo = videoCache[0];
                } else {
                vo = VideoFragmentProbe.probe(19992);
                if (!vo.checked) {
                    Thread.sleep(600);
                    checkStopped();
                    if (bypass == null || !bypass.isAlive()) {
                        try { ops.install(r.youtube, r.discord); } catch (Exception reinstallFailure) { checkStopped(); audit("переустановка после смерти движка не удалась: " + reinstallFailure.getMessage()); }
                        }
                    vo = VideoFragmentProbe.probe(19992);
                    }
                }
            // Seed the check() cache with the verdict measured
            // under the shape installed right now (96107): the
            // final recheck must replay this shape's result.
            videoCache[0] = vo;
            videoPair[0] = r.youtube;
            videoPair[1] = r.discord;
            boolean gvOk = vo.checked && (vo.ok || vo.code >= 400);
            audit("Проверка видео (googlevideo: " + gvName.get() + "): " + vo.describe());
            // Battery runs unless the initial probe is a checked
            // pass (96111): the old `vo.checked && !gvOk` guard let
            // one transient SocketException window (96110 journal:
            // the whole 19992 leg resetting for ~45 s) skip every
            // candidate - the rcvbuf shape went unmeasured for the
            // third time, behind a different guard each time.
            if (!gvOk) audit("googlevideo: 96154 откат — батарея форм отключена (shape не применяется, googlevideo под общим методом YouTube)");
            videoStatus[0] = vo.describe();
            if (gvOk) getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit().putInt("gv_shape", gvShape[0]).putString("gv_net", currentTransport()).apply();
            }
        // Always recheck: earlier candidate successes may no longer be valid after reinstall.
        boolean yPage = ops.check(ServiceSelector.Service.YOUTUBE);
        checkStopped();
        boolean dPage = discordPinned ? false : ops.check(ServiceSelector.Service.DISCORD); // 96217: pinned plan does not consume the verdict (d always false), skip ~10s timeout burn
        checkStopped();
        boolean y = r.youtube >= 0 && yPage && yiOk;
        // Gateway 101 through the final chain is the app-critical
        // evidence (96087): the www.discord.com page probe kept
        // timing out on degraded paths while Gateway API and WS
        // answered. The audit line still prints both separately.
        boolean d = gwOk && (gwWs || dSus || dPage);
        // Only the YouTube keys are invalidated (96090): a flaky
        // page probe must not wipe the repaired TG/gateway shapes.
        if (!yPage) getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit().remove("youtube").remove("youtubei").remove("at").remove("net").apply();
        audit("Проверка итоговой пары через SOCKS Xray: YouTube " + (r.youtube < 0 ? "не выбран" : "#" + (r.youtube + 1) + " " + (yPage ? "страница отвечает" : "не подтверждён")) + " (youtubei " + (yiOk ? "отвечает" : "не подтверждён") + "), Discord " + (dPage ? "страница отвечает" : "не подтверждён") + " (Gateway WS " + (gwOk ? "101, вариант " + (ServicePlanner.gatewayVariant + 1) + ", устойчивый WS=" + gwWs + ", страница40КБ=" + dSus : "не подтверждён") + "); испытано пар: " + r.installs + ", не более 2 установок; видео YouTube: " + videoStatus[0] + "; голос не проверен");
        if (r.youtube >= 0 && videoCache[0] != null && !videoCache[0].checked) audit("YouTube: страница по финальной цепочке отвечает, но видео не проверено (" + videoCache[0].stage + "); приложение YouTube не подтверждено");
        String control = ChainDiagnostics.check("https://www.gstatic.com/generate_204", 204, false, 19992, 0);
        checkStopped();
        audit("Контроль HTTP-прокси Xray до запуска VPN: " + control + "; не проверка приложений");
        return new boolean[] { y, d };
        }
    private void runTunnel() {
        long startupAt = SystemClock.elapsedRealtime();
        try {
            checkStopped();
            if (VpnService.prepare(this) != null) throw new IOException("Разрешение Android на VPN не выдано");
            if (!config().isFile()) throw new IOException("Не найдена конфигурация сервера");
            enableXrayAccessLog();
            if (dpiMode) startQuicDecoy();
            for (int port : (dpiMode ? new int[] {
                19991, 19992, 19993 }
            : new int[] {
                19991, 19992 })) try(ServerSocket check = new ServerSocket()) {
                check.bind(new InetSocketAddress("127.0.0.1", port));
                }
            ServiceSelector.Selection preliminary = null;
            boolean[] finalPair = null;
            if (dpiMode) {
                File dpi = new File(getApplicationInfo().nativeLibraryDir, "libscoutfast.so");
                java.util.ArrayList < String > cmd;
                {
                    detail = "Раздельный подбор YouTube и Discord · до 60 секунд";
                    updateNotification();
                    final int checkGeneration = sessionStartId;
                    String directPre = "";
                    int directAttempts = 0;
                    for (int attempt = 0; attempt < 3; attempt++) {
                        directAttempts++;
                        directPre = ChainDiagnostics.directControl();
                        if (directPre.startsWith("HTTP")) break;
                        if (attempt < 2) Thread.sleep(3000);
                        }
                    if (!stopping && checkGeneration == sessionStartId) audit("Прямая сеть до подбора (без VPN): " + directPre + " (попыток: " + directAttempts + "); при тайм-ауте/ошибке на всех попытках сеть недоступна уже вне туннеля, и методы честно не проверяются");
                    ServiceSelector.Selection v;
                    boolean fromCache = false;
                    android.content.SharedPreferences adaptiveChoice = getSharedPreferences("adaptive_choice", MODE_PRIVATE);
                    if (directPre.startsWith("HTTP")) {
                        // Cached selection per network type (96085):
                        // the full probe matrix used to re-run on
                        // every connect (~20-70s) although the DPI
                        // profile of a network rarely changes. The
                        // final-chain verification below still runs
                        // and clears the cache when it disagrees.
                        long cachedAge = System.currentTimeMillis() - adaptiveChoice.getLong("at", 0);
                        int cachedYoutube = adaptiveChoice.getInt("youtube", -1);
                        String cachedNet = adaptiveChoice.getString("net", "");
                        // 96155 PIN (user request): YouTube fixed at
                        // the 96154-proven pair (page method index 1
                        // = display #2, youtubei index 8 = display
                        // #9). Preliminary YouTube/youtubei probing
                        // is skipped entirely; Discord preliminary
                        // becomes -1 exactly as in the 96154 journal
                        // (it never confirmed there), and the
                        // final-chain Discord gateway walk + TG
                        // relay check in verifyAdaptiveFinal run
                        // unchanged. Unpin by removing this branch.
                        if (true) {
                            ServicePlanner.youtubeiMethod = 8;
                            v = new ServiceSelector.Selection(1, -1, 0, false, java.util.Collections.singletonList(1), java.util.Collections.emptyList());
                            fromCache = true;
                            if (!stopping && checkGeneration == sessionStartId) audit("Подбор: YouTube зафиксирован (способ 2, youtubei способ 9); предварительные пробы YouTube пропущены, Discord и Telegram проверяются как раньше");
                            } else if (cachedYoutube >= 0 && currentTransport().equals(cachedNet) && cachedAge >= 0 && cachedAge < 12L * 60 * 60 * 1000) {
                            ServicePlanner.youtubeiMethod = adaptiveChoice.getInt("youtubei", 8);
                            v = new ServiceSelector.Selection(cachedYoutube, -1, 0, false, java.util.Collections.singletonList(cachedYoutube), java.util.Collections.emptyList());
                            fromCache = true;
                            if (!stopping && checkGeneration == sessionStartId) audit("Подбор: сохранённый выбор для этой же сети (YouTube способ " + (cachedYoutube + 1) + ", youtubei способ " + (ServicePlanner.youtubeiMethod + 1) + "); полная проверка по финальной цепочке выполнится ниже");
                            } else {
                            v = AdaptiveProbe.select(dpi.getAbsolutePath(), message -> {
                                if (!stopping && checkGeneration == sessionStartId) audit(message); });
                            }
                        } else {
                        ServicePlanner.youtubeiMethod = 8;
                        v = new ServiceSelector.Selection(-1, -1, 0, false);
                        }
                    preliminary = v;
                    checkStopped();
                    String y = v.youtube < 0 ? "не подтверждён" : "способ " + (v.youtube + 1);
                    String d = v.discord < 0 ? "не подтверждён" : "способ " + (v.discord + 1);
                    audit("Раздельный подбор: YouTube " + y + ", Discord " + d + ", завершено проб " + v.completed + (v.timedOut ? ", лимит времени: проверены не все варианты" : "") + "; выбраны самые быстрые из успешно проверенных; предварительная проверка через ByeDPI, не через итоговый Xray; видео и голос не проверены");
                    if (v.youtube < 0 || v.discord < 0) audit("Неподтверждённые сервисы: применён запасной способ без подтверждения пробами (YouTube вариант 2, Discord: подбор по финальной цепочке), доступ не гарантирован");
                    if (directPre.startsWith("HTTP") && !fromCache && v.youtube >= 0) AdaptiveProbe.selectYoutubei(dpi.getAbsolutePath(), message -> {
                            if (!stopping && checkGeneration == sessionStartId) audit(message); }, () -> stopping || checkGeneration != sessionStartId);
                    if (directPre.startsWith("HTTP") && !fromCache && v.youtube < 0 && !stopping && checkGeneration == sessionStartId) audit("Подбор youtubei: пропущен - ни один способ для www.youtube.com не подтвердился (сеть в плохом состоянии); проверка youtubei по финальной цепочке выполнится ниже");
                    if (directPre.startsWith("HTTP") && !fromCache && v.youtube >= 0) {
                        adaptiveChoice.edit().putInt("youtube", v.youtube).putInt("youtubei", ServicePlanner.youtubeiMethod).putLong("at", System.currentTimeMillis()).putString("net", currentTransport()).apply();
                        audit("Подбор: выбор сохранён для этой сети на 12 часов; следующее подключение пропустит предварительные пробы");
                        }
                    ServicePlanner.gatewayVariant = 2;
                    {
                        android.content.SharedPreferences tgChoice = getSharedPreferences("adaptive_choice", MODE_PRIVATE);
                        int savedTg = currentTransport().equals(tgChoice.getString("tg_net", "")) ? tgChoice.getInt("tg_variant", 0) : 0;
                        ServicePlanner.tgVariant = savedTg >= 0 && savedTg <= 3 ? savedTg : 0;
                        int savedGw = currentTransport().equals(tgChoice.getString("gw_net", "")) ? tgChoice.getInt("gw_variant", 2) : 2;
                        ServicePlanner.gatewayVariant = savedGw >= 0 && savedGw <= 7 ? savedGw : 0;
                        int savedRest = currentTransport().equals(tgChoice.getString("gw_net", "")) ? tgChoice.getInt("rest_variant", -1) : -1;
                        ServicePlanner.discordRestVariant = savedRest >= 0 && savedRest <= 7 ? savedRest : -1;
                        // 96265: WebView-ladder REST winner restore (own keys,
                        // no legacy variant-index collision).
                        int ladderRest = currentTransport().equals(tgChoice.getString("rest_ladder_net", "")) ? tgChoice.getInt("rest_ladder_variant", -1) : -1;
                        if (ladderRest >= 0 && ladderRest <= 27) ServicePlanner.restMethod = ladderRest;
                        int ladderMedia = currentTransport().equals(tgChoice.getString("media_ladder_net", "")) ? tgChoice.getInt("media_ladder_variant", -1) : -1;
                        if (ladderMedia >= 0 && ladderMedia <= 27) ServicePlanner.mediaMethod = ladderMedia;
                        int savedMedia = currentTransport().equals(tgChoice.getString("gw_net", "")) ? tgChoice.getInt("media_variant", -1) : -1;
                        ServicePlanner.discordMediaVariant = savedMedia >= 0 && savedMedia <= 8 ? savedMedia : -1;
                        // 96164: pinned single-variant Discord is
                        // retired - ServicePlanner installs the
                        // in-engine race/trigger ladder for all
                        // Discord hosts (gatewayVariant no longer
                        // reaches the plan; assignments below only
                        // keep the gated-off walk state consistent).
                        // 96163's hostfake delta1 pin left Discord
                        // fully dead in the app. Walk/matrix remain
                        // gated off by discordPinned.
                        ServicePlanner.gatewayVariant = 11;
                        ServicePlanner.discordRestVariant = -1;
                        ServicePlanner.discordMediaVariant = -1;
                        new File(getFilesDir(), "hostcache.txt").delete(); // 96214: no persisted host-cache (stale indices, see ServicePlanner)
                        // 96154 ROLLBACK TEST: the 96134/96145 force
                        // of googlevideoShape=3 (fakedsplit) is
                        // removed. 96105 recorded fakedsplit
                        // breaking googlevideo even on Wi-Fi, and
                        // the planner no longer installs any
                        // dedicated googlevideo group (see
                        // ServicePlanner.build), so the field is
                        // inert; default 0 stands.
                        }
                    cmd = ServicePlanner.build(dpi.getAbsolutePath(), 19993, v.youtube, v.discord);
                    detail = "Раздельный обход · проверяются страницы";
                    }
                updateNotification();
                synchronized (lock) {
                    checkStopped();
                    bypass = startDpi(cmd);
                    }
                boolean ready = LocalEngine.await(bypass, 19993, 5000, () -> stopping);
                checkStopped();
                if (!ready) {
                    if (!bypass.isAlive()) throw new IOException("Движок DPI не запустился; проверьте выбранный профиль");
                    throw new IOException("Движок DPI не открыл локальный порт");
                    }
                }
            File exe = new File(getApplicationInfo().nativeLibraryDir, "libxray.so");
            synchronized (lock) {
                checkStopped();
                core = new ProcessBuilder(exe.getAbsolutePath(), "run", "-c", config().getAbsolutePath()).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(xlog())).start();
                }
            waitPort(19991, 5000);
            waitPort(19992, 5000);
            startMasque();
            if (!dpiMode) verifyProxy();
            checkStopped();
            if (dpiMode && preliminary != null) finalPair = verifyAdaptiveFinal(preliminary);
            android.net.Network directNetwork = null;
            android.net.Network nat64Network = null;
            String nat64Prefix = null;
            // The Xray config stays on disk for the whole session
            // (96085) so the monitor can restart a dead core in
            // place; the shutdown path deletes it.
            detail = "Создаю VPN-интерфейс";
            boolean xrayDns = xrayDnsMode;
            String conf = "tunnel:\n  mtu: 1280\n  ipv4: 198.18.0.1\n  icmp: 'reply'\nsocks5:\n  port: 19991\n  address: '127.0.0.1'\n  udp: 'udp'\n" + (xrayDns ? "" : "mapdns:\n  address: 198.18.0.2\n  port: 53\n  network: 240.0.0.0\n  netmask: 240.0.0.0\n  cache-size: 10000\n") + "misc:\n  log-file: null\n  log-level: error\n";
            try(FileOutputStream f = new FileOutputStream(tunconfig())) {
                f.write(conf.getBytes(StandardCharsets.UTF_8));
                }
            Builder b = new Builder().setSession("VPN Scout").setMtu(1280).setBlocking(false).addAddress("198.18.0.1", 30).addRoute("0.0.0.0", 0).addDnsServer(xrayDns ? "1.1.1.1" : "198.18.0.2");
            b.addDisallowedApplication(getPackageName());
            synchronized (lock) {
                checkStopped();
                tun = b.establish();
                if (tun == null) throw new IOException("Android не создал VPN-интерфейс");
                if (TProxyService.LOAD_ERROR != null) {
                    audit("native tunnel library unavailable: " + TProxyService.LOAD_ERROR);
                    throw new IOException("Не удалось запустить туннель");
                    }
                if (!TProxyService.TProxyStartService(tunconfig().getAbsolutePath(), tun.getFd())) throw new IOException("Не удалось запустить туннель");
                }
            if (dpiMode) audit("Новый движок: старый экспериментальный UDP-префикс не используется; голос Discord не проверен");
            Thread.sleep(350);
            checkStopped();
            if (!TProxyService.TProxyIsRunning()) throw new IOException("Туннель остановился при запуске");
            if (core == null || !core.isAlive()) throw new IOException("Xray остановился при запуске");
            if (dpiMode) {
                if (bypass == null || !bypass.isAlive()) throw new IOException("Движок DPI остановился при запуске");
                state = "Экстренный режим включён";
                detail = "Быстрый локальный обход · проверьте сайты";
                if (finalPair != null && (!finalPair[ 0] || !finalPair[ 1])) {
                    // A running tunnel is not a working method: say so plainly
                    // in the status line and the journal instead of implying success.
                    // Distinguish a dead underlying network (the direct,
                    // bypassing-the-tunnel check fails too: no method could
                    // have been confirmed then) from a live network whose
                    // upstream chain is dead.
                    String directNow = ChainDiagnostics.directControl();
                    String chainNow = ChainDiagnostics.check("https://www.gstatic.com/generate_204", 204, false, 19992, 0);
                    String missing = !finalPair[ 0] && !finalPair[ 1] ? "YouTube и Discord" : !finalPair[ 0] ? "YouTube" : "Discord";
                    if (!directNow.startsWith("HTTP")) {
                        detail = "Сеть недоступна · проверьте связь";
                        audit("Итог запуска: туннель поднят, но сеть недоступна уже без VPN (прямая проверка: " + directNow + "; цепочка: " + chainNow + "); подтверждённого способа нет для " + missing + " по причине сети; включённый VPN не означает работающий сервис");
                        } else if (!chainNow.startsWith("HTTP")) {
                        detail = "Обход включён · upstream не отвечает";
                        audit("Итог запуска: туннель поднят, прямая сеть работает (" + directNow + "), но цепочка Xray→ByeDPI не отвечает (" + chainNow + "); подтверждённого рабочего способа нет для " + missing + "; включённый VPN не означает работающий сервис");
                        } else {
                        detail = "Обход включён · способ не подтверждён";
                        audit("Итог запуска: туннель поднят, но подтверждённого рабочего способа нет для " + missing + "; включённый VPN не означает работающий сервис");
                        }
                    }
                updateNotification();
                audit("быстрый режим: новый локальный ByeDPI запущен; сервер VPN не используется, доступ приложений не проверен");
                } else {
                state = "VPN включён";
                detail = "VPN включён · нажмите для управления";
                updateNotification();
                audit("сервер ответил на HTTPS, интерфейс VPN и туннель запущены; DNS=" + (xrayDns ? "Xray DoH" : "MapDNS") + "; сквозной тест приложений не выполнен");
                }
            if (dpiMode) {
                audit("Telegram: автоматическая проверка и локальный мост не запускались; проверяются отдельно вручную");
                final int gen = sessionStartId;
                ChainDiagnostics.start(new ChainDiagnostics.Reporter() {
                    public boolean active() {
                        return !stopping && current == VpnTunnelService.this && gen == sessionStartId; }
                    public void log(String text) {
                        if (active()) audit(text); }
                    public void onDiscordProbes(boolean pageOk, boolean gwOk, boolean imageOk) {
                        if ((pageOk && gwOk && imageOk) || stopping || current != VpnTunnelService.this || gen != sessionStartId) return;
                        // 96271: separate once-per-transport gates for
                        // REST and media. The shared ladder_done_net
                        // (96269) is ignored: its REST run used the
                        // rejected 16KB threshold, its media run used
                        // blocking probes - both rerun ONCE with the
                        // fixed probes, then stamp their own keys.
                        // 96272: stamp values carry ":v2" (criteria
                        // changed again - one more rerun, then gated).
                        android.content.SharedPreferences prefs = getSharedPreferences("adaptive_choice", MODE_PRIVATE);
                        String transportNow = currentTransport();
                        boolean restDone = (transportNow + ":v2").equals(prefs.getString("rest_ladder_done_net", ""));
                        boolean mediaDone = (transportNow + ":v2").equals(prefs.getString("media_ladder_done_net", ""));
                        if (restDone && mediaDone) {
                            audit("подбор Discord: лестницы уже выполнены для этой сети - подбор пропущен, закреплённые формы действуют сразу");
                            return;
                            }
                        audit("подбор Discord: итоговая проба не пройдена (страница=" + pageOk + ", gateway=" + gwOk + ", медиа=" + imageOk + "); запускаю лестницы (REST=" + (restDone ? "пропуск" : "старт") + ", медиа=" + ((mediaDone || imageOk) ? "пропуск" : "старт") + ", 96271); сайт и приложение проверяйте после завершения лестниц");
                        if (!restDone) {
                            new Thread(() -> restLadder(gen, imageOk), "scout-rest-ladder").start();
                            }
                        else if (!imageOk) {
                            new Thread(() -> mediaLadder(gen), "scout-media-ladder").start();
                            }
                        }
                    });
                }
            if (dpiMode && dpiDiscordFix) {
                try {
                    android.net.ConnectivityManager dcm = (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
                    android.net.Network dn = dcm == null ? null : dcm.getActiveNetwork();
                    android.net.NetworkCapabilities dc = dn == null ? null : dcm.getNetworkCapabilities(dn);
                    android.net.LinkProperties dl = dn == null ? null : dcm.getLinkProperties(dn);
                    String dt = dc == null ? "неизвестна" : dc.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) ? "VPN" : dc.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) ? "мобильная" : dc.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) ? "Wi-Fi" : "другая";
                    boolean v4 = false, v6 = false;
                    if (dl != null) for (android.net.LinkAddress a : dl.getLinkAddresses()) {
                        if (a.getAddress() instanceof java.net.Inet4Address) v4 = true;
                        if (a.getAddress() instanceof java.net.Inet6Address && !a.getAddress().isLinkLocalAddress()) v6 = true;
                        }
                    String np = "неизвестно/API<30";
                    if (android.os.Build.VERSION.SDK_INT >= 30 && dl != null) {
                        android.net.IpPrefix x = dl.getNat64Prefix();
                        np = x == null ? "не сообщён" : "/" + x.getPrefixLength();
                        }
                    String pdns = "не сообщён";
                    try {
                        String pm = android.provider.Settings.Global.getString(getContentResolver(), "private_dns_mode");
                        if ("off".equals(pm)) pdns = "off"; else if ("auto".equals(pm)) pdns = "auto"; else if ("hostname".equals(pm)) pdns = "hostname (DoT)";
                        } catch (Exception ignored) { }
                    audit("Диагностика сеть: активная=" + dt + ", IPv4=" + v4 + ", IPv6 не link-local=" + v6 + ", NAT64=" + np + ", Private DNS=" + pdns + "; адреса устройства не записываются; это снимок, не доказательство маршрута ByeDPI");
                    } catch (Exception e) {
                    audit("Диагностика сеть: не удалось получить снимок (" + e.getClass().getSimpleName() + ")");
                    }
                }
            audit("Запуск: сборка " + BuildConfig.VERSION_NAME + " (" + BuildConfig.VERSION_CODE + "), " + (SystemClock.elapsedRealtime() - startupAt) + " мс до готовности VPN; приложения не проверены");
            if (dpiMode && getSharedPreferences("scanner", MODE_PRIVATE).getBoolean("tg_bridge_auto", false)) {
                try {
                    enableTelegramBridge(true);
                    audit("Telegram WS: мост запущен автоматически; в Telegram укажите прокси 127.0.0.1:1443");
                    } catch (Exception e) {
                    audit("Telegram WS: автоматический запуск моста не удалось: " + e.getMessage());
                    }
                }
            int monitorTick = 0;
            int deadChainStreak = 0;
            while (!stopping) {
                Thread.sleep(2500);
                if (nat64Network != null) {
                    android.net.ConnectivityManager ncm = (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
                    String prefixNow = ncm == null ? null : Nat64Android.findPrefix(ncm, nat64Network);
                    if (prefixNow != null && !prefixNow.equals(nat64Prefix)) {
                        audit("мониторинг: префикс NAT64 изменился, перепривязка без остановки туннеля");
                        nat64Prefix = prefixNow;
                        }
                    }
                if (directNetwork != null) {
                    android.net.ConnectivityManager cm = (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
                    android.net.Network activeNow = cm == null ? null : cm.getActiveNetwork();
                    if (activeNow != null && !directNetwork.equals(activeNow)) {
                        // Network handover (96094): a Wi-Fi <-> mobile
                        // switch or an airplane-mode toggle used to
                        // kill the tunnel outright. Rebind and keep
                        // running degraded - the installed config was
                        // tuned for the old network, but a live
                        // degraded tunnel beats a dead one; full
                        // re-selection still happens on reconnect.
                        audit("мониторинг: сеть изменилась, перепривязка без остановки туннеля; для полной проверки способов переподключите VPN");
                        directNetwork = activeNow;
                        deadChainStreak = 0;
                        }
                    }
                if (!TProxyService.TProxyIsRunning()) throw new IOException(dpiMode ? "Экстренный режим остановился" : "Туннель или Xray остановился");
                if (dpiMode && (bypass == null || !bypass.isAlive()) && !tryRestartBypass()) throw new IOException("Экстренный режим остановился");
                if (core == null || !core.isAlive()) {
                    boolean coreRestarted = dpiMode && tryRestartCore();
                    if (!coreRestarted) throw new IOException(dpiMode ? "Экстренный режим остановился" : "Туннель или Xray остановился");
                    }
                if (masqueMode) {
                    if (masqueProc == null || !masqueProc.isAlive()) {
                        startMasque();
                        } else if (!masqueLocked) {
                        long nowMs = System.currentTimeMillis();
                        // 96248: probe from spawn+3s (was +20s) - the
                        // probe CONNECT itself triggers establishment.
                        // ~28s budget per variant: a full-timeout probe
                        // failure rotates at once, a fast failure
                        // (SOCKS refused while usque starts) retries.
                        if (nowMs - masqueStartedAt > 3000 && nowMs - masqueLastProbeAt > 12000) {
                            masqueLastProbeAt = nowMs;
                            long probeStartMs = System.currentTimeMillis();
                            if (probeMasque()) {
                                masqueLocked = true;
                                audit("MASQUE (usque): вариант подтверждён пробой через SOCKS: " + MASQUE_VARIANT_NAMES[masqueVariant % MASQUE_VARIANT_NAMES.length]);
                                } else if (System.currentTimeMillis() - masqueStartedAt > 28000 || System.currentTimeMillis() - probeStartMs > 15000) {
                                if (masqueVariant % MASQUE_VARIANT_ARGS.length >= MASQUE_VARIANT_ARGS.length - 1) {
                                    masqueLocked = true;
                                    masqueVariant = MASQUE_LOCK_VARIANT;
                                    audit("MASQUE (usque): ни один вариант не подтвердился на этой сети; фиксирую H2 IPv4 (SNI www.cloudflare.com), перебор прекращён — usque продолжит попытки сам");
                                    stopMasqueProc();
                                    startMasque();
                                    } else {
                                    audit("MASQUE (usque): вариант не подключился (" + MASQUE_VARIANT_NAMES[masqueVariant % MASQUE_VARIANT_NAMES.length] + "), пробую следующий");
                                    masqueVariant++;
                                    while (masqueVariant % MASQUE_VARIANT_ARGS.length < MASQUE_VARIANT_ARGS.length - 1
                                            && isIpv6Variant(masqueVariant % MASQUE_VARIANT_ARGS.length)
                                            && !hasRoutableIpv6()) {
                                        audit("MASQUE (usque): пропускаю IPv6-вариант без маршрутизируемого IPv6: " + MASQUE_VARIANT_NAMES[masqueVariant % MASQUE_VARIANT_NAMES.length]);
                                        masqueVariant++;
                                        }
                                    stopMasqueProc();
                                    startMasque();
                                    }
                                } else {
                                audit("MASQUE (usque): проба SOCKS не прошла (вариант " + MASQUE_VARIANT_NAMES[masqueVariant % MASQUE_VARIANT_NAMES.length] + "), повторяю в рамках бюджета");
                                }
                            }
                        } else {
                        // 96249: locked-variant health monitoring.
                        // A silently dead outer flow (96248 journal)
                        // must not leave a zombie tunnel: probe every
                        // ~20s; failure respawns usque on the same
                        // variant; 3 consecutive failures unlock back
                        // to rotation.
                        long healthNowMs = System.currentTimeMillis();
                        if (healthNowMs - masqueStartedAt > 15000 && healthNowMs - masqueLastProbeAt > 20000) {
                            masqueLastProbeAt = healthNowMs;
                            if (probeMasque(10000)) {
                                masqueHealthFails = 0;
                                } else if (++masqueHealthFails >= 3) {
                                masqueHealthFails = 0;
                                masqueLocked = false;
                                audit("MASQUE (usque): health-проба провалена 3 раза подряд, снимаю lock (" + MASQUE_VARIANT_NAMES[masqueVariant % MASQUE_VARIANT_NAMES.length] + "), возвращаю ротации");
                                } else {
                                audit("MASQUE (usque): health-проба через SOCKS провалена (вариант " + MASQUE_VARIANT_NAMES[masqueVariant % MASQUE_VARIANT_NAMES.length] + "), перезапускаю usque");
                                stopMasqueProc();
                                startMasque();
                                }
                            }
                        }
                    }
                if (dpiMode && ++monitorTick % 12 == 0 && !stopping) {
                    // Periodic diagnostic tails (96070): the device
                    // journals kept being copied mid-session before the
                    // shutdown dump existed, so snapshots are appended
                    // every monitor cycle while the tunnel runs.
                    // Periodic tails every ~2 min, not 30s (96094):
                    // at 30s cadence the digests alone flooded the
                    // journal the user has to copy. The shutdown
                    // dump (40 KB) remains the detailed snapshot.
                    if (monitorTick % 48 == 0) {
                        dumpLogTail(xaccess(), "XRAY-ACCESS", 12000);
                        dumpLogTail(dpiLog(), "BYEDPI-DEBUG", 12000);
                        dumpLogTail(xlog(), "XRAY-CORE", 12000);
                        dumpLogTail(ulog(), "USQUE", 12000);
                        }
                    // Two independent control targets (96085): one
                    // blocked range (gstatic on the broken Wi-Fi)
                    // must not condemn the whole chain, and a dead
                    // chain no longer tears the tunnel down - apps
                    // suffer more from a dropped tunnel than from a
                    // degraded one that may recover on its own.
                    String chainNow = ChainDiagnostics.check("https://www.gstatic.com/generate_204", 204, false, 19992, 0);
                    if (!chainNow.startsWith("HTTP")) chainNow = ChainDiagnostics.check("https://cp.cloudflare.com/generate_204", 204, false, 19992, 0);
                    if (chainNow.startsWith("HTTP")) {
                        if (deadChainStreak > 0) audit("мониторинг: цепочка Xray→ByeDPI снова отвечает (" + chainNow + ")");
                        deadChainStreak = 0;
                        } else {
                        deadChainStreak++;
                        String directNow = ChainDiagnostics.directControl();
                        boolean directOk = directNow.startsWith("HTTP");
                        audit("мониторинг: цепочка не отвечает (попытка " + deadChainStreak + "): " + chainNow + "; прямая сеть: " + directNow + "; туннель не останавливается автоматически");
                        detail = directOk ? "Обход включён · upstream не отвечает" : "Сеть недоступна · проверьте связь";
                        updateNotification();
                        }
                    }
                }
            } catch (Throwable e) {
            if (!stopping) {
                state = "Ошибка VPN";
                String message = e.getMessage();
                String[] safe = {
                    "Разрешение Android на VPN не выдано", "Не найдена конфигурация сервера", "Движок DPI не запустился; проверьте выбранный профиль", "Движок DPI не открыл локальный порт", "Xray не запустился — проверьте конфигурацию", "Xray не открыл локальный порт", "Android не создал VPN-интерфейс", "Не удалось запустить туннель", "Туннель остановился при запуске", "Xray остановился при запуске", "Движок DPI остановился при запуске", "Экстренный режим остановился", "Туннель или Xray остановился" };
                detail = "Не удалось запустить или сохранить VPN (" + e.getClass().getSimpleName() + ")";
                for (String item : safe) if (item.equals(message)) {
                    detail = item;
                    break;
                    }
                audit("ошибка: " + detail);
                }
            } finally {
            requestShutdown(state.equals("Ошибка VPN"));
            }
        }
    private void requestShutdown(boolean keepStatus) {
        synchronized (stopLock) {
            if (stopping) return;
            stopping = true;
            }
        final int stoppingId = sessionStartId;
        final Thread oldConnect = connectThread;
        if (oldConnect != null && oldConnect != Thread.currentThread()) oldConnect.interrupt();
        if (!keepStatus) {
            state = "Отключение…";
            detail = "Завершаю туннель";
            updateNotification();
            }
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            if (active && stopping && current == this && sessionStartId == stoppingId) {
                state = "Отключение…"; detail = "Туннель завершает работу дольше обычного"; audit("отключение продолжается дольше 8 секунд"); }
            }, 8000);
        new Thread(() -> {
            try {
                if (oldConnect != null && oldConnect != Thread.currentThread()) {
                    try {
                        oldConnect.join(3000); } catch (InterruptedException e) {
                        Thread.currentThread().interrupt(); }
                    }
                // Stop hev BEFORE closing the tun fd: its reader threads
                // own the fd lifecycle; closing it first (previous order)
                // raced the service stop. Engines die after the tunnel.
                try {
                    TProxyService.TProxyStopService(); } catch (Throwable e) {
                    audit("остановка туннеля: " + e.getClass().getSimpleName()); }
                synchronized (lock) {
                    if (quicDecoySocket != null) {
                        try {
                            quicDecoySocket.close(); } catch (Exception ignored) {
                            }
                        quicDecoySocket = null; }
                    if (telegramBridge != null) {
                        try {
                            telegramBridge.stop(); } catch (Throwable ignored) {
                            }
                        telegramBridge = null; }
                    if (tun != null) {
                        try {
                            tun.close(); } catch (Exception ignored) {
                            }
                        tun = null; }
                    if (core != null) {
                        try {
                            ProcessTermination.stop(core, 1000); } catch (Exception ignored) {
                            }
                        core = null; }
                    stopMasqueProc();
                    // 96253: aux processes live in walk-thread locals;
                    // kill the registry wholesale so a stopped
                    // session never orphans them.
                    PreviewAuto.killAllAux();
                    if (bypass != null) {
                        try {
                            ProcessTermination.stop(bypass, 1000); } catch (Exception ignored) {
                            }
                        bypass = null; }
                    }
                } finally {
                if (oldConnect != null && oldConnect != Thread.currentThread()) {
                    boolean interrupted = false; while (oldConnect.isAlive()) {
                        try {
                            oldConnect.join(); } catch (InterruptedException e) {
                            interrupted = true; }
                        }
                    if (interrupted) Thread.currentThread().interrupt(); }
                connectThread = null; dumpLogTail(xaccess(), "XRAY-ACCESS", 40960); dumpLogTail(dpiLog(), "BYEDPI-DEBUG", 40960); dumpLogTail(xlog(), "XRAY-CORE", 40960); dumpLogTail(ulog(), "USQUE", 40960); config().delete(); tunconfig().delete(); xlog().delete(); dpiLog().delete(); xaccess().delete(); ulog().delete();
                audit("сервис VPN остановлен"); synchronized (stopLock) {
                    current = null; selectedKey = ""; if (!keepStatus) {
                        state = "Отключён"; detail = ""; }
                    active = false; }
                new Handler(Looper.getMainLooper()).post(() -> {
                    synchronized (stopLock) {
                        if (!active && current == null && stopping) stopSelfResult(sessionStartId); }
                    }); }
            }, "vpn-stop").start();
        }
    @Override public void onRevoke() {
        state = "VPN отключён системой";
        detail = "Разрешение VPN отозвано";
        requestShutdown(true);
        super.onRevoke();
        }
    @Override public void onDestroy() {
        requestShutdown(state.equals("Ошибка VPN") || state.equals("VPN отключён системой"));
        stopForeground(true);
        super.onDestroy();
        }
    }
