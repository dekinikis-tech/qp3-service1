package com.example.networkscanner;
import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import hev.htproxy.TProxyService;
/** Experimental VPN: Xray SOCKS inbound + HEV tun2socks. */ public final class VpnTunnelService extends VpnService {
    public static final String START = "com.example.networkscanner.VPN_START", STOP = "com.example.networkscanner.VPN_STOP";
    public static volatile String state = "Отключён", detail = "", selectedKey = "";
    public static volatile boolean active = false;
    public static volatile long lastStopAt = 0;
    public static volatile VpnTunnelService current = null;
    private volatile int selectedProfile = - 1;
    private volatile boolean skipTgStartup = false;
    private volatile boolean checkInstagram = true;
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
    private static final String[][] MASQUE_VARIANT_ARGS = {
        {"--ipv6"},
        {"--http2", "--ipv6", "-s", "www.cloudflare.com"},
        {"--http2", "-s", "www.cloudflare.com"},
        {"-s", "www.cloudflare.com"},
        {"--http2", "-s", "cloudflareaccess.com"},
        {"-s", "cloudflareaccess.com"},
        };
    private static final String[] MASQUE_VARIANT_NAMES = {
        "H3 IPv6", "H2 IPv6, SNI www.cloudflare.com",
        "H2 IPv4, SNI www.cloudflare.com", "H3 IPv4, SNI www.cloudflare.com",
        "H2 IPv4, SNI cloudflareaccess.com", "H3 IPv4, SNI cloudflareaccess.com",
        };
    private volatile int masqueVariant = 0;
    private volatile long masqueStartedAt = 0;
    private volatile long masqueLastProbeAt = 0;
    private volatile boolean masqueLocked = false;
    private volatile java.util.ArrayList < String > lastDpiCmd;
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
                audit("Telegram WS: локальный мост включён вручную, TLS с проверкой сертификата; доступ Telegram не проверен");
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
    private final Object voiceTraceLock = new Object();
    private VoiceTraceCounts voiceTraceCounts;
    private long voiceTraceOffset;
    private String voiceTraceLast = "";
    private void readVoiceTrace() {
        synchronized (voiceTraceLock) {
            if (voiceTraceCounts == null) return;
            File f = dpiLog();
            try(RandomAccessFile r = new RandomAccessFile(f, "r")) {
                if (r.length() < voiceTraceOffset) voiceTraceOffset = 0;
                if (r.length() - voiceTraceOffset > 1048576) voiceTraceOffset = Math.max(0, r.length() - 1048576);
                r.seek(voiceTraceOffset);
                String line;
                while (true) {
                    long start = r.getFilePointer();
                    line = r.readLine();
                    if (line == null) break;
                    long end = r.getFilePointer();
                    r.seek(end - 1);
                    int last = r.read();
                    if (last != '\n') {
                        r.seek(start);
                        break;
                        }
                    voiceTraceCounts.accept(line);
                    voiceTraceOffset = end;
                    r.seek(end);
                    }
                } catch (IOException ignored) {
                }
            String summary = voiceTraceCounts.summary();
            if (!summary.equals(voiceTraceLast)) {
                voiceTraceLast = summary;
                audit("диагностика UDP (не обязательно Discord): " + summary + "; форматы и порты ограничены, голос не проверен");
                }
            }
        }
    private void startVoiceTrace(final int generation) {
        synchronized (voiceTraceLock) {
            voiceTraceCounts = new VoiceTraceCounts();
            voiceTraceOffset = 0;
            voiceTraceLast = "";
            }
        new Thread(() -> {
            while (!stopping && current == this && generation == sessionStartId) {
                readVoiceTrace(); try {
                    Thread.sleep(4000); } catch (InterruptedException e) {
                    Thread.currentThread().interrupt(); return; }
                }
            }, "voice-counters").start();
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
                        } else if (line.contains("gateway.discord.gg") || line.contains("youtubei.googleapis.com")) {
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
            skipTgStartup = intent.getBooleanExtra("skip_tg_startup", false);
            checkInstagram = intent.getBooleanExtra("check_instagram", true);
            if (dpiMode) {
                skipTgStartup = true;
                checkInstagram = false;
                }
            dpiPreviewFix = intent.getBooleanExtra("dpi_preview_fix", false);
            dpiDiscordFix = intent.getBooleanExtra("dpi_discord_fix", false);
            dpiStrategy = Math.max(0, Math.min(6, intent.getIntExtra("dpi_strategy", 0)));
            xrayDnsMode = dpiMode || intent.getBooleanExtra("dns_xray", true);
            masqueMode = intent.getBooleanExtra("masque", false);
            masqueVariant = 0;
            masqueLocked = false;
            active = true;
            current = this;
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
    private void diagnoseImageHost(final int generation, final int strategy) {
        new Thread(() -> {
            if (stopping || current != this || generation != sessionStartId) return; long start = SystemClock.elapsedRealtime(); String phase = "ответ HTTPS", outcome; HttpURLConnection c = null; try {
                URL url = new URL("https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg"); c = (HttpURLConnection) url.openConnection(new java.net.Proxy(java.net.Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", 19992))); c.setConnectTimeout(7000); c.setReadTimeout(7000); c.setInstanceFollowRedirects(false); c.setRequestProperty("Range", "bytes=0-16383"); c.setRequestProperty("Cache-Control", "no-cache"); int code = c.getResponseCode(); String type = c.getContentType(); long headers = SystemClock.elapsedRealtime() - start; if ((code == 200 || code == 206) && type != null && type.toLowerCase(java.util.Locale.ROOT).startsWith("image/")) {
                    phase = "чтение изображения"; int count = 0; try(InputStream in = c.getInputStream()) {
                        byte[] buf = new byte[ 4096]; int n; while (count < 16384 && (n = in.read(buf, 0, Math.min(buf.length, 16384 - count))) > 0) {
                            count += n; if (stopping || generation != sessionStartId) return; }
                        }
                    outcome = count > 0 ? "HTTP " + code + ", заголовки " + headers + " мс, получено " + count + " байт за " + (SystemClock.elapsedRealtime() - start) + " мс" : "HTTP " + code + ", изображение пустое"; } else outcome = "HTTP " + code + ", " + (type != null && type.toLowerCase(java.util.Locale.ROOT).startsWith("text/html") ? "получена HTML-страница" : "ответ не является изображением") + ", " + headers + " мс"; } catch (java.net.SocketTimeoutException e) {
                outcome = "тайм-аут: " + phase + ", прошло " + (SystemClock.elapsedRealtime() - start) + " мс"; } catch (javax.net.ssl.SSLException e) {
                outcome = "ошибка TLS: " + phase; } catch (java.net.ConnectException e) {
                outcome = "ошибка соединения с локальным прокси"; } catch (IOException e) {
                outcome = "ошибка ввода-вывода: " + phase; } catch (Exception e) {
                outcome = "ошибка диагностики (" + e.getClass().getSimpleName() + ")"; } finally {
                if (c != null) c.disconnect(); }
            if (!stopping && current == this && generation == sessionStartId) audit("тест изображений YouTube · вариант " + (strategy + 1) + ": " + outcome + "; тест через локальный HTTP-прокси, не проверка приложения YouTube, QUIC или всего VPN"); }, "dpi-image-check").start();
        }
    private void checkFinalDiscordPath(String mediaIp, String cdnIp, final int generation) {
        new Thread(() -> {
            String[] hosts = {
                "media.discordapp.net", "cdn.discordapp.com" }; String[] ips = {
                mediaIp, cdnIp }; for (int i = 0; i < hosts.length; i ++) {
                if (stopping || generation != sessionStartId) return; if (ips[ i] == null) continue; String name = hosts[ i], ip = ips[ i]; String dns; try {
                    java.util.List < InetAddress > a = PreviewAuto.dns(name); dns = a.contains(InetAddress.getByName(ip)) ? "выбранный адрес есть" : "выбранного адреса нет"; } catch (Exception e) {
                    dns = "не проверен"; }
                String transfer; try {
                    DiscordMediaAuto.checkTwice(19991, InetAddress.getByName(ip), name); transfer = "2×128 КиБ получены"; } catch (java.net.SocketTimeoutException e) {
                    transfer = "тайм-аут"; } catch (javax.net.ssl.SSLException e) {
                    transfer = "ошибка TLS"; } catch (java.io.EOFException e) {
                    transfer = "обрыв данных"; } catch (Exception e) {
                    transfer = "ошибка " + e.getClass().getSimpleName(); }
                if (!stopping && generation == sessionStartId) audit("итоговый Xray→ByeDPI " + name + " (адрес сервера " + ip + "): " + transfer + "; DNS Xray: " + dns + "; до двух последовательных тестов локального прокси, не проверка приложения"); }
            }, "discord-final-chain-check").start();
        }
    private void checkStopped() throws IOException {
        if (stopping) throw new IOException("Подключение остановлено");
        }
    private void checkFinalDiscordHome(final String ip, final int generation) {
        new Thread(() -> {
            if (stopping || generation != sessionStartId) return; String outcome; try {
                DiscordRestAuto.checkPage(19991, InetAddress.getByName(ip)); outcome = "получены 32 КиБ HTML"; } catch (java.net.SocketTimeoutException e) {
                outcome = "тайм-аут"; } catch (javax.net.ssl.SSLException e) {
                outcome = "ошибка TLS"; } catch (Exception e) {
                outcome = "ошибка " + e.getClass().getSimpleName(); }
            if (!stopping && generation == sessionStartId) audit("итоговый Xray→ByeDPI discord.com/ (" + ip + "): " + outcome + "; не проверяет браузер или вход в Discord"); }, "discord-home-check").start();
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
    private void stopMasqueProc() {
        if (masqueProc != null) {
            try {
                ProcessTermination.stop(masqueProc, 1000); } catch (Exception ignored) {
                }
            masqueProc = null;
            }
        }
    // One SOCKS5 CONNECT through usque to a neutral host (93.184.216.34
    // is example.com): proves the MASQUE tunnel itself is up. usque
    // queues connections while establishing, so a blackholed dial
    // surfaces here as a timeout, not an error.
    private boolean probeMasque() {
        try (java.net.Socket s = new java.net.Socket()) {
            s.connect(new java.net.InetSocketAddress("127.0.0.1", 19994), 2000);
            s.setSoTimeout(6000);
            java.io.OutputStream out = s.getOutputStream();
            java.io.InputStream in = s.getInputStream();
            out.write(new byte[]{5, 1, 0});
            out.flush();
            if (in.read() != 5) return false;
            in.read();
            out.write(new byte[]{5, 1, 0, 1, 93, (byte) 184, (byte) 216, 34, 0, 80});
            out.flush();
            return in.read() == 5 && in.read() == 0;
            } catch (Exception e) {
                return false;
                }
        }
    private void startMasque() {
        if (!masqueMode) return;
        try {
            if (masqueProc != null && masqueProc.isAlive()) return;
            File exe = new File(getApplicationInfo().nativeLibraryDir, "libusque.so");
            File cfg = new File(getCacheDir(), "usque-config.json");
            if (!exe.canExecute() || !cfg.isFile()) {
                audit("MASQUE: бинарь usque или конфиг отсутствуют — релей недоступен");
                return;
                }
            java.util.ArrayList<String> cmd = new java.util.ArrayList<>(java.util.Arrays.asList(exe.getAbsolutePath(), "-c", cfg.getAbsolutePath(), "socks", "-b", "127.0.0.1", "-p", "19994"));
            cmd.addAll(java.util.Arrays.asList(MASQUE_VARIANT_ARGS[masqueVariant % MASQUE_VARIANT_ARGS.length]));
            masqueProc = new ProcessBuilder(cmd)
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.appendTo(ulog())).start();
            masqueStartedAt = System.currentTimeMillis();
            masqueLastProbeAt = 0;
            audit("MASQUE (usque): SOCKS 127.0.0.1:19994 запущен (" + MASQUE_VARIANT_NAMES[masqueVariant % MASQUE_VARIANT_NAMES.length] + ")");
            } catch (Exception e) {
                audit("MASQUE (usque): запуск не удался (" + e + ")");
                }
        }
    private void restartCombined(String engine, java.util.List < TelegramAuto.Choice > telegram, int preview, GatewayAuto.Choice gateway, DiscordRestAuto.Choice rest, DiscordMediaAuto.Choice media, DiscordMediaAuto.Choice cdn) throws Exception {
        synchronized (lock) {
            checkStopped();
            if (bypass != null) {
                // Confirm the old engine is gone before rebinding port 19993;
                // starting the replacement over a lingering child fails spuriously.
                ProcessTermination.stop(bypass, 2000);
                }
            bypass = startDpi(DpiRules.build(engine, 19993, telegram, preview, gateway, rest, media, cdn, dpiDiscordFix));
            }
        long deadline = SystemClock.elapsedRealtime() + 4000;
        while (SystemClock.elapsedRealtime() < deadline) {
            checkStopped();
            if (bypass == null || !bypass.isAlive()) break;
            try(Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", 19993), 200);
                return;
                } catch (IOException e) {
                Thread.sleep(80);
                }
            }
        throw new IOException("Движок обхода не запустился");
        }
    private GatewayAuto.Choice stabilizeGateway(final String engine, final java.util.List < TelegramAuto.Choice > telegram, final int preview, final GatewayAuto.Choice chosen, final DiscordRestAuto.Choice rest, final DiscordMediaAuto.Choice media, final DiscordMediaAuto.Choice cdn) throws Exception {
        if (chosen == null) return null;
        final InetAddress ip = InetAddress.getByName(chosen.ip);
        final int[] attempts = {
            0 };
        GatewayRecovery.Result result = GatewayRecovery.run(chosen.method, GatewayAuto.METHODS, TimeUnit.SECONDS.toNanos(45), new GatewayRecovery.Ops() {
            public void ensureRunning() throws Exception {
                checkStopped(); }
            public void install(int method) throws Exception {
                attempts[ 0] ++; if (attempts[ 0] == 1) audit("Discord Gateway: проверяю альтернативы в итоговой цепочке"); restartCombined(engine, telegram, preview, new GatewayAuto.Choice(method, chosen.ip), rest, media, cdn); }
            public boolean verify() throws Exception {
                try {
                    GatewayAuto.checkTwice(19991, ip); return true; } catch (Exception e) {
                    checkStopped(); return false; }
                }
            public long now() {
                return System.nanoTime(); }
            });
        if (result.verified) audit("Discord Gateway: итоговая цепочка дважды получила Hello и heartbeat ACK; способ " + (result.method + 1));
        else audit("Discord Gateway: устойчивый способ в итоговой цепочке не найден; исходный способ возвращён");
        return result.verified ? new GatewayAuto.Choice(result.method, chosen.ip) : null;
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
    private boolean youtubeiFinalOk() {
        return youtubeiProbeMs() >= 0;
        }
    private boolean gatewayFinalOk() {
        for (int i = 0; i < 2; i++) {
            if (stopping) return false;
            try(FastProbe.Group group = new FastProbe.Group()) {
                if (QuickStrategy.checkWsUpgrade(19991, "gateway.discord.gg", group, 6000)) return true;
                } catch (Exception e) {
                // one retry for a transient failure
                }
            }
        return false;
        }
    // Sustained WS exchange (96090): upgrade + server frame +
    // ping/pong. The 101 alone kept passing while app gateway
    // flows died seconds later.
    private boolean wsSustainedOk() {
        if (stopping) return false;
        try(FastProbe.Group group = new FastProbe.Group()) {
            return QuickStrategy.checkWsSustained(19991, "gateway.discord.gg", group, 8000);
            } catch (Exception e) {
            return false;
            }
        }
    // Sustained page transfer (96090): at least 40 KB of body must
    // actually arrive - app flows in the 96089 journal died at
    // 46-55 KB (discord.com) and 1.3 KB (media) after passing
    // every small-hello probe. One attempt (96091): the second
    // retry only burned startup on throttled paths.
    private boolean discordSustainedOk(int timeoutMs) {
        return discordSustainedBytes(timeoutMs) >= 40960;
        }
    // Byte count behind the boolean (96113): how much body arrived
    // before the stall discriminates a first-flight kill from a
    // near-complete transfer in the gateway walk audit.
    private int discordSustainedBytes(int timeoutMs) {
        if (stopping) return -1;
        try(FastProbe.Group group = new FastProbe.Group()) {
            return QuickStrategy.sustainedBytes(19991, "discord.com", "/", group, 40960, timeoutMs);
            } catch (Exception e) {
            return -1;
            }
        }
    // Media sustained transfer (96107 audit): the walk scored
    // 101 + WS + 40 KB page, but the 96105 final-chain diagnostic
    // timed out reading the sticker GIF body while the walk
    // reported 3/3 - media.discordapp.net shares the variant
    // group, so the walk must measure it too.
    private boolean discordMediaOk() {
        return discordMediaBytes() >= 65536;
        }
    private int discordMediaBytes() {
        if (stopping) return -1;
        try(FastProbe.Group group = new FastProbe.Group()) {
            return QuickStrategy.sustainedBytes(19991, "media.discordapp.net", "/stickers/1216467563744198836.gif", group, 65536, 5000);
            } catch (Exception e) {
            return -1;
            }
        }
    // 96158: IP-pinned media download through the final chain
    // (SOCKS ATYP=1 to the given IP, SNI media.discordapp.net):
    // the old selection paired method x IP, and hostname probes
    // may be landing on a cut anycast IP while others pass.
    private int mediaIpBytes(InetAddress ip, String host, String path) {
        if (stopping || ip == null) return -1;
        int total = 0;
        java.net.Socket raw = null;
        javax.net.ssl.SSLSocket ssl = null;
        try {
            raw = new java.net.Socket();
            raw.connect(new java.net.InetSocketAddress("127.0.0.1", 19991), 4000);
            raw.setSoTimeout(4000);
            java.io.OutputStream rout = raw.getOutputStream();
            rout.write(new byte[] { 5, 1, 0 });
            rout.flush();
            java.io.InputStream rin = raw.getInputStream();
            if (!java.util.Arrays.equals(QuickStrategy.exact(rin, 2), new byte[] { 5, 0 })) return -1;
            byte[] addr = ip.getAddress();
            if (addr.length != 4) return -1;
            byte[] req = new byte[10];
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 1;
            System.arraycopy(addr, 0, req, 4, 4);
            req[8] = 0; req[9] = (byte) 443;
            rout.write(req);
            rout.flush();
            byte[] head = QuickStrategy.exact(rin, 4);
            if (head[1] != 0) return -1;
            int skip = head[3] == 1 ? 4 : head[3] == 4 ? 16 : head[3] == 3 ? (QuickStrategy.exact(rin, 1)[0] & 255) : -1;
            if (skip < 0) return -1;
            QuickStrategy.exact(rin, skip + 2);
            javax.net.ssl.SSLSocketFactory factory = (javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLContext.getDefault().getSocketFactory();
            ssl = (javax.net.ssl.SSLSocket) factory.createSocket(raw, host, 443, true);
            raw = null; // ownership transferred to ssl
            ssl.setSoTimeout(12000); // desync flights lag seconds (helloFlightOnce patience)
            ssl.startHandshake();
            ssl.setSoTimeout(4000);
            String http = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nRange: bytes=0-65535\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n";
            ssl.getOutputStream().write(http.getBytes("UTF-8"));
            ssl.getOutputStream().flush();
            byte[] buf = new byte[8192];
            try {
                int n;
                while (total < 65536 && (n = ssl.getInputStream().read(buf)) >= 0) total += n;
                } catch (Exception readFailure) {
                // stall/timeout: total so far is the measurement
                }
            return total > 0 ? total : -1;
            } catch (Exception e) {
            return total > 0 ? total : -1;
            } finally {
            try { if (ssl != null) ssl.close(); } catch (Exception ignored) { }
            try { if (raw != null) raw.close(); } catch (Exception ignored) { }
            }
        }
    private boolean tgRelayFinalOk() {
        // Two relay bases per variant (96086): a single dead base
        // must not condemn a working desync shape.
        String[] bases = { "pclead.co.uk", "cakeisalie.co.uk" };
        for (String base : bases) {
            if (stopping) return false;
            try(FastProbe.Group group = new FastProbe.Group()) {
                // Full handshake alone passed while the bridge
                // died at the upgrade (96097 journal): require the
                // same 101 at the bridge path /apiws.
                if (QuickStrategy.checkTlsHandshake(19991, "kws2." + base, group, 6000)
                        && QuickStrategy.checkWsUpgrade(19991, "kws2." + base, "/apiws", group, 6000)) return true;
                } catch (Exception e) {
                // try the next base
                }
            }
        return false;
        }
    // Carrier-truth baseline (96115): the same googlevideo fragment
    // fetch and a QUIC reachability packet over protected sockets
    // that bypass the TUN (carrier path), plus the QUIC packet via
    // the tunnel. Every journal since 96096 shows the TLS server
    // flight truncated at ~1.5 KB through the chain under every
    // desync shape, and QUIC (un-decoyed in 96114) never appeared in
    // the Xray access log - but whether the carrier itself truncates
    // the flight / drops QUIC Initials was never measured, because
    // all probes ran through our own chain. These three lines
    // decide carrier vs chain before the next fix attempt.
    private void directBaselineAudit() {
        if (stopping) return;
        try {
            audit("Прямая проверка (без туннеля, сеть оператора): googlevideo фрагмент: " + directFragmentReport());
            } catch (Exception e) {
            audit("Прямая проверка (без туннеля): googlevideo не проверено (" + e.getClass().getSimpleName() + ")");
            }
        audit("QUIC напрямую (без туннеля): " + quicProbeReport(true));
        audit("QUIC через цепочку туннеля: " + quicProbeReport(false));
        // 96162: QUIC-valid startup probes removed (never answered in 96151-96161 incl. www control; ~24s saved). quicValidProbeReport kept unused.
        audit("googlevideo TLS напрямую: " + helloFlightReport(flightHost(), true));
        audit("googlevideo TLS через цепочку: " + helloFlightReport(flightHost(), false));
        audit("googlevideo фрагмент по цепочке (стадии): " + chainFragmentStagesReport());
        }
    private static long baselineMs(long started) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        }
    private static final class DirectResult {
        int code = -1;
        long bytes = 0;
        String body = "";
        String stage = "";
        boolean timedOut = false;
        String error = null;
        }
    private DirectResult directHttpsGet(InetAddress ip, String host, String path, String ua, String range, int cap, boolean keepBody, int connectTimeoutMs) {
        DirectResult result = new DirectResult();
        Socket raw = new Socket();
        javax.net.ssl.SSLSocket ssl = null;
        result.stage = "подключение";
        try {
            raw.bind(new InetSocketAddress("0.0.0.0", 0));
            if (!protect(raw)) {
                result.error = "protect отклонён";
                return result;
                }
            raw.connect(new InetSocketAddress(ip, 443), connectTimeoutMs);
            result.stage = "TLS handshake";
            ssl = (javax.net.ssl.SSLSocket) ((javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault()).createSocket(raw, host, 443, false);
            ssl.setSoTimeout(6000);
            ssl.startHandshake();
            result.stage = "заголовки страницы";
            OutputStream out = ssl.getOutputStream();
            String req = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + ua + "\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
                + (range != null ? "Range: " + range + "\r\n" : "") + "\r\n";
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = ssl.getInputStream();
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int state = 0;
            boolean complete = false;
            long headDeadline = System.nanoTime() + 8000000000L;
            try {
                while (head.size() < 65536) {
                    if (System.nanoTime() > headDeadline) {
                        result.timedOut = true;
                        break;
                        }
                    int c = in.read();
                    if (c < 0) break;
                    head.write(c);
                    if (state == 0) state = c == '\r' ? 1 : 0;
                    else if (state == 1) state = c == '\n' ? 2 : (c == '\r' ? 1 : 0);
                    else if (state == 2) state = c == '\r' ? 3 : 0;
                    else if (c == '\n') {
                        complete = true;
                        break;
                        } else state = c == '\r' ? 1 : 0;
                    }
                } catch (SocketTimeoutException e) {
                result.timedOut = true;
                }
            String headStr = head.toString("ISO-8859-1");
            int sp1 = headStr.indexOf(' ');
            int sp2 = sp1 >= 0 ? headStr.indexOf(' ', sp1 + 1) : -1;
            if (sp1 >= 0 && sp2 > sp1) {
                try { result.code = Integer.parseInt(headStr.substring(sp1 + 1, sp2).trim()); } catch (Exception ignored) { }
                }
            if (!complete) return result;
            result.stage = range != null ? "тело фрагмента" : "тело страницы";
            ByteArrayOutputStream bodyBuf = keepBody ? new ByteArrayOutputStream() : null;
            byte[] buf = new byte[65536];
            long total = 0;
            try {
                while (total < cap) {
                    int n = in.read(buf, 0, (int) Math.min(buf.length, cap - total));
                    if (n < 0) break;
                    if (n == 0) continue;
                    total += n;
                    if (bodyBuf != null) bodyBuf.write(buf, 0, n);
                    }
                } catch (SocketTimeoutException e) {
                result.timedOut = true;
                }
            result.bytes = total;
            if (bodyBuf != null) result.body = new String(bodyBuf.toByteArray(), StandardCharsets.UTF_8);
            return result;
            } catch (SocketTimeoutException e) {
            result.timedOut = true;
            return result;
            } catch (Exception e) {
            String msg = e.getMessage();
            result.error = e.getClass().getSimpleName() + (msg != null && !msg.isEmpty() ? " (" + (msg.length() > 60 ? msg.substring(0, 60) : msg) + ")" : "");
            return result;
            } finally {
            if (ssl != null) {
                try { ssl.close(); } catch (Exception ignored) { }
                }
            try { raw.close(); } catch (Exception ignored) { }
            }
        }
    private static String directAttemptDesc(DirectResult r) {
        if (r.error != null) return r.stage + ": " + r.error;
        if (r.timedOut) return r.stage + ": тайм-аут" + (r.bytes > 0 ? ", получено " + r.bytes + " байт" : "");
        if (r.code < 0) return r.stage + ": нет ответа";
        return "код " + r.code + ", " + r.bytes + " байт";
        }
    private static InetAddress[] ipv4All(String host) {
        try {
            java.util.ArrayList < InetAddress > v4 = new java.util.ArrayList < > ();
            for (InetAddress a : InetAddress.getAllByName(host)) {
                if (a instanceof java.net.Inet4Address && !v4.contains(a)) v4.add(a);
                }
            return v4.toArray(new InetAddress[0]);
            } catch (Exception e) {
            return new InetAddress[0];
            }
        }
    private String directFragmentReport() {
        long started = System.nanoTime();
        String ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";
        StringBuilder sb = new StringBuilder();
        InetAddress[] pageIps = ipv4All("www.youtube.com");
        sb.append("youtube.com IPv4x").append(pageIps.length).append(": ");
        java.util.ArrayList < String > descs = new java.util.ArrayList < > ();
        String url = null;
        int tries = 0;
        for (InetAddress ip : pageIps) {
            if (tries >= 4 || System.nanoTime() - started > 15000000000L) break;
            tries++;
            DirectResult r = directHttpsGet(ip, "www.youtube.com", "/watch?v=dQw4w9WgXcQ", ua, null, 8 * 1024 * 1024, true, 2500);
            descs.add("IP" + tries + " " + directAttemptDesc(r));
            String found = VideoFragmentProbe.extractVideoUrl(r.body);
            if (r.code == 200 && found != null) {
                url = found;
                break;
                }
            }
        if (descs.isEmpty()) sb.append("нет IPv4 адресов"); else sb.append(String.join("; ", descs));
        if (url == null) {
            sb.append(" — страница не получена за ").append(baselineMs(started)).append(" мс");
            return sb.toString();
            }
        int schemeEnd = url.indexOf("://");
        int pathStart = schemeEnd >= 0 ? url.indexOf('/', schemeEnd + 3) : -1;
        if (pathStart < 0) {
            sb.append("; битая ссылка за ").append(baselineMs(started)).append(" мс");
            return sb.toString();
            }
        String fhost = url.substring(schemeEnd + 3, pathStart);
        String fpath = url.substring(pathStart);
        java.util.ArrayList < String > fdescs = new java.util.ArrayList < > ();
        InetAddress[] fragIps = ipv4All(fhost);
        int ftries = 0;
        for (InetAddress ip : fragIps) {
            if (ftries >= 2) break;
            ftries++;
            DirectResult r = directHttpsGet(ip, fhost, fpath, ua, "bytes=0-" + (2 * 1024 * 1024 - 1), 2 * 1024 * 1024, false, 4000);
            fdescs.add("IP" + ftries + " " + directAttemptDesc(r));
            }
        if (fdescs.isEmpty()) fdescs.add("нет IPv4");
        sb.append("; фрагмент: ").append(String.join("; ", fdescs));
        sb.append(" за ").append(baselineMs(started)).append(" мс");
        return sb.toString();
        }
    // Raw ClientHello + ServerHello flight measurement (96120/96121):
    // app flows to redirector.googlevideo.com stall at exactly
    // recv=1554 through the chain. Byte count alone cannot tell a
    // complete flight (server then waits for client CCS/Finished)
    // from a truncated one, so the buffered bytes are walked as
    // TLS records: complete records counted, ServerHelloDone
    // (handshake type 14 in a type-22 record) flagged. A flight
    // ending mid-record at ~1554 B is the carrier cut; a flight
    // ending with ServerHelloDone is complete and any later stall
    // is downstream (client flight or body). The probe hello caps
    // TLS at 1.2 so the done marker exists.
    private static final class HelloFlight {
        long bytes = 0;
        boolean done = false;
        int records = 0;
        String desc = "";
        }
    // Single flight attempt (96127): one IP, optionally segmented
    // send. desc keeps the old full format on the success path;
    // connect/SOCKS failures get short tags the orchestrator logs.
    private HelloFlight helloFlightOnce(String host, boolean direct, InetAddress ip, boolean segmented, long firstWaitMs, long segDelayMs, byte[] hello, boolean realHello) {
        HelloFlight hf = new HelloFlight();
        long started = System.nanoTime();
        Socket sock = new Socket();
        try {
            int helloLen = hello.length;
            OutputStream out;
            InputStream in;
            if (direct) {
                if (ip == null) { hf.desc = "нет IPv4 адреса"; return hf; }
                try {
                    sock.bind(new InetSocketAddress(ip instanceof java.net.Inet6Address ? "::" : "0.0.0.0", 0));
                    if (!protect(sock)) { hf.desc = "protect отклонён"; return hf; }
                    sock.connect(new InetSocketAddress(ip, 443), 3000);
                    } catch (Exception e) {
                    hf.desc = "коннект " + e.getClass().getSimpleName();
                    return hf;
                    }
                out = sock.getOutputStream();
                in = sock.getInputStream();
                } else {
                // Via Xray SOCKS 19991 (96124): the app path
                // (TUN->hev->Xray->ByeDPI), not ByeDPI directly.
                // ATYP=1 with an explicit IP (96127) so the
                // per-IP diagnosis is not at the mercy of Xray's
                // resolver order; byedpi still keys on the SNI
                // inside the ClientHello.
                sock.connect(new InetSocketAddress("127.0.0.1", 19991), 2000);
                sock.setSoTimeout(4000);
                out = sock.getOutputStream();
                in = sock.getInputStream();
                out.write(new byte[] { 5, 1, 0 });
                out.flush();
                if (!java.util.Arrays.equals(QuickStrategy.exact(in, 2), new byte[] { 5, 0 })) { hf.desc = "SOCKS приветствие не принято"; return hf; }
                ByteArrayOutputStream req = new ByteArrayOutputStream();
                if (ip != null) {
                    req.write(new byte[] { 5, 1, 0, 1 });
                    req.write(ip.getAddress());
                    } else {
                    byte[] hb = host.getBytes(StandardCharsets.US_ASCII);
                    req.write(new byte[] { 5, 1, 0, 3, (byte) hb.length });
                    req.write(hb);
                    }
                req.write(new byte[] { 1, (byte) 187 });
                out.write(req.toByteArray());
                out.flush();
                byte[] resp = QuickStrategy.exact(in, 4);
                if (resp[1] != 0) { hf.desc = "SOCKS подключение отклонено (код " + resp[1] + ")"; return hf; }
                int len = resp[3] == 1 ? 4 : resp[3] == 4 ? 16 : resp[3] == 3 ? (QuickStrategy.exact(in, 1)[0] & 255) : -1;
                if (len < 0) { hf.desc = "SOCKS ответ не распознан"; return hf; }
                QuickStrategy.exact(in, len + 2);
                }
            sock.setSoTimeout(700);
            if (segmented && helloLen > 100) {
                // Split after record+handshake headers and the
                // 32-byte random: the SNI extension sits well
                // past byte 43, so a first-segment SNI reader
                // misses it (manual analogue of byedpi --split).
                int cut = 43;
                out.write(hello, 0, cut);
                out.flush();
                try { Thread.sleep(segDelayMs); } catch (InterruptedException ignored) { }
                out.write(hello, cut, helloLen - cut);
                out.flush();
                } else {
                out.write(hello);
                out.flush();
                }
            // Patient first byte (96122): the 96121 probe broke on
            // the first 1.5s read timeout and reported 0 bytes for
            // every shape while app flows through the same chain
            // received 1554 (BYEDPI-DEBUG) - desync shapes delay
            // the flight by seconds. Wait up to firstWaitMs for
            // the first byte; after bytes start, a 3.5s silence
            // = stall.
            long sendAt = System.nanoTime();
            long firstByteDeadline = sendAt + firstWaitMs * 1000000L;
            long overallDeadline = sendAt + (firstWaitMs + 9000L) * 1000000L;
            long lastByteAt = sendAt;
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            try {
                while (System.nanoTime() < overallDeadline && buf.size() < 65536) {
                    if (buf.size() == 0 && System.nanoTime() > firstByteDeadline) break;
                    if (buf.size() > 0 && System.nanoTime() - lastByteAt > 3500000000L) break;
                    int n;
                    try {
                        n = in.read(chunk);
                        } catch (SocketTimeoutException e) {
                        continue;
                        }
                    if (n < 0) break;
                    if (n == 0) continue;
                    buf.write(chunk, 0, n);
                    lastByteAt = System.nanoTime();
                    }
                } catch (Exception ignored) {
                }
            byte[] data = buf.toByteArray();
            hf.bytes = data.length;
            int off = 0;
            while (off + 5 <= data.length) {
                int type = data[off] & 0xFF;
                int len2 = ((data[off + 3] & 0xFF) << 8) | (data[off + 4] & 0xFF);
                if (off + 5 + len2 > data.length) break;
                hf.records++;
                if (type == 22 && len2 >= 4 && data[off + 5] == 14) hf.done = true;
                off += 5 + len2;
                }
            hf.desc = hf.bytes + " байт, полных записей " + hf.records + ", ServerHelloDone " + (hf.done ? "есть" : "нет") + ", hello: " + (realHello ? "Java " : "синт.") + helloLen + " байт за " + baselineMs(started) + " мс";
            return hf;
            } catch (Exception e) {
            hf.desc = "ошибка " + e.getClass().getSimpleName() + " за " + baselineMs(started) + " мс";
            return hf;
            } finally {
            try { sock.close(); } catch (Exception ignored) { }
            }
        }
    // Flight diagnosis (96128): 96135 ruled out host (rr*),
    // hello size (1504B), resolver IP choice (single A record
    // this run) and segmented send - every Java-hello attempt
    // stayed at 0 bytes while app (Cronet/BoringSSL hello)
    // flows through the same chain receive 1554-1567. Last
    // untested variable: hello content fingerprint. Attempts:
    // captured Java hello segmented (control), BoringSSL-
    // mimicking synthetic segmented, BoringSSL whole, then
    // BoringSSL segmented on the next A record if any. Capture
    // SNI correctness journaled as a boolean.
    private HelloFlight helloFlight(String host, boolean direct) {
        long started = System.nanoTime();
        InetAddress[] ips = ipv4All(host);
        HelloFlight best = new HelloFlight();
        if (ips.length == 0) { best.desc = "нет IPv4 адреса"; return best; }
        byte[] javaHello;
        byte[] plainHello;
        boolean realHello;
        try {
            byte[] captured = AdaptiveProbe.captureClientHello(host, false);
            realHello = captured != null;
            if (captured == null) { javaHello = AdaptiveProbe.largeClientHello(host, 1200, true); plainHello = javaHello; }
            else { plainHello = captured; javaHello = AdaptiveProbe.padClientHello(captured, 1500); }
            } catch (Exception e) {
            best.desc = "ошибка " + e.getClass().getSimpleName() + " за " + baselineMs(started) + " мс";
            return best;
            }
        byte[] boringHello;
        try {
            boringHello = AdaptiveProbe.padClientHello(AdaptiveProbe.boringsslClientHello(host), 1500);
            } catch (Exception e) {
            boringHello = null;
            }
        if (boringHello == null) boringHello = javaHello;
        byte[] foreignHello;
        try {
            byte[] capF = AdaptiveProbe.captureClientHello("youtubei.googleapis.com", false);
            foreignHello = capF != null ? AdaptiveProbe.padClientHello(capF, 1500) : AdaptiveProbe.padClientHello(AdaptiveProbe.boringsslClientHello("youtubei.googleapis.com"), 1500);
            } catch (Exception e) {
            foreignHello = boringHello;
            }
        InetAddress foreignIp = null;
        try { InetAddress[] fy = ipv4All("youtubei.googleapis.com"); if (fy.length > 0) foreignIp = fy[0]; } catch (Exception e) { }
        java.net.Inet6Address gv6 = null;
        try { for (InetAddress a : InetAddress.getAllByName(host)) if (a instanceof java.net.Inet6Address) { gv6 = (java.net.Inet6Address) a; break; } } catch (Exception e) { }
        boolean sniOk = AdaptiveProbe.helloSniMatches(javaHello, host);
        int[] planIp;
        int[] planKind;
        boolean[] planSeg;
        long[] planWait;
        long[] planSegDelay;
        if (direct) {
            planIp = new int[] { 0, -2, -2, -3, 0, 0, 1 };
            planKind = new int[] { 3, 3, 4, 5, 7, 0, 1 };
            planSeg = new boolean[] { false, false, false, false, true, true, true };
            planWait = new long[] { 2500, 2500, 2500, 2500, 4000, 3000, 2500 };
            planSegDelay = new long[] { 60, 60, 60, 60, 1500, 60, 60 };
            } else {
            // Chain adds the UNPADDED captured hello (96130):
            // every raw flight since 96126 sent a padded hello;
            // padding may break byedpi's fake-hello build. The
            // BoringSSL-whole attempt (0 bytes in 96138) is
            // dropped to pay for it.
            // Third attempt dials by HOSTNAME (ipIdx -1):
            // Xray's own resolver (DoH) may return different
            // IPs than the carrier DNS behind ipv4All - the
            // app always connects by name through Xray.
            planIp = new int[] { 0, -2, -2, 0, 0, -1, 0 };
            planKind = new int[] { 3, 3, 4, 2, 0, 2, 1 };
            planSeg = new boolean[] { false, false, false, false, true, true, false };
            planWait = new long[] { 3500, 3500, 3500, 3500, 3500, 3500, 3500 };
            planSegDelay = new long[] { 60, 60, 60, 60, 60, 60, 60 };
            }
        StringBuilder log = new StringBuilder();
        boolean haveBest = false;
        long foreignBytes = -1; // 96146 discriminator, excluded from best
        for (int a = 0; a < planIp.length; a++) {
            int ipIdx = planIp[a];
            if (ipIdx >= ips.length) continue;
            if (ipIdx == -2 && foreignIp == null) continue;
            if (ipIdx == -3 && gv6 == null) { if (log.length() > 0) log.append("; "); log.append("IPv6: нет адреса"); continue; }
            byte[] attemptHello = planKind[a] == 0 ? javaHello : planKind[a] == 2 ? plainHello : planKind[a] == 3 ? foreignHello : planKind[a] == 4 || planKind[a] == 5 || planKind[a] == 7 ? plainHello : boringHello;
            InetAddress ipArg = ipIdx == -3 ? gv6 : ipIdx == -2 ? foreignIp : ipIdx < 0 ? null : ips[ipIdx];
            HelloFlight r = helloFlightOnce(host, direct, ipArg, planSeg[a], planWait[a], planSegDelay[a], attemptHello, realHello);
            if (log.length() > 0) log.append("; ");
            log.append(ipIdx == -3 ? "IP6" : ipIdx == -2 ? "YT-IP" : ipIdx < 0 ? "хост" : "IP" + (ipIdx + 1)).append(planKind[a] == 0 ? " Java" : planKind[a] == 2 ? " Java-plain" : planKind[a] == 3 ? " Foreign" : planKind[a] == 7 ? " Delay" : planKind[a] == 4 || planKind[a] == 5 ? " RealSNI" : " Boring").append(planSeg[a] ? " сегмент" : " целиком").append(": ");
            if (r.desc != null && r.desc.contains("полных записей")) log.append(r.bytes).append(" байт");
            else log.append(r.desc);
            if (planKind[a] == 3 && ipIdx == 0) foreignBytes = r.bytes; else if (planKind[a] != 3 && planKind[a] != 4 && planKind[a] != 5 && planKind[a] != 7 && (!haveBest || r.bytes > best.bytes || (r.bytes == best.bytes && r.done && !best.done))) {
                best = r;
                haveBest = true;
                }
            if (planKind[a] != 3 && planKind[a] != 4 && planKind[a] != 5 && planKind[a] != 7 && r.bytes >= 1400) break;
            }
        if (!haveBest) { best.desc = "нет IPv4 адреса"; return best; }
        best.desc = log + (foreignBytes >= 0 ? " | чужой-SNI: " + foreignBytes + " Б" : "") + " | лучший: " + best.bytes + " байт, полных записей " + best.records + ", ServerHelloDone " + (best.done ? "есть" : "нет") + ", hello: Java " + javaHello.length + "/plain " + plainHello.length + "/Boring " + boringHello.length + " байт, SNI " + (sniOk ? "ok" : "НЕ ok") + " за " + baselineMs(started) + " мс";
        return best;
        }

    // rr* host from the playback URL issued this run when
    // available, else the redirector (96126).
    private String flightHost() {
        String host = VideoFragmentProbe.lastFragmentHost();
        return host != null ? host : "redirector.googlevideo.com";
        }
    private String helloFlightReport(String host, boolean direct) {
        return helloFlight(host, direct).desc;
        }
    // Staged fragment fetch through the chain (96130): raw
    // flight probes get 0 bytes with every hello variant
    // while app flows receive 1554-1567, and the
    // HttpURLConnection fragment probe cannot say whether its
    // TLS handshake completes (getResponseCode timeout covers
    // handshake+headers). Manual SOCKS+SSLSocket+GET with
    // per-stage outcomes localizes the cut. Journal: stages,
    // codes and byte counts only - URL/headers stay local.
    private String chainFragmentStagesReport() {
        long started = System.nanoTime();
        String[] cached = VideoFragmentProbe.cachedFragmentRequest();
        if (cached == null) return "нет закэшированной ссылки на фрагмент";
        String host;
        String path;
        try {
            java.net.URL u = new java.net.URL(cached[0]);
            host = u.getHost();
            path = u.getPath() + (u.getQuery() != null ? "?" + u.getQuery() : "");
            if (path.isEmpty()) path = "/";
            } catch (Exception e) {
            return "ссылка не разобрана за " + baselineMs(started) + " мс";
            }
        Socket sock = new Socket();
        javax.net.ssl.SSLSocket ssl = null;
        try {
            sock.connect(new InetSocketAddress("127.0.0.1", 19991), 2000);
            sock.setSoTimeout(4000);
            OutputStream out = sock.getOutputStream();
            InputStream in = sock.getInputStream();
            out.write(new byte[] { 5, 1, 0 });
            out.flush();
            if (!java.util.Arrays.equals(QuickStrategy.exact(in, 2), new byte[] { 5, 0 })) return "SOCKS приветствие не принято";
            byte[] hb = host.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            ByteArrayOutputStream req = new ByteArrayOutputStream();
            req.write(new byte[] { 5, 1, 0, 3, (byte) hb.length });
            req.write(hb);
            req.write(new byte[] { 1, (byte) 187 });
            out.write(req.toByteArray());
            out.flush();
            byte[] resp = QuickStrategy.exact(in, 4);
            if (resp[1] != 0) return "SOCKS подключение отклонено (код " + resp[1] + ")";
            int len = resp[3] == 1 ? 4 : resp[3] == 4 ? 16 : resp[3] == 3 ? (QuickStrategy.exact(in, 1)[0] & 255) : -1;
            if (len < 0) return "SOCKS ответ не распознан";
            QuickStrategy.exact(in, len + 2);
            long hsAt = System.nanoTime();
            ssl = (javax.net.ssl.SSLSocket) ((javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault()).createSocket(sock, host, 443, false);
            ssl.setSoTimeout(8000);
            try {
                ssl.startHandshake();
                } catch (Exception e) {
                return "SOCKS ok; TLS handshake не завершён: " + e.getClass().getSimpleName() + " за " + baselineMs(hsAt) + " мс";
                }
            long hsMs = baselineMs(hsAt);
            StringBuilder rq = new StringBuilder();
            rq.append("GET ").append(path).append(" HTTP/1.1\r\n");
            rq.append("Host: ").append(host).append("\r\n");
            if (cached[2] != null) rq.append("User-Agent: ").append(cached[2]).append("\r\n");
            if (cached[3] != null) rq.append("Referer: ").append(cached[3]).append("\r\n");
            if (cached[1] != null) rq.append("Cookie: ").append(cached[1]).append("\r\n");
            rq.append("Range: bytes=0-2097151\r\n");
            rq.append("Accept: */*\r\n");
            rq.append("Connection: close\r\n\r\n");
            OutputStream sout = ssl.getOutputStream();
            sout.write(rq.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            sout.flush();
            InputStream sin = ssl.getInputStream();
            ssl.setSoTimeout(700);
            ByteArrayOutputStream hdr = new ByteArrayOutputStream();
            long hdrDeadline = System.nanoTime() + 8000000000L;
            boolean hdrDone = false;
            byte[] chunk = new byte[8192];
            while (System.nanoTime() < hdrDeadline && hdr.size() < 65536 && !hdrDone) {
                int n;
                try {
                    n = sin.read(chunk);
                    } catch (SocketTimeoutException e) {
                    continue;
                    }
                if (n <= 0) break;
                hdr.write(chunk, 0, n);
                byte[] hbNow = hdr.toByteArray();
                for (int i = 0; i + 3 < hbNow.length; i++) {
                    if (hbNow[i] == 13 && hbNow[i + 1] == 10 && hbNow[i + 2] == 13 && hbNow[i + 3] == 10) { hdrDone = true; break; }
                    }
                }
            if (!hdrDone) return "SOCKS ok; TLS ok за " + hsMs + " мс; заголовки не получены (" + hdr.size() + " байт) за " + baselineMs(started) + " мс";
            String hdrText = new String(hdr.toByteArray(), java.nio.charset.StandardCharsets.US_ASCII);
            int code = -1;
            int hdrEnd = hdrText.indexOf("\r\n\r\n") + 4;
            try {
                String first = hdrText.substring(0, hdrText.indexOf("\r\n"));
                String[] parts = first.split(" ");
                if (parts.length >= 2) code = Integer.parseInt(parts[1]);
                } catch (Exception ignored) { }
            long body = Math.max(0, hdr.size() - hdrEnd);
            long bodyDeadline = System.nanoTime() + 12000000000L;
            long lastAt = System.nanoTime();
            while (body < 2097152 && System.nanoTime() < bodyDeadline) {
                if (body > 0 && System.nanoTime() - lastAt > 3500000000L) break;
                int n;
                try {
                    n = sin.read(chunk);
                    } catch (SocketTimeoutException e) {
                    continue;
                    }
                if (n < 0) break;
                if (n == 0) continue;
                body += n;
                lastAt = System.nanoTime();
                }
            return "SOCKS ok; TLS ok за " + hsMs + " мс; заголовки HTTP " + code + "; тело " + body + " байт за " + baselineMs(started) + " мс";
            } catch (Exception e) {
            return "ошибка " + e.getClass().getSimpleName() + " за " + baselineMs(started) + " мс";
            } finally {
            try { if (ssl != null) ssl.close(); } catch (Exception ignored) { }
            try { sock.close(); } catch (Exception ignored) { }
            }
        }

    private String quicProbeReport(boolean direct) {
        long started = System.nanoTime();
        DatagramSocket socket = null;
        try {
            InetAddress ip = InetAddress.getByName("www.youtube.com");
            socket = new DatagramSocket();
            if (direct && !protect(socket)) return "protect отклонён";
            socket.setSoTimeout(4000);
            // Structurally complete 1200-byte Initial with an
            // unsupported version (2): a compliant server answers
            // Version Negotiation. The 96116 32-byte malformed
            // packet was silently dropped - its timeouts proved
            // nothing. A response now proves UDP/443 reachability
            // end to end; a timeout localizes the drop.
            byte[] pkt = new byte[1200];
            pkt[0] = (byte) 0xC0;
            pkt[1] = 0; pkt[2] = 0; pkt[3] = 0; pkt[4] = 2;
            pkt[5] = 8;
            for (int i = 0; i < 8; i++) pkt[6 + i] = (byte) (0xA0 + i);
            pkt[14] = 0; // SCID length
            pkt[15] = 0; // token length varint
            int lengthValue = pkt.length - 18 + 2;
            pkt[16] = (byte) (0x40 | ((lengthValue >> 8) & 0x3F));
            pkt[17] = (byte) (lengthValue & 0xFF);
            // Packet number (2 bytes) and payload stay zero.
            socket.send(new DatagramPacket(pkt, pkt.length, ip, 443));
            byte[] resp = new byte[2048];
            DatagramPacket rp = new DatagramPacket(resp, resp.length);
            socket.receive(rp);
            return "ответ " + rp.getLength() + " байт за " + baselineMs(started) + " мс";
            } catch (SocketTimeoutException e) {
            return "тайм-аут за " + baselineMs(started) + " мс";
            } catch (Exception e) {
            return "ошибка " + e.getClass().getSimpleName() + " за " + baselineMs(started) + " мс";
            } finally {
            if (socket != null) {
                try { socket.close(); } catch (Exception ignored) { }
                }
            }
        }
    // Valid QUIC v1 Initial probe (96151): the 27-byte replies so
    // far come from quicProbeReport's deliberately unsupported
    // version-2 packet to www.youtube.com and prove nothing about
    // googlevideo. This sends a cryptographically valid Initial
    // (AdaptiveProbe.quicClientInitial) direct (protected) and via
    // the chain (SOCKS UDP associate through Xray to the byedpi
    // QUIC group), then classifies the reply by version field:
    // v1 = the server decrypted our Initial (any payload, even
    // an alert), VN = version negotiation, plus byte count.
    private String quicValidProbeReport(boolean direct, String host) {
        long started = System.nanoTime();
        try {
            InetAddress ip = null;
            InetAddress[] ips = ipv4All(host);
            if (ips.length > 0) ip = ips[0];
            if (ip == null) return "нет IPv4 адреса за " + baselineMs(started) + " мс";
            byte[] hello = AdaptiveProbe.boringsslClientHello(host);
            if (hello == null || hello.length < 10) return "hello не построен за " + baselineMs(started) + " мс";
            byte[] hs = java.util.Arrays.copyOfRange(hello, 5, hello.length);
            byte[] pkt = AdaptiveProbe.quicClientInitial(hs);
            byte[] resp;
            if (direct) {
                DatagramSocket socket = new DatagramSocket();
                try {
                    if (!protect(socket)) return "protect отклонён";
                    socket.setSoTimeout(4000);
                    socket.send(new DatagramPacket(pkt, pkt.length, ip, 443));
                    byte[] buf = new byte[4096];
                    DatagramPacket rp = new DatagramPacket(buf, buf.length);
                    socket.receive(rp);
                    resp = java.util.Arrays.copyOfRange(buf, 0, rp.getLength());
                    } finally {
                    try { socket.close(); } catch (Exception ignored) { }
                    }
                } else {
                resp = quicViaChain(ip, pkt);
                }
            String cls = "прочее";
            if (resp.length >= 5 && (resp[0] & 0x80) != 0) {
                long v = ((resp[1] & 255L) << 24) | ((resp[2] & 255L) << 16) | ((resp[3] & 255L) << 8) | (resp[4] & 255L);
                cls = v == 1 ? "Initial v1" : v == 0 ? "VN" : "версия " + v;
                } else if (resp.length > 0 && (resp[0] & 0x80) == 0) {
                cls = "short hdr";
                }
            return "ответ " + resp.length + " Б, " + cls + " за " + baselineMs(started) + " мс";
            } catch (SocketTimeoutException e) {
            return "тайм-аут за " + baselineMs(started) + " мс";
            } catch (Exception e) {
            return "ошибка " + e.getClass().getSimpleName() + " за " + baselineMs(started) + " мс";
            }
        }
    private byte[] quicViaChain(InetAddress ip, byte[] pkt) throws Exception {
        Socket tcp = new Socket();
        DatagramSocket udp = null;
        try {
            tcp.connect(new InetSocketAddress("127.0.0.1", 19991), 2000);
            tcp.setSoTimeout(3000);
            java.io.OutputStream out = tcp.getOutputStream();
            java.io.InputStream in = tcp.getInputStream();
            out.write(new byte[] { 5, 1, 0 });
            out.flush();
            if (!java.util.Arrays.equals(QuickStrategy.exact(in, 2), new byte[] { 5, 0 })) throw new java.io.IOException("SOCKS greeting");
            out.write(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 });
            out.flush();
            byte[] head = QuickStrategy.exact(in, 4);
            if (head[1] != 0) throw new java.io.IOException("UDP associate " + head[1]);
            InetAddress relayIp;
            int relayPort;
            if (head[3] == 1) {
                byte[] a = QuickStrategy.exact(in, 6);
                relayIp = InetAddress.getByAddress(java.util.Arrays.copyOf(a, 4));
                relayPort = ((a[4] & 255) << 8) | (a[5] & 255);
                } else if (head[3] == 3) {
                int l = QuickStrategy.exact(in, 1)[0] & 255;
                byte[] a = QuickStrategy.exact(in, l + 2);
                relayIp = InetAddress.getByName(new String(a, 0, l, StandardCharsets.US_ASCII));
                relayPort = ((a[l] & 255) << 8) | (a[l + 1] & 255);
                } else if (head[3] == 4) {
                byte[] a = QuickStrategy.exact(in, 18);
                relayIp = InetAddress.getByAddress(java.util.Arrays.copyOf(a, 16));
                relayPort = ((a[16] & 255) << 8) | (a[17] & 255);
                } else throw new java.io.IOException("associate atyp");
            if (relayIp.isAnyLocalAddress()) relayIp = InetAddress.getByName("127.0.0.1");
            udp = new DatagramSocket();
            udp.setSoTimeout(4000);
            java.io.ByteArrayOutputStream enc = new java.io.ByteArrayOutputStream();
            enc.write(new byte[] { 5, 0, 0, 1 });
            enc.write(ip.getAddress());
            enc.write((443 >> 8) & 255);
            enc.write(443 & 255);
            enc.write(pkt);
            udp.send(new DatagramPacket(enc.toByteArray(), enc.size(), relayIp, relayPort));
            byte[] buf = new byte[4096];
            DatagramPacket rp = new DatagramPacket(buf, buf.length);
            udp.receive(rp);
            int off = rp.getOffset();
            int len = rp.getLength();
            if (len < 10 || (buf[off + 3] != 1 && buf[off + 3] != 3 && buf[off + 3] != 4)) throw new java.io.IOException("short udp reply");
            int skip = 4 + (buf[off + 3] == 1 ? 4 : buf[off + 3] == 4 ? 16 : 0) + 2;
            if (buf[off + 3] == 3) skip = 4 + (buf[off + 4] & 255) + 2;
            return java.util.Arrays.copyOfRange(buf, off + skip, off + len);
            } finally {
            try { tcp.close(); } catch (Exception ignored) { }
            if (udp != null) try { udp.close(); } catch (Exception ignored) { }
            }
        }
    private static int nextGatewayVariant(int current) {
        // Hostfake first (96096): the zapret-proven Discord shape;
        // the old 0-first order burned the walk on the cascade.
        int[] order = { 2, 4, 1, 0, 3 };
        for (int i = 0; i < order.length; i++) if (order[ i] == current) return i + 1 < order.length ? order[ i + 1] : - 1;
        return 0;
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
        if (++engineRestarts > 6) {
            audit("мониторинг: движок DPI не удаётся перезапустить после нескольких попыток; останавливаю туннель");
            return false;
            }
        try {
            audit("мониторинг: движок DPI остановился, перезапускаю на месте (попытка " + engineRestarts + ")");
            synchronized (lock) {
                checkStopped();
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
            audit("Discord: шлюз — disoob + rcvbuf 256:256 (окно не открывается, trickle), остальные — disoob+rcvbuf; Java-подбор Discord пропущен");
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
        java.util.ArrayList < Integer > gwOrder = new java.util.ArrayList < > ();
        gwOrder.add(ServicePlanner.gatewayVariant);
        for (int v : new int[] { 4, 3, 2, 1, 0 }) if (v != ServicePlanner.gatewayVariant) gwOrder.add(v);
        for (int gwStep = 0; gwStep < gwOrder.size() && !stopping && !discordPinned; gwStep++) {
            if (gwStep > 0) {
                // Own walk budget (96113): the old OR with the global
                // verifyStart>65s cap expired before variants 3/2/1
                // ever ran (96112 journal: walk stopped after the
                // saved variant and variant 4 - the same starvation
                // class as the googlevideo A/B 150s cap). 90s bounds
                // ~5 dead variants at full timeouts.
                if (TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - gwWalkStart) > 75000) break;
                int next = gwOrder.get(gwStep);
                ServicePlanner.gatewayVariant = next;
                gwVariant[0] = next;
                audit("Discord Gateway: пробую вариант шлюза " + (next + 1) + " в финальной цепочке (101 + устойчивый WS, страница и медиа)");
                try {
                    ops.install(r.youtube, r.discord);
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                    } catch (Exception installFailure) {
                    checkStopped();
                    audit("Discord Gateway: установка варианта " + (next + 1) + " не удалась (" + installFailure.getMessage() + "); обход прерван, остаётся лучший измеренный");
                    break;
                    }
                checkStopped();
                }
            gwOk = gatewayFinalOk();
            gwWs = gwOk && wsSustainedOk();
            // Sustained page back in the score (96098): in the
            // 96096/96097 journals 101+sustainedWS passed for the
            // shipped variant while app flows died at ~2.5 KB -
            // the 40 KB transfer is the only signal that
            // discriminates. When a shape works it completes in
            // ~200 ms (64 KB page probe), so the 8s cap only burns
            // on dead variants.
            // 96157: page/media measured for every variant, not
            // only after a 101 - a variant dead for Gateway may
            // still be the right one for REST/media (decoupling).
            int gwSusBytes = discordSustainedBytes(5000);
            int gwMediaBytes = discordMediaBytes();
            boolean gwSus = gwSusBytes >= 40960;
            boolean gwMedia = gwMediaBytes >= 65536;
            int gwScore = (gwOk ? 1 : 0) + (gwWs ? 1 : 0) + (gwSus ? 1 : 0) + (gwMedia ? 1 : 0);
            audit("Discord Gateway: вариант " + (ServicePlanner.gatewayVariant + 1) + ": 101=" + gwOk + ", устойчивый WS=" + gwWs + ", страница40КБ=" + gwSus + ", медиа64КБ=" + gwMedia + " [страница " + gwSusBytes + "Б, медиа " + gwMediaBytes + "Б]");
            if (gwScore > gwBestScore) {
                gwBestScore = gwScore;
                gwBestVariant = ServicePlanner.gatewayVariant;
                gwBestOk = gwOk;
                gwBestWs = gwWs;
                gwBestSus = gwSus;
                gwBestMedia = gwMedia;
                gwBestSusBytes = gwSusBytes;
                gwBestMediaBytes = gwMediaBytes;
                }
            if (gwSusBytes > gwRestBestBytes) { gwRestBestBytes = gwSusBytes; gwRestBestVariant = ServicePlanner.gatewayVariant; }
            if (gwMediaBytes > gwMediaBestBytes) { gwMediaBestBytes = gwMediaBytes; gwMediaBestVariant = ServicePlanner.gatewayVariant; }
            if (gwScore == 4) break;
            // Startup cut (96121): saved variant plus at most
            // three trials (4/3/2 in preference order); variants
            // 1/0 stayed dead in every recent journal and the
            // full walk burned ~60s. The 75s budget still bounds.
            // 96158: light candidates moved to the media matrix
            // below instead of burning gateway-walk trials.
            if (gwStep >= 3) break;
            }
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
            if (!discordPinned && gwMediaBestBytes < 65536) {
                int mediaBeforeHostWalk = mediaVariant[0];
                for (int cand : new int[] { 8, 0 }) {
                    if (stopping) break;
                    mediaVariant[0] = cand;
                    try {
                        ops.install(r.youtube, r.discord);
                        checkStopped();
                        } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw e;
                        } catch (Exception installFailure) {
                        checkStopped();
                        continue;
                        }
                    int bytes = discordMediaBytes();
                    audit("Discord MEDIA walk: вариант " + (cand + 1) + ": " + bytes + "Б");
                    if (bytes > gwMediaBestBytes) { gwMediaBestBytes = bytes; gwMediaBestVariant = cand; }
                    if (bytes >= 65536) break;
                    }
                mediaVariant[0] = mediaBeforeHostWalk;
                try {
                    ops.install(r.youtube, r.discord);
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                    } catch (Exception installFailure) {
                    checkStopped();
                    audit("Discord MEDIA walk: переустановка не удалась (" + installFailure.getMessage() + ")");
                    }
                }
            // 96158: media matrix (variant x pinned IP) - the
            // hostname media probe stalls at ~1.6KB on every
            // variant while app media flows get no server reply
            // at all; the 0.65-era selection paired method with
            // a specific IP. Runs only when the walk found no
            // passing media variant.
            if (!discordPinned && gwMediaBestBytes < 65536) {
                int mediaBeforeMatrix = mediaVariant[0];
                int matrixBestBytes = -1;
                int matrixBestVariant = -1;
                StringBuilder mb = new StringBuilder();
                try {
                    // 96159: IPs from Xray DNS (the resolver the
                    // chain itself uses via PreviewAuto.dns), not
                    // the system resolver - 96158 matrix IPs may
                    // have been a different, dead set.
                    InetAddress[] mediaIps;
                    try {
                        java.util.List < InetAddress > viaXray = PreviewAuto.dns("media.discordapp.net");
                        mediaIps = viaXray.toArray(new InetAddress[0]);
                        if (mediaIps.length == 0) mediaIps = ipv4All("media.discordapp.net");
                        } catch (Exception dnsFailure) {
                        mediaIps = ipv4All("media.discordapp.net");
                        }
                    boolean matrixAlive = false;
                    try {
                        java.util.List < InetAddress > ctrlIps = PreviewAuto.dns("discord.com");
                        int ctrlBytes = ctrlIps.isEmpty() ? -1 : mediaIpBytes(ctrlIps.get(0), "discord.com", "/");
                        audit("Discord MEDIA matrix control discord.com IP1: " + ctrlBytes + "Б");
                        matrixAlive = ctrlBytes > 0;
                        } catch (Throwable ctrlFailure) {
                        audit("Discord MEDIA matrix control: ошибка (" + ctrlFailure.getClass().getSimpleName() + ")");
                        }
                    if (!matrixAlive) audit("Discord MEDIA matrix: пропущена — контроль по IP мёртв, IP-путь невалиден");
                    for (int cand : new int[] { 1, 8, 6, 3 }) { if (!matrixAlive) break;
                        if (stopping) break;
                        mediaVariant[0] = cand;
                        try {
                            ops.install(r.youtube, r.discord);
                            checkStopped();
                            } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            throw e;
                            } catch (Exception installFailure) {
                            checkStopped();
                            continue;
                            }
                        for (int ii = 0; ii < mediaIps.length && ii < 3; ii++) {
                            if (stopping) break;
                            int bytes = mediaIpBytes(mediaIps[ii], "media.discordapp.net", "/stickers/1216467563744198836.gif");
                            if (mb.length() > 0) mb.append("; ");
                            mb.append("v").append(cand + 1).append(" IP").append(ii + 1).append(": ").append(bytes).append("Б");
                            if (bytes > matrixBestBytes) { matrixBestBytes = bytes; matrixBestVariant = cand; }
                            if (bytes >= 65536) break;
                            }
                        if (matrixBestBytes >= 65536) break;
                        }
                    audit("Discord MEDIA matrix: " + mb + " | лучший " + matrixBestBytes + "Б вариант " + (matrixBestVariant >= 0 ? String.valueOf(matrixBestVariant + 1) : "нет"));
                    } catch (Throwable t) {
                    audit("Discord MEDIA matrix: ошибка (" + t.getClass().getSimpleName() + ")");
                    }
                mediaVariant[0] = mediaBeforeMatrix;
                if (matrixBestBytes >= 65536 && matrixBestVariant >= 0) {
                    gwMediaBestBytes = matrixBestBytes;
                    gwMediaBestVariant = matrixBestVariant;
                    }
                try {
                    ops.install(r.youtube, r.discord);
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                    } catch (Exception installFailure) {
                    checkStopped();
                    audit("Discord MEDIA matrix: переустановка после матрицы не удалась (" + installFailure.getMessage() + ")");
                    }
                }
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
        audit("Discord Gateway: страница 40 КБ по выбранному варианту: " + dSus + " (" + (restVariant[0] >= 0 ? gwRestBestBytes : gwBestSusBytes) + "Б)");
        audit("Discord Gateway: медиа 64 КБ по выбранному варианту: " + (mediaVariant[0] >= 0 ? gwMediaBestBytes >= 65536 : gwBestMedia) + " (" + (mediaVariant[0] >= 0 ? gwMediaBestBytes : gwBestMediaBytes) + "Б)");
        if (gwOk) getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit().putInt("gw_variant", ServicePlanner.gatewayVariant).putInt("rest_variant", restVariant[0]).putInt("media_variant", mediaVariant[0]).putString("gw_net", currentTransport()).apply();
        // Telegram relay TLS through the final chain (96086):
        // every shape died at recv=517 in the 96085 journal, so
        // walk the remaining relay variants in the real grouped
        // config and remember the winner for this network type.
        boolean tgOk = tgRelayFinalOk();
        int tgTry = 0;
        // Own walk budget (96113): the global verifyStart<110s gate
        // expired before the first trial in the 96112 journal -
        // "ни один вариант не ответил" actually meant "no variant
        // was tried". 60s bounds the saved-variant retest plus up
        // to two installs at full handshake timeouts.
        long tgWalkStart = System.nanoTime();
        // Full order rebuilt from the current variant (96114): the
        // old fixed {0,2,1} walk trapped at variant 1 (next=-1 =>
        // break) and never tried variant 3 - the 96113 journal ran
        // zero TG trials despite the own-budget gate. Current first
        // (already probed above as tgOk), then 0,2,1,3 preference;
        // tgTry<1 bounds installs to one untried variant per
        // startup (96121: every relay variant dead in the
        // 96119/96120 journals; the full walk burned ~25s).
        java.util.ArrayList < Integer > tgOrder = new java.util.ArrayList < > ();
        tgOrder.add(ServicePlanner.tgVariant);
        for (int v : new int[] { 0, 2, 1, 3 }) if (v != ServicePlanner.tgVariant) tgOrder.add(v);
        int tgStep = 0;
        while (!tgOk && !stopping && tgTry < 1 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - tgWalkStart) < 60000) {
            tgStep++;
            if (tgStep >= tgOrder.size()) break;
            int next = tgOrder.get(tgStep);
            ServicePlanner.tgVariant = next;
            tgVariant[0] = next;
            tgTry++;
            audit("Telegram relay: TLS по финальной цепочке не отвечает; пробую вариант релея " + (next + 1));
            try {
                ops.install(r.youtube, r.discord);
                checkStopped();
                } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw e;
                } catch (Exception installFailure) {
                checkStopped();
                audit("Telegram relay: установка варианта " + (next + 1) + " не удалась (" + installFailure.getMessage() + "); обход прерван");
                break;
                }
            tgOk = tgRelayFinalOk();
            audit("Telegram relay: вариант " + (next + 1) + ": " + (tgOk ? "TLS отвечает" : "не подтверждён"));
            }
        if (!tgOk && ServicePlanner.tgVariant != 0) {
            // All gate probes failed: leave fakedsplit (variant 0)
            // installed for the bridge anyway (96104 journal:
            // relay flows moved more bytes under it than under
            // the segment shapes the walk ends on).
            ServicePlanner.tgVariant = 0;
            tgVariant[0] = 0;
            try {
                ops.install(r.youtube, r.discord);
                checkStopped();
                } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw e;
                } catch (Exception installFailure) {
                checkStopped();
                audit("Telegram relay: переустановка базового варианта не удалась (" + installFailure.getMessage() + ")");
                }
            }
        if (tgOk) getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit().putInt("tg_variant", ServicePlanner.tgVariant).putString("tg_net", currentTransport()).apply();
        audit("Telegram relay по финальной цепочке: " + (tgOk ? "отвечает (вариант " + (ServicePlanner.tgVariant + 1) + ")" : "ни один вариант не ответил; мост Telegram, вероятно, не подключится"));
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
        directBaselineAudit();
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
            if (false) {
                // Flight-based battery (96121) [96154: retired by rollback]: every previous A/B
                // measured candidates through the full
                // page->fragment probe, which dies at the
                // www.youtube.com page stage (a group the
                // googlevideo shape cannot affect) in most carrier
                // windows - the rcvbuf shapes were condemned at a
                // stage they cannot influence and never measured
                // at the flight stage (96119/96120 journals: every
                // candidate unchecked at page load). The
                // ServerHello flight to redirector.googlevideo.com
                // through the chain is page-independent: install
                // shape, raw ClientHello, count flight bytes and
                // ServerHelloDone (complete flight vs the ~1554 B
                // cut). A shape whose flight completes then faces
                // the full fragment probe. Best flight wins; two
                // candidates without improvement stop the battery.
                final long gvBatteryStart = System.nanoTime();
                HelloFlight curFlight = helloFlight(flightHost(), false);
                audit("Проверка видео (googlevideo: " + gvName.get() + "): flight " + curFlight.desc);
                long bestBytes = curFlight.bytes;
                boolean bestDone = curFlight.done;
                int bestShape = gvShape[0];
                int gvStale = 0;
                for (int cand : new int[] { 7 }) { // 96145: md5 segment hostfake, clean cascade, light tlsrec/oob
                    if (cand == gvShape[0] || stopping) continue;
                    if (TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - gvBatteryStart) > 210000) break;
                    gvShape[0] = cand;
                    try {
                        ops.install(r.youtube, r.discord);
                        checkStopped();
                        } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw e;
                        } catch (Exception installFailure) {
                        checkStopped();
                        audit("Проверка видео (googlevideo: " + gvName.get() + "): установка не удалась (" + installFailure.getMessage() + "); кандидат пропущен");
                        continue;
                        }
                    HelloFlight hf = helloFlight(flightHost(), false);
                    audit("Проверка видео (googlevideo: " + gvName.get() + "): flight " + hf.desc);
                    boolean improved = (hf.done && !bestDone) || (hf.done == bestDone && hf.bytes > bestBytes);
                    if (improved) {
                        bestBytes = hf.bytes;
                        bestDone = hf.done;
                        bestShape = cand;
                        gvStale = 0;
                        } else gvStale++;
                    if (hf.done) {
                        // Fragment verdict without the page fetch
                        // when a playback URL was already issued
                        // this run (96122); full probe otherwise.
                        vo = VideoFragmentProbe.hasCachedFragment()
                            ? VideoFragmentProbe.probeCachedFragment(19992, false)
                            : VideoFragmentProbe.probe(19992);
                        audit("Проверка видео (googlevideo: " + gvName.get() + "): " + vo.describe());
                        videoCache[0] = vo;
                        videoPair[0] = r.youtube;
                        videoPair[1] = r.discord;
                        if (vo.checked && (vo.ok || vo.code >= 400)) { gvOk = true; break; }
                        }
                    if (gvStale >= 3 && !bestDone) {
                        audit("googlevideo: батарея остановлена - три формы подряд не улучшили flight (лучший " + bestBytes + " байт" + (bestDone ? ", ServerHelloDone есть" : ", ServerHelloDone нет") + ")");
                        break;
                        }
                    }
                if (!gvOk && gvShape[0] != bestShape) {
                    gvShape[0] = bestShape;
                    try {
                        ops.install(r.youtube, r.discord);
                        checkStopped();
                        } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw e;
                        } catch (Exception installFailure) {
                        checkStopped();
                        audit("googlevideo: переустановка лучшей по flight формы не удалась (" + installFailure.getMessage() + ")");
                        }
                    audit("googlevideo: оставлена лучшая по flight форма (" + gvName.get() + ", " + bestBytes + " байт" + (bestDone ? ", ServerHelloDone есть" : ", ServerHelloDone нет") + ")");
                    }
                }
            videoStatus[0] = vo.describe();
            if (gvOk) getSharedPreferences("adaptive_choice", MODE_PRIVATE).edit().putInt("gv_shape", gvShape[0]).putString("gv_net", currentTransport()).apply();
            }
        // Always recheck: earlier candidate successes may no longer be valid after reinstall.
        boolean yPage = ops.check(ServiceSelector.Service.YOUTUBE);
        checkStopped();
        boolean dPage = ops.check(ServiceSelector.Service.DISCORD);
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
            DpiRules.instagramMethod = - 1;
            DpiRules.instagramCdnMethod = - 1;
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
            if (false && dpiMode && dpiStrategy == 1 && (dpiPreviewFix || dpiDiscordFix || checkInstagram || !skipTgStartup)) {
                detail = "Подбираю обход превью · до минуты";
                updateNotification();
                final int generation = sessionStartId;
                File engine = new File(getApplicationInfo().nativeLibraryDir, "libbyedpi.so");
                PreviewAuto.Reporter reporter = new PreviewAuto.Reporter() {
                    public void log(String m) {
                        audit(m);
                        }
                    public boolean cancelled() {
                        return stopping || generation != sessionStartId;
                        }
                    };
                android.content.SharedPreferences saved = getSharedPreferences("preview_choice", MODE_PRIVATE);
                String imageIp = null;
                int selected = - 1;
                String lastIp = saved.getString("ip", "");
                int lastMethod = saved.getInt("method", - 1);
                long age = System.currentTimeMillis() - saved.getLong("at", 0);
                if (dpiPreviewFix && age >= 0 && age < 24L * 60 * 60 * 1000 && PreviewMatrix.allowed(lastIp, lastMethod)) {
                    detail = "Проверяю прошлое сочетание для превью";
                    updateNotification();
                    if (PreviewMatrix.verifySaved(engine.getAbsolutePath(), lastIp, lastMethod)) {
                        selected = lastMethod;
                        imageIp = lastIp;
                        audit("превью: прошлое сочетание повторно прошло HTTPS-проверку");
                        } else {
                        saved.edit().clear().apply();
                        audit("превью: прошлое сочетание не прошло проверку, запускаю подбор");
                        }
                    checkStopped();
                    }
                if (dpiPreviewFix && imageIp == null) {
                    selected = PreviewAuto.select(engine.getAbsolutePath(), reporter);
                    checkStopped();
                    if (selected < 0) {
                        detail = "Проверяю сочетания для превью · до 25 секунд";
                        updateNotification();
                        PreviewMatrix.Choice match = PreviewMatrix.select(engine.getAbsolutePath(), reporter);
                        checkStopped();
                        if (match != null) {
                            selected = match.method;
                            imageIp = match.ip;
                            }
                        }
                    }
                android.content.SharedPreferences gatewaySaved = getSharedPreferences("gateway_choice", MODE_PRIVATE);
                GatewayAuto.Choice gateway = null;
                long gatewayAge = System.currentTimeMillis() - gatewaySaved.getLong("at", 0);
                int gatewayMethod = gatewaySaved.getInt("method", - 1);
                String gatewayIp = gatewaySaved.getString("ip", "");
                if (dpiDiscordFix) {
                    detail = "Проверяю соединение Discord";
                    updateNotification();
                    if (gatewayAge >= 0 && gatewayAge < 24L * 60 * 60 * 1000 && GatewayAuto.verifySaved(engine.getAbsolutePath(), gatewayMethod, gatewayIp)) {
                        gateway = new GatewayAuto.Choice(gatewayMethod, gatewayIp);
                        audit("Discord Gateway: сохранённый способ дважды получил WebSocket Hello и heartbeat ACK без авторизации");
                        } else {
                        gatewaySaved.edit().clear().apply();
                        checkStopped();
                        gateway = GatewayAuto.select(engine.getAbsolutePath(), reporter);
                        }
                    checkStopped();
                    }
                android.content.SharedPreferences restSaved = getSharedPreferences("discord_rest_choice", MODE_PRIVATE);
                DiscordRestAuto.Choice rest = null;
                long restAge = System.currentTimeMillis() - restSaved.getLong("at", 0);
                int restMethod = restSaved.getInt("method", - 1);
                String restIp = restSaved.getString("ip", "");
                if (dpiDiscordFix) {
                    detail = "Проверяю Discord API";
                    updateNotification();
                    if (restAge >= 0 && restAge < 24L * 60 * 60 * 1000 && DiscordRestAuto.verifySaved(engine.getAbsolutePath(), restMethod, restIp)) {
                        rest = new DiscordRestAuto.Choice(restMethod, restIp);
                        audit("Discord API: сохранённый способ проверил API и 32 КиБ главной страницы без авторизации");
                        } else {
                        restSaved.edit().clear().apply();
                        checkStopped();
                        rest = DiscordRestAuto.select(engine.getAbsolutePath(), reporter);
                        }
                    checkStopped();
                    }
                android.content.SharedPreferences mediaSaved = getSharedPreferences("discord_media_choice", MODE_PRIVATE);
                DiscordMediaAuto.Choice media = null;
                long mediaAge = System.currentTimeMillis() - mediaSaved.getLong("at", 0);
                int mediaMethod = mediaSaved.getInt("method", - 1);
                String mediaIp = mediaSaved.getString("ip", "");
                if (dpiDiscordFix) {
                    detail = "Проверяю изображения Discord";
                    updateNotification();
                    if (mediaAge >= 0 && mediaAge < 24L * 60 * 60 * 1000 && mediaMethod != 5 && DiscordMediaAuto.verifySaved(engine.getAbsolutePath(), mediaMethod, mediaIp)) {
                        media = new DiscordMediaAuto.Choice(mediaMethod, mediaIp);
                        audit("Discord медиа: сохранённый способ повторно получил GIF");
                        } else {
                        mediaSaved.edit().clear().apply();
                        checkStopped();
                        media = DiscordMediaAuto.select(engine.getAbsolutePath(), reporter);
                        }
                    checkStopped();
                    }
                DiscordMediaAuto.Choice cdn = null;
                if (dpiDiscordFix) {
                    detail = "Проверяю CDN Discord";
                    updateNotification();
                    cdn = DiscordMediaAuto.selectCdn(engine.getAbsolutePath(), media, reporter);
                    checkStopped();
                    }
                java.util.List < TelegramAuto.Choice > telegram = java.util.Collections.emptyList();
                boolean telegramRule = false;
                if (!skipTgStartup) {
                    detail = "Проверяю Telegram MTProto";
                    updateNotification();
                    telegram = TelegramAuto.select(new File(getApplicationInfo().nativeLibraryDir, "libbyedpi_probe.so").getAbsolutePath(), reporter);
                    checkStopped();
                    for (TelegramAuto.Choice c : telegram) if (c.method >= 0) telegramRule = true;
                    }
                if (telegramRule || selected >= 0 || gateway != null || rest != null || media != null || cdn != null) restartCombined(engine.getAbsolutePath(), telegram, selected, gateway, rest, media, cdn);
                if (telegramRule) {
                    final int previewChoice = selected;
                    final GatewayAuto.Choice gatewayChoice = gateway;
                    final DiscordRestAuto.Choice restChoice = rest;
                    final DiscordMediaAuto.Choice mediaChoice = media, cdnChoice = cdn;
                    final String binary = engine.getAbsolutePath();
                    final int[] restarts = {
                        0 };
                    telegram = TelegramRecovery.run(telegram, TelegramAuto.candidates(), 2, System.nanoTime() + TimeUnit.SECONDS.toNanos(22), new TelegramRecovery.Ops() {
                        public void apply(java.util.List < TelegramAuto.Choice > choices) throws Exception {
                            checkStopped(); restartCombined(binary, choices, previewChoice, gatewayChoice, restChoice, mediaChoice, cdnChoice); restarts[ 0] ++; }
                        public java.util.List < TelegramAuto.Choice > verify(java.util.List < TelegramAuto.Choice > choices) throws Exception {
                            checkStopped(); return TelegramAuto.verifyFinal(choices, reporter); }
                        public boolean cancelled() {
                            return reporter.cancelled(); }
                        public long now() {
                            return System.nanoTime(); }
                        });
                    checkStopped();
                    telegramRule = !telegram.isEmpty();
                    if (restarts[ 0] > 0) audit("Telegram: проверены альтернативы, непрошедшие правила удалены; приложение не проверено");
                    }
                if (imageIp != null || gateway != null || rest != null || media != null || cdn != null) {
                    org.json.JSONObject conf = new org.json.JSONObject(new String(java.nio.file.Files.readAllBytes(config().toPath()), StandardCharsets.UTF_8));
                    org.json.JSONObject dns = conf.getJSONObject("dns");
                    org.json.JSONObject hosts = dns.optJSONObject("hosts");
                    if (hosts == null) {
                        hosts = new org.json.JSONObject();
                        dns.put("hosts", hosts);
                        }
                    if (imageIp != null) hosts.put("full:i.ytimg.com", imageIp);
                    if (gateway != null) hosts.put("full:gateway.discord.gg", gateway.ip);
                    if (rest != null) hosts.put("full:discord.com", rest.ip);
                    if (media != null) hosts.put("full:media.discordapp.net", media.ip);
                    if (cdn != null) hosts.put("full:cdn.discordapp.com", cdn.ip);
                    try(FileOutputStream f = new FileOutputStream(config())) {
                        f.write(conf.toString().getBytes(StandardCharsets.UTF_8));
                        f.getFD().sync();
                        }
                    restartCore(exe);
                    waitPort(19991, 5000);
                    waitPort(19992, 5000);
                    if (dpiDiscordFix && gateway != null) {
                        detail = "Проверяю устойчивость соединения Discord";
                        updateNotification();
                        gateway = stabilizeGateway(engine.getAbsolutePath(), telegram, selected, gateway, rest, media, cdn);
                        if (gateway == null) {
                            gatewaySaved.edit().clear().apply();
                            // The failed gateway method must not survive only in the live ByeDPI process.
                            restartCombined(engine.getAbsolutePath(), telegram, selected, null, rest, media, cdn);
                            org.json.JSONObject currentConfig = new org.json.JSONObject(new String(java.nio.file.Files.readAllBytes(config().toPath()), StandardCharsets.UTF_8));
                            org.json.JSONObject currentHosts = currentConfig.getJSONObject("dns").optJSONObject("hosts");
                            if (currentHosts != null) currentHosts.remove("full:gateway.discord.gg");
                            try(FileOutputStream f = new FileOutputStream(config())) {
                                f.write(currentConfig.toString().getBytes(StandardCharsets.UTF_8));
                                f.getFD().sync();
                                }
                            restartCore(exe);
                            waitPort(19991, 5000);
                            waitPort(19992, 5000);
                            audit("Discord Gateway: непроверенное правило и локальная DNS-запись удалены; работа Discord не подтверждена");
                            }
                        }
                    if (imageIp != null) {
                        saved.edit().putString("ip", imageIp).putInt("method", selected).putLong("at", System.currentTimeMillis()).apply();
                        audit("превью: локальная DNS-запись i.ytimg.com действует только во время экстренного режима; проверенное сочетание сохранено для следующего запуска");
                        }
                    if (gateway != null) {
                        gatewaySaved.edit().putString("ip", gateway.ip).putInt("method", gateway.method).putLong("at", System.currentTimeMillis()).apply();
                        audit("Discord Gateway: проверенный адрес и способ применены только на время экстренного режима; работа Discord целиком и голос не проверены");
                        }
                    if (rest != null) {
                        restSaved.edit().putString("ip", rest.ip).putInt("method", rest.method).putLong("at", System.currentTimeMillis()).apply();
                        audit("Discord API: проверенный адрес и способ применены только на время экстренного режима; работа аккаунта не проверена");
                        }
                    if (media != null) {
                        mediaSaved.edit().putString("ip", media.ip).putInt("method", media.method).putLong("at", System.currentTimeMillis()).apply();
                        audit("Discord медиа: адрес и способ применены только на время экстренного режима; изображения в приложении не проверены");
                        }
                    }
                if (checkInstagram) {
                    detail = "Проверяю сайт Instagram · до 20 секунд";
                    updateNotification();
                    InstagramAuto.Choice ig = InstagramAuto.select(engine.getAbsolutePath(), reporter);
                    checkStopped();
                    if (ig != null) {
                        String before = new String(java.nio.file.Files.readAllBytes(config().toPath()), StandardCharsets.UTF_8);
                        try {
                            DpiRules.instagramMethod = ig.method;
                            restartCombined(engine.getAbsolutePath(), telegram, selected, gateway, rest, media, cdn);
                            org.json.JSONObject cfg = new org.json.JSONObject(before), dns = cfg.getJSONObject("dns"), hosts = dns.optJSONObject("hosts");
                            if (hosts == null) {
                                hosts = new org.json.JSONObject();
                                dns.put("hosts", hosts);
                                }
                            hosts.put("full:www.instagram.com", ig.ip);
                            try(FileOutputStream f = new FileOutputStream(config())) {
                                f.write(cfg.toString().getBytes(StandardCharsets.UTF_8));
                                f.getFD().sync();
                                }
                            restartCore(exe);
                            waitPort(19991, 5000);
                            waitPort(19992, 5000);
                            InstagramAuto.check(19991, ig.ip);
                            InstagramAuto.check(19991, ig.ip);
                            audit("Instagram: итоговая цепочка дважды получила HTML с проверкой сертификата; браузер и вход не проверены");
                            } catch (Exception failure) {
                            checkStopped();
                            DpiRules.instagramMethod = - 1;
                            try(FileOutputStream f = new FileOutputStream(config())) {
                                f.write(before.getBytes(StandardCharsets.UTF_8));
                                f.getFD().sync();
                                }
                            restartCombined(engine.getAbsolutePath(), telegram, selected, gateway, rest, media, cdn);
                            restartCore(exe);
                            waitPort(19991, 5000);
                            waitPort(19992, 5000);
                            audit("Instagram: итоговая проверка не прошла; исходная конфигурация восстановлена");
                            }
                        }
                    }
                if (checkInstagram && DpiRules.instagramMethod >= 0) {
                    detail = "Проверяю ресурсы Instagram · до 20 секунд";
                    updateNotification();
                    InstagramCdnAuto.Choice igcdn = null;
                    try {
                        org.json.JSONObject cfg = new org.json.JSONObject(new String(java.nio.file.Files.readAllBytes(config().toPath()), StandardCharsets.UTF_8));
                        String ip = cfg.getJSONObject("dns").getJSONObject("hosts").getString("full:www.instagram.com");
                        String path = InstagramCdnAuto.discoverPath(19991, ip);
                        igcdn = InstagramCdnAuto.select(engine.getAbsolutePath(), path, reporter);
                        } catch (Exception e) {
                        audit("Instagram CDN: не удалось получить ссылку на скрипт, исходные настройки сохранены");
                        }
                    checkStopped();
                    if (igcdn != null) {
                        String before = new String(java.nio.file.Files.readAllBytes(config().toPath()), StandardCharsets.UTF_8);
                        try {
                            DpiRules.instagramCdnMethod = igcdn.method;
                            restartCombined(engine.getAbsolutePath(), telegram, selected, gateway, rest, media, cdn);
                            org.json.JSONObject cfg = new org.json.JSONObject(before);
                            cfg.getJSONObject("dns").getJSONObject("hosts").put("full:static.cdninstagram.com", igcdn.ip);
                            try(FileOutputStream f = new FileOutputStream(config())) {
                                f.write(cfg.toString().getBytes(StandardCharsets.UTF_8));
                                f.getFD().sync();
                                }
                            restartCore(exe);
                            waitPort(19991, 5000);
                            waitPort(19992, 5000);
                            InstagramCdnAuto.check(19991, igcdn.ip, igcdn.path);
                            InstagramCdnAuto.check(19991, igcdn.ip, igcdn.path);
                            audit("Instagram CDN: итоговая цепочка дважды получила 4096 байт скрипта; браузер не проверен");
                            } catch (Exception failure) {
                            checkStopped();
                            DpiRules.instagramCdnMethod = - 1;
                            try(FileOutputStream f = new FileOutputStream(config())) {
                                f.write(before.getBytes(StandardCharsets.UTF_8));
                                f.getFD().sync();
                                }
                            restartCombined(engine.getAbsolutePath(), telegram, selected, gateway, rest, media, cdn);
                            restartCore(exe);
                            waitPort(19991, 5000);
                            waitPort(19992, 5000);
                            audit("Instagram CDN: итоговая проверка не прошла; прежняя конфигурация восстановлена");
                            }
                        }
                    }
                if (telegramRule) {
                    int oldSize = telegram.size();
                    telegram = TelegramAuto.verifyFinal(telegram, reporter);
                    checkStopped();
                    if (telegram.size() != oldSize) {
                        restartCombined(engine.getAbsolutePath(), telegram, selected, gateway, rest, media, cdn);
                        audit("Telegram: после настройки остальных сервисов удалены нестабильные правила");
                        }
                    telegramRule = !telegram.isEmpty();
                    }
                // Optional: these direct-transport tests are separate from the bridge.
                if (!skipTgStartup) {
                    android.net.ConnectivityManager cm = (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
                    final android.net.Network initialNetwork = cm == null ? null : cm.getActiveNetwork();
                    if (initialNetwork != null) {
                        detail = "Telegram: проверяю прямые адреса DC2";
                        updateNotification();
                        TelegramDirect.Reporter directReport = new TelegramDirect.Reporter() {
                            public boolean cancelled() {
                                return reporter.cancelled() || !initialNetwork.equals(cm.getActiveNetwork());
                                }
                            public void log(String x) {
                                audit(x);
                                }
                            };
                        java.util.List < TelegramDirect.Route > dc2 = TelegramDirect.select((ip, g) -> TelegramAuto.check(19991, ip, g), directReport, 14000);
                        checkStopped();
                        if (!dc2.isEmpty() && !directReport.cancelled()) {
                            String before = new String(java.nio.file.Files.readAllBytes(config().toPath()), StandardCharsets.UTF_8);
                            boolean accepted = false;
                            try {
                                String candidate = TelegramDirect.configure(before, dc2).toString();
                                try(FileOutputStream f = new FileOutputStream(config())) {
                                    f.write(candidate.getBytes(StandardCharsets.UTF_8));
                                    f.getFD().sync();
                                    }
                                restartCore(exe);
                                waitPort(19991, 5000);
                                waitPort(19992, 5000);
                                for (TelegramDirect.Route route : dc2) {
                                    if (directReport.cancelled()) throw new IOException("network changed");
                                    TelegramAuto.check(19991, route.from);
                                    TelegramAuto.check(19991, route.from);
                                    }
                                if (rest != null) DiscordRestAuto.checkPage(19991, InetAddress.getByName(rest.ip));
                                if (media != null) DiscordMediaAuto.checkHost(19991, InetAddress.getByName(media.ip), "media.discordapp.net");
                                if (cdn != null) DiscordMediaAuto.checkHost(19991, InetAddress.getByName(cdn.ip), "cdn.discordapp.com");
                                if (imageIp != null) PreviewAuto.probeAddress(19991, InetAddress.getByName(imageIp));
                                if (directReport.cancelled()) throw new IOException("network changed");
                                directNetwork = initialNetwork;
                                accepted = true;
                                audit("Telegram DC2: " + dc2.size() + " точных маршрутов прошли повторную проверку; вход и файлы не проверены");
                                } catch (Exception failure) {
                                checkStopped();
                                audit("Telegram DC2: проверка общего маршрута не прошла; возвращаю исходную конфигурацию");
                                }
                            if (!accepted) {
                                checkStopped();
                                try(FileOutputStream f = new FileOutputStream(config())) {
                                    f.write(before.getBytes(StandardCharsets.UTF_8));
                                    f.getFD().sync();
                                    }
                                restartCore(exe);
                                waitPort(19991, 5000);
                                waitPort(19992, 5000);
                                }
                            } else if (!directReport.cancelled()) audit("Telegram DC2: безопасной замены не найдено; старые настройки сохранены");
                        } else audit("Telegram DC2: сеть не определена, замена адресов отключена");
                    }
                // Research candidate only: exact Telegram bootstrap IPv4 on network-provided /96.
                // No user data, new server, or Telegram client. Network binding remains unproven.
                if (!skipTgStartup && directNetwork == null) {
                    android.net.ConnectivityManager ncm = (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
                    android.net.Network network = ncm == null ? null : ncm.getActiveNetwork();
                    String prefix = Nat64Android.findPrefix(ncm, network);
                    if (prefix == null) audit("Telegram NAT64: доступный префикс сети /96 не обнаружен; настройки 0.69 сохранены");
                    else {
                        final String ip = "149.154.167.51";
                        String before = new String(java.nio.file.Files.readAllBytes(config().toPath()), StandardCharsets.UTF_8);
                        boolean accepted = false;
                        try {
                            String candidate = Nat64Direct.configure(before, prefix, 96, java.util.Collections.singletonList(ip)).toString();
                            try(FileOutputStream f = new FileOutputStream(config())) {
                                f.write(candidate.getBytes(StandardCharsets.UTF_8));
                                f.getFD().sync();
                                }
                            restartCore(exe);
                            waitPort(19991, 5000);
                            waitPort(19992, 5000);
                            for (int i = 0; i < 2; i ++) {
                                checkStopped();
                                if (!prefix.equals(Nat64Android.findPrefix(ncm, network))) throw new IOException("network changed");
                                TelegramAuto.check(19991, ip);
                                }
                            if (rest != null) DiscordRestAuto.checkPage(19991, InetAddress.getByName(rest.ip));
                            if (media != null) DiscordMediaAuto.checkHost(19991, InetAddress.getByName(media.ip), "media.discordapp.net");
                            if (cdn != null) DiscordMediaAuto.checkHost(19991, InetAddress.getByName(cdn.ip), "cdn.discordapp.com");
                            if (imageIp != null) PreviewAuto.probeAddress(19991, InetAddress.getByName(imageIp));
                            if (!prefix.equals(Nat64Android.findPrefix(ncm, network))) throw new IOException("network changed");
                            nat64Network = network;
                            nat64Prefix = prefix;
                            accepted = true;
                            audit("Telegram NAT64: один адрес дважды ответил на пробу; приложение и файлы не проверены");
                            } catch (Exception failure) {
                            checkStopped();
                            audit("Telegram NAT64: проба не прошла (" + failure.getClass().getSimpleName() + "); возвращаю настройки");
                            }
                        if (!accepted) {
                            checkStopped();
                            try(FileOutputStream f = new FileOutputStream(config())) {
                                f.write(before.getBytes(StandardCharsets.UTF_8));
                                f.getFD().sync();
                                }
                            restartCore(exe);
                            waitPort(19991, 5000);
                            waitPort(19992, 5000);
                            }
                        }
                    }
                // These diagnostics must start after every configuration change and restart.
                if (dpiDiscordFix && rest != null) checkFinalDiscordHome(rest.ip, sessionStartId);
                if (dpiDiscordFix && (media != null || cdn != null)) checkFinalDiscordPath(media == null ? null : media.ip, cdn == null ? null : cdn.ip, sessionStartId);
                }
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
            if (false && dpiMode && !skipTgStartup) {
                final int diagGeneration = sessionStartId;
                TelegramDiagnostic.launch(new TelegramDiagnostic.Reporter() {
                    public boolean cancelled() {
                        return stopping || diagGeneration != sessionStartId; }
                    public void log(String msg) {
                        if (!cancelled()) audit(msg); }
                    });
                }
            audit("Запуск: сборка " + BuildConfig.VERSION_NAME + " (" + BuildConfig.VERSION_CODE + "), " + (SystemClock.elapsedRealtime() - startupAt) + " мс до готовности VPN; проверки Telegram при запуске " + (skipTgStartup ? "пропущены" : "включены") + ", Instagram " + (checkInstagram ? "включены" : "пропущены") + "; приложения не проверены");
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
                        if (nowMs - masqueStartedAt > 20000 && nowMs - masqueLastProbeAt > 15000) {
                            masqueLastProbeAt = nowMs;
                            if (probeMasque()) {
                                masqueLocked = true;
                                audit("MASQUE (usque): вариант подтверждён пробой через SOCKS: " + MASQUE_VARIANT_NAMES[masqueVariant % MASQUE_VARIANT_NAMES.length]);
                                } else if (masqueVariant % MASQUE_VARIANT_ARGS.length >= MASQUE_VARIANT_ARGS.length - 1) {
                                masqueLocked = true;
                                masqueVariant = 2;
                                audit("MASQUE (usque): ни один вариант не подтвердился на этой сети; фиксирую H2 IPv4 (SNI www.cloudflare.com), перебор прекращён — usque продолжит попытки сам");
                                stopMasqueProc();
                                startMasque();
                                } else {
                                audit("MASQUE (usque): вариант не подключился за 20с (" + MASQUE_VARIANT_NAMES[masqueVariant % MASQUE_VARIANT_NAMES.length] + "), пробую следующий");
                                masqueVariant++;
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
                connectThread = null; readVoiceTrace(); dumpLogTail(xaccess(), "XRAY-ACCESS", 40960); dumpLogTail(dpiLog(), "BYEDPI-DEBUG", 40960); dumpLogTail(xlog(), "XRAY-CORE", 40960); dumpLogTail(ulog(), "USQUE", 40960); config().delete(); tunconfig().delete(); xlog().delete(); dpiLog().delete(); xaccess().delete(); ulog().delete(); synchronized (voiceTraceLock) {
                    voiceTraceCounts = null; }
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
