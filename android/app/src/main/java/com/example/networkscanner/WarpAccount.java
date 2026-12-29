package com.example.networkscanner;

import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * Cloudflare WARP (WireGuard) account for the Discord relay egress.
 *
 * <p>96167: lab work (LAB-REPORT-96166.md) showed every ClientHello shaping
 * rung either leaks the SNI to a reassembling DPI (r1/catchall/cascade),
 * hides it only from a non-faithful one (r2 disoob, r6 oob), or depends on
 * fork-only fake generation. On the phone all of them are dead and the
 * flows stall right after the ServerHello flight starts, which points at a
 * DPI verdict that does not depend on the ClientHello shape alone. The
 * relay therefore changes the egress instead of the hello: Discord hosts
 * go through a WireGuard tunnel to Cloudflare (no account, no own server),
 * so the carrier sees only UDP to a Cloudflare endpoint and the Discord
 * destinations appear from Cloudflare IPs. Everything else (YouTube
 * baseline above all) keeps the previous path untouched.
 *
 * <p>Registration is the public WARP client API (same flow as wgcf):
 * generate an X25519 keypair locally, POST the public key to
 * api.cloudflareclient.com, persist the returned interface addresses,
 * reserved bytes and peer endpoint next to the key. minSdk is 29, so the
 * curve is done with a small pure-Java RFC 7748 ladder (BigInteger).
 */
final class WarpAccount {
    private WarpAccount() {
    }

    /** Suffix-matched by the xray routing rule (domain: semantics). */
    static final String[] DISCORD_DOMAINS = {
        "discord.gg", "discord.com", "discordapp.com", "discordapp.net",
        "discord.media", "discordcdn.com", "discordcdn.net"
    };

    private static final String REG_URL = "https://api.cloudflareclient.com/v0a884/reg";
    private static final String FALLBACK_ENDPOINT = "engage.cloudflareclient.com:2408";
    private static final String ACCOUNT_FILE = "warp-account.json";

    static final class Account {
        String secretKey = "";
        String v4 = "";
        String v6 = "";
        String peerKey = "";
        String endpoint = "";
        int r0;
        int r1;
        int r2;
    }

    static Account cached(File filesDir) {
        try {
            File f = new File(filesDir, ACCOUNT_FILE);
            if (!f.isFile()) {
                return null;
            }
            String text;
            try (InputStream in = new FileInputStream(f);
                 ByteArrayOutputStream data = new ByteArrayOutputStream()) {
                byte[] b = new byte[4096];
                int n;
                while ((n = in.read(b)) != -1) {
                    data.write(b, 0, n);
                }
                text = data.toString("UTF-8");
            }
            return fromJson(text);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * True for hostname endpoints (engage.cloudflareclient.com:2408 form).
     * Such accounts are treated as absent: on-device the hostname form
     * leaves the tunnel dead (resolver failure / IPv6 pick), so a fresher
     * account (embedded fallback or live registration, both IPv4-literal
     * now) must take over instead of a stuck cached hostname account.
     */
    private static boolean isHostnameEndpoint(String e) {
        if (e == null || e.startsWith("[")) {
            return false;
        }
        boolean ipv4 = true;
        int colons = 0;
        int dots = 0;
        for (int i = 0; i < e.length(); i++) {
            char c = e.charAt(i);
            if (c == ':') colons++;
            else if (c == '.') dots++;
            else if (c < '0' || c > '9') { ipv4 = false; break; }
        }
        if (ipv4 && dots == 3 && colons == 1) {
            return false;
        }
        for (int i = 0; i < e.length(); i++) {
            char c = e.charAt(i);
            if ((c >= 'g' && c <= 'z') || (c >= 'G' && c <= 'Z')) {
                return true;
            }
        }
        return false;
    }

    /** Parse the cache/asset account JSON (same schema in both places). */
    static Account fromJson(String text) {
        if (text == null) {
            return null;
        }
        try {
            JSONObject o = new JSONObject(text);
            Account a = new Account();
            a.secretKey = o.optString("secretKey", "");
            a.v4 = o.optString("v4", "");
            a.v6 = o.optString("v6", "");
            a.peerKey = o.optString("peerKey", "");
            a.endpoint = o.optString("endpoint", "");
            a.r0 = o.optInt("r0", 0);
            a.r1 = o.optInt("r1", 0);
            a.r2 = o.optInt("r2", 0);
            if (a.secretKey.isEmpty() || a.peerKey.isEmpty() || a.endpoint.isEmpty()) {
                return null;
            }
            if (isHostnameEndpoint(a.endpoint)) {
                return null;
            }
            return a;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Embedded per-build fallback account (assets/warp-fallback.json),
     * registered fresh in CI at build time. Used only when live
     * registration is unreachable from the device (carrier holds
     * api.cloudflareclient.com exactly like Discord hosts: the server
     * flight stalls after the first ~517B record whatever the
     * ClientHello shape - phone journal + lab, 2026-12-29).
     */
    static Account assetFallback(InputStream in) {
        if (in == null) {
            return null;
        }
        try {
            ByteArrayOutputStream data = new ByteArrayOutputStream();
            byte[] b = new byte[4096];
            int n;
            while ((n = in.read(b)) != -1) {
                data.write(b, 0, n);
            }
            return fromJson(data.toString("UTF-8"));
        } catch (Exception e) {
            return null;
        }
    }

    /** Persist an adopted (e.g. embedded fallback) account to the cache. */
    static Account adopt(File filesDir, Account a) throws Exception {
        save(filesDir, a);
        return a;
    }


    static Account ensure(File filesDir) throws Exception {
        return ensure(filesDir, null, "прямо", 3, null);
    }

    /**
     * Register (or load cached) with retries. The first phone run (96171)
     * died with a 6s read timeout on a mobile carrier - radio wakeup
     * latency alone can exceed that, and a carrier DPI may also stall the
     * api.cloudflareclient.com SNI. Timeouts are now 15s/30s, attempts
     * retry with backoff, and the caller can route the registration
     * through the byedpi engine SOCKS (proxy != null), whose desync path
     * already carries YouTube on this carrier.
     */
    static Account ensure(File filesDir, Proxy proxy, String label, int attempts,
                          Consumer<String> log) throws Exception {
        Account a = cached(filesDir);
        if (a != null) {
            return a;
        }
        Exception last = null;
        for (int i = 1; i <= attempts; i++) {
            try {
                a = register(proxy);
                save(filesDir, a);
                return a;
            } catch (Exception e) {
                last = e;
                if (log != null) {
                    log.accept("WARP reg (" + label + ") попытка " + i + "/" + attempts + ": " + e);
                    }
                if (i < attempts) {
                    try { Thread.sleep(Math.min(8000L, 1000L << (i - 1))); }
                    catch (InterruptedException ie) { Thread.currentThread().interrupt(); throw e; }
                    }
                }
            }
        throw last != null ? last : new Exception("WARP reg: no attempts");
    }

    private static void save(File filesDir, Account a) throws Exception {
        JSONObject o = new JSONObject()
            .put("secretKey", a.secretKey)
            .put("v4", a.v4)
            .put("v6", a.v6)
            .put("peerKey", a.peerKey)
            .put("endpoint", a.endpoint)
            .put("r0", a.r0)
            .put("r1", a.r1)
            .put("r2", a.r2);
        File f = new File(filesDir, ACCOUNT_FILE);
        try (OutputStream out = new FileOutputStream(f)) {
            out.write(o.toString().getBytes(StandardCharsets.UTF_8));
        }
    }

    private static Account register(Proxy proxy) throws Exception {
        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);
        String pub = Base64.getEncoder().encodeToString(publicKey(secret));
        JSONObject body = new JSONObject()
            .put("key", pub)
            .put("install_id", UUID.randomUUID().toString())
            .put("fcm_token", UUID.randomUUID().toString())
            .put("tos", Instant.now().toString())
            .put("type", "Android")
            .put("model", Build.MODEL == null ? "android" : Build.MODEL)
            .put("locale", "en_US")
            .put("warp_enabled", true);
        byte[] payload = body.toString().getBytes(StandardCharsets.UTF_8);
        HttpURLConnection c = (HttpURLConnection) new URL(REG_URL).openConnection(proxy != null ? proxy : Proxy.NO_PROXY);
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setConnectTimeout(15000);
        c.setReadTimeout(30000);
        c.setRequestProperty("Content-Type", "application/json");
        c.setRequestProperty("Accept", "application/json");
        c.setRequestProperty("User-Agent", "okhttp/3.12.1");
        try (OutputStream out = c.getOutputStream()) {
            out.write(payload);
        }
        int code = c.getResponseCode();
        String text;
        try (InputStream in = code >= 200 && code < 300 ? c.getInputStream() : c.getErrorStream();
             ByteArrayOutputStream data = new ByteArrayOutputStream()) {
            if (in != null) {
                byte[] b = new byte[4096];
                int n;
                while ((n = in.read(b)) != -1) {
                    data.write(b, 0, n);
                }
            }
            text = data.toString("UTF-8");
        }
        if (code < 200 || code >= 300) {
            throw new Exception("WARP reg HTTP " + code);
        }
        JSONObject root = new JSONObject(text);
        JSONObject cfg = root.optJSONObject("config");
        if (cfg == null) {
            throw new Exception("WARP reg: no config");
        }
        Account a = new Account();
        a.secretKey = Base64.getEncoder().encodeToString(secret);
        JSONObject iface = cfg.optJSONObject("interface");
        JSONObject addrs = iface == null ? null : iface.optJSONObject("addresses");
        if (addrs != null) {
            a.v4 = addrs.optString("v4", "");
            a.v6 = addrs.optString("v6", "");
        }
        if (iface != null) {
            JSONArray res = iface.optJSONArray("reserved");
            if (res != null && res.length() >= 3) {
                a.r0 = res.optInt(0, 0);
                a.r1 = res.optInt(1, 0);
                a.r2 = res.optInt(2, 0);
            }
        }
        JSONArray peers = cfg.optJSONArray("peers");
        if (peers != null && peers.length() > 0) {
            JSONObject peer = peers.getJSONObject(0);
            a.peerKey = peer.optString("public_key", "");
            Object ep = peer.opt("endpoint");
            if (ep instanceof JSONObject) {
                JSONObject e = (JSONObject) ep;
                JSONArray ports = e.optJSONArray("ports");
                int firstPort = ports != null && ports.length() > 0 ? ports.optInt(0, 2408) : 2408;
                a.endpoint = endpointFromParts(e.optString("host", ""), e.optString("v4", ""),
                    e.optString("v6", ""), e.optInt("port", 0), firstPort);
            } else if (ep instanceof String && !((String) ep).isEmpty()) {
                a.endpoint = (String) ep;
            }
        }
        if (a.peerKey.isEmpty()) {
            a.endpoint = FALLBACK_ENDPOINT;
            throw new Exception("WARP reg: no peer key");
        }
        if (a.endpoint.isEmpty()) {
            a.endpoint = FALLBACK_ENDPOINT;
        }
        if (a.v4.isEmpty() && a.v6.isEmpty()) {
            throw new Exception("WARP reg: no interface address");
        }
        return a;
    }

    /**
     * Endpoint from the registration response. Verified live in the lab
     * (2026-12-29): the API returns
     * {"host":"engage.cloudflareclient.com:2408","ports":[2408,500,1701,4500],
     *  "v4":"162.159.192.3:0","v6":"[2606:4700:d0::a29f:c003]:0"}
     * i.e. host already carries the port; the v4/v6 fields carry a ":0"
     * placeholder port. Appending ":2408" again (the 96167 bug) makes xray
     * reject the endpoint outright.
     */
    static String endpointFromParts(String host, String v4, String v6, int port, int firstPort) {
        int p = port != 0 ? port : firstPort;
        // Prefer the IPv4 literal endpoint. The hostname form kills the
        // tunnel on-device: the bundled Go xray cannot reliably resolve
        // names on Android (no resolv.conf) and may pick an IPv6 endpoint
        // on IPv4-only carriers (phone journal 96178: clients routed to
        // warp, tunnel carried nothing; the lab runner hit the same
        // failure class on an IPv6 endpoint with no route).
        String v = v4 != null ? v4 : "";
        if (!v.isEmpty() && v.contains(".")) {
            if (v.endsWith(":0")) {
                return v.substring(0, v.length() - 2) + ":" + p;
            }
            int colon = v.indexOf(':');
            if (colon < 0) {
                return v + ":" + p;
            }
            if (colon > v.lastIndexOf('.')) {
                return v;
            }
            }
        String h = host != null ? host : "";
        if (h.isEmpty()) {
            h = v4 != null ? v4 : "";
        }
        if (h.isEmpty()) {
            h = v6 != null ? v6 : "";
        }
        if (h.isEmpty()) {
            return FALLBACK_ENDPOINT;
        }
        if (h.endsWith(":0")) {
            return h.substring(0, h.length() - 2) + ":" + p;
        }
        if (h.contains(":")) {
            return h;
        }
        return h + ":" + p;
    }

    /** Xray wireguard outbound JSON (manual build: unit-testable off-Android). */
    static String buildOutboundJson(Account a) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"tag\":\"warp\",\"protocol\":\"wireguard\",\"settings\":{");
        sb.append("\"secretKey\":\"").append(esc(a.secretKey)).append("\",");
        sb.append("\"address\":[");
        boolean first = true;
        if (a.v4 != null && !a.v4.isEmpty()) {
            sb.append("\"").append(esc(a.v4)).append("\"");
            first = false;
        }
        if (a.v6 != null && !a.v6.isEmpty()) {
            if (!first) {
                sb.append(",");
            }
            sb.append("\"").append(esc(a.v6)).append("\"");
        }
        sb.append("],");
        sb.append("\"noKernelTun\":true,\"mtu\":1280,");
        sb.append("\"reserved\":[").append(a.r0).append(",").append(a.r1).append(",").append(a.r2).append("],");
        sb.append("\"remoteDNS\":[\"1.1.1.1\",\"1.0.0.1\"],");
        sb.append("\"peers\":[{\"endpoint\":\"").append(esc(a.endpoint))
            .append("\",\"publicKey\":\"").append(esc(a.peerKey))
            .append("\",\"allowedIPs\":[\"0.0.0.0/0\",\"::/0\"]}]");
        sb.append("}}");
        return sb.toString();
    }

    private static String esc(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    static byte[] publicKey(byte[] secret32) {
        byte[] u = new byte[32];
        u[0] = 9;
        return x25519(secret32, u);
    }

    /** RFC 7748 X25519 with BigInteger (minSdk 29 has no X25519 provider). */
    static byte[] x25519(byte[] scalar, byte[] u) {
        byte[] k = scalar.clone();
        k[0] &= (byte) 248;
        k[31] &= (byte) 127;
        k[31] |= (byte) 64;
        BigInteger p = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
        BigInteger a24 = BigInteger.valueOf(121665);
        byte[] uc = u.clone();
        uc[31] &= (byte) 127;
        BigInteger x1 = decodeLE(uc);
        BigInteger x2 = BigInteger.ONE;
        BigInteger z2 = BigInteger.ZERO;
        BigInteger x3 = x1;
        BigInteger z3 = BigInteger.ONE;
        int swap = 0;
        for (int t = 254; t >= 0; t--) {
            int bit = (k[t >> 3] >> (t & 7)) & 1;
            swap ^= bit;
            if (swap != 0) {
                BigInteger tmp = x2; x2 = x3; x3 = tmp;
                tmp = z2; z2 = z3; z3 = tmp;
            }
            swap = bit;
            BigInteger A = x2.add(z2).mod(p);
            BigInteger AA = A.multiply(A).mod(p);
            BigInteger B = x2.subtract(z2).mod(p);
            BigInteger BB = B.multiply(B).mod(p);
            BigInteger E = AA.subtract(BB).mod(p);
            BigInteger C = x3.add(z3).mod(p);
            BigInteger D = x3.subtract(z3).mod(p);
            BigInteger DA = D.multiply(A).mod(p);
            BigInteger CB = C.multiply(B).mod(p);
            x3 = DA.add(CB).multiply(DA.add(CB)).mod(p);
            BigInteger daCb = DA.subtract(CB).mod(p);
            z3 = x1.multiply(daCb.multiply(daCb).mod(p)).mod(p);
            x2 = AA.multiply(BB).mod(p);
            z2 = E.multiply(AA.add(a24.multiply(E)).mod(p)).mod(p);
        }
        if (swap != 0) {
            BigInteger tmp = x2; x2 = x3; x3 = tmp;
            tmp = z2; z2 = z3; z3 = tmp;
        }
        BigInteger res = x2.multiply(z2.modInverse(p)).mod(p);
        return encodeLE(res);
    }

    private static BigInteger decodeLE(byte[] b) {
        byte[] rev = new byte[b.length];
        for (int i = 0; i < b.length; i++) {
            rev[i] = b[b.length - 1 - i];
        }
        return new BigInteger(1, rev);
    }

    private static byte[] encodeLE(BigInteger v) {
        byte[] be = v.toByteArray();
        byte[] out = new byte[32];
        int srcPos = Math.max(0, be.length - 32);
        int len = Math.min(be.length, 32);
        for (int i = 0; i < len; i++) {
            out[i] = be[be.length - 1 - i];
        }
        // bytes above the significant range stay zero; drop any sign byte
        if (be.length > 32) {
            System.arraycopy(be, srcPos, out, 0, 0);
        }
        return out;
    }
}
