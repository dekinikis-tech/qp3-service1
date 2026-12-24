package com.example.networkscanner;
import java.net.*;
import java.util.*;
import org.json.*;
/** Research only: /96 network-provided NAT64. Does not discover or verify a network. */ final class Nat64Direct {
    static final Set < String > TARGETS = Collections.unmodifiableSet(new HashSet < > (Arrays.asList("149.154.175.50", "149.154.167.51", "95.161.76.100", "149.154.175.100", "149.154.167.91", "149.154.171.5", "91.108.56.130", "149.154.167.50")));
    static byte[] prefix(String input, int bits) throws Exception {
        if (bits != 96 || input == null || input.indexOf(':') < 0 || input.indexOf('%') >= 0 || !input.matches("[0-9A-Fa-f:.]+")) throw new IllegalArgumentException("not a /96 IPv6 literal");
        InetAddress a = InetAddress.getByName(input);
        if (!(a instanceof Inet6Address)) throw new IllegalArgumentException("not IPv6");
        byte[] p = a.getAddress();
        if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isMulticastAddress()) throw new IllegalArgumentException("invalid prefix");
        for (int i = 12; i < 16; i ++) if (p[ i] != 0) throw new IllegalArgumentException("host bits must be zero");
        return p;
        }
    static String synth(String pref, int bits, String v4) throws Exception {
        if (!TARGETS.contains(v4)) throw new IllegalArgumentException("not a whitelisted Telegram IP");
        byte[] p = prefix(pref, bits), v = InetAddress.getByName(v4).getAddress();
        if (v.length != 4) throw new IllegalArgumentException("not IPv4");
        System.arraycopy(v, 0, p, 12, 4);
        InetAddress a = Inet6Address.getByAddress(null, p, - 1);
        return a.getHostAddress();
        }
    static JSONObject configure(String raw, String pref, int bits, List < String > ips) throws Exception {
        prefix(pref, bits);
        if (ips == null || ips.size() > TARGETS.size()) throw new IllegalArgumentException("too many");
        JSONObject cfg = new JSONObject(raw);
        if (ips.isEmpty()) return cfg;
        JSONArray outs = cfg.getJSONArray("outbounds");
        JSONObject upstream = outs.getJSONObject(0), srv = upstream.getJSONObject("settings").getJSONArray("servers").getJSONObject(0);
        if (!"socks".equals(upstream.optString("protocol")) || !"127.0.0.1".equals(srv.optString("address")) || srv.optInt("port") != 19993) throw new IllegalArgumentException("wrong upstream");
        Set < String > tags = new HashSet < > (), used = new HashSet < > ();
        for (int k = 0; k < outs.length(); k ++) {
            String tag = outs.getJSONObject(k).optString("tag", "");
            if (!tag.isEmpty() && !tags.add(tag)) throw new IllegalArgumentException("duplicate tags");
            }
        String up = upstream.optString("tag", "");
        if (up.isEmpty()) {
            up = "nat64-lab-upstream";
            if (!tags.add(up)) throw new IllegalArgumentException("tag collision");
            upstream.put("tag", up);
            }
        JSONArray old = cfg.getJSONObject("routing").getJSONArray("rules"), rules = new JSONArray();
        int n = 0;
        for (String ip : ips) {
            if (!used.add(ip)) throw new IllegalArgumentException("duplicate IP");
            String target = synth(pref, bits, ip);
            String tag = "nat64-lab-" + n ++;
            if (!tags.add(tag)) throw new IllegalArgumentException("tag collision");
            outs.put(new JSONObject().put("tag", tag).put("protocol", "freedom").put("settings", new JSONObject().put("redirect", "[" + target + "]:443")).put("streamSettings", new JSONObject().put("sockopt", new JSONObject().put("dialerProxy", up))));
            rules.put(new JSONObject().put("type", "field").put("network", "tcp").put("port", "443").put("inboundTag", new JSONArray().put("tun-socks")).put("ip", new JSONArray().put(ip + "/32")).put("outboundTag", tag));
            }
        for (int i = 0; i < old.length(); i ++) rules.put(old.get(i));
        cfg.getJSONObject("routing").put("rules", rules);
        return cfg;
        }
    }
