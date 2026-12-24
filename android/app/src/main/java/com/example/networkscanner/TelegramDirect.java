package com.example.networkscanner;
import java.util.*;
import java.util.concurrent.*;
import org.json.*;
/** Experimental startup-only, DC2 bootstrap addresses from official Telegram client. */ final class TelegramDirect {
    static final String[] IP = {
        "149.154.167.51", "95.161.76.100", "149.154.167.50" };
    interface Probe {
        void check(String ip, PreviewAuto.ProbeGroup group) throws Exception;
        }
    interface Reporter {
        boolean cancelled();
        void log(String s);
        }
    static final class Route {
        final String from, to;
        Route(String f, String t) {
            from = f;
            to = t;
            }
        }
    static int classify(Probe p, String ip, PreviewAuto.ProbeGroup g) throws InterruptedException {
        int passes = 0, fails = 0;
        for (int i = 0; i < 2; i ++) {
            if (g.isClosed() || Thread.currentThread().isInterrupted()) throw new InterruptedException();
            try {
                p.check(ip, g);
                passes ++;
                } catch (TelegramAuto.ProbeFailure e) {
                if (e.phase == 1 || e.phase == 3) fails ++;
                else return 0;
                } catch (InterruptedException e) {
                throw e;
                } catch (Exception e) {
                return 0;
                }
            }
        return passes == 2 ? 1 : fails == 2 ? - 1 : 0;
        }
    static List < Route > select(Probe p, Reporter r, long millis) {
        PreviewAuto.ProbeGroup group = new PreviewAuto.ProbeGroup();
        ExecutorService pool = Executors.newFixedThreadPool(IP.length);
        List < Future < Integer >> jobs = new ArrayList < > ();
        int[] state = new int[ IP.length];
        try {
            for (String ip : IP) jobs.add(pool.submit(() -> classify(p, ip, group)));
            long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
            for (int i = 0; i < jobs.size(); i ++) {
                while (!r.cancelled()) {
                    long left = end - System.nanoTime();
                    if (left <= 0) break;
                    try {
                        state[ i] = jobs.get(i).get(Math.min(TimeUnit.NANOSECONDS.toMillis(left) + 1, 200), TimeUnit.MILLISECONDS);
                        break;
                        } catch (TimeoutException e) {
                        } catch (Exception e) {
                        break;
                        }
                    }
                }
            if (r.cancelled()) return Collections.emptyList();
            List < Route > result = new ArrayList < > ();
            for (int i = 0; i < IP.length; i ++) if (state[ i] < 0) for (int j = 0; j < IP.length; j ++) if (state[ j] > 0 && i != j) {
                result.add(new Route(IP[ i], IP[ j]));
                break;
                }
            r.log("Telegram DC2: подтверждено " + count(state, 1) + ", непрошедших " + count(state, - 1) + ", незавершённых/неясных " + count(state, 0) + "; проверка без аккаунта");
            return result;
            } finally {
            group.close();
            for (Future < Integer > f : jobs) f.cancel(true);
            pool.shutdownNow();
            }
        }
    static int count(int[] a, int n) {
        int c = 0;
        for (int x : a) if (x == n) c ++;
        return c;
        }
    static JSONObject configure(String original, List < Route > routes) throws Exception {
        JSONObject cfg = new JSONObject(original);
        JSONArray outs = cfg.getJSONArray("outbounds");
        JSONObject socks = outs.getJSONObject(0);
        JSONObject srv = socks.getJSONObject("settings").getJSONArray("servers").getJSONObject(0);
        if (!"socks".equals(socks.optString("protocol")) || !"127.0.0.1".equals(srv.optString("address")) || srv.optInt("port") != 19993) throw new IllegalArgumentException("upstream");
        HashSet < String > tags = new HashSet < > (), origins = new HashSet < > ();
        for (int i = 0; i < outs.length(); i ++) {
            String t = outs.getJSONObject(i).optString("tag", "");
            if (!t.isEmpty() && !tags.add(t)) throw new IllegalArgumentException("tag");
            }
        String upstream = socks.optString("tag", "");
        if (upstream.isEmpty()) {
            upstream = "scout-dc2-upstream";
            if (!tags.add(upstream)) throw new IllegalArgumentException("tag");
            socks.put("tag", upstream);
            }
        JSONArray old = cfg.getJSONObject("routing").getJSONArray("rules"), rules = new JSONArray();
        int i = 0;
        for (Route v : routes) {
            if (v == null || !Arrays.asList(IP).contains(v.from) || !Arrays.asList(IP).contains(v.to) || v.from.equals(v.to) || !origins.add(v.from)) throw new IllegalArgumentException("route");
            String tag = "scout-dc2-" + (i ++);
            if (!tags.add(tag)) throw new IllegalArgumentException("tag");
            outs.put(new JSONObject().put("tag", tag).put("protocol", "freedom").put("settings", new JSONObject().put("redirect", v.to + ":443")).put("streamSettings", new JSONObject().put("sockopt", new JSONObject().put("dialerProxy", upstream))));
            rules.put(new JSONObject().put("type", "field").put("network", "tcp").put("port", "443").put("inboundTag", new JSONArray().put("tun-socks")).put("ip", new JSONArray().put(v.from + "/32")).put("outboundTag", tag));
            }
        for (int k = 0; k < old.length(); k ++) rules.put(old.get(k));
        cfg.getJSONObject("routing").put("rules", rules);
        return cfg;
        }
    }
