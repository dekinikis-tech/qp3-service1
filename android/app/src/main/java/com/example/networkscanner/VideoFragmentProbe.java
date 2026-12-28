package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLException;
/**
 * Hard YouTube check through Scout's local HTTP inbound (final chain):
 * fetch a public watch page anonymously (keeping its cookies, like a
 * browser would), extract a googlevideo playback URL from it, then
 * download a large fragment (2 MiB cap, at least 1 MiB must actually
 * arrive). A page response or a 4 KiB image is not accepted as proof
 * that video flows. The signed playback URL and its host are never
 * logged; only stage, status code, byte count and duration are.
 */
final class VideoFragmentProbe {
    private static final String WATCH_URL = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";
    private static final String USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";
    static final int PAGE_MAX = 8 * 1024 * 1024;
    static final int RANGE_MAX = 2 * 1024 * 1024;
    static final int VIDEO_MIN = 1024 * 1024;
    private static final Pattern VIDEO_URL = Pattern.compile("https://[^\"'\\s]+?\\.googlevideo\\.com/videoplayback\\?[^\"'\\s]*");

    static final class Outcome {
        final boolean checked;
        final boolean ok;
        final long bytes;
        final int code;
        final long ms;
        final String stage;
        Outcome(boolean checked, boolean ok, long bytes, int code, long ms, String stage) {
            this.checked = checked;
            this.ok = ok;
            this.bytes = bytes;
            this.code = code;
            this.ms = ms;
            this.stage = stage;
            }
        String describe() {
            if (!checked) return "видео не проверено (" + stage + ")";
            String http = code > 0 ? "HTTP " + code + ", " : "";
            if (ok) return "видео-фрагмент получен: " + http + "получено " + bytes + " байт за " + ms + " мс";
            return "видео-фрагмент НЕ подтверждён: этап " + stage + ", " + http + "получено " + bytes + " байт за " + ms + " мс";
            }
        }

    static boolean videoOk(int code, long bytes) {
        return (code == 206 || code == 200) && bytes >= VIDEO_MIN;
        }

    static String extractVideoUrl(String html) {
        if (html == null) return null;
        String normalized = html.replace("\\/", "/");
        Matcher m = VIDEO_URL.matcher(normalized);
        String fallback = null;
        while (m.find()) {
            String u = unescape(m.group());
            if (fallback == null) fallback = u;
            if (u.contains("itag/18/") || u.contains("itag=18") || u.contains("itag%3D18")) return u;
            }
        return fallback;
        }

    private static String unescape(String u) {
        return u.replace("\\u0026", "&").replace("&amp;", "&");
        }

    private static String readBounded(InputStream in, int max) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int total = 0;
        // Wall-clock cap (96117): a drip-fed page (bytes arriving
        // just inside the per-read timeout) otherwise stretches
        // one probe attempt without bound.
        long deadline = System.nanoTime() + 25000000000L;
        while (total < max) {
            if (System.nanoTime() > deadline) break;
            int n = in.read(buf, 0, Math.min(buf.length, max - total));
            if (n < 0) break;
            if (n == 0) continue;
            total += n;
            out.write(buf, 0, n);
            }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }

    private static String cookieHeader(HttpURLConnection c) {
        try {
            List<String> cookies = c.getHeaderFields().get("Set-Cookie");
            if (cookies == null || cookies.isEmpty()) return null;
            StringBuilder sb = new StringBuilder();
            for (String cookie : cookies) {
                int semi = cookie.indexOf(';');
                String pair = (semi >= 0 ? cookie.substring(0, semi) : cookie).trim();
                if (pair.isEmpty()) continue;
                if (sb.length() > 0) sb.append("; ");
                sb.append(pair);
                }
            return sb.length() > 0 ? sb.toString() : null;
            } catch (Exception ignored) {
            return null;
            }
        }

    static final class FragmentResult {
        int code = -1;
        long bytes = 0;
        boolean timedOut = false;
        boolean failed = false;
        }
    // Per-read timeout for fragment bodies; package-private static
    // so unit tests can shrink it (96113).
    static int fragmentReadTimeoutMs = 10000;

    private static final String MOBILE_WATCH_URL = "https://m.youtube.com/watch?v=dQw4w9WgXcQ";
    private static final String TV_UA = "Mozilla/5.0 (SMART-TV; Linux; Tizen 5.0) AppleWebkit/605.1.15 (KHTML, like Gecko) SamsungBrowser/4.0 TV Safari/605.1.15";
    private static final String ANDROID_UA = "com.google.android.youtube/19.47.53 (Linux; U; Android 11) gzip";
    // Extra probe attempts (mobile-client page, TV-client page) share
    // one per-process budget so multi-attempt fallbacks cannot multiply
    // worst-case startup latency without bound. 96107 audit: the old
    // budget of 2 was spent by the selector-phase probes, leaving every
    // googlevideo A/B candidate desktop-only - i.e. judged on the SABR
    // 403 artifact instead of a real fragment. 6 covers the selector
    // (<=2 probes) plus the A/B initial and candidate probes; extras
    // only run when the desktop attempt already failed.
    private static int extraAttemptsLeft = 6;
    // 96113: the selector phase spends the shared budget before the
    // googlevideo A/B battery starts, leaving every candidate
    // desktop-only. The battery refills before judging candidates.
    static void refillExtraAttempts(int n) {
        if (n > extraAttemptsLeft) extraAttemptsLeft = n;
        }

    // Last playback URL issued by a fetched page (96122): battery
    // candidates reuse it to measure the fragment stage directly
    // without re-fetching www.youtube.com, whose group the
    // googlevideo shape does not affect. Never logged.
    private static String lastFragmentUrl = null;
    private static String lastFragmentCookie = null;
    private static String lastFragmentUa = null;
    private static String lastFragmentReferer = null;
    static boolean hasCachedFragment() {
        return lastFragmentUrl != null;
        }
    // Host of the cached playback URL (96126): flight probes target
    // the rr* host the page actually issued instead of the
    // redirector (app flows receive the 1554-byte flight on rr*
    // hosts while redirector probes got 0 bytes on every hello).
    // The host itself is never logged.
    // Cached issued-request parts for the staged chain probe
    // (96130): {url, cookie, ua, referer}, or null when no
    // playback URL was issued this run. Values stay in-process;
    // only stage outcomes are journaled.
    static String[] cachedFragmentRequest() {
        if (lastFragmentUrl == null) return null;
        return new String[] { lastFragmentUrl, lastFragmentCookie, lastFragmentUa, lastFragmentReferer };
        }
    static String lastFragmentHost() {
        if (lastFragmentUrl == null) return null;
        int schemeEnd = lastFragmentUrl.indexOf("://");
        if (schemeEnd < 0) return null;
        int pathStart = lastFragmentUrl.indexOf('/', schemeEnd + 3);
        if (pathStart < 0) return null;
        String host = lastFragmentUrl.substring(schemeEnd + 3, pathStart);
        return host.isEmpty() ? null : host;
        }
    static Outcome probeCachedFragment(int proxyPort, boolean plainRetry) {
        long started = System.nanoTime();
        if (lastFragmentUrl == null) return new Outcome(false, false, 0, -1, 0, "нет закэшированной ссылки на видео");
        Proxy proxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", proxyPort));
        FragmentResult r;
        try {
            r = fetchFragment(lastFragmentUrl, proxy, lastFragmentCookie, true, lastFragmentUa, lastFragmentReferer);
            } catch (IOException e) {
            return new Outcome(true, false, 0, -1, elapsed(started), "запрос фрагмента видео (по закэшированной ссылке): ошибка " + e.getClass().getSimpleName());
            }
        int code = r.code;
        long bytes = r.bytes;
        String stage = "запрос фрагмента видео (по закэшированной ссылке)" + (r.timedOut ? " (тайм-аут чтения)" : r.failed ? " (ошибка чтения)" : "");
        if (plainRetry && !videoOk(code, bytes)) {
            FragmentResult plain = null;
            try {
                plain = fetchFragment(lastFragmentUrl, proxy, lastFragmentCookie, false, lastFragmentUa, lastFragmentReferer);
                } catch (IOException ignored) {
                }
            if (plain != null && (plain.bytes > bytes || (plain.bytes == bytes && code < 0 && (plain.code == 200 || plain.code == 206)))) {
                code = plain.code;
                bytes = plain.bytes;
                stage = "запрос фрагмента видео без диапазона (по закэшированной ссылке)" + (plain.timedOut ? " (тайм-аут чтения)" : plain.failed ? " (ошибка чтения)" : "");
                }
            }
        return new Outcome(true, videoOk(code, bytes), bytes, code, elapsed(started), stage);
        }

    static FragmentResult fetchFragment(String url, Proxy proxy, String cookie, boolean ranged, String ua, String referer) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection(proxy);
        FragmentResult result = new FragmentResult();
        try {
            c.setConnectTimeout(8000);
            c.setReadTimeout(fragmentReadTimeoutMs);
            c.setUseCaches(false);
            // Same client identity as the page fetch that issued the URL:
            // playback URLs are issued for that client, and a bare Java UA
            // / missing cookies / missing Referer gets an HTTP 403 from
            // googlevideo even when the network path itself is fine.
            c.setRequestProperty("User-Agent", ua);
            c.setRequestProperty("Referer", referer);
            if (cookie != null) c.setRequestProperty("Cookie", cookie);
            if (ranged) c.setRequestProperty("Range", "bytes=0-" + (RANGE_MAX - 1));
            result.code = c.getResponseCode();
            if (result.code == 200 || result.code == 206) {
                try (InputStream in = c.getInputStream()) {
                    byte[] buf = new byte[65536];
                    long fragDeadline = System.nanoTime() + 30000000000L;
                    while (result.bytes < RANGE_MAX) {
                        if (System.nanoTime() > fragDeadline) {
                            result.timedOut = true;
                            break;
                            }
                        int n = in.read(buf, 0, (int) Math.min(buf.length, RANGE_MAX - result.bytes));
                        if (n < 0) break;
                        if (n == 0) continue;
                        result.bytes += n;
                        }
                    }
                }
            return result;
            } catch (SocketTimeoutException e) {
            // Partial transfer is the verdict (96113): the old code
            // let the timeout escape, so attempt() reported the
            // watch-page code (200) and 0 bytes - condemning shapes
            // that may have delivered >= 1 MiB before stalling, and
            // hiding the real stall point in every journal since
            // 96096 ("HTTP 200/0 bytes" on every shape).
            result.timedOut = true;
            return result;
            } catch (IOException e) {
            result.failed = true;
            return result;
            } finally {
            c.disconnect();
            }
        }

    private static Outcome attempt(Proxy proxy, String watchUrl, String ua, long started) {
        String stage = "загрузка страницы видео";
        boolean urlObtained = false;
        long bytes = 0;
        int code = -1;
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(watchUrl).openConnection(proxy);
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            c.setUseCaches(false);
            c.setRequestProperty("User-Agent", ua);
            c.setRequestProperty("Accept-Language", "en-US,en;q=0.9");
            code = c.getResponseCode();
            if (code != 200) return new Outcome(false, false, 0, code, elapsed(started), stage + ": HTTP " + code);
            String cookie = cookieHeader(c);
            stage = "чтение страницы видео";
            String page;
            try (InputStream in = c.getInputStream()) {
                page = readBounded(in, PAGE_MAX);
                }
            c.disconnect();
            c = null;
            stage = "поиск ссылки на видео в странице";
            String url = extractVideoUrl(page);
            if (url == null) return new Outcome(false, false, 0, -1, elapsed(started), "ссылка на видео не найдена в странице");
            urlObtained = true;
            lastFragmentUrl = url;
            lastFragmentCookie = cookie;
            lastFragmentUa = ua;
            lastFragmentReferer = watchUrl;
            stage = "запрос фрагмента видео";
            FragmentResult ranged = fetchFragment(url, proxy, cookie, true, ua, watchUrl);
            code = ranged.code;
            bytes = ranged.bytes;
            String chosenStage = stage + (ranged.timedOut ? " (тайм-аут чтения)" : ranged.failed ? " (ошибка чтения)" : "");
            if (!videoOk(code, bytes)) {
                // Some formats/endpoints reject a Range we did not ask the
                // signature for; a plain capped download is the same proof
                // of sustained transfer. One bounded second attempt only.
                // The better of the two results stands (96113: partial
                // counts are real now - a ranged stall at 900 KB is
                // reported as 900 KB with the fragment's own code).
                FragmentResult plain = fetchFragment(url, proxy, cookie, false, ua, watchUrl);
                if (plain.bytes > bytes || (plain.bytes == bytes && code < 0 && (plain.code == 200 || plain.code == 206))) {
                    code = plain.code;
                    bytes = plain.bytes;
                    chosenStage = "запрос фрагмента видео без диапазона" + (plain.timedOut ? " (тайм-аут чтения)" : plain.failed ? " (ошибка чтения)" : "");
                    }
                }
            return new Outcome(true, videoOk(code, bytes), bytes, code, elapsed(started), chosenStage);
            } catch (SocketTimeoutException e) {
            return new Outcome(urlObtained, false, bytes, code, elapsed(started), "тайм-аут: " + stage);
            } catch (SSLException e) {
            return new Outcome(urlObtained, false, bytes, code, elapsed(started), "ошибка TLS: " + stage);
            } catch (IOException e) {
            String msg = e.getMessage();
            return new Outcome(urlObtained, false, bytes, code, elapsed(started), "ошибка " + e.getClass().getSimpleName() + (msg != null && !msg.isEmpty() ? " (" + (msg.length() > 60 ? msg.substring(0, 60) : msg) + ")" : "") + ": " + stage);
            } catch (Exception e) {
            return new Outcome(urlObtained, false, bytes, code, elapsed(started), "ошибка " + e.getClass().getSimpleName() + ": " + stage);
            } finally {
            if (c != null) c.disconnect();
            }
        }

    static Outcome probe(int proxyPort) {
        return probe(proxyPort, true);
        }
    // allowExtras=false (96118): selector/sweep checks judge on the
    // desktop attempt only - the mobile/TV retries tripled the
    // dead-network cost of every check (~63s in the 96116 journal)
    // without changing verdicts there. The A/B battery keeps extras.
    static Outcome probe(int proxyPort, boolean allowExtras) {
        long started = System.nanoTime();
        Proxy proxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", proxyPort));
        Outcome best = attempt(proxy, WATCH_URL, USER_AGENT, started);
        if (best.ok) return best;
        // Extras exist for the SABR/po_token 403 case (96122):
        // when the desktop attempt already reached the fragment
        // stage and stalled on the network (checked, no HTTP
        // code), mobile/TV replays only re-measure the same cut
        // at ~20s each (96121 battery probe burned 63s).
        boolean wantExtras = !best.checked || best.code == 403;
        // Desktop watch pages increasingly expose only SABR playback URLs
        // that need a po_token computed by browser JS; those answer HTTP
        // 403 to any non-JS client even on a healthy path (a real browser
        // plays through this same chain). The mobile page fetched with an
        // Android-app UA still returns direct formats for many videos, and
        // the same page fetched with a Smart-TV client UA (TV clients
        // historically receive direct formats without a po_token) is
        // another chance.
        // Any one >=1MiB fragment through the chain is the proof; the
        // checked/ok rejection semantics are unchanged for failures.
        if (allowExtras && wantExtras && extraAttemptsLeft > 0) {
            extraAttemptsLeft--;
            Outcome mobile = attempt(proxy, MOBILE_WATCH_URL, ANDROID_UA, started);
            if (mobile.ok || (!best.checked && mobile.checked)) best = mobile;
            }
        if (best.ok) return best;
        if (allowExtras && wantExtras && extraAttemptsLeft > 0) {
            extraAttemptsLeft--;
            Outcome alt = attempt(proxy, WATCH_URL, TV_UA, started);
            if (alt.ok || (!best.checked && alt.checked) || (best.checked && alt.checked && alt.bytes > best.bytes)) best = alt;
            }
        return best;
        }

    private static long elapsed(long started) {
        return (System.nanoTime() - started) / 1000000;
        }
    }
