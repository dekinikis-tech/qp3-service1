package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLException;
/**
 * Hard YouTube check through Scout's local HTTP inbound (final chain):
 * fetch a public watch page anonymously, extract a googlevideo playback
 * URL from it, then download a large ranged fragment (2 MiB requested,
 * at least 1 MiB must actually arrive). A page response or a 4 KiB image
 * is not accepted as proof that video flows. The signed playback URL and
 * its host are never logged; only stage, byte count and duration are.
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
        return code == 206 && bytes >= VIDEO_MIN;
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
        while (total < max) {
            int n = in.read(buf, 0, Math.min(buf.length, max - total));
            if (n < 0) break;
            if (n == 0) continue;
            total += n;
            out.write(buf, 0, n);
            }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }

    static Outcome probe(int proxyPort) {
        long started = System.nanoTime();
        String stage = "загрузка страницы видео";
        boolean urlObtained = false;
        long bytes = 0;
        int code = -1;
        Proxy proxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", proxyPort));
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(WATCH_URL).openConnection(proxy);
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            c.setUseCaches(false);
            c.setRequestProperty("User-Agent", USER_AGENT);
            c.setRequestProperty("Accept-Language", "en-US,en;q=0.9");
            code = c.getResponseCode();
            if (code != 200) return new Outcome(false, false, 0, code, elapsed(started), stage + ": HTTP " + code);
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
            stage = "запрос фрагмента видео";
            c = (HttpURLConnection) new URL(url).openConnection(proxy);
            c.setConnectTimeout(8000);
            c.setReadTimeout(10000);
            c.setUseCaches(false);
            c.setRequestProperty("Range", "bytes=0-" + (RANGE_MAX - 1));
            code = c.getResponseCode();
            if (code == 206) {
                stage = "чтение фрагмента видео";
                try (InputStream in = c.getInputStream()) {
                    byte[] buf = new byte[65536];
                    while (bytes < RANGE_MAX) {
                        int n = in.read(buf, 0, (int) Math.min(buf.length, RANGE_MAX - bytes));
                        if (n < 0) break;
                        if (n == 0) continue;
                        bytes += n;
                        }
                    }
                }
            return new Outcome(true, videoOk(code, bytes), bytes, code, elapsed(started), stage);
            } catch (SocketTimeoutException e) {
            return new Outcome(urlObtained, false, bytes, code, elapsed(started), "тайм-аут: " + stage);
            } catch (SSLException e) {
            return new Outcome(urlObtained, false, bytes, code, elapsed(started), "ошибка TLS: " + stage);
            } catch (IOException e) {
            return new Outcome(urlObtained, false, bytes, code, elapsed(started), "ошибка " + e.getClass().getSimpleName() + ": " + stage);
            } catch (Exception e) {
            return new Outcome(urlObtained, false, bytes, code, elapsed(started), "ошибка " + e.getClass().getSimpleName() + ": " + stage);
            } finally {
            if (c != null) c.disconnect();
            }
        }

    private static long elapsed(long started) {
        return (System.nanoTime() - started) / 1000000;
        }
    }
