package com.example.networkscanner;
import java.io.*;
import java.net.*;
import javax.net.ssl.SSLException;
/** Public endpoints only, no account, no response content or IP addresses logged. */ final class ChainDiagnostics {
    interface Reporter {
        void log(String text);
        boolean active();
        // 96234: fired once after the three Discord Итог probes;
        // default no-op for other reporters.
        default void onDiscordProbes(boolean pageOk, boolean gatewayOk, boolean imageOk) { }
        }
    static void start(Reporter r) {
        Thread worker = new Thread(() -> {
            if (!r.active()) return; // One request at a time to avoid six tests competing for slow cellular DNS.
            String direct = directControl(); if (r.active()) r.log("После VPN · прямая проверка приложения вне туннеля: " + direct + "; приложения через VPN не проверены"); test(r, "Проверочный интернет", "https://www.gstatic.com/generate_204", 204, false, 0); test(r, "YouTube страница", "https://www.youtube.com/", 200, true, 128); videoTest(r); boolean pageOk = test(r, "Discord страница", "https://discord.com/", 200, true, 128); boolean gwOk = test(r, "Discord Gateway API", "https://discord.com/api/v10/gateway", 200, true, 128); boolean imgOk = test(r, "Discord изображение", "https://media.discordapp.net/stickers/1216467563744198836.gif", 200, true, 65536); if (r.active()) r.onDiscordProbes(pageOk, gwOk, imgOk); for (String host : new String[] {
                "www.youtube.com", "discord.com" }) {
                if (!r.active()) return; String result; try {
                    java.util.List < InetAddress > list = PreviewAuto.dns(host); result = list.isEmpty() ? "нет IPv4-ответа" : "получено записей: " + list.size(); } catch (java.net.SocketTimeoutException e) {
                    result = "тайм-аут"; } catch (Exception e) {
                    result = "ошибка " + e.getClass().getSimpleName(); }
                if (r.active()) r.log("DNS через Xray · " + host + ": " + result + "; адреса не записываются"); }
            }, "scout-postvpn-check");
        worker.setDaemon(true);
        worker.start();
        }
    static boolean test(Reporter r, String label, String url, int expected, boolean body, int minBody) {
        if (!r.active()) return false;
        String result = check(url, expected, body, 19992, minBody);
        boolean ok = passed(result);
        if (r.active()) r.log("Итог Xray→ByeDPI · " + label + ": " + result + "; не проверка приложения или голоса");
        return ok;
        }
    static boolean passed(String result) {
        return (result.startsWith("HTTP 200") || result.startsWith("HTTP 206")) && !result.contains("недостаточно данных") && !result.contains("пустое тело");
        }
    static void videoTest(Reporter r) {
        if (!r.active()) return;
        VideoFragmentProbe.Outcome v = VideoFragmentProbe.probe(19992);
        if (r.active()) r.log("Итог Xray→ByeDPI · YouTube видео: " + v.describe() + "; не проверка приложения YouTube");
        }
    // IP-first direct check (96087): HttpURLConnection resolves
    // DNS without any timeout, and one hung resolver ate ~90s of
    // the 96086 startup before preliminary selection even began.
    // 1.1.1.1 is a stable anycast address; cp.cloudflare.com is
    // the SNI/cert it serves for generate_204. Falls through to
    // the URL version when the IP path is blocked or errors.
    private static String directByIp() throws Exception {
        try(Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress("1.1.1.1", 443), 5000);
            sock.setSoTimeout(5000);
            javax.net.ssl.SSLSocket ssl = (javax.net.ssl.SSLSocket) ((javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault()).createSocket(sock, "cp.cloudflare.com", 443, false);
            try {
                ssl.setSoTimeout(5000);
                javax.net.ssl.SSLParameters params = ssl.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                ssl.setSSLParameters(params);
                ssl.startHandshake();
                ssl.getOutputStream().write("GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                ssl.getOutputStream().flush();
                java.io.ByteArrayOutputStream line = new java.io.ByteArrayOutputStream();
                java.io.InputStream in = ssl.getInputStream();
                int c, guard = 0;
                while ((c = in.read()) >= 0 && c != '\n' && ++guard < 512) line.write(c);
                String status = line.toString("ISO-8859-1").trim();
                return status.startsWith("HTTP") ? status : "ответ: " + status;
                } finally {
                try { ssl.close(); } catch (Exception ignored) { }
                }
            }
        }
    static String directControl() {
        try {
            String byIp = directByIp();
            if (byIp.startsWith("HTTP")) return byIp;
            } catch (Exception ignored) {
            }
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL("https://www.gstatic.com/generate_204").openConnection(Proxy.NO_PROXY);
            c.setConnectTimeout(6000);
            c.setReadTimeout(6000);
            c.setInstanceFollowRedirects(false);
            c.setRequestProperty("Cache-Control", "no-cache");
            return "HTTP " + c.getResponseCode();
            } catch (SocketTimeoutException e) {
            return "тайм-аут";
            } catch (IOException e) {
            return "ошибка " + e.getClass().getSimpleName();
            } finally {
            if (c != null) c.disconnect();
            }
        }
    static String redirectKind(String original, String location) {
        if (location == null || location.trim().isEmpty()) return "адрес отсутствует";
        try {
            URL dest = new URL(new URL(original), location);
            if (!"https".equalsIgnoreCase(dest.getProtocol())) return "не HTTPS";
            String host = dest.getHost().toLowerCase(java.util.Locale.ROOT);
            String src = new URL(original).getHost();
            if (host.equalsIgnoreCase(src)) return "тот же домен";
            if (host.equals("youtube.com") || host.endsWith(".youtube.com") || host.equals("google.com") || host.endsWith(".google.com")) return "домен YouTube/Google";
            return "другой домен";
            } catch (Exception ignored) {
            return "некорректный адрес";
            }
        }
    static String check(String url, int expected, boolean needBody, int proxyPort, int minBody) {
        HttpURLConnection c = null;
        long started = System.nanoTime();
        String phase = "соединение/HTTPS";
        try {
            c = (HttpURLConnection) new URL(url).openConnection(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", proxyPort)));
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            c.setInstanceFollowRedirects(false);
            c.setRequestProperty("Cache-Control", "no-cache");
            if (needBody) c.setRequestProperty("Range", "bytes=0-262143");
            int code = c.getResponseCode();
            if (code >= 300 && code < 400) return "HTTP " + code + ", перенаправление: " + redirectKind(url, c.getHeaderField("Location")) + "; адрес не записан, конечная страница не проверена";
            if (code != expected && !(expected == 200 && code == 206)) return "HTTP " + code + ", ожидался " + expected + " или частичный ответ";
            int count = 0;
            boolean eof = false;
            if (needBody) {
                phase = "чтение тела";
                int cap = Math.max(minBody, 65536);
                try(InputStream in = c.getInputStream()) {
                    byte[] buf = new byte[ 1024];
                    while (count < cap) {
                        int n = in.read(buf, 0, Math.min(buf.length, cap - count));
                        if (n < 0) { eof = true; break; }
                        if (n == 0) continue;
                        count += n;
                        }
                    }
                if (count == 0) return "HTTP " + code + ", пустое тело";
                if (count < minBody && !eof) return "HTTP " + code + ", получено только " + count + " байт; для подтверждения недостаточно данных";
                }
            long ms = (System.nanoTime() - started) / 1000000;
            return "HTTP " + code + (needBody ? ", получено " + count + " байт" + (eof ? " (поток завершён)" : "") : "") + ", " + ms + " мс";
            } catch (SocketTimeoutException e) {
            return "тайм-аут: " + phase;
            } catch (SSLException e) {
            return "ошибка TLS: " + phase;
            } catch (UnknownHostException e) {
            return "ошибка DNS";
            } catch (ConnectException e) {
            return "ошибка локального соединения/прокси";
            } catch (IOException e) {
            return "ошибка ввода-вывода (" + e.getClass().getSimpleName() + "): " + phase;
            } catch (Exception e) {
            return "ошибка " + e.getClass().getSimpleName() + ": " + phase;
            } finally {
            if (c != null) c.disconnect();
            }
        }
    }
