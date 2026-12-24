package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;
import javax.net.ssl.*;
/** Bounded unauthenticated CDN tests; exact static hostname and JS path only. */ final class InstagramCdnAuto {
    static final String HOST = "static.cdninstagram.com";
    static final String UA = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36";
    static final class Choice {
        final int method;
        final String ip, path;
        Choice(int m, String i, String p) {
            method = m;
            ip = i;
            path = p;
            }
        }
    static SSLSocket connect(int port, String ip, String host) throws Exception {
        InetAddress a = InetAddress.getByName(ip);
        if (a.getAddress().length != 4) throw new IOException("IPv4");
        Socket s = PreviewAuto.socks(port);
        try {
            s.setSoTimeout(6500);
            ByteArrayOutputStream r = new ByteArrayOutputStream();
            r.write(new byte[] {
                5, 1, 0, 1 });
            r.write(a.getAddress());
            r.write(new byte[] {
                1, (byte) 187 });
            s.getOutputStream().write(r.toByteArray());
            byte[] h = PreviewAuto.read(s.getInputStream(), 4);
            if (h[ 1] != 0 || h[ 3] != 1) throw new IOException("SOCKS connect");
            PreviewAuto.read(s.getInputStream(), 6);
            SSLSocket t = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(s, host, 443, true);
            t.setSoTimeout(6500);
            SSLParameters p = t.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");
            t.setSSLParameters(p);
            t.startHandshake();
            return t;
            } catch (Exception e) {
            try {
                s.close();
                } catch (Exception ignored) {
                }
            throw e;
            }
        }
    static String header(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int match = 0;
        int[] end = {
            13, 10, 13, 10 };
        while (b.size() < 16384 && match < 4) {
            int c = in.read();
            if (c < 0) break;
            b.write(c);
            match = c == end[ match] ? match + 1 : (c == 13 ? 1 : 0);
            }
        if (match != 4) throw new IOException("headers");
        return b.toString("ISO-8859-1");
        }
    static String discoverPath(int port, String ip) throws Exception {
        try(SSLSocket t = connect(port, ip, "www.instagram.com")) {
            t.getOutputStream().write(("GET / HTTP/1.1\r\nHost: www.instagram.com\r\nUser-Agent: " + UA + "\r\nAccept: text/html\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            InputStream in = t.getInputStream();
            String h = header(in).toLowerCase(Locale.ROOT);
            if (!h.startsWith("http/1.1 200 ") || !h.contains("content-type: text/html")) throw new IOException("HTML unavailable");
            ByteArrayOutputStream data = new ByteArrayOutputStream();
            byte[] b = new byte[ 8192];
            while (data.size() < 1048576) {
                int n = in.read(b, 0, Math.min(b.length, 1048576 - data.size()));
                if (n < 0) break;
                data.write(b, 0, n);
                }
            String html = data.toString("UTF-8");
            Matcher m = Pattern.compile("https://static\\.cdninstagram\\.com(/rsrc\\.php/[A-Za-z0-9_./-]+\\.js)").matcher(html);
            if (!m.find()) throw new IOException("script link not found");
            return m.group(1);
            }
        }
    static void check(int port, String ip, String path) throws Exception {
        if (path == null || !path.matches("/rsrc\\.php/[A-Za-z0-9_./-]+\\.js") || path.length() > 512) throw new IOException("invalid path");
        try(SSLSocket t = connect(port, ip, HOST)) {
            String q = "GET " + path + " HTTP/1.1\r\nHost: " + HOST + "\r\nUser-Agent: " + UA + "\r\nRange: bytes=0-4095\r\nConnection: close\r\n\r\n";
            t.getOutputStream().write(q.getBytes(StandardCharsets.US_ASCII));
            InputStream in = t.getInputStream();
            String h = header(in).toLowerCase(Locale.ROOT);
            if (!(h.startsWith("http/1.1 206 ") || h.startsWith("http/1.0 206 ")) || !h.contains("content-range: bytes 0-4095/") || !h.contains("content-length: 4096")) throw new IOException("unexpected CDN response");
            PreviewAuto.read(in, 4096);
            }
        }
    static Choice select(String bin, String path, PreviewAuto.Reporter reporter) {
        List < String > ips = new ArrayList < > ();
        try {
            for (InetAddress a : PreviewAuto.dns(HOST)) if (a.getAddress().length == 4 && !ips.contains(a.getHostAddress()) && ips.size() < 2) ips.add(a.getHostAddress());
            } catch (Exception ignored) {
            }
        if (!ips.contains("57.144.216.192")) ips.add("57.144.216.192");
        final List < String > candidates = ips;
        ExecutorService pool = Executors.newFixedThreadPool(4);
        List < Future < Choice >> fs = new ArrayList < > ();
        CompletionService < Choice > done = new ExecutorCompletionService < > (pool);
        try {
            for (int i = 0; i < 8; i ++) {
                final int m = i;
                fs.add(done.submit(() -> {
                    Process p = null; try {
                        ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", Integer.toString(22700 + m))); cmd.addAll(Arrays.asList(DiscordMediaAuto.flags(m))); p = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start(); Thread.sleep(250); for (String ip : candidates) {
                            if (Thread.currentThread().isInterrupted()) return null; try {
                                check(22700 + m, ip, path); check(22700 + m, ip, path); return new Choice(m, ip, path); } catch (Exception ignored) {
                                }
                            }
                        return null; } finally {
                        if (p != null) {
                            try {
                                ProcessTermination.stop(p, 400); } catch (Exception ignored) {
                            }
                            }
                        }
                    }));
                }
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(19);
            for (int i = 0; i < fs.size() && !reporter.cancelled(); i ++) {
                long left = end - System.nanoTime();
                if (left <= 0) break;
                Future < Choice > f = done.poll(left, TimeUnit.NANOSECONDS);
                if (f == null) break;
                Choice c = f.get();
                if (c != null) {
                    reporter.log("Instagram CDN: дважды получено по 4096 байт JavaScript, сертификат проверен; браузер не проверен");
                    return c;
                    }
                }
            } catch (Exception ignored) {
            } finally {
            for (Future < Choice > f : fs) f.cancel(true);
            pool.shutdownNow();
            }
        reporter.log("Instagram CDN: проверка не прошла, прежняя конфигурация сохранена");
        return null;
        }
    }
