package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;
/** Experimental public, unauthenticated test. No credentials or cookies retained. */ final class InstagramAuto {
    static final String HOST = "www.instagram.com";
    static final String[] FALLBACK = {
        "57.144.26.34", "57.144.216.34" };
    static final class Choice {
        final int method;
        final String ip;
        Choice(int m, String i) {
            method = m;
            ip = i;
            }
        }
    static void check(int port, String ip) throws Exception {
        InetAddress address = InetAddress.getByName(ip);
        if (address.getAddress().length != 4) throw new IOException("IPv4 required");
        try(Socket s = PreviewAuto.socks(port)) {
            s.setSoTimeout(6500);
            OutputStream out = s.getOutputStream();
            ByteArrayOutputStream req = new ByteArrayOutputStream();
            req.write(new byte[] {
                5, 1, 0, 1 });
            req.write(address.getAddress());
            req.write(new byte[] {
                1, (byte) 187 });
            out.write(req.toByteArray());
            byte[] hdr = PreviewAuto.read(s.getInputStream(), 4);
            if (hdr[ 1] != 0) throw new IOException("SOCKS connect");
            int n = hdr[ 3] == 1 ? 4 : hdr[ 3] == 4 ? 16 : - 1;
            if (n < 0) throw new IOException("SOCKS address");
            PreviewAuto.read(s.getInputStream(), n + 2);
            try(SSLSocket tls = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(s, HOST, 443, false)) {
                tls.setSoTimeout(6500);
                SSLParameters params = tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(params);
                tls.startHandshake();
                String q = "GET / HTTP/1.1\r\nHost: " + HOST + "\r\nAccept: text/html\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36\r\nConnection: close\r\n\r\n";
                tls.getOutputStream().write(q.getBytes(StandardCharsets.US_ASCII));
                InputStream in = tls.getInputStream();
                ByteArrayOutputStream b = new ByteArrayOutputStream();
                int match = 0;
                while (b.size() < 16384 && match < 4) {
                    int c = in.read();
                    if (c < 0) break;
                    b.write(c);
                    int[] term = {
                        13, 10, 13, 10 };
                    match = c == term[ match] ? match + 1 : (c == 13 ? 1 : 0);
                    }
                if (match != 4) throw new IOException("headers incomplete");
                String h = b.toString("ISO-8859-1").toLowerCase(Locale.ROOT);
                if (!(h.startsWith("http/1.1 200 ") || h.startsWith("http/1.0 200 ")) || !h.contains("content-type: text/html")) throw new IOException("unexpected HTTP");
                if (in.read() < 0) throw new IOException("empty body");
                }
            }
        }
    static Choice select(String bin, PreviewAuto.Reporter reporter) {
        List < String > ips = new ArrayList < > ();
        try {
            for (InetAddress a : PreviewAuto.dns(HOST)) if (a.getAddress().length == 4 && !ips.contains(a.getHostAddress()) && ips.size() < 2) ips.add(a.getHostAddress());
            } catch (Exception ignored) {
            }
        for (String ip : FALLBACK) if (!ips.contains(ip)) ips.add(ip);
        final List < String > candidates = ips;
        ExecutorService pool = Executors.newFixedThreadPool(4);
        List < Future < Choice >> fs = new ArrayList < > ();
        CompletionService < Choice > done = new ExecutorCompletionService < > (pool);
        try {
            for (int i = 0; i < 8; i ++) {
                final int m = i;
                fs.add(done.submit(() -> {
                    Process p = null; try {
                        ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", Integer.toString(22500 + m))); cmd.addAll(Arrays.asList(DiscordMediaAuto.flags(m))); p = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start(); Thread.sleep(250); for (String ip : candidates) {
                            if (Thread.currentThread().isInterrupted()) return null; try {
                                check(22500 + m, ip); check(22500 + m, ip); return new Choice(m, ip); } catch (Exception ignored) {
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
                    reporter.log("Instagram: найден ответ HTML и проверен сертификат, способ " + (c.method + 1) + "; браузер не проверен");
                    return c;
                    }
                }
            } catch (Exception ignored) {
            } finally {
            for (Future < Choice > f : fs) f.cancel(true);
            pool.shutdownNow();
            }
        reporter.log("Instagram: HTML не получен, исходные настройки сохранены");
        return null;
        }
    }
