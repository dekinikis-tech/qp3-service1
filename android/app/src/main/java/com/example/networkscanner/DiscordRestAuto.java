package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;
/** Unauthenticated Discord Get Gateway REST probe. Never uses account credentials. */ final class DiscordRestAuto {
    static final String HOST = "discord.com";
    static final int[] METHODS = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        21, 22, 23, 24 };
    static final class Choice {
        final int method;
        final String ip;
        Choice(int m, String i) {
            method = m;
            ip = i;
            }
        }
    static void check(int port, InetAddress ip) throws Exception {
        Socket raw = null;
        for (int i = 0; i < 20; i ++) {
            try {
                raw = PreviewAuto.socks(port);
                break;
                } catch (IOException e) {
                Thread.sleep(100);
                }
            }
        if (raw == null) throw new IOException("proxy");
        try(Socket s = raw) {
            s.setSoTimeout(6000);
            ByteArrayOutputStream req = new ByteArrayOutputStream();
            req.write(new byte[] {
                5, 1, 0, 1 });
            req.write(ip.getAddress());
            req.write(new byte[] {
                1, (byte) 187 });
            s.getOutputStream().write(req.toByteArray());
            byte[] h = PreviewAuto.read(s.getInputStream(), 4);
            if (h[ 1] != 0) throw new IOException("connect");
            int size = h[ 3] == 1 ? 4 : h[ 3] == 4 ? 16 : - 1;
            if (size < 0) throw new IOException("addr");
            PreviewAuto.read(s.getInputStream(), size + 2);
            SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
            try(SSLSocket tls = (SSLSocket) f.createSocket(PreviewAuto.padded(s), HOST, 443, false)) {
                tls.setSoTimeout(6000);
                SSLParameters p = tls.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(p);
                tls.startHandshake();
                String q = "GET /api/v10/gateway HTTP/1.1\r\nHost: discord.com\r\nAccept: application/json\r\nUser-Agent: VPNScoutDiscordReachability/1.0\r\nConnection: close\r\n\r\n";
                tls.getOutputStream().write(q.getBytes(StandardCharsets.US_ASCII));
                InputStream in = tls.getInputStream();
                ByteArrayOutputStream data = new ByteArrayOutputStream();
                byte[] buf = new byte[ 1024];
                int n;
                while (data.size() < 16384 && (n = in.read(buf, 0, Math.min(buf.length, 16384 - data.size()))) > 0) {
                    data.write(buf, 0, n);
                    String text = data.toString("UTF-8");
                    int end = text.indexOf("\r\n\r\n");
                    if (end >= 0 && text.substring(end + 4).contains("wss://") && text.substring(end + 4).contains("\"url\"")) break;
                    }
                String text = data.toString("UTF-8");
                int end = text.indexOf("\r\n\r\n");
                if (end < 0 || !text.startsWith("HTTP/1.1 200 ") || !text.substring(0, end).toLowerCase(Locale.ROOT).contains("content-type: application/json") || !text.substring(end + 4).contains("wss://") || !text.substring(end + 4).contains("\"url\"")) throw new IOException("invalid response");
                }
            }
        }
    static final int PAGE_BYTES = 32768;
    static void readPage(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int state = 0, c;
        while (head.size() < 16384 && (c = in.read()) != - 1) {
            head.write(c);
            state = (state == 0 && c == 13) ? 1 : (state == 1 && c == 10) ? 2 : (state == 2 && c == 13) ? 3 : (state == 3 && c == 10) ? 4 : 0;
            if (state == 4) break;
            }
        if (state != 4) throw new IOException("page headers");
        String h = head.toString("ISO-8859-1").toLowerCase(Locale.ROOT);
        if (!h.startsWith("http/1.1 200 ") || !h.contains("content-type: text/html")) throw new IOException("not html");
        byte[] first = PreviewAuto.read(in, PAGE_BYTES);
        String sample = new String(first, 0, Math.min(first.length, 4096), StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
        if (!sample.contains("<html") && !sample.contains("<!doctype html")) throw new IOException("invalid html");
        }
    static void checkPage(int port, InetAddress ip) throws Exception {
        Socket raw = null;
        for (int i = 0; i < 20; i ++) {
            try {
                raw = PreviewAuto.socks(port);
                break;
                } catch (IOException e) {
                Thread.sleep(100);
                }
            }
        if (raw == null) throw new IOException("proxy");
        try(Socket s = raw) {
            s.setSoTimeout(10000);
            ByteArrayOutputStream req = new ByteArrayOutputStream();
            req.write(new byte[] {
                5, 1, 0, 1 });
            req.write(ip.getAddress());
            req.write(new byte[] {
                1, (byte) 187 });
            s.getOutputStream().write(req.toByteArray());
            byte[] h = PreviewAuto.read(s.getInputStream(), 4);
            if (h[ 1] != 0) throw new IOException("connect");
            int n = h[ 3] == 1 ? 4 : h[ 3] == 4 ? 16 : - 1;
            if (n < 0) throw new IOException("address");
            PreviewAuto.read(s.getInputStream(), n + 2);
            SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
            try(SSLSocket tls = (SSLSocket) f.createSocket(PreviewAuto.padded(s), HOST, 443, false)) {
                tls.setSoTimeout(10000);
                SSLParameters pars = tls.getSSLParameters();
                pars.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(pars);
                tls.startHandshake();
                String q = "GET / HTTP/1.1\r\nHost: discord.com\r\nAccept: text/html\r\nAccept-Encoding: identity\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36\r\nConnection: close\r\n\r\n";
                tls.getOutputStream().write(q.getBytes(StandardCharsets.US_ASCII));
                readPage(tls.getInputStream());
                }
            }
        }
    static boolean verifySaved(String bin, int method, String ip) {
        boolean ok = false;
        for (int m : METHODS) if (m == method) ok = true;
        if (!ok || ip == null || !ip.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) return false;
        Process p = null;
        try {
            ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", "20590"));
            cmd.addAll(Arrays.asList(DiscordMediaAuto.flags(method)));
            p = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start();
            check(20590, InetAddress.getByName(ip));
            checkPage(20590, InetAddress.getByName(ip));
            return true;
            } catch (Exception e) {
            return false;
            } finally {
            if (p != null) {
                try {
                    ProcessTermination.stop(p, 300); } catch (Exception ignored) {
                }
                }
            }
        }
    static Choice select(String bin, PreviewAuto.Reporter r) {
        List < InetAddress > ips;
        try {
            ips = PreviewAuto.dns(HOST);
            } catch (Exception e) {
            r.log("Discord API: DNS не ответил; прежний режим сохранён");
            return null;
            }
        if (r.cancelled()) return null;
        List < Process > procs = new ArrayList < > ();
        List < Future < Choice >> jobs = new ArrayList < > ();
        ExecutorService pool = Executors.newFixedThreadPool(12);
        ExecutorCompletionService < Choice > done = new ExecutorCompletionService < > (pool);
        try {
            final int auxBase = PreviewAuto.auxPortBlock();
            for (int m : METHODS) {
                ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", Integer.toString(auxBase + m)));
                cmd.addAll(Arrays.asList(DiscordMediaAuto.flags(m)));
                procs.add(PreviewAuto.auxStart(cmd));
                }
            { // 96253: verify aux engines actually rose (a silent bind failure used to burn the full 75s)
                java.util.List < Integer > auxPorts = new ArrayList < > ();
                for (int m : METHODS) auxPorts.add(auxBase + m);
                int auxUp = PreviewAuto.awaitAuxCount(procs, auxPorts, 3000);
                if (auxUp < procs.size()) r.log("Discord API: aux-движки поднялись не все: " + auxUp + "/" + procs.size());
                if (auxUp == 0) {
                    r.log("Discord API: aux-движки не поднялись; прежний режим сохранён");
                    return null;
                    }
                }
            for (int i = 0; i < Math.min(8, ips.size()); i ++) for (int m : METHODS) {
                final InetAddress ip = ips.get(i);
                jobs.add(done.submit(() -> {
                    try {
                        check(auxBase + m, ip); checkPage(auxBase + m, ip); return new Choice(m, ip.getHostAddress()); } catch (Exception e) {
                        return null; }
                    }));
                }
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(75);
            for (int i = 0; i < jobs.size(); i ++) {
                if (r.cancelled()) return null;
                long left = end - System.nanoTime();
                if (left <= 0) break;
                Future < Choice > f = done.poll(left, TimeUnit.NANOSECONDS);
                if (f == null) break;
                try {
                    Choice c = f.get();
                    if (c != null) {
                        r.log("Discord: API и 32 КиБ HTML главной страницы получены без авторизации; способ " + (c.method + 1));
                        return c;
                        }
                    } catch (Exception ignored) {
                    }
                }
            r.log("Discord: проверка API и главной страницы не прошла; прежний режим сохранён");
            return null;
            } catch (Exception e) {
            r.log("Discord API: ошибка подбора; прежний режим сохранён");
            return null;
            } finally {
            for (Future < Choice > f : jobs) f.cancel(true);
            pool.shutdownNow();
            for (Process p : procs) PreviewAuto.auxStop(p);
            }
        }
    }
