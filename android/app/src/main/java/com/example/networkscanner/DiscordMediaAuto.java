package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;
/** Unauthenticated Discord Get Gateway REST probe. Never uses account credentials. */ final class DiscordMediaAuto {
    static final String HOST = "media.discordapp.net";
    static final int[] METHODS = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    static final int TARGET_BYTES = 131072, MAX_TRIALS = 26;
    static String[] flags(int n) {
        if (n < 6) return PreviewAuto.flags(n);
        switch (n) {
            case 6 : return new String[] {
                "--oob", "1", "--tlsrec", "-5+se" };
            case 7 : return new String[] {
                "--split", "0+sm" };
            case 8 : return new String[] {
                "--tlsrec", "0+sm" };
            case 9 : return new String[] {
                "--disorder", "1" };
            case 10 : return new String[] {
                "--disorder", "1", "--disorder", "0+sm" };
            case 11 : return new String[] {
                "--disoob", "1", "--disorder", "3+s" };
            case 12 : return new String[] {
                "--oob", "1", "--disorder", "1", "--tlsrec", "1+s" };
            case 13 : return new String[] {
                "--oob", "1", "--disorder", "1", "--tlsrec", "1+s", "--split", "1+s" };
            case 14 : return new String[] {
                "--disorder", "1", "--oob", "1", "--tlsrec", "1+s" };
            case 15 : return new String[] {
                "--oob", "1", "--tlsrec", "1+s", "--disorder", "1" };
            case 16 : return new String[] {
                "--oob", "1", "--disorder", "1", "--tlsrec", "3+s" };
            case 17 : return new String[] {
                "--disoob", "1", "--oob", "1", "--tlsrec", "1+s" };
            case 18 : return new String[] {
                "--oob", "1", "--disorder", "1", "--tlsrec", "1+s", "--disorder", "0+sm" };
            case 19 : return new String[] {
                "--split", "1+s", "--oob", "1", "--disorder", "1", "--tlsrec", "1+s" };
            case 20 : return new String[] {
                "--oob", "1", "--disorder", "3+s", "--tlsrec", "1+s" };
            // 96262: disoob trickle + rcvbuf window ladder for the
            // REST select (21 mirrors the current REST pin exactly).
            // The shared table previously held desync-only forms;
            // every REST-family success on record (96208/96217 page
            // 65536B, 96215 gateway trickle) carried an rcvbuf
            // window - the aux REST select could never validate
            // the pin family because it was never in its table.
            case 21 : return new String[] {
                "-q1+s", "-s25+s", "-o5+s", "--rcvbuf", "256:2048" };
            case 22 : return new String[] {
                "-q1+s", "-s25+s", "-o5+s", "--rcvbuf", "256:256" };
            case 23 : return new String[] {
                "-q1+s", "-s25+s", "-o5+s", "--rcvbuf", "256:1024" };
            case 24 : return new String[] {
                "-q1+s", "-s25+s", "-o5+s", "--rcvbuf", "256:4096" };
            // 96265: WebView REST ladder candidates (see
            // VpnTunnelService.restLadder). 25 = current pin
            // (clean disoob, no rcvbuf); 26 = window opens fully
            // after 2049B (96208 form).
            case 25 : return new String[] {
                "-q1+s", "-s25+s", "-o5+s" };
            case 26 : return new String[] {
                "-q1+s", "-s25+s", "-o5+s", "--rcvbuf", "256:131072" };
            default : throw new IllegalArgumentException("method");
            }
        }
    static final class Choice {
        final int method;
        final String ip;
        Choice(int m, String i) {
            method = m;
            ip = i;
            }
        }
    static void check(int port, InetAddress ip) throws Exception {
        checkHost(port, ip, HOST);
        }
    static void checkHost(int port, InetAddress ip, String host) throws Exception {
        if (!HOST.equals(host) && !"cdn.discordapp.com".equals(host)) throw new IOException("unsupported host");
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
            int size = h[ 3] == 1 ? 4 : h[ 3] == 4 ? 16 : - 1;
            if (size < 0) throw new IOException("addr");
            PreviewAuto.read(s.getInputStream(), size + 2);
            SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
            try(SSLSocket tls = (SSLSocket) f.createSocket(PreviewAuto.padded(s), host, 443, false)) {
                tls.setSoTimeout(10000);
                SSLParameters p = tls.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(p);
                tls.startHandshake();
                String q = "GET /stickers/1216467563744198836.gif HTTP/1.1\r\nHost: " + host + "\r\nAccept: image/gif\r\nRange: bytes=0-131071\r\nConnection: close\r\n\r\n";
                tls.getOutputStream().write(q.getBytes(StandardCharsets.US_ASCII));
                InputStream in = tls.getInputStream();
                ByteArrayOutputStream head = new ByteArrayOutputStream();
                while (head.size() < 8192) {
                    int ch = in.read();
                    if (ch < 0) throw new IOException("header eof");
                    head.write(ch);
                    byte[] v = head.toByteArray();
                    int n = v.length;
                    if (n >= 4 && v[ n - 4] == 13 && v[ n - 3] == 10 && v[ n - 2] == 13 && v[ n - 1] == 10) break;
                    }
                String text = head.toString("ISO-8859-1").toLowerCase(Locale.ROOT);
                if (!(text.startsWith("http/1.1 200 ") || text.startsWith("http/1.1 206 ")) || !text.contains("content-type: image/gif")) throw new IOException("invalid response");
                if (!text.contains("content-range: bytes 0-131071/") || !text.contains("content-length: 131072")) throw new IOException("range not supported");
                readGif(in);
                }
            }
        }
    static int readGif(InputStream in) throws IOException {
        byte[] magic = PreviewAuto.read(in, 6);
        if (!new String(magic, StandardCharsets.US_ASCII).startsWith("GIF8")) throw new IOException("not GIF");
        byte[] buf = new byte[ 8192];
        int total = 6;
        while (total < TARGET_BYTES) {
            int n = in.read(buf, 0, Math.min(buf.length, TARGET_BYTES - total));
            if (n < 0) throw new EOFException("short GIF");
            if (n == 0) continue;
            total += n;
            }
        return total;
        }
    static void checkTwice(int port, InetAddress ip, String host) throws Exception {
        checkHost(port, ip, host);
        checkHost(port, ip, host);
        }
    static Choice selectCdn(String bin, Choice media, PreviewAuto.Reporter r) {
        if (r.cancelled()) return null;
        List < InetAddress > ips = new ArrayList < > ();
        try {
            for (InetAddress ip : PreviewAuto.dns("cdn.discordapp.com")) if (!ips.contains(ip) && ips.size() < 4) ips.add(ip);
            } catch (Exception ignored) {
            }
        if (media != null) try {
            InetAddress ip = InetAddress.getByName(media.ip);
            if (!ips.contains(ip)) ips.add(ip);
            } catch (Exception ignored) {
            }
        // Candidate addresses from Zapret's hosts file; TLS and actual content are verified before use.
        for (String value : new String[] {
            "162.159.138.232", "162.159.137.232", "162.159.128.233", "162.159.135.232" }) try {
            InetAddress ip = InetAddress.getByName(value);
            if (!ips.contains(ip)) ips.add(ip);
            } catch (Exception ignored) {
            }
        if (ips.isEmpty()) {
            r.log("Discord CDN: нет адресов для проверки");
            return null;
            }
        r.log("Discord CDN: отдельный подбор до 13 способов и " + ips.size() + " адресов, по 2×128 КиБ; запуск может занять до 75 секунд");
        List < Process > procs = new ArrayList < > ();
        ExecutorService pool = Executors.newFixedThreadPool(6);
        List < Future < Choice >> jobs = new ArrayList < > ();
        ExecutorCompletionService < Choice > done = new ExecutorCompletionService < > (pool);
        try {
            for (int m : METHODS) {
                ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", Integer.toString(20700 + m)));
                cmd.addAll(Arrays.asList(flags(m)));
                procs.add(new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start());
                }
            List < Integer > order = new ArrayList < > ();
            for (int m : METHODS) if (m != 5) order.add(m);
            order.add(5);
            for (int round = 0; round < Math.min(2, ips.size()); round ++) for (int k = 0; k < order.size() && jobs.size() < MAX_TRIALS; k ++) {
                final int method = order.get(k);
                final InetAddress ip = ips.get((k + round) % ips.size());
                jobs.add(done.submit(() -> {
                    try {
                        checkTwice(20700 + method, ip, "cdn.discordapp.com"); return new Choice(method, ip.getHostAddress()); } catch (Exception e) {
                        return null; }
                    }));
                }
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(75);
            int completed = 0;
            while (completed < jobs.size() && !r.cancelled()) {
                long left = end - System.nanoTime();
                if (left <= 0) break;
                Future < Choice > f = done.poll(Math.min(left, TimeUnit.SECONDS.toNanos(1)), TimeUnit.NANOSECONDS);
                if (f == null) continue;
                completed ++;
                Choice c = f.get();
                if (c != null) {
                    r.log("Discord CDN: дважды получено по 131072 байт GIF, отдельный способ " + (c.method + 1) + " и адрес проверены");
                    return c;
                    }
                }
            r.log("Discord CDN: отдельный подбор не прошёл; прежний DNS и правило CDN сохранены");
            return null;
            } catch (Exception e) {
            r.log("Discord CDN: ошибка проверки; прежний режим сохранён");
            return null;
            } finally {
            for (Future < Choice > f : jobs) f.cancel(true);
            pool.shutdownNow();
            for (Process p : procs) PreviewAuto.auxStop(p);
            }
        }
    static boolean verifySaved(String bin, int method, String ip) {
        boolean ok = false;
        for (int m : METHODS) if (m == method) ok = true;
        if (!ok || ip == null || !ip.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) return false;
        Process p = null;
        try {
            ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", "20690"));
            cmd.addAll(Arrays.asList(flags(method)));
            p = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start();
            checkTwice(20690, InetAddress.getByName(ip), HOST);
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
        List < InetAddress > ips = new ArrayList < > ();
        for (String host : new String[] {
            HOST, "cdn.discordapp.com", "discord.com" }) {
            if (r.cancelled()) return null;
            try {
                List < InetAddress > found = PreviewAuto.dns(host);
                for (int i = 0; i < Math.min(4, found.size()); i ++) if (!ips.contains(found.get(i))) ips.add(found.get(i));
                } catch (Exception ignored) {
                }
            }
        if (ips.isEmpty()) {
            r.log("Discord медиа: DNS не ответил; прежний режим сохранён");
            return null;
            }
        r.log("Discord медиа: проверяю адреса Discord с сертификатом media.discordapp.net, адресов: " + ips.size() + ", до 13 способов, по 2×128 КиБ");
        if (r.cancelled()) return null;
        List < Process > procs = new ArrayList < > ();
        List < Future < Choice >> jobs = new ArrayList < > ();
        ExecutorService pool = Executors.newFixedThreadPool(6);
        ExecutorCompletionService < Choice > done = new ExecutorCompletionService < > (pool);
        try {
            final int auxBase = PreviewAuto.auxPortBlock();
            for (int m : METHODS) {
                ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", Integer.toString(auxBase + m)));
                cmd.addAll(Arrays.asList(flags(m)));
                procs.add(PreviewAuto.auxStart(cmd));
                }
            { // 96253: verify aux engines actually rose (a silent bind failure used to burn the full 75s)
                java.util.List < Integer > auxPorts = new ArrayList < > ();
                for (int m : METHODS) auxPorts.add(auxBase + m);
                int auxUp = PreviewAuto.awaitAuxCount(procs, auxPorts, 3000);
                if (auxUp < procs.size()) r.log("Discord медиа: aux-движки поднялись не все: " + auxUp + "/" + procs.size());
                if (auxUp == 0) {
                    r.log("Discord медиа: aux-движки не поднялись; прежний режим сохранён");
                    return null;
                    }
                }
            List < Integer > order = new ArrayList < > ();
            for (int m : METHODS) if (m != 5) order.add(m);
            order.add(5);
            for (int round = 0; round < Math.min(2, ips.size()); round ++) for (int k = 0; k < order.size() && jobs.size() < MAX_TRIALS; k ++) {
                final int method = order.get(k);
                final InetAddress ip = ips.get((k + round) % ips.size());
                jobs.add(done.submit(() -> {
                    try {
                        checkTwice(auxBase + method, ip, HOST); return new Choice(method, ip.getHostAddress()); } catch (Exception e) {
                        return null; }
                    }));
                }
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(75);
            int completed = 0;
            while (completed < jobs.size()) {
                if (r.cancelled()) return null;
                long left = end - System.nanoTime();
                if (left <= 0) break;
                Future < Choice > f = done.poll(Math.min(left, TimeUnit.SECONDS.toNanos(1)), TimeUnit.NANOSECONDS);
                if (f == null) continue;
                completed ++;
                try {
                    Choice c = f.get();
                    if (c != null) {
                        r.log("Discord медиа: дважды получено по 131072 байт публичной GIF без авторизации; способ " + (c.method + 1));
                        return c;
                        }
                    } catch (Exception ignored) {
                    }
                }
            r.log("Discord медиа: проверка не прошла; прежний режим сохранён");
            return null;
            } catch (Exception e) {
            r.log("Discord медиа: ошибка подбора; прежний режим сохранён");
            return null;
            } finally {
            for (Future < Choice > f : jobs) f.cancel(true);
            pool.shutdownNow();
            for (Process p : procs) PreviewAuto.auxStop(p);
            }
        }
    }
