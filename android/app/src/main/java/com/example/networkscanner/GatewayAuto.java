package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.security.*;
import javax.net.ssl.*;
/** Unauthenticated Gateway WebSocket hello; no account information or token. */ final class GatewayAuto {
    static final String HOST = "gateway.discord.gg";
    static final int[] METHODS = {
        0, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 5 };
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
        if (raw == null) throw new IOException("local proxy");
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
            if (size < 0) throw new IOException("address");
            PreviewAuto.read(s.getInputStream(), size + 2);
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            try(SSLSocket tls = (SSLSocket) factory.createSocket(PreviewAuto.padded(s), HOST, 443, false)) {
                tls.setSoTimeout(6000);
                SSLParameters params = tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(params);
                tls.startHandshake();
                byte[] random = new byte[ 16];
                new SecureRandom().nextBytes(random);
                String key = java.util.Base64.getEncoder().encodeToString(random);
                String request = "GET /?v=10&encoding=json HTTP/1.1\r\nHost: " + HOST + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\nUser-Agent: VPNScoutGatewayProbe/1.0\r\n\r\n";
                tls.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
                InputStream in = tls.getInputStream();
                ByteArrayOutputStream head = new ByteArrayOutputStream();
                int state = 0, c;
                while (head.size() < 8192 && (c = in.read()) != - 1) {
                    head.write(c);
                    state = (state == 0 && c == 13) ? 1 : (state == 1 && c == 10) ? 2 : (state == 2 && c == 13) ? 3 : (state == 3 && c == 10) ? 4 : 0;
                    if (state == 4) break;
                    }
                if (state != 4) throw new IOException("headers");
                String hdr = head.toString("ISO-8859-1");
                if (!hdr.startsWith("HTTP/1.1 101 ")) throw new IOException("upgrade");
                String accept = java.util.Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
                boolean found = false;
                for (String line : hdr.split("\\r\\n")) {
                    int p = line.indexOf(':');
                    if (p > 0 && line.substring(0, p).trim().equalsIgnoreCase("sec-websocket-accept") && line.substring(p + 1).trim().equals(accept)) found = true;
                    }
                if (!found) throw new IOException("accept");
                int b0 = in.read(), b1 = in.read();
                if (b0 < 0 || b1 < 0 || (b0 & 15) != 1 || (b1 & 128) != 0) throw new IOException("frame");
                long len = b1 & 127;
                if (len == 126) {
                    byte[] z = PreviewAuto.read(in, 2);
                    len = ((z[ 0] & 255) << 8) | (z[ 1] & 255);
                    } else if (len == 127) throw new IOException("frame length");
                if (len < 1 || len > 4096) throw new IOException("hello length");
                String body = new String(PreviewAuto.read(in, (int) len), StandardCharsets.UTF_8);
                if (!body.matches("(?s).*\\\"op\\\"\\s*:\\s*10(?:\\s*[,}]).*") || !body.contains("heartbeat_interval")) throw new IOException("hello");
                gatewayHeartbeat(in, tls.getOutputStream());
                }
            }
        }
    static void checkTwice(int port, InetAddress ip) throws Exception {
        check(port, ip);
        check(port, ip);
        }
    static void gatewayHeartbeat(InputStream in, OutputStream out) throws IOException {
        byte[] message = "{\"op\":1,\"d\":null}".getBytes(StandardCharsets.US_ASCII);
        byte[] mask = new byte[ 4];
        new SecureRandom().nextBytes(mask);
        out.write(0x81);
        out.write(0x80 | message.length);
        out.write(mask);
        for (int i = 0; i < message.length; i ++) out.write(message[ i] ^ mask[ i % 4]);
        out.flush();
        for (int frames = 0; frames < 8; frames ++) {
            int a = in.read(), b = in.read();
            if (a < 0 || b < 0) throw new EOFException("heartbeat EOF");
            if ((b & 0x80) != 0) throw new IOException("masked server frame");
            long n = b & 127;
            if (n == 126) {
                byte[] x = PreviewAuto.read(in, 2);
                n = ((x[ 0] & 255) << 8) | (x[ 1] & 255);
                } else if (n == 127) throw new IOException("frame too large");
            if (n > 4096) throw new IOException("frame too large");
            byte[] payload = PreviewAuto.read(in, (int) n);
            if ((a & 15) == 8) throw new EOFException("websocket closed");
            if ((a & 15) == 1) {
                String text = new String(payload, StandardCharsets.UTF_8);
                if (text.matches("(?s).*\\\"op\\\"\\s*:\\s*11(?:\\s*[,}]).*")) return;
                }
            }
        throw new IOException("heartbeat ACK missing");
        }
    static boolean verifySaved(String bin, int method, String ip) {
        boolean ok = false;
        for (int m : METHODS) if (m == method) ok = true;
        if (!ok || ip == null || !ip.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) return false;
        Process p = null;
        try {
            ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", "20490"));
            cmd.addAll(Arrays.asList(DiscordMediaAuto.flags(method)));
            p = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start();
            checkTwice(20490, InetAddress.getByName(ip));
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
            r.log("Discord Gateway: DNS не ответил; сохранён прежний режим");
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
            { // 96253: verify aux engines actually rose (a silent bind failure used to burn the full 45s)
                java.util.List < Integer > auxPorts = new ArrayList < > ();
                for (int m : METHODS) auxPorts.add(auxBase + m);
                int auxUp = PreviewAuto.awaitAuxCount(procs, auxPorts, 3000);
                if (auxUp < procs.size()) r.log("Discord Gateway: aux-движки поднялись не все: " + auxUp + "/" + procs.size());
                if (auxUp == 0) {
                    r.log("Discord Gateway: aux-движки не поднялись; сохранён прежний режим");
                    return null;
                    }
                }
            for (int i = 0; i < Math.min(4, ips.size()); i ++) for (int m : METHODS) {
                final InetAddress ip = ips.get(i);
                jobs.add(done.submit(() -> {
                    try {
                        checkTwice(auxBase + m, ip); return new Choice(m, ip.getHostAddress()); } catch (Exception e) {
                        return null; }
                    }));
                }
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(45);
            for (int i = 0; i < jobs.size(); i ++) {
                if (r.cancelled()) return null;
                long left = end - System.nanoTime();
                if (left <= 0) break;
                Future < Choice > f = done.poll(left, TimeUnit.NANOSECONDS);
                if (f == null) break;
                try {
                    Choice c = f.get();
                    if (c != null) {
                        r.log("Discord Gateway: дважды получены WebSocket Hello и heartbeat ACK без авторизации; способ " + (c.method + 1));
                        return c;
                        }
                    } catch (Exception ignored) {
                    }
                }
            r.log("Discord Gateway: проверка не прошла; прежний режим сохранён");
            return null;
            } catch (Exception e) {
            r.log("Discord Gateway: ошибка подбора; прежний режим сохранён");
            return null;
            } finally {
            for (Future < Choice > f : jobs) f.cancel(true);
            pool.shutdownNow();
            for (Process p : procs) PreviewAuto.auxStop(p);
            }
        }
    }
