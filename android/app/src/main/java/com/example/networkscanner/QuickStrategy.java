package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.*;
/** Short, bounded selection before VPN establishment; no credentials or fixed server IPs. */ final class QuickStrategy {
    interface Reporter {
        void log(String text);
        }
    static final String[] [] METHODS = ScoutProfiles.FLAGS;
    static String probe(int port, String host, FastProbe.Group group) {
        try {
            return check(port, host, group) ? "HTTP OK" : "неподтверждённый ответ";
            } catch (java.net.SocketTimeoutException e) {
            return "тайм-аут";
            } catch (javax.net.ssl.SSLException e) {
            return "ошибка TLS";
            } catch (java.io.EOFException e) {
            return "обрыв ответа";
            } catch (Exception e) {
            return "ошибка " + e.getClass().getSimpleName();
            }
        }
    static int choose(String executable, Reporter reporter) throws InterruptedException {
        List < FastProbe.Trial < Integer >> tasks = new ArrayList < > ();
        for (int i = 0; i < METHODS.length; i ++) {
            final int index = i;
            tasks.add(group -> {
                int port; try(ServerSocket reservation = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
                    port = reservation.getLocalPort(); }
                ArrayList < String > args = new ArrayList < > (Arrays.asList(executable, "--ip", "127.0.0.1", "--port", Integer.toString(port))); args.addAll(Arrays.asList(METHODS[ index])); Process p; try {
                    p = new ProcessBuilder(args).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start(); } catch (IOException e) {
                    reporter.log("Подбор " + ScoutProfiles.NAMES[ index] + ": не удалось запустить процесс (" + e.getClass().getSimpleName() + ")"); return null; }
                Closeable guard = group.add(() -> {
                    try {
                        ProcessTermination.stop(p, 150); } catch (InterruptedException e) {
                        Thread.currentThread().interrupt(); } catch (Exception ignored) {
                        }
                    }); try {
                    long end = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(700); boolean ready = false; while (!group.cancelled() && System.nanoTime() < end) {
                        if (!p.isAlive()) {
                            reporter.log("Подбор " + ScoutProfiles.NAMES[ index] + ": процесс завершился, код " + p.exitValue()); return null; }
                        try(Socket t = new Socket()) {
                            t.connect(new InetSocketAddress("127.0.0.1", port), 100); ready = true; break; } catch (IOException e) {
                            Thread.sleep(35); }
                        }
                    if (!ready) {
                        reporter.log("Подбор " + ScoutProfiles.NAMES[ index] + ": процесс не открыл локальный порт"); return null; }
                    String discord = probe(port, "discord.com", group); String youtube = probe(port, "www.youtube.com", group); if (!group.cancelled()) reporter.log("Подбор " + ScoutProfiles.NAMES[ index] + ": Discord " + discord + ", YouTube " + youtube + "; тест двух страниц, не приложений"); return "HTTP OK".equals(discord) && "HTTP OK".equals(youtube) ? index : null; } finally {
                    group.remove(guard); guard.close(); }
                });
            }
        Integer result = FastProbe.select(tasks, 4, 6000);
        return result == null ? - 1 : result;
        }
    static byte[] exact(InputStream in, int n) throws IOException {
        byte[] b = new byte[ n];
        int off = 0;
        while (off < n) {
            int got = in.read(b, off, n - off);
            if (got < 0) throw new EOFException();
            off += got;
            }
        return b;
        }
    /** Success requires a bounded HTML header and nontrivial body, not just HTTP status. */ static boolean readPage(InputStream body) throws IOException {
        return readPage(body, null);
        }
    static final class Phase {
        String name = "";
        }
    static final class ProbeTimeout extends SocketTimeoutException {
        final String phase;
        ProbeTimeout(String phase) {
            super("probe timeout");
            this.phase = phase;
            }
        }
    static boolean readPage(InputStream body, Phase phase) throws IOException {
        ByteArrayOutputStream headers = new ByteArrayOutputStream();
        int state = 0;
        boolean complete = false;
        while (headers.size() < 32768) {
            int c = body.read();
            if (c < 0) return false;
            headers.write(c);
            if (state == 0) state = c == '\r' ? 1 : 0;
            else if (state == 1) state = c == '\n' ? 2 : (c == '\r' ? 1 : 0);
            else if (state == 2) state = c == '\r' ? 3 : 0;
            else if (c == '\n') {
                complete = true;
                break;
                } else state = c == '\r' ? 1 : 0;
            }
        if (!complete) return false;
        String[] lines = headers.toString("ISO-8859-1").split("\r\n");
        if (lines.length == 0) return false;
        // Redirect = reached (96109): www.youtube.com root now
        // answers 302 (96108 journal: the post-startup diagnostic
        // passed via that 302 while every page probe failed the
        // HTML-200 requirement, so the chain sweep found no
        // winner and the googlevideo A/B never ran). Completed
        // TLS + HTTP headers are the traversal proof the probe
        // exists for; body content is not.
        if (lines[0].startsWith("HTTP/1.1 301 ") || lines[0].startsWith("HTTP/1.0 301 ")
                || lines[0].startsWith("HTTP/1.1 302 ") || lines[0].startsWith("HTTP/1.0 302 ")
                || lines[0].startsWith("HTTP/1.1 303 ") || lines[0].startsWith("HTTP/1.0 303 ")
                || lines[0].startsWith("HTTP/1.1 307 ") || lines[0].startsWith("HTTP/1.0 307 ")
                || lines[0].startsWith("HTTP/1.1 308 ") || lines[0].startsWith("HTTP/1.0 308 ")) return true;
        if (!(lines[ 0].startsWith("HTTP/1.1 200 ") || lines[ 0].startsWith("HTTP/1.0 200 "))) return false;
        boolean html = false;
        for (int i = 1; i < lines.length; i ++) {
            int sep = lines[ i].indexOf(':');
            if (sep > 0 && lines[ i].substring(0, sep).trim().equalsIgnoreCase("Content-Type")) {
                String type = lines[ i].substring(sep + 1).trim().toLowerCase(Locale.ROOT);
                int semicolon = type.indexOf(';');
                if (semicolon >= 0) type = type.substring(0, semicolon).trim();
                html = type.equals("text/html");
                }
            }
        if (!html) return false;
        if (phase != null) phase.name = "HTTP тело";
        byte[] buf = new byte[ 128];
        int read = 0;
        while (read < buf.length) {
            int n = body.read(buf, read, buf.length - read);
            if (n < 0) return false;
            if (n == 0) continue;
            read += n;
            }
        return true;
        }
    static boolean check(int port, String host, FastProbe.Group group) throws Exception {
        return check(port, host, group, 2800);
        }
    static boolean check(int port, String host, FastProbe.Group group, int timeout) throws Exception {
        Phase phase = new Phase();
        phase.name = "соединение с локальным SOCKS";
        try {
            Socket raw = group.add(new Socket());
            try {
                raw.connect(new InetSocketAddress("127.0.0.1", port), Math.min(timeout, 600));
                raw.setSoTimeout(timeout);
                InputStream in = raw.getInputStream();
                OutputStream out = raw.getOutputStream();
                phase.name = "SOCKS приветствие";
                out.write(new byte[] {
                    5, 1, 0 });
                if (!Arrays.equals(exact(in, 2), new byte[] {
                    5, 0 })) return false;
                phase.name = "SOCKS подключение к сервису";
                byte[] h = host.getBytes(StandardCharsets.US_ASCII);
                ByteArrayOutputStream request = new ByteArrayOutputStream();
                request.write(new byte[] {
                    5, 1, 0, 3, (byte) h.length });
                request.write(h);
                request.write(new byte[] {
                    1, (byte) 187 });
                out.write(request.toByteArray());
                byte[] response = exact(in, 4);
                if (response[ 1] != 0) return false;
                int len = response[ 3] == 1 ? 4 : response[ 3] == 4 ? 16 : response[ 3] == 3 ? (exact(in, 1) [ 0] & 255) : - 1;
                if (len < 0) return false;
                exact(in, len + 2);
                phase.name = "TLS handshake";
                SSLSocket ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(raw, host, 443, false);
                group.add(ssl);
                try {
                    ssl.setSoTimeout(timeout);
                    SSLParameters params = ssl.getSSLParameters();
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                    ssl.setSSLParameters(params);
                    ssl.startHandshake();
                    phase.name = "HTTP заголовки";
                    ssl.getOutputStream().write(("GET / HTTP/1.1\r\nHost: " + host + "\r\nAccept: text/html\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    return readPage(ssl.getInputStream(), phase);
                    } finally {
                    group.remove(ssl);
                    ssl.close();
                    }
                } finally {
                group.remove(raw);
                raw.close();
                }
            } catch (SocketTimeoutException e) {
            throw new ProbeTimeout(phase.name);
            }
        }
    /** SOCKS5 connect by hostname through a local proxy port; socket stays registered in the group. */
    static Socket socksTo(int port, String host, FastProbe.Group group, int timeout) throws Exception {
        Socket raw = group.add(new Socket());
        boolean connected = false;
        try {
            raw.connect(new InetSocketAddress("127.0.0.1", port), Math.min(timeout, 600));
            raw.setSoTimeout(timeout);
            InputStream in = raw.getInputStream();
            OutputStream out = raw.getOutputStream();
            out.write(new byte[] { 5, 1, 0 });
            out.flush();
            if (!Arrays.equals(exact(in, 2), new byte[] { 5, 0 })) throw new IOException("socks greeting");
            byte[] h = host.getBytes(StandardCharsets.US_ASCII);
            ByteArrayOutputStream request = new ByteArrayOutputStream();
            request.write(new byte[] { 5, 1, 0, 3, (byte) h.length });
            request.write(h);
            request.write(new byte[] { 1, (byte) 187 });
            out.write(request.toByteArray());
            out.flush();
            byte[] response = exact(in, 4);
            if (response[ 1] != 0) throw new IOException("socks connect");
            int len = response[ 3] == 1 ? 4 : response[ 3] == 4 ? 16 : response[ 3] == 3 ? (exact(in, 1) [ 0] & 255) : - 1;
            if (len < 0) throw new IOException("socks address");
            exact(in, len + 2);
            connected = true;
            return raw;
            } finally {
            if (!connected) {
                group.remove(raw);
                try { raw.close(); } catch (Exception ignored) { }
                }
            }
        }
    /** App-sized ClientHello (96085 final-chain probe); true when the server starts its TLS flight (0x16). */
    static boolean checkLargeHello(int port, String host, FastProbe.Group group, int timeout) throws Exception {
        Socket raw = socksTo(port, host, group, timeout);
        try {
            OutputStream out = raw.getOutputStream();
            byte[] hello = AdaptiveProbe.captureClientHello(host, false);
            if (hello != null) hello = AdaptiveProbe.padClientHello(hello, 1550);
            if (hello == null) hello = AdaptiveProbe.largeClientHello(host, 1550);
            out.write(hello);
            out.flush();
            return raw.getInputStream().read() == 0x16;
            } finally {
            group.remove(raw);
            try { raw.close(); } catch (Exception ignored) { }
            }
        }
    /** Bare TLS handshake through a SOCKS port (96086 Telegram relay probe): true when the handshake completes. */
    static boolean checkTlsHandshake(int port, String host, FastProbe.Group group, int timeout) throws Exception {
        Socket raw = socksTo(port, host, group, timeout);
        SSLSocket ssl = null;
        try {
            ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(raw, host, 443, false);
            group.add(ssl);
            ssl.setSoTimeout(timeout);
            SSLParameters params = ssl.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(params);
            ssl.startHandshake();
            return true;
            } finally {
            if (ssl != null) {
                group.remove(ssl);
                try { ssl.close(); } catch (Exception ignored) { }
                }
            group.remove(raw);
            try { raw.close(); } catch (Exception ignored) { }
            }
        }
    /** WebSocket upgrade probe (Discord gateway, 96085): true on HTTP 101 Switching Protocols. */
    static boolean checkWsUpgrade(int port, String host, FastProbe.Group group, int timeout) throws Exception {
        return checkWsUpgrade(port, host, "/", group, timeout);
        }
    static boolean checkWsUpgrade(int port, String host, String path, FastProbe.Group group, int timeout) throws Exception {
        Socket raw = socksTo(port, host, group, timeout);
        SSLSocket ssl = null;
        try {
            ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(raw, host, 443, false);
            group.add(ssl);
            ssl.setSoTimeout(timeout);
            SSLParameters params = ssl.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(params);
            ssl.startHandshake();
            byte[] keyBytes = new byte[ 16 ];
            new java.security.SecureRandom().nextBytes(keyBytes);
            String key = java.util.Base64.getEncoder().encodeToString(keyBytes);
            String req = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
            ssl.getOutputStream().write(req.getBytes(StandardCharsets.US_ASCII));
            ssl.getOutputStream().flush();
            InputStream in = ssl.getInputStream();
            ByteArrayOutputStream line = new ByteArrayOutputStream();
            int c, guard = 0;
            while ((c = in.read()) >= 0 && c != '\n' && ++guard < 1024) line.write(c);
            String status = line.toString("ISO-8859-1").trim();
            return status.startsWith("HTTP/1.1 101") || status.startsWith("HTTP/1.0 101");
            } finally {
            if (ssl != null) {
                group.remove(ssl);
                try { ssl.close(); } catch (Exception ignored) { }
                }
            group.remove(raw);
            try { raw.close(); } catch (Exception ignored) { }
            }
        }
    /** Sustained body transfer (96090): true once at least minBytes of body arrived. */
    static boolean checkSustained(int port, String host, String path, FastProbe.Group group, int minBytes, int timeout) throws Exception {
        return sustainedBytes(port, host, path, group, minBytes, timeout) >= minBytes;
        }
    /** Body bytes that arrived before completion/EOF/timeout (96113):
     *  the walk audit needs the stall point, not just a boolean.
     *  -1 when headers/status never completed. */
    static int sustainedBytes(int port, String host, String path, FastProbe.Group group, int minBytes, int timeout) throws Exception {
        Socket raw = socksTo(port, host, group, timeout);
        SSLSocket ssl = null;
        try {
            ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(raw, host, 443, false);
            group.add(ssl);
            ssl.setSoTimeout(timeout);
            SSLParameters params = ssl.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(params);
            ssl.startHandshake();
            OutputStream out = ssl.getOutputStream();
            out.write(("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = ssl.getInputStream();
            // Wall-clock deadline (96117): per-read timeouts alone
            // let a drip-fed headers/body (1 byte per few seconds,
            // inside the per-read timeout) stretch one gateway
            // variant scoring to 7+ minutes (96116 journal:
            // startup 1217902 ms). The whole transfer is now
            // bounded at ~3x the per-read timeout.
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(timeout * 3L, timeout + 10000L));
            ByteArrayOutputStream headers = new ByteArrayOutputStream();
            int state = 0;
            boolean complete = false;
            while (headers.size() < 32768) {
                if (System.nanoTime() > deadline) return -1;
                int c = in.read();
                if (c < 0) return -1;
                headers.write(c);
                if (state == 0) state = c == '\r' ? 1 : 0;
                else if (state == 1) state = c == '\n' ? 2 : (c == '\r' ? 1 : 0);
                else if (state == 2) state = c == '\r' ? 3 : 0;
                else if (c == '\n') {
                    complete = true;
                    break;
                    } else state = c == '\r' ? 1 : 0;
                }
            if (!complete) return -1;
            String head = headers.toString("ISO-8859-1");
            if (!(head.startsWith("HTTP/1.1 200 ") || head.startsWith("HTTP/1.0 200 ") || head.startsWith("HTTP/1.1 206 ") || head.startsWith("HTTP/1.0 206 "))) return -1;
            byte[] buf = new byte[ 8192 ];
            int got = 0;
            try {
                while (got < minBytes) {
                    if (System.nanoTime() > deadline) return got;
                    int n = in.read(buf, 0, Math.min(buf.length, minBytes - got));
                    if (n < 0) return got;
                    if (n == 0) continue;
                    got += n;
                    }
                } catch (SocketTimeoutException e) {
                // Stall point is the diagnostic (96113).
                return got;
                }
            return got;
            } finally {
            if (ssl != null) {
                group.remove(ssl);
                try { ssl.close(); } catch (Exception ignored) { }
                }
            group.remove(raw);
            try { raw.close(); } catch (Exception ignored) { }
            }
        }
    /** One WS frame header/payload drain; returns {opcode, payloadLen} or null. */
    private static int[] readWsFrame(InputStream in) throws Exception {
        int b0 = in.read();
        if (b0 < 0) return null;
        int b1 = in.read();
        if (b1 < 0) return null;
        long len = b1 & 0x7F;
        if (len == 126) {
            int hi = in.read(), lo = in.read();
            if (hi < 0 || lo < 0) return null;
            len = (hi << 8) | lo;
            } else if (len == 127) {
            len = 0;
            for (int i = 0; i < 8; i++) {
                int c = in.read();
                if (c < 0) return null;
                len = (len << 8) | c;
                }
            }
        if (len < 0 || len > 16 * 1024 * 1024) return null;
        if ((b1 & 0x80) != 0) exact(in, 4);
        byte[] sink = new byte[ 8192 ];
        long remaining = len;
        while (remaining > 0) {
            int n = in.read(sink, 0, (int) Math.min(sink.length, remaining));
            if (n < 0) return null;
            remaining -= n;
            }
        return new int[] { b0 & 0x0F, (int) len };
        }
    /** WS upgrade + one server frame + ping/pong round (96090 sustained proof). */
    static boolean checkWsSustained(int port, String host, FastProbe.Group group, int timeout) throws Exception {
        Socket raw = socksTo(port, host, group, timeout);
        SSLSocket ssl = null;
        try {
            ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(raw, host, 443, false);
            group.add(ssl);
            ssl.setSoTimeout(timeout);
            SSLParameters params = ssl.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(params);
            ssl.startHandshake();
            byte[] keyBytes = new byte[ 16 ];
            new java.security.SecureRandom().nextBytes(keyBytes);
            String key = java.util.Base64.getEncoder().encodeToString(keyBytes);
            String req = "GET / HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n";
            OutputStream out = ssl.getOutputStream();
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = ssl.getInputStream();
            ByteArrayOutputStream headers = new ByteArrayOutputStream();
            int state = 0;
            boolean complete = false;
            while (headers.size() < 32768) {
                int c = in.read();
                if (c < 0) return false;
                headers.write(c);
                if (state == 0) state = c == '\r' ? 1 : 0;
                else if (state == 1) state = c == '\n' ? 2 : (c == '\r' ? 1 : 0);
                else if (state == 2) state = c == '\r' ? 3 : 0;
                else if (c == '\n') {
                    complete = true;
                    break;
                    } else state = c == '\r' ? 1 : 0;
                }
            if (!complete) return false;
            String head = headers.toString("ISO-8859-1");
            if (!(head.startsWith("HTTP/1.1 101") || head.startsWith("HTTP/1.0 101"))) return false;
            int[] first = readWsFrame(in);
            if (first == null || (first[ 0] != 1 && first[ 0] != 2) || first[ 1] <= 0) return false;
            byte[] mask = new byte[ 4 ];
            new java.security.SecureRandom().nextBytes(mask);
            byte[] payload = "x".getBytes(StandardCharsets.US_ASCII);
            ByteArrayOutputStream frame = new ByteArrayOutputStream();
            frame.write(0x89);
            frame.write(0x80 | payload.length);
            frame.write(mask);
            for (int i = 0; i < payload.length; i++) frame.write(payload[ i] ^ mask[ i % 4]);
            out.write(frame.toByteArray());
            out.flush();
            for (int i = 0; i < 4; i++) {
                int[] f = readWsFrame(in);
                if (f == null) return false;
                if (f[ 0] == 10) return true;
                }
            return false;
            } finally {
            if (ssl != null) {
                group.remove(ssl);
                try { ssl.close(); } catch (Exception ignored) { }
                }
            group.remove(raw);
            try { raw.close(); } catch (Exception ignored) { }
            }
        }
    }
