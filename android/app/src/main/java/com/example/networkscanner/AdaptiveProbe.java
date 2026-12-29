package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.BooleanSupplier;
import java.nio.charset.StandardCharsets;
/** Isolated process per (service, method). Success = two fresh unauthenticated page probes. */ final class AdaptiveProbe {
    interface Reporter {
        void log(String message);
        }
    static ServiceSelector.Selection select(String binary, Reporter reporter) throws InterruptedException {
        // 20s budget (96085, was 30s; originally 60s): YouTube's winner (#2) confirms within the
        // first seconds; Discord's final method is pinned to #9 in the
        // planner regardless, so probing Discord to exhaustion only
        // hammered the carrier DPI and doubled startup time (96071
        // journal: selection consumed the full minute, startup 66s).
        // Candidates 0-8 only (96094): methods 9-15 embed -Ku/-a
        // segments that do not survive --hosts grouping in the
        // shipped planner config, so selecting them measured an
        // ephemeral shape that never ships.
        return ServiceSelector.select(9, 4, 20000, (service, method, group) -> {
            // Discord's final method is pinned to #9 in the planner
            // and its probes only burn the budget (96071-96079: every
            // Discord probe timed out, startup ~45s). Skip the
            // network probes; the journal fallback line already
            // reports Discord variant 9.
            if (service == ServiceSelector.Service.DISCORD) return false;
            long started = System.nanoTime(); int port; try(ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
                port = s.getLocalPort(); }
            ArrayList < String > cmd = new ArrayList < > (Arrays.asList(binary, "--ip", "127.0.0.1", "--port", Integer.toString(port))); Collections.addAll(cmd, ServicePlanner.METHODS[ method]); Process child; try {
                child = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start(); } catch (IOException e) {
                reporter.log("Подбор " + name(service) + " #" + (method + 1) + ": не запущен (" + e.getClass().getSimpleName() + ")"); return false; }
            Closeable guard = group.add(() -> {
                try {
                    ProcessTermination.stop(child, 300); } catch (Exception ignored) {
                    }
                }); try {
                boolean ready = LocalEngine.await(child, port, 800, group :: cancelled); if (!ready) {
                    if (!group.cancelled()) reporter.log("Подбор " + name(service) + " #" + (method + 1) + ": процесс не готов"); return false; }
                String host = service == ServiceSelector.Service.YOUTUBE ? "www.youtube.com" : "discord.com"; boolean ok = LateProbeRetry.twice(timeout -> QuickStrategy.check(port, host, group, timeout), phase -> {
                    if (!group.cancelled()) reporter.log("Подбор " + name(service) + " #" + (method + 1) + ": повторяю с увеличенным ожиданием после тайм-аута на этапе " + phase + "; нужны два свежих успешных ответа"); }, group); long ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started); if (!group.cancelled()) reporter.log("Подбор " + name(service) + " #" + (method + 1) + ": " + (ok ? "два HTTP-ответа получены; проверка с запуском процесса " + ms + " мс" : "некорректный ответ") + "; только тест страницы"); return ok; } catch (QuickStrategy.ProbeTimeout e) {
                if (!group.cancelled()) reporter.log("Подбор " + name(service) + " #" + (method + 1) + ": тайм-аут, этап " + e.phase); return false; } catch (SocketTimeoutException e) {
                if (!group.cancelled()) reporter.log("Подбор " + name(service) + " #" + (method + 1) + ": тайм-аут"); return false; } catch (javax.net.ssl.SSLException e) {
                if (!group.cancelled()) reporter.log("Подбор " + name(service) + " #" + (method + 1) + ": ошибка TLS"); return false; } catch (IOException e) {
                if (!group.cancelled()) reporter.log("Подбор " + name(service) + " #" + (method + 1) + ": ошибка " + e.getClass().getSimpleName()); return false; } finally {
                group.remove(guard); guard.close(); }
            });
        }
    static String name(ServiceSelector.Service s) {
        return s == ServiceSelector.Service.YOUTUBE ? "YouTube" : "Discord";
        }
    /**
     * youtubei.googleapis.com gets its own selection with an
     * app-sized ClientHello: the www.youtube.com probe that wins
     * light method #2 uses a small hello, and under #2 every large
     * app hello to youtubei died (server recv=0, 96072 dump), while
     * #9 works but replies slowly. Candidates are tried lightest
     * first with a raw ~1700-byte ClientHello through an ephemeral
     * ByeDPI; a method must make the server answer twice on fresh
     * processes. #9 is the control/fallback - if nothing lighter
     * passes, behavior is exactly the proven one.
     */
    static int selectYoutubei(String binary, Reporter reporter, BooleanSupplier cancelled) {
        ServicePlanner.youtubeiMethod = 8;
        int[] candidates = { 2, 1, 3, 0, 9, 7, 8 }; // 2=tlsrec 0+sm first (96120: the old 2-failure break tried only #2/#4 in the 96119 journal and never reached the tlsrec candidate); 9=hostfake(#10), 7=heavy cascade(#8)
        // Overall 25s cap (96085): seven candidates at up to 5s per
        // read could burn ~70s before the tunnel even starts when
        // the DPI blackholes every probe. The fallback (#9) is
        // unaffected - it is where an exhausted budget lands anyway.
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(15000);
        int failures = 0;
        for (int method : candidates) {
            if (cancelled.getAsBoolean()) break;
            long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (remaining < 1200) {
                if (!cancelled.getAsBoolean()) reporter.log("Подбор youtubei (большой ClientHello): бюджет 15 секунд исчерпан, остаётся способ 9");
                break;
                }
            int probeTimeout = (int) Math.min(6000, Math.max(1200, remaining));
            long started = System.nanoTime();
            boolean ok = false;
            try {
                ok = youtubeiProbe(binary, method, cancelled, probeTimeout) && youtubeiProbe(binary, method, cancelled, probeTimeout);
                } catch (Exception e) {
                if (e instanceof InterruptedException) Thread.currentThread().interrupt();
                if (!cancelled.getAsBoolean()) reporter.log("Подбор youtubei (большой ClientHello) #" + (method + 1) + ": ошибка " + e.getClass().getSimpleName());
                ok = false;
                }
            long ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            if (!cancelled.getAsBoolean()) reporter.log("Подбор youtubei (большой ClientHello) #" + (method + 1) + ": " + (ok ? "сервер ответил дважды на hello ~1550 байт" : "не подтверждён") + "; проба " + ms + " мс");
            if (ok) {
                ServicePlanner.youtubeiMethod = method;
                return method;
                }
            // Two failures in a row (96094 journal: four candidates
            // burned the full 25s budget in a dead window) - the
            // final-chain probe re-measures with the fallback.
            if (++failures >= 3) break;
            }
        if (!cancelled.getAsBoolean()) reporter.log("Подбор youtubei (большой ClientHello): лёгкие методы не прошли, остаётся способ 9");
        return 8;
        }
    static boolean youtubeiProbe(String binary, int method, BooleanSupplier cancelled, int timeoutMs) throws Exception {
        int port; try(ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            port = s.getLocalPort(); }
        ArrayList<String> cmd = new ArrayList<>(Arrays.asList(binary, "--ip", "127.0.0.1", "--port", Integer.toString(port)));
        // Candidate 9 measured with the shape that ships (96094):
        // the planner maps youtubeiMethod 9 to the clean hostfake
        // group, not raw METHODS[9] with its -Ku segments.
        if (method == 9) Collections.addAll(cmd, "--split", "0+h", "--fake", "0+he", "--fake-offset", "0+h", "--ttl", "3", "--fake-sni", "www.google.com", "--fake-tls-mod", "orig");
        else Collections.addAll(cmd, ServicePlanner.METHODS[method]);
        Process child = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start();
        try {
            if (!LocalEngine.await(child, port, 800, cancelled)) return false;
            byte[] hello = captureClientHello("youtubei.googleapis.com", false);
            if (hello == null) hello = largeClientHello("youtubei.googleapis.com", 1550);
            try (Socket raw = new Socket()) {
                raw.connect(new InetSocketAddress("127.0.0.1", port), 600);
                raw.setSoTimeout(timeoutMs); // #9 answers retransmit-delayed; 2.2s falsely failed even the working fallback (96082 journal); caller caps by the 25s budget (96085)
                InputStream in = raw.getInputStream();
                OutputStream out = raw.getOutputStream();
                out.write(new byte[] { 5, 1, 0 });
                out.flush();
                if (!Arrays.equals(QuickStrategy.exact(in, 2), new byte[] { 5, 0 })) return false;
                byte[] h = "youtubei.googleapis.com".getBytes(StandardCharsets.US_ASCII);
                ByteArrayOutputStream req = new ByteArrayOutputStream();
                req.write(new byte[] { 5, 1, 0, 3, (byte) h.length });
                req.write(h);
                req.write(new byte[] { 1, (byte) 187 });
                out.write(req.toByteArray());
                out.flush();
                byte[] resp = QuickStrategy.exact(in, 4);
                if (resp[1] != 0) return false;
                int len = resp[3] == 1 ? 4 : resp[3] == 4 ? 16 : resp[3] == 3 ? (QuickStrategy.exact(in, 1)[0] & 255) : -1;
                if (len < 0) return false;
                QuickStrategy.exact(in, len + 2);
                out.write(hello);
                out.flush();
                return in.read() == 0x16;
                }
            } finally {
            try { ProcessTermination.stop(child, 300); } catch (Exception ignored) { }
            }
        }
    /** Synthetic TLS1.2 ClientHello padded (extension 21) to an app-like size. */
    // Real ClientHello capture (96124): the synthetic hello stops
    // eliciting any server flight (0 bytes in 12s direct and via
    // chain, every shape - 96123 journal) while app Cronet hellos
    // receive the 1554-byte flight through the same chain. The
    // DPI or the server silently drops the synthetic fingerprint
    // now. Capture a genuine Java ClientHello (with the target
    // SNI) by handshaking against a loopback dummy, then replay
    // the captured bytes on the real connection.
    // BoringSSL/Cronet-shaped ClientHello (96128): flight
    // probes reached 0 bytes with every Java/Conscrypt capture
    // variant (whole, padded, segmented, TLS1.2/1.3, rr* host,
    // 1504B) while app flows pass through the same chain -
    // hello fingerprint is the last untested variable. Chrome/
    // BoringSSL shape: GREASE cipher 0x0a0a, TLS1.3 suites
    // first, extension order SNI/ec_point_formats/groups/
    // ticket/ALPN/status_request/signature_algorithms/
    // key_share(x25519 fake point)/psk_modes/supported_versions/
    // compress_certificate, 32B session id. Enough for a flight
    // measurement (server answers; ECDHE never completes).
    // Valid QUIC v1 client Initial (96151): HKDF initial secrets
    // from a random DCID, CRYPTO frame carrying the handshake
    // bytes (TLS record header stripped by caller), AEAD with
    // PN=0, header protection, padded to >=1200 bytes. Lets the
    // journal tell a real server Initial flight from VN/silence.
    private static byte[] quicHkdfExtract(byte[] salt, byte[] ikm) throws Exception {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(salt, "HmacSHA256"));
        return mac.doFinal(ikm);
        }
    private static byte[] quicHkdfExpand(byte[] prk, byte[] info, int len) throws Exception {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(prk, "HmacSHA256"));
        byte[] out = new byte[len];
        byte[] t = new byte[0];
        int done = 0;
        int counter = 1;
        while (done < len) {
            mac.update(t);
            mac.update(info);
            mac.update((byte) counter);
            t = mac.doFinal();
            mac.reset();
            int take = Math.min(t.length, len - done);
            System.arraycopy(t, 0, out, done, take);
            done += take;
            counter++;
            }
        return out;
        }
    private static byte[] quicExpandLabel(byte[] secret, String label, int len) throws Exception {
        byte[] lb = label.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        java.io.ByteArrayOutputStream info = new java.io.ByteArrayOutputStream();
        info.write((len >> 8) & 255);
        info.write(len & 255);
        info.write(6 + lb.length);
        info.write("tls13 ".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        info.write(lb);
        info.write(0);
        return quicHkdfExpand(secret, info.toByteArray(), len);
        }
    private static void quicWriteVarint(java.io.ByteArrayOutputStream out, long v) {
        if (v < 64) {
            out.write((int) v);
            } else if (v < 16384) {
            out.write(0x40 | ((int) (v >> 8) & 63));
            out.write((int) (v & 255));
            } else if (v < 1073741824L) {
            out.write(0x80 | ((int) (v >> 24) & 63));
            out.write((int) (v >> 16) & 255);
            out.write((int) (v >> 8) & 255);
            out.write((int) (v & 255));
            } else {
            out.write(0xC0 | ((int) (v >> 56) & 63));
            for (int i = 48; i >= 0; i -= 8) out.write((int) (v >> i) & 255);
            }
        }
    static byte[] quicClientInitial(byte[] handshake) throws Exception {
        java.security.SecureRandom rnd = new java.security.SecureRandom();
        byte[] dcid = new byte[8];
        byte[] scid = new byte[8];
        rnd.nextBytes(dcid);
        rnd.nextBytes(scid);
        byte[] salt = new byte[20];
        String saltHex = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a";
        for (int i = 0; i < 20; i++) salt[i] = (byte) Integer.parseInt(saltHex.substring(2 * i, 2 * i + 2), 16);
        byte[] initialSecret = quicHkdfExtract(salt, dcid);
        byte[] clientSecret = quicExpandLabel(initialSecret, "client in", 32);
        byte[] key = quicExpandLabel(clientSecret, "quic key", 16);
        byte[] iv = quicExpandLabel(clientSecret, "quic iv", 12);
        byte[] hpKey = quicExpandLabel(clientSecret, "quic hp", 16);
        java.io.ByteArrayOutputStream crypto = new java.io.ByteArrayOutputStream();
        crypto.write(6);
        quicWriteVarint(crypto, 0);
        quicWriteVarint(crypto, handshake.length);
        crypto.write(handshake);
        int headerLen = 28; // fixed field sizes, 2-byte length varint, 2-byte PN
        int plainLen = Math.max(1200 - headerLen - 16, crypto.size());
        byte[] plain = new byte[plainLen];
        System.arraycopy(crypto.toByteArray(), 0, plain, 0, crypto.size());
        int lengthValue = 2 + plainLen + 16;
        java.io.ByteArrayOutputStream header = new java.io.ByteArrayOutputStream();
        header.write(0xC1); // long Initial, low bits encode pn_len-1 (aioquic/picoquic style)
        header.write(new byte[] { 0, 0, 0, 1 });
        header.write(8);
        header.write(dcid);
        header.write(8);
        header.write(scid);
        header.write(0);
        quicWriteVarint(header, lengthValue);
        header.write(0);
        header.write(0);
        byte[] headerBytes = header.toByteArray();
        javax.crypto.Cipher gcm = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "AES"), new javax.crypto.spec.GCMParameterSpec(128, iv));
        gcm.updateAAD(headerBytes);
        byte[] cipherText = gcm.doFinal(plain);
        byte[] sample = java.util.Arrays.copyOfRange(cipherText, 2, 18); // pn_offset+4 invariant: ct[4-pn_len..], pn_len=2 (96153)
        javax.crypto.Cipher ecb = javax.crypto.Cipher.getInstance("AES/ECB/NoPadding");
        ecb.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(hpKey, "AES"));
        byte[] mask = ecb.doFinal(sample);
        byte[] packet = new byte[headerBytes.length + cipherText.length];
        System.arraycopy(headerBytes, 0, packet, 0, headerBytes.length);
        System.arraycopy(cipherText, 0, packet, headerBytes.length, cipherText.length);
        int pnOff = headerBytes.length - 2;
        packet[0] = (byte) (packet[0] ^ (mask[0] & 0x0F));
        packet[pnOff] = (byte) (packet[pnOff] ^ mask[1]);
        packet[pnOff + 1] = (byte) (packet[pnOff + 1] ^ mask[2]);
        return packet;
        }
    static byte[] boringsslClientHello(String host) {
        try {
            java.io.ByteArrayOutputStream ext = new java.io.ByteArrayOutputStream();
            byte[] hb = host.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            java.io.ByteArrayOutputStream sniE = new java.io.ByteArrayOutputStream();
            sniE.write(0);
            sniE.write((hb.length >> 8) & 255);
            sniE.write(hb.length & 255);
            sniE.write(hb);
            byte[] sniD = sniE.toByteArray();
            ext.write(0); ext.write(0);
            ext.write(((sniD.length + 2) >> 8) & 255); ext.write((sniD.length + 2) & 255);
            ext.write((sniD.length >> 8) & 255); ext.write(sniD.length & 255);
            ext.write(sniD);
            ext.write(0); ext.write(11); ext.write(0); ext.write(2); ext.write(1); ext.write(0);
            ext.write(0); ext.write(10); ext.write(0); ext.write(10);
            ext.write(0); ext.write(8);
            ext.write(new byte[] { 0, 29, 0, 23, 0, 24, 0, 25 });
            ext.write(0); ext.write(35); ext.write(0); ext.write(0);
            ext.write(0); ext.write(16);
            byte[] alpnL = new byte[] { 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
            ext.write(0); ext.write(alpnL.length + 2);
            ext.write(0); ext.write(alpnL.length);
            ext.write(alpnL);
            ext.write(0); ext.write(5); ext.write(0); ext.write(5);
            ext.write(new byte[] { 0, 1, 0, 0, 0 });
            ext.write(0); ext.write(13); ext.write(0); ext.write(18);
            ext.write(0); ext.write(16);
            ext.write(new byte[] { 4, 3, 8, 4, 4, 4, 5, 3, 8, 5, 5, 4, 8, 6, 6, 1 });
            ext.write(0); ext.write(51); ext.write(0); ext.write(38);
            ext.write(0); ext.write(36);
            ext.write(0); ext.write(29);
            ext.write(0); ext.write(32);
            for (int i = 0; i < 32; i++) ext.write(0x22 + i);
            ext.write(0); ext.write(45); ext.write(0); ext.write(1); ext.write(1);
            ext.write(0); ext.write(43); ext.write(0); ext.write(5);
            ext.write(new byte[] { 4, 3, 4, 3, 3 });
            ext.write(0); ext.write(27); ext.write(0); ext.write(2);
            ext.write(new byte[] { 1, 2 });
            byte[] extB = ext.toByteArray();
            java.io.ByteArrayOutputStream body = new java.io.ByteArrayOutputStream();
            body.write(3); body.write(3);
            for (int i = 0; i < 32; i++) body.write(0x41 + i);
            body.write(32);
            for (int i = 0; i < 32; i++) body.write(0x61 + i);
            byte[] ciphers = new byte[] { 0x0a, 0x0a, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, (byte) 0xc0, 0x2b, (byte) 0xc0, 0x2f, (byte) 0xcc, (byte) 0xa9, (byte) 0xcc, (byte) 0xa8, (byte) 0xc0, 0x13, (byte) 0xc0, 0x14, 0x00, (byte) 0x9c, 0x00, (byte) 0x9d, 0x00, 0x2f, 0x00, 0x35 };
            body.write((ciphers.length >> 8) & 255); body.write(ciphers.length & 255);
            body.write(ciphers);
            body.write(new byte[] { 1, 0 });
            body.write((extB.length >> 8) & 255); body.write(extB.length & 255);
            body.write(extB);
            byte[] bodyB = body.toByteArray();
            java.io.ByteArrayOutputStream hs = new java.io.ByteArrayOutputStream();
            hs.write(1);
            hs.write((bodyB.length >> 16) & 255); hs.write((bodyB.length >> 8) & 255); hs.write(bodyB.length & 255);
            hs.write(bodyB);
            byte[] hsB = hs.toByteArray();
            java.io.ByteArrayOutputStream rec = new java.io.ByteArrayOutputStream();
            rec.write(22); rec.write(3); rec.write(1);
            rec.write((hsB.length >> 8) & 255); rec.write(hsB.length & 255);
            rec.write(hsB);
            return rec.toByteArray();
            } catch (Exception e) {
            return null;
            }
        }
    // True when the hello's server_name extension equals the
    // target host (96128: rule out a capture-side SNI bug -
    // journaled as a boolean only).
    static boolean helloSniMatches(byte[] h, String host) {
        try {
            if (h == null || h.length < 50 || h[0] != 22) return false;
            int p = 9 + 2 + 32;
            int sidLen = h[p] & 255;
            p += 1 + sidLen;
            int csLen = ((h[p] & 255) << 8) | (h[p + 1] & 255);
            p += 2 + csLen;
            int compLen = h[p] & 255;
            p += 1 + compLen;
            int extLen = ((h[p] & 255) << 8) | (h[p + 1] & 255);
            p += 2;
            int extEnd = p + extLen;
            while (p + 4 <= extEnd) {
                int type = ((h[p] & 255) << 8) | (h[p + 1] & 255);
                int elen = ((h[p + 2] & 255) << 8) | (h[p + 3] & 255);
                p += 4;
                if (type == 0) {
                    int nl = ((h[p + 3] & 255) << 8) | (h[p + 4] & 255);
                    String sni = new String(h, p + 5, nl, java.nio.charset.StandardCharsets.US_ASCII);
                    return sni.equalsIgnoreCase(host);
                    }
                p += elen;
                }
            return false;
            } catch (Exception e) {
            return false;
            }
        }
    // Structural blueprint of a ClientHello (96131 capture):
    // record length, session-id length, cipher list, and
    // extension types+lengths in order with readable lists
    // (ALPN names, groups, versions, signature algorithms,
    // key-share groups+sizes). Randoms and key material are
    // never included - this is a fingerprint blueprint only.
    static String describeClientHello(byte[] h) {
        try {
            if (h == null || h.length < 50 || h[0] != 22) return "не ClientHello (" + (h == null ? 0 : h.length) + " байт)";
            StringBuilder sb = new StringBuilder();
            int recLen = ((h[3] & 255) << 8) | (h[4] & 255);
            sb.append("record=").append(recLen).append(", total=").append(h.length);
            int p = 9 + 2 + 32;
            int sidLen = h[p] & 255;
            sb.append(", sid=").append(sidLen);
            p += 1 + sidLen;
            int csLen = ((h[p] & 255) << 8) | (h[p + 1] & 255);
            p += 2;
            sb.append(", ciphers=[");
            boolean first = true;
            for (int i = 0; i + 1 < csLen; i += 2) {
                if (!first) sb.append(",");
                first = false;
                sb.append(String.format("%02x%02x", h[p + i] & 255, h[p + i + 1] & 255));
                }
            sb.append("]");
            p += csLen;
            int compLen = h[p] & 255;
            sb.append(", comp=");
            for (int i = 0; i < compLen; i++) sb.append(h[p + 1 + i] & 255);
            p += 1 + compLen;
            int extLen = ((h[p] & 255) << 8) | (h[p + 1] & 255);
            p += 2;
            int extEnd = Math.min(p + extLen, h.length);
            sb.append(", ext=[");
            boolean firstE = true;
            while (p + 4 <= extEnd) {
                int type = ((h[p] & 255) << 8) | (h[p + 1] & 255);
                int elen = ((h[p + 2] & 255) << 8) | (h[p + 3] & 255);
                p += 4;
                if (!firstE) sb.append(",");
                firstE = false;
                sb.append(type).append(":").append(elen);
                if (type == 0 && elen >= 5) {
                    int nl = ((h[p + 3] & 255) << 8) | (h[p + 4] & 255);
                    int navail = Math.min(nl, Math.max(0, Math.min(p + elen, h.length) - (p + 5)));
                    sb.append("{").append(new String(h, p + 5, navail, java.nio.charset.StandardCharsets.US_ASCII)).append("}");
                    }
                if (type == 16 && elen >= 2) {
                    sb.append("{");
                    int lp = p + 2;
                    int lend = Math.min(p + elen, h.length);
                    boolean fa = true;
                    while (lp < lend) {
                        int l = h[lp] & 255;
                        if (!fa) sb.append("|");
                        fa = false;
                        sb.append(new String(h, lp + 1, Math.max(0, Math.min(l, lend - lp - 1)), java.nio.charset.StandardCharsets.US_ASCII));
                        lp += 1 + l;
                        }
                    sb.append("}");
                    }
                if (type == 10 && elen >= 2) {
                    sb.append("{");
                    for (int i = p + 2; i + 1 < p + elen && i + 1 < h.length; i += 2) sb.append(String.format("%02x%02x,", h[i] & 255, h[i + 1] & 255));
                    sb.append("}");
                    }
                if (type == 43 && elen >= 1) {
                    sb.append("{");
                    int vl = h[p] & 255;
                    for (int i = p + 1; i + 1 < p + 1 + vl && i + 1 < p + elen && i + 1 < h.length; i += 2) sb.append(String.format("%02x%02x,", h[i] & 255, h[i + 1] & 255));
                    sb.append("}");
                    }
                if (type == 13 && elen >= 2) {
                    sb.append("{");
                    for (int i = p + 2; i + 1 < p + elen && i + 1 < h.length; i += 2) sb.append(String.format("%02x%02x,", h[i] & 255, h[i + 1] & 255));
                    sb.append("}");
                    }
                if (type == 51 && elen >= 2) {
                    sb.append("{ks:");
                    int kp = p + 2;
                    int kend = Math.min(p + elen, h.length);
                    while (kp + 4 <= kend) {
                        int grp = ((h[kp] & 255) << 8) | (h[kp + 1] & 255);
                        int kl = ((h[kp + 2] & 255) << 8) | (h[kp + 3] & 255);
                        sb.append(String.format("%04x:%d,", grp, kl));
                        kp += 4 + kl;
                        }
                    sb.append("}");
                    }
                p += elen;
                }
            sb.append("]");
            return sb.toString();
            } catch (Exception e) {
            return "разбор не удался (" + e.getClass().getSimpleName() + ")";
            }
        }
    static byte[] captureClientHello(String host, boolean tls12Only) {
        java.net.ServerSocket dummy = null;
        javax.net.ssl.SSLSocket ssl = null;
        Socket raw = null;
        try {
            dummy = new java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"));
            final java.net.ServerSocket listener = dummy;
            final byte[][] captured = new byte[1][];
            Thread t = new Thread(() -> {
                Socket s = null;
                try {
                    s = listener.accept();
                    s.setSoTimeout(600);
                    java.io.InputStream in = s.getInputStream();
                    java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                    byte[] tmp = new byte[4096];
                    long deadline = System.nanoTime() + 4000000000L;
                    boolean done = false;
                    while (!done && buf.size() < 65536) {
                        int n = -2;
                        try {
                            n = in.read(tmp);
                            } catch (java.net.SocketTimeoutException e) {
                            n = buf.size() > 0 ? -1 : -2;
                            }
                        if (n == -1) done = true;
                        else if (n > 0) buf.write(tmp, 0, n);
                        if (System.nanoTime() > deadline) done = true;
                        }
                    captured[0] = buf.toByteArray();
                    } catch (Exception ignored) {
                    } finally {
                    if (s != null) try { s.close(); } catch (Exception ignored) { }
                    }
                });
            t.setDaemon(true);
            t.start();
            raw = new Socket();
            raw.connect(new InetSocketAddress("127.0.0.1", dummy.getLocalPort()), 2000);
            ssl = (javax.net.ssl.SSLSocket) ((javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault()).createSocket(raw, host, 443, false);
            if (tls12Only) ssl.setEnabledProtocols(new String[] { "TLSv1.2" });
            else {
                // ALPN h2/http1.1 like app stacks (96125): a
                // no-ALPN hello may be what video frontends drop.
                try {
                    javax.net.ssl.SSLParameters params = ssl.getSSLParameters();
                    params.setApplicationProtocols(new String[] { "h2", "http/1.1" });
                    ssl.setSSLParameters(params);
                    } catch (Throwable ignored) {
                    }
                }
            ssl.setSoTimeout(1200);
            try {
                ssl.startHandshake();
                } catch (Exception ignored) {
                }
            t.join(3000);
            byte[] hello = captured[0];
            if (hello != null && hello.length > 100 && hello[0] == 22) return hello;
            return null;
            } catch (Exception e) {
            return null;
            } finally {
            if (ssl != null) try { ssl.close(); } catch (Exception ignored) { }
            if (raw != null) try { raw.close(); } catch (Exception ignored) { }
            if (dummy != null) try { dummy.close(); } catch (Exception ignored) { }
            }
        }
    // Pad a captured ClientHello record to an app-like size by
    // appending a padding extension (type 21) and fixing the three
    // length fields; returns the input untouched on any parse
    // surprise (multi-record captures stay unpadded).
    static byte[] padClientHello(byte[] hello, int target) {
        try {
            if (hello == null || hello.length < 60 || hello.length >= target) return hello;
            if ((hello[0] & 0xFF) != 22) return hello;
            int recordLen = ((hello[3] & 0xFF) << 8) | (hello[4] & 0xFF);
            if (5 + recordLen != hello.length) return hello;
            int hsLen = ((hello[6] & 0xFF) << 16) | ((hello[7] & 0xFF) << 8) | (hello[8] & 0xFF);
            if (9 + hsLen != hello.length) return hello;
            int pos = 9 + 2 + 32;
            if (pos >= hello.length) return hello;
            pos += 1 + (hello[pos] & 0xFF);
            if (pos + 2 > hello.length) return hello;
            int ciphersLen = ((hello[pos] & 0xFF) << 8) | (hello[pos + 1] & 0xFF);
            pos += 2 + ciphersLen;
            if (pos >= hello.length) return hello;
            pos += 1 + (hello[pos] & 0xFF);
            if (pos + 2 > hello.length) return hello;
            int extPos = pos;
            int extLen = ((hello[extPos] & 0xFF) << 8) | (hello[extPos + 1] & 0xFF);
            if (extPos + 2 + extLen != hello.length) return hello;
            int add = target - hello.length;
            if (add <= 4) return hello;
            byte[] out = new byte[hello.length + 4 + add];
            System.arraycopy(hello, 0, out, 0, hello.length);
            int padExt = hello.length;
            out[padExt] = 0;
            out[padExt + 1] = 21;
            out[padExt + 2] = (byte) ((add >> 8) & 0xFF);
            out[padExt + 3] = (byte) (add & 0xFF);
            int newRecordLen = recordLen + 4 + add;
            out[3] = (byte) ((newRecordLen >> 8) & 0xFF);
            out[4] = (byte) (newRecordLen & 0xFF);
            int newHsLen = hsLen + 4 + add;
            out[6] = (byte) ((newHsLen >> 16) & 0xFF);
            out[7] = (byte) ((newHsLen >> 8) & 0xFF);
            out[8] = (byte) (newHsLen & 0xFF);
            int newExtLen = extLen + 4 + add;
            out[extPos] = (byte) ((newExtLen >> 8) & 0xFF);
            out[extPos + 1] = (byte) (newExtLen & 0xFF);
            return out;
            } catch (Exception e) {
            return hello;
            }
        }
    static byte[] largeClientHello(String host, int target) throws IOException {
        return largeClientHello(host, target, true);
        }
    // tls13=false caps supported_versions at TLS 1.2 so the server
    // answers with a 1.2 flight ending in ServerHelloDone (96121
    // flight measurement needs the done marker; 1.3 flights are
    // encrypted records with no boundary marker).
    static byte[] largeClientHello(String host, int target, boolean tls13) throws IOException {
        byte[] random = new byte[32];
        new java.security.SecureRandom().nextBytes(random);
        ByteArrayOutputStream ext = new ByteArrayOutputStream();
        byte[] hb = host.getBytes(StandardCharsets.US_ASCII);
        writeExt(ext, 0, concat(new byte[] { (byte) ((hb.length + 3) >> 8), (byte) (hb.length + 3), 0, (byte) (hb.length >> 8), (byte) hb.length }, hb));
        writeExt(ext, 10, new byte[] { 0, 8, 0, 29, 0, 23, 0, 24, 0, 25 });
        writeExt(ext, 13, new byte[] { 0, 20, 4, 3, 8, 4, 4, 1, 8, 5, 8, 6, 4, 2, 2, 1, 2, 3, 2, 2 });
        writeExt(ext, 43, tls13 ? new byte[] { 2, 3, 4 } : new byte[] { 2, 3, 3 });
        writeExt(ext, 45, new byte[] { 1, 1 });
        byte[] suites = new byte[] { 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, (byte) 0xc0, 0x2f, (byte) 0xc0, 0x30, (byte) 0xcc, (byte) 0xa9, (byte) 0xcc, (byte) 0xa8, (byte) 0xc0, 0x2b, (byte) 0xc0, 0x2c, 0x00, (byte) 0x9e, 0x00, (byte) 0x9c, 0x00, 0x33, 0x00, 0x2f };
        int bodyFixed = 2 + 32 + 1 + 2 + suites.length + 1 + 1 + 2 + ext.size();
        int padLen = Math.max(0, target - 5 - 4 - bodyFixed - 4);
        writeExt(ext, 21, new byte[padLen]);
        byte[] extBytes = ext.toByteArray();
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(3); body.write(3);
        body.write(random);
        body.write(0);
        body.write(suites.length >> 8); body.write(suites.length);
        body.write(suites);
        body.write(1); body.write(0);
        body.write(extBytes.length >> 8); body.write(extBytes.length);
        body.write(extBytes);
        byte[] b = body.toByteArray();
        ByteArrayOutputStream rec = new ByteArrayOutputStream();
        rec.write(22); rec.write(3); rec.write(1);
        rec.write((b.length + 4) >> 8); rec.write(b.length + 4);
        rec.write(1);
        rec.write(b.length >> 16); rec.write(b.length >> 8); rec.write(b.length);
        rec.write(b);
        return rec.toByteArray();
        }
    static void writeExt(ByteArrayOutputStream out, int type, byte[] data) throws IOException {
        out.write(type >> 8); out.write(type);
        out.write(data.length >> 8); out.write(data.length);
        out.write(data);
        }
    static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
        }
    }
