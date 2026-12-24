package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
/** Direct, unauthenticated obfuscated2 MTProto. No account, proxy secret, or user traffic. */ final class TelegramAuto {
    static final int PROBE_PORT_BASE = 21700;
    static final String[] IPS = {
        "149.154.175.50", "149.154.167.51", "95.161.76.100", "149.154.175.100", "149.154.167.91", "149.154.171.5", "91.108.56.130", "149.154.167.50" };
    static final String[] [] FLAGS = {
        {
            "--oob", "1", "--tlsrec", "-5+se" }, {
            "--split", "8" }, {
            "--tlsrec", "1+s" }, {
            "--split", "1" }, {
            "--split", "2" }, {
            "--disorder", "1" }
        };
    static final class Choice {
        final String ip;
        final int method;
        Choice(String i, int m) {
            ip = i;
            method = m;
            }
        }
    static final SecureRandom RANDOM = new SecureRandom();
    private static volatile List < Choice > lastCandidates = Collections.emptyList();
    static List < Choice > candidates() {
        return new ArrayList < > (lastCandidates);
        }
    static byte[] le(int n) {
        return new byte[] {
            (byte) n, (byte) (n >> > 8), (byte) (n >> > 16), (byte) (n >> > 24) };
        }
    static Cipher aes(byte[] key, byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return c;
        }
    static boolean allowed(byte[] s) {
        int b = s[ 0] & 255;
        if (b == 0xef) return false;
        if (s[ 4] == 0 && s[ 5] == 0 && s[ 6] == 0 && s[ 7] == 0) return false;
        int v = (s[ 0] & 255) | ((s[ 1] & 255) << 8) | ((s[ 2] & 255) << 16) | ((s[ 3] & 255) << 24);
        return v != 0x44414548 && v != 0x54534f50 && v != 0x20544547 && v != 0x4954504f && v != 0xeeeeeeee && v != 0xdddddddd && v != 0x02010316;
        }
    static final class ProbeFailure extends IOException {
        final int phase;
        ProbeFailure(int p, Exception cause) {
            super("probe failed", cause);
            phase = p;
            }
        }
    static void check(int port, String ip) throws Exception {
        check(port, ip, null);
        }
    static void check(int port, String ip, PreviewAuto.ProbeGroup group) throws Exception {
        Socket raw = null;
        int phase = 0;
        try {
            for (int i = 0; i < 20; i ++) {
                try {
                    raw = PreviewAuto.socks(port, group);
                    break;
                    } catch (IOException e) {
                    if (group != null && group.isClosed()) throw e;
                    Thread.sleep(100);
                    }
                }
            if (raw == null) throw new IOException("proxy");
            try(Socket s = raw) {
                phase = 1;
                s.setSoTimeout(5000);
                ByteArrayOutputStream req = new ByteArrayOutputStream();
                req.write(new byte[] {
                    5, 1, 0, 1 });
                byte[] addr = InetAddress.getByName(ip).getAddress();
                if (addr.length != 4) throw new IOException("IPv4");
                req.write(addr);
                req.write(new byte[] {
                    1, (byte) 187 });
                s.getOutputStream().write(req.toByteArray());
                byte[] hdr = PreviewAuto.read(s.getInputStream(), 4);
                if (hdr[ 1] != 0) throw new IOException("connect");
                int n = hdr[ 3] == 1 ? 6 : hdr[ 3] == 4 ? 18 : - 1;
                if (n < 0) throw new IOException("address");
                PreviewAuto.read(s.getInputStream(), n);
                phase = 2;
                byte[] seed = new byte[ 64];
                do {
                    RANDOM.nextBytes(seed);
                    } while (!allowed(seed));
                Arrays.fill(seed, 56, 60, (byte) 0xef);
                byte[] reverse = new byte[ 48];
                for (int i = 0; i < 48; i ++) reverse[ i] = seed[ 55 - i];
                Cipher enc = aes(Arrays.copyOfRange(seed, 8, 40), Arrays.copyOfRange(seed, 40, 56));
                Cipher dec = aes(Arrays.copyOfRange(reverse, 0, 32), Arrays.copyOfRange(reverse, 32, 48));
                byte[] encrypted = enc.update(seed);
                if (encrypted == null || encrypted.length != 64) throw new IOException("cipher header");
                byte[] nonce = new byte[ 16];
                RANDOM.nextBytes(nonce);
                ByteArrayOutputStream msg = new ByteArrayOutputStream();
                msg.write(new byte[ 8]);
                long mid = (System.currentTimeMillis() / 1000L) << 32;
                for (int i = 0; i < 8; i ++) msg.write((int) (mid >> > (8 * i)) & 255);
                msg.write(le(20));
                msg.write(le(0xbe7e8ef1));
                msg.write(nonce);
                byte[] body = msg.toByteArray();
                ByteArrayOutputStream plain = new ByteArrayOutputStream();
                plain.write(body.length / 4);
                plain.write(body);
                byte[] payload = enc.update(plain.toByteArray());
                if (payload == null) throw new IOException("cipher payload");
                ByteArrayOutputStream wire = new ByteArrayOutputStream();
                wire.write(seed, 0, 56);
                wire.write(encrypted, 56, 8);
                wire.write(payload);
                phase = 3;
                s.getOutputStream().write(wire.toByteArray());
                s.getOutputStream().flush();
                phase = 3;
                InputStream in = s.getInputStream();
                int first = dec.update(PreviewAuto.read(in, 1)) [ 0] & 255;
                if (first == 127) {
                    byte[] z = dec.update(PreviewAuto.read(in, 3));
                    n = (z[ 0] & 255) | ((z[ 1] & 255) << 8) | ((z[ 2] & 255) << 16);
                    } else n = first;
                n *= 4;
                if (n < 40 || n > 4096) throw new IOException("length");
                byte[] answer = dec.update(PreviewAuto.read(in, n));
                if (answer == null || !Arrays.equals(Arrays.copyOfRange(answer, 0, 8), new byte[ 8]) || !Arrays.equals(Arrays.copyOfRange(answer, 20, 24), le(0x05162463)) || !Arrays.equals(Arrays.copyOfRange(answer, 24, 40), nonce)) throw new IOException("response");
                }
            } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw e;
            } catch (Exception e) {
            throw new ProbeFailure(phase, e);
            } finally {
            if (group != null && raw != null) group.remove(raw);
            }
        }
    static String randomToken() {
        byte[] bytes = new byte[ 16];
        RANDOM.nextBytes(bytes);
        char[] alphabet = "0123456789abcdef".toCharArray(), out = new char[ 32];
        for (int i = 0; i < bytes.length; i ++) {
            out[ 2 * i] = alphabet[ (bytes[ i] & 255) >> > 4];
            out[ 2 * i + 1] = alphabet[ bytes[ i] & 15];
            }
        return new String(out);
        }
    static void awaitOwnedListener(Process p, String token, PreviewAuto.Reporter report) throws Exception {
        CountDownLatch ready = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean matched = new java.util.concurrent.atomic.AtomicBoolean(false);
        Thread reader = new Thread(() -> {
            try(BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream(), java.nio.charset.StandardCharsets.UTF_8))) {
                String line; while ((line = in.readLine()) != null) {
                    if (line.equals("SCOUT_PROBE_READY " + token)) {
                        matched.set(true); ready.countDown(); }
                    }
                } catch (IOException ignored) {
                } finally {
                ready.countDown(); }
            }, "telegram-proxy-ready");
        reader.setDaemon(true);
        reader.start();
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(2000);
        while (!report.cancelled() && System.nanoTime() < end) {
            if (ready.await(100, TimeUnit.MILLISECONDS)) break;
            if (!p.isAlive()) break;
            }
        if (report.cancelled()) throw new InterruptedException("cancelled");
        if (!matched.get() || !p.isAlive()) throw new IOException("Telegram proxy did not confirm listener");
        }
    static List < Choice > select(String bin, PreviewAuto.Reporter report) {
        lastCandidates = Collections.emptyList();
        List < Choice > tested = new ArrayList < > ();
        List < Process > procs = new ArrayList < > ();
        List < Future < Choice >> jobs = new ArrayList < > ();
        List < Choice > found = new ArrayList < > ();
        PreviewAuto.ProbeGroup group = new PreviewAuto.ProbeGroup();
        ExecutorService pool = Executors.newFixedThreadPool(12);
        ExecutorCompletionService < Choice > done = new ExecutorCompletionService < > (pool);
        java.util.concurrent.atomic.AtomicIntegerArray failures = new java.util.concurrent.atomic.AtomicIntegerArray(4);
        try {
            for (int m = 0; m < FLAGS.length; m ++) {
                if (report.cancelled()) return Collections.emptyList();
                int port = PROBE_PORT_BASE + m;
                try(ServerSocket guard = new ServerSocket()) {
                    guard.bind(new InetSocketAddress("127.0.0.1", port));
                    }
                ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", Integer.toString(port)));
                cmd.addAll(Arrays.asList(FLAGS[ m]));
                String token = randomToken();
                ProcessBuilder builder = new ProcessBuilder(cmd).redirectErrorStream(true);
                builder.environment().put("SCOUT_PROBE_TOKEN", token);
                Process p = builder.start();
                procs.add(p);
                awaitOwnedListener(p, token, report);
                }
            for (String ip : IPS) for (int m = 0; m < FLAGS.length; m ++) {
                final int method = m;
                final Process owner = procs.get(m);
                jobs.add(done.submit(() -> {
                    try {
                        if (!owner.isAlive()) return null; check(PROBE_PORT_BASE + method, ip, group); check(PROBE_PORT_BASE + method, ip, group); return owner.isAlive() ? new Choice(ip, method) : null; } catch (ProbeFailure e) {
                        failures.incrementAndGet(e.phase); return null; } catch (Exception e) {
                        return null; }
                    }));
                }
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(18);
            for (int completed = 0; completed < jobs.size();) {
                if (report.cancelled()) break;
                long left = end - System.nanoTime();
                if (left <= 0) break;
                Future < Choice > f = done.poll(Math.min(left, TimeUnit.MILLISECONDS.toNanos(200)), TimeUnit.NANOSECONDS);
                if (f == null) continue;
                completed ++;
                try {
                    Choice c = f.get();
                    if (c != null) {
                        tested.add(c);
                        boolean exists = false;
                        for (Choice x : found) if (x.ip.equals(c.ip)) exists = true;
                        if (!exists) found.add(c);
                        if (found.size() == IPS.length) break;
                        }
                    } catch (Exception ignored) {
                    }
                }
            if (report.cancelled()) return Collections.emptyList();
            lastCandidates = Collections.unmodifiableList(new ArrayList < > (tested));
            report.log(found.isEmpty() ? "Telegram: прямой обфусцированный MTProto не ответил; прежний режим сохранён" : "Telegram: прямой обфусцированный MTProto дважды ответил без аккаунта; адресов: " + found.size() + " из " + IPS.length + "; приложение и сообщения не проверены");
            if (found.isEmpty() && !report.cancelled()) report.log("Telegram: ошибки завершённых попыток — локальный SOCKS/TCP через SOCKS/криптография/ожидание ответа: " + failures.get(0) + "/" + failures.get(1) + "/" + failures.get(2) + "/" + failures.get(3) + "; незавершённые не учитываются");
            return found;
            } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Collections.emptyList();
            } catch (Exception e) {
            if (!report.cancelled()) report.log("Telegram: тестовый процесс не запустился или порт занят; настройка Telegram не изменена");
            return Collections.emptyList();
            } finally {
            group.close();
            for (Future < Choice > f : jobs) f.cancel(true);
            pool.shutdownNow();
            for (Process p : procs) {
                try {
                    ProcessTermination.stop(p, 500);
                    } catch (Exception e) {
                    // stop() already escalates to destroyForcibly(); one bounded
                    // retry covers a child that ignored the first forcible kill.
                    try {
                        ProcessTermination.stop(p, 500); } catch (Exception ignored) {
                        }
                    }
                }
            }
        }
    /** Verify chosen methods once more through the final Xray-to-ByeDPI chain. */ static List < Choice > verifyFinal(List < Choice > selected, PreviewAuto.Reporter report) {
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, Math.min(6, selected.size())));
        CompletionService < Choice > done = new ExecutorCompletionService < > (pool);
        List < Future < Choice >> futures = new ArrayList < > ();
        List < Choice > ok = new ArrayList < > ();
        PreviewAuto.ProbeGroup group = new PreviewAuto.ProbeGroup();
        try {
            for (Choice c : selected) futures.add(done.submit(() -> {
                try {
                    check(19991, c.ip, group); return c; } catch (Exception e) {
                    return null; }
                }));
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(8);
            for (int completed = 0; completed < selected.size() && !report.cancelled();) {
                long left = end - System.nanoTime();
                if (left <= 0) break;
                Future < Choice > f = done.poll(Math.min(left, TimeUnit.MILLISECONDS.toNanos(200)), TimeUnit.NANOSECONDS);
                if (f == null) continue;
                completed ++;
                Choice c = f.get();
                if (c != null) ok.add(c);
                }
            } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            } catch (Exception ignored) {
            } finally {
            group.close();
            for (Future < Choice > f : futures) f.cancel(true);
            pool.shutdownNow();
            }
        if (report.cancelled()) return Collections.emptyList();
        report.log("Telegram: итоговую цепочку прошли " + ok.size() + " из " + selected.size() + "; аккаунт и сообщения не проверены");
        return ok;
        }
    }
