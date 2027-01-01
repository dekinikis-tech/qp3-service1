package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;
/** Bounded, consented preview probe. Tests local worker processes using DNS from Xray. */ final class PreviewAuto {
    interface Reporter {
        void log(String message);
        boolean cancelled();
        }
    static final String[] [] METHODS = {
        {
            "--tlsrec", "1+s" }, {
            "--oob", "1", "--tlsrec", "3+s" }, {
            "--split", "1+s" }, {
            "--split", "1", "--tlsrec", "1+s" }, {
            "--oob", "1" }, {
            "--fake", "-1", "--tlsrec", "1+s" }
        };
    static String[] flags(int n) {
        return METHODS[ n];
        }
    // 96253: aux process registry + allocated ports. Aux ports
    // used to be FIXED per select (20400+/20500+/20600+/20900):
    // an aux process orphaned by an abruptly killed app process
    // (its finally block never runs) holds the port forever -
    // the next session's aux fails to bind silently (output to
    // /dev/null) and probes hit the stale orphan or nothing.
    // That is the leading explanation for the media-aux
    // regression from 96248 on (wins in 96243-96247, then dead
    // in every session). Defenses: allocated port blocks that
    // never repeat within a process lifetime, a registry the
    // service shutdown can kill wholesale, and a /proc reap of
    // stale aux at session start (cross-process-death orphans).
    private static final java.util.concurrent.atomic.AtomicInteger AUX_PORT = new java.util.concurrent.atomic.AtomicInteger(21000);
    static int auxPort() {
        return AUX_PORT.getAndIncrement();
        }
    static int auxPortBlock() {
        return AUX_PORT.getAndAdd(64);
        }
    static final java.util.Set < Process > AUX_PROCS = Collections.synchronizedSet(new java.util.HashSet < Process > ());
    static Process auxStart(java.util.List < String > cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start();
        AUX_PROCS.add(p);
        return p;
        }
    static void auxStop(Process p) {
        if (p == null) return;
        AUX_PROCS.remove(p);
        try {
            ProcessTermination.stop(p, 300); } catch (Exception ignored) {
            }
        }
    static void killAllAux() {
        java.util.List < Process > copy;
        synchronized (AUX_PROCS) {
            copy = new ArrayList < > (AUX_PROCS);
            AUX_PROCS.clear();
            }
        for (Process p : copy) try {
            ProcessTermination.stop(p, 300); } catch (Exception ignored) {
            }
        }
    // Sweep-wait until aux ports accept or their processes die;
    // returns how many are up. A failed bind (orphan on the port)
    // used to be invisible - every probe then timed out and the
    // journal could not distinguish engine-dead from DPI-dead.
    static int awaitAuxCount(java.util.List < Process > procs, java.util.List < Integer > ports, long timeoutMs) {
        java.util.Set < Integer > up = new java.util.HashSet < > ();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (System.nanoTime() < deadline && up.size() < procs.size()) {
            boolean anyAlive = false;
            for (int i = 0; i < procs.size(); i ++) {
                if (up.contains(i)) continue;
                if (!procs.get(i).isAlive()) continue;
                anyAlive = true;
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress("127.0.0.1", ports.get(i)), 150);
                    up.add(i);
                    } catch (Exception ignored) {
                    }
                }
            if (!anyAlive) break;
            try { Thread.sleep(60); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
            }
        return up.size();
        }
    // Kill aux byedpi orphans from a previous session whose app
    // process died mid-walk (same-UID /proc scan). Aux cmdlines
    // carry --port >= 20000 and never --host-cache (only the main
    // planner engine has that); a stale main engine is reaped
    // only when the caller knows our own bypass is dead.
    // Returns kill count.
    static int reapStaleAux(String enginePath, boolean reapMainIfDead) {
        int killed = 0;
        try {
            String needle = new File(enginePath).getName();
            File[] entries = new File("/proc").listFiles();
            if (entries == null) return 0;
            long self = ProcessHandle.current().pid();
            for (File e : entries) {
                String name = e.getName();
                if (!name.matches("[0-9]+")) continue;
                long pid;
                try { pid = Long.parseLong(name); } catch (Exception ex) { continue; }
                if (pid == self) continue;
                try {
                    String cmd = new String(java.nio.file.Files.readAllBytes(new File(e, "cmdline").toPath()), StandardCharsets.UTF_8).replace('\0', ' ');
                    if (!cmd.contains(needle)) continue;
                    int pi = cmd.indexOf("--port");
                    if (pi < 0) continue;
                    String[] parts = cmd.substring(pi + 6).trim().split("\\s+");
                    if (parts.length == 0) continue;
                    int port = Integer.parseInt(parts[0]);
                    boolean isMain = cmd.contains("--host-cache");
                    if (isMain ? !(reapMainIfDead && port == 19993) : port < 20000) continue;
                    ProcessHandle.of(pid).ifPresent(h -> h.destroy());
                    killed++;
                    } catch (Exception ignored) {
                    }
                }
            } catch (Exception ignored) {
            }
        return killed;
        }
    // Local relay that pads the first TLS ClientHello flight to 517
    // bytes (the size of the Discord app's Cronet hello on device,
    // ByeDPI debug "n=517") by inserting a TLS padding extension.
    // Probes previously used the much smaller Java ClientHello,
    // which passed methods that then failed for the real app (same
    // trap as youtubei in 96072). Oversized or unparsable hellos
    // pass through byte-exact.
    static Socket padded(Socket upstream) throws Exception {
        ServerSocket listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        Socket client = new Socket();
        try {
            client.connect(new InetSocketAddress("127.0.0.1", listener.getLocalPort()), 2000);
            } catch (Exception e) {
            try { listener.close(); } catch (Exception ignored) { }
            try { client.close(); } catch (Exception ignored) { }
            throw e;
            }
        Thread t = new Thread(() -> {
            Socket down = null;
            try {
                down = listener.accept();
                int timeout = upstream.getSoTimeout();
                if (timeout > 0) down.setSoTimeout(timeout);
                final Socket d = down;
                Thread back = new Thread(() -> pump(upstream, d, true), "pad-relay-back");
                back.setDaemon(true);
                back.start();
                InputStream in = d.getInputStream();
                OutputStream out = upstream.getOutputStream();
                byte[] hdr = readSome(in, 5);
                if (hdr != null && hdr.length == 5 && hdr[0] == 22) {
                    int len = ((hdr[3] & 255) << 8) | (hdr[4] & 255);
                    byte[] body = readSome(in, len);
                    if (body != null && body.length == len) {
                        byte[] rec = new byte[5 + len];
                        System.arraycopy(hdr, 0, rec, 0, 5);
                        System.arraycopy(body, 0, rec, 5, len);
                        out.write(padHello(rec));
                        out.flush();
                        }
                    else {
                        out.write(hdr);
                        if (body != null) out.write(body);
                        out.flush();
                        }
                    }
                else {
                    if (hdr != null) out.write(hdr);
                    out.flush();
                    }
                pump(d, upstream, false);
                } catch (Exception e) {
                try { if (down != null) down.close(); } catch (Exception ignored) { }
                try { upstream.close(); } catch (Exception ignored) { }
                } finally {
                try { listener.close(); } catch (Exception ignored) { }
                }
            }, "pad-relay");
        t.setDaemon(true);
        t.start();
        return client;
        }
    static byte[] readSome(InputStream in, int n) throws IOException {
        byte[] b = new byte[n];
        int p = 0;
        while (p < n) {
            int k = in.read(b, p, n - p);
            if (k < 0) return p == 0 ? null : Arrays.copyOf(b, p);
            p += k;
            }
        return b;
        }
    static void pump(Socket from, Socket to, boolean closeTo) {
        try {
            InputStream in = from.getInputStream();
            OutputStream out = to.getOutputStream();
            byte[] buf = new byte[16384];
            int k;
            while ((k = in.read(buf)) >= 0) {
                if (k == 0) continue;
                out.write(buf, 0, k);
                out.flush();
                }
            } catch (Exception ignored) {
            } finally {
            try { if (closeTo) to.close(); else from.close(); } catch (Exception ignored) { }
            }
        }
    static byte[] padHello(byte[] rec) {
        try {
            if (rec.length >= 517 || rec.length < 48) return rec;
            if (rec[0] != 22 || rec[5] != 1) return rec;
            int hsLen = ((rec[6] & 255) << 16) | ((rec[7] & 255) << 8) | (rec[8] & 255);
            if (5 + 4 + hsLen != rec.length) return rec;
            int p = 5 + 4 + 2 + 32;
            int sidLen = rec[p] & 255;
            p += 1 + sidLen;
            int csLen = ((rec[p] & 255) << 8) | (rec[p + 1] & 255);
            p += 2 + csLen;
            int compLen = rec[p] & 255;
            p += 1 + compLen;
            if (p + 2 > rec.length) return rec;
            int extLen = ((rec[p] & 255) << 8) | (rec[p + 1] & 255);
            if (p + 2 + extLen != rec.length) return rec;
            int add = 517 - rec.length;
            int padData = add - 4;
            if (padData < 0) return rec;
            byte[] out = new byte[rec.length + add];
            System.arraycopy(rec, 0, out, 0, rec.length);
            int recLen = rec.length - 5 + add;
            out[3] = (byte) (recLen >> 8);
            out[4] = (byte) recLen;
            int nhs = hsLen + add;
            out[6] = (byte) (nhs >> 16);
            out[7] = (byte) (nhs >> 8);
            out[8] = (byte) nhs;
            int next = extLen + add;
            out[p] = (byte) (next >> 8);
            out[p + 1] = (byte) next;
            int ep = rec.length;
            out[ep] = 0;
            out[ep + 1] = 21;
            out[ep + 2] = (byte) (padData >> 8);
            out[ep + 3] = (byte) padData;
            return out;
            } catch (Exception e) {
            return rec;
            }
        }
    static byte[] read(InputStream in, int n) throws IOException {
        byte[] b = new byte[ n];
        int p = 0;
        while (p < n) {
            int k = in.read(b, p, n - p);
            if (k < 0) throw new EOFException();
            p += k;
            }
        return b;
        }
    static Socket socks(int port) throws Exception {
        return socks(port, null);
        }
    static Socket socks(int port, ProbeGroup group) throws Exception {
        Socket s = new Socket();
        try {
            if (group != null) group.add(s);
            s.connect(new InetSocketAddress("127.0.0.1", port), 1500);
            s.setSoTimeout(8000);
            s.getOutputStream().write(new byte[] {
                5, 1, 0 });
            if (!Arrays.equals(read(s.getInputStream(), 2), new byte[] {
                5, 0 })) throw new IOException("SOCKS handshake");
            return s;
            } catch (Exception e) {
            try {
                s.close();
                } catch (IOException ignored) {
                }
            if (group != null) group.remove(s);
            throw e;
            }
        }
    static List < InetAddress > dns() throws Exception {
        return dns("i.ytimg.com");
        }
    static List < InetAddress > dns(String name) throws Exception {
        try(Socket c = socks(19991); DatagramSocket udp = new DatagramSocket()) {
            c.getOutputStream().write(new byte[] {
                5, 3, 0, 1, 0, 0, 0, 0, 0, 0 });
            InputStream in = c.getInputStream();
            byte[] hdr = read(in, 4);
            if (hdr[ 1] != 0 || hdr[ 3] != 1) throw new IOException("DNS SOCKS");
            byte[] endpoint = read(in, 6);
            int port = ((endpoint[ 4] & 255) << 8) | (endpoint[ 5] & 255);
            udp.setSoTimeout(8000);
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            b.write(new byte[] {
                0, 0, 0, 1, 1, 1, 1, 1, 0, 53, 0x37, 0x19, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
            for (String part : name.split("\\.")) {
                byte[] label = part.getBytes(StandardCharsets.US_ASCII);
                if (label.length == 0 || label.length > 63) throw new IOException("DNS name");
                b.write(label.length);
                b.write(label);
                }
            b.write(new byte[] {
                0, 0, 1, 0, 1 });
            byte[] q = b.toByteArray();
            udp.send(new DatagramPacket(q, q.length, InetAddress.getByName("127.0.0.1"), port));
            byte[] buf = new byte[ 4096];
            DatagramPacket packet = new DatagramPacket(buf, buf.length);
            udp.receive(packet);
            int len = packet.getLength(), off = 10;
            if (len < off + 12 || buf[ off] != 0x37 || buf[ off + 1] != 0x19 || (buf[ off + 3] & 15) != 0) throw new IOException("DNS ответ");
            int questions = u16(buf, off + 4), answers = u16(buf, off + 6);
            int p = off + 12;
            for (int i = 0; i < questions; i ++) {
                p = skipName(buf, p, len);
                p += 4;
                }
            List < InetAddress > ips = new ArrayList < > ();
            for (int i = 0; i < answers; i ++) {
                p = skipName(buf, p, len);
                if (p + 10 > len) throw new IOException("DNS запись");
                int type = u16(buf, p), size = u16(buf, p + 8);
                p += 10;
                if (p + size > len) throw new IOException("DNS длина");
                if (type == 1 && size == 4) ips.add(InetAddress.getByAddress(Arrays.copyOfRange(buf, p, p + 4)));
                p += size;
                }
            if (ips.isEmpty()) throw new IOException("нет IPv4 в DNS");
            return ips;
            }
        }
    static int u16(byte[] b, int p) {
        return ((b[ p] & 255) << 8) | (b[ p + 1] & 255);
        }
    static int skipName(byte[] b, int p, int len) throws IOException {
        while (p < len) {
            int n = b[ p ++] & 255;
            if (n == 0) return p;
            if ((n & 192) == 192) {
                if (p >= len) break;
                return p + 1;
                }
            if ((n & 192) != 0 || p + n > len) break;
            p += n;
            }
        throw new IOException("DNS имя");
        }
    static String probeAddress(int port, InetAddress ip) throws Exception {
        return probeAddress(port, ip, null);
        }
    static String probeAddress(int port, InetAddress ip, ProbeGroup group) throws Exception {
        String phase = "локальный SOCKS";
        Socket raw = null;
        try {
            for (int i = 0; i < 20; i ++) {
                try {
                    raw = socks(port, group);
                    break;
                    } catch (IOException e) {
                    if (group != null && group.isClosed()) throw e;
                    Thread.sleep(100);
                    }
                }
            if (raw == null) throw new IOException("нет ответа");
            try(Socket s = raw) {
                byte[] addr = ip.getAddress();
                ByteArrayOutputStream req = new ByteArrayOutputStream();
                req.write(new byte[] {
                    5, 1, 0, 1 });
                req.write(addr);
                req.write(new byte[] {
                    1, (byte) 187 });
                phase = "TCP к серверу";
                s.getOutputStream().write(req.toByteArray());
                byte[] h = read(s.getInputStream(), 4);
                if (h[ 1] != 0) throw new IOException("отказ SOCKS " + (h[ 1] & 255));
                int count = h[ 3] == 1 ? 4 : h[ 3] == 4 ? 16 : - 1;
                if (count < 0) throw new IOException("адрес SOCKS");
                read(s.getInputStream(), count + 2);
                phase = "TLS";
                SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                try(SSLSocket tls = (SSLSocket) factory.createSocket(s, "i.ytimg.com", 443, false)) {
                    tls.setSoTimeout(8000);
                    SSLParameters pars = tls.getSSLParameters();
                    pars.setEndpointIdentificationAlgorithm("HTTPS");
                    tls.setSSLParameters(pars);
                    tls.startHandshake();
                    phase = "ответ HTTPS";
                    tls.getOutputStream().write(("GET /vi/dQw4w9WgXcQ/hqdefault.jpg HTTP/1.1\r\nHost: i.ytimg.com\r\nRange: bytes=0-1023\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    InputStream in = tls.getInputStream();
                    ByteArrayOutputStream head = new ByteArrayOutputStream();
                    int ch;
                    while (head.size() < 8192 && (ch = in.read()) != - 1) {
                        head.write(ch);
                        byte[] v = head.toByteArray();
                        int n = v.length;
                        if (n >= 4 && v[ n - 4] == 13 && v[ n - 3] == 10 && v[ n - 2] == 13 && v[ n - 1] == 10) break;
                        }
                    String headers = head.toString("ISO-8859-1").toLowerCase(Locale.ROOT);
                    if (!(headers.startsWith("http/1.1 200 ") || headers.startsWith("http/1.1 206 ")) || !headers.contains("content-type: image/")) throw new IOException("не изображение");
                    phase = "данные изображения";
                    if (in.read() < 0) throw new IOException("пустой ответ");
                    return "изображение получено";
                    }
                }
            } catch (Exception e) {
            throw new IOException(phase + ": " + (e instanceof SocketTimeoutException ? "тайм-аут" : e instanceof SSLException ? "ошибка TLS" : "ошибка соединения"), e);
            } finally {
            if (group != null && raw != null) group.remove(raw);
            }
        }
    static final class ProbeGroup {
        private boolean closed;
        private final Set < Process > processes = new HashSet < > ();
        private final Set < Socket > sockets = new HashSet < > ();
        synchronized void add(Socket s) throws IOException {
            if (closed) throw new IOException("probe group closed");
            sockets.add(s);
            }
        synchronized void remove(Socket s) {
            sockets.remove(s);
            }
        synchronized boolean isClosed() {
            return closed;
            }
        synchronized Process start(List < String > command) throws IOException {
            if (closed) throw new IOException("probe group closed");
            Process p = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start();
            processes.add(p);
            return p;
            }
        synchronized void remove(Process p) {
            processes.remove(p);
            }
        void close() {
            List < Process > copy;
            List < Socket > connections;
            synchronized (this) {
                if (closed) return;
                closed = true;
                copy = new ArrayList < > (processes);
                processes.clear();
                connections = new ArrayList < > (sockets);
                sockets.clear();
                }
            for (Socket s : connections) try {
                s.close();
                } catch (IOException ignored) {
                }
            for (Process p : copy) try {
                ProcessTermination.stop(p, 300);
                } catch (Exception ignored) {
                }
            }
        }
    static String probe(String bin, int index, List < InetAddress > ips) throws Exception {
        return probe(bin, index, ips, null);
        }
    static String probe(String bin, int index, List < InetAddress > ips, ProbeGroup group) throws Exception {
        int port = auxPort();
        ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", Integer.toString(port)));
        cmd.addAll(Arrays.asList(METHODS[ index]));
        Process proc = group == null ? auxStart(cmd) : group.start(cmd);
        try {
            StringBuilder failures = new StringBuilder();
            for (int i = 0; i < Math.min(2, ips.size()); i ++) {
                if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                try {
                    return probeAddress(port, ips.get(i), group) + " (адрес " + (i + 1) + ")";
                    } catch (Exception e) {
                    if (i > 0) failures.append("; ");
                    failures.append("адрес ").append(i + 1).append(": ").append(e.getMessage());
                    }
                }
            throw new IOException(failures.toString());
            } finally {
            if (group != null) {
                try {
                    ProcessTermination.stop(proc, 1000); } catch (Exception ignored) {
                }
                group.remove(proc);
                } else auxStop(proc);
            }
        }
    static String selectImageIp(Reporter r) {
        return selectImageIp(r, 19993);
        }
    static String selectImageIp(Reporter r, int proxyPort) {
        String[] candidates = {
            "142.251.154.13", "142.251.147.6", "142.251.14.136", "142.251.144.6", "142.251.145.6", "142.251.146.6", "142.251.148.6", "142.251.149.6", "192.178.40.6", "192.178.41.6", "142.250.150.91" };
        ExecutorService pool = Executors.newFixedThreadPool(candidates.length);
        ExecutorCompletionService < String > done = new ExecutorCompletionService < > (pool);
        List < Future < String >> jobs = new ArrayList < > ();
        ProbeGroup group = new ProbeGroup();
        try {
            for (String candidate : candidates) jobs.add(done.submit(() -> {
                try {
                    probeAddress(proxyPort, InetAddress.getByName(candidate), group); return candidate; } catch (Exception ignored) {
                    return ""; }
                }));
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(11);
            for (int completed = 0; completed < candidates.length;) {
                if (r.cancelled()) return null;
                long left = end - System.nanoTime();
                if (left <= 0) break;
                Future < String > f = done.poll(Math.min(left, TimeUnit.MILLISECONDS.toNanos(250)), TimeUnit.NANOSECONDS);
                if (f == null) continue;
                completed ++;
                try {
                    String ip = f.get();
                    if (!ip.isEmpty()) {
                        r.log("превью: найден альтернативный IPv4, HTTPS и сертификат проверены; будет применён только для i.ytimg.com");
                        return ip;
                        }
                    } catch (Exception ignored) {
                    }
                }
            r.log("превью: альтернативные IPv4 не прошли HTTPS; DNS не изменён");
            return null;
            } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
            } finally {
            for (Future < String > job : jobs) job.cancel(true);
            group.close();
            pool.shutdownNow();
            }
        }
    interface MethodProbe {
        String run(int method) throws Exception;
        }
    static final class Trial {
        final int method;
        final String result;
        Trial(int m, String r) {
            method = m;
            result = r;
            }
        }
    static int race(final Reporter reporter, final MethodProbe probe, long timeoutMillis) {
        ExecutorService pool = Executors.newFixedThreadPool(METHODS.length);
        CompletionService < Trial > done = new ExecutorCompletionService < > (pool);
        List < Future < Trial >> jobs = new ArrayList < > ();
        int selected = - 1, fakeFallback = - 1;
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        try {
            for (int i = 0; i < METHODS.length; i ++) {
                final int method = i;
                jobs.add(done.submit(() -> {
                    try {
                        return new Trial(method, probe.run(method)); } catch (Exception e) {
                        return new Trial(method, null); }
                    }));
                }
            int completed = 0;
            while (completed < METHODS.length && !reporter.cancelled()) {
                long left = end - System.nanoTime();
                if (left <= 0) break;
                Future < Trial > f = done.poll(Math.min(left, TimeUnit.SECONDS.toNanos(1)), TimeUnit.NANOSECONDS);
                if (f == null) continue;
                completed ++;
                Trial t = f.get();
                if (t.result != null) {
                    if (t.method == 5) {
                        fakeFallback = t.method;
                        } else {
                        selected = t.method;
                        break;
                        }
                    }
                }
            if (!reporter.cancelled() && selected < 0) selected = fakeFallback;
            } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            selected = - 1;
            } catch (Exception ignored) {
            selected = - 1;
            } finally {
            for (Future < Trial > j : jobs) j.cancel(true);
            pool.shutdownNow();
            }
        return reporter.cancelled() ? - 1 : selected;
        }
    static int select(String bin, Reporter r) {
        List < InetAddress > ips;
        try {
            ips = dns();
            r.log("автоподбор превью: DNS IPv4 получен, адресов для теста: " + Math.min(2, ips.size()));
            } catch (Exception e) {
            r.log("автоподбор превью: DNS не ответил, исходный режим сохранён");
            return - 1;
            }
        if (r.cancelled()) return - 1;
        final List < InetAddress > candidates = ips;
        ProbeGroup group = new ProbeGroup();
        int chosen;
        try {
            chosen = race(r, method -> probe(bin, method, candidates, group), 21000);
            } finally {
            group.close();
            }
        r.log(chosen < 0 ? "автоподбор превью: проверка не прошла, исходный режим сохранён" : "автоподбор превью: выбран способ " + (chosen + 1) + "; это проверка отдельной картинки, не YouTube целиком");
        return chosen;
        }
    }
