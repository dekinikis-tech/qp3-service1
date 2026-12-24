package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.util.concurrent.*;
/** Independent diagnostic only. Sends TCP connects and SOCKS CONNECT requests, no account data. */ final class TelegramDiagnostic {
    interface Reporter {
        boolean cancelled();
        void log(String message);
        }
    static final int CONNECT_MS = 3500, READ_MS = 3500;
    static String kind(Exception e) {
        if (e instanceof SocketTimeoutException) return "тайм-аут";
        if (e instanceof ConnectException) return "соединение отклонено/недоступно";
        if (e instanceof NoRouteToHostException) return "нет маршрута/узел недоступен";
        if (e instanceof EOFException) return "соединение закрыто";
        if (e instanceof SocketException) return "ошибка сокета";
        return "ошибка " + e.getClass().getSimpleName();
        }
    static byte[] read(InputStream in, int n) throws IOException {
        byte[] b = new byte[ n];
        int p = 0;
        while (p < n) {
            int r = in.read(b, p, n - p);
            if (r < 0) throw new EOFException();
            p += r;
            }
        return b;
        }
    static String reply(int r) {
        switch (r) {
            case 1 : return "общий отказ";
            case 2 : return "запрещено правилами";
            case 3 : return "сеть недоступна";
            case 4 : return "узел недоступен";
            case 5 : return "соединение отклонено";
            case 6 : return "TTL истёк";
            case 7 : return "команда не поддерживается";
            case 8 : return "тип адреса не поддерживается";
            default : return "другой код " + r;
            }
        }
    static String elapsed(long start) {
        return ((System.nanoTime() - start) / 1000000) + " мс";
        }
    static String direct(String ip, int port) {
        long t = System.nanoTime();
        try(Socket s = new Socket()) {
            s.connect(new InetSocketAddress(ip, port), CONNECT_MS);
            return "TCP подключён, " + elapsed(t) + " (не MTProto)";
            } catch (Exception e) {
            return kind(e) + ", " + elapsed(t);
            }
        }
    static String socks(int proxyPort, String ip, int port) {
        long t = System.nanoTime();
        String stage = "локальный TCP";
        try(Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", proxyPort), CONNECT_MS);
            s.setSoTimeout(READ_MS);
            stage = "SOCKS приветствие";
            s.getOutputStream().write(new byte[] {
                5, 1, 0 });
            byte[] hello = read(s.getInputStream(), 2);
            if (hello[ 0] != 5 || hello[ 1] != 0) return stage + ": неверный ответ/метод, " + elapsed(t);
            stage = "SOCKS CONNECT";
            byte[] addr = InetAddress.getByName(ip).getAddress();
            if (addr.length != 4) throw new IOException("not IPv4");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(new byte[] {
                5, 1, 0, 1 });
            out.write(addr);
            out.write((port >> > 8) & 255);
            out.write(port & 255);
            s.getOutputStream().write(out.toByteArray());
            byte[] hdr = read(s.getInputStream(), 4);
            if (hdr[ 0] != 5 || hdr[ 2] != 0) return stage + ": неверный ответ, " + elapsed(t);
            int code = hdr[ 1] & 255;
            if (code != 0) return stage + ": код " + code + " (" + reply(code) + "), " + elapsed(t);
            int len;
            if (hdr[ 3] == 1) len = 4;
            else if (hdr[ 3] == 4) len = 16;
            else if (hdr[ 3] == 3) len = read(s.getInputStream(), 1) [ 0] & 255;
            else return stage + ": неверный тип адреса, " + elapsed(t);
            read(s.getInputStream(), len + 2);
            return stage + ": код 0, " + elapsed(t) + " (прокси мог ответить до TCP)";
            } catch (Exception e) {
            return stage + ": " + kind(e) + ", " + elapsed(t);
            }
        }
    static String mtproto(int proxyPort, String ip) {
        long t = System.nanoTime();
        try {
            TelegramAuto.check(proxyPort, ip);
            return "ответ nonce проверен, " + elapsed(t) + " (без аккаунта)";
            } catch (TelegramAuto.ProbeFailure e) {
            String[] phase = {
                "локальный SOCKS/приветствие", "SOCKS CONNECT", "подготовка MTProto", "отправка/ожидание/проверка ответа MTProto" };
            String where = e.phase >= 0 && e.phase < phase.length ? phase[ e.phase] : "неизвестный этап";
            Throwable c = e.getCause();
            String reason = c instanceof Exception ? kind((Exception) c) : "неизвестная ошибка";
            return where + ": " + reason + ", " + elapsed(t);
            } catch (Exception e) {
            return kind(e) + ", " + elapsed(t);
            }
        }
    static void launch(Reporter r) {
        Thread outer = new Thread(() -> {
            if (r.cancelled()) return; r.log("Диагностика Telegram: 2 адреса × прямой TCP / локальный ByeDPI / Xray→ByeDPI и MTProto; без аккаунта и сообщений. Прямой TCP от Scout исключён из VPN и не равен маршруту приложения."); ExecutorService pool = Executors.newFixedThreadPool(10, x -> {
                Thread t = new Thread(x, "scout-telegram-diag-probe"); t.setDaemon(true); return t; }); try {
                String[] ips = {
                    "149.154.167.51", "149.154.175.50" }; java.util.ArrayList < Future < String >> results = new java.util.ArrayList < > (); for (String ip : ips) {
                    results.add(pool.submit(() -> ip + ":443 напрямую: " + direct(ip, 443))); results.add(pool.submit(() -> ip + ":443 через ByeDPI: " + socks(19993, ip, 443))); results.add(pool.submit(() -> ip + ":443 через Xray: " + socks(19991, ip, 443))); results.add(pool.submit(() -> ip + ":443 MTProto через ByeDPI: " + mtproto(19993, ip))); results.add(pool.submit(() -> ip + ":443 MTProto через Xray: " + mtproto(19991, ip))); }
                for (Future < String > f : results) {
                    if (r.cancelled()) break; try {
                        String line = f.get(15, TimeUnit.SECONDS); if (!r.cancelled()) r.log("Диагностика " + line); } catch (TimeoutException e) {
                        f.cancel(true); if (!r.cancelled()) r.log("Диагностика: общий тайм-аут задачи; результат неизвестен"); } catch (Exception e) {
                        if (!r.cancelled()) r.log("Диагностика: задача не завершилась (" + e.getClass().getSimpleName() + ")"); }
                    }
                if (!r.cancelled()) r.log("Диагностика: SOCKS-ошибка описывает ответ локального прокси, не причину блокировки; TCP и код 0 не подтверждают работу Telegram. Аккаунт, трафик и переписка не исследовались."); } finally {
                pool.shutdownNow(); }
            }, "scout-telegram-diag");
        outer.setDaemon(true);
        outer.start();
        }
    }
