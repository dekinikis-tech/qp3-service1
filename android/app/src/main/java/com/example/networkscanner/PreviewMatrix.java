package com.example.networkscanner;
import java.io.File;
import java.net.InetAddress;
import java.util.*;
import java.util.concurrent.*;
/** Finite, local-process-only search: test strategy and CDN address together. */ final class PreviewMatrix {
    static final String[] IPS = {
        "142.251.154.13", "142.251.147.6", "142.251.14.136", "142.251.144.6", "142.251.145.6", "142.251.146.6", "192.178.40.6", "142.250.150.91" };
    static final int[] METHODS = {
        0, 1, 4, 5 };
    static final class Choice {
        final String ip;
        final int method;
        Choice(String i, int m) {
            ip = i;
            method = m;
            }
        }
    static boolean allowed(String ip, int method) {
        boolean goodIp = false, goodMethod = false;
        for (String x : IPS) if (x.equals(ip)) goodIp = true;
        for (int x : METHODS) if (x == method) goodMethod = true;
        return goodIp && goodMethod;
        }
    static boolean verifySaved(String bin, String ip, int method) {
        if (!allowed(ip, method)) return false;
        try {
            PreviewAuto.probe(bin, method, Collections.singletonList(InetAddress.getByName(ip)));
            return true;
            } catch (Exception e) {
            return false;
            }
        }
    static Choice select(String bin, PreviewAuto.Reporter r) {
        List < Process > procs = new ArrayList < > ();
        List < Future < Choice >> jobs = new ArrayList < > ();
        ExecutorService pool = Executors.newFixedThreadPool(16);
        ExecutorCompletionService < Choice > done = new ExecutorCompletionService < > (pool);
        try {
            for (int method : METHODS) {
                ArrayList < String > cmd = new ArrayList < > (Arrays.asList(bin, "--ip", "127.0.0.1", "--port", Integer.toString(20300 + method)));
                cmd.addAll(Arrays.asList(PreviewAuto.flags(method)));
                Process proc = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(new File("/dev/null"))).start();
                procs.add(proc);
                }
            for (int method : METHODS) for (String ip : IPS) jobs.add(done.submit(() -> {
                try {
                    PreviewAuto.probeAddress(20300 + method, InetAddress.getByName(ip)); return new Choice(ip, method); } catch (Exception e) {
                    return null; }
                }));
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(22);
            for (int i = 0; i < jobs.size(); i ++) {
                if (r.cancelled()) return null;
                long left = end - System.nanoTime();
                if (left <= 0) break;
                Future < Choice > f = done.poll(left, TimeUnit.NANOSECONDS);
                if (f == null) break;
                try {
                    Choice winner = f.get();
                    if (winner != null) {
                        r.log("превью: найдена комбинация адреса и способа " + (winner.method + 1) + ", получено HTTPS-изображение с проверкой сертификата");
                        return winner;
                        }
                    } catch (Exception ignored) {
                    }
                }
            r.log("превью: комбинации адресов и способов не прошли HTTPS; исходный вариант сохранён");
            return null;
            } catch (Exception e) {
            r.log("превью: не удалось завершить проверку комбинаций; исходный вариант сохранён");
            return null;
            } finally {
            for (Future < Choice > f : jobs) f.cancel(true);
            pool.shutdownNow();
            for (Process p : procs) {
                try {
                    ProcessTermination.stop(p, 300); } catch (Exception ignored) {
                }
                }
            }
        }
    }
