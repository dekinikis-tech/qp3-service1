package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
/** Isolated process per (service, method). Success = two fresh unauthenticated page probes. */ final class AdaptiveProbe {
    interface Reporter {
        void log(String message);
        }
    static ServiceSelector.Selection select(String binary, Reporter reporter) throws InterruptedException {
        // 30s budget (was 60s): YouTube's winner (#2) confirms within the
        // first seconds; Discord's final method is pinned to #9 in the
        // planner regardless, so probing Discord to exhaustion only
        // hammered the carrier DPI and doubled startup time (96071
        // journal: selection consumed the full minute, startup 66s).
        return ServiceSelector.select(ServicePlanner.METHODS.length, 4, 30000, (service, method, group) -> {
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
    }
