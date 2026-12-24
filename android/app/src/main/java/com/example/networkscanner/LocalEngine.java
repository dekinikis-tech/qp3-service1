package com.example.networkscanner;
import java.io.*;
import java.net.*;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
/** Readiness probe for a local SOCKS process. It does not prove port ownership. */ final class LocalEngine {
    static boolean await(Process process, int port, long timeoutMillis, BooleanSupplier cancelled) throws InterruptedException {
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        while (!cancelled.getAsBoolean() && process.isAlive() && System.nanoTime() < end) {
            try(Socket sock = new Socket()) {
                long remaining = Math.max(1, TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime()));
                int timeout = (int) Math.min(250, remaining);
                sock.connect(new InetSocketAddress("127.0.0.1", port), timeout);
                sock.setSoTimeout(timeout);
                sock.getOutputStream().write(new byte[] {
                    5, 1, 0 });
                InputStream in = sock.getInputStream();
                int v = in.read(), method = in.read();
                if (v == 5 && method == 0 && process.isAlive() && !cancelled.getAsBoolean()) return true;
                } catch (IOException ignored) {
                }
            if (!cancelled.getAsBoolean() && process.isAlive() && System.nanoTime() < end) Thread.sleep(40);
            }
        return false;
        }
    }
