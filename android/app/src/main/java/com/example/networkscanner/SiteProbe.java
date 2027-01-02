package com.example.networkscanner;
import android.content.Context;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

// 96267: ladder probe transport picker. Preferred judge is
// CronetProbe (TCP-only, cacheless). WebViewProbe is retained
// ONLY as a fallback for devices where embedded Cronet cannot
// start at all - its verdicts may bypass the TCP groups (96266
// journal: GIF pass with g4=0 calls in the same engine
// segment), so it must never silently replace a Cronet network
// failure. Every attempt carries a unique _scout= cache-buster.
//
// 96270: probes run on daemon workers under a HARD deadline
// (timeout + 3s). The 96272 journal shows Cronet engine builds
// blocking the ladder thread for 43-86s at a 15s timeout; with
// the deadline the ladder thread abandons a hung probe and
// moves on (the worker may linger in native build; bounded
// by the candidate count, diagnostics show байт=0 for it).
// reset() is retained for the ladder call sites: engines are
// per-probe now, there is nothing pooled to reset.
final class SiteProbe {
    static volatile String lastVia = "none";
    static volatile int lastBytes;
    static volatile int lastStatus;
    private static final ExecutorService PROBE_EXEC = Executors.newCachedThreadPool(new ThreadFactory() {
        @Override public Thread newThread(Runnable r) {
            Thread t = new Thread(r, "scout-cronet-probe");
            t.setDaemon(true);
            return t;
            }
        });

    private SiteProbe() {
    }

    static void reset() {
    }

    private static String busted(String url) {
        return url + (url.contains("?") ? "&" : "?") + "_scout=" + Long.toHexString(System.nanoTime());
        }

    private static boolean runCronet(Callable<Boolean> task, long timeoutMs) {
        lastBytes = 0;
        lastStatus = 0;
        Future<Boolean> f = PROBE_EXEC.submit(task);
        try {
            Boolean r = f.get(timeoutMs + 3000, TimeUnit.MILLISECONDS);
            lastBytes = CronetProbe.lastBytes;
            lastStatus = CronetProbe.lastStatus;
            return r != null && r.booleanValue();
            } catch (TimeoutException e) {
            f.cancel(true);
            lastBytes = CronetProbe.lastBytes;
            lastStatus = CronetProbe.lastStatus;
            return false;
            } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            f.cancel(true);
            lastStatus = CronetProbe.lastStatus;
            return false;
            } catch (Exception e) {
            return false;
            }
        }

    static boolean loadMovingOk(Context ctx, String url, long timeoutMs, int minBytes) {
        String bust = busted(url);
        if (!CronetProbe.broken()) {
            lastVia = "cronet-tcp";
            return runCronet(() -> CronetProbe.loadMovingOk(ctx, bust, timeoutMs, minBytes), timeoutMs);
            }
        lastVia = "webview(fallback)";
        lastBytes = 0;
        lastStatus = 0;
        return WebViewProbe.loadOk(ctx, bust, timeoutMs);
        }

    static boolean loadOk(Context ctx, String url, long timeoutMs, int minBytes) {
        String bust = busted(url);
        if (!CronetProbe.broken()) {
            lastVia = "cronet-tcp";
            return runCronet(() -> CronetProbe.loadOk(ctx, bust, timeoutMs, minBytes), timeoutMs);
            }
        lastVia = "webview(fallback)";
        lastBytes = 0;
        lastStatus = 0;
        return WebViewProbe.loadOk(ctx, bust, timeoutMs);
        }
    }
