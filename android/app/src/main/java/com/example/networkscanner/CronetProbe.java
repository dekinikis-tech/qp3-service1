package com.example.networkscanner;
import android.content.Context;
import org.chromium.net.CronetEngine;
import org.chromium.net.CronetException;
import org.chromium.net.UrlRequest;
import org.chromium.net.UrlResponseInfo;
import java.io.File;
import java.nio.ByteBuffer;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

// 96267: TCP-only Cronet site probe for the Discord ladders.
// 96265/96266 WebView judging was falsified by the 96266 journal:
// the media GIF "passed" in an engine segment where g4(media)
// had ZERO calls, and the browser under the pinned REST form
// stalled at recv=4597B - WebView verdicts were served over
// QUIC/UDP (relayed plain through the catch-all) and/or HTTP
// cache, never exercising the TCP desync group under test.
// This probe disables QUIC via enableQuic(false) (probe traffic must ride the TCP
// group), disables the HTTP cache, follows redirects, and
// requires HTTP 200 plus a full body (>= minBytes) read to
// onSucceeded - the completion shape a Cronet browser/app flow
// needs. Embedded Cronet needs no Play Services download.
final class CronetProbe {
    private static CronetEngine engine;
    private static boolean unavailable;
    private static int buildSeq;
    private static File lastDir;
    private static final ExecutorService EXEC = Executors.newSingleThreadExecutor();

    private CronetProbe() {
    }

    static synchronized boolean available(Context ctx) {
        if (engine != null) return true;
        if (unavailable) return false;
        try {
            Context app = ctx.getApplicationContext();
            File dir = new File(app.getFilesDir(), "cronet-probe-" + (++buildSeq));
            lastDir = dir;
            dir.mkdirs();
            engine = new CronetEngine.Builder(app)
                .enableQuic(false)
                .enableHttp2(true)
                .setStoragePath(dir.getAbsolutePath())
                .enableHttpCache(CronetEngine.Builder.HTTP_CACHE_DISABLED, 0)
                .build();
            return engine != null;
            } catch (Exception | LinkageError e) {
            unavailable = true;
            return false;
            }
        }

    // 96268: fresh engine per judged candidate. One pooled
    // engine across ladder installs reused connections opened
    // under the PREVIOUS candidate's byedpi restart (dead
    // sockets), producing the period-3 failure pattern
    // (15s timeout / ~3.4s / ~8.3s repeating in both ladders
    // and both 96269 sessions). Probe+confirmation within one
    // candidate share the engine (no install between them).
    static synchronized void reset() {
        if (engine != null) {
            try {
                engine.shutdown();
                } catch (Exception ignored) {
                }
            engine = null;
            }
        if (lastDir != null) {
            try {
                File[] files = lastDir.listFiles();
                if (files != null) for (File f : files) f.delete();
                lastDir.delete();
                } catch (Exception ignored) {
                }
            lastDir = null;
            }
        }

    // 96269: moving-flow variant. Pass = HTTP 200 headers seen
    // and >= minBytes received (then cancel), without requiring
    // the full body. Rationale (96271 journal): no wire form
    // completes a full-body discord.com homepage load here
    // (uniform timeouts with fresh engines), yet the app under
    // the pin moved a 69908B flow - app bootstrap is many
    // small/medium exchanges, and stall signatures die at
    // recv<=4.6KB while living flows pass 16KB quickly.
    static boolean loadMovingOk(Context ctx, String url, long timeoutMs, int minBytes) {
        if (!available(ctx)) return false;
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicBoolean statusOk = new AtomicBoolean(false);
        final AtomicInteger bytes = new AtomicInteger(0);
        final AtomicReference<UrlRequest> ref = new AtomicReference<UrlRequest>();
        UrlRequest.Callback cb = new UrlRequest.Callback() {
            @Override public void onRedirectReceived(UrlRequest req, UrlResponseInfo info, String newLocationUrl) {
                req.followRedirect();
                }
            @Override public void onResponseStarted(UrlRequest req, UrlResponseInfo info) {
                if (info.getHttpStatusCode() >= 200 && info.getHttpStatusCode() < 300) {
                    statusOk.set(true);
                    req.read(ByteBuffer.allocateDirect(32768));
                    } else {
                    req.cancel();
                    }
                }
            @Override public void onReadCompleted(UrlRequest req, UrlResponseInfo info, ByteBuffer buffer) {
                bytes.addAndGet(buffer.remaining());
                if (bytes.get() >= minBytes) {
                    req.cancel();
                    done.countDown();
                    return;
                    }
                buffer.clear();
                req.read(buffer);
                }
            @Override public void onSucceeded(UrlRequest req, UrlResponseInfo info) {
                done.countDown();
                }
            @Override public void onFailed(UrlRequest req, UrlResponseInfo info, CronetException error) {
                done.countDown();
                }
            @Override public void onCanceled(UrlRequest req, UrlResponseInfo info) {
                done.countDown();
                }
            };
        try {
            UrlRequest req = engine.newUrlRequestBuilder(url, cb, EXEC).setHttpMethod("GET").build();
            ref.set(req);
            req.start();
            } catch (Exception e) {
            return false;
            }
        boolean finished;
        try {
            finished = done.await(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            finished = false;
            }
        if (!finished) {
            try {
                UrlRequest req = ref.get();
                if (req != null) req.cancel();
                } catch (Exception ignored) {
                }
            }
        return statusOk.get() && bytes.get() >= minBytes;
        }

    static boolean loadOk(Context ctx, String url, long timeoutMs, int minBytes) {
        if (!available(ctx)) return false;
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicBoolean ok = new AtomicBoolean(false);
        final AtomicInteger bytes = new AtomicInteger(0);
        final AtomicReference<UrlRequest> ref = new AtomicReference<UrlRequest>();
        UrlRequest.Callback cb = new UrlRequest.Callback() {
            @Override public void onRedirectReceived(UrlRequest req, UrlResponseInfo info, String newLocationUrl) {
                req.followRedirect();
                }
            @Override public void onResponseStarted(UrlRequest req, UrlResponseInfo info) {
                if (info.getHttpStatusCode() >= 200 && info.getHttpStatusCode() < 300) {
                    req.read(ByteBuffer.allocateDirect(32768));
                    } else {
                    req.cancel();
                    }
                }
            @Override public void onReadCompleted(UrlRequest req, UrlResponseInfo info, ByteBuffer buffer) {
                bytes.addAndGet(buffer.remaining());
                buffer.clear();
                req.read(buffer);
                }
            @Override public void onSucceeded(UrlRequest req, UrlResponseInfo info) {
                int status = info.getHttpStatusCode();
                ok.set(status >= 200 && status < 300 && bytes.get() >= minBytes);
                done.countDown();
                }
            @Override public void onFailed(UrlRequest req, UrlResponseInfo info, CronetException error) {
                done.countDown();
                }
            @Override public void onCanceled(UrlRequest req, UrlResponseInfo info) {
                done.countDown();
                }
            };
        try {
            UrlRequest req = engine.newUrlRequestBuilder(url, cb, EXEC).setHttpMethod("GET").build();
            ref.set(req);
            req.start();
            } catch (Exception e) {
            return false;
            }
        boolean finished;
        try {
            finished = done.await(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            finished = false;
            }
        if (!finished) {
            try {
                UrlRequest req = ref.get();
                if (req != null) req.cancel();
                } catch (Exception ignored) {
                }
            return false;
            }
        return ok.get();
        }
    }
