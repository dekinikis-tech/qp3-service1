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
import java.util.concurrent.ThreadFactory;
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
// This probe disables QUIC via enableQuic(false) (probe traffic
// must ride the TCP group), disables the HTTP cache, follows
// redirects. Embedded Cronet needs no Play Services download.
//
// 96270: per-probe LOCAL engines. The previous design kept one
// static engine behind synchronized available()/reset()
// (shutdown + rebuild per candidate); the 96272 journal shows
// ladder probes blocking 43-86s inside build territory at a
// 15s timeout (media ladder ate ~5 min, user never reached
// the app). Now: no static engine, no synchronized build, a
// daemon cached callback executor, shutdown in finally, and
// lastBytes/lastStatus diagnostics published per probe so
// ladder audits show how far each flow actually got.
final class CronetProbe {
    private static volatile boolean broken;
    static volatile int lastBytes;
    static volatile int lastStatus;
    private static final AtomicInteger buildSeq = new AtomicInteger(0);
    private static final ExecutorService CB_EXEC = Executors.newCachedThreadPool(new ThreadFactory() {
        @Override public Thread newThread(Runnable r) {
            Thread t = new Thread(r, "scout-cronet-cb");
            t.setDaemon(true);
            return t;
            }
        });

    private CronetProbe() {
    }

    static boolean broken() {
        return broken;
        }

    private static CronetEngine buildEngine(Context ctx) {
        Context app = ctx.getApplicationContext();
        File dir = new File(app.getFilesDir(), "cronet-probe-" + buildSeq.incrementAndGet());
        dir.mkdirs();
        return new CronetEngine.Builder(app)
            .enableQuic(false)
            .enableHttp2(true)
            .setStoragePath(dir.getAbsolutePath())
            .enableHttpCache(CronetEngine.Builder.HTTP_CACHE_DISABLED, 0)
            .build();
        }

    // 96269/96270: moving-flow variant. Pass = HTTP 200 headers
    // seen and >= minBytes received (then cancel), without
    // requiring the full body. No wire form completes a
    // full-body discord.com homepage load here (96271 journal,
    // uniform timeouts), yet the app under the pin moves
    // flows - app bootstrap is many small/medium exchanges,
    // dead-flow stall signatures die at recv<=4.6KB, and the
    // pin's own flow reached 9177B in the 96272 journal, so
    // the threshold is 8192B.
    static boolean loadMovingOk(Context ctx, String url, long timeoutMs, int minBytes) {
        lastBytes = 0;
        lastStatus = 0;
        if (broken) return false;
        CronetEngine eng;
        try {
            eng = buildEngine(ctx);
            } catch (Exception | LinkageError e) {
            broken = true;
            return false;
            }
        if (eng == null) {
            broken = true;
            return false;
            }
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicBoolean statusOk = new AtomicBoolean(false);
        final AtomicInteger status = new AtomicInteger(0);
        final AtomicInteger bytes = new AtomicInteger(0);
        final AtomicReference<UrlRequest> ref = new AtomicReference<UrlRequest>();
        UrlRequest.Callback cb = new UrlRequest.Callback() {
            @Override public void onRedirectReceived(UrlRequest req, UrlResponseInfo info, String newLocationUrl) {
                req.followRedirect();
                }
            @Override public void onResponseStarted(UrlRequest req, UrlResponseInfo info) {
                status.set(info.getHttpStatusCode());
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
            try {
                UrlRequest req = eng.newUrlRequestBuilder(url, cb, CB_EXEC).setHttpMethod("GET").build();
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
            } finally {
            lastBytes = bytes.get();
            lastStatus = status.get();
            try {
                eng.shutdown();
                } catch (Exception ignored) {
                }
            }
        }

    static boolean loadOk(Context ctx, String url, long timeoutMs, int minBytes) {
        lastBytes = 0;
        lastStatus = 0;
        if (broken) return false;
        CronetEngine eng;
        try {
            eng = buildEngine(ctx);
            } catch (Exception | LinkageError e) {
            broken = true;
            return false;
            }
        if (eng == null) {
            broken = true;
            return false;
            }
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicBoolean ok = new AtomicBoolean(false);
        final AtomicInteger status = new AtomicInteger(0);
        final AtomicInteger bytes = new AtomicInteger(0);
        final AtomicReference<UrlRequest> ref = new AtomicReference<UrlRequest>();
        UrlRequest.Callback cb = new UrlRequest.Callback() {
            @Override public void onRedirectReceived(UrlRequest req, UrlResponseInfo info, String newLocationUrl) {
                req.followRedirect();
                }
            @Override public void onResponseStarted(UrlRequest req, UrlResponseInfo info) {
                status.set(info.getHttpStatusCode());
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
                int code = info.getHttpStatusCode();
                ok.set(code >= 200 && code < 300 && bytes.get() >= minBytes);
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
            try {
                UrlRequest req = eng.newUrlRequestBuilder(url, cb, CB_EXEC).setHttpMethod("GET").build();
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
            } finally {
            lastBytes = bytes.get();
            lastStatus = status.get();
            try {
                eng.shutdown();
                } catch (Exception ignored) {
                }
            }
        }
    }
