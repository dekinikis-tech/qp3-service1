package com.example.networkscanner;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.webkit.SslErrorHandler;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebSettings;
import android.webkit.WebViewClient;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

// 96265: Chromium-stack reachability probe via WebView. Conscrypt
// probes (padded aux or unpadded chain) repeatedly failed to predict
// Cronet verdicts for discord.com (96261-96264 journals: unpadded
// chain probe passed a pin the Cronet browser rejected with
// ERR_CONNECTION_CLOSED; padded aux found no REST winner at all).
// WebView rides Chromium's net stack - the same family as Chrome /
// Cronet - through the same TUN->Xray->engine chain as app traffic,
// so its verdict tracks the browser/app far closer. Success =
// main frame finished without a main-frame network/SSL error.
final class WebViewProbe {
    private WebViewProbe() {
    }
    static boolean loadOk(Context ctx, String url, long timeoutMs) {
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicBoolean ok = new AtomicBoolean(false);
        final AtomicReference<WebView> ref = new AtomicReference<WebView>();
        new Handler(Looper.getMainLooper()).post(() -> {
            try {
                WebView wv = new WebView(ctx.getApplicationContext());
                ref.set(wv);
                wv.getSettings().setJavaScriptEnabled(true);
                wv.getSettings().setDomStorageEnabled(true);
                // 96267: fallback-only judge now; never serve a
                // cached page as a network pass.
                wv.getSettings().setCacheMode(WebSettings.LOAD_NO_CACHE);
                wv.clearCache(true);
                wv.setWebViewClient(new WebViewClient() {
                    @Override public void onPageFinished(WebView view, String finishedUrl) {
                        ok.set(true);
                        done.countDown();
                        }
                    @Override public void onReceivedError(WebView view, WebResourceRequest req, WebResourceError err) {
                        if (req.isForMainFrame()) done.countDown();
                        }
                    @Override public void onReceivedSslError(WebView view, SslErrorHandler handler, android.net.http.SslError error) {
                        handler.cancel();
                        done.countDown();
                        }
                    });
                wv.loadUrl(url);
                } catch (Exception e) {
                done.countDown();
                }
            });
        boolean finished;
        try {
            finished = done.await(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            finished = false;
            }
        final WebView wv = ref.get();
        if (wv != null) new Handler(Looper.getMainLooper()).post(() -> {
            try {
                wv.stopLoading();
                wv.destroy();
                } catch (Exception ignored) {
                }
            });
        return finished && ok.get();
        }
    }
