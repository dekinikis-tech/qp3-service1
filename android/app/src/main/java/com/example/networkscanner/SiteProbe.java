package com.example.networkscanner;
import android.content.Context;

// 96267: ladder probe transport picker. Preferred judge is
// CronetProbe (TCP-only, cacheless, full-body). WebViewProbe is
// retained ONLY as a fallback for devices where embedded Cronet
// cannot start - its verdicts may bypass the TCP groups (96266
// journal: GIF pass with g4=0 calls in the same engine segment),
// so it must never silently replace a Cronet network failure.
// Every attempt carries a unique _scout= cache-buster.
final class SiteProbe {
    static volatile String lastVia = "none";

    private SiteProbe() {
    }

    static void reset() {
        CronetProbe.reset();
        }

    static boolean loadOk(Context ctx, String url, long timeoutMs, int minBytes) {
        String bust = url + (url.contains("?") ? "&" : "?") + "_scout=" + Long.toHexString(System.nanoTime());
        if (CronetProbe.available(ctx)) {
            lastVia = "cronet-tcp";
            return CronetProbe.loadOk(ctx, bust, timeoutMs, minBytes);
            }
        lastVia = "webview(fallback)";
        return WebViewProbe.loadOk(ctx, bust, timeoutMs);
        }
    }
