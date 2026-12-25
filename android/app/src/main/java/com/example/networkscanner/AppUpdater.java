package com.example.networkscanner;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.io.RandomAccessFile;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * In-app updater against the rolling "debug-latest" GitHub prerelease.
 * CI stamps SCOUT_VERSION_CODE=96000+run_number into every build,
 * re-signs the debug APK with one stable key (repository secrets) and
 * uploads it as vpn-scout-<versionCode>.apk, replacing the previous
 * asset on every push. The app compares BuildConfig.VERSION_CODE with
 * the asset name, downloads the APK and hands it to PackageInstaller.
 * The by-tag release API and asset URLs are public for this repository,
 * so no account or token is needed on the device.
 */
final class AppUpdater {
    private static final String RELEASE_API = "https://api.github.com/repos/dekinikis-tech/qp3-service1/releases/tags/debug-latest";
    private static final String ASSET_PREFIX = "vpn-scout-";
    private static final Pattern ASSET_PATTERN = Pattern.compile("\"name\"\\s*:\\s*\"(vpn-scout-\\d+\\.apk)\"[^}]*?\"browser_download_url\"\\s*:\\s*\"(https://[^\"]+)\"");
    private static final Pattern ASSET_URL_PATTERN = Pattern.compile("\"browser_download_url\"\\s*:\\s*\"(https://[^\"]*/(vpn-scout-\\d+\\.apk))\"");
    private static final ExecutorService EXEC = Executors.newSingleThreadExecutor();

    interface Callback {
        void onStatus(String text);
        void onFinished();
        }

    // ---- pure helpers (unit-tested; no Android APIs) ----

    static Integer assetVersion(String name) {
        if (name == null || !name.startsWith(ASSET_PREFIX) || !name.endsWith(".apk")) return null;
        String core = name.substring(ASSET_PREFIX.length(), name.length() - 4);
        try {
            return Integer.valueOf(core);
            } catch (NumberFormatException e) {
            return null;
            }
        }

    /**
     * Returns {assetName, downloadUrl} for the newest updater APK in a
     * release JSON body, or null. Old assets may linger in the release
     * (each build has a unique versionCode filename), so the highest
     * versionCode wins rather than the first match.
     */
    static String[] pickAsset(String releaseJson) {
        if (releaseJson == null) return null;
        String[] best = null;
        int bestVersion = -1;
        Matcher m = ASSET_PATTERN.matcher(releaseJson);
        while (m.find()) {
            Integer v = assetVersion(m.group(1));
            if (v != null && v > bestVersion) {
                bestVersion = v;
                best = new String[] { m.group(1), m.group(2) };
                }
            }
        if (best != null) return best;
        Matcher u = ASSET_URL_PATTERN.matcher(releaseJson);
        while (u.find()) {
            Integer v = assetVersion(u.group(2));
            if (v != null && v > bestVersion) {
                bestVersion = v;
                best = new String[] { u.group(2), u.group(1) };
                }
            }
        return best;
        }

    // ---- device side ----

    static boolean canInstall(Context context) {
        return Build.VERSION.SDK_INT < 26 || context.getPackageManager().canRequestPackageInstalls();
        }

    static void requestInstallPermission(Context context) {
        Intent intent = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:" + context.getPackageName()));
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        context.startActivity(intent);
        }

    static void checkAndUpdate(Context context, boolean installIfNewer, Callback callback) {
        Context app = context.getApplicationContext();
        EXEC.execute(() -> {
            Handler ui = new Handler(Looper.getMainLooper());
            try {
                post(ui, callback, "Проверяю последнюю сборку на GitHub…");
                String[] asset = pickAsset(fetchText(RELEASE_API));
                if (asset == null) throw new IOException("в релизе debug-latest нет APK сборки (CI ещё не опубликовал стабильно подписанную сборку)");
                Integer remote = assetVersion(asset[0]);
                int current = BuildConfig.VERSION_CODE;
                if (remote == null || remote <= current) {
                    post(ui, callback, "Установлена последняя сборка (" + current + ").");
                    return;
                    }
                if (!installIfNewer) {
                    post(ui, callback, "Доступна сборка " + remote + ". Нажмите «Обновить приложение».");
                    return;
                    }
                post(ui, callback, "Доступна сборка " + remote + ". Скачиваю…");
                File apk = download(app, asset[1], ui, callback);
                post(ui, callback, "Передаю установщику… Подтвердите установку в системном диалоге.");
                install(app, apk);
                } catch (Exception e) {
                post(ui, callback, "Ошибка проверки обновления: " + describe(e)
                        + ". Если включён VPN и соединение мертво, выключите его и попробуйте снова.");
                } finally {
                ui.post(callback::onFinished);
                }
            });
        }

    private static void post(Handler ui, Callback callback, String text) {
        ui.post(() -> callback.onStatus(text));
        }

    private static String describe(Throwable e) {
        String message = e.getMessage();
        return message == null || message.isEmpty() ? e.getClass().getSimpleName() : message;
        }

    private static String fetchText(String url) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(15000);
        c.setReadTimeout(20000);
        c.setRequestProperty("User-Agent", "VPNScout-Updater");
        c.setRequestProperty("Accept", "application/vnd.github+json");
        try {
            int code = c.getResponseCode();
            if (code != 200) throw new IOException("HTTP " + code + " при запросе GitHub");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (InputStream in = c.getInputStream()) {
                byte[] buf = new byte[16384];
                int total = 0;
                int n;
                while ((n = in.read(buf)) >= 0) {
                    if (total + n > 512 * 1024) throw new IOException("ответ GitHub слишком большой");
                    total += n;
                    out.write(buf, 0, n);
                    }
                }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
            } finally {
            c.disconnect();
            }
        }

    /**
     * GET following redirects manually so the Range header survives the
     * redirect to the asset CDN (HttpURLConnection drops custom headers
     * on redirect, which would silently defeat segmented download).
     * Caller disconnects the returned connection.
     */
    private static HttpURLConnection openGet(String url, String range) throws IOException {
        String current = url;
        for (int hop = 0; hop < 6; hop++) {
            HttpURLConnection c = (HttpURLConnection) new URL(current).openConnection();
            c.setInstanceFollowRedirects(false);
            c.setConnectTimeout(15000);
            c.setReadTimeout(30000);
            c.setRequestProperty("User-Agent", "VPNScout-Updater");
            if (range != null) c.setRequestProperty("Range", range);
            int code = c.getResponseCode();
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                String location = c.getHeaderField("Location");
                c.disconnect();
                if (location == null) throw new IOException("HTTP " + code + " без адреса перенаправления");
                current = new URL(new URL(current), location).toString();
                continue;
                }
            return c;
            }
        throw new IOException("слишком много перенаправлений");
        }

    private static long parseTotal(String contentRange) {
        if (contentRange == null) return -1;
        int slash = contentRange.lastIndexOf('/');
        if (slash < 0) return -1;
        try {
            return Long.parseLong(contentRange.substring(slash + 1).trim());
            } catch (NumberFormatException e) {
            return -1;
            }
        }

    private static File download(Context context, String url, Handler ui, Callback callback) throws IOException {
        // Probe with a 1-byte range: if the CDN honours Range (206 +
        // Content-Range total), download in 4 parallel segments. A single
        // flow to the GitHub asset CDN was throttled to tens of KB/s by
        // the carrier path (an 18 MB update took minutes); parallel
        // ranges multiply that per-flow ceiling. Any doubt about range
        // support falls back to the previous single-stream download.
        try {
            HttpURLConnection probe = openGet(url, "bytes=0-0");
            try {
                if (probe.getResponseCode() == 206) {
                    long total = parseTotal(probe.getHeaderField("Content-Range"));
                    if (total > 0) return downloadSegmented(context, url, total, ui, callback);
                    }
                } finally {
                probe.disconnect();
                }
            } catch (IOException probeFailed) {
            // fall through to the single-stream path
            }
        HttpURLConnection c = openGet(url, null);
        try {
            int code = c.getResponseCode();
            if (code != 200) throw new IOException("HTTP " + code + " при скачивании APK");
            long total = c.getContentLengthLong();
            File apk = new File(context.getCacheDir(), "update.apk");
            if (apk.exists()) apk.delete();
            long done = 0;
            long lastPosted = -1;
            try (InputStream in = c.getInputStream(); FileOutputStream out = new FileOutputStream(apk)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    out.write(buf, 0, n);
                    done += n;
                    long pct = total > 0 ? done * 100 / total : -1;
                    if (pct != lastPosted) {
                        lastPosted = pct;
                        String text = pct >= 0
                                ? "Скачивание… " + pct + "% (" + (done >> 20) + " из " + (total >> 20) + " МБ)"
                                : "Скачивание… " + (done >> 20) + " МБ";
                        post(ui, callback, text);
                        }
                    }
                out.getFD().sync();
                }
            return apk;
            } finally {
            c.disconnect();
            }
        }

    private static File downloadSegmented(Context context, String url, long total, Handler ui, Callback callback) throws IOException {
        File apk = new File(context.getCacheDir(), "update.apk");
        if (apk.exists()) apk.delete();
        final int segments = 4;
        final long segLen = (total + segments - 1) / segments;
        final AtomicLong doneBytes = new AtomicLong();
        final AtomicBoolean failed = new AtomicBoolean();
        final long[] lastPosted = { -1 };
        try (RandomAccessFile preparer = new RandomAccessFile(apk, "rw")) {
            preparer.setLength(total);
            }
        ExecutorService pool = Executors.newFixedThreadPool(segments);
        List<Future<?>> futures = new ArrayList<>();
        try {
            for (int i = 0; i < segments; i++) {
                final long start = i * segLen;
                final long end = Math.min(total - 1, start + segLen - 1);
                if (start > end) continue;
                futures.add(pool.submit(() -> {
                    HttpURLConnection c = openGet(url, "bytes=" + start + "-" + end);
                    try {
                        int code = c.getResponseCode();
                        if (code != 206) throw new IOException("HTTP " + code + " на сегменте " + start);
                        try (InputStream in = c.getInputStream(); RandomAccessFile raf = new RandomAccessFile(apk, "rw")) {
                            raf.seek(start);
                            byte[] buf = new byte[65536];
                            long remaining = end - start + 1;
                            while (remaining > 0 && !failed.get()) {
                                int n = in.read(buf, 0, (int) Math.min(buf.length, remaining));
                                if (n < 0) break;
                                raf.write(buf, 0, n);
                                remaining -= n;
                                long done = doneBytes.addAndGet(n);
                                long pct = done * 100 / total;
                                synchronized (lastPosted) {
                                    if (pct != lastPosted[0]) {
                                        lastPosted[0] = pct;
                                        post(ui, callback, "Скачивание… " + pct + "% (" + (done >> 20) + " из " + (total >> 20) + " МБ)");
                                        }
                                    }
                                }
                            if (remaining > 0) throw new IOException("сегмент " + start + " оборвался");
                            raf.getFD().sync();
                            }
                        } finally {
                        c.disconnect();
                        }
                    return null;
                    }));
                }
            for (Future<?> f : futures) {
                try {
                    f.get();
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    failed.set(true);
                    throw new IOException("скачивание прервано");
                    } catch (ExecutionException e) {
                    failed.set(true);
                    throw new IOException(describe(e.getCause()));
                    }
                }
            } finally {
            pool.shutdownNow();
            }
        if (doneBytes.get() != total) {
            apk.delete();
            throw new IOException("скачано " + doneBytes.get() + " из " + total + " байт");
            }
        return apk;
        }

    private static void install(Context context, File apk) throws IOException {
        PackageInstaller installer = context.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(context.getPackageName());
        int sessionId = installer.createSession(params);
        PackageInstaller.Session session = installer.openSession(sessionId);
        try {
            try (InputStream in = new FileInputStream(apk); OutputStream out = session.openWrite("update.apk", 0, apk.length())) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) >= 0) out.write(buf, 0, n);
                session.fsync(out);
                }
            Intent intent = new Intent(context, AppUpdateReceiver.class);
            // PackageInstaller requires a MUTABLE status receiver: the
            // system fills the result extras into it (immutable throws
            // "The commit() status receiver should come from a mutable
            // Pendingintent" at commit time, device journal 22:4x).
            android.app.PendingIntent pending = android.app.PendingIntent.getBroadcast(context, 0, intent,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT | android.app.PendingIntent.FLAG_MUTABLE);
            session.commit(pending.getIntentSender());
            } finally {
            session.close();
            }
        }
    }
