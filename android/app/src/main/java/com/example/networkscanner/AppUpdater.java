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

    private static String describe(Exception e) {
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

    private static File download(Context context, String url, Handler ui, Callback callback) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(15000);
        c.setReadTimeout(30000);
        c.setRequestProperty("User-Agent", "VPNScout-Updater");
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
            android.app.PendingIntent pending = android.app.PendingIntent.getBroadcast(context, 0, intent,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT | android.app.PendingIntent.FLAG_IMMUTABLE);
            session.commit(pending.getIntentSender());
            } finally {
            session.close();
            }
        }
    }
