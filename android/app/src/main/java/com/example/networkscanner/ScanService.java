package com.example.networkscanner;
import android.app.*;
import android.content.*;
import android.os.*;
public class ScanService extends Service {
    private PowerManager.WakeLock wake;
    private static volatile ScanService instance;
    private static final String STOP = "com.example.networkscanner.SCAN_STOP";
    private long lastUpdate = 0;
    @Override public void onCreate() {
        super.onCreate();
        instance = this;
        try {
            PowerManager p = (PowerManager) getSystemService(POWER_SERVICE);
            wake = p.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "VPNScout:Scan");
            wake.acquire(2L * 60 * 60 * 1000);
            } catch (Exception ignored) {
            }
        }
    private Notification notification(String title, String text, int done, int total) {
        String id = "scanning";
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        manager.createNotificationChannel(new NotificationChannel(id, "Сканирование серверов", NotificationManager.IMPORTANCE_LOW));
        Intent open = new Intent(this, MainActivity.class).setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pending = PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 12, new Intent(this, ScanService.class).setAction(STOP), PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = new Notification.Builder(this, id).setSmallIcon(R.drawable.ic_stat_scan).setColor(0xff9cb4ff).setContentTitle(title).setContentText(text).setStyle(new Notification.BigTextStyle().bigText(text)).setOngoing(true).setOnlyAlertOnce(true).setContentIntent(pending).addAction(new Notification.Action.Builder(null, "Остановить", stop).build());
        if (total > 0) b.setProgress(total, Math.min(done, total), false);
        return b.build();
        }
    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && STOP.equals(intent.getAction())) {
            MainActivity.cancelled = true;
            MainActivity.lastStatus = "Останавливаю после текущего запроса…";
            startForeground(104, notification("VPN Scout · остановка", MainActivity.lastStatus, 0, 0));
            return START_NOT_STICKY;
            }
        startForeground(104, notification("VPN Scout · проверка серверов", "Подготовка к проверке. Нажмите, чтобы открыть.", 0, 0));
        return START_NOT_STICKY;
        }
    public static void progress(String text, int done, int total, int success) {
        ScanService s = instance;
        if (s == null || MainActivity.cancelled) return;
        long now = SystemClock.elapsedRealtime();
        synchronized (s) {
            if (now - s.lastUpdate < 1000 && !(total > 0 && done == total)) return;
            s.lastUpdate = now;
            }
        if (instance != s) return;
        String message = total > 0 ? "Проверено " + done + " из " + total + " · успешно " + success : text;
        ((NotificationManager) s.getSystemService(NOTIFICATION_SERVICE)).notify(104, s.notification("VPN Scout · проверка серверов", message, done, total));
        }
    @Override public void onDestroy() {
        instance = null;
        try {
            if (wake != null && wake.isHeld()) wake.release();
            } catch (Exception ignored) {
            }
        super.onDestroy();
        }
    @Override public IBinder onBind(Intent intent) {
        return null;
        }
    }
