package com.example.networkscanner;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.os.Build;
import android.widget.Toast;

/** PackageInstaller result sink for AppUpdater sessions. */
public class AppUpdateReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm;
            if (Build.VERSION.SDK_INT >= 33) {
                confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent.class);
                } else {
                confirm = (Intent) intent.getParcelableExtra(Intent.EXTRA_INTENT);
                }
            if (confirm != null) {
                confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(confirm);
                }
            return;
            }
        if (status == PackageInstaller.STATUS_SUCCESS) {
            Toast.makeText(context, "Обновление установлено. Перезапустите приложение.", Toast.LENGTH_LONG).show();
            return;
            }
        String message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        Toast.makeText(context, "Установка обновления не удалась" + (message == null ? "" : ": " + message), Toast.LENGTH_LONG).show();
        }
    }
