package com.k90max.uar204;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

/**
 * 提权运行期间的前台服务：只为了让 App 进程保持在较高优先级，
 * 避免切后台/锁屏时被系统杀掉——引擎进程一旦被杀，内核里被
 * 挂起的 socket 描述符会被关闭，直接 oops -> panic 重启。
 */
public final class GuardService extends Service {
    private static final String CH = "guard";

    @Override
    public void onCreate() {
        super.onCreate();
        try {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null)
                nm.createNotificationChannel(new NotificationChannel(
                        CH, "提权运行中", NotificationManager.IMPORTANCE_LOW));
            Notification n = new Notification.Builder(this, CH)
                    .setContentTitle("一键提权运行中")
                    .setContentText("不要划掉本卡片、不要锁屏，跑完会自动消失")
                    .setSmallIcon(android.R.drawable.stat_sys_download)
                    .setOngoing(true)
                    .build();
            startForeground(1, n);
        } catch (Throwable ignored) {
        }
    }

    @Override
    public int onStartCommand(Intent i, int flags, int id) {
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent i) {
        return null;
    }
}
