package com.k90max.uar204;

import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.provider.MediaStore;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.OutputStream;

/** 崩溃与启动步骤落盘：即使一开就崩，也能在下次启动或「下载」目录里看到原因 */
public final class Crash {
    private Crash() { }

    /** 启动步骤流水，追加写到 files/steps.txt */
    public static synchronized void step(Context c, String s) {
        if (c == null)
            return;
        try {
            File sf = new File(c.getFilesDir(), "steps.txt");
            if (sf.length() > 200000)
                sf.delete();
            FileOutputStream fo = new FileOutputStream(sf, true);
            fo.write((new java.util.Date() + "  " + s + "\n").getBytes("UTF-8"));
            fo.close();
        } catch (Throwable ignored) { }
    }

    public static void install(final Context c) {
        final Thread.UncaughtExceptionHandler old = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
            public void uncaughtException(Thread th, Throwable e) {
                save(c, "thread=" + th.getName(), e);
                if (old != null)
                    old.uncaughtException(th, e);
            }
        });
    }

    public static void save(Context c, String tag, Throwable e) {
        String txt = new java.util.Date() + " " + tag + "\n"
                + android.util.Log.getStackTraceString(e) + "\n";
        byte[] d = txt.getBytes(java.nio.charset.Charset.forName("UTF-8"));
        try {
            FileOutputStream fo = new FileOutputStream(new File(c.getFilesDir(), "crash.txt"));
            fo.write(d);
            fo.close();
        } catch (Throwable ignored) { }
        try {
            File ext = c.getExternalFilesDir(null);
            if (ext != null) {
                FileOutputStream fo = new FileOutputStream(new File(ext, "crash.txt"));
                fo.write(d);
                fo.close();
            }
        } catch (Throwable ignored) { }
        // 再往「下载」目录丢一份，方便直接发出来（API 29+ 无需权限）
        try {
            ContentValues cv = new ContentValues();
            cv.put(MediaStore.Downloads.DISPLAY_NAME, "k90max_crash.txt");
            cv.put(MediaStore.Downloads.MIME_TYPE, "text/plain");
            Uri u = c.getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
            if (u != null) {
                OutputStream os = c.getContentResolver().openOutputStream(u);
                if (os != null) {
                    os.write(d);
                    os.close();
                }
            }
        } catch (Throwable ignored) { }
    }

    public static String readAll(File f) {
        try {
            if (f == null || !f.exists() || f.length() == 0)
                return null;
            FileInputStream in = new FileInputStream(f);
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] b = new byte[4096];
            int n;
            while ((n = in.read(b)) > 0)
                bo.write(b, 0, n);
            in.close();
            return bo.toString("UTF-8");
        } catch (Throwable t) {
            return null;
        }
    }
}
