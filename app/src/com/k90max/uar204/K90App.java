package com.k90max.uar204;

import android.app.Application;
import android.content.Context;

/** 最早时机装崩溃捕获 + 记录启动步骤 */
public class K90App extends Application {
    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        Crash.install(base);
        Crash.step(base, "app_attach");
    }

    @Override
    public void onCreate() {
        super.onCreate();
        Crash.step(this, "app_onCreate");
    }
}
