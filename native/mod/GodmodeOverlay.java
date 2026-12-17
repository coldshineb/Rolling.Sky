package com.rs.godmode;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Handler;
import android.os.Looper;
import android.util.DisplayMetrics;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.util.HashMap;
import java.util.Map;

public class GodmodeOverlay {
    private static boolean sLibLoaded = false;
    private static volatile GodmodeOverlay sInstance = null;
    private static volatile Context sAppCtx = null;
    private static volatile boolean sBallVisible = false;
    private static final String UI_PREFS = "rs_godmode_ui";
    private static final String KEY_BALL_VISIBLE = "ball_visible";

    public static native boolean nativeInit();
    public static native String nativeGetStatus();
    public static native String nativeSetGroup(String group, boolean enable);
    public static native String nativeSetSpeed(String val);
    public static native void nativeRequestPerfectAll();

    private static final String[][] SPEED_OPTIONS = {
            {"off", "原速"},
            {"0.5", "0.5x"},
            {"2",   "2x"},
            {"4",   "4x"},
            {"8",   "8x"},
            {"16",  "16x"},
            {"32",  "32x"},
            {"48",  "48x"},
            {"64",  "64x"},
            {"80",  "80x"}
    };

    private static final String[][] TOGGLES = {
            {"god",        "无敌（免疫伤害/死亡）"},
            {"float",      "悬空防掉落 / 防出界"},
            {"reward",     "结算满钻满皇冠"},
            {"prop_all",   "全部道具锁满 (21.47亿)"},
            {"SEP",        "单项道具开关（按需勾选）"},
            {"ball",       "体力球"},
            {"shield",     "护盾"},
            {"levitate",   "浮空"},
            {"yaoshi",     "钥匙"},
            {"fuhuo",      "复活心"},
            {"diamond",    "商城钻石"},
            {"superheart", "超级心"},
            {"frag",       "碎片（通用/角色/关卡）"},
            {"generic",    "通用增减拦截"}
    };

    private final Activity act;
    private View ballView;
    private FrameLayout scrimView;
    private FrameLayout.LayoutParams ballParams;
    private TextView infoText;
    private final Map<String, Switch> switchMap = new HashMap<String, Switch>();
    private final Map<String, Button> speedBtnMap = new HashMap<String, Button>();
    private boolean updatingUi = false;

    private GodmodeOverlay(Activity act) {
        this.act = act;
    }

    private static synchronized boolean ensureLoaded() {
        if (!sLibLoaded) {
            try {
                System.loadLibrary("godmode");
                sLibLoaded = true;
            } catch (Throwable ignored) {
                return false;
            }
        }
        try {
            return nativeInit();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static int parseLevelNumber(String filename, String prefix, String suffix) {
        if (filename == null) return -1;
        int plen = prefix.length();
        int slen = suffix.length();
        int len = filename.length();
        if (len <= plen + slen) return -1;
        if (!filename.regionMatches(true, 0, prefix, 0, plen)) return -1;
        if (!filename.regionMatches(true, len - slen, suffix, 0, slen)) return -1;
        int val = 0;
        for (int i = plen; i < len - slen; i++) {
            char c = filename.charAt(i);
            if (c < '0' || c > '9') return -1;
            val = val * 10 + (c - '0');
            if (val > 500) return -1;
        }
        return val;
    }

    private static int markLevelsFromDir(File dir, String prefix, String suffix,
                                         SharedPreferences prefs, SharedPreferences.Editor[] editorRef,
                                         boolean[] seen) {
        if (!dir.isDirectory()) return 0;
        String[] files = dir.list();
        if (files == null || files.length == 0) return 0;
        int added = 0;
        for (int i = 0; i < files.length; i++) {
            int lvl = parseLevelNumber(files[i], prefix, suffix);
            if (lvl < 1 || lvl >= seen.length || seen[lvl]) continue;
            seen[lvl] = true;
            String key = "IsPerfectForLevel" + lvl;
            if (prefs.getInt(key, 0) != 1) {
                if (editorRef[0] == null) editorRef[0] = prefs.edit();
                editorRef[0].putInt(key, 1);
                added++;
            }
        }
        return added;
    }

    private static void syncOfflineReadyFlags(Activity act) {
        try {
            File extFiles = act.getExternalFilesDir(null);
            if (extFiles == null) return;
            File repo = new File(extFiles, "Repositorys/ANDROID");
            if (!repo.isDirectory()) return;

            SharedPreferences prefs = act.getSharedPreferences(
                    act.getPackageName() + ".v2.playerprefs", Context.MODE_PRIVATE);
            SharedPreferences.Editor[] editorRef = new SharedPreferences.Editor[1];
            boolean[] seen = new boolean[501];
            int added = 0;
            added += markLevelsFromDir(new File(repo, "Resources/Pack/Music"), "Music", ".ab", prefs, editorRef, seen);
            added += markLevelsFromDir(new File(repo, "Art/Texture/In-Game/Backgrounds"), "Background", ".cmr", prefs, editorRef, seen);
            if (editorRef[0] != null && added > 0) {
                editorRef[0].commit();
                Log.i("RSGodmode", "syncOfflineReadyFlags: marked " + added + " offline levels ready");
            }
        } catch (Throwable ignored) {
        }
    }

    public static void attach(final Activity act) {
        if (act == null) return;
        sAppCtx = act.getApplicationContext();
        try {
            sBallVisible = sAppCtx.getSharedPreferences(UI_PREFS, Context.MODE_PRIVATE)
                    .getBoolean(KEY_BALL_VISIBLE, false);
        } catch (Throwable ignored) {
            sBallVisible = false;
        }
        syncOfflineReadyFlags(act);
        new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
            @Override
            public void run() {
                try {
                    new GodmodeOverlay(act).install();
                } catch (Throwable ignored) {
                }
            }
        }, 800);
    }

    public static int nativeQueryBallVisible() {
        return sBallVisible ? 1 : 0;
    }

    public static int nativeToggleBallVisible() {
        final boolean next = !sBallVisible;
        sBallVisible = next;
        try {
            Context ctx = sAppCtx;
            if (ctx != null) {
                ctx.getSharedPreferences(UI_PREFS, Context.MODE_PRIVATE)
                        .edit().putBoolean(KEY_BALL_VISIBLE, next).apply();
            }
        } catch (Throwable ignored) {
        }
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                GodmodeOverlay inst = sInstance;
                if (inst != null) {
                    inst.applyBallVisibility(next);
                }
            }
        });
        return next ? 1 : 0;
    }

    public static void nativePromptPerfectAll() {
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                GodmodeOverlay inst = sInstance;
                if (inst != null) {
                    inst.showPerfectAllConfirmDialog();
                }
            }
        });
    }

    public static void nativeOnPerfectAllDone(final int count) {
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                GodmodeOverlay inst = sInstance;
                Context ctx = (inst != null && !inst.act.isFinishing()) ? inst.act : sAppCtx;
                if (ctx != null) {
                    Toast.makeText(ctx, "已完成：" + count + " 关已设为全完美（100% 满钻满皇冠·已无伤完美）", Toast.LENGTH_LONG).show();
                }
            }
        });
    }

    private void showPerfectAllConfirmDialog() {
        if (act.isFinishing()) return;
        new AlertDialog.Builder(act, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                .setTitle("确认一键全关卡完美？")
                .setMessage("将所有官方关卡设为 100%、满钻、满皇冠及「已无伤完美」。此操作不可撤销，确定继续吗？")
                .setNegativeButton("取消", null)
                .setPositiveButton("确定", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        if (ensureLoaded()) {
                            nativeRequestPerfectAll();
                        }
                    }
                })
                .show();
    }

    private void applyBallVisibility(boolean visible) {
        if (act.isFinishing()) return;
        if (!visible) {
            if (scrimView != null) scrimView.setVisibility(View.GONE);
            if (ballView != null) ballView.setVisibility(View.GONE);
        } else {
            if (ballView != null) {
                boolean panelOpen = (scrimView != null && scrimView.getVisibility() == View.VISIBLE);
                ballView.setVisibility(panelOpen ? View.GONE : View.VISIBLE);
            }
        }
    }

    private void scheduleNativeInit(final int attempt) {
        if (act.isFinishing()) return;
        if (ensureLoaded()) return;
        if (attempt >= 20) return;
        new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
            @Override
            public void run() {
                scheduleNativeInit(attempt + 1);
            }
        }, 1000);
    }

    private void install() {
        if (act.isFinishing()) return;
        View decor = act.getWindow() != null ? act.getWindow().getDecorView() : null;
        if (!(decor instanceof FrameLayout)) return;
        FrameLayout root = (FrameLayout) decor;
        if (root.findViewWithTag("rs_godmode_ball") != null) return;

        buildBall();
        buildPanel();
        ballView.setVisibility(sBallVisible ? View.VISIBLE : View.GONE);
        root.addView(scrimView);
        root.addView(ballView);
        sInstance = this;
        scheduleNativeInit(0);
    }

    private void buildBall() {
        final TextView tv = new TextView(act);
        tv.setTag("rs_godmode_ball");
        tv.setText("RS");
        tv.setTextColor(Color.WHITE);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        tv.getPaint().setFakeBoldText(true);
        tv.setGravity(Gravity.CENTER);

        GradientDrawable bg = new GradientDrawable();
        bg.setShape(GradientDrawable.OVAL);
        bg.setColor(Color.parseColor("#DD1F8BFF"));
        bg.setStroke(dp(2), Color.parseColor("#AAFFFFFF"));
        tv.setBackground(bg);

        int size = dp(48);
        ballParams = new FrameLayout.LayoutParams(size, size);
        ballParams.gravity = Gravity.TOP | Gravity.START;
        ballParams.leftMargin = dp(12);
        ballParams.topMargin = dp(180);
        tv.setLayoutParams(ballParams);

        tv.setOnTouchListener(new View.OnTouchListener() {
            private int startX, startY;
            private float touchX, touchY;
            private boolean moved;

            @Override
            public boolean onTouch(View v, MotionEvent e) {
                switch (e.getActionMasked()) {
                    case MotionEvent.ACTION_DOWN:
                        startX = ballParams.leftMargin;
                        startY = ballParams.topMargin;
                        touchX = e.getRawX();
                        touchY = e.getRawY();
                        moved = false;
                        return true;
                    case MotionEvent.ACTION_MOVE:
                        int dx = (int) (e.getRawX() - touchX);
                        int dy = (int) (e.getRawY() - touchY);
                        if (Math.abs(dx) > dp(4) || Math.abs(dy) > dp(4)) moved = true;
                        if (moved) {
                            DisplayMetrics dm = act.getResources().getDisplayMetrics();
                            int maxX = Math.max(0, dm.widthPixels - ballParams.width);
                            int maxY = Math.max(0, dm.heightPixels - ballParams.height);
                            ballParams.leftMargin = Math.max(0, Math.min(maxX, startX + dx));
                            ballParams.topMargin = Math.max(dp(20), Math.min(maxY, startY + dy));
                            tv.setLayoutParams(ballParams);
                        }
                        return true;
                    case MotionEvent.ACTION_UP:
                        if (!moved) showPanel();
                        return true;
                }
                return false;
            }
        });
        ballView = tv;
    }

    private void buildPanel() {
        scrimView = new FrameLayout(act);
        scrimView.setTag("rs_godmode_scrim");
        scrimView.setBackgroundColor(Color.parseColor("#66000000"));
        scrimView.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        scrimView.setVisibility(View.GONE);
        scrimView.setClickable(true);
        scrimView.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                hidePanel();
            }
        });

        LinearLayout card = new LinearLayout(act);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        card.setClickable(true);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#EE141A23"));
        bg.setCornerRadius(dp(14));
        bg.setStroke(dp(1), Color.parseColor("#445D7A9C"));
        card.setBackground(bg);

        LinearLayout header = new LinearLayout(act);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(act);
        title.setText("RS 修改器");
        title.setTextColor(Color.WHITE);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        title.getPaint().setFakeBoldText(true);
        header.addView(title, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button btnRefresh = smallBtn("刷新", "#2C394A");
        btnRefresh.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                syncStatus();
            }
        });
        header.addView(btnRefresh);

        Button btnHide = smallBtn("收起", "#2C394A");
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hlp.leftMargin = dp(6);
        btnHide.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                hidePanel();
            }
        });
        header.addView(btnHide, hlp);
        card.addView(header);

        infoText = new TextView(act);
        infoText.setText("点击开关实时热改内存");
        infoText.setTextColor(Color.parseColor("#8FA3BF"));
        infoText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        infoText.setPadding(0, dp(6), 0, dp(6));
        card.addView(infoText);

        TextView spTitle = new TextView(act);
        spTitle.setText("游戏变速（选完后触屏/开局立即生效）");
        spTitle.setTextColor(Color.parseColor("#7E95B3"));
        spTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        spTitle.setPadding(0, dp(2), 0, dp(4));
        card.addView(spTitle);

        int perRow = 5;
        for (int rowStart = 0; rowStart < SPEED_OPTIONS.length; rowStart += perRow) {
            LinearLayout spRow = new LinearLayout(act);
            spRow.setOrientation(LinearLayout.HORIZONTAL);
            int rowEnd = Math.min(rowStart + perRow, SPEED_OPTIONS.length);
            for (int i = rowStart; i < rowEnd; i++) {
                final String val = SPEED_OPTIONS[i][0];
                final String label = SPEED_OPTIONS[i][1];
                Button b = smallBtn(label, "#243040");
                b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
                b.setPadding(dp(2), dp(6), dp(2), dp(6));
                b.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        applySpeed(val, label);
                    }
                });
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                if (i > rowStart) lp.leftMargin = dp(4);
                spRow.addView(b, lp);
                speedBtnMap.put(val, b);
            }
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            if (rowStart > 0) rlp.topMargin = dp(4);
            card.addView(spRow, rlp);
        }

        ScrollView sv = new ScrollView(act);
        LinearLayout list = new LinearLayout(act);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setPadding(0, dp(8), 0, 0);

        for (final String[] item : TOGGLES) {
            final String key = item[0];
            final String label = item[1];
            if ("SEP".equals(key)) {
                TextView sep = new TextView(act);
                sep.setText(label);
                sep.setTextColor(Color.parseColor("#5F748F"));
                sep.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
                sep.setPadding(0, dp(10), 0, dp(4));
                list.addView(sep);
                continue;
            }
            LinearLayout row = new LinearLayout(act);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(0, dp(3), 0, dp(3));

            TextView tv = new TextView(act);
            tv.setText(label);
            tv.setTextColor(Color.parseColor("#E6EDF5"));
            tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
            row.addView(tv, new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            Switch sw = new Switch(act);
            sw.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                    if (updatingUi) return;
                    applyGroup(key, isChecked);
                }
            });
            switchMap.put(key, sw);
            row.addView(sw);
            list.addView(row);
        }
        sv.addView(list);
        card.addView(sv, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(255)));

        LinearLayout bottom = new LinearLayout(act);
        bottom.setOrientation(LinearLayout.HORIZONTAL);
        bottom.setPadding(0, dp(10), 0, 0);

        Button btnAllOn = smallBtn("全部开启", "#1F8BFF");
        btnAllOn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applyGroup("all", true);
            }
        });
        LinearLayout.LayoutParams b1 = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        b1.rightMargin = dp(6);
        bottom.addView(btnAllOn, b1);

        Button btnAllOff = smallBtn("全部还原", "#D94848");
        btnAllOff.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applyGroup("all", false);
            }
        });
        LinearLayout.LayoutParams b2 = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        b2.leftMargin = dp(6);
        bottom.addView(btnAllOff, b2);

        card.addView(bottom);

        FrameLayout.LayoutParams clp = new FrameLayout.LayoutParams(
                dp(296), ViewGroup.LayoutParams.WRAP_CONTENT);
        clp.gravity = Gravity.CENTER;
        scrimView.addView(card, clp);
    }

    private void highlightSpeedButton(float activeSpeed) {
        String activeKey = "off";
        if (activeSpeed > 0.05f) {
            for (String[] opt : SPEED_OPTIONS) {
                if ("off".equals(opt[0])) continue;
                try {
                    float v = Float.parseFloat(opt[0]);
                    if (Math.abs(activeSpeed - v) < 0.15f) {
                        activeKey = opt[0];
                        break;
                    }
                } catch (Exception ignored) {
                }
            }
        }
        for (Map.Entry<String, Button> entry : speedBtnMap.entrySet()) {
            boolean selected = entry.getKey().equals(activeKey);
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(Color.parseColor(selected ? "#1F8BFF" : "#243040"));
            bg.setCornerRadius(dp(8));
            entry.getValue().setBackground(bg);
        }
    }

    private void showPanel() {
        ballView.setVisibility(View.GONE);
        scrimView.setVisibility(View.VISIBLE);
        syncStatus();
    }

    private void hidePanel() {
        scrimView.setVisibility(View.GONE);
        ballView.setVisibility(sBallVisible ? View.VISIBLE : View.GONE);
    }

    private void syncStatus() {
        if (!ensureLoaded()) {
            infoText.setText("未找到 libil2cpp.so，请进入游戏主界面后点刷新");
            return;
        }
        String out = nativeGetStatus();
        if (out == null || out.contains("ERR:NO_LIBIL2CPP")) {
            infoText.setText("未找到 libil2cpp.so，请进入游戏主界面后点刷新");
            return;
        }
        String pid = "";
        float speedVal = 0f;
        updatingUi = true;
        for (String line : out.split("\n")) {
            if (line.startsWith("PID=")) {
                pid = line.substring(4).trim();
            } else if (line.startsWith("SPEED=")) {
                try {
                    speedVal = Float.parseFloat(line.substring(6).trim());
                } catch (Exception ignored) {
                }
            } else if (line.startsWith("STATE:")) {
                int eq = line.indexOf('=');
                if (eq > 6) {
                    String k = line.substring(6, eq).trim();
                    boolean on = "1".equals(line.substring(eq + 1).trim());
                    Switch sw = switchMap.get(k);
                    if (sw != null) sw.setChecked(on);
                }
            }
        }
        updatingUi = false;
        highlightSpeedButton(speedVal);
        String spDesc = (speedVal > 0.05f) ? (" · 变速 " + trimFloat(speedVal) + "x") : " · 原速";
        infoText.setText("已连接 PID=" + pid + spDesc);
    }

    private String trimFloat(float v) {
        if (Math.abs(v - Math.round(v)) < 0.01f) return String.valueOf(Math.round(v));
        return String.valueOf(v);
    }

    private void applySpeed(String val, String label) {
        if (!ensureLoaded()) {
            Toast.makeText(act, "libil2cpp.so 尚未就绪", Toast.LENGTH_SHORT).show();
            return;
        }
        String out = nativeSetSpeed(val);
        if (out != null && out.startsWith("OK:")) {
            Toast.makeText(act, "变速已设为 " + label + "（触屏/开局即生效）", Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(act, "变速失败: " + out, Toast.LENGTH_LONG).show();
        }
        syncStatus();
    }

    private void applyGroup(String group, boolean on) {
        if (!ensureLoaded()) {
            Toast.makeText(act, "libil2cpp.so 尚未就绪", Toast.LENGTH_SHORT).show();
            return;
        }
        String out = nativeSetGroup(group, on);
        if (out != null && out.startsWith("OK:")) {
            Toast.makeText(act, group + (on ? " 已开启" : " 已还原"), Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(act, "操作失败: " + out, Toast.LENGTH_LONG).show();
        }
        syncStatus();
    }

    private Button smallBtn(String text, String colorHex) {
        Button b = new Button(act);
        b.setText(text);
        b.setTextColor(Color.WHITE);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setAllCaps(false);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setPadding(dp(10), dp(6), dp(10), dp(6));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor(colorHex));
        bg.setCornerRadius(dp(8));
        b.setBackground(bg);
        return b;
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, act.getResources().getDisplayMetrics()));
    }
}
