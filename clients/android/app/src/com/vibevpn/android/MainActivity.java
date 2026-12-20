package com.vibevpn.android;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.InputType;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;
import com.vibevpn.mobile.Mobile;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Android client UI in the speech-diary night/paper/ember/sage palette.
 * Simple, non-technical layout with vector icons: connection hero, traffic
 * tiles, one primary Connect/Disconnect button, profile management for
 * multiple servers (QR scanner / YAML or QR file import / manual editor),
 * collapsible advanced editor and session log.
 */
public class MainActivity extends Activity {
    private static final String TAG = "VibeVpn";
    private static final int REQ_VPN = 1001;
    private static final int REQ_SCAN = 1002;
    private static final int REQ_FILE = 1003;
    private static final int REQ_CAMERA = 1004;
    private static final String PREFS = "vibe";
    private static final String PREF_CONFIG = "client_yaml";
    private static final String PREF_PROFILES = "profiles";
    private static final String PREF_ACTIVE = "active_profile";
    private static final String PREF_LOGS = "show_logs";

    private static final int NIGHT = 0xFF070A0E;
    private static final int SURFACE = 0xFF0C1116;
    private static final int RAISED = 0xFF141B22;
    private static final int LINE = 0xFF232D36;
    private static final int PAPER = 0xFFF2ECDD;
    private static final int PAPER_2 = 0xFFD3CCBC;
    private static final int MUTED = 0xFFA39D8D;
    private static final int FAINT = 0xFF857F71;
    private static final int EMBER = 0xFFE2674C;
    private static final int SAGE = 0xFFA9BB95;
    private static final int SAGE_HI = 0xFFDCEBC8;
    private static final int AMBER = 0xFFD9A441;
    private static final int INK = 0xFF0A1014;

    private static final String TEMPLATE =
            "client:\n" +
            "  server: 10.0.2.2:4433\n" +
            "  transport: udp\n" +
            "  udp_server: 10.0.2.2:4433\n" +
            "  private_key: <base64 private key>\n" +
            "  server_public_key: <base64 server public key>\n" +
            "  client_ip: 10.77.0.2\n" +
            "  mtu: 1280\n";

    private EditText configEditor;
    private EditText passphraseEditor;
    private ImageView shieldIcon;
    private TextView stateText;
    private TextView detailText;
    private TextView hintText;
    private TextView rxValue;
    private TextView txValue;
    private TextView rttValue;
    private TextView toggleBtn;
    private TextView profileNameView;
    private TextView logsView;
    private TextView logsToggle;
    private TextView manualBtn;
    private LinearLayout advancedPanel;

    private JSONArray profiles;
    private int activeProfile;
    private String localError = "";
    private boolean logsExpanded;
    private boolean advancedExpanded;

    private static final Pattern SERVER_RE = Pattern.compile("(?m)^\\s*server:\\s*\"?([^\"\\s#]+)");

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable poll = new Runnable() {
        @Override
        public void run() {
            refresh();
            handler.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Window w = getWindow();
        w.getDecorView();
        if (Build.VERSION.SDK_INT >= 30) {
            w.setDecorFitsSystemWindows(false);
            WindowInsetsController c = w.getInsetsController();
            if (c != null) {
                c.setSystemBarsAppearance(0,
                        WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                                | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
            }
        } else {
            w.setStatusBarColor(NIGHT);
            w.setNavigationBarColor(NIGHT);
        }
        buildUi();
        loadProfiles();
        logsExpanded = getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(PREF_LOGS, false);
        applyLogsVisibility();
        if (getIntent() != null && getIntent().getBooleanExtra("autostart", false)) {
            handler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    connect();
                }
            }, 400);
        }
        if (getIntent() != null && getIntent().getBooleanExtra("stop", false)) {
            handler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    disconnect();
                }
            }, 300);
        }
        handleImportQrPath(getIntent());
        handler.post(poll);
    }

    private void handleImportQrPath(Intent intent) {
        if (intent == null) {
            return;
        }
        String path = intent.getStringExtra("import_qr_path");
        if (path == null) {
            return;
        }
        try {
            File qr = new File(path);
            byte[] data = Files.readAllBytes(qr.toPath());
            importBytes(data);
            Log.i(TAG, "QR import ok (" + data.length + " bytes)");
        } catch (Throwable t) {
            Log.w(TAG, "QR import failed: " + t);
        }
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private GradientDrawable rounded(int fill, int radiusDp, int stroke) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radiusDp));
        if (stroke != 0) {
            g.setStroke(dp(1), stroke);
        }
        return g;
    }

    private GradientDrawable circle(int fill, int stroke) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.OVAL);
        g.setColor(fill);
        if (stroke != 0) {
            g.setStroke(dp(1), stroke);
        }
        return g;
    }

    private TextView text(String value, float sp, int color, String family, int style) {
        TextView tv = new TextView(this);
        tv.setText(value);
        tv.setTextSize(sp);
        tv.setTextColor(color);
        if (family != null) {
            tv.setTypeface(Typeface.create(family, style));
        }
        return tv;
    }

    private void setIcon(TextView tv, int resId, int color, int sizeDp) {
        Drawable d = getResources().getDrawable(resId, getTheme()).mutate();
        d.setTint(color);
        d.setBounds(0, 0, dp(sizeDp), dp(sizeDp));
        tv.setCompoundDrawables(d, null, null, null);
        tv.setCompoundDrawablePadding(dp(8));
    }

    private TextView button(String label, int fill, int stroke, int textColor, int iconRes) {
        TextView b = text(label, 13.5f, textColor, "sans-serif-medium", Typeface.NORMAL);
        b.setGravity(Gravity.CENTER);
        b.setBackground(rounded(fill, 12, stroke));
        b.setPadding(dp(12), dp(12), dp(12), dp(12));
        b.setClickable(true);
        b.setFocusable(true);
        if (iconRes != 0) {
            setIcon(b, iconRes, textColor, 18);
        }
        return b;
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(rounded(SURFACE, 20, LINE));
        c.setPadding(dp(16), dp(16), dp(16), dp(16));
        return c;
    }

    private LinearLayout.LayoutParams matchWrap(int topMargin) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(topMargin);
        return lp;
    }

    private LinearLayout.LayoutParams weightWrap(int leftMargin) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp.leftMargin = dp(leftMargin);
        return lp;
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(NIGHT);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        if (Build.VERSION.SDK_INT >= 30) {
            scroll.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
                @Override
                public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                    android.graphics.Insets bars = insets.getInsets(
                            WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                    v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                    return insets;
                }
            });
        }

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(18), dp(16), dp(28));
        scroll.addView(root);

        // Header (text only: the portal mark lives in the status card/app icon,
        // so the shield/brand icon is not duplicated on the same screen)
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout brandCol = new LinearLayout(this);
        brandCol.setOrientation(LinearLayout.VERTICAL);
        brandCol.addView(text("vibe-vpn", 28, PAPER, "serif", Typeface.BOLD));
        brandCol.addView(text("VPN для Android", 11.5f, MUTED, "sans-serif", Typeface.NORMAL));
        header.addView(brandCol, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(header, matchWrap(0));

        // Connection card
        LinearLayout hero = card();
        LinearLayout heroTop = new LinearLayout(this);
        heroTop.setOrientation(LinearLayout.HORIZONTAL);
        heroTop.setGravity(Gravity.CENTER_VERTICAL);
        FrameLayout shieldWrap = new FrameLayout(this);
        shieldWrap.setBackground(circle(RAISED, LINE));
        shieldIcon = new ImageView(this);
        shieldIcon.setImageResource(R.drawable.ic_portal);
        shieldIcon.setColorFilter(MUTED);
        FrameLayout.LayoutParams shLp = new FrameLayout.LayoutParams(dp(30), dp(30));
        shLp.gravity = Gravity.CENTER;
        shieldWrap.addView(shieldIcon, shLp);
        heroTop.addView(shieldWrap, new LinearLayout.LayoutParams(dp(58), dp(58)));
        LinearLayout stateCol = new LinearLayout(this);
        stateCol.setOrientation(LinearLayout.VERTICAL);
        stateCol.setPadding(dp(14), 0, 0, 0);
        stateText = text("Не подключено", 23, PAPER, "serif", Typeface.BOLD);
        stateCol.addView(stateText);
        detailText = text("VPN выключен", 12.5f, MUTED, "sans-serif", Typeface.NORMAL);
        stateCol.addView(detailText, matchWrap(2));
        heroTop.addView(stateCol, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        hero.addView(heroTop);

        LinearLayout metrics = new LinearLayout(this);
        metrics.setOrientation(LinearLayout.HORIZONTAL);
        rxValue = addMetric(metrics, "Принято", R.drawable.ic_download, 0);
        txValue = addMetric(metrics, "Отдано", R.drawable.ic_upload, dp(8));
        rttValue = addMetric(metrics, "Отклик", R.drawable.ic_ping, dp(8));
        hero.addView(metrics, matchWrap(16));

        toggleBtn = button("Подключить", SAGE, 0, INK, R.drawable.ic_power);
        toggleBtn.setTextSize(15);
        toggleBtn.setPadding(dp(14), dp(14), dp(14), dp(14));
        toggleBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (TunnelService.isActive()) {
                    disconnect();
                } else {
                    connect();
                }
            }
        });
        hero.addView(toggleBtn, matchWrap(14));

        hintText = text("Нажмите «Подключить», чтобы включить VPN", 11.5f, FAINT, "sans-serif", Typeface.NORMAL);
        hintText.setGravity(Gravity.CENTER);
        hero.addView(hintText, matchWrap(10));
        root.addView(hero, matchWrap(18));

        // Profile card
        LinearLayout profile = card();
        profile.addView(text("Профиль", 18, PAPER, "serif", Typeface.BOLD));
        profileNameView = text("Сервер не выбран", 12.5f, MUTED, "sans-serif", Typeface.NORMAL);
        profileNameView.setSingleLine(true);
        profile.addView(profileNameView, matchWrap(3));

        TextView scanBtn = button("Сканировать QR", RAISED, SAGE, SAGE_HI, R.drawable.ic_qr);
        scanBtn.setPadding(dp(12), dp(13), dp(12), dp(13));
        scanBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                scanQr();
            }
        });
        profile.addView(scanBtn, matchWrap(14));

        LinearLayout importRow = new LinearLayout(this);
        importRow.setOrientation(LinearLayout.HORIZONTAL);
        TextView fileBtn = button("Файл", RAISED, LINE, PAPER_2, R.drawable.ic_file);
        fileBtn.setPadding(dp(8), dp(11), dp(8), dp(11));
        fileBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                pickFile();
            }
        });
        importRow.addView(fileBtn, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView profilesBtn = button("Профили", RAISED, LINE, PAPER_2, R.drawable.ic_log);
        profilesBtn.setPadding(dp(8), dp(11), dp(8), dp(11));
        profilesBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showProfilesDialog();
            }
        });
        importRow.addView(profilesBtn, weightWrap(10));
        profile.addView(importRow, matchWrap(10));

        manualBtn = button("Изменить вручную", RAISED, LINE, MUTED, R.drawable.ic_edit);
        manualBtn.setTextSize(12.5f);
        manualBtn.setPadding(dp(10), dp(10), dp(10), dp(10));
        manualBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                advancedExpanded = !advancedExpanded;
                applyAdvancedVisibility();
            }
        });
        profile.addView(manualBtn, matchWrap(10));

        advancedPanel = new LinearLayout(this);
        advancedPanel.setOrientation(LinearLayout.VERTICAL);
        advancedPanel.setVisibility(View.GONE);
        passphraseEditor = new EditText(this);
        passphraseEditor.setHint("Пароль ключа (если нужен)");
        passphraseEditor.setHintTextColor(FAINT);
        passphraseEditor.setTextColor(PAPER);
        passphraseEditor.setTextSize(12.5f);
        passphraseEditor.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        passphraseEditor.setBackground(rounded(NIGHT, 12, LINE));
        passphraseEditor.setPadding(dp(12), dp(10), dp(12), dp(10));
        advancedPanel.addView(passphraseEditor, matchWrap(10));

        configEditor = new EditText(this);
        configEditor.setTypeface(Typeface.MONOSPACE);
        configEditor.setTextSize(11);
        configEditor.setTextColor(PAPER);
        configEditor.setHintTextColor(FAINT);
        configEditor.setBackground(rounded(NIGHT, 12, LINE));
        configEditor.setPadding(dp(12), dp(12), dp(12), dp(12));
        configEditor.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        configEditor.setMinLines(10);
        configEditor.setHorizontallyScrolling(true);
        configEditor.setGravity(Gravity.TOP | Gravity.START);
        advancedPanel.addView(configEditor, matchWrap(10));
        TextView configHint = text("Обычно менять ничего не нужно. Для Android в профиле должен быть адрес туннеля (client_ip). Ключ хранится только в приватной памяти приложения.", 11, FAINT, "sans-serif", Typeface.NORMAL);
        configHint.setLineSpacing(0, 1.15f);
        advancedPanel.addView(configHint, matchWrap(8));
        profile.addView(advancedPanel);
        root.addView(profile, matchWrap(14));

        // Logs card (collapsed by default)
        LinearLayout logCard = card();
        LinearLayout logHead = new LinearLayout(this);
        logHead.setOrientation(LinearLayout.HORIZONTAL);
        logHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView logTitle = text("Журнал", 17, PAPER, "serif", Typeface.BOLD);
        setIcon(logTitle, R.drawable.ic_log, MUTED, 18);
        logHead.addView(logTitle, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        logsToggle = button("Показать", RAISED, LINE, MUTED, 0);
        logsToggle.setTextSize(12);
        logsToggle.setPadding(dp(12), dp(8), dp(12), dp(8));
        logsToggle.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                logsExpanded = !logsExpanded;
                getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean(PREF_LOGS, logsExpanded).apply();
                applyLogsVisibility();
            }
        });
        logHead.addView(logsToggle);
        logCard.addView(logHead);
        logsView = text("Событий пока нет.", 10, MUTED, "monospace", Typeface.NORMAL);
        logsView.setTextIsSelectable(true);
        logsView.setLineSpacing(0, 1.15f);
        logsView.setVisibility(View.GONE);
        logCard.addView(logsView, matchWrap(10));
        root.addView(logCard, matchWrap(14));

        TextView footer = text("vibe-vpn 0.3.4 · Android", 10, FAINT, "sans-serif", Typeface.NORMAL);
        footer.setGravity(Gravity.CENTER);
        root.addView(footer, matchWrap(18));

        setContentView(scroll);
    }

    private TextView addMetric(LinearLayout parent, String label, int iconRes, int leftMargin) {
        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setBackground(rounded(NIGHT, 12, LINE));
        tile.setPadding(dp(8), dp(9), dp(8), dp(9));
        TextView l = text(label, 10.5f, MUTED, "sans-serif", Typeface.NORMAL);
        setIcon(l, iconRes, MUTED, 14);
        l.setCompoundDrawablePadding(dp(5));
        l.setSingleLine(true);
        tile.addView(l);
        TextView v = text("0 Б", 16, PAPER, "sans-serif-medium", Typeface.NORMAL);
        tile.addView(v, matchWrap(4));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp.leftMargin = leftMargin;
        parent.addView(tile, lp);
        return v;
    }

    private void applyAdvancedVisibility() {
        advancedPanel.setVisibility(advancedExpanded ? View.VISIBLE : View.GONE);
        manualBtn.setText(advancedExpanded ? "Скрыть редактор" : "Изменить вручную");
    }

    private void applyLogsVisibility() {
        logsView.setVisibility(logsExpanded ? View.VISIBLE : View.GONE);
        logsToggle.setText(logsExpanded ? "Скрыть" : "Показать");
    }

    private String readClientFile() {
        File f = new File(getFilesDir(), "client.yaml");
        if (f.exists()) {
            try {
                return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            } catch (Throwable t) {
                Log.w(TAG, "read config: " + t);
            }
        }
        return null;
    }

    private void syncClientFile(String yaml) {
        try {
            File f = new File(getFilesDir(), "client.yaml");
            Files.write(f.toPath(), yaml.getBytes(StandardCharsets.UTF_8));
            f.setReadable(false, false);
            f.setReadable(true, true);
            f.setWritable(false, false);
            f.setWritable(true, true);
        } catch (Throwable t) {
            Log.w(TAG, "write config: " + t);
        }
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(PREF_CONFIG, yaml).apply();
    }

    private String profileNameFromYaml(String yaml) {
        if (yaml != null) {
            Matcher m = SERVER_RE.matcher(yaml);
            if (m.find()) {
                return m.group(1);
            }
        }
        return "Профиль " + (profiles == null ? 1 : profiles.length() + 1);
    }

    private String uniqueProfileName(String base, int ignoreIndex) {
        String candidate = base;
        int n = 2;
        while (true) {
            boolean taken = false;
            for (int i = 0; i < profiles.length(); i++) {
                if (i == ignoreIndex) {
                    continue;
                }
                JSONObject o = profiles.optJSONObject(i);
                if (o != null && candidate.equals(o.optString("name", ""))) {
                    taken = true;
                    break;
                }
            }
            if (!taken) {
                return candidate;
            }
            candidate = base + " (" + n + ")";
            n++;
        }
    }

    private int findProfileByYaml(String yaml) {
        String clean = yaml == null ? "" : yaml.trim();
        for (int i = 0; i < profiles.length(); i++) {
            JSONObject o = profiles.optJSONObject(i);
            if (o != null && clean.equals(o.optString("yaml", "").trim())) {
                return i;
            }
        }
        return -1;
    }

    private void loadProfiles() {
        SharedPreferences sp = getSharedPreferences(PREFS, MODE_PRIVATE);
        profiles = new JSONArray();
        String raw = sp.getString(PREF_PROFILES, "");
        if (!raw.isEmpty()) {
            try {
                profiles = new JSONArray(raw);
            } catch (Throwable t) {
                Log.w(TAG, "profiles json: " + t);
                profiles = new JSONArray();
            }
        }
        if (profiles.length() == 0) {
            String yaml = readClientFile();
            if (yaml != null && !yaml.trim().isEmpty()) {
                try {
                    JSONObject p = new JSONObject();
                    p.put("name", profileNameFromYaml(yaml));
                    p.put("yaml", yaml);
                    profiles.put(p);
                    activeProfile = 0;
                    persistProfiles();
                } catch (Throwable t) {
                    Log.w(TAG, "add initial profile: " + t);
                    activeProfile = -1;
                }
            } else {
                activeProfile = -1;
            }
        } else {
            activeProfile = sp.getInt(PREF_ACTIVE, 0);
            if (activeProfile < 0 || activeProfile >= profiles.length()) {
                activeProfile = 0;
            }
        }
        if (activeProfile >= 0 && activeProfile < profiles.length()) {
            String yaml = activeYaml();
            configEditor.setText(yaml);
            syncClientFile(yaml);
        } else {
            activeProfile = -1;
            configEditor.setText(TEMPLATE);
        }
        updateProfileSummary();
    }

    private String activeYaml() {
        if (profiles == null || profiles.length() == 0 || activeProfile < 0 || activeProfile >= profiles.length()) {
            return TEMPLATE;
        }
        JSONObject o = profiles.optJSONObject(activeProfile);
        return o == null ? TEMPLATE : o.optString("yaml", TEMPLATE);
    }

    private String activeProfileName() {
        if (profiles == null || profiles.length() == 0 || activeProfile < 0 || activeProfile >= profiles.length()) {
            return "";
        }
        JSONObject o = profiles.optJSONObject(activeProfile);
        return o == null ? "Профиль" : o.optString("name", "Профиль");
    }

    private void persistProfiles() {
        SharedPreferences.Editor e = getSharedPreferences(PREFS, MODE_PRIVATE).edit();
        e.putString(PREF_PROFILES, profiles == null ? "[]" : profiles.toString());
        e.putInt(PREF_ACTIVE, activeProfile);
        e.apply();
        updateProfileSummary();
    }

    private void updateProfileSummary() {
        if (profileNameView != null) {
            String name = activeProfileName();
            profileNameView.setText(name.isEmpty() ? "Сервер не выбран — отсканируйте QR-код" : "Сервер: " + name);
        }
    }

    // Keeps the old save hook: writes the active profile and client.yaml.
    private void saveConfig(String yaml) {
        syncClientFile(yaml);
        if (profiles != null) {
            try {
                JSONObject p = null;
                if (activeProfile >= 0 && activeProfile < profiles.length()) {
                    p = profiles.optJSONObject(activeProfile);
                }
                if (p == null) {
                    p = new JSONObject();
                    profiles.put(p);
                    activeProfile = profiles.length() - 1;
                }
                p.put("yaml", yaml);
                p.put("name", uniqueProfileName(profileNameFromYaml(yaml), activeProfile));
                persistProfiles();
            } catch (Throwable t) {
                Log.w(TAG, "save profile: " + t);
            }
        }
    }

    private String friendlyConfigError(String msg) {
        if (msg == null) {
            msg = "";
        }
        if (msg.contains("yaml:") || msg.contains("cannot unmarshal") || msg.contains("config: file must contain")) {
            return "Это не похоже на профиль vibe-vpn. Отсканируйте QR-код или выберите файл android-client.yaml.";
        }
        if (msg.contains("client_ip")) {
            return "В профиле не указан адрес туннеля (client_ip).";
        }
        if (msg.contains("private_key")) {
            return "В профиле нет ключа доступа.";
        }
        if (msg.contains("no transport configured")) {
            return "В профиле не выбран способ подключения.";
        }
        return "Не удалось прочитать профиль. Проверьте QR-код или файл.";
    }

    private String validateYaml(String yaml) {
        try {
            Mobile.describeConfig(yaml);
            return null;
        } catch (Throwable t) {
            Log.w(TAG, "config validation: " + t.getMessage());
            return friendlyConfigError(String.valueOf(t.getMessage()));
        }
    }

    private void applyYaml(String yaml, String toast) {
        if (yaml == null) {
            return;
        }
        String clean = yaml.trim();
        if (clean.isEmpty()) {
            Toast.makeText(this, "Пустой профиль", Toast.LENGTH_SHORT).show();
            return;
        }
        String err = validateYaml(clean);
        if (err != null) {
            Log.w(TAG, "profile rejected: " + err);
            Toast.makeText(this, err, Toast.LENGTH_LONG).show();
            return;
        }
        String stored = clean + "\n";
        try {
            int idx = findProfileByYaml(stored);
            if (idx < 0) {
                JSONObject p = new JSONObject();
                p.put("name", uniqueProfileName(profileNameFromYaml(clean), -1));
                p.put("yaml", stored);
                profiles.put(p);
                idx = profiles.length() - 1;
            }
            activeProfile = idx;
            persistProfiles();
        } catch (Throwable t) {
            Log.w(TAG, "apply profile: " + t);
        }
        configEditor.setText(stored);
        syncClientFile(stored);
        localError = "";
        updateProfileSummary();
        Toast.makeText(this, toast + " · " + activeProfileName(), Toast.LENGTH_SHORT).show();
    }

    private void selectProfile(int index) {
        if (index < 0 || index >= profiles.length() || index == activeProfile) {
            return;
        }
        if (TunnelService.isActive()) {
            Toast.makeText(this, "Сначала отключите VPN, затем смените сервер", Toast.LENGTH_LONG).show();
            return;
        }
        activeProfile = index;
        String yaml = activeYaml();
        configEditor.setText(yaml);
        syncClientFile(yaml);
        localError = "";
        persistProfiles();
        Toast.makeText(this, "Выбран " + activeProfileName(), Toast.LENGTH_SHORT).show();
    }

    private void showProfilesDialog() {
        if (profiles == null || profiles.length() == 0) {
            Toast.makeText(this, "Профилей пока нет — отсканируйте QR-код", Toast.LENGTH_SHORT).show();
            return;
        }
        final String[] names = new String[profiles.length()];
        for (int i = 0; i < names.length; i++) {
            JSONObject o = profiles.optJSONObject(i);
            names[i] = o == null ? "Профиль" : o.optString("name", "Профиль");
        }
        AlertDialog.Builder b = new AlertDialog.Builder(this)
                .setTitle("Выберите сервер")
                .setSingleChoiceItems(names, activeProfile, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        selectProfile(which);
                        dialog.dismiss();
                    }
                })
                .setNegativeButton("Закрыть", null);
        if (names.length > 1) {
            b.setNeutralButton("Удалить", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                    deleteActiveProfile();
                }
            });
        }
        b.show();
    }

    private void deleteActiveProfile() {
        if (profiles == null || profiles.length() <= 1) {
            Toast.makeText(this, "Единственный профиль удалить нельзя", Toast.LENGTH_SHORT).show();
            return;
        }
        if (TunnelService.isActive()) {
            Toast.makeText(this, "Сначала отключите VPN", Toast.LENGTH_LONG).show();
            return;
        }
        JSONArray next = new JSONArray();
        for (int i = 0; i < profiles.length(); i++) {
            if (i == activeProfile) {
                continue;
            }
            next.put(profiles.opt(i));
        }
        profiles = next;
        if (activeProfile >= profiles.length()) {
            activeProfile = profiles.length() - 1;
        }
        String yaml = activeYaml();
        configEditor.setText(yaml);
        syncClientFile(yaml);
        localError = "";
        persistProfiles();
        Toast.makeText(this, "Профиль удалён", Toast.LENGTH_SHORT).show();
    }

    private void scanQr() {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            startActivityForResult(new Intent(this, ScanActivity.class), REQ_SCAN);
            return;
        }
        requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
    }

    private void showCameraPermissionDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Нужна камера")
                .setMessage("Разрешите доступ к камере в настройках, чтобы сканировать QR-код. Можно также выбрать QR-картинку или файл профиля кнопкой «Файл».")
                .setPositiveButton("Настройки", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        Intent i = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.fromParts("package", getPackageName(), null));
                        startActivity(i);
                    }
                })
                .setNegativeButton("Отмена", null)
                .show();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_CAMERA) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                startActivityForResult(new Intent(this, ScanActivity.class), REQ_SCAN);
            } else if (!shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)) {
                showCameraPermissionDialog();
            } else {
                Toast.makeText(this, "Без камеры QR не отсканировать", Toast.LENGTH_LONG).show();
            }
        }
    }

    private void pickFile() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        startActivityForResult(i, REQ_FILE);
    }

    private void importFile(Uri uri) {
        try {
            InputStream in = getContentResolver().openInputStream(uri);
            if (in == null) {
                throw new IllegalStateException("cannot open file");
            }
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
            }
            in.close();
            importBytes(bos.toByteArray());
        } catch (Throwable t) {
            Log.w(TAG, "import file: " + t);
            Toast.makeText(this, "Не удалось открыть файл", Toast.LENGTH_LONG).show();
        }
    }

    private void importBytes(byte[] data) throws Exception {
        if (data.length >= 4 && (data[0] == (byte) 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G'
                || data[0] == (byte) 0xFF && data[1] == (byte) 0xD8)) {
            Bitmap bmp = BitmapFactory.decodeByteArray(data, 0, data.length);
            if (bmp == null) {
                throw new IllegalStateException("не удалось декодировать изображение");
            }
            int w = bmp.getWidth();
            int h = bmp.getHeight();
            int[] pixels = new int[w * h];
            bmp.getPixels(pixels, 0, w, 0, 0, w, h);
            RGBLuminanceSource source = new RGBLuminanceSource(w, h, pixels);
            BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
            Result result = new MultiFormatReader().decode(bitmap);
            applyYaml(result.getText(), "QR распознан");
        } else {
            applyYaml(new String(data, StandardCharsets.UTF_8), "Профиль загружен из файла");
        }
    }

    private void connect() {
        String yaml = configEditor.getText().toString();
        if (yaml.trim().isEmpty()) {
            Toast.makeText(this, "Профиль пуст", Toast.LENGTH_SHORT).show();
            return;
        }
        String verr = validateYaml(yaml);
        if (verr != null) {
            localError = verr;
            Toast.makeText(this, verr, Toast.LENGTH_LONG).show();
            refresh();
            return;
        }
        localError = "";
        saveConfig(yaml);
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            Log.i(TAG, "requesting VPN consent");
            startActivityForResult(prep, REQ_VPN);
        } else {
            startTunnelService();
        }
    }

    private void startTunnelService() {
        Intent svc = new Intent(this, TunnelService.class);
        svc.setAction(TunnelService.ACTION_START);
        svc.putExtra(TunnelService.EXTRA_CONFIG_PATH, new File(getFilesDir(), "client.yaml").getAbsolutePath());
        svc.putExtra(TunnelService.EXTRA_PASSPHRASE, passphraseEditor.getText().toString());
        if (Build.VERSION.SDK_INT >= 26) {
            startForegroundService(svc);
        } else {
            startService(svc);
        }
        Log.i(TAG, "start requested");
    }

    private void disconnect() {
        Log.i(TAG, "disconnect requested");
        TunnelService.stopFromUi();
        stopService(new Intent(this, TunnelService.class));
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        Log.i(TAG, "onNewIntent stop=" + intent.getBooleanExtra("stop", false) + " autostart=" + intent.getBooleanExtra("autostart", false));
        if (intent != null && intent.getBooleanExtra("stop", false)) {
            disconnect();
        } else if (intent != null && intent.getBooleanExtra("autostart", false)) {
            connect();
        }
        handleImportQrPath(intent);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                startTunnelService();
            } else {
                Toast.makeText(this, "VPN-разрешение не выдано", Toast.LENGTH_SHORT).show();
            }
        } else if (requestCode == REQ_SCAN) {
            if (resultCode == RESULT_OK && data != null) {
                applyYaml(data.getStringExtra(ScanActivity.EXTRA_YAML), "QR распознан");
            }
        } else if (requestCode == REQ_FILE) {
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                importFile(data.getData());
            }
        }
    }

    private static String fmtBytes(double bytes) {
        if (bytes < 1024) return String.format(Locale.ROOT, "%.0f Б", bytes);
        if (bytes < 1024 * 1024) return String.format(Locale.ROOT, "%.1f КБ", bytes / 1024.0);
        if (bytes < 1024.0 * 1024.0 * 1024.0) return String.format(Locale.ROOT, "%.1f МБ", bytes / (1024.0 * 1024.0));
        return String.format(Locale.ROOT, "%.2f ГБ", bytes / (1024.0 * 1024.0 * 1024.0));
    }

    private void styleToggle(boolean active) {
        if (!active) {
            toggleBtn.setText("Подключить");
            toggleBtn.setTextColor(INK);
            toggleBtn.setBackground(rounded(SAGE, 13, 0));
            setIcon(toggleBtn, R.drawable.ic_power, INK, 19);
            toggleBtn.setEnabled(true);
            toggleBtn.setAlpha(1f);
        } else if (TunnelService.isActive()) {
            boolean connected = false;
            try {
                connected = new JSONObject(TunnelService.status()).optBoolean("connected", false);
            } catch (Throwable ignored) {
            }
            if (connected) {
                toggleBtn.setText("Отключить");
                toggleBtn.setTextColor(PAPER);
                toggleBtn.setBackground(rounded(RAISED, 13, LINE));
                setIcon(toggleBtn, R.drawable.ic_power, EMBER, 19);
                toggleBtn.setEnabled(true);
                toggleBtn.setAlpha(1f);
            } else {
                toggleBtn.setText("Подключение…");
                toggleBtn.setTextColor(AMBER);
                toggleBtn.setBackground(rounded(RAISED, 13, LINE));
                setIcon(toggleBtn, R.drawable.ic_power, AMBER, 19);
                toggleBtn.setEnabled(false);
                toggleBtn.setAlpha(0.85f);
            }
        }
    }

    private void refresh() {
        String raw = TunnelService.status();
        String logs = TunnelService.logs();
        boolean active = TunnelService.isActive();
        boolean connected = false;
        String ip = "";
        String err = "";
        double rtt = 0;
        long rx = 0;
        long tx = 0;
        try {
            JSONObject o = new JSONObject(raw);
            connected = o.optBoolean("connected", false);
            ip = o.optString("ip", "");
            err = o.optString("error", "");
            if (err.isEmpty()) {
                err = o.optString("run_error", "");
            }
            if (!err.isEmpty()) {
                err = friendlyConfigError(err);
            }
            rtt = o.optDouble("rtt_ms", 0);
            rx = o.optLong("rx_bytes", 0);
            tx = o.optLong("tx_bytes", 0);
        } catch (Throwable ignored) {
        }
        if (!localError.isEmpty()) {
            err = localError;
        }

        if (connected) {
            shieldIcon.setColorFilter(SAGE);
            stateText.setTextColor(SAGE);
            stateText.setText("Защищено");
            detailText.setText("VPN-адрес " + ip);
            hintText.setText("Трафик устройства идёт через ваш сервер");
        } else if (active) {
            shieldIcon.setColorFilter(AMBER);
            stateText.setTextColor(AMBER);
            stateText.setText("Подключение…");
            detailText.setText("Устанавливаем соединение");
            hintText.setText("Обычно это занимает пару секунд");
        } else {
            shieldIcon.setColorFilter(MUTED);
            stateText.setTextColor(PAPER);
            stateText.setText("Не подключено");
            if (!err.isEmpty()) {
                detailText.setText(err);
                hintText.setText("Проверьте профиль или выберите другой сервер");
            } else {
                detailText.setText("VPN выключен");
                hintText.setText("Нажмите «Подключить», чтобы включить VPN");
            }
        }
        styleToggle(active);
        rxValue.setText(fmtBytes(rx));
        txValue.setText(fmtBytes(tx));
        rttValue.setText(rtt > 0 ? String.format(Locale.ROOT, "%.0f мс", rtt) : "—");
        if (logsView != null) {
            logsView.setText(logs == null || logs.trim().isEmpty() ? "Событий пока нет." : logs);
        }
        updateProfileSummary();
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacks(poll);
        super.onDestroy();
    }
}
