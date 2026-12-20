package com.vibevpn.android;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Typeface;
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

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Locale;

/**
 * Android client UI in the speech-diary night/paper/ember/sage palette of the
 * desktop dashboard. The layout is built in code so the APK needs no
 * AndroidX/Gradle dependencies. Config can be pasted, scanned from a QR code
 * with the camera, or imported from a YAML/QR image file.
 */
public class MainActivity extends Activity {
    private static final String TAG = "VibeVpn";
    private static final int REQ_VPN = 1001;
    private static final int REQ_SCAN = 1002;
    private static final int REQ_FILE = 1003;
    private static final int REQ_CAMERA = 1004;
    private static final String PREFS = "vibe";
    private static final String PREF_CONFIG = "client_yaml";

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
            "  mtu: 1280\n" +
            "  keepalive_interval: 10\n" +
            "  session_timeout: 300\n" +
            "  setup_routing: false\n" +
            "  setup_dns: false\n" +
            "  shaping:\n" +
            "    padding: none\n";

    private EditText configEditor;
    private EditText passphraseEditor;
    private TextView stateDot;
    private TextView stateText;
    private TextView detailText;
    private TextView hintText;
    private TextView rxValue;
    private TextView txValue;
    private TextView rttValue;
    private TextView logsView;
    private TextView connectBtn;
    private TextView disconnectBtn;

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
            // Android 15/16 enforces edge-to-edge for targetSdk 35: draw behind
            // the bars but pad content via the WindowInsets listener below.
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
        loadConfig();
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
        if (getIntent() != null && getIntent().getStringExtra("import_qr_path") != null) {
            try {
                File qr = new File(getIntent().getStringExtra("import_qr_path"));
                byte[] data = Files.readAllBytes(qr.toPath());
                importBytes(data);
                Log.i(TAG, "QR import ok (" + data.length + " bytes)");
            } catch (Throwable t) {
                Log.w(TAG, "QR import failed: " + t);
            }
        }
        handler.post(poll);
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

    private TextView button(String label, int fill, int stroke, int textColor) {
        TextView b = text(label, 14, textColor, "sans-serif-medium", Typeface.NORMAL);
        b.setGravity(Gravity.CENTER);
        b.setBackground(rounded(fill, 12, stroke));
        b.setPadding(dp(12), dp(12), dp(12), dp(12));
        b.setClickable(true);
        b.setFocusable(true);
        return b;
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(rounded(SURFACE, 18, LINE));
        c.setPadding(dp(16), dp(16), dp(16), dp(16));
        return c;
    }

    private LinearLayout.LayoutParams matchWrap(int topMargin) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(topMargin);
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

        // Header
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout brandCol = new LinearLayout(this);
        brandCol.setOrientation(LinearLayout.VERTICAL);
        TextView brand = text("vibe-vpn", 28, PAPER, "serif", Typeface.BOLD);
        brandCol.addView(brand);
        TextView sub = text("ТУННЕЛЬ · ANDROID", 10, MUTED, "sans-serif", Typeface.NORMAL);
        sub.setLetterSpacing(0.14f);
        brandCol.addView(sub);
        header.addView(brandCol, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView badge = text("MVP", 10, SAGE_HI, "sans-serif-medium", Typeface.NORMAL);
        badge.setLetterSpacing(0.12f);
        badge.setBackground(rounded(RAISED, 20, LINE));
        badge.setPadding(dp(10), dp(6), dp(10), dp(6));
        header.addView(badge);
        root.addView(header, matchWrap(0));

        // Connection card
        LinearLayout hero = card();
        LinearLayout stateRow = new LinearLayout(this);
        stateRow.setOrientation(LinearLayout.HORIZONTAL);
        stateRow.setGravity(Gravity.CENTER_VERTICAL);
        stateDot = text("●", 14, EMBER, "sans-serif", Typeface.NORMAL);
        stateRow.addView(stateDot);
        stateText = text("Отключено", 24, PAPER, "serif", Typeface.BOLD);
        LinearLayout.LayoutParams stLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        stLp.leftMargin = dp(8);
        stateRow.addView(stateText, stLp);
        hero.addView(stateRow);

        detailText = text("VPN-туннель не запущен", 12.5f, MUTED, "sans-serif", Typeface.NORMAL);
        hero.addView(detailText, matchWrap(4));

        LinearLayout metrics = new LinearLayout(this);
        metrics.setOrientation(LinearLayout.HORIZONTAL);
        rxValue = addMetric(metrics, "ПРИНЯТО", "0 Б", 0);
        txValue = addMetric(metrics, "ОТДАНО", "0 Б", dp(8));
        rttValue = addMetric(metrics, "ПИНГ", "—", dp(8));
        hero.addView(metrics, matchWrap(14));

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        connectBtn = button("Подключить", SAGE, 0, INK);
        connectBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                connect();
            }
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        actions.addView(connectBtn, lp);
        disconnectBtn = button("Отключить", RAISED, LINE, PAPER);
        disconnectBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                disconnect();
            }
        });
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp2.leftMargin = dp(10);
        actions.addView(disconnectBtn, lp2);
        hero.addView(actions, matchWrap(14));

        hintText = text("При первом подключении Android спросит разрешение VPN.", 11.5f, FAINT, "sans-serif", Typeface.NORMAL);
        hero.addView(hintText, matchWrap(10));
        root.addView(hero, matchWrap(16));

        // Profile card
        LinearLayout profile = card();
        LinearLayout profileHead = new LinearLayout(this);
        profileHead.setOrientation(LinearLayout.HORIZONTAL);
        profileHead.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        titleCol.addView(text("Профиль", 18, PAPER, "serif", Typeface.BOLD));
        titleCol.addView(text("client.yaml · ключи, сервер, адрес в туннеле", 11, MUTED, "sans-serif", Typeface.NORMAL));
        profileHead.addView(titleCol, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        profile.addView(profileHead);

        LinearLayout importRow = new LinearLayout(this);
        importRow.setOrientation(LinearLayout.HORIZONTAL);
        TextView scanBtn = button("Сканировать QR", RAISED, SAGE, SAGE_HI);
        scanBtn.setTextSize(12.5f);
        scanBtn.setPadding(dp(6), dp(11), dp(6), dp(11));
        scanBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                scanQr();
            }
        });
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        importRow.addView(scanBtn, ilp);
        TextView fileBtn = button("Файл / QR", RAISED, LINE, PAPER_2);
        fileBtn.setTextSize(12.5f);
        fileBtn.setPadding(dp(6), dp(11), dp(6), dp(11));
        fileBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                pickFile();
            }
        });
        LinearLayout.LayoutParams ilp2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        ilp2.leftMargin = dp(10);
        importRow.addView(fileBtn, ilp2);
        profile.addView(importRow, matchWrap(12));

        passphraseEditor = new EditText(this);
        passphraseEditor.setHint("Пароль ключа (если нужен)");
        passphraseEditor.setHintTextColor(FAINT);
        passphraseEditor.setTextColor(PAPER);
        passphraseEditor.setTextSize(12.5f);
        passphraseEditor.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        passphraseEditor.setBackground(rounded(NIGHT, 12, LINE));
        passphraseEditor.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        plp.topMargin = dp(10);
        profile.addView(passphraseEditor, plp);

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
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.topMargin = dp(10);
        profile.addView(configEditor, clp);

        TextView configHint = text("client_ip обязателен: Android добавляет адрес и маршруты до рукопожатия. Приватный ключ хранится только в приватной памяти приложения.", 11, FAINT, "sans-serif", Typeface.NORMAL);
        configHint.setLineSpacing(0, 1.15f);
        profile.addView(configHint, matchWrap(8));
        root.addView(profile, matchWrap(14));

        // Logs card
        LinearLayout logCard = card();
        logCard.addView(text("Журнал сессии", 18, PAPER, "serif", Typeface.BOLD));
        logsView = text("Событий пока нет.", 10, MUTED, "monospace", Typeface.NORMAL);
        logsView.setTextIsSelectable(true);
        logsView.setLineSpacing(0, 1.15f);
        logCard.addView(logsView, matchWrap(10));
        root.addView(logCard, matchWrap(14));

        TextView footer = text("vibe-vpn 0.3.3 · Android MVP", 10, FAINT, "sans-serif", Typeface.NORMAL);
        footer.setGravity(Gravity.CENTER);
        root.addView(footer, matchWrap(18));

        setContentView(scroll);
    }

    private TextView addMetric(LinearLayout parent, String label, String value, int leftMargin) {
        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setBackground(rounded(NIGHT, 12, LINE));
        tile.setPadding(dp(10), dp(9), dp(10), dp(9));
        TextView l = text(label, 9.5f, MUTED, "sans-serif-medium", Typeface.NORMAL);
        l.setLetterSpacing(0.08f);
        tile.addView(l);
        TextView v = text(value, 16, PAPER, "sans-serif-medium", Typeface.NORMAL);
        tile.addView(v, matchWrap(2));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp.leftMargin = leftMargin;
        parent.addView(tile, lp);
        return v;
    }

    private void loadConfig() {
        String yaml = null;
        File f = new File(getFilesDir(), "client.yaml");
        if (f.exists()) {
            try {
                yaml = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            } catch (Throwable t) {
                Log.w(TAG, "read config: " + t);
            }
        }
        if (yaml == null || yaml.trim().isEmpty()) {
            SharedPreferences sp = getSharedPreferences(PREFS, MODE_PRIVATE);
            yaml = sp.getString(PREF_CONFIG, TEMPLATE);
        }
        configEditor.setText(yaml);
    }

    private void saveConfig(String yaml) {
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

    private String friendlyConfigError(String msg) {
        if (msg == null) {
            msg = "";
        }
        if (msg.contains("yaml:") || msg.contains("cannot unmarshal") || msg.contains("config: file must contain")) {
            return "В профиле не YAML-конфиг vibe-vpn: вставьте файл android-client.yaml или отсканируйте правильный QR (текст должен начинаться с client:).";
        }
        if (msg.contains("client_ip")) {
            return "В конфиге нет корректного client_ip — для Android он обязателен.";
        }
        if (msg.contains("private_key")) {
            return "В конфиге нет приватного ключа (private_key).";
        }
        return "Конфиг не подходит: " + msg;
    }

    private String validateYaml(String yaml) {
        try {
            Mobile.describeConfig(yaml);
            return null;
        } catch (Throwable t) {
            return friendlyConfigError(String.valueOf(t.getMessage()));
        }
    }

    private void applyYaml(String yaml, String toast) {
        if (yaml == null) {
            return;
        }
        String clean = yaml.trim();
        if (clean.isEmpty()) {
            Toast.makeText(this, "Пустой конфиг", Toast.LENGTH_SHORT).show();
            return;
        }
        String err = validateYaml(clean);
        if (err != null) {
            Toast.makeText(this, err, Toast.LENGTH_LONG).show();
            return;
        }
        configEditor.setText(clean + "\n");
        saveConfig(clean + "\n");
        Toast.makeText(this, toast, Toast.LENGTH_SHORT).show();
    }

    private void scanQr() {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            startActivityForResult(new Intent(this, ScanActivity.class), REQ_SCAN);
            return;
        }
        // Ask for camera permission on the main screen (not over a camera
        // SurfaceView); the dialog stays fully clickable on Honor MagicOS.
        requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
    }

    private void showCameraPermissionDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Нужна камера")
                .setMessage("Разрешите доступ к камере в настройках приложения, чтобы сканировать QR-код конфига. Можно также импортировать QR-картинку или YAML через «Файл / QR».")
                .setPositiveButton("Настройки", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface dialog, int which) {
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
            } else if (Build.VERSION.SDK_INT >= 23
                    && !shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)) {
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
            Toast.makeText(this, "Не удалось импортировать: " + t.getMessage(), Toast.LENGTH_LONG).show();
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
            applyYaml(result.getText(), "Конфиг из QR на изображении загружен");
        } else {
            applyYaml(new String(data, StandardCharsets.UTF_8), "Конфиг из файла загружен");
        }
    }

    private void connect() {
        String yaml = configEditor.getText().toString();
        if (yaml.trim().isEmpty()) {
            Toast.makeText(this, "Пустой конфиг", Toast.LENGTH_SHORT).show();
            return;
        }
        String verr = validateYaml(yaml);
        if (verr != null) {
            Toast.makeText(this, verr, Toast.LENGTH_LONG).show();
            detailText.setText(verr);
            hintText.setText("Исправьте профиль: «Сканировать QR» или «Файл / QR».");
            return;
        }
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
        if (android.os.Build.VERSION.SDK_INT >= 26) {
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
                applyYaml(data.getStringExtra(ScanActivity.EXTRA_YAML), "Конфиг из QR загружен");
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

    private void refresh() {
        String raw = TunnelService.status();
        String logs = TunnelService.logs();
        boolean active = TunnelService.isActive();
        boolean connected = false;
        String ip = "";
        String gw = "";
        String err = "";
        double rtt = 0;
        long rx = 0;
        long tx = 0;
        try {
            JSONObject o = new JSONObject(raw);
            connected = o.optBoolean("connected", false);
            ip = o.optString("ip", "");
            gw = o.optString("gateway", "");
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

        if (connected) {
            stateDot.setTextColor(SAGE);
            stateText.setTextColor(SAGE);
            stateText.setText("Подключено");
            detailText.setText(ip + "  →  " + gw + "  ·  vibe-vpn");
            hintText.setText("Трафик устройства идёт через VPN-сервер.");
        } else if (active) {
            stateDot.setTextColor(AMBER);
            stateText.setTextColor(AMBER);
            stateText.setText("Подключение…");
            detailText.setText("Ожидаем рукопожатие и адрес в туннеле");
            hintText.setText("VPN уже поднимается, это занимает пару секунд.");
        } else {
            stateDot.setTextColor(EMBER);
            stateText.setTextColor(PAPER);
            stateText.setText("Отключено");
            detailText.setText(err.isEmpty() ? "VPN-туннель не запущен" : err);
            hintText.setText(err.isEmpty()
                    ? "При первом подключении Android спросит разрешение VPN."
                    : "Проверьте профиль и повторите подключение.");
        }
        rxValue.setText(fmtBytes(rx));
        txValue.setText(fmtBytes(tx));
        rttValue.setText(rtt > 0 ? String.format(Locale.ROOT, "%.0f мс", rtt) : "—");
        connectBtn.setEnabled(!active);
        connectBtn.setAlpha(active ? 0.35f : 1f);
        disconnectBtn.setEnabled(active);
        disconnectBtn.setAlpha(active ? 1f : 0.35f);
        logsView.setText(logs == null || logs.trim().isEmpty() ? "Событий пока нет." : logs);
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacks(poll);
        super.onDestroy();
    }
}
