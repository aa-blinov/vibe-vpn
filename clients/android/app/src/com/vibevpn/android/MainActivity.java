package com.vibevpn.android;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Minimal Android client UI: edit the client YAML, connect/disconnect and
 * watch the live status and session log. The layout is built in code so the
 * APK needs no AndroidX dependencies.
 */
public class MainActivity extends Activity {
    private static final String TAG = "VibeVpn";
    private static final int REQ_VPN = 1001;
    private static final String PREFS = "vibe";
    private static final String PREF_CONFIG = "client_yaml";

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
            "  setup_dns: true\n" +
            "  shaping:\n" +
            "    padding: none\n";

    private EditText configEditor;
    private EditText passphraseEditor;
    private TextView statusView;
    private TextView logsView;
    private Button connectBtn;
    private Button disconnectBtn;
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
        handler.post(poll);
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("vibe-vpn · Android");
        title.setTextSize(22);
        root.addView(title);

        TextView hint = new TextView(this);
        hint.setText("client_ip обязателен: VpnService должен знать адрес туннеля до рукопожатия. Соединение проверяется по статусу и логам ниже.");
        hint.setTextSize(12);
        hint.setPadding(0, pad / 2, 0, pad / 2);
        root.addView(hint);

        statusView = new TextView(this);
        statusView.setText("VPN не запущен");
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setTextSize(12);
        statusView.setTextIsSelectable(true);
        root.addView(statusView);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        connectBtn = new Button(this);
        connectBtn.setText("Подключить");
        connectBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                connect();
            }
        });
        disconnectBtn = new Button(this);
        disconnectBtn.setText("Отключить");
        disconnectBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                disconnect();
            }
        });
        buttons.addView(connectBtn);
        buttons.addView(disconnectBtn);
        root.addView(buttons);

        passphraseEditor = new EditText(this);
        passphraseEditor.setHint("Пароль зашифрованного ключа (если нужен)");
        passphraseEditor.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        root.addView(passphraseEditor);

        TextView cfgLabel = new TextView(this);
        cfgLabel.setText("client.yaml");
        cfgLabel.setPadding(0, pad / 2, 0, pad / 4);
        root.addView(cfgLabel);

        configEditor = new EditText(this);
        configEditor.setTypeface(Typeface.MONOSPACE);
        configEditor.setTextSize(11);
        configEditor.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        configEditor.setMinLines(10);
        configEditor.setHorizontallyScrolling(true);
        root.addView(configEditor);

        TextView logLabel = new TextView(this);
        logLabel.setText("Журнал сессии");
        logLabel.setPadding(0, pad / 2, 0, pad / 4);
        root.addView(logLabel);

        logsView = new TextView(this);
        logsView.setTypeface(Typeface.MONOSPACE);
        logsView.setTextSize(10);
        logsView.setTextIsSelectable(true);
        root.addView(logsView);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(root);
        setContentView(scroll);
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

    private void connect() {
        String yaml = configEditor.getText().toString();
        if (yaml.trim().isEmpty()) {
            Toast.makeText(this, "Пустой конфиг", Toast.LENGTH_SHORT).show();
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
        }
    }

    private void refresh() {
        String status = TunnelService.status();
        String logs = TunnelService.logs();
        statusView.setText(status);
        logsView.setText(logs);
        boolean active = TunnelService.isActive();
        connectBtn.setEnabled(!active);
        disconnectBtn.setEnabled(active);
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacks(poll);
        super.onDestroy();
    }
}
