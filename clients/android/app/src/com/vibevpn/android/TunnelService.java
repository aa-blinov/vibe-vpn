package com.vibevpn.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.content.pm.ServiceInfo;
import android.util.Log;

import com.vibevpn.mobile.Mobile;
import com.vibevpn.mobile.Session;

import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Android VpnService shell around the Go session in clients/android/mobile.
 *
 * The service builds the TUN from client_ip/mtu in the YAML, detaches the fd
 * and hands it to the Go bridge. The app excludes itself from the VPN
 * (addDisallowedApplication) so the Go dialer reaches the server without a
 * routing loop; protected sockets are not needed in this MVP.
 */
public class TunnelService extends VpnService {
    public static final String ACTION_START = "com.vibevpn.android.START";
    public static final String ACTION_STOP = "com.vibevpn.android.STOP";
    public static final String EXTRA_CONFIG_PATH = "config_path";
    public static final String EXTRA_PASSPHRASE = "passphrase";

    private static final String TAG = "VibeVpn";
    private static final String CHANNEL_ID = "vibe-vpn";
    private static final int NOTIFICATION_ID = 1;

    private static volatile Session session;
    private static volatile String lastError = "";
    private static volatile TunnelService instance;

    private volatile boolean watching;
    private Thread watchThread;

    /** Stops the service from the same process UI and tears the session down
     * immediately; system onDestroy follows. */
    public static void stopFromUi() {
        TunnelService s = instance;
        if (s != null) {
            s.stopSession();
            s.stopSelf();
        }
    }

    public static String status() {
        Session s = session;
        if (s == null) {
            String msg = lastError == null ? "" : lastError.replace("\\", "\\\\").replace("\"", "\\\"");
            return "{\"running\":false,\"connected\":false,\"error\":\"" + msg + "\"}";
        }
        try {
            return s.status();
        } catch (Throwable t) {
            return "{\"running\":false,\"connected\":false,\"error\":\"" + t.getMessage() + "\"}";
        }
    }

    public static String logs() {
        Session s = session;
        if (s == null) {
            return lastError == null ? "" : lastError;
        }
        try {
            return s.logs();
        } catch (Throwable t) {
            return String.valueOf(t);
        }
    }

    public static boolean isActive() {
        return session != null;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) {
            NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "vibe-vpn", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("Состояние VPN-туннеля");
            nm.createNotificationChannel(ch);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        Log.i(TAG, "onStartCommand action=" + action);
        if (ACTION_STOP.equals(action)) {
            stopSelf();
            return START_NOT_STICKY;
        }
        if (!ACTION_START.equals(action)) {
            stopSelf();
            return START_NOT_STICKY;
        }
        startForegroundCompat("Подключение…");
        try {
            startVpn(intent);
        } catch (Throwable t) {
            Log.e(TAG, "start failed: " + t, t);
            lastError = String.valueOf(t);
            stopSession();
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private void startVpn(Intent intent) throws Exception {
        stopSession();
        String path = intent.getStringExtra(EXTRA_CONFIG_PATH);
        if (path == null || path.isEmpty()) {
            path = new File(getFilesDir(), "client.yaml").getAbsolutePath();
        }
        String yaml = new String(Files.readAllBytes(new File(path).toPath()), StandardCharsets.UTF_8);
        String passphrase = intent.getStringExtra(EXTRA_PASSPHRASE);
        if (passphrase == null) {
            passphrase = "";
        }

        String summaryJson = Mobile.describeConfig(yaml);
        JSONObject summary = new JSONObject(summaryJson);
        String clientIp = summary.getString("client_ip");
        int mtu = summary.getInt("mtu");
        Log.i(TAG, "config ok: client_ip=" + clientIp + " mtu=" + mtu + " transports=" + summary.optJSONArray("transports"));

        Builder builder = new Builder();
        builder.setSession("vibe-vpn");
        builder.setMtu(mtu);
        builder.addAddress(clientIp, 32);
        builder.addRoute("0.0.0.0", 0);
        builder.addDnsServer("1.1.1.1");
        builder.addDnsServer("8.8.8.8");
        builder.setBlocking(true);
        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (Exception e) {
            Log.w(TAG, "could not exclude self from VPN: " + e);
        }
        ParcelFileDescriptor pfd = builder.establish();
        if (pfd == null) {
            throw new IOException("VpnService.Builder.establish() returned null (VPN permission revoked?)");
        }
        Session s;
        try {
            s = Mobile.start(yaml, passphrase, pfd.getFd(), "tun0");
        } catch (Exception e) {
            pfd.close();
            throw e;
        }
        pfd.detachFd();
        session = s;
        lastError = "";
        Log.i(TAG, "service started");
        startWatch(s);
    }

    private void startWatch(final Session s) {
        watching = true;
        watchThread = new Thread(new Runnable() {
            @Override
            public void run() {
                while (watching && session == s) {
                    try {
                        String st = s.status();
                        Log.i(TAG, "status " + st);
                        updateNotification(st);
                        JSONObject obj = new JSONObject(st);
                        if (!obj.optBoolean("running", false)) {
                            lastError = obj.optString("run_error", "session stopped");
                            Log.w(TAG, "session ended: " + lastError);
                            stopSelf();
                            return;
                        }
                    } catch (Throwable t) {
                        Log.w(TAG, "status poll failed: " + t);
                    }
                    try {
                        Thread.sleep(1500);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }, "vibe-status");
        watchThread.setDaemon(true);
        watchThread.start();
    }

    private void updateNotification(String statusJson) {
        try {
            JSONObject o = new JSONObject(statusJson);
            boolean connected = o.optBoolean("connected", false);
            String text;
            if (connected) {
                text = o.optString("ip", "?") + " · ↑" + human(o.optLong("tx_bytes")) + " ↓" + human(o.optLong("rx_bytes"));
            } else {
                text = "Подключение…";
            }
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) {
                nm.notify(NOTIFICATION_ID, buildNotification(text));
            }
        } catch (Throwable ignored) {
        }
    }

    private static String human(long bytes) {
        if (bytes < 1024) return bytes + " Б";
        if (bytes < 1024 * 1024) return String.format("%.1f КБ", bytes / 1024.0);
        return String.format("%.1f МБ", bytes / (1024.0 * 1024.0));
    }

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder b = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("vibe-vpn")
                .setContentText(text)
                .setSmallIcon(R.drawable.ic_notification)
                .setOngoing(true)
                .setContentIntent(pi);
        return b.build();
    }

    private void startForegroundCompat(String text) {
        Notification n = buildNotification(text);
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, n);
        }
    }

    private void stopSession() {
        Log.i(TAG, "stopSession");
        watching = false;
        Session s = session;
        session = null;
        if (s != null) {
            try {
                s.stop();
            } catch (Throwable t) {
                Log.w(TAG, "stop: " + t);
            }
        }
        if (watchThread != null) {
            watchThread.interrupt();
            watchThread = null;
        }
    }

    @Override
    public void onRevoke() {
        super.onRevoke();
        stopSelf();
    }

    @Override
    public void onDestroy() {
        Log.i(TAG, "service onDestroy");
        stopSession();
        stopForeground(STOP_FOREGROUND_REMOVE);
        if (instance == this) {
            instance = null;
        }
        super.onDestroy();
    }
}
