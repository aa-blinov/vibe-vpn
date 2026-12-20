package com.vibevpn.android;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.Camera;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.view.Gravity;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Camera QR scanner for importing a client YAML into the app. Uses the
 * platform Camera API + ZXing Core (no Play Services / ML Kit / AndroidX).
 * The preview SurfaceView is sized to the camera preview aspect ratio (not
 * stretched to the screen), and system bar insets are honoured on Android
 * 15/16.
 */
public class ScanActivity extends Activity implements SurfaceHolder.Callback, Camera.PreviewCallback {
    public static final String EXTRA_YAML = "yaml";

    private static final String TAG = "VibeVpn";
    private static final int REQ_CAMERA = 2001;
    private static final int NIGHT = 0xFF070A0E;
    private static final int PANEL = 0xFF0C1116;
    private static final int RAISED = 0xFF141B22;
    private static final int LINE = 0xFF232D36;
    private static final int PAPER = 0xFFF2ECDD;
    private static final int MUTED = 0xFFA39D8D;
    private static final int SAGE = 0xFFA9BB95;
    private static final int SAGE_HI = 0xFFDCEBC8;
    private static final int INK = 0xFF0A1014;

    private FrameLayout root;
    private SurfaceView surfaceView;
    private LinearLayout topBar;
    private LinearLayout permissionPanel;
    private TextView permissionMessage;
    private TextView hintView;
    private Camera camera;
    private boolean permissionGranted;
    private boolean surfaceReady;
    private boolean finished;
    private boolean decoding;
    private int previewWidth;
    private int previewHeight;
    private long lastDecodeMs;
    private final MultiFormatReader reader = new MultiFormatReader();
    private final Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);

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
        hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);

        root = new FrameLayout(this);
        root.setBackgroundColor(NIGHT);
        surfaceView = new SurfaceView(this);
        FrameLayout.LayoutParams svLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT);
        svLp.gravity = Gravity.CENTER;
        root.addView(surfaceView, svLp);

        topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.VERTICAL);
        topBar.setPadding(dp(18), dp(20), dp(18), dp(18));
        GradientDrawable topBg = new GradientDrawable();
        topBg.setColor(0xCC070A0E);
        topBar.setBackground(topBg);

        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = textView("Сканировать QR", 20, PAPER, "serif", Typeface.BOLD);
        titleRow.addView(title, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView close = button("Закрыть", RAISED, LINE, SAGE_HI);
        close.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        titleRow.addView(close);
        topBar.addView(titleRow);

        hintView = textView("Наведите камеру на QR-код конфига", 12.5f, SAGE, "sans-serif", Typeface.NORMAL);
        hintView.setPadding(0, dp(8), 0, 0);
        topBar.addView(hintView);
        FrameLayout.LayoutParams topLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT);
        topLp.gravity = Gravity.TOP;
        root.addView(topBar, topLp);

        buildPermissionPanel();
        if (Build.VERSION.SDK_INT >= 30) {
            root.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
                @Override
                public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                    android.graphics.Insets bars = insets.getInsets(
                            WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                    topBar.setPadding(dp(18), bars.top + dp(20), dp(18), dp(18));
                    return insets;
                }
            });
        }

        setContentView(root);
        surfaceView.getHolder().addCallback(this);

        permissionGranted = checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
        if (!permissionGranted) {
            showPermissionPanel("Нужно разрешение камеры, чтобы сканировать QR");
            requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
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

    private TextView textView(String value, float sp, int color, String family, int style) {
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
        TextView b = textView(label, 13, textColor, "sans-serif-medium", Typeface.NORMAL);
        b.setGravity(Gravity.CENTER);
        b.setBackground(rounded(fill, 11, stroke));
        b.setPadding(dp(14), dp(10), dp(14), dp(10));
        b.setClickable(true);
        b.setFocusable(true);
        return b;
    }

    private void buildPermissionPanel() {
        permissionPanel = new LinearLayout(this);
        permissionPanel.setOrientation(LinearLayout.VERTICAL);
        permissionPanel.setBackground(rounded(PANEL, 18, LINE));
        permissionPanel.setPadding(dp(18), dp(18), dp(18), dp(18));
        permissionPanel.setVisibility(View.GONE);
        permissionMessage = textView("Нужно разрешение камеры", 14, PAPER, "sans-serif", Typeface.NORMAL);
        permissionMessage.setGravity(Gravity.CENTER);
        permissionPanel.addView(permissionMessage);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(14), 0, 0);
        TextView allow = button("Разрешить", SAGE, 0, INK);
        allow.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
            }
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        row.addView(allow, lp);
        TextView settings = button("Настройки", RAISED, LINE, PAPER);
        settings.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent i = new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        android.net.Uri.fromParts("package", getPackageName(), null));
                startActivity(i);
            }
        });
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp2.leftMargin = dp(10);
        row.addView(settings, lp2);
        permissionPanel.addView(row);
        FrameLayout.LayoutParams plp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT);
        plp.gravity = Gravity.CENTER;
        plp.leftMargin = dp(18);
        plp.rightMargin = dp(18);
        root.addView(permissionPanel, plp);
    }

    private void showPermissionPanel(String message) {
        permissionMessage.setText(message);
        permissionPanel.setVisibility(View.VISIBLE);
    }

    private void hidePermissionPanel() {
        permissionPanel.setVisibility(View.GONE);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_CAMERA) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                permissionGranted = true;
                hidePermissionPanel();
                if (surfaceReady) {
                    startCamera();
                }
            } else {
                permissionGranted = false;
                if (!shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)) {
                    showPermissionPanel("Разрешение камеры отключено в настройках приложения");
                } else {
                    showPermissionPanel("Без камеры QR не отсканировать");
                }
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!permissionGranted && checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            permissionGranted = true;
            hidePermissionPanel();
        }
        if (permissionGranted && surfaceReady && camera == null) {
            startCamera();
        }
    }

    @Override
    protected void onPause() {
        releaseCamera();
        super.onPause();
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        surfaceReady = true;
        if (permissionGranted) {
            startCamera();
        }
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        surfaceReady = false;
        releaseCamera();
    }

    private Camera.Size choosePreviewSize(List<Camera.Size> sizes) {
        Camera.Size best = null;
        double bestScore = Double.MAX_VALUE;
        if (sizes == null) {
            return null;
        }
        for (Camera.Size s : sizes) {
            if (s.width <= 0 || s.height <= 0) {
                continue;
            }
            double aspect = (double) s.width / (double) s.height;
            double aspectDiff = Math.abs(aspect - 16.0 / 9.0);
            double penalty = 0;
            if (s.width > 1280 || s.height > 720) {
                penalty += 0.35;
            }
            if (s.width > 1920 || s.height > 1080) {
                penalty += 1.0;
            }
            double score = aspectDiff * 2.0 + penalty;
            if (score < bestScore) {
                bestScore = score;
                best = s;
            }
        }
        return best;
    }

    private void layoutPreview() {
        if (previewWidth <= 0 || previewHeight <= 0) {
            return;
        }
        int sw = getResources().getDisplayMetrics().widthPixels;
        int sh = getResources().getDisplayMetrics().heightPixels;
        // Camera is rotated 90 degrees in portrait, so the displayed aspect is
        // previewHeight : previewWidth. Fit it inside the screen without
        // stretching (letterbox with the night background).
        int w = sw;
        int h = (int) Math.round((double) sw * previewWidth / previewHeight);
        if (h > sh) {
            h = sh;
            w = (int) Math.round((double) sh * previewHeight / previewWidth);
        }
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(Math.max(1, w), Math.max(1, h));
        lp.gravity = Gravity.CENTER;
        surfaceView.setLayoutParams(lp);
        surfaceView.requestLayout();
    }

    private void startCamera() {
        if (camera != null || finished) {
            return;
        }
        try {
            camera = Camera.open();
            if (camera == null) {
                throw new IllegalStateException("камера не найдена");
            }
            Camera.Parameters p = camera.getParameters();
            Camera.Size best = choosePreviewSize(p.getSupportedPreviewSizes());
            if (best != null) {
                previewWidth = best.width;
                previewHeight = best.height;
                p.setPreviewSize(previewWidth, previewHeight);
            }
            List<String> focusModes = p.getSupportedFocusModes();
            if (focusModes != null && focusModes.contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE)) {
                p.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
            }
            camera.setParameters(p);
            camera.setDisplayOrientation(90);
            layoutPreview();
            camera.setPreviewDisplay(surfaceView.getHolder());
            camera.setPreviewCallback(this);
            camera.startPreview();
            hintView.setText("Наведите камеру на QR-код конфига");
        } catch (Throwable t) {
            Log.w(TAG, "camera open failed: " + t);
            hintView.setText("Камера недоступна: " + t.getMessage());
            releaseCamera();
        }
    }

    private void releaseCamera() {
        if (camera != null) {
            try {
                camera.setPreviewCallback(null);
                camera.stopPreview();
            } catch (Throwable ignored) {
            }
            try {
                camera.release();
            } catch (Throwable ignored) {
            }
            camera = null;
        }
    }

    @Override
    public void onPreviewFrame(byte[] data, Camera cam) {
        if (decoding || finished || data == null || previewWidth <= 0 || previewHeight <= 0) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now - lastDecodeMs < 200) {
            return;
        }
        lastDecodeMs = now;
        decoding = true;
        try {
            PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                    data, previewWidth, previewHeight, 0, 0, previewWidth, previewHeight, false);
            BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
            reader.setHints(hints);
            Result result = reader.decodeWithState(bitmap);
            if (result != null && result.getText() != null && !result.getText().trim().isEmpty()) {
                final String candidate = result.getText().trim();
                if (!candidate.contains("client:")
                        || (!candidate.contains("private_key:") && !candidate.contains("private_key_encrypted:"))) {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            hintView.setText("Это не конфиг vibe-vpn — ищем другой QR (текст должен начинаться с client:)");
                        }
                    });
                    return;
                }
                finished = true;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        Intent out = new Intent();
                        out.putExtra(EXTRA_YAML, candidate);
                        setResult(RESULT_OK, out);
                        finish();
                    }
                });
            }
        } catch (Throwable ignored) {
            // NotFoundException is the normal "no QR in this frame" case.
        } finally {
            decoding = false;
        }
    }

    @Override
    protected void onDestroy() {
        releaseCamera();
        super.onDestroy();
    }
}
