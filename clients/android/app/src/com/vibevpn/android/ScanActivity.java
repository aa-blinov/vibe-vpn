package com.vibevpn.android;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.Camera;
import android.os.Bundle;
import android.util.Log;
import android.view.Gravity;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.Window;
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
 */
public class ScanActivity extends Activity implements SurfaceHolder.Callback, Camera.PreviewCallback {
    public static final String EXTRA_YAML = "yaml";

    private static final String TAG = "VibeVpn";
    private static final int REQ_CAMERA = 2001;
    private static final int NIGHT = 0xFF070A0E;
    private static final int PAPER = 0xFFF2ECDD;
    private static final int MUTED = 0xFFA39D8D;
    private static final int SAGE_HI = 0xFFDCEBC8;
    private static final int SAGE = 0xFFA9BB95;

    private SurfaceView surfaceView;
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
        w.setStatusBarColor(NIGHT);
        w.setNavigationBarColor(NIGHT);
        hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(NIGHT);
        surfaceView = new SurfaceView(this);
        root.addView(surfaceView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.VERTICAL);
        top.setPadding(dp(18), dp(20), dp(18), dp(18));
        GradientDrawable topBg = new GradientDrawable();
        topBg.setColor(0xCC070A0E);
        top.setBackground(topBg);

        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        title.setText("Сканировать QR");
        title.setTextSize(20);
        title.setTextColor(PAPER);
        title.setTypeface(Typeface.create("serif", Typeface.BOLD));
        titleRow.addView(title, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView close = new TextView(this);
        close.setText("Закрыть");
        close.setTextSize(13);
        close.setTextColor(SAGE_HI);
        close.setPadding(dp(10), dp(8), dp(10), dp(8));
        GradientDrawable closeBg = new GradientDrawable();
        closeBg.setColor(0xFF141B22);
        closeBg.setCornerRadius(dp(10));
        closeBg.setStroke(dp(1), 0xFF232D36);
        close.setBackground(closeBg);
        close.setClickable(true);
        close.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        titleRow.addView(close);
        top.addView(titleRow);

        hintView = new TextView(this);
        hintView.setText("Наведите камеру на QR-код конфига");
        hintView.setTextSize(12.5f);
        hintView.setTextColor(SAGE);
        hintView.setPadding(0, dp(8), 0, 0);
        top.addView(hintView);
        FrameLayout.LayoutParams topLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT);
        root.addView(top, topLp);

        setContentView(root);
        surfaceView.getHolder().addCallback(this);

        permissionGranted = checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
        if (!permissionGranted) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
        }
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_CAMERA) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                permissionGranted = true;
                if (surfaceReady) {
                    startCamera();
                }
            } else {
                Toast.makeText(this, "Без камеры QR не отсканировать", Toast.LENGTH_LONG).show();
                finish();
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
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
            Camera.Size best = null;
            int bestScore = Integer.MAX_VALUE;
            List<Camera.Size> sizes = p.getSupportedPreviewSizes();
            if (sizes != null) {
                for (Camera.Size s : sizes) {
                    int score = Math.abs(s.width - 640) + Math.abs(s.height - 480);
                    if (score < bestScore) {
                        bestScore = score;
                        best = s;
                    }
                }
            }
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
        if (now - lastDecodeMs < 120) {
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
                finished = true;
                final String yaml = result.getText();
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        Intent out = new Intent();
                        out.putExtra(EXTRA_YAML, yaml);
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
