package com.basyrix.spyshield.family;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.ArrayList;

/** Native, local-only pilot. Never starts from intent extras, permissions callbacks, or restore. */
public final class FamilyPilotActivity extends Activity {
    private static final int PILOT_PERMISSIONS = 417;
    private final Handler main = new Handler(Looper.getMainLooper());
    private CheckBox adult;
    private CheckBox consent;
    private TextView status;
    private Button review;
    private Button start;
    private Button stop;
    private String localStatus = "";

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(20), dp(20), dp(20), dp(24));
        panel.setBackgroundColor(Color.rgb(10,12,16));
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(panel);
        setContentView(scroll);
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
            scroll.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets edge = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                view.setPadding(edge.left, edge.top, edge.right, edge.bottom);
                return WindowInsets.CONSUMED;
            });
            scroll.requestApplyInsets();
        }

        addText(panel, "Adult location pilot", 26);
        addText(panel, "Local test only. Audience: nobody. This build is not connected to a real circle or server.", 16);
        addText(panel, "If you choose Start, Android checks this phone’s precise GPS position for up to five minutes. "
                + "Each fix is discarded on this phone. The ongoing notification includes Stop. Turning off "
                + "location, hiding the notification, losing the connection or reaching the time limit stops capture.", 15);
        adult = check(panel, "I’m an adult, using this phone for my own test.");
        consent = check(panel, "I agree to check this phone’s location for this local session.");
        review = button(panel, "Review Android permissions", this::requestPilotPermissions);
        start = button(panel, "Start five-minute local session", this::startPilot);
        stop = button(panel, "Stop location checks", () -> {
            FamilyPilotService.stopFromScreen(this);
            adult.setChecked(false);
            consent.setChecked(false);
            localStatus = "";
            refresh();
        });
        status = addText(panel, "", 15);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        button(panel, "Back to Shield", this::finish);
        adult.setOnCheckedChangeListener((unused, checked) -> refresh());
        consent.setOnCheckedChangeListener((unused, checked) -> refresh());
        refresh();
    }

    @Override protected void onResume() {
        super.onResume();
        main.removeCallbacks(update);
        main.post(update);
    }
    @Override protected void onPause() {
        main.removeCallbacks(update);
        super.onPause();
    }
    private final Runnable update = new Runnable() {
        @Override public void run() {
            refresh();
            main.postDelayed(this, 750L);
        }
    };

    private void requestPilotPermissions() {
        if (!adult.isChecked() || !consent.isChecked() || FamilyPilotService.running) return;
        ArrayList<String> requested = new ArrayList<>();
        if (!FamilyPilotService.hasPrecise(this)) {
            requested.add(Manifest.permission.ACCESS_COARSE_LOCATION);
            requested.add(Manifest.permission.ACCESS_FINE_LOCATION);
        }
        if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requested.add(Manifest.permission.POST_NOTIFICATIONS);
        }
        if (requested.isEmpty()) {
            localStatus = FamilyPilotService.canNotify(this)
                    ? "Permissions are ready. Start only if you want to run the local check."
                    : "Android notifications are blocked. No location can be collected.";
            refresh();
            return;
        }
        requestPermissions(requested.toArray(new String[0]), PILOT_PERMISSIONS);
    }
    @Override public void onRequestPermissionsResult(int requestCode, String[] restrictions, int[] results) {
        super.onRequestPermissionsResult(requestCode, restrictions, results);
        if (requestCode != PILOT_PERMISSIONS) return;
        localStatus = FamilyPilotService.hasPrecise(this) && FamilyPilotService.canNotify(this)
                ? "Permissions are ready. Nothing has started. Tap Start if you choose."
                : "Precise location and visible notifications are both required. The pilot is off.";
        refresh();
    }
    private void startPilot() {
        if (!adult.isChecked() || !consent.isChecked() || FamilyPilotService.running
                || !FamilyPilotService.hasPrecise(this) || !FamilyPilotService.canNotify(this)
                || !hasWindowFocus()) return;
        if (FamilyPilotService.go(this)) {
            adult.setChecked(false);
            consent.setChecked(false);
            localStatus = "";
        } else {
            localStatus = FamilyPilotService.state;
        }
        refresh();
    }
    private void refresh() {
        boolean live = FamilyPilotService.running;
        boolean agreed = adult.isChecked() && consent.isChecked();
        adult.setEnabled(!live);
        consent.setEnabled(!live);
        review.setEnabled(agreed && !live);
        start.setEnabled(agreed && !live && FamilyPilotService.hasPrecise(this) && FamilyPilotService.canNotify(this));
        stop.setEnabled(live);
        String stateText = live || localStatus.isEmpty() ? FamilyPilotService.state : localStatus;
        if (!stateText.contentEquals(status.getText())) status.setText(stateText);
    }

    private CheckBox check(LinearLayout parent, String label) {
        CheckBox box = new CheckBox(this);
        box.setText(label);
        box.setMinHeight(dp(48));
        parent.addView(box);
        return box;
    }
    private Button button(LinearLayout parent, String label, Runnable onClick) {
        Button button = new Button(this);
        button.setText(label);
        button.setMinHeight(dp(48));
        button.setAllCaps(false);
        button.setOnClickListener(view -> onClick.run());
        parent.addView(button, new LinearLayout.LayoutParams(-1, -2));
        return button;
    }
    private TextView addText(LinearLayout parent, String copy, int size) {
        TextView text = new TextView(this);
        text.setText(copy);
        text.setTextSize(size);
        text.setTextColor(Color.rgb(226,232,240));
        text.setPadding(0, 0, 0, dp(12));
        parent.addView(text, new LinearLayout.LayoutParams(-1, -2));
        return text;
    }
    private int dp(int amount) { return Math.round(getResources().getDisplayMetrics().density * amount); }
}
