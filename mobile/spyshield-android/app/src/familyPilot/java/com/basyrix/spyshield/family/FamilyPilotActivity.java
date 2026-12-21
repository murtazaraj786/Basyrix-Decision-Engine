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
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.Spinner;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.basyrix.spyshield.Api;
import java.util.ArrayList;
import java.util.List;

/** Native adult test pilot. Never starts from intent extras, permission callbacks, or restore. */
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
    private final boolean staging=FamilyPilotService.staging();
    private Spinner circles;
    private Button loadCircles;
    private Button revoke;
    private LeaseTransport.Cancel readRequest;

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
        if (staging) {
            addText(panel, "Staging test only. Use a disposable adult sign-in and a synthetic circle. This mode never reads the phone’s GPS.", 16);
            addText(panel, "If you choose Start, authorized members of the circle below can see only a fixed example position for up to five minutes. "
                    + "Stop from this screen or the notification. If a remote stop cannot be confirmed, the server lease expires independently.", 15);
            loadCircles=button(panel,"Load circles from disposable staging",this::readCircles);
            circles = new Spinner(this);
            circles.setContentDescription("Staging circle and audience");
            circles.setMinimumHeight(dp(48));
            panel.addView(circles);
            setCircles(new ArrayList<>());
            circles.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
                @Override public void onItemSelected(android.widget.AdapterView<?> parent, View selected, int position, long id) {
                    if (consent!=null) { consent.setChecked(false); refresh(); }
                }
                @Override public void onNothingSelected(android.widget.AdapterView<?> parent) {
                    if (consent!=null) { consent.setChecked(false); refresh(); }
                }
            });
            revoke=button(panel,"Revoke this staging sign-in",this::revokeStaging);
        } else {
            addText(panel, "Local test only. Audience: nobody. This build is not connected to a real circle or server.", 16);
            addText(panel, "If you choose Start, Android checks this phone’s precise GPS position for up to five minutes. "
                    + "Each fix is discarded on this phone. The ongoing notification includes Stop. Turning off "
                    + "location, hiding the notification, losing the connection or reaching the time limit stops capture.", 15);
        }
        adult = check(panel, "I’m an adult, using this phone for my own test.");
        consent = check(panel, staging ? "I agree to send the fixed sample point to the selected test circle."
                : "I agree to check this phone’s location for this local session.");
        review = button(panel, "Review Android permissions", this::requestPilotPermissions);
        start = button(panel, staging ? "Start five-minute synthetic test" : "Start five-minute local session", this::startPilot);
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

    private void setCircles(List<StagingPilotTransport.Circle> found) {
        ArrayList<StagingPilotTransport.Circle> choices=new ArrayList<>();
        choices.add(new StagingPilotTransport.Circle(null,"Choose a disposable staging circle"));
        choices.addAll(found);
        ArrayAdapter<StagingPilotTransport.Circle> picker=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,choices);
        picker.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        circles.setAdapter(picker);
    }

    private String circleSelection() {
        if (!staging || circles==null) return null;
        Object value=circles.getSelectedItem();
        return value instanceof StagingPilotTransport.Circle ? ((StagingPilotTransport.Circle)value).id : null;
    }

    private void readCircles() {
        if (!staging || readRequest!=null || FamilyPilotService.running) return;
        if (FamilyPilotService.session(this)==null) {
            localStatus="Sign in to a disposable staging account in Shield first."; refresh(); return;
        }
        setCircles(new ArrayList<>());
        consent.setChecked(false);
        localStatus="Checking the isolated staging account…";
        readRequest=new StagingPilotTransport(main,()->FamilyPilotService.session(this)).readCircles(found -> {
            readRequest=null;
            if (isFinishing() || isDestroyed()) return;
            if (found!=null) setCircles(found);
            localStatus=found==null ? "No disposable staging circles could be loaded. No test started." :
                    (found.isEmpty() ? "This account has no disposable staging circle." : "Select a staging circle and review consent.");
            refresh();
        });
        refresh();
    }

    private void revokeStaging() {
        String token=FamilyPilotService.session(this);
        if (!staging || token==null) return;
        FamilyPilotService.stopFromScreen(this);
        if (readRequest!=null) { readRequest.cancel(); readRequest=null; }
        new Api(this,StagingPilotTransport.ORIGIN).signOut();
        consent.setChecked(false);
        adult.setChecked(false);
        setCircles(new ArrayList<>());
        localStatus="Local sign-in cleared. Waiting for staging revocation.";
        refresh();
        new StagingPilotTransport(main,()->token).revokeSession(ok -> {
            if (isFinishing() || isDestroyed()) return;
            localStatus=ok ? "Staging sign-in revoked. Start requires a new sign-in." :
                    "Local sign-in cleared. Server revocation could not be confirmed.";
            refresh();
        });
    }

    @Override protected void onDestroy() {
        if (readRequest!=null) { readRequest.cancel(); readRequest=null; }
        super.onDestroy();
    }

    private void requestPilotPermissions() {
        if (!adult.isChecked() || !consent.isChecked() || FamilyPilotService.running) return;
        ArrayList<String> requested = new ArrayList<>();
        if (!staging && !FamilyPilotService.hasPrecise(this)) {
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
        localStatus = (staging || FamilyPilotService.hasPrecise(this)) && FamilyPilotService.canNotify(this)
                ? "Permissions are ready. Nothing has started. Tap Start if you choose."
                : (staging ? "Visible notifications are required. The staging test is off."
                    : "Precise location and visible notifications are both required. The pilot is off.");
        refresh();
    }
    private void startPilot() {
        if (!adult.isChecked() || !consent.isChecked() || FamilyPilotService.running
                || (!staging && !FamilyPilotService.hasPrecise(this)) || !FamilyPilotService.canNotify(this)
                || !hasWindowFocus()) return;
        if (FamilyPilotService.go(this,circleSelection())) {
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
        boolean ready = staging ? FamilyPilotService.session(this)!=null && circleSelection()!=null
                : FamilyPilotService.hasPrecise(this);
        start.setEnabled(agreed && !live && ready && FamilyPilotService.canNotify(this));
        if (staging) {
            boolean signedIn=FamilyPilotService.session(this)!=null;
            loadCircles.setEnabled(signedIn && !live && readRequest==null);
            revoke.setEnabled(signedIn);
            circles.setEnabled(!live && readRequest==null);
        }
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
