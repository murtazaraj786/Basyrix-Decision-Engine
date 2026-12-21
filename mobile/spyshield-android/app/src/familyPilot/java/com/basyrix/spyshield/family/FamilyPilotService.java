package com.basyrix.spyshield.family;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

/** Debug-only personal GNSS plumbing. No publisher or network transport is installed. */
public final class FamilyPilotService extends Service {
    private static final String CHANNEL = "family_location_pilot";
    private static final int NOTICE_ID = 7421;
    private static final String START = "com.basyrix.spyshield.family.START_LOCAL";
    private static final String STOP = "com.basyrix.spyshield.family.STOP_LOCAL";
    private static final String DEMO_CIRCLE = "demo-family-circle";
    private static final AtomicReference<String> permit = new AtomicReference<>();
    static volatile String state = "Off. This pilot does not transmit positions.";
    static volatile boolean running;

    interface TransportFactory { LeaseTransport create(Handler handler); }
    private final TransportFactory transportFactory;
    public FamilyPilotService() { this(LocalDiscardTransport::new); }
    FamilyPilotService(TransportFactory transportFactory) { this.transportFactory = transportFactory; }

    private final Handler main = new Handler(Looper.getMainLooper());
    private final LocationPilotGate gate = new LocationPilotGate();
    private LocationManager gps;
    private NotificationManager notifications;
    private ConnectivityManager network;
    private LeaseTransport transport;
    private LeaseTransport.Cancel acquiring;
    private LeaseTransport.Cancel publishing;
    private boolean registeredNetwork;
    private boolean launched;
    private boolean ended;

    static boolean go(Context context) {
        if (running) return false;
        String nonce = UUID.randomUUID().toString();
        if (!permit.compareAndSet(null, nonce)) return false;
        try {
            context.startForegroundService(new Intent(context, FamilyPilotService.class)
                    .setAction(START).putExtra("localStart", nonce));
            return true;
        } catch (RuntimeException blocked) {
            permit.compareAndSet(nonce, null);
            state = "Could not start visibly. Nothing was captured.";
            return false;
        }
    }

    static void stopFromScreen(Context context) {
        permit.set(null);
        context.stopService(new Intent(context, FamilyPilotService.class));
    }

    static boolean hasPrecise(Context context) {
        return context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }
    static boolean canNotify(Context context) {
        NotificationManager nm = context.getSystemService(NotificationManager.class);
        if (!nm.areNotificationsEnabled()) return false;
        if (Build.VERSION.SDK_INT >= 33 &&
                context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return false;
        NotificationChannel channel = nm.getNotificationChannel(CHANNEL);
        return channel == null || channel.getImportance() != NotificationManager.IMPORTANCE_NONE;
    }
    private boolean online() {
        Network active = network.getActiveNetwork();
        NetworkCapabilities caps = active == null ? null : network.getNetworkCapabilities(active);
        return caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
    }
    private boolean visibleNotification() {
        if (!canNotify(this)) return false;
        for (android.service.notification.StatusBarNotification n : notifications.getActiveNotifications()) {
            if (n.getId() == NOTICE_ID) return true;
        }
        return false;
    }

    @Override public void onCreate() {
        super.onCreate();
        gps = getSystemService(LocationManager.class);
        notifications = getSystemService(NotificationManager.class);
        network = getSystemService(ConnectivityManager.class);
        transport = transportFactory.create(main);
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && STOP.equals(intent.getAction())) {
            finish("Stopped from the notification. No positions were transmitted.");
            return START_NOT_STICKY;
        }
        if (launched) return START_NOT_STICKY;
        String nonce = intent == null ? null : intent.getStringExtra("localStart");
        String expected = permit.getAndSet(null);
        if (intent == null || !START.equals(intent.getAction()) || nonce == null || !nonce.equals(expected)) {
            finish("Off. An explicit start in the app is required.");
            return START_NOT_STICKY;
        }
        launched = true;
        running = true;
        if (gps == null || notifications == null || network == null || !hasPrecise(this) ||
                !canNotify(this) || !online() || !gps.isProviderEnabled(LocationManager.GPS_PROVIDER)) {
            finish("Not started. Precise location, visible notifications, GPS and a connection are required.");
            return START_NOT_STICKY;
        }
        try {
            publishForeground();
            network.registerDefaultNetworkCallback(networkCallback);
            registeredNetwork = true;
            state = "Preparing a visible local session. Position capture has not started.";
            main.postDelayed(notificationCheck, 200L);
            main.postDelayed(startTimeout, 15_000L);
        } catch (RuntimeException blocked) {
            finish("Could not start a visible pilot session. Nothing was captured.");
        }
        return START_NOT_STICKY;
    }

    private void publishForeground() {
        NotificationChannel channel = new NotificationChannel(CHANNEL, "Family location pilot",
                NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("Visible while the local-only GPS pilot is active");
        channel.setShowBadge(false);
        notifications.createNotificationChannel(channel);
        PendingIntent stop = PendingIntent.getService(this, NOTICE_ID,
                new Intent(this, FamilyPilotService.class).setAction(STOP),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        PendingIntent open = PendingIntent.getActivity(this, NOTICE_ID + 1,
                new Intent(this, FamilyPilotActivity.class),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_menu_mylocation)
                .setContentTitle("Basyrix local GPS pilot")
                .setContentText("Position checks stay on this phone. Tap Stop at any time.")
                .setContentIntent(open)
                .setDeleteIntent(stop)
                .addAction(new Notification.Action.Builder(null, "Stop", stop).build())
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setOnlyAlertOnce(true)
                .setOngoing(true);
        if (Build.VERSION.SDK_INT >= 31)
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        if (Build.VERSION.SDK_INT >= 29)
            startForeground(NOTICE_ID, builder.build(), ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION);
        else startForeground(NOTICE_ID, builder.build());
    }

    private final Runnable startTimeout = () -> {
        if (!gate.active(SystemClock.elapsedRealtime()))
            finish("Stopped. The local session could not be prepared.");
    };
    private int visibilityChecksRemaining = 6;
    private final Runnable notificationCheck = new Runnable() {
        @Override public void run() {
            if (ended) return;
            if (!visibleNotification()) {
                if (--visibilityChecksRemaining > 0) main.postDelayed(this, 150L);
                else finish("Stopped. Android did not show the required notification.");
                return;
            }
            long requestedAt = SystemClock.elapsedRealtime();
            acquiring = transport.start(DEMO_CIRCLE, 300, true, true, grant -> {
                acquiring = null;
                main.removeCallbacks(startTimeout);
                if (ended) { if (grant != null) transport.stop(grant); return; }
                long now = SystemClock.elapsedRealtime();
                if (!gate.open(grant, DEMO_CIRCLE, requestedAt, now, System.currentTimeMillis())) {
                    if (grant != null) transport.stop(grant);
                    finish("Stopped. A valid five-minute lease could not be opened.");
                    return;
                }
                if (!stillAllowed(now)) return;
                try {
                    gps.requestLocationUpdates(LocationManager.GPS_PROVIDER, 5000L, 0f, listener, main.getLooper());
                    state = "Running locally. No positions are transmitted.";
                    main.postDelayed(watch, Math.min(1000L, gate.remaining(now)));
                } catch (RuntimeException blocked) {
                    finish("Stopped. Android did not allow precise location.");
                }
            });
        }
    };

    private boolean stillAllowed(long now) {
        if (ended) return false;
        if (!gate.active(now)) {
            finish("Session ended. Start again only if you choose.");
            return false;
        }
        if (!hasPrecise(this) || !visibleNotification() || !online()
                || !gps.isProviderEnabled(LocationManager.GPS_PROVIDER)) {
            finish("Stopped. GPS, precise permission, notification visibility or connection was lost.");
            return false;
        }
        return true;
    }

    private final Runnable watch = new Runnable() {
        @Override public void run() {
            long now = SystemClock.elapsedRealtime();
            if (stillAllowed(now)) main.postDelayed(this, Math.min(1000L, gate.remaining(now)));
        }
    };
    private final ConnectivityManager.NetworkCallback networkCallback = new ConnectivityManager.NetworkCallback() {
        @Override public void onLost(Network lost) { main.post(() -> { if (!ended && !online()) finish("Stopped. The phone went offline."); }); }
        @Override public void onCapabilitiesChanged(Network active, NetworkCapabilities capabilities) {
            main.post(() -> { if (!ended && !online()) finish("Stopped. The connection is no longer validated."); });
        }
    };
    private final LocationListener listener = new LocationListener() {
        @Override public void onLocationChanged(Location sample) {
            long now = SystemClock.elapsedRealtime();
            if (!stillAllowed(now) || !sample.hasAccuracy()) return;
            LeaseTransport.Fix fix = new LeaseTransport.Fix(sample.getLatitude(), sample.getLongitude(),
                    sample.getAccuracy(), sample.getTime(), sample.getElapsedRealtimeNanos() / 1_000_000L);
            LeaseTransport.Lease lease = gate.reserve(fix, now, System.currentTimeMillis());
            if (lease == null) return;
            publishing = transport.send(lease, fix, outcome -> {
                publishing = null;
                gate.complete(lease);
                if (!ended && outcome != LeaseTransport.SendOutcome.ACCEPTED)
                    finish("Stopped. The session is no longer available.");
            });
        }
        @Override public void onProviderEnabled(String provider) { }
        @Override public void onProviderDisabled(String provider) { finish("Stopped. GPS was switched off."); }
        @Override public void onStatusChanged(String provider, int statusCode, Bundle extras) { }
    };

    private void finish(String status) {
        if (ended) return;
        ended = true;
        running = false;
        state = status;
        permit.set(null);
        if (gps != null) {
            try { gps.removeUpdates(listener); } catch (RuntimeException ignored) { /* Still tear down lease. */ }
        }
        if (registeredNetwork) {
            registeredNetwork = false;
            try { network.unregisterNetworkCallback(networkCallback); } catch (RuntimeException ignored) { }
        }
        if (acquiring != null) { acquiring.cancel(); acquiring = null; }
        if (publishing != null) { publishing.cancel(); publishing = null; }
        main.removeCallbacksAndMessages(null);
        LeaseTransport.Lease lease = gate.stop();
        if (lease != null) transport.stop(lease);
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override public void onDestroy() {
        finish("Stopped. No positions were transmitted.");
        super.onDestroy();
    }
    @Override public IBinder onBind(Intent intent) { return null; }

    /** The opt-in debug build only. The position argument is neither retained nor sent. */
    private static final class LocalDiscardTransport implements LeaseTransport {
        private final Handler main;
        LocalDiscardTransport(Handler main) { this.main = main; }
        private Cancel later(Runnable completion) {
            main.post(completion);
            return () -> main.removeCallbacks(completion);
        }
        @Override public Cancel start(String circle, int seconds, boolean adult, boolean consent, Result<Lease> cb) {
            if (!DEMO_CIRCLE.equals(circle) || !adult || !consent || seconds < 1 || seconds > 300)
                return later(() -> cb.complete(null));
            return later(() -> cb.complete(new Lease(circle, UUID.randomUUID().toString(),
                    System.currentTimeMillis() + seconds * 1000L)));
        }
        @Override public Cancel send(Lease lease, Fix ignored, Result<SendOutcome> cb) {
            return later(() -> cb.complete(SendOutcome.ACCEPTED));
        }
        @Override public void stop(Lease ignored) { /* No server or stored sample. */ }
    }
}
