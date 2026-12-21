package com.basyrix.spyshield.family;

import android.os.Handler;

import org.json.JSONArray;
import org.json.JSONObject;
import javax.net.ssl.HttpsURLConnection;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/** Explicit, unprovisioned staging origin. This class is absent from ordinary APKs. */
final class StagingPilotTransport implements LeaseTransport {
    static final String ORIGIN = "https://shield-family-pilot-staging.basyrix.com";
    static final double SYNTHETIC_LAT = 51.4779, SYNTHETIC_LON = 0.0015, SYNTHETIC_ACCURACY = 25;
    private static final Pattern ID = Pattern.compile("[a-zA-Z0-9_-]{1,100}");
    private static final Pattern SESSION = Pattern.compile("[a-zA-Z0-9._~=-]{1,4096}");
    private static final int MAX_BODY = 64*1024;
    private static final ExecutorService CLIENT = Executors.newFixedThreadPool(3, r -> {
        Thread t = new Thread(r,"family-staging");
        t.setDaemon(true);
        return t;
    });
    private final Handler main;
    private final Supplier<String> currentSession;

    StagingPilotTransport(Handler main, Supplier<String> currentSession) {
        this.main = main;
        this.currentSession = currentSession;
    }

    static boolean validId(String value) { return value != null && ID.matcher(value).matches(); }
    static boolean validSession(String value) { return value != null && SESSION.matcher(value).matches(); }
    private static String path(String circle) { return "/spyshield/family/pilot/circles/" + circle + "/leases"; }

    static final class Circle {
        final String id, name;
        Circle(String id, String name) { this.id=id; this.name=name; }
        @Override public String toString() { return name; }
    }
    private interface Work<T> { T doWork(Call call) throws Exception; }

    private <T> Cancel launch(Work<T> work, Result<T> result, T fallback) {
        Call call=new Call();
        call.future=CLIENT.submit(() -> {
            T value=fallback;
            try { if (!call.cancelled) value=work.doWork(call); } catch (Exception ignored) { /* No secret/error body in UI or logs. */ }
            T outcome=value;
            if (!call.cancelled) main.post(() -> { if (!call.cancelled) result.complete(outcome); });
        });
        return call;
    }

    private static final class Call implements Cancel {
        volatile boolean cancelled;
        volatile Future<?> future;
        private HttpsURLConnection active;
        synchronized boolean attach(HttpsURLConnection c) {
            if (cancelled) return false;
            active=c;
            return true;
        }
        synchronized void detach(HttpsURLConnection c) {
            if (active == c) active=null;
        }
        @Override public void cancel() {
            HttpsURLConnection connection;
            synchronized (this) { cancelled=true; connection=active; active=null; }
            Future<?> task=future;
            if (task!=null) task.cancel(true);
            if (connection!=null) connection.disconnect();
        }
    }

    private JSONObject request(Call call, String method, String path, JSONObject body) throws Exception {
        String session=currentSession.get();
        if (call.cancelled || !validSession(session)) return null;
        HttpsURLConnection conn=(HttpsURLConnection)new URL(ORIGIN+path).openConnection();
        if (!call.attach(conn)) { conn.disconnect(); return null; }
        try {
            conn.setRequestMethod(method);
            conn.setConnectTimeout(4000);
            conn.setReadTimeout(4000);
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            conn.setRequestProperty("Origin",ORIGIN);
            conn.setRequestProperty("Cookie","session="+session);
            conn.setRequestProperty("Accept","application/json");
            if (body!=null) {
                if (call.cancelled) return null;
                byte[] payload=body.toString().getBytes(StandardCharsets.UTF_8);
                conn.setDoOutput(true);
                conn.setFixedLengthStreamingMode(payload.length);
                conn.setRequestProperty("Content-Type","application/json");
                try (java.io.OutputStream out=conn.getOutputStream()) { if (!call.cancelled) out.write(payload); }
            }
            if (call.cancelled) return null;
            int status=conn.getResponseCode();
            if (status < 200 || status >= 300) return null;
            try (InputStream in=conn.getInputStream(); ByteArrayOutputStream out=new ByteArrayOutputStream()) {
                byte[] buffer=new byte[2048];
                int n;
                while (!call.cancelled && (n=in.read(buffer))!=-1) {
                    if (out.size()+n>MAX_BODY) return null;
                    out.write(buffer,0,n);
                }
                return call.cancelled ? null : new JSONObject(out.toString(StandardCharsets.UTF_8.name()));
            }
        } finally {
            call.detach(conn);
            conn.disconnect();
        }
    }

    Cancel readCircles(Result<List<Circle>> result) {
        return launch(call -> {
            JSONObject reply=request(call,"GET","/spyshield/family/circles",null);
            if (reply==null) return null;
            JSONArray items=reply.optJSONArray("circles");
            if (items==null) return null;
            ArrayList<Circle> circles=new ArrayList<>();
            for (int i=0;i<Math.min(items.length(),25);i++) {
                JSONObject item=items.optJSONObject(i);
                if (item==null) continue;
                String id=item.optString("id");
                String label=item.optString("name").trim();
                if (validId(id) && !label.isEmpty() && label.length()<=160) circles.add(new Circle(id,label));
            }
            return circles;
        },result,null);
    }

    @Override public Cancel start(String circle, int durationSeconds, boolean adult, boolean consent, Result<Lease> result) {
        return launch(call -> {
            if (!validId(circle)||!adult||!consent||durationSeconds<1||durationSeconds>300) return null;
            JSONObject body=new JSONObject().put("adultSelfAttested",true).put("consent",true)
                    .put("durationSeconds",durationSeconds);
            JSONObject reply=request(call,"POST",path(circle),body);
            if (reply==null || !validId(reply.optString("leaseId"))) return null;
            return new Lease(circle,reply.getString("leaseId"),reply.optLong("expiresAtMs",-1L));
        },result,null);
    }

    @Override public Cancel send(Lease lease, Fix fix, Result<SendOutcome> result) {
        // Defense in depth: reject even an accidental GNSS argument, and serialize only fixed fixtures.
        if (fix==null || fix.lat!=SYNTHETIC_LAT || fix.lon!=SYNTHETIC_LON || fix.accuracyMeters!=SYNTHETIC_ACCURACY ||
                lease==null || !validId(lease.circle) || !validId(lease.id))
            return launch(call -> SendOutcome.REJECTED,result,SendOutcome.REJECTED);
        long captured=fix.capturedAtMs;
        return launch(call -> {
            if (System.currentTimeMillis()>=lease.expiresAtMs) return SendOutcome.REJECTED;
            JSONObject json=new JSONObject().put("lat",SYNTHETIC_LAT).put("lon",SYNTHETIC_LON)
                    .put("accuracyMeters",SYNTHETIC_ACCURACY).put("capturedAtMs",captured);
            JSONObject reply=request(call,"PUT",path(lease.circle)+"/"+lease.id+"/fix",json);
            return reply!=null&&reply.optBoolean("accepted") ? SendOutcome.ACCEPTED : SendOutcome.REJECTED;
        },result,SendOutcome.OFFLINE);
    }

    @Override public void stop(Lease lease) {
        if (lease==null || !validId(lease.circle) || !validId(lease.id)) return;
        launch(call -> request(call,"DELETE",path(lease.circle)+"/"+lease.id,null), unused->{},null);
    }

    Cancel revokeSession(Result<Boolean> result) {
        return launch(call -> {
            JSONObject reply=request(call,"POST","/auth/logout",new JSONObject());
            return reply!=null&&reply.optBoolean("logged_out");
        },result,false);
    }
}
