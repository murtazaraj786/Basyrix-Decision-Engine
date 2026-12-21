package com.basyrix.spyshield.family;

/** In-memory cap, age, and single-flight policy. It never holds a position. */
final class LocationPilotGate {
    static final long MAX_LEASE_MS = 300_000L;
    static final long MAX_FIX_AGE_MS = 60_000L;
    private static final long MIN_SEND_GAP_MS = 10_000L;

    private LeaseTransport.Lease lease;
    private long deadline = 0L;
    private long lastSentElapsed = -MIN_SEND_GAP_MS;
    private long lastCapturedWall = -1L;
    private boolean sending;

    synchronized boolean open(LeaseTransport.Lease candidate, String circle, long requestedElapsed,
                              long nowElapsed, long nowWall) {
        if (lease != null || candidate == null || !candidate.circle.equals(circle)
                || candidate.id.isEmpty() || requestedElapsed < 0 || nowElapsed < requestedElapsed
                || nowWall <= 0 || candidate.expiresAtMs <= nowWall
                || candidate.expiresAtMs - nowWall > MAX_LEASE_MS) return false;
        long remainingByRequest = MAX_LEASE_MS - (nowElapsed - requestedElapsed);
        if (remainingByRequest <= 0) return false;
        long remaining = Math.min(remainingByRequest, candidate.expiresAtMs - nowWall);
        lease = candidate;
        deadline = nowElapsed + remaining;
        lastSentElapsed = -MIN_SEND_GAP_MS;
        lastCapturedWall = -1L;
        sending = false;
        return true;
    }

    synchronized boolean active(long nowElapsed) { return lease != null && nowElapsed < deadline; }
    synchronized long remaining(long nowElapsed) { return active(nowElapsed) ? deadline - nowElapsed : 0L; }

    synchronized LeaseTransport.Lease reserve(LeaseTransport.Fix fix, long nowElapsed, long nowWall) {
        if (!active(nowElapsed) || sending || fix == null || nowElapsed - lastSentElapsed < MIN_SEND_GAP_MS
                || fix.capturedAtMs <= lastCapturedWall || fix.capturedAtMs > nowWall
                || fix.capturedAtMs <= 0 || nowWall - fix.capturedAtMs >= MAX_FIX_AGE_MS
                || fix.elapsedAtMs < 0 || fix.elapsedAtMs > nowElapsed
                || nowElapsed - fix.elapsedAtMs >= MAX_FIX_AGE_MS
                || !Double.isFinite(fix.lat) || !Double.isFinite(fix.lon)
                || !Double.isFinite(fix.accuracyMeters)
                || Math.abs(fix.lat) > 90 || Math.abs(fix.lon) > 180
                || fix.accuracyMeters < 0 || fix.accuracyMeters > 10_000) return null;
        sending = true;
        lastSentElapsed = nowElapsed;
        lastCapturedWall = fix.capturedAtMs;
        return lease;
    }

    synchronized void complete(LeaseTransport.Lease attempt) {
        if (attempt == lease) sending = false;
    }

    synchronized LeaseTransport.Lease stop() {
        LeaseTransport.Lease previous = lease;
        lease = null;
        deadline = 0L;
        lastSentElapsed = -MIN_SEND_GAP_MS;
        lastCapturedWall = -1L;
        sending = false;
        return previous;
    }
}
