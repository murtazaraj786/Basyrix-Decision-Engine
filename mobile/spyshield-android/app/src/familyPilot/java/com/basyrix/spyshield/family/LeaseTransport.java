package com.basyrix.spyshield.family;

/**
 * The future transport must use a verified personal session, circle scope, and the pilot's explicit
 * consent. It must never log or queue a fix, and must implement cancellation by closing the in-flight
 * request. Callbacks are delivered asynchronously on the service's main thread. A non-accepted send
 * ends local capture; the backend is the authority for expiry and revocation.
 */
interface LeaseTransport {
    interface Cancel { void cancel(); }
    interface Result<T> { void complete(T value); }
    enum SendOutcome { ACCEPTED, REJECTED, OFFLINE }
    final class Lease {
        final String circle, id;
        final long expiresAtMs;
        Lease(String circle, String id, long expiresAtMs) {
            this.circle = circle; this.id = id; this.expiresAtMs = expiresAtMs;
        }
    }
    final class Fix {
        final double lat, lon, accuracyMeters;
        final long capturedAtMs, elapsedAtMs;
        Fix(double lat, double lon, double accuracyMeters, long capturedAtMs, long elapsedAtMs) {
            this.lat = lat; this.lon = lon; this.accuracyMeters = accuracyMeters;
            this.capturedAtMs = capturedAtMs; this.elapsedAtMs = elapsedAtMs;
        }
    }
    Cancel start(String circle, int durationSeconds, boolean adultSelfAttested, boolean consent, Result<Lease> result);
    Cancel send(Lease lease, Fix fix, Result<SendOutcome> result);
    /** Best-effort, lease-scoped stop. Never stop another circle or logout a consumer session. */
    void stop(Lease lease);
}
