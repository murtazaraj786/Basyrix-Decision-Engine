package com.basyrix.spyshield.family;

/** Pure JVM tests, runnable without an Android device or Android framework jar. */
public final class LocationPilotGateCheck {
    static long e = 1000L;
    static long w = 1_850_000_000_000L;
    static void check(boolean value, String rule) { if (!value) throw new AssertionError(rule); }
    static LeaseTransport.Fix synthetic(long elapsed, long wall, double accuracy) {
        return new LeaseTransport.Fix(51.47, -0.01, accuracy, wall, elapsed);
    }
    static LeaseTransport.Lease token(String circle, long expiry) {
        return new LeaseTransport.Lease(circle, "synthetic-lease", expiry);
    }
    public static void main(String[] args) {
        LocationPilotGate gate = new LocationPilotGate();
        LeaseTransport.Lease grant = token("adult-circle", w + 300_000);
        check(!gate.open(grant, "other-circle", e, e, w), "cross-circle lease");
        check(!gate.open(token("adult-circle",w+300_001),"adult-circle",e,e,w), "long lease");
        check(!gate.open(grant, "adult-circle", e, e+300_000, w), "late lease");
        check(gate.open(grant,"adult-circle",e,e+500,w), "explicit local start");
        check(gate.remaining(e+500) == 299_500L, "request latency counts towards local limit");
        check(gate.reserve(synthetic(e-1,w+1,15),e+500,w)==null,"future position");
        check(gate.reserve(synthetic(e-1,w-60_000,15),e+500,w)==null,"stale capture");
        check(gate.reserve(synthetic(e+600,w-1,15),e+500,w)==null,"future GNSS elapsed");
        check(gate.reserve(synthetic(e-1,w-1,-1),e+500,w)==null,"invalid accuracy");
        check(gate.reserve(synthetic(e-1,w-1,15),e+500,w)==grant,"one valid fix");
        check(gate.reserve(synthetic(e+11_000,w+11_000,15),e+12_000,w+12_000)==null,"no parallel send");
        gate.complete(token("adult-circle",w+300_000));
        check(gate.reserve(synthetic(e+11_000,w+11_000,15),e+12_000,w+12_000)==null,"wrong send completion");
        gate.complete(grant);
        check(gate.reserve(synthetic(e+1_100,w+1100,15),e+2000,w+2000)==null,"rate limit");
        check(gate.reserve(synthetic(e+11_000,w-1,15),e+12_000,w+12_000)==null,"duplicate capture");
        check(gate.reserve(synthetic(e+11_000,w+11_000,15),e+12_000,w+12_000)==grant,"valid fresh update");
        check(!gate.active(e+300_000),"monotonic deadline cannot be bypassed by a clock change");
        check(gate.stop()==grant,"local stop invalidates lease"); 
        check(gate.reserve(synthetic(e,w,15),e,w)==null,"no position while stopped");
        check(gate.stop()==null,"idempotent stop");
        check(gate.open(token("second-circle",w+30_000),"second-circle",e,e,w),"fresh separate grant");
        check(gate.remaining(e)==30_000L,"server can shorten lease");
        System.out.println("Location pilot gate: 19 safety assertions passed");
    }
}
