package com.basyrix.spyshield

/** Device-owner guidance only; ordinary Android apps cannot isolate other apps. */
internal object ContainmentGuidance {
    fun strongKnownIndicator(kind: String, severity: String, confidence: String, category: String = "") =
        kind == "ioc" && category != "monitoring" && (severity == "critical" || severity == "high") && confidence == "high"

    const val TEXT = "An exact or high-confidence known indicator needs review. This app cannot terminate another app’s sessions, force-stop it, or prove containment. If safe, use Android connectivity settings to disconnect Wi-Fi/mobile data yourself; airplane mode may also disable emergency, family location and SOS connectivity. Keep access to emergency calls and an alternative trusted phone. Do not uninstall, reboot or factory-reset automatically: preserve evidence and obtain specialist advice."
}
