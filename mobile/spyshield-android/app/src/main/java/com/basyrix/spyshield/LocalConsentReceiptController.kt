package com.basyrix.spyshield

import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.TextView
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import java.util.concurrent.Executors

/**
 * Local receipt rehearsal only. Never sends a signature or requests a device's location.
 * Keystore API non-exportability is not evidence of hardware backing or remote attestation.
 */
internal class LocalConsentReceiptController(private val activity: Activity) {
    private val main = Handler(Looper.getMainLooper())
    private val executor = Executors.newSingleThreadExecutor()
    private var generation = 0
    private var document: AlertDialog? = null
    private var cancel: CancellationSignal? = null
    private var alias: String? = null
    private var receipt: ByteArray? = null
    private var signatureBytes: ByteArray? = null
    private var display: ((String) -> Unit)? = null
    private var closed = false
    private val prefix = "basyrix_family_local_receipt_"

    init {
        // If the process was killed before Stop/deletion, remove only our retired local keys
        // on the next launch. No private key is ever exported or persisted by application code.
        executor.execute {
            runCatching {
                val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                val aliases = keys.aliases().toList().filter { it.startsWith(prefix) }
                aliases.forEach { keys.deleteEntry(it) }
            }
        }
    }

    fun review(circleId: String, circle: String, audience: List<LocalConsentReceipt.Recipient>, status: (String) -> Unit) {
        stop()
        if (closed) return
        display = status
        if (Build.VERSION.SDK_INT < 30 ||
            runCatching { activity.getSystemService(KeyguardManager::class.java)?.isDeviceSecure }.getOrNull() != true) {
            status("Local receipt requires Android 11+ and a secure device lock. GPS remains off.")
            return
        }
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        if (runCatching { activity.getSystemService(BiometricManager::class.java)?.canAuthenticate(authenticators) }.getOrNull() != BiometricManager.BIOMETRIC_SUCCESS) {
            status("A supported device credential or strong biometric is required. No receipt made.")
            return
        }
        if (audience.size !in 1..9 || audience.map { it.id }.distinct().size != audience.size ||
            audience.map { it.label.lowercase(java.util.Locale.ROOT) }.distinct().size != audience.size) {
            status("Review requires at least one uniquely named adult recipient. No receipt made.")
            return
        }
        val panel = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 12, 24, 12)
        }
        panel.addView(TextView(activity).apply {
            text = "Circle: " + circle + "\nNamed audience: " + audience.joinToString(", ") { it.label } +
                "\nPurpose: " + LocalConsentReceipt.PURPOSE +
                "\nExpires after two minutes or when you leave this screen. Nothing is uploaded or shared."
        })
        val adult = CheckBox(activity).apply { text = "I am an adult acting for myself."; panel.addView(this) }
        val consent = CheckBox(activity).apply { text = "I choose to sign this local rehearsal receipt for the audience above."; panel.addView(this) }
        val dialog = AlertDialog.Builder(activity).setTitle("Review local consent")
            .setView(panel).setNegativeButton("Cancel", null).setPositiveButton("Confirm on device", null).create()
        document = dialog
        dialog.setOnShowListener {
            val button = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            button.isEnabled = false
            adult.setOnCheckedChangeListener { _, checked -> button.isEnabled = checked && consent.isChecked }
            consent.setOnCheckedChangeListener { _, checked -> button.isEnabled = checked && adult.isChecked }
            button.setOnClickListener {
                if (!adult.isChecked || !consent.isChecked || closed) return@setOnClickListener
                dialog.dismiss()
                document = null
                start(circleId, circle, audience, status)
            }
        }
        dialog.show()
    }

    private data class Operation(val signing: Signature, val publicKey: PublicKey)
    private fun start(circleId: String, circle: String, audience: List<LocalConsentReceipt.Recipient>, status: (String) -> Unit) {
        if (Build.VERSION.SDK_INT < 30 || closed) return
        val token = ++generation
        val id = UUID.randomUUID().toString()
        val draft = runCatching { LocalConsentReceipt.create(circleId, circle, audience, id,
            System.currentTimeMillis(), SystemClock.elapsedRealtime(), true, true) }.getOrNull()
        if (draft == null) { status("Consent context is invalid. No receipt made."); return }
        val keyAlias = prefix + id
        alias = keyAlias
        status("Waiting for device confirmation. GPS remains off.")
        main.postDelayed({ if (token == generation) stop("Local receipt expired. GPS remains off.") }, LocalConsentReceipt.DURATION_MS)
        executor.execute {
            val operation = runCatching {
                val generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore")
                generator.initialize(KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserAuthenticationRequired(true)
                    .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                    .build())
                val pair = generator.generateKeyPair()
                val signer = Signature.getInstance("SHA256withECDSA").apply { initSign(pair.private) }
                Operation(signer, pair.public)
            }.getOrNull()
            main.post {
                if (token != generation || closed || activity.isFinishing || activity.isDestroyed) return@post
                if (operation == null || !draft.active(System.currentTimeMillis(), SystemClock.elapsedRealtime())) {
                    stop("Device key unavailable or consent expired. No receipt made."); return@post
                }
                val signal = CancellationSignal()
                cancel = signal
                try {
                    val prompt = BiometricPrompt.Builder(activity)
                    .setTitle("Confirm your own local receipt")
                    .setSubtitle("No GPS or network sharing")
                    .setConfirmationRequired(true)
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                    .build()
                    prompt.authenticate(BiometricPrompt.CryptoObject(operation.signing), signal, activity.mainExecutor,
                        object : BiometricPrompt.AuthenticationCallback() {
                            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                                if (token == generation) stop("Device confirmation cancelled or unavailable. No receipt made.")
                            }
                            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                if (token != generation || closed) return
                                cancel = null
                                if (!draft.active(System.currentTimeMillis(), SystemClock.elapsedRealtime())) {
                                    stop("Consent expired. No receipt made."); return
                                }
                                // Only the authenticated operation returned by the OS may sign.
                                val signer = result.cryptoObject?.signature
                                if (signer == null) { stop("No authenticated signing operation. No receipt made."); return }
                                val bytes = draft.bytes()
                                val signed = runCatching {
                                    signer.update(bytes)
                                    val sig = signer.sign()
                                    val verifier = Signature.getInstance("SHA256withECDSA")
                                    verifier.initVerify(operation.publicKey)
                                    verifier.update(bytes)
                                    check(verifier.verify(sig))
                                    sig
                                }.getOrNull()
                                if (signed == null || !draft.active(System.currentTimeMillis(), SystemClock.elapsedRealtime())) {
                                    bytes.fill(0); signed?.fill(0); stop("Local signature could not be verified or consent expired."); return
                                }
                                receipt = bytes; signatureBytes = signed
                                status("Local device-confirmed receipt verified. GPS is off. Stop clears it now; otherwise it expires two minutes after review confirmation or on leaving the screen.")
                            }
                        })
                } catch (_: Exception) {
                    stop("Secure device confirmation unavailable. No receipt made.")
                }
            }
        }
    }

    // Invalidate before cancellation, so callbacks for an abandoned key cannot sign.
    fun stop(message: String = "Local rehearsal stopped. GPS remains off.") {
        val stoppedGeneration = ++generation
        val report = display
        runCatching { cancel?.cancel() }; cancel = null
        document?.dismiss(); document = null
        receipt?.fill(0); receipt = null
        signatureBytes?.fill(0); signatureBytes = null
        val old = alias; alias = null
        if (old != null && !closed) executor.execute {
            // Serialized behind key creation, including stop while creation is in progress.
            val erased = runCatching {
                KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry(old) }
            }.isSuccess
            if (!erased) main.post { if (stoppedGeneration == generation && !closed) report?.invoke("Receipt cleared from memory; key deletion not confirmed. GPS remains off.") }
        }
        display?.invoke(message)
        display = null
    }

    fun close() { stop(); closed = true; executor.shutdown() }
}
