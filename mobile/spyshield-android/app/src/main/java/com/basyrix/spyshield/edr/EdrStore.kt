package com.basyrix.spyshield.edr

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The device token, encrypted with a key that never leaves the Android Keystore (AES-256-GCM). The
 * preferences file is app-private and excluded from backup and device transfer (data_extraction_rules.xml).
 */
class EdrStore(private val context: Context) {
    private val prefs get() = context.getSharedPreferences("shield_edr", Context.MODE_PRIVATE)

    data class Stored(val baseUrl: String, val deviceId: String, val organisation: String, val token: String)

    fun save(stored: Stored) {
        val sealed = encrypt(stored.token.toByteArray(Charsets.UTF_8))
        prefs.edit()
            .putString("base_url", stored.baseUrl)
            .putString("device_id", stored.deviceId)
            .putString("organisation", stored.organisation)
            .putString("token", sealed)
            .apply()
    }

    fun load(): Stored? {
        val base = prefs.getString("base_url", null) ?: return null
        val sealed = prefs.getString("token", null) ?: return null
        val token = runCatching { String(decrypt(sealed), Charsets.UTF_8) }.getOrNull() ?: return null
        return Stored(base, prefs.getString("device_id", "").orEmpty(), prefs.getString("organisation", "").orEmpty(), token)
    }

    fun clear() {
        prefs.edit().clear().apply()
    }

    private fun encrypt(plain: ByteArray): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val body = cipher.doFinal(plain)
        return Base64.getEncoder().encodeToString(cipher.iv + body)
    }

    private fun decrypt(sealed: String): ByteArray {
        val all = Base64.getDecoder().decode(sealed)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, all.copyOfRange(0, 12)))
        return cipher.doFinal(all.copyOfRange(12, all.size))
    }

    private fun key(): SecretKey {
        val keystore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keystore.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val ALIAS = "shield_edr_token"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
