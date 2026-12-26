package org.mastercoin.mastercoin_wallet

import android.content.Context
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class MainActivity : FlutterActivity() {
    private val channelName = "org.mastercoin.wallet/secure_vault"
    private val keyAlias = "org.mastercoin.wallet.aes256gcm.v1"
    private val prefsName = "mastercoin_secure_vault"
    private val allowedKeys = setOf("mcw_base64", "contacts_json")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Block OS screenshots and app-switcher thumbnails from capturing recovery phrases/keys.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler { call, result ->
                val key = call.argument<String>("key")
                if (key.isNullOrEmpty() || !allowedKeys.contains(key)) {
                    result.error("INVALID_ARG", "invalid or unsupported vault key", null)
                    return@setMethodCallHandler
                }
                try {
                    when (call.method) {
                        "read" -> result.success(readEncrypted(key))
                        "write" -> {
                            val value = call.argument<String>("value")
                            if (value == null) {
                                result.error("INVALID_ARG", "missing value", null)
                            } else {
                                val ok = writeEncrypted(key, value)
                                if (ok) {
                                    result.success(true)
                                } else {
                                    result.error("KEYSTORE_ERROR", "failed to commit encrypted item", null)
                                }
                            }
                        }
                        "delete" -> {
                            val ok = deleteEncrypted(key)
                            if (ok) {
                                result.success(true)
                            } else {
                                result.error("KEYSTORE_ERROR", "failed to delete item", null)
                            }
                        }
                        else -> result.notImplemented()
                    }
                } catch (_: Exception) {
                    // Never echo raw Keystore/crypto exception details across the MethodChannel.
                    result.error("KEYSTORE_ERROR", "Android Keystore operation failed", null)
                }
            }
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(keyAlias, null) as? SecretKey)?.let { return it }
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun writeEncrypted(key: String, plaintext: String): Boolean {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        // Bind storage key name via GCM AAD so ciphertexts cannot be swapped across keys.
        cipher.updateAAD(key.toByteArray(StandardCharsets.UTF_8))
        val iv = cipher.iv
        val plainBytes = plaintext.toByteArray(StandardCharsets.UTF_8)
        val ct = try {
            cipher.doFinal(plainBytes)
        } finally {
            Arrays.fill(plainBytes, 0.toByte())
        }
        val packed = ByteArray(1 + iv.size + ct.size)
        packed[0] = iv.size.toByte()
        System.arraycopy(iv, 0, packed, 1, iv.size)
        System.arraycopy(ct, 0, packed, 1 + iv.size, ct.size)
        val b64 = Base64.encodeToString(packed, Base64.NO_WRAP)
        return getSharedPreferences(prefsName, Context.MODE_PRIVATE)
            .edit()
            .putString(key, b64)
            .commit()
    }

    private fun readEncrypted(key: String): String? {
        val b64 = getSharedPreferences(prefsName, Context.MODE_PRIVATE).getString(key, null)
            ?: return null
        val packed = Base64.decode(b64, Base64.NO_WRAP)
        if (packed.size < 14) return null
        val ivLen = packed[0].toInt() and 0xFF
        if (ivLen < 12 || packed.size <= 1 + ivLen) return null
        val iv = packed.copyOfRange(1, 1 + ivLen)
        val ct = packed.copyOfRange(1 + ivLen, packed.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
        cipher.updateAAD(key.toByteArray(StandardCharsets.UTF_8))
        val pt = cipher.doFinal(ct)
        return try {
            String(pt, StandardCharsets.UTF_8)
        } finally {
            Arrays.fill(pt, 0.toByte())
        }
    }

    private fun deleteEncrypted(key: String): Boolean {
        return getSharedPreferences(prefsName, Context.MODE_PRIVATE)
            .edit()
            .remove(key)
            .commit()
    }
}
