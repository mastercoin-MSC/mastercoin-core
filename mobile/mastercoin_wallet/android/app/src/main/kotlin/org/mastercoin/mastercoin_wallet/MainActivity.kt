package org.mastercoin.mastercoin_wallet

import android.annotation.TargetApi
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.DialogInterface
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import android.view.HapticFeedbackConstants
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.ProviderException
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

class MainActivity : FlutterActivity() {
    private val channelName = "org.mastercoin.wallet/secure_vault"
    private val nativeChannelName = "org.mastercoin.wallet/native"
    private val appleNativeChannelName = "org.mastercoin.wallet/apple_native"
    private val keyAlias = "org.mastercoin.wallet.aes256gcm.v1"
    private val prefsName = "mastercoin_secure_vault"
    private val allowedKeys = setOf("mcw_base64", "contacts_json")
    private val biometricPassphraseKey = "biometric_unlock_passphrase"
    private val strongBoxFlagKey = "strongbox_backed_v1"
    private val maxUriLength = 2048

    @Volatile
    private var isStrongBoxBacked: Boolean = false

    private var pendingInitialUri: String? = null
    private val nativeChannels = mutableListOf<MethodChannel>()
    private val clipboardHandler = Handler(Looper.getMainLooper())
    private var pendingClipboardClear: Runnable? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Block OS screenshots and app-switcher thumbnails from capturing recovery phrases/keys.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        sanitizeIncomingUri(intent?.dataString)?.let { pendingInitialUri = it }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val uri = sanitizeIncomingUri(intent.dataString) ?: return
        // Keep the link for getInitialUri as well: a live send can race Dart handler setup.
        pendingInitialUri = uri
        for (channel in nativeChannels) {
            try {
                channel.invokeMethod("onIncomingUri", uri)
            } catch (_: Exception) {
                // pendingInitialUri above still carries the sanitized link.
            }
        }
    }

    override fun onDestroy() {
        pendingClipboardClear?.let { clipboardHandler.removeCallbacks(it) }
        pendingClipboardClear = null
        nativeChannels.clear()
        super.onDestroy()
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
                    // Never echo raw Keystore/crypto diagnostics across the MethodChannel.
                    result.error("KEYSTORE_ERROR", "Android Keystore operation failed", null)
                }
            }

        val nativeHandler = MethodChannel.MethodCallHandler { call, result ->
            handleNativeCall(call, result)
        }
        nativeChannels.clear()
        for (name in listOf(nativeChannelName, appleNativeChannelName)) {
            val channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, name)
            channel.setMethodCallHandler(nativeHandler)
            nativeChannels.add(channel)
        }
    }

    private fun handleNativeCall(call: MethodCall, result: MethodChannel.Result) {
        try {
            when (call.method) {
                "biometricsInfo" -> result.success(biometricsInfo())
                "authenticateBiometrics" -> {
                    val reason = stringArg(call, "reason", "localizedReason")
                        ?: "Authenticate to unlock your Mastercoin wallet"
                    promptBiometrics(reason) { ok -> replySuccess(result, ok) }
                }
                "saveBiometricPassphrase" -> {
                    val passphrase = stringArg(call, "passphrase", "value", "text")
                    if (passphrase.isNullOrEmpty()) {
                        result.error("INVALID_ARG", "missing passphrase", null)
                    } else {
                        result.success(writeEncrypted(biometricPassphraseKey, passphrase))
                    }
                }
                "readBiometricPassphrase" -> {
                    if (!hasBiometricPassphraseStored()) {
                        result.success(null)
                    } else {
                        val reason = stringArg(call, "reason", "localizedReason")
                            ?: "Authenticate to unlock your Mastercoin wallet"
                        promptBiometrics(reason) { ok ->
                            if (!ok) {
                                replySuccess(result, null)
                            } else {
                                try {
                                    replySuccess(result, readEncrypted(biometricPassphraseKey))
                                } catch (_: Exception) {
                                    replySuccess(result, null)
                                }
                            }
                        }
                    }
                }
                "hasBiometricPassphrase" -> result.success(hasBiometricPassphraseStored())
                "clearBiometricPassphrase" -> result.success(deleteEncrypted(biometricPassphraseKey))
                "copySecure" -> {
                    val text = stringArg(call, "text", "value")
                    if (text == null) {
                        result.error("INVALID_ARG", "missing text", null)
                    } else {
                        val ttl = intArg(call, "ttlSeconds", "ttl") ?: 60
                        copySecureToClipboard(text, ttl)
                        result.success(true)
                    }
                }
                "getInitialUri" -> {
                    val uri = pendingInitialUri
                    pendingInitialUri = null
                    result.success(uri)
                }
                "hapticFeedback" -> {
                    performHaptic(stringArg(call, "style", "type") ?: "selection")
                    result.success(true)
                }
                "scanQrCode" -> result.success(null)
                else -> result.notImplemented()
            }
        } catch (_: Exception) {
            // Static text only: raw diagnostics never cross the MethodChannel.
            result.error("NATIVE_ERROR", "Android native operation failed", null)
        }
    }

    private fun replySuccess(result: MethodChannel.Result, value: Any?) {
        try {
            result.success(value)
        } catch (_: Exception) {
            // The Flutter engine is gone; there is no caller left to notify.
        }
    }

    private fun stringArg(call: MethodCall, vararg names: String): String? {
        for (name in names) {
            (call.argument<Any>(name) as? String)?.let { return it }
        }
        (call.arguments as? List<*>)?.firstOrNull()?.let { return it as? String }
        return call.arguments as? String
    }

    private fun intArg(call: MethodCall, vararg names: String): Int? {
        for (name in names) {
            (call.argument<Any>(name) as? Number)?.let { return it.toInt() }
        }
        (call.arguments as? List<*>)?.getOrNull(1)?.let { return (it as? Number)?.toInt() }
        return (call.arguments as? Number)?.toInt()
    }

    private fun hasBiometricPassphraseStored(): Boolean {
        return getSharedPreferences(prefsName, Context.MODE_PRIVATE)
            .contains(biometricPassphraseKey)
    }

    private fun biometricsInfo(): Map<String, Any> {
        val available = isBiometricAvailable()
        val strongBox = try {
            getOrCreateKey()
            isStrongBoxBacked
        } catch (_: Exception) {
            false
        }
        return mapOf(
            "available" to available,
            "biometryType" to if (available) "biometric" else "none",
            "hasCameraQr" to false,
            "hasStrongBox" to strongBox,
            "platform" to "android"
        )
    }

    private fun isBiometricAvailable(): Boolean {
        return when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q -> biometricManagerAvailable()
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P -> {
                packageManager.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT) ||
                    packageManager.hasSystemFeature(PackageManager.FEATURE_FACE)
            }
            else -> false
        }
    }

    @TargetApi(Build.VERSION_CODES.Q)
    @Suppress("DEPRECATION")
    private fun biometricManagerAvailable(): Boolean {
        val manager = getSystemService(BiometricManager::class.java) ?: return false
        val status = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK)
        } else {
            manager.canAuthenticate()
        }
        return status == BiometricManager.BIOMETRIC_SUCCESS
    }

    private fun promptBiometrics(reason: String, onResult: (Boolean) -> Unit) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P || !isBiometricAvailable()) {
            onResult(false)
            return
        }
        runOnUiThread { showBiometricPrompt(reason, onResult) }
    }

    @TargetApi(Build.VERSION_CODES.P)
    @Suppress("DEPRECATION")
    private fun showBiometricPrompt(reason: String, onResult: (Boolean) -> Unit) {
        val completed = AtomicBoolean(false)
        fun finish(value: Boolean) {
            if (completed.compareAndSet(false, true)) {
                onResult(value)
            }
        }
        try {
            val prompt = BiometricPrompt.Builder(this)
                .setTitle("Unlock Mastercoin")
                .setDescription(reason)
                .setNegativeButton(
                    "Use Passphrase",
                    mainExecutor,
                    DialogInterface.OnClickListener { _, _ -> finish(false) }
                )
                .build()
            prompt.authenticate(
                CancellationSignal(),
                mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(
                        result: BiometricPrompt.AuthenticationResult
                    ) {
                        finish(true)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        finish(false)
                    }

                    override fun onAuthenticationFailed() {
                        // One attempt failed; the prompt stays open for another try.
                    }
                }
            )
        } catch (_: Exception) {
            finish(false)
        }
    }

    private fun copySecureToClipboard(text: String, ttlSeconds: Int) {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("Mastercoin", text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val extras = PersistableBundle()
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            clip.description.extras = extras
        }
        clipboard.setPrimaryClip(clip)
        pendingClipboardClear?.let { clipboardHandler.removeCallbacks(it) }
        val ttl = ttlSeconds.coerceIn(5, 300)
        val task = Runnable {
            try {
                val current = clipboard.primaryClip
                val currentText = if (current != null && current.itemCount > 0) {
                    current.getItemAt(0).text?.toString()
                } else {
                    null
                }
                if (currentText == text) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        clipboard.clearPrimaryClip()
                    } else {
                        clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
            } catch (_: Exception) {
                // Clipboard access can be revoked in the background; later copies re-arm clearing.
            }
        }
        pendingClipboardClear = task
        clipboardHandler.postDelayed(task, ttl * 1000L)
    }

    private fun performHaptic(style: String) {
        val feedback = when (style.lowercase()) {
            "success", "confirm" ->
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    HapticFeedbackConstants.CONFIRM
                } else {
                    HapticFeedbackConstants.KEYBOARD_TAP
                }
            "error", "reject", "warning" ->
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    HapticFeedbackConstants.REJECT
                } else {
                    HapticFeedbackConstants.LONG_PRESS
                }
            "selection", "tick", "clock_tick" -> HapticFeedbackConstants.CLOCK_TICK
            else -> HapticFeedbackConstants.KEYBOARD_TAP
        }
        window.decorView.performHapticFeedback(feedback)
    }

    private fun sanitizeIncomingUri(raw: String?): String? {
        if (raw.isNullOrEmpty()) return null
        if (raw.length > maxUriLength) return null
        // Reject ASCII control characters U+0000..U+001F and U+007F.
        if (raw.any { it.code in 0x00..0x1F || it.code == 0x7F }) return null
        if (!raw.startsWith("mastercoin:", ignoreCase = true) &&
            !raw.startsWith("bitcoin:", ignoreCase = true)
        ) {
            return null
        }
        return raw
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(keyAlias, null) as? SecretKey)?.let { existing ->
            isStrongBoxBacked = detectStrongBoxBacked(existing)
            return existing
        }
        // Fresh keys prefer StrongBox (API 28+); existing keys stay as created so old ciphertexts decrypt.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                val generated = generateKey(strongBox = true)
                isStrongBoxBacked = true
                persistStrongBoxFlag(true)
                return generated
            } catch (_: StrongBoxUnavailableException) {
                // No usable StrongBox on this device; use the TEE-backed key below.
            } catch (_: ProviderException) {
                // StrongBox creation failed in the provider; use the TEE-backed key below.
            }
        }
        val fallback = generateKey(strongBox = false)
        isStrongBoxBacked = false
        persistStrongBoxFlag(false)
        return fallback
    }

    private fun generateKey(strongBox: Boolean): SecretKey {
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        keyGen.init(builder.build())
        return keyGen.generateKey()
    }

    private fun detectStrongBoxBacked(key: SecretKey): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            try {
                val factory = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
                return info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
            } catch (_: Exception) {
                // Fall through to the boolean recorded when the key was created.
            }
        }
        return getSharedPreferences(prefsName, Context.MODE_PRIVATE)
            .getBoolean(strongBoxFlagKey, false)
    }

    private fun persistStrongBoxFlag(value: Boolean) {
        getSharedPreferences(prefsName, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(strongBoxFlagKey, value)
            .apply()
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
