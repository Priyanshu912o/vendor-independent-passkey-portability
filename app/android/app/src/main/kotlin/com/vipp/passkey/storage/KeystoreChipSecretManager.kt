package com.vipp.passkey.storage

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Manages the non-exportable hardware-sealed `chip_secret` inside Android Keystore
 * (StrongBox with graceful fallback to TEE) and computes `wrapping_key = HMAC-SHA256(chip_secret, salt)`
 * strictly inside a `BiometricPrompt.CryptoObject(Mac)` ceremony.
 */
class KeystoreChipSecretManager(private val context: Context) {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "vipp_chip_secret_hmac_v1"
        private const val HMAC_ALG = "HmacSHA256"
    }

    data class WrappingKeyResult(
        val wrappingKey32: ByteArray,
        val isStrongBoxBacked: Boolean,
        val biometricAndPrfMicros: Long,
    )

    fun canAuthenticateBiometric(): Boolean {
        val bm = BiometricManager.from(context)
        val res = bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        return res == BiometricManager.BIOMETRIC_SUCCESS
    }

    fun ensureChipSecretExists(forceRecreate: Boolean = false): Boolean {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (forceRecreate && keyStore.containsAlias(KEY_ALIAS)) {
            keyStore.deleteEntry(KEY_ALIAS)
        }
        if (keyStore.containsAlias(KEY_ALIAS)) {
            return isKeyStrongBoxBacked(keyStore.getKey(KEY_ALIAS, null) as SecretKey)
        }

        val hasStrongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        if (hasStrongBox) {
            try {
                generateKeystoreHmacKey(requestStrongBox = true)
                return true
            } catch (_: Exception) {
                // Fall back to hardware TEE if StrongBox rejects HmacSHA256 or runs out of slots
            }
        }
        generateKeystoreHmacKey(requestStrongBox = false)
        return false
    }

    fun deleteChipSecret() {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (keyStore.containsAlias(KEY_ALIAS)) {
            keyStore.deleteEntry(KEY_ALIAS)
        }
    }

    /**
     * Prompts the user for biometric authentication and computes the 32-byte reproducible
     * AES wrapping key `HMAC(chip_secret, salt)` using the unlocked hardware `Mac`.
     */
    suspend fun deriveWrappingKeyWithBiometrics(
        activity: FragmentActivity,
        salt: String,
        title: String,
        subtitle: String,
    ): WrappingKeyResult {
        val strongBox = ensureChipSecretExists(forceRecreate = false)
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val secretKey = keyStore.getKey(KEY_ALIAS, null) as SecretKey

        val mac = Mac.getInstance(HMAC_ALG)
        try {
            mac.init(secretKey)
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw IllegalStateException(
                "Biometric enrollment changed and invalidated hardware chip secret.",
                e,
            )
        }

        return suspendCancellableCoroutine { continuation ->
            val executor = ContextCompat.getMainExecutor(activity)
            val prompt = BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (!continuation.isActive) return
                        try {
                            val prfStart = System.nanoTime()
                            val unlockedMac = result.cryptoObject?.mac
                                ?: throw IllegalStateException("Missing hardware Mac in BiometricPrompt result")
                            val wrappingKey = unlockedMac.doFinal(salt.toByteArray(StandardCharsets.UTF_8))
                            val prfMicros = (System.nanoTime() - prfStart) / 1_000L
                            continuation.resume(
                                WrappingKeyResult(
                                    wrappingKey32 = wrappingKey,
                                    isStrongBoxBacked = strongBox,
                                    biometricAndPrfMicros = prfMicros,
                                ),
                            )
                        } catch (t: Throwable) {
                            continuation.resumeWithException(t)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (continuation.isActive) {
                            continuation.resumeWithException(
                                BiometricCancelledOrFailedException(errorCode, errString.toString()),
                            )
                        }
                    }
                },
            )

            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .setConfirmationRequired(false)
                .build()

            prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(mac))
            continuation.invokeOnCancellation { prompt.cancelAuthentication() }
        }
    }

    private fun generateKeystoreHmacKey(requestStrongBox: Boolean) {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN,
        )
            .setKeySize(256)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            // Require biometric authorization on every single Mac operation (0 seconds validity window)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(false)

        if (requestStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }

        keyGenerator.init(builder.build())
        keyGenerator.generateKey()
    }

    private fun isKeyStrongBoxBacked(secretKey: SecretKey): Boolean {
        return try {
            val factory = SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
            keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        } catch (_: Exception) {
            false
        }
    }
}

class BiometricCancelledOrFailedException(
    val errorCode: Int,
    override val message: String,
) : Exception(message)

