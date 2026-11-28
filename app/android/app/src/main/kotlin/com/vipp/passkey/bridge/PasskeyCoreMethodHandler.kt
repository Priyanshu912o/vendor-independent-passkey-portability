package com.vipp.passkey.bridge

import android.content.ComponentName
import android.content.Intent
import android.credentials.CredentialManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.lifecycle.lifecycleScope
import com.vipp.passkey.MainActivity
import com.vipp.passkey.crypto.AesGcmCipher
import com.vipp.passkey.crypto.MemoryZeroizer.zeroize
import com.vipp.passkey.crypto.Secp256r1KeyDeriver
import com.vipp.passkey.provider.SeedCredentialProviderService
import com.vipp.passkey.storage.AccountMetadataStore
import com.vipp.passkey.storage.BiometricCancelledOrFailedException
import com.vipp.passkey.storage.KeystoreChipSecretManager
import com.vipp.passkey.storage.SeedVaultStorage
import com.vipp.passkey.webauthn.AuthenticatorDataBuilder
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import kotlinx.coroutines.launch
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.AEADBadTagException

/**
 * Handles all calls on `MethodChannel("passkey/core")` from Flutter's Clean Architecture
 * data layer while keeping raw secrets confined to native Kotlin memory.
 */
class PasskeyCoreMethodHandler(
    private val activity: MainActivity,
) : MethodChannel.MethodCallHandler {

    private val appContext = activity.applicationContext
    private val vaultStorage = SeedVaultStorage(appContext)
    private val keystoreManager = KeystoreChipSecretManager(appContext)
    private val metadataStore = AccountMetadataStore(appContext)
    private val pairingManager = PairingSessionManager(vaultStorage, keystoreManager, metadataStore)

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        activity.lifecycleScope.launch {
            try {
                when (call.method) {
                    "getVaultStatus" -> result.success(handleGetVaultStatus())
                    "initializeVault" -> result.success(handleInitializeVault())
                    "verifyVaultUnlock" -> result.success(handleVerifyVaultUnlock())
                    "resetVault" -> {
                        handleResetVault()
                        result.success(true)
                    }
                    "getRegisteredPasskeys" -> {
                        result.success(metadataStore.listAccounts().map { it.toMap() })
                    }
                    "deletePasskeyMetadata" -> {
                        val credId = call.argument<String>("credentialIdB64Url")
                            ?: throw IllegalArgumentException("Missing credentialIdB64Url")
                        metadataStore.deleteAccount(credId)
                        result.success(true)
                    }
                    "isProviderEnabled" -> result.success(isSystemProviderEnabled())
                    "openProviderSettings" -> {
                        openSystemProviderSettings()
                        result.success(true)
                    }
                    "getDeviceName" -> {
                        val label = "${Build.MANUFACTURER.replaceFirstChar { it.uppercase() }} ${Build.MODEL}".trim()
                        result.success(label)
                    }
                    "startSenderSession" -> result.success(pairingManager.startSenderSession())
                    "completeSenderHandshake" -> {
                        val sid = call.argument<String>("sessionId")!!
                        val receiverPub = call.argument<String>("receiverPublicKeyB64Url")!!
                        val peerName = call.argument<String>("peerDeviceName") ?: "Android Device"
                        result.success(pairingManager.completeSenderHandshake(sid, receiverPub, peerName))
                    }
                    "exportEncryptedVault" -> {
                        val sid = call.argument<String>("sessionId")!!
                        result.success(pairingManager.exportEncryptedVault(activity, sid))
                    }
                    "startReceiverSession" -> {
                        val sid = call.argument<String>("sessionId")!!
                        val senderPub = call.argument<String>("senderPublicKeyB64Url")!!
                        val peerName = call.argument<String>("senderDeviceName") ?: "Android Device"
                        result.success(pairingManager.startReceiverSession(sid, senderPub, peerName))
                    }
                    "importEncryptedVault" -> {
                        val sid = call.argument<String>("sessionId")!!
                        val nonce = call.argument<String>("nonceB64Url")!!
                        val ct = call.argument<String>("ciphertextB64Url")!!
                        result.success(pairingManager.importEncryptedVault(activity, sid, nonce, ct))
                    }
                    "abortPairingSession" -> {
                        pairingManager.abortPairingSession()
                        result.success(true)
                    }
                    "getPairedDevices" -> {
                        result.success(metadataStore.listPairedDevices().map { it.toMap() })
                    }
                    "runCryptoBenchmark" -> {
                        val iterations = (call.argument<Int>("iterations") ?: 20).coerceIn(1, 100)
                        result.success(handleRunCryptoBenchmark(iterations))
                    }
                    "getTelemetryHistory" -> {
                        result.success(metadataStore.listTelemetry().map { it.toMap() })
                    }
                    else -> result.notImplemented()
                }
            } catch (e: BiometricCancelledOrFailedException) {
                result.error("BIOMETRIC_CANCELLED", e.message, e.errorCode)
            } catch (e: AEADBadTagException) {
                result.error("TAMPER_DETECTED", "AES-GCM authentication tag verification failed", null)
            } catch (t: Throwable) {
                result.error("NATIVE_ERROR", t.message ?: "Unexpected native error", null)
            }
        }
    }

    private fun handleGetVaultStatus(): Map<String, Any?> {
        val header = vaultStorage.readHeader()
        val accountsCount = metadataStore.listAccounts().size
        val biometricReady = keystoreManager.canAuthenticateBiometric()
        val providerEnabled = isSystemProviderEnabled()

        return if (header == null) {
            mapOf(
                "isInitialized" to false,
                "vaultCredId" to null,
                "salt" to SeedVaultStorage.DEFAULT_PRF_SALT,
                "isStrongBoxBacked" to false,
                "encryptedBlobBytes" to 0,
                "createdAtEpochMs" to 0L,
                "registeredAccountsCount" to accountsCount,
                "biometricReady" to biometricReady,
                "providerEnabled" to providerEnabled,
            )
        } else {
            mapOf(
                "isInitialized" to true,
                "vaultCredId" to header.vaultCredId,
                "salt" to header.salt,
                "isStrongBoxBacked" to header.isStrongBoxBacked,
                "encryptedBlobBytes" to header.encryptedBlobBytes,
                "createdAtEpochMs" to header.createdAtEpochMs,
                "registeredAccountsCount" to accountsCount,
                "biometricReady" to biometricReady,
                "providerEnabled" to providerEnabled,
            )
        }
    }

    private suspend fun handleInitializeVault(): Map<String, Any?> {
        var seed: ByteArray? = null
        var wrappingKey: ByteArray? = null
        try {
            keystoreManager.ensureChipSecretExists(forceRecreate = true)
            val salt = SeedVaultStorage.DEFAULT_PRF_SALT
            val wrapRes = keystoreManager.deriveWrappingKeyWithBiometrics(
                activity = activity,
                salt = salt,
                title = "Initialize VIPP Hardware Vault",
                subtitle = "Sealing 32-byte master SEED with hardware HMAC wrapping key",
            )
            wrappingKey = wrapRes.wrappingKey32

            seed = AesGcmCipher.generateMasterSeed()
            val encryptedBlob60 = AesGcmCipher.encryptSeedAtRest(seed, wrappingKey)
            vaultStorage.saveEncryptedSeed(
                encryptedBlob60 = encryptedBlob60,
                salt = salt,
                isStrongBoxBacked = wrapRes.isStrongBoxBacked,
            )
            return handleGetVaultStatus()
        } finally {
            seed.zeroize()
            wrappingKey.zeroize()
        }
    }

    private suspend fun handleVerifyVaultUnlock(): Map<String, Any> {
        var wrappingKey: ByteArray? = null
        var seed: ByteArray? = null
        try {
            val header = vaultStorage.readHeader()
                ?: throw IllegalStateException("Vault is not initialized")
            val wrapRes = keystoreManager.deriveWrappingKeyWithBiometrics(
                activity = activity,
                salt = header.salt,
                title = "Verify Hardware Vault",
                subtitle = "Testing PRF unwrap + deterministic key derivation",
            )
            wrappingKey = wrapRes.wrappingKey32

            val decStart = System.nanoTime()
            seed = AesGcmCipher.decryptSeedAtRest(vaultStorage.readEncryptedSeedBlob(), wrappingKey)
            val aesDecMicros = (System.nanoTime() - decStart) / 1_000L

            val derStart = System.nanoTime()
            val probe = Secp256r1KeyDeriver.deriveSiteCredential(
                seed = seed,
                rpId = "github.com",
                userHandle = "probe-user".toByteArray(StandardCharsets.UTF_8),
            )
            val deriveMicros = (System.nanoTime() - derStart) / 1_000L
            probe.zeroizeSecret()

            return mapOf(
                "verified" to true,
                "unwrapMs" to (wrapRes.biometricAndPrfMicros + aesDecMicros) / 1_000.0,
                "deriveMs" to deriveMicros / 1_000.0,
                "isStrongBoxBacked" to header.isStrongBoxBacked,
            )
        } finally {
            seed.zeroize()
            wrappingKey.zeroize()
        }
    }

    private fun handleResetVault() {
        pairingManager.abortPairingSession()
        vaultStorage.wipeVault()
        metadataStore.wipeAll()
        keystoreManager.deleteChipSecret()
    }

    private suspend fun handleRunCryptoBenchmark(iterations: Int): Map<String, Any> {
        var wrappingKey: ByteArray? = null
        var seed: ByteArray? = null
        try {
            val header = vaultStorage.readHeader()
                ?: throw IllegalStateException("Initialize the vault before running benchmarks")

            val wrapRes = keystoreManager.deriveWrappingKeyWithBiometrics(
                activity = activity,
                salt = header.salt,
                title = "Run Crypto Latency Benchmark",
                subtitle = "Measuring $iterations iterations of Unwrap + HKDF + ES256 Sign",
            )
            wrappingKey = wrapRes.wrappingKey32
            val prfHmacMs = wrapRes.biometricAndPrfMicros / 1_000.0
            val blob60 = vaultStorage.readEncryptedSeedBlob()

            var totalAesUnwrapNs = 0L
            var totalDeriveNs = 0L
            var totalSignNs = 0L

            val sampleUser = "bench-user-id".toByteArray(StandardCharsets.UTF_8)
            val authData = AuthenticatorDataBuilder.buildAssertionAuthData("github.com", userVerified = true)
            val clientHash = MessageDigest.getInstance("SHA-256")
                .digest("{\"type\":\"webauthn.get\",\"challenge\":\"bench\"}".toByteArray(StandardCharsets.UTF_8))
            val signedPayload = authData + clientHash

            repeat(iterations) { idx ->
                val tUnwrap = System.nanoTime()
                seed = AesGcmCipher.decryptSeedAtRest(blob60, wrappingKey)
                totalAesUnwrapNs += (System.nanoTime() - tUnwrap)

                val tDerive = System.nanoTime()
                val cred = Secp256r1KeyDeriver.deriveSiteCredential(
                    seed = seed!!,
                    rpId = "site-$idx.example.com",
                    userHandle = sampleUser,
                )
                totalDeriveNs += (System.nanoTime() - tDerive)

                val tSign = System.nanoTime()
                cred.signSha256(signedPayload)
                totalSignNs += (System.nanoTime() - tSign)

                cred.zeroizeSecret()
                seed.zeroize()
                seed = null
            }

            val avgAesUnwrapMs = (totalAesUnwrapNs.toDouble() / iterations) / 1_000_000.0
            val avgUnwrapTotalMs = prfHmacMs + avgAesUnwrapMs
            val avgDeriveMs = (totalDeriveNs.toDouble() / iterations) / 1_000_000.0
            val avgSignMs = (totalSignNs.toDouble() / iterations) / 1_000_000.0
            val totalCeremonyMs = avgUnwrapTotalMs + avgDeriveMs + avgSignMs

            return mapOf(
                "iterations" to iterations,
                "prfHmacMs" to prfHmacMs,
                "aesGcmUnwrapMs" to avgAesUnwrapMs,
                "unwrapTotalMs" to avgUnwrapTotalMs,
                "hkdfDeriveMs" to avgDeriveMs,
                "ecdsaSignMs" to avgSignMs,
                "totalCeremonyMs" to totalCeremonyMs,
                "casperReferenceLoginOverheadMs" to 36.0,
                "encryptedVaultBytes" to header.encryptedBlobBytes,
                "isStrongBoxBacked" to header.isStrongBoxBacked,
            )
        } finally {
            seed.zeroize()
            wrappingKey.zeroize()
        }
    }

    private fun isSystemProviderEnabled(): Boolean {
        return try {
            val cm = appContext.getSystemService(CredentialManager::class.java) ?: return false
            val component = ComponentName(appContext, SeedCredentialProviderService::class.java)
            val credEnabled = cm.isEnabledCredentialProviderService(component)
            val primary = Settings.Secure.getString(
                appContext.contentResolver,
                "credential_service_primary",
            ) ?: ""
            val afm = appContext.getSystemService(AutofillManager::class.java)
            val isPrimary = primary.startsWith("${appContext.packageName}/") ||
                afm?.hasEnabledAutofillServices() == true
            val pm = appContext.getSystemService(PowerManager::class.java)
            val batteryExempt = pm?.isIgnoringBatteryOptimizations(appContext.packageName) ?: true
            credEnabled && isPrimary && batteryExempt
        } catch (_: Exception) {
            false
        }
    }

    @Suppress("DEPRECATION", "BatteryLife")
    private fun openSystemProviderSettings() {
        // 0. Ensure OEM background freezer (e.g. Xiaomi HyperOS SmartPower) does not freeze
        // SeedCredentialProviderService while Chrome/Brave queries it in the background.
        try {
            val pm = appContext.getSystemService(PowerManager::class.java)
            if (pm != null && !pm.isIgnoringBatteryOptimizations(appContext.packageName)) {
                val batteryIntent = Intent(
                    Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:${appContext.packageName}"),
                )
                activity.startActivity(batteryIntent)
                return
            }
        } catch (_: Exception) {
            // Continue to Credential Provider settings
        }

        // 1. Direct Android 14–16 Credential Provider settings screen (works on HyperOS)
        try {
            val intent = Intent(
                Settings.ACTION_CREDENTIAL_PROVIDER,
                Uri.parse("package:${appContext.packageName}"),
            )
            activity.startActivity(intent)
            return
        } catch (_: Exception) {
            // Fall through to AndroidX CredentialManager PendingIntent
        }

        // 2. AndroidX CredentialManager unified Passwords & Passkeys settings PendingIntent
        try {
            val jetpackCm = androidx.credentials.CredentialManager.create(appContext)
            val pi = jetpackCm.createSettingsPendingIntent()
            activity.startIntentSenderForResult(pi.intentSender, 9002, null, 0, 0, 0)
            return
        } catch (_: Exception) {
            // Fall through to Autofill service picker with full ComponentName
        }

        // 3. Autofill service picker with full ComponentName URI
        try {
            val comp = "${appContext.packageName}/com.vipp.passkey.provider.VippAutofillService"
            val intent = Intent(
                Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                Uri.parse("package:$comp"),
            )
            activity.startActivityForResult(intent, 9001)
        } catch (_: Exception) {
            activity.startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }
}

