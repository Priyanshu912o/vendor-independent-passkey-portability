package com.vipp.passkey.provider

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.vipp.passkey.crypto.AesGcmCipher
import com.vipp.passkey.crypto.MemoryZeroizer.zeroize
import com.vipp.passkey.storage.AccountMetadataStore
import com.vipp.passkey.storage.BiometricCancelledOrFailedException
import com.vipp.passkey.storage.KeystoreChipSecretManager
import com.vipp.passkey.storage.SeedVaultStorage
import com.vipp.passkey.webauthn.PrivilegedBrowserResolver
import com.vipp.passkey.webauthn.WebAuthnCeremonyProcessor
import kotlinx.coroutines.launch

/**
 * Transparent biometric overlay activity invoked when the user chooses a VIPP passkey
 * to sign in to a website or app.
 */
class PasskeyGetActivity : FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) return

        lifecycleScope.launch {
            handleGetRequest()
        }
    }

    private suspend fun handleGetRequest() {
        val resultIntent = Intent()
        var wrappingKey: ByteArray? = null
        var seed: ByteArray? = null

        try {
            val providerRequest = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
            if (providerRequest == null) {
                PendingIntentHandler.setGetCredentialException(
                    resultIntent,
                    GetCredentialUnknownException("Missing ProviderGetCredentialRequest"),
                )
                finishWithResult(resultIntent)
                return
            }

            val credentialIdB64 = intent.getStringExtra(SeedCredentialProviderService.EXTRA_CREDENTIAL_ID) ?: ""
            val userHandleB64 = intent.getStringExtra(SeedCredentialProviderService.EXTRA_USER_HANDLE) ?: ""
            val publicKeyOption = providerRequest.credentialOptions
                .filterIsInstance<GetPublicKeyCredentialOption>()
                .firstOrNull()

            if (publicKeyOption == null || userHandleB64.isEmpty()) {
                PendingIntentHandler.setGetCredentialException(
                    resultIntent,
                    GetCredentialUnknownException("Invalid public-key assertion option"),
                )
                finishWithResult(resultIntent)
                return
            }

            val vaultStorage = SeedVaultStorage(applicationContext)
            val header = vaultStorage.readHeader()
            if (header == null) {
                PendingIntentHandler.setGetCredentialException(
                    resultIntent,
                    GetCredentialUnknownException("VIPP Vault is not initialized"),
                )
                finishWithResult(resultIntent)
                return
            }

            val parsed = WebAuthnCeremonyProcessor.parseGetRequest(publicKeyOption.requestJson)
            val caller = PrivilegedBrowserResolver.resolve(
                context = applicationContext,
                callingAppInfo = providerRequest.callingAppInfo,
                rpId = parsed.rpId,
                requestClientDataHash = publicKeyOption.clientDataHash,
            )

            val keystore = KeystoreChipSecretManager(applicationContext)
            val wrapRes = keystore.deriveWrappingKeyWithBiometrics(
                activity = this,
                salt = header.salt,
                title = "Sign in to ${parsed.rpId}",
                subtitle = "Re-deriving site key from hardware-sealed vault",
            )
            wrappingKey = wrapRes.wrappingKey32

            val unwrapStart = System.nanoTime()
            val blob60 = vaultStorage.readEncryptedSeedBlob()
            seed = AesGcmCipher.decryptSeedAtRest(blob60, wrappingKey)
            val unwrapMicros = wrapRes.biometricAndPrfMicros + ((System.nanoTime() - unwrapStart) / 1_000L)

            val assertion = WebAuthnCeremonyProcessor.processAssertion(
                seed = seed,
                parsed = parsed,
                userHandleB64Url = userHandleB64,
                origin = caller.origin,
                callingPackageName = caller.callingPackage,
                clientDataHashOverride = caller.clientDataHashOverride,
            )

            val metadataStore = AccountMetadataStore(applicationContext)
            if (credentialIdB64.isNotEmpty()) {
                metadataStore.touchAccountUsage(credentialIdB64)
            }

            val unwrapMs = unwrapMicros / 1_000.0
            val deriveMs = assertion.deriveDurationMicros / 1_000.0
            val signMs = assertion.signDurationMicros / 1_000.0
            metadataStore.appendTelemetry(
                AccountMetadataStore.TelemetryRecord(
                    operation = "login",
                    rpIdOrPeer = assertion.rpId,
                    unwrapMs = unwrapMs,
                    deriveMs = deriveMs,
                    signOrTransferMs = signMs,
                    totalMs = unwrapMs + deriveMs + signMs,
                    timestampEpochMs = System.currentTimeMillis(),
                ),
            )

            PendingIntentHandler.setGetCredentialResponse(
                resultIntent,
                GetCredentialResponse(PublicKeyCredential(assertion.authenticationResponseJson)),
            )
            finishWithResult(resultIntent)
        } catch (e: BiometricCancelledOrFailedException) {
            PendingIntentHandler.setGetCredentialException(
                resultIntent,
                GetCredentialCancellationException(e.message),
            )
            finishWithResult(resultIntent)
        } catch (t: Throwable) {
            PendingIntentHandler.setGetCredentialException(
                resultIntent,
                GetCredentialUnknownException(t.message ?: "Passkey sign-in failed"),
            )
            finishWithResult(resultIntent)
        } finally {
            seed.zeroize()
            wrappingKey.zeroize()
        }
    }

    private fun finishWithResult(resultIntent: Intent) {
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
        @Suppress("DEPRECATION")
        overridePendingTransition(0, 0)
    }
}
