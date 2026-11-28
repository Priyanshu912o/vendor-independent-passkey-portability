package com.vipp.passkey.provider

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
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
 * Transparent biometric overlay activity invoked when the user chooses VIPP Passkey
 * to register a passkey on a website or app.
 */
class PasskeyCreateActivity : FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) return

        lifecycleScope.launch {
            handleCreateRequest()
        }
    }

    private suspend fun handleCreateRequest() {
        val resultIntent = Intent()
        var wrappingKey: ByteArray? = null
        var seed: ByteArray? = null

        try {
            val providerRequest = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
            if (providerRequest == null) {
                PendingIntentHandler.setCreateCredentialException(
                    resultIntent,
                    CreateCredentialUnknownException("Missing ProviderCreateCredentialRequest"),
                )
                finishWithResult(resultIntent)
                return
            }

            val callingRequest = providerRequest.callingRequest
            if (callingRequest !is CreatePublicKeyCredentialRequest) {
                PendingIntentHandler.setCreateCredentialException(
                    resultIntent,
                    CreateCredentialUnknownException("Unsupported credential type"),
                )
                finishWithResult(resultIntent)
                return
            }

            val vaultStorage = SeedVaultStorage(applicationContext)
            val header = vaultStorage.readHeader()
            if (header == null) {
                PendingIntentHandler.setCreateCredentialException(
                    resultIntent,
                    CreateCredentialUnknownException("Initialize your VIPP Vault inside the app before creating passkeys"),
                )
                finishWithResult(resultIntent)
                return
            }

            val parsed = WebAuthnCeremonyProcessor.parseCreateRequest(callingRequest.requestJson)
            val caller = PrivilegedBrowserResolver.resolve(
                context = applicationContext,
                callingAppInfo = providerRequest.callingAppInfo,
                rpId = parsed.rpId,
                requestClientDataHash = callingRequest.clientDataHash,
            )

            val keystore = KeystoreChipSecretManager(applicationContext)
            val wrapRes = keystore.deriveWrappingKeyWithBiometrics(
                activity = this,
                salt = header.salt,
                title = "Create Passkey for ${parsed.rpId}",
                subtitle = if (parsed.userName.isNotBlank()) "Account: ${parsed.userName}" else "Hardware-sealed seed derivation",
            )
            wrappingKey = wrapRes.wrappingKey32

            val unwrapStart = System.nanoTime()
            val blob60 = vaultStorage.readEncryptedSeedBlob()
            seed = AesGcmCipher.decryptSeedAtRest(blob60, wrappingKey)
            val unwrapMicros = wrapRes.biometricAndPrfMicros + ((System.nanoTime() - unwrapStart) / 1_000L)

            val regResult = WebAuthnCeremonyProcessor.processRegistration(
                seed = seed,
                parsed = parsed,
                origin = caller.origin,
                callingPackageName = caller.callingPackage,
                clientDataHashOverride = caller.clientDataHashOverride,
            )

            if (parsed.excludeCredentialIdsB64Url.contains(regResult.credentialIdB64Url)) {
                PendingIntentHandler.setCreateCredentialException(
                    resultIntent,
                    CreatePublicKeyCredentialDomException(
                        InvalidStateError(),
                        "A passkey for this account already exists on this site",
                    ),
                )
                finishWithResult(resultIntent)
                return
            }

            val now = System.currentTimeMillis()
            val metadataStore = AccountMetadataStore(applicationContext)
            metadataStore.upsertAccount(
                AccountMetadataStore.PasskeyAccountRecord(
                    credentialIdB64Url = regResult.credentialIdB64Url,
                    rpId = regResult.rpId,
                    rpName = regResult.rpName,
                    userName = regResult.userName,
                    userDisplayName = regResult.userDisplayName,
                    userHandleB64Url = regResult.userHandleB64Url,
                    createdAtEpochMs = now,
                    lastUsedAtEpochMs = now,
                ),
            )

            val unwrapMs = unwrapMicros / 1_000.0
            val deriveMs = regResult.deriveDurationMicros / 1_000.0
            metadataStore.appendTelemetry(
                AccountMetadataStore.TelemetryRecord(
                    operation = "register",
                    rpIdOrPeer = regResult.rpId,
                    unwrapMs = unwrapMs,
                    deriveMs = deriveMs,
                    signOrTransferMs = 0.0,
                    totalMs = unwrapMs + deriveMs,
                    timestampEpochMs = now,
                ),
            )

            PendingIntentHandler.setCreateCredentialResponse(
                resultIntent,
                CreatePublicKeyCredentialResponse(regResult.registrationResponseJson),
            )
            finishWithResult(resultIntent)
        } catch (e: BiometricCancelledOrFailedException) {
            PendingIntentHandler.setCreateCredentialException(
                resultIntent,
                CreateCredentialCancellationException(e.message),
            )
            finishWithResult(resultIntent)
        } catch (t: Throwable) {
            PendingIntentHandler.setCreateCredentialException(
                resultIntent,
                CreateCredentialUnknownException(t.message ?: "Passkey creation failed"),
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

