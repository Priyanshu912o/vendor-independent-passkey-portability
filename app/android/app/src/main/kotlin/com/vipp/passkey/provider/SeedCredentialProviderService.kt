package com.vipp.passkey.provider

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.util.Log
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.vipp.passkey.storage.AccountMetadataStore
import com.vipp.passkey.storage.SeedVaultStorage
import com.vipp.passkey.webauthn.WebAuthnCeremonyProcessor
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android 14+ system CredentialProviderService enabling VIPP to create and sign
 * WebAuthn passkeys directly inside Chrome and native apps with zero cloud sync.
 */
class SeedCredentialProviderService : CredentialProviderService() {

    companion object {
        const val EXTRA_CREDENTIAL_ID = "com.vipp.passkey.EXTRA_CREDENTIAL_ID"
        const val EXTRA_USER_HANDLE = "com.vipp.passkey.EXTRA_USER_HANDLE"
        const val EXTRA_OPTION_ID = "com.vipp.passkey.EXTRA_OPTION_ID"
        private val requestCodeSeq = AtomicInteger(1000)
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        try {
            Log.i("VIPP_CredProvider", "onBeginCreateCredentialRequest received from=${request.callingAppInfo?.packageName}")
            if (request !is BeginCreatePublicKeyCredentialRequest) {
                callback.onError(CreateCredentialUnknownException("Only public-key passkeys are supported"))
                return
            }

            val vaultStorage = SeedVaultStorage(applicationContext)
            val header = vaultStorage.readHeader()
            val description = if (header != null) {
                val hwLabel = if (header.isStrongBoxBacked) "StrongBox" else "Hardware TEE"
                "Derived from $hwLabel vault (${header.vaultCredId}) • No cloud sync"
            } else {
                "Open VIPP Passkey app first to initialize your hardware vault"
            }

            val reqId = requestCodeSeq.incrementAndGet()
            val intent = Intent(applicationContext, PasskeyCreateActivity::class.java).apply {
                action = "com.vipp.passkey.ACTION_CREATE_$reqId"
                setPackage(applicationContext.packageName)
            }
            val pendingIntent = PendingIntent.getActivity(
                applicationContext,
                reqId,
                intent,
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )

            val createEntry = CreateEntry.Builder(
                "VIPP Portable Vault",
                pendingIntent,
            )
                .setDescription(description)
                .setLastUsedTime(Instant.now())
                .build()

            val response = BeginCreateCredentialResponse.Builder()
                .addCreateEntry(createEntry)
                .build()

            callback.onResult(response)
        } catch (t: Throwable) {
            callback.onError(CreateCredentialUnknownException(t.message ?: "Failed to prepare passkey creation"))
        }
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        try {
            Log.i("VIPP_CredProvider", "onBeginGetCredentialRequest received")
            val vaultStorage = SeedVaultStorage(applicationContext)
            if (!vaultStorage.isInitialized()) {
                callback.onError(NoCredentialException("VIPP Vault is not initialized"))
                return
            }

            val metadataStore = AccountMetadataStore(applicationContext)
            val responseBuilder = BeginGetCredentialResponse.Builder()
            var entryCount = 0

            for (option in request.beginGetCredentialOptions) {
                if (option is BeginGetPublicKeyCredentialOption) {
                    val parsed = WebAuthnCeremonyProcessor.parseGetRequest(option.requestJson)
                    val matches = metadataStore.findAccountsForRp(
                        rpId = parsed.rpId,
                        allowCredentialIds = parsed.allowCredentialIdsB64Url,
                    )

                    for (account in matches) {
                        val reqId = requestCodeSeq.incrementAndGet()
                        val intent = Intent(applicationContext, PasskeyGetActivity::class.java).apply {
                            action = "com.vipp.passkey.ACTION_GET_$reqId"
                            setPackage(applicationContext.packageName)
                            putExtra(EXTRA_CREDENTIAL_ID, account.credentialIdB64Url)
                            putExtra(EXTRA_USER_HANDLE, account.userHandleB64Url)
                            putExtra(EXTRA_OPTION_ID, option.id)
                        }
                        val pendingIntent = PendingIntent.getActivity(
                            applicationContext,
                            reqId,
                            intent,
                            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                        )

                        val usernameLabel = account.userName.ifBlank { account.rpId }
                        val displayLabel = account.userDisplayName.ifBlank {
                            "Portable Passkey • ${account.rpId}"
                        }

                        val entry = PublicKeyCredentialEntry.Builder(
                            applicationContext,
                            usernameLabel,
                            pendingIntent,
                            option,
                        )
                            .setDisplayName(displayLabel)
                            .setLastUsedTime(Instant.ofEpochMilli(account.lastUsedAtEpochMs))
                            .build()

                        responseBuilder.addCredentialEntry(entry)
                        entryCount++
                    }
                }
            }

            if (entryCount == 0) {
                callback.onError(NoCredentialException("No VIPP passkey registered for this site"))
                return
            }

            callback.onResult(responseBuilder.build())
        } catch (t: Throwable) {
            callback.onError(GetCredentialUnknownException(t.message ?: "Failed to query passkeys"))
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }
}

