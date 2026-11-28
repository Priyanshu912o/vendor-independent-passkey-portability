package com.vipp.passkey.bridge

import androidx.fragment.app.FragmentActivity
import com.vipp.passkey.crypto.AesGcmCipher
import com.vipp.passkey.crypto.EcdhSasEngine
import com.vipp.passkey.crypto.MemoryZeroizer.zeroize
import com.vipp.passkey.storage.AccountMetadataStore
import com.vipp.passkey.storage.KeystoreChipSecretManager
import com.vipp.passkey.storage.SeedVaultStorage
import com.vipp.passkey.webauthn.Base64UrlCodec
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets

/**
 * Holds ephemeral ECDH pairing secrets strictly inside Kotlin RAM so plaintext `SEED`,
 * `a_priv`, `b_priv`, and `session_key` never cross the Flutter MethodChannel into Dart GC memory.
 */
class PairingSessionManager(
    private val vaultStorage: SeedVaultStorage,
    private val keystoreManager: KeystoreChipSecretManager,
    private val metadataStore: AccountMetadataStore,
) {
    private class ActiveSession(
        val sessionId: String,
        val role: String, // "sender" | "receiver"
        val ownKeyPair: EcdhSasEngine.EphemeralKeyPair,
        var derivedSecrets: EcdhSasEngine.DerivedPairingSecrets? = null,
        var peerDeviceName: String = "Android Device",
        val startedAtNano: Long = System.nanoTime(),
    ) {
        fun zeroize() {
            derivedSecrets?.zeroize()
            derivedSecrets = null
        }
    }

    private var currentSession: ActiveSession? = null
    private val sessionLock = Any()

    fun startSenderSession(): Map<String, Any> = synchronized(sessionLock) {
        check(vaultStorage.isInitialized()) { "Cannot send vault: no seed initialized on this device" }
        clearActiveSessionLocked()

        val sid = EcdhSasEngine.generateSessionIdHex()
        val kp = EcdhSasEngine.generateEphemeralKeyPair()
        currentSession = ActiveSession(
            sessionId = sid,
            role = "sender",
            ownKeyPair = kp,
        )

        mapOf(
            "sessionId" to sid,
            "senderPublicKeyB64Url" to Base64UrlCodec.encode(kp.publicKeyUncompressed),
        )
    }

    fun completeSenderHandshake(
        sessionId: String,
        receiverPublicKeyB64Url: String,
        peerDeviceName: String,
    ): Map<String, Any> = synchronized(sessionLock) {
        val session = requireSessionLocked(sessionId, expectedRole = "sender")
        val receiverPub = Base64UrlCodec.decode(receiverPublicKeyB64Url)
        val secrets = EcdhSasEngine.deriveSessionSecrets(
            ownPrivateKey = session.ownKeyPair.privateKey,
            peerPublicUncompressed = receiverPub,
            senderPublicUncompressed = session.ownKeyPair.publicKeyUncompressed,
            receiverPublicUncompressed = receiverPub,
            sessionId = sessionId,
        )
        session.derivedSecrets?.zeroize()
        session.derivedSecrets = secrets
        session.peerDeviceName = peerDeviceName.ifBlank { "Device B" }

        mapOf(
            "sessionId" to sessionId,
            "sasCode" to secrets.sasCode6Digits,
        )
    }

    suspend fun exportEncryptedVault(
        activity: FragmentActivity,
        sessionId: String,
    ): Map<String, Any> {
        val sessionKeyCopy: ByteArray
        val sasCode: String
        val peerName: String
        val startedAtNano: Long

        synchronized(sessionLock) {
            val session = requireSessionLocked(sessionId, expectedRole = "sender")
            val secrets = session.derivedSecrets
                ?: throw IllegalStateException("ECDH handshake not completed yet")
            sessionKeyCopy = secrets.sessionKey.copyOf()
            sasCode = secrets.sasCode6Digits
            peerName = session.peerDeviceName
            startedAtNano = session.startedAtNano
        }

        var wrappingKey: ByteArray? = null
        var seed: ByteArray? = null
        var plaintextBytes: ByteArray? = null

        try {
            val header = vaultStorage.readHeader()
                ?: throw IllegalStateException("Vault is not initialized")

            val wrapRes = keystoreManager.deriveWrappingKeyWithBiometrics(
                activity = activity,
                salt = header.salt,
                title = "Approve Device Pairing",
                subtitle = "Verified code $sasCode • Sending vault to $peerName",
            )
            wrappingKey = wrapRes.wrappingKey32

            val unwrapStart = System.nanoTime()
            seed = AesGcmCipher.decryptSeedAtRest(vaultStorage.readEncryptedSeedBlob(), wrappingKey)
            val unwrapMs = (wrapRes.biometricAndPrfMicros + ((System.nanoTime() - unwrapStart) / 1_000L)) / 1_000.0

            val accountsJson = JSONArray(metadataStore.listAccounts().map { it.toJson() })
            val payloadObj = JSONObject().apply {
                put("version", 1)
                put("seedB64Url", Base64UrlCodec.encode(seed))
                put("salt", header.salt)
                put("accounts", accountsJson)
            }
            plaintextBytes = payloadObj.toString().toByteArray(StandardCharsets.UTF_8)

            val encStart = System.nanoTime()
            val aad = sessionId.toByteArray(StandardCharsets.UTF_8)
            val envelope = AesGcmCipher.encryptPairingPayload(plaintextBytes, sessionKeyCopy, aad)
            val encMs = (System.nanoTime() - encStart) / 1_000_000.0
            val totalElapsedMs = (System.nanoTime() - startedAtNano) / 1_000_000.0

            val now = System.currentTimeMillis()
            metadataStore.recordPairedDevice(
                AccountMetadataStore.PairedDeviceRecord(
                    sessionId = sessionId,
                    peerDeviceName = peerName,
                    role = "sender",
                    sasCode = sasCode,
                    durationMs = totalElapsedMs,
                    pairedAtEpochMs = now,
                ),
            )
            metadataStore.appendTelemetry(
                AccountMetadataStore.TelemetryRecord(
                    operation = "pair_send",
                    rpIdOrPeer = peerName,
                    unwrapMs = unwrapMs,
                    deriveMs = 0.0,
                    signOrTransferMs = encMs,
                    totalMs = totalElapsedMs,
                    timestampEpochMs = now,
                ),
            )

            synchronized(sessionLock) {
                clearActiveSessionLocked()
            }

            return mapOf(
                "nonceB64Url" to Base64UrlCodec.encode(envelope.nonce),
                "ciphertextB64Url" to Base64UrlCodec.encode(envelope.ciphertextAndTag),
                "accountsCount" to accountsJson.length(),
                "durationMs" to totalElapsedMs,
            )
        } finally {
            plaintextBytes.zeroize()
            seed.zeroize()
            wrappingKey.zeroize()
            sessionKeyCopy.zeroize()
        }
    }

    fun startReceiverSession(
        sessionId: String,
        senderPublicKeyB64Url: String,
        senderDeviceName: String,
    ): Map<String, Any> = synchronized(sessionLock) {
        clearActiveSessionLocked()

        val senderPub = Base64UrlCodec.decode(senderPublicKeyB64Url)
        val kp = EcdhSasEngine.generateEphemeralKeyPair()
        val secrets = EcdhSasEngine.deriveSessionSecrets(
            ownPrivateKey = kp.privateKey,
            peerPublicUncompressed = senderPub,
            senderPublicUncompressed = senderPub,
            receiverPublicUncompressed = kp.publicKeyUncompressed,
            sessionId = sessionId,
        )

        currentSession = ActiveSession(
            sessionId = sessionId,
            role = "receiver",
            ownKeyPair = kp,
            derivedSecrets = secrets,
            peerDeviceName = senderDeviceName.ifBlank { "Device A" },
        )

        mapOf(
            "sessionId" to sessionId,
            "receiverPublicKeyB64Url" to Base64UrlCodec.encode(kp.publicKeyUncompressed),
            "sasCode" to secrets.sasCode6Digits,
        )
    }

    suspend fun importEncryptedVault(
        activity: FragmentActivity,
        sessionId: String,
        nonceB64Url: String,
        ciphertextB64Url: String,
    ): Map<String, Any> {
        val sessionKeyCopy: ByteArray
        val sasCode: String
        val peerName: String
        val startedAtNano: Long

        synchronized(sessionLock) {
            val session = requireSessionLocked(sessionId, expectedRole = "receiver")
            val secrets = session.derivedSecrets
                ?: throw IllegalStateException("Receiver session missing ECDH secrets")
            sessionKeyCopy = secrets.sessionKey.copyOf()
            sasCode = secrets.sasCode6Digits
            peerName = session.peerDeviceName
            startedAtNano = session.startedAtNano
        }

        var decryptedBytes: ByteArray? = null
        var seed: ByteArray? = null
        var wrappingKeyB: ByteArray? = null

        try {
            val decStart = System.nanoTime()
            val nonce = Base64UrlCodec.decode(nonceB64Url)
            val ctAndTag = Base64UrlCodec.decode(ciphertextB64Url)
            val aad = sessionId.toByteArray(StandardCharsets.UTF_8)
            decryptedBytes = AesGcmCipher.decryptPairingPayload(nonce, ctAndTag, sessionKeyCopy, aad)
            val decMs = (System.nanoTime() - decStart) / 1_000_000.0

            val json = JSONObject(String(decryptedBytes, StandardCharsets.UTF_8))
            seed = Base64UrlCodec.decode(json.getString("seedB64Url"))
            val salt = json.optString("salt", SeedVaultStorage.DEFAULT_PRF_SALT)
            val accountsArr = json.optJSONArray("accounts") ?: JSONArray()

            val importedAccounts = buildList(accountsArr.length()) {
                for (i in 0 until accountsArr.length()) {
                    add(AccountMetadataStore.PasskeyAccountRecord.fromJson(accountsArr.getJSONObject(i)))
                }
            }

            // Seal imported SEED under Device B's own hardware chip_secret_B
            val wrapRes = keystoreManager.deriveWrappingKeyWithBiometrics(
                activity = activity,
                salt = salt,
                title = "Seal Imported Vault on This Device",
                subtitle = "Binding portable seed to this device's hardware Keystore",
            )
            wrappingKeyB = wrapRes.wrappingKey32

            val encryptedBlob60 = AesGcmCipher.encryptSeedAtRest(seed, wrappingKeyB)
            val header = vaultStorage.saveEncryptedSeed(
                encryptedBlob60 = encryptedBlob60,
                salt = salt,
                isStrongBoxBacked = wrapRes.isStrongBoxBacked,
            )
            metadataStore.mergeImportedAccounts(importedAccounts)

            val totalElapsedMs = (System.nanoTime() - startedAtNano) / 1_000_000.0
            val sealMs = wrapRes.biometricAndPrfMicros / 1_000.0
            val now = System.currentTimeMillis()

            metadataStore.recordPairedDevice(
                AccountMetadataStore.PairedDeviceRecord(
                    sessionId = sessionId,
                    peerDeviceName = peerName,
                    role = "receiver",
                    sasCode = sasCode,
                    durationMs = totalElapsedMs,
                    pairedAtEpochMs = now,
                ),
            )
            metadataStore.appendTelemetry(
                AccountMetadataStore.TelemetryRecord(
                    operation = "pair_receive",
                    rpIdOrPeer = peerName,
                    unwrapMs = sealMs,
                    deriveMs = 0.0,
                    signOrTransferMs = decMs,
                    totalMs = totalElapsedMs,
                    timestampEpochMs = now,
                ),
            )

            synchronized(sessionLock) {
                clearActiveSessionLocked()
            }

            return mapOf(
                "vaultCredId" to header.vaultCredId,
                "isStrongBoxBacked" to header.isStrongBoxBacked,
                "importedAccountsCount" to importedAccounts.size,
                "durationMs" to totalElapsedMs,
            )
        } finally {
            decryptedBytes.zeroize()
            seed.zeroize()
            wrappingKeyB.zeroize()
            sessionKeyCopy.zeroize()
        }
    }

    fun abortPairingSession() = synchronized(sessionLock) {
        clearActiveSessionLocked()
    }

    private fun requireSessionLocked(sessionId: String, expectedRole: String): ActiveSession {
        val session = currentSession
            ?: throw IllegalStateException("No active pairing session")
        check(session.sessionId == sessionId) { "Pairing session ID mismatch" }
        check(session.role == expectedRole) { "Invalid pairing session role: ${session.role}" }
        return session
    }

    private fun clearActiveSessionLocked() {
        currentSession?.zeroize()
        currentSession = null
    }
}

