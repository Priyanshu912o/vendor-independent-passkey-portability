package com.vipp.passkey.crypto

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * NIST SP 800-38D AES-256-GCM encryption for the 60-byte seed-at-rest blob
 * (12-byte IV || 32-byte ciphertext || 16-byte auth tag) and pairing envelopes.
 */
object AesGcmCipher {
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    const val NONCE_BYTES = 12
    const val TAG_BITS = 128
    const val TAG_BYTES = 16
    const val SEED_BYTES = 32
    const val ENCRYPTED_SEED_BLOB_BYTES = NONCE_BYTES + SEED_BYTES + TAG_BYTES // 60 bytes

    private val csprng = SecureRandom()

    fun generateMasterSeed(): ByteArray {
        val seed = ByteArray(SEED_BYTES)
        csprng.nextBytes(seed)
        return seed
    }

    fun encryptSeedAtRest(seed: ByteArray, wrappingKey: ByteArray, aad: ByteArray? = null): ByteArray {
        require(seed.size == SEED_BYTES) { "SEED must be $SEED_BYTES bytes" }
        require(wrappingKey.size == 32) { "Wrapping key must be 32 bytes" }

        val nonce = ByteArray(NONCE_BYTES)
        csprng.nextBytes(nonce)

        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(wrappingKey, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        val ctAndTag = cipher.doFinal(seed)
        val blob = ByteArray(NONCE_BYTES + ctAndTag.size)
        System.arraycopy(nonce, 0, blob, 0, NONCE_BYTES)
        System.arraycopy(ctAndTag, 0, blob, NONCE_BYTES, ctAndTag.size)
        check(blob.size == ENCRYPTED_SEED_BLOB_BYTES) { "Unexpected seed blob size: ${blob.size}" }
        return blob
    }

    fun decryptSeedAtRest(blob: ByteArray, wrappingKey: ByteArray, aad: ByteArray? = null): ByteArray {
        require(blob.size == ENCRYPTED_SEED_BLOB_BYTES) {
            "Encrypted seed blob must be $ENCRYPTED_SEED_BLOB_BYTES bytes, got ${blob.size}"
        }
        require(wrappingKey.size == 32) { "Wrapping key must be 32 bytes" }

        val nonce = blob.copyOfRange(0, NONCE_BYTES)
        val ctAndTag = blob.copyOfRange(NONCE_BYTES, blob.size)

        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(wrappingKey, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        val seed = cipher.doFinal(ctAndTag)
        check(seed.size == SEED_BYTES) { "Decrypted SEED size mismatch" }
        return seed
    }

    data class PairingCipherEnvelope(
        val nonce: ByteArray,
        val ciphertextAndTag: ByteArray,
    )

    fun encryptPairingPayload(
        plaintext: ByteArray,
        sessionKey: ByteArray,
        aad: ByteArray,
    ): PairingCipherEnvelope {
        require(sessionKey.size == 32) { "Session key must be 32 bytes" }
        val nonce = ByteArray(NONCE_BYTES)
        csprng.nextBytes(nonce)

        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        val ctAndTag = cipher.doFinal(plaintext)
        return PairingCipherEnvelope(nonce = nonce, ciphertextAndTag = ctAndTag)
    }

    fun decryptPairingPayload(
        nonce: ByteArray,
        ciphertextAndTag: ByteArray,
        sessionKey: ByteArray,
        aad: ByteArray,
    ): ByteArray {
        require(nonce.size == NONCE_BYTES) { "Nonce must be $NONCE_BYTES bytes" }
        require(sessionKey.size == 32) { "Session key must be 32 bytes" }

        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertextAndTag)
    }
}

