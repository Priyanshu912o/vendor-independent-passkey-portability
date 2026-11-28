package com.vipp.passkey.crypto

import com.vipp.passkey.crypto.MemoryZeroizer.zeroize
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Locale
import javax.crypto.KeyAgreement

/**
 * Ephemeral ECDH (secp256r1) key exchange + HKDF session key + 6-digit SAS code derivation
 * for offline Device A -> Device B pairing.
 */
object EcdhSasEngine {
    private val SESSION_INFO = "vipp-pair-aes-v1".toByteArray(StandardCharsets.UTF_8)
    private val SAS_PREFIX = "vipp-pair-sas-v1:".toByteArray(StandardCharsets.UTF_8)
    private val csprng = SecureRandom()

    class EphemeralKeyPair(
        val privateKey: ECPrivateKey,
        val publicKeyUncompressed: ByteArray,
    )

    class DerivedPairingSecrets(
        val sessionKey: ByteArray,
        val sasCode6Digits: String,
    ) {
        fun zeroize() {
            sessionKey.zeroize()
        }
    }

    fun generateSessionIdHex(): String {
        val raw = ByteArray(16)
        csprng.nextBytes(raw)
        return raw.joinToString("") { "%02x".format(it) }
    }

    fun generateEphemeralKeyPair(): EphemeralKeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), csprng)
        val kp: KeyPair = kpg.generateKeyPair()
        val pub = kp.public as ECPublicKey
        val uncompressed = encodeUncompressedPoint(pub)
        return EphemeralKeyPair(
            privateKey = kp.private as ECPrivateKey,
            publicKeyUncompressed = uncompressed,
        )
    }

    fun deriveSessionSecrets(
        ownPrivateKey: ECPrivateKey,
        peerPublicUncompressed: ByteArray,
        senderPublicUncompressed: ByteArray,
        receiverPublicUncompressed: ByteArray,
        sessionId: String,
    ): DerivedPairingSecrets {
        val peerPublicKey = decodeUncompressedPoint(peerPublicUncompressed)
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(ownPrivateKey)
        ka.doPhase(peerPublicKey, true)
        val sharedSecret = ka.generateSecret()

        try {
            val sidBytes = sessionId.toByteArray(StandardCharsets.UTF_8)
            val sessionKey = HkdfSha256.deriveKey(
                ikm = sharedSecret,
                salt = sidBytes,
                info = SESSION_INFO,
                length = 32,
            )

            // Bind SAS transcript to sessionId + ordered (senderPub || receiverPub)
            val sasInfo = ByteArray(SAS_PREFIX.size + senderPublicUncompressed.size + receiverPublicUncompressed.size)
            System.arraycopy(SAS_PREFIX, 0, sasInfo, 0, SAS_PREFIX.size)
            System.arraycopy(senderPublicUncompressed, 0, sasInfo, SAS_PREFIX.size, senderPublicUncompressed.size)
            System.arraycopy(
                receiverPublicUncompressed,
                0,
                sasInfo,
                SAS_PREFIX.size + senderPublicUncompressed.size,
                receiverPublicUncompressed.size,
            )

            val sasBytes = HkdfSha256.deriveKey(
                ikm = sharedSecret,
                salt = sidBytes,
                info = sasInfo,
                length = 4,
            )
            val uint31 = ByteBuffer.wrap(sasBytes).int and 0x7FFFFFFF
            val code = String.format(Locale.US, "%06d", uint31 % 1_000_000)
            sasBytes.zeroize()

            return DerivedPairingSecrets(
                sessionKey = sessionKey,
                sasCode6Digits = code,
            )
        } finally {
            sharedSecret.zeroize()
        }
    }

    fun encodeUncompressedPoint(publicKey: ECPublicKey): ByteArray {
        val xBytes = Secp256r1KeyDeriver.toFixedBytes(publicKey.w.affineX, 32)
        val yBytes = Secp256r1KeyDeriver.toFixedBytes(publicKey.w.affineY, 32)
        val out = ByteArray(65)
        out[0] = 0x04
        System.arraycopy(xBytes, 0, out, 1, 32)
        System.arraycopy(yBytes, 0, out, 33, 32)
        return out
    }

    fun decodeUncompressedPoint(encoded: ByteArray): ECPublicKey {
        require(encoded.size == 65 && encoded[0] == 0x04.toByte()) {
            "Expected 65-byte uncompressed P-256 point (0x04 || X || Y)"
        }
        val x = BigInteger(1, encoded.copyOfRange(1, 33))
        val y = BigInteger(1, encoded.copyOfRange(33, 65))
        require(Secp256r1KeyDeriver.isOnCurve(x, y)) {
            "Peer ECDH public point is not on secp256r1 curve"
        }
        val kf = KeyFactory.getInstance("EC")
        return kf.generatePublic(
            ECPublicKeySpec(ECPoint(x, y), Secp256r1KeyDeriver.ecParameterSpec),
        ) as ECPublicKey
    }
}

