package com.vipp.passkey.crypto

import com.vipp.passkey.crypto.MemoryZeroizer.zeroize
import com.vipp.passkey.webauthn.Base64UrlCodec
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec

/**
 * Deterministic NIST P-256 (secp256r1 / ES256) key and credential-ID derivation
 * from the 32-byte master SEED using HKDF-SHA256 and FIPS 186-5 wide reduction.
 */
object Secp256r1KeyDeriver {
    private val KEY_SALT = "vipp-ecdsa-p256-v1".toByteArray(StandardCharsets.UTF_8)
    private val CRED_ID_SALT = "vipp-cred-id-v1".toByteArray(StandardCharsets.UTF_8)

    // NIST P-256 (secp256r1) domain parameters (FIPS 186-5)
    val P: BigInteger = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
    val A: BigInteger = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16)
    val B: BigInteger = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
    val N: BigInteger = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    val GX: BigInteger = BigInteger("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16)
    val GY: BigInteger = BigInteger("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16)

    val ecParameterSpec: ECParameterSpec by lazy {
        val params = AlgorithmParameters.getInstance("EC")
        params.init(ECGenParameterSpec("secp256r1"))
        params.getParameterSpec(ECParameterSpec::class.java)
    }

    class DerivedSiteCredential(
        val rpId: String,
        val credentialId: ByteArray,
        val privateScalarBytes: ByteArray,
        val publicX: ByteArray,
        val publicY: ByteArray,
        val privateKey: ECPrivateKey,
        val publicKey: ECPublicKey,
    ) {
        fun signSha256(message: ByteArray): ByteArray {
            val signer = Signature.getInstance("SHA256withECDSA")
            signer.initSign(privateKey)
            signer.update(message)
            return signer.sign()
        }

        fun zeroizeSecret() {
            privateScalarBytes.zeroize()
        }
    }

    fun deriveSiteCredential(
        seed: ByteArray,
        rpId: String,
        userHandle: ByteArray,
    ): DerivedSiteCredential {
        require(seed.size == 32) { "SEED must be 32 bytes" }
        val normalizedRpId = rpId.trim().lowercase()
        require(normalizedRpId.isNotEmpty()) { "rpId must not be empty" }

        val userHandleB64 = Base64UrlCodec.encode(userHandle)
        val keyInfo = "key:$normalizedRpId:$userHandleB64".toByteArray(StandardCharsets.UTF_8)
        val credInfo = "cred:$normalizedRpId:$userHandleB64".toByteArray(StandardCharsets.UTF_8)

        // 48-byte (384-bit) expansion eliminates modulo bias (FIPS 186-5 A.2.1)
        val okm48 = HkdfSha256.deriveKey(seed, KEY_SALT, keyInfo, 48)
        val credentialId = HkdfSha256.deriveKey(seed, CRED_ID_SALT, credInfo, 32)

        try {
            val d = BigInteger(1, okm48).mod(N.subtract(BigInteger.ONE)).add(BigInteger.ONE)
            val (qx, qy) = scalarMultiplyBase(d)

            val kf = KeyFactory.getInstance("EC")
            val privKey = kf.generatePrivate(ECPrivateKeySpec(d, ecParameterSpec)) as ECPrivateKey
            val pubKey = kf.generatePublic(ECPublicKeySpec(ECPoint(qx, qy), ecParameterSpec)) as ECPublicKey

            return DerivedSiteCredential(
                rpId = normalizedRpId,
                credentialId = credentialId,
                privateScalarBytes = toFixedBytes(d, 32),
                publicX = toFixedBytes(qx, 32),
                publicY = toFixedBytes(qy, 32),
                privateKey = privKey,
                publicKey = pubKey,
            )
        } finally {
            okm48.zeroize()
        }
    }

    fun isOnCurve(x: BigInteger, y: BigInteger): Boolean {
        if (x < BigInteger.ZERO || x >= P || y < BigInteger.ZERO || y >= P) return false
        val lhs = y.multiply(y).mod(P)
        val rhs = x.modPow(BigInteger.valueOf(3), P)
            .add(A.multiply(x))
            .add(B)
            .mod(P)
        return lhs == rhs
    }

    fun toFixedBytes(value: BigInteger, length: Int): ByteArray {
        val raw = value.toByteArray()
        val result = ByteArray(length)
        if (raw.size == length) {
            System.arraycopy(raw, 0, result, 0, length)
        } else if (raw.size == length + 1 && raw[0] == 0.toByte()) {
            System.arraycopy(raw, 1, result, 0, length)
        } else if (raw.size < length) {
            System.arraycopy(raw, 0, result, length - raw.size, raw.size)
        } else {
            throw IllegalArgumentException("BigInteger exceeds $length bytes")
        }
        return result
    }

    /**
     * Jacobian projective point (X : Y : Z) corresponding to affine (X/Z^2, Y/Z^3) over F_p.
     */
    private data class JacobianPoint(
        val x: BigInteger,
        val y: BigInteger,
        val z: BigInteger,
    ) {
        val isInfinity: Boolean get() = z == BigInteger.ZERO

        companion object {
            val INFINITY = JacobianPoint(BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)
        }
    }

    fun scalarMultiplyBase(scalar: BigInteger): Pair<BigInteger, BigInteger> {
        require(scalar > BigInteger.ZERO && scalar < N) { "Scalar out of range [1, n-1]" }
        var r0 = JacobianPoint.INFINITY
        var r1 = JacobianPoint(GX, GY, BigInteger.ONE)

        // Montgomery ladder over 256 bits
        for (i in 255 downTo 0) {
            if (scalar.testBit(i)) {
                r0 = pointAdd(r0, r1)
                r1 = pointDouble(r1)
            } else {
                r1 = pointAdd(r0, r1)
                r0 = pointDouble(r0)
            }
        }
        return toAffine(r0)
    }

    private fun toAffine(pt: JacobianPoint): Pair<BigInteger, BigInteger> {
        check(!pt.isInfinity) { "Resulting point at infinity" }
        val zInv = pt.z.modInverse(P)
        val zInv2 = zInv.multiply(zInv).mod(P)
        val zInv3 = zInv2.multiply(zInv).mod(P)
        val ax = pt.x.multiply(zInv2).mod(P)
        val ay = pt.y.multiply(zInv3).mod(P)
        check(isOnCurve(ax, ay)) { "Derived point failed curve check" }
        return ax to ay
    }

    private fun pointDouble(pt: JacobianPoint): JacobianPoint {
        if (pt.isInfinity || pt.y == BigInteger.ZERO) return JacobianPoint.INFINITY

        val z2 = pt.z.multiply(pt.z).mod(P)
        // Since a = -3 mod p on P-256: M = 3 * (X - Z^2) * (X + Z^2)
        val m = BigInteger.valueOf(3)
            .multiply(pt.x.subtract(z2))
            .multiply(pt.x.add(z2))
            .mod(P)

        val y2 = pt.y.multiply(pt.y).mod(P)
        val s = BigInteger.valueOf(4).multiply(pt.x).multiply(y2).mod(P)
        val x3 = m.multiply(m).subtract(s.shiftLeft(1)).mod(P)
        val y4 = y2.multiply(y2).mod(P)
        val y3 = m.multiply(s.subtract(x3)).subtract(y4.shiftLeft(3)).mod(P)
        val z3 = pt.y.multiply(pt.z).shiftLeft(1).mod(P)

        return JacobianPoint(x3, y3, z3)
    }

    private fun pointAdd(p1: JacobianPoint, p2: JacobianPoint): JacobianPoint {
        if (p1.isInfinity) return p2
        if (p2.isInfinity) return p1

        val z1z1 = p1.z.multiply(p1.z).mod(P)
        val z2z2 = p2.z.multiply(p2.z).mod(P)
        val u1 = p1.x.multiply(z2z2).mod(P)
        val u2 = p2.x.multiply(z1z1).mod(P)
        val s1 = p1.y.multiply(p2.z).multiply(z2z2).mod(P)
        val s2 = p2.y.multiply(p1.z).multiply(z1z1).mod(P)

        if (u1 == u2) {
            return if (s1 == s2) pointDouble(p1) else JacobianPoint.INFINITY
        }

        val h = u2.subtract(u1).mod(P)
        val i = h.shiftLeft(1).let { it.multiply(it).mod(P) }
        val j = h.multiply(i).mod(P)
        val r = s2.subtract(s1).shiftLeft(1).mod(P)
        val v = u1.multiply(i).mod(P)

        val x3 = r.multiply(r).subtract(j).subtract(v.shiftLeft(1)).mod(P)
        val y3 = r.multiply(v.subtract(x3)).subtract(s1.multiply(j).shiftLeft(1)).mod(P)
        val z3 = p1.z.add(p2.z).let { it.multiply(it).subtract(z1z1).subtract(z2z2) }.multiply(h).mod(P)

        return JacobianPoint(x3, y3, z3)
    }
}

