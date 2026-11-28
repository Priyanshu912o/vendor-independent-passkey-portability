package com.vipp.passkey.webauthn

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

/**
 * Deterministic CTAP2 / RFC 8949 canonical CBOR encoder for COSE_Key (ES256)
 * and WebAuthn "none" attestationObject.
 */
object CborEncoder {

    fun encodeInt(value: Long): ByteArray {
        return if (value >= 0) {
            encodeHeader(0, value)
        } else {
            encodeHeader(1, -1L - value)
        }
    }

    fun encodeBytes(bytes: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(encodeHeader(2, bytes.size.toLong()))
        out.write(bytes)
        return out.toByteArray()
    }

    fun encodeText(text: String): ByteArray {
        val utf8 = text.toByteArray(StandardCharsets.UTF_8)
        val out = ByteArrayOutputStream()
        out.write(encodeHeader(3, utf8.size.toLong()))
        out.write(utf8)
        return out.toByteArray()
    }

    fun encodeCanonicalMap(entries: List<Pair<ByteArray, ByteArray>>): ByteArray {
        val sorted = entries.sortedWith { a, b -> compareLexicographically(a.first, b.first) }
        val out = ByteArrayOutputStream()
        out.write(encodeHeader(5, sorted.size.toLong()))
        for ((k, v) in sorted) {
            out.write(k)
            out.write(v)
        }
        return out.toByteArray()
    }

    /**
     * COSE_Key for ECDSA P-256 (ES256):
     * { 1 (kty): 2 (EC2), 3 (alg): -7 (ES256), -1 (crv): 1 (P-256), -2 (x): bstr, -3 (y): bstr }
     */
    fun encodeCoseEs256PublicKey(x32: ByteArray, y32: ByteArray): ByteArray {
        require(x32.size == 32 && y32.size == 32) { "P-256 coordinates must be 32 bytes each" }
        return encodeCanonicalMap(
            listOf(
                encodeInt(1) to encodeInt(2),
                encodeInt(3) to encodeInt(-7),
                encodeInt(-1) to encodeInt(1),
                encodeInt(-2) to encodeBytes(x32),
                encodeInt(-3) to encodeBytes(y32),
            ),
        )
    }

    /**
     * WebAuthn "none" attestationObject:
     * { "fmt": "none", "attStmt": {}, "authData": <bstr> }
     */
    fun encodeNoneAttestationObject(authData: ByteArray): ByteArray {
        return encodeCanonicalMap(
            listOf(
                encodeText("fmt") to encodeText("none"),
                encodeText("attStmt") to encodeCanonicalMap(emptyList()),
                encodeText("authData") to encodeBytes(authData),
            ),
        )
    }

    private fun encodeHeader(majorType: Int, argument: Long): ByteArray {
        require(argument >= 0) { "Unsigned CBOR argument must be non-negative" }
        val mtBits = (majorType and 0x07) shl 5
        return when {
            argument < 24L -> byteArrayOf((mtBits or argument.toInt()).toByte())
            argument <= 0xFFL -> byteArrayOf(
                (mtBits or 24).toByte(),
                argument.toByte(),
            )
            argument <= 0xFFFFL -> byteArrayOf(
                (mtBits or 25).toByte(),
                ((argument shr 8) and 0xFF).toByte(),
                (argument and 0xFF).toByte(),
            )
            argument <= 0xFFFF_FFFFL -> byteArrayOf(
                (mtBits or 26).toByte(),
                ((argument shr 24) and 0xFF).toByte(),
                ((argument shr 16) and 0xFF).toByte(),
                ((argument shr 8) and 0xFF).toByte(),
                (argument and 0xFF).toByte(),
            )
            else -> throw IllegalArgumentException("Argument exceeds 32-bit CBOR support: $argument")
        }
    }

    private fun compareLexicographically(a: ByteArray, b: ByteArray): Int {
        // CTAP2 canonical CBOR sorts map keys bytewise unsigned (which matches length-first for same major type)
        val minLen = minOf(a.size, b.size)
        for (i in 0 until minLen) {
            val ua = a[i].toInt() and 0xFF
            val ub = b[i].toInt() and 0xFF
            if (ua != ub) return ua - ub
        }
        return a.size - b.size
    }
}

