package com.vipp.passkey.crypto

import com.vipp.passkey.crypto.MemoryZeroizer.zeroize
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.min

/**
 * RFC 5869 HMAC-based Extract-and-Expand Key Derivation Function (HKDF-SHA256).
 */
object HkdfSha256 {
    private const val HMAC_ALG = "HmacSHA256"
    private const val HASH_LEN = 32

    fun extract(salt: ByteArray?, ikm: ByteArray): ByteArray {
        require(ikm.isNotEmpty()) { "IKM must not be empty" }
        val actualSalt = if (salt == null || salt.isEmpty()) ByteArray(HASH_LEN) else salt
        val mac = Mac.getInstance(HMAC_ALG)
        mac.init(SecretKeySpec(actualSalt, HMAC_ALG))
        return mac.doFinal(ikm)
    }

    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(prk.size >= HASH_LEN) { "PRK must be at least $HASH_LEN bytes" }
        require(length in 1..(255 * HASH_LEN)) { "Invalid output length: $length" }

        val mac = Mac.getInstance(HMAC_ALG)
        mac.init(SecretKeySpec(prk, HMAC_ALG))

        val okm = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1

        try {
            while (offset < length) {
                mac.reset()
                mac.update(t)
                mac.update(info)
                mac.update(counter.toByte())
                val nextT = mac.doFinal()
                t.zeroize()
                t = nextT

                val toCopy = min(HASH_LEN, length - offset)
                System.arraycopy(t, 0, okm, offset, toCopy)
                offset += toCopy
                counter++
            }
            return okm
        } finally {
            t.zeroize()
        }
    }

    fun deriveKey(ikm: ByteArray, salt: ByteArray?, info: ByteArray, length: Int): ByteArray {
        val prk = extract(salt, ikm)
        try {
            return expand(prk, info, length)
        } finally {
            prk.zeroize()
        }
    }
}

