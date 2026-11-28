package com.vipp.passkey.webauthn

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Builds W3C WebAuthn §6.1 Authenticator Data (`authData`).
 */
object AuthenticatorDataBuilder {
    const val FLAG_UP = 0x01 // User Present (bit 0)
    const val FLAG_UV = 0x04 // User Verified (bit 2)
    const val FLAG_BE = 0x08 // Backup Eligible / Portable (bit 3)
    const val FLAG_BS = 0x10 // Backup State / Portable (bit 4)
    const val FLAG_AT = 0x40 // Attested Credential Data Included (bit 6)

    private val ZERO_AAGUID = ByteArray(16) // 00000000-0000-0000-0000-000000000000 for "none" attestation

    fun buildRegistrationAuthData(
        rpId: String,
        credentialId: ByteArray,
        cosePublicKey: ByteArray,
        userVerified: Boolean = true,
    ): ByteArray {
        require(credentialId.size in 16..1023) { "Invalid credentialId length: ${credentialId.size}" }
        val rpIdHash = MessageDigest.getInstance("SHA-256")
            .digest(rpId.trim().lowercase().toByteArray(StandardCharsets.UTF_8))

        var flags = FLAG_UP or FLAG_BE or FLAG_BS or FLAG_AT
        if (userVerified) {
            flags = flags or FLAG_UV
        }

        val out = ByteArrayOutputStream()
        out.write(rpIdHash) // 32 bytes
        out.write(flags) // 1 byte (0x5D when UV=true)
        out.write(ByteBuffer.allocate(4).putInt(0).array()) // signCount = 0 (4 bytes BE)
        out.write(ZERO_AAGUID) // 16 bytes
        out.write(ByteBuffer.allocate(2).putShort(credentialId.size.toShort()).array()) // 2 bytes BE
        out.write(credentialId)
        out.write(cosePublicKey)
        return out.toByteArray()
    }

    fun buildAssertionAuthData(
        rpId: String,
        userVerified: Boolean = true,
    ): ByteArray {
        val rpIdHash = MessageDigest.getInstance("SHA-256")
            .digest(rpId.trim().lowercase().toByteArray(StandardCharsets.UTF_8))

        var flags = FLAG_UP or FLAG_BE or FLAG_BS
        if (userVerified) {
            flags = flags or FLAG_UV
        }

        val out = ByteArrayOutputStream(37)
        out.write(rpIdHash) // 32 bytes
        out.write(flags) // 1 byte (0x1D when UV=true)
        out.write(ByteBuffer.allocate(4).putInt(0).array()) // signCount = 0 (4 bytes BE)
        return out.toByteArray()
    }
}

