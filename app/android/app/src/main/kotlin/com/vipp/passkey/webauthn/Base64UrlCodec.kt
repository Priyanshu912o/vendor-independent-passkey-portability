package com.vipp.passkey.webauthn

import java.util.Base64

object Base64UrlCodec {
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()

    fun encode(bytes: ByteArray): String = encoder.encodeToString(bytes)

    fun decode(value: String): ByteArray {
        val normalized = value.trim()
            .replace('+', '-')
            .replace('/', '_')
            .trimEnd('=')
        return decoder.decode(normalized)
    }
}

