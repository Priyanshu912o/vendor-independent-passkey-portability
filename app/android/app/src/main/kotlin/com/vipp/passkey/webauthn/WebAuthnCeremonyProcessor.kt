package com.vipp.passkey.webauthn

import com.vipp.passkey.crypto.Secp256r1KeyDeriver
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Pure WebAuthn Level 3 ceremony processor for Registration (create) and Authentication (get).
 */
object WebAuthnCeremonyProcessor {

    data class ParsedCreateRequest(
        val rpId: String,
        val rpName: String,
        val userId: ByteArray,
        val userName: String,
        val userDisplayName: String,
        val challengeB64Url: String,
        val excludeCredentialIdsB64Url: Set<String>,
    )

    data class ParsedGetRequest(
        val rpId: String,
        val challengeB64Url: String,
        val allowCredentialIdsB64Url: Set<String>,
    )

    data class RegistrationResult(
        val registrationResponseJson: String,
        val credentialIdB64Url: String,
        val rpId: String,
        val rpName: String,
        val userName: String,
        val userDisplayName: String,
        val userHandleB64Url: String,
        val deriveDurationMicros: Long,
    )

    data class AssertionResult(
        val authenticationResponseJson: String,
        val credentialIdB64Url: String,
        val rpId: String,
        val deriveDurationMicros: Long,
        val signDurationMicros: Long,
    )

    fun parseCreateRequest(requestJson: String): ParsedCreateRequest {
        val json = JSONObject(requestJson)
        val rp = json.getJSONObject("rp")
        val rpId = rp.optString("id", "").trim().lowercase()
        require(rpId.isNotEmpty()) { "Missing rp.id in PublicKeyCredentialCreationOptions" }
        val rpName = rp.optString("name", rpId)

        val user = json.getJSONObject("user")
        val userIdB64 = user.getString("id")
        val userIdBytes = Base64UrlCodec.decode(userIdB64)
        val userName = user.optString("name", "")
        val userDisplayName = user.optString("displayName", userName)

        val challengeB64Url = json.getString("challenge")
        require(challengeB64Url.isNotBlank()) { "Missing challenge" }

        // Ensure ES256 (-7) is accepted if pubKeyCredParams is specified
        val pubKeyCredParams = json.optJSONArray("pubKeyCredParams")
        if (pubKeyCredParams != null && pubKeyCredParams.length() > 0) {
            var supportsEs256 = false
            for (i in 0 until pubKeyCredParams.length()) {
                val item = pubKeyCredParams.getJSONObject(i)
                if (item.optString("type") == "public-key" && item.optInt("alg") == -7) {
                    supportsEs256 = true
                    break
                }
            }
            require(supportsEs256) { "Relying Party does not accept ES256 (alg -7)" }
        }

        val excluded = mutableSetOf<String>()
        val excludeArr = json.optJSONArray("excludeCredentials")
        if (excludeArr != null) {
            for (i in 0 until excludeArr.length()) {
                val id = excludeArr.getJSONObject(i).optString("id", "")
                if (id.isNotEmpty()) excluded.add(id)
            }
        }

        return ParsedCreateRequest(
            rpId = rpId,
            rpName = rpName,
            userId = userIdBytes,
            userName = userName,
            userDisplayName = userDisplayName,
            challengeB64Url = challengeB64Url,
            excludeCredentialIdsB64Url = excluded,
        )
    }

    fun parseGetRequest(requestJson: String): ParsedGetRequest {
        val json = JSONObject(requestJson)
        val rpId = json.optString("rpId", "").trim().lowercase()
        require(rpId.isNotEmpty()) { "Missing rpId in PublicKeyCredentialRequestOptions" }
        val challengeB64Url = json.getString("challenge")
        require(challengeB64Url.isNotBlank()) { "Missing challenge" }

        val allowed = mutableSetOf<String>()
        val allowArr = json.optJSONArray("allowCredentials")
        if (allowArr != null) {
            for (i in 0 until allowArr.length()) {
                val id = allowArr.getJSONObject(i).optString("id", "")
                if (id.isNotEmpty()) allowed.add(id)
            }
        }

        return ParsedGetRequest(
            rpId = rpId,
            challengeB64Url = challengeB64Url,
            allowCredentialIdsB64Url = allowed,
        )
    }

    fun processRegistration(
        seed: ByteArray,
        parsed: ParsedCreateRequest,
        origin: String,
        callingPackageName: String?,
        clientDataHashOverride: ByteArray?,
    ): RegistrationResult {
        val t0 = System.nanoTime()
        val derived = Secp256r1KeyDeriver.deriveSiteCredential(
            seed = seed,
            rpId = parsed.rpId,
            userHandle = parsed.userId,
        )
        val deriveMicros = (System.nanoTime() - t0) / 1_000L

        try {
            val credIdB64 = Base64UrlCodec.encode(derived.credentialId)
            val cosePublicKey = CborEncoder.encodeCoseEs256PublicKey(derived.publicX, derived.publicY)
            val authData = AuthenticatorDataBuilder.buildRegistrationAuthData(
                rpId = parsed.rpId,
                credentialId = derived.credentialId,
                cosePublicKey = cosePublicKey,
                userVerified = true,
            )
            val attestationObject = CborEncoder.encodeNoneAttestationObject(authData)

            val clientDataBytes = buildClientDataJson(
                type = "webauthn.create",
                challengeB64Url = parsed.challengeB64Url,
                origin = origin,
                androidPackageName = callingPackageName,
            )

            // SPKI DER encoding for getPublicKey() convenience field
            val spkiBytes = derived.publicKey.encoded

            val responseInner = JSONObject().apply {
                put("clientDataJSON", Base64UrlCodec.encode(clientDataBytes))
                put("attestationObject", Base64UrlCodec.encode(attestationObject))
                put("authenticatorData", Base64UrlCodec.encode(authData))
                put("publicKey", Base64UrlCodec.encode(spkiBytes))
                put("publicKeyAlgorithm", -7)
                put("transports", JSONArray().put("internal").put("hybrid"))
            }

            val root = JSONObject().apply {
                put("id", credIdB64)
                put("rawId", credIdB64)
                put("type", "public-key")
                put("authenticatorAttachment", "platform")
                put("response", responseInner)
                put("clientExtensionResults", JSONObject())
            }

            return RegistrationResult(
                registrationResponseJson = root.toString(),
                credentialIdB64Url = credIdB64,
                rpId = parsed.rpId,
                rpName = parsed.rpName,
                userName = parsed.userName,
                userDisplayName = parsed.userDisplayName,
                userHandleB64Url = Base64UrlCodec.encode(parsed.userId),
                deriveDurationMicros = deriveMicros,
            )
        } finally {
            derived.zeroizeSecret()
        }
    }

    fun processAssertion(
        seed: ByteArray,
        parsed: ParsedGetRequest,
        userHandleB64Url: String,
        origin: String,
        callingPackageName: String?,
        clientDataHashOverride: ByteArray?,
    ): AssertionResult {
        val userHandleBytes = Base64UrlCodec.decode(userHandleB64Url)

        val t0 = System.nanoTime()
        val derived = Secp256r1KeyDeriver.deriveSiteCredential(
            seed = seed,
            rpId = parsed.rpId,
            userHandle = userHandleBytes,
        )
        val deriveMicros = (System.nanoTime() - t0) / 1_000L

        try {
            val credIdB64 = Base64UrlCodec.encode(derived.credentialId)
            val authData = AuthenticatorDataBuilder.buildAssertionAuthData(
                rpId = parsed.rpId,
                userVerified = true,
            )

            val clientDataBytes = buildClientDataJson(
                type = "webauthn.get",
                challengeB64Url = parsed.challengeB64Url,
                origin = origin,
                androidPackageName = callingPackageName,
            )
            val clientDataHash = clientDataHashOverride
                ?: MessageDigest.getInstance("SHA-256").digest(clientDataBytes)

            val signedData = ByteArray(authData.size + clientDataHash.size)
            System.arraycopy(authData, 0, signedData, 0, authData.size)
            System.arraycopy(clientDataHash, 0, signedData, authData.size, clientDataHash.size)

            val signStart = System.nanoTime()
            val signatureDer = derived.signSha256(signedData)
            val signMicros = (System.nanoTime() - signStart) / 1_000L

            val responseInner = JSONObject().apply {
                put("clientDataJSON", Base64UrlCodec.encode(clientDataBytes))
                put("authenticatorData", Base64UrlCodec.encode(authData))
                put("signature", Base64UrlCodec.encode(signatureDer))
                put("userHandle", userHandleB64Url)
            }

            val root = JSONObject().apply {
                put("id", credIdB64)
                put("rawId", credIdB64)
                put("type", "public-key")
                put("authenticatorAttachment", "platform")
                put("response", responseInner)
                put("clientExtensionResults", JSONObject())
            }

            return AssertionResult(
                authenticationResponseJson = root.toString(),
                credentialIdB64Url = credIdB64,
                rpId = parsed.rpId,
                deriveDurationMicros = deriveMicros,
                signDurationMicros = signMicros,
            )
        } finally {
            derived.zeroizeSecret()
        }
    }

    fun buildClientDataJson(
        type: String,
        challengeB64Url: String,
        origin: String,
        androidPackageName: String?,
    ): ByteArray {
        val obj = JSONObject().apply {
            put("type", type)
            put("challenge", challengeB64Url)
            put("origin", origin)
            put("crossOrigin", false)
            if (!androidPackageName.isNullOrBlank()) {
                put("androidPackageName", androidPackageName)
            }
        }
        return obj.toString().toByteArray(StandardCharsets.UTF_8)
    }
}

