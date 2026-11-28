package com.vipp.passkey

import com.vipp.passkey.crypto.AesGcmCipher
import com.vipp.passkey.crypto.EcdhSasEngine
import com.vipp.passkey.crypto.HkdfSha256
import com.vipp.passkey.crypto.Secp256r1KeyDeriver
import com.vipp.passkey.webauthn.AuthenticatorDataBuilder
import com.vipp.passkey.webauthn.Base64UrlCodec
import com.vipp.passkey.webauthn.CborEncoder
import com.vipp.passkey.webauthn.WebAuthnCeremonyProcessor
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.Signature
import javax.crypto.AEADBadTagException

class CryptoAndWebAuthnTest {

    @Test
    fun hkdfSha256_matchesRfc5869TestCase1() {
        val ikm = ByteArray(22) { 0x0b.toByte() }
        val salt = byteArrayOf(
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        )
        val info = byteArrayOf(
            0xf0.toByte(), 0xf1.toByte(), 0xf2.toByte(), 0xf3.toByte(), 0xf4.toByte(),
            0xf5.toByte(), 0xf6.toByte(), 0xf7.toByte(), 0xf8.toByte(), 0xf9.toByte(),
        )

        val okm = HkdfSha256.deriveKey(ikm, salt, info, 42)
        val expectedHex =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        assertEquals(expectedHex, okm.joinToString("") { "%02x".format(it) })
    }

    @Test
    fun secp256r1KeyDeriver_isDeterministicAndDomainSeparated() {
        val seed = ByteArray(32) { idx -> (idx + 1).toByte() }
        val user1 = "user-priyanshu".toByteArray(StandardCharsets.UTF_8)
        val user2 = "user-mahendra".toByteArray(StandardCharsets.UTF_8)

        val ghA = Secp256r1KeyDeriver.deriveSiteCredential(seed, "github.com", user1)
        val ghB = Secp256r1KeyDeriver.deriveSiteCredential(seed, "GITHUB.COM ", user1)
        val ig = Secp256r1KeyDeriver.deriveSiteCredential(seed, "instagram.com", user1)
        val ghOtherAccount = Secp256r1KeyDeriver.deriveSiteCredential(seed, "github.com", user2)

        // Device A and Device B with same SEED + rpId + userHandle derive identical keys & credentialIds
        assertArrayEquals(ghA.privateScalarBytes, ghB.privateScalarBytes)
        assertArrayEquals(ghA.publicX, ghB.publicX)
        assertArrayEquals(ghA.publicY, ghB.publicY)
        assertArrayEquals(ghA.credentialId, ghB.credentialId)

        // Different domains or different accounts yield unrelated keys
        assertFalse(ghA.publicX.contentEquals(ig.publicX))
        assertFalse(ghA.credentialId.contentEquals(ig.credentialId))
        assertFalse(ghA.publicX.contentEquals(ghOtherAccount.publicX))

        // Verify ECDSA P-256 signature round-trip with JCA
        val challenge = "random-challenge-91ff0234".toByteArray(StandardCharsets.UTF_8)
        val sig = ghA.signSha256(challenge)
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(ghB.publicKey)
        verifier.update(challenge)
        assertTrue(verifier.verify(sig))
    }

    @Test
    fun aesGcmCipher_produces60ByteEnvelopeAndRejectsTampering() {
        val seed = AesGcmCipher.generateMasterSeed()
        val wrappingKey = ByteArray(32) { (0xA0 + it).toByte() }

        val blob = AesGcmCipher.encryptSeedAtRest(seed, wrappingKey)
        assertEquals(60, blob.size)

        val recovered = AesGcmCipher.decryptSeedAtRest(blob, wrappingKey)
        assertArrayEquals(seed, recovered)

        // Flip 1 bit in ciphertext -> must fail GCM authentication tag check
        val tampered = blob.copyOf()
        tampered[20] = (tampered[20].toInt() xor 0x01).toByte()
        try {
            AesGcmCipher.decryptSeedAtRest(tampered, wrappingKey)
            fail("Expected AEADBadTagException on tampered ciphertext")
        } catch (_: AEADBadTagException) {
            // Expected
        }
    }

    @Test
    fun ecdhSasEngine_derivesMatchingSessionKeyAnd6DigitSasAndDetectsMitm() {
        val sid = EcdhSasEngine.generateSessionIdHex()
        val alice = EcdhSasEngine.generateEphemeralKeyPair()
        val bob = EcdhSasEngine.generateEphemeralKeyPair()

        val aliceSecrets = EcdhSasEngine.deriveSessionSecrets(
            ownPrivateKey = alice.privateKey,
            peerPublicUncompressed = bob.publicKeyUncompressed,
            senderPublicUncompressed = alice.publicKeyUncompressed,
            receiverPublicUncompressed = bob.publicKeyUncompressed,
            sessionId = sid,
        )
        val bobSecrets = EcdhSasEngine.deriveSessionSecrets(
            ownPrivateKey = bob.privateKey,
            peerPublicUncompressed = alice.publicKeyUncompressed,
            senderPublicUncompressed = alice.publicKeyUncompressed,
            receiverPublicUncompressed = bob.publicKeyUncompressed,
            sessionId = sid,
        )

        assertArrayEquals(aliceSecrets.sessionKey, bobSecrets.sessionKey)
        assertEquals(6, aliceSecrets.sasCode6Digits.length)
        assertEquals(aliceSecrets.sasCode6Digits, bobSecrets.sasCode6Digits)

        // Active MITM substituting Mallory's key yields a mismatched session key & SAS
        val mallory = EcdhSasEngine.generateEphemeralKeyPair()
        val mitmAlice = EcdhSasEngine.deriveSessionSecrets(
            ownPrivateKey = alice.privateKey,
            peerPublicUncompressed = mallory.publicKeyUncompressed,
            senderPublicUncompressed = alice.publicKeyUncompressed,
            receiverPublicUncompressed = mallory.publicKeyUncompressed,
            sessionId = sid,
        )
        val mitmBob = EcdhSasEngine.deriveSessionSecrets(
            ownPrivateKey = bob.privateKey,
            peerPublicUncompressed = mallory.publicKeyUncompressed,
            senderPublicUncompressed = mallory.publicKeyUncompressed,
            receiverPublicUncompressed = bob.publicKeyUncompressed,
            sessionId = sid,
        )
        assertFalse(mitmAlice.sessionKey.contentEquals(mitmBob.sessionKey))
        assertNotEquals(mitmAlice.sasCode6Digits, mitmBob.sasCode6Digits)
    }

    @Test
    fun webAuthnCeremony_registersAndVerifiesAssertionAcrossDevices() {
        val sharedSeed = AesGcmCipher.generateMasterSeed()
        val userIdB64 = Base64UrlCodec.encode("uid-42".toByteArray(StandardCharsets.UTF_8))

        val createOptionsJson = """
            {
              "rp": { "id": "github.com", "name": "GitHub" },
              "user": { "id": "$userIdB64", "name": "priyanshu", "displayName": "Priyanshu Sharma" },
              "challenge": "dGVzdC1jaGFsbGVuZ2UtcmVn",
              "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }]
            }
        """.trimIndent()

        // Device A registers
        val parsedCreate = WebAuthnCeremonyProcessor.parseCreateRequest(createOptionsJson)
        val regResult = WebAuthnCeremonyProcessor.processRegistration(
            seed = sharedSeed,
            parsed = parsedCreate,
            origin = "https://github.com",
            callingPackageName = null,
            clientDataHashOverride = null,
        )

        val regJson = JSONObject(regResult.registrationResponseJson)
        assertEquals("public-key", regJson.getString("type"))
        val authDataReg = Base64UrlCodec.decode(
            regJson.getJSONObject("response").getString("authenticatorData"),
        )
        // Check flags byte = 0x5D (UP | UV | BE | BS | AT) and signCount = 0
        assertEquals(0x5D, authDataReg[32].toInt() and 0xFF)
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), authDataReg.copyOfRange(33, 37))

        // Device B (holding identical sharedSeed) signs a fresh login challenge
        val getOptionsJson = """
            {
              "rpId": "github.com",
              "challenge": "ZnJlc2gtbG9naW4tY2hhbGxlbmdl"
            }
        """.trimIndent()
        val parsedGet = WebAuthnCeremonyProcessor.parseGetRequest(getOptionsJson)
        val assertResult = WebAuthnCeremonyProcessor.processAssertion(
            seed = sharedSeed,
            parsed = parsedGet,
            userHandleB64Url = regResult.userHandleB64Url,
            origin = "https://github.com",
            callingPackageName = null,
            clientDataHashOverride = null,
        )

        assertEquals(regResult.credentialIdB64Url, assertResult.credentialIdB64Url)
        val assertJson = JSONObject(assertResult.authenticationResponseJson)
        val respObj = assertJson.getJSONObject("response")
        val authDataAssert = Base64UrlCodec.decode(respObj.getString("authenticatorData"))
        val clientDataBytes = Base64UrlCodec.decode(respObj.getString("clientDataJSON"))
        val signatureDer = Base64UrlCodec.decode(respObj.getString("signature"))

        // Check flags byte = 0x1D (UP | UV | BE | BS)
        assertEquals(0x1D, authDataAssert[32].toInt() and 0xFF)

        // Verify signature using public key originally registered on Device A
        val derivedOnRpCheck = Secp256r1KeyDeriver.deriveSiteCredential(
            seed = sharedSeed,
            rpId = "github.com",
            userHandle = Base64UrlCodec.decode(userIdB64),
        )
        val clientDataHash = MessageDigest.getInstance("SHA-256").digest(clientDataBytes)
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(derivedOnRpCheck.publicKey)
        verifier.update(authDataAssert + clientDataHash)
        assertTrue(verifier.verify(signatureDer))

        // Also ensure canonical CBOR COSE_Key starts with map(5) = 0xA5 and sorted keys 1, 3, -1, -2, -3
        val cose = CborEncoder.encodeCoseEs256PublicKey(derivedOnRpCheck.publicX, derivedOnRpCheck.publicY)
        assertEquals(0xA5, cose[0].toInt() and 0xFF)
        assertEquals(0x01, cose[1].toInt() and 0xFF)
    }
}

