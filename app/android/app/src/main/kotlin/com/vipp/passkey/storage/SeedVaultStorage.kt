package com.vipp.passkey.storage

import android.content.Context
import com.vipp.passkey.crypto.AesGcmCipher
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.UUID

/**
 * Persists the 60-byte hardware-wrapped master seed (`encrypted_seed.bin`)
 * and non-secret vault metadata (`vault_header.json`).
 */
class SeedVaultStorage(context: Context) {
    private val vaultDir = File(context.noBackupFilesDir, "vipp_vault").apply { mkdirs() }
    private val seedFile = File(vaultDir, "encrypted_seed.bin")
    private val headerFile = File(vaultDir, "vault_header.json")

    companion object {
        const val DEFAULT_PRF_SALT = "seed-wrap-v1"
        private val lock = Any()
    }

    data class VaultHeader(
        val vaultCredId: String,
        val salt: String,
        val isStrongBoxBacked: Boolean,
        val createdAtEpochMs: Long,
        val encryptedBlobBytes: Int,
    )

    fun isInitialized(): Boolean = synchronized(lock) {
        seedFile.exists() &&
            seedFile.length() == AesGcmCipher.ENCRYPTED_SEED_BLOB_BYTES.toLong() &&
            headerFile.exists()
    }

    fun readHeader(): VaultHeader? = synchronized(lock) {
        if (!isInitialized()) return null
        val json = JSONObject(headerFile.readText(StandardCharsets.UTF_8))
        VaultHeader(
            vaultCredId = json.optString("vaultCredId", ""),
            salt = json.optString("salt", DEFAULT_PRF_SALT),
            isStrongBoxBacked = json.optBoolean("isStrongBoxBacked", false),
            createdAtEpochMs = json.optLong("createdAtEpochMs", 0L),
            encryptedBlobBytes = seedFile.length().toInt(),
        )
    }

    fun readEncryptedSeedBlob(): ByteArray = synchronized(lock) {
        check(isInitialized()) { "Seed vault is not initialized on this device" }
        seedFile.readBytes()
    }

    fun saveEncryptedSeed(
        encryptedBlob60: ByteArray,
        salt: String = DEFAULT_PRF_SALT,
        isStrongBoxBacked: Boolean,
    ): VaultHeader = synchronized(lock) {
        require(encryptedBlob60.size == AesGcmCipher.ENCRYPTED_SEED_BLOB_BYTES) {
            "Expected ${AesGcmCipher.ENCRYPTED_SEED_BLOB_BYTES}-byte encrypted seed blob"
        }
        val tmpSeed = File(vaultDir, "encrypted_seed.bin.tmp")
        tmpSeed.writeBytes(encryptedBlob60)
        if (!tmpSeed.renameTo(seedFile)) {
            seedFile.writeBytes(encryptedBlob60)
            tmpSeed.delete()
        }

        val header = VaultHeader(
            vaultCredId = "vault-" + UUID.randomUUID().toString().take(8),
            salt = salt,
            isStrongBoxBacked = isStrongBoxBacked,
            createdAtEpochMs = System.currentTimeMillis(),
            encryptedBlobBytes = encryptedBlob60.size,
        )

        val headerJson = JSONObject().apply {
            put("vaultCredId", header.vaultCredId)
            put("salt", header.salt)
            put("isStrongBoxBacked", header.isStrongBoxBacked)
            put("createdAtEpochMs", header.createdAtEpochMs)
        }
        val tmpHeader = File(vaultDir, "vault_header.json.tmp")
        tmpHeader.writeText(headerJson.toString(2), StandardCharsets.UTF_8)
        if (!tmpHeader.renameTo(headerFile)) {
            headerFile.writeText(headerJson.toString(2), StandardCharsets.UTF_8)
            tmpHeader.delete()
        }

        header
    }

    fun wipeVault() = synchronized(lock) {
        if (seedFile.exists()) seedFile.delete()
        if (headerFile.exists()) headerFile.delete()
    }
}

