package com.vipp.passkey.storage

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets

/**
 * Atomic JSON store for non-secret WebAuthn account metadata, paired device logs,
 * and ceremony latency telemetry shared between CredentialProviderService and MainActivity.
 */
class AccountMetadataStore(context: Context) {
    private val storeDir = File(context.noBackupFilesDir, "vipp_metadata").apply { mkdirs() }
    private val accountsFile = File(storeDir, "accounts.json")
    private val devicesFile = File(storeDir, "paired_devices.json")
    private val telemetryFile = File(storeDir, "telemetry.json")

    companion object {
        private val lock = Any()
    }

    data class PasskeyAccountRecord(
        val credentialIdB64Url: String,
        val rpId: String,
        val rpName: String,
        val userName: String,
        val userDisplayName: String,
        val userHandleB64Url: String,
        val createdAtEpochMs: Long,
        val lastUsedAtEpochMs: Long,
    ) {
        fun toJson(): JSONObject = JSONObject().apply {
            put("credentialIdB64Url", credentialIdB64Url)
            put("rpId", rpId)
            put("rpName", rpName)
            put("userName", userName)
            put("userDisplayName", userDisplayName)
            put("userHandleB64Url", userHandleB64Url)
            put("createdAtEpochMs", createdAtEpochMs)
            put("lastUsedAtEpochMs", lastUsedAtEpochMs)
        }

        fun toMap(): Map<String, Any> = mapOf(
            "credentialIdB64Url" to credentialIdB64Url,
            "rpId" to rpId,
            "rpName" to rpName,
            "userName" to userName,
            "userDisplayName" to userDisplayName,
            "userHandleB64Url" to userHandleB64Url,
            "createdAtEpochMs" to createdAtEpochMs,
            "lastUsedAtEpochMs" to lastUsedAtEpochMs,
        )

        companion object {
            fun fromJson(obj: JSONObject) = PasskeyAccountRecord(
                credentialIdB64Url = obj.getString("credentialIdB64Url"),
                rpId = obj.getString("rpId"),
                rpName = obj.optString("rpName", obj.getString("rpId")),
                userName = obj.optString("userName", ""),
                userDisplayName = obj.optString("userDisplayName", ""),
                userHandleB64Url = obj.getString("userHandleB64Url"),
                createdAtEpochMs = obj.optLong("createdAtEpochMs", 0L),
                lastUsedAtEpochMs = obj.optLong("lastUsedAtEpochMs", 0L),
            )
        }
    }

    data class PairedDeviceRecord(
        val sessionId: String,
        val peerDeviceName: String,
        val role: String, // "sender" or "receiver"
        val sasCode: String,
        val durationMs: Double,
        val pairedAtEpochMs: Long,
    ) {
        fun toJson(): JSONObject = JSONObject().apply {
            put("sessionId", sessionId)
            put("peerDeviceName", peerDeviceName)
            put("role", role)
            put("sasCode", sasCode)
            put("durationMs", durationMs)
            put("pairedAtEpochMs", pairedAtEpochMs)
        }

        fun toMap(): Map<String, Any> = mapOf(
            "sessionId" to sessionId,
            "peerDeviceName" to peerDeviceName,
            "role" to role,
            "sasCode" to sasCode,
            "durationMs" to durationMs,
            "pairedAtEpochMs" to pairedAtEpochMs,
        )

        companion object {
            fun fromJson(obj: JSONObject) = PairedDeviceRecord(
                sessionId = obj.optString("sessionId", ""),
                peerDeviceName = obj.optString("peerDeviceName", "Android Device"),
                role = obj.optString("role", "sender"),
                sasCode = obj.optString("sasCode", "000000"),
                durationMs = obj.optDouble("durationMs", 0.0),
                pairedAtEpochMs = obj.optLong("pairedAtEpochMs", 0L),
            )
        }
    }

    data class TelemetryRecord(
        val operation: String, // "register" | "login" | "pair_send" | "pair_receive"
        val rpIdOrPeer: String,
        val unwrapMs: Double,
        val deriveMs: Double,
        val signOrTransferMs: Double,
        val totalMs: Double,
        val timestampEpochMs: Long,
    ) {
        fun toJson(): JSONObject = JSONObject().apply {
            put("operation", operation)
            put("rpIdOrPeer", rpIdOrPeer)
            put("unwrapMs", unwrapMs)
            put("deriveMs", deriveMs)
            put("signOrTransferMs", signOrTransferMs)
            put("totalMs", totalMs)
            put("timestampEpochMs", timestampEpochMs)
        }

        fun toMap(): Map<String, Any> = mapOf(
            "operation" to operation,
            "rpIdOrPeer" to rpIdOrPeer,
            "unwrapMs" to unwrapMs,
            "deriveMs" to deriveMs,
            "signOrTransferMs" to signOrTransferMs,
            "totalMs" to totalMs,
            "timestampEpochMs" to timestampEpochMs,
        )

        companion object {
            fun fromJson(obj: JSONObject) = TelemetryRecord(
                operation = obj.optString("operation", "login"),
                rpIdOrPeer = obj.optString("rpIdOrPeer", ""),
                unwrapMs = obj.optDouble("unwrapMs", 0.0),
                deriveMs = obj.optDouble("deriveMs", 0.0),
                signOrTransferMs = obj.optDouble("signOrTransferMs", 0.0),
                totalMs = obj.optDouble("totalMs", 0.0),
                timestampEpochMs = obj.optLong("timestampEpochMs", 0L),
            )
        }
    }

    fun listAccounts(): List<PasskeyAccountRecord> = synchronized(lock) {
        if (!accountsFile.exists()) return emptyList()
        val arr = JSONArray(accountsFile.readText(StandardCharsets.UTF_8))
        buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                add(PasskeyAccountRecord.fromJson(arr.getJSONObject(i)))
            }
        }.sortedByDescending { it.lastUsedAtEpochMs }
    }

    fun findAccountsForRp(rpId: String, allowCredentialIds: Set<String> = emptySet()): List<PasskeyAccountRecord> {
        val norm = rpId.trim().lowercase()
        return listAccounts().filter { record ->
            record.rpId == norm &&
                (allowCredentialIds.isEmpty() || allowCredentialIds.contains(record.credentialIdB64Url))
        }
    }

    fun upsertAccount(record: PasskeyAccountRecord) = synchronized(lock) {
        val current = listAccounts().toMutableList()
        val idx = current.indexOfFirst { it.credentialIdB64Url == record.credentialIdB64Url }
        if (idx >= 0) {
            current[idx] = record
        } else {
            current.add(record)
        }
        writeJsonArrayAtomically(accountsFile, JSONArray(current.map { it.toJson() }))
    }

    fun mergeImportedAccounts(imported: List<PasskeyAccountRecord>) = synchronized(lock) {
        val byCredId = listAccounts().associateBy { it.credentialIdB64Url }.toMutableMap()
        for (item in imported) {
            val existing = byCredId[item.credentialIdB64Url]
            if (existing == null || item.lastUsedAtEpochMs > existing.lastUsedAtEpochMs) {
                byCredId[item.credentialIdB64Url] = item
            }
        }
        writeJsonArrayAtomically(accountsFile, JSONArray(byCredId.values.map { it.toJson() }))
    }

    fun touchAccountUsage(credentialIdB64Url: String) = synchronized(lock) {
        val updated = listAccounts().map {
            if (it.credentialIdB64Url == credentialIdB64Url) {
                it.copy(lastUsedAtEpochMs = System.currentTimeMillis())
            } else {
                it
            }
        }
        writeJsonArrayAtomically(accountsFile, JSONArray(updated.map { it.toJson() }))
    }

    fun deleteAccount(credentialIdB64Url: String) = synchronized(lock) {
        val filtered = listAccounts().filterNot { it.credentialIdB64Url == credentialIdB64Url }
        writeJsonArrayAtomically(accountsFile, JSONArray(filtered.map { it.toJson() }))
    }

    fun listPairedDevices(): List<PairedDeviceRecord> = synchronized(lock) {
        if (!devicesFile.exists()) return emptyList()
        val arr = JSONArray(devicesFile.readText(StandardCharsets.UTF_8))
        buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                add(PairedDeviceRecord.fromJson(arr.getJSONObject(i)))
            }
        }.sortedByDescending { it.pairedAtEpochMs }
    }

    fun recordPairedDevice(record: PairedDeviceRecord) = synchronized(lock) {
        val current = listPairedDevices().toMutableList()
        current.add(0, record)
        writeJsonArrayAtomically(devicesFile, JSONArray(current.take(50).map { it.toJson() }))
    }

    fun listTelemetry(): List<TelemetryRecord> = synchronized(lock) {
        if (!telemetryFile.exists()) return emptyList()
        val arr = JSONArray(telemetryFile.readText(StandardCharsets.UTF_8))
        buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                add(TelemetryRecord.fromJson(arr.getJSONObject(i)))
            }
        }.sortedByDescending { it.timestampEpochMs }
    }

    fun appendTelemetry(record: TelemetryRecord) = synchronized(lock) {
        val current = listTelemetry().toMutableList()
        current.add(0, record)
        writeJsonArrayAtomically(telemetryFile, JSONArray(current.take(100).map { it.toJson() }))
    }

    fun wipeAll() = synchronized(lock) {
        if (accountsFile.exists()) accountsFile.delete()
        if (devicesFile.exists()) devicesFile.delete()
        if (telemetryFile.exists()) telemetryFile.delete()
    }

    private fun writeJsonArrayAtomically(target: File, jsonArray: JSONArray) {
        val tmp = File(storeDir, "${target.name}.tmp")
        val content = jsonArray.toString(2)
        tmp.writeText(content, StandardCharsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(content, StandardCharsets.UTF_8)
            tmp.delete()
        }
    }
}

