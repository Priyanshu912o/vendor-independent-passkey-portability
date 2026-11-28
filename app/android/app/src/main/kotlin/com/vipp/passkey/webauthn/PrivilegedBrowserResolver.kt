package com.vipp.passkey.webauthn

import android.content.Context
import android.content.pm.PackageManager
import androidx.credentials.provider.CallingAppInfo
import com.vipp.passkey.R
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Resolves WebAuthn origin and clientDataHash from Android Credential Manager's [CallingAppInfo].
 */
object PrivilegedBrowserResolver {

    private val KNOWN_BROWSER_PACKAGES = setOf(
        "com.brave.browser",
        "com.brave.browser_beta",
        "com.brave.browser_nightly",
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "org.chromium.chrome",
        "org.mozilla.firefox",
        "org.mozilla.fenix",
        "com.microsoft.emmx",
        "com.sec.android.app.sbrowser",
        "com.vivaldi.browser",
        "com.opera.browser",
        "com.mi.globalbrowser",
    )

    data class ResolvedCaller(
        val origin: String,
        val callingPackage: String?,
        val clientDataHashOverride: ByteArray?,
    )

    fun resolve(
        context: Context,
        callingAppInfo: CallingAppInfo,
        rpId: String,
        requestClientDataHash: ByteArray?,
    ): ResolvedCaller {
        if (callingAppInfo.isOriginPopulated()) {
            val allowlistJson = context.resources
                .openRawResource(R.raw.privileged_browsers)
                .bufferedReader(StandardCharsets.UTF_8)
                .use { it.readText() }

            val verifiedOrigin = try {
                callingAppInfo.getOrigin(allowlistJson)
            } catch (e: Exception) {
                if (callingAppInfo.packageName in KNOWN_BROWSER_PACKAGES) {
                    val dynamicJson = buildDynamicBrowserAllowlist(context, callingAppInfo)
                    try {
                        callingAppInfo.getOrigin(dynamicJson)
                    } catch (_: Exception) {
                        if (requestClientDataHash != null) {
                            "https://${rpId.trim().lowercase()}"
                        } else {
                            throw SecurityException("Browser origin check failed: ${e.message}", e)
                        }
                    }
                } else if (requestClientDataHash != null) {
                    "https://${rpId.trim().lowercase()}"
                } else {
                    throw SecurityException(
                        "Untrusted browser signature for package ${callingAppInfo.packageName}: ${e.message}",
                        e,
                    )
                }
            } ?: "https://${rpId.trim().lowercase()}"

            return ResolvedCaller(
                origin = verifiedOrigin,
                callingPackage = null,
                clientDataHashOverride = requestClientDataHash,
            )
        }

        // Native Android app caller -> derive android:apk-key-hash:<sha256_b64url>
        val pkgName = callingAppInfo.packageName
        val certBytes = extractCertBytes(context, callingAppInfo)
            ?: throw SecurityException("Unable to inspect signing certificate for $pkgName")

        val sha256 = MessageDigest.getInstance("SHA-256").digest(certBytes)
        val apkOrigin = "android:apk-key-hash:${Base64UrlCodec.encode(sha256)}"

        return ResolvedCaller(
            origin = apkOrigin,
            callingPackage = pkgName,
            clientDataHashOverride = null,
        )
    }

    private fun buildDynamicBrowserAllowlist(context: Context, callingAppInfo: CallingAppInfo): String {
        val certBytes = extractCertBytes(context, callingAppInfo)
            ?: throw SecurityException("Missing signing certificate for ${callingAppInfo.packageName}")
        val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
        val colonHex = digest.joinToString(":") { "%02X".format(it) }

        val sigObj = JSONObject()
            .put("build", "release")
            .put("cert_fingerprint_sha256", colonHex)
        val infoObj = JSONObject()
            .put("package_name", callingAppInfo.packageName)
            .put("signatures", JSONArray().put(sigObj))
        val appObj = JSONObject()
            .put("type", "android")
            .put("info", infoObj)
        return JSONObject().put("apps", JSONArray().put(appObj)).toString()
    }

    private fun extractCertBytes(context: Context, callingAppInfo: CallingAppInfo): ByteArray? {
        val pkgName = callingAppInfo.packageName
        return try {
            val pkgInfo = context.packageManager.getPackageInfo(
                pkgName,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
            )
            val signingInfo = pkgInfo.signingInfo
            val sigs = if (signingInfo != null) {
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
            } else {
                null
            }
            sigs?.firstOrNull()?.toByteArray()
        } catch (_: Exception) {
            null
        } ?: callingAppInfo.signingInfoCompat.signingCertificateHistory.firstOrNull()?.toByteArray()
    }
}
