package com.vipp.passkey.provider

import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.util.Log

/**
 * Lightweight AutofillService allowing Android 14+ (API 34–36) to register VIPP Passkey
 * as the user's primary "Preferred service" (`autofill_service` + `credential_service_primary`),
 * which is required for Chromium / Brave ("Autofill using another service") to route WebAuthn
 * ceremonies to VIPP instead of Google Password Manager.
 */
class VippAutofillService : AutofillService() {

    override fun onConnected() {
        super.onConnected()
        Log.i("VIPP_CredProvider", "VippAutofillService connected as primary preferred service")
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        // Passkey discovery and WebAuthn ceremonies are handled via SeedCredentialProviderService.
        callback.onSuccess(null)
    }

    override fun onSaveRequest(
        request: SaveRequest,
        callback: SaveCallback,
    ) {
        callback.onSuccess()
    }
}

