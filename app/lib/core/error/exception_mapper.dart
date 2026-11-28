import 'package:flutter/services.dart';
import 'package:app/core/error/failures.dart';

Failure mapPlatformException(Object error) {
  if (error is PlatformException) {
    return switch (error.code) {
      'BIOMETRIC_CANCELLED' => BiometricCancelledFailure(
          error.message ?? 'Biometric prompt was cancelled.',
        ),
      'TAMPER_DETECTED' => TamperDetectedFailure(
          error.message ?? 'AES-GCM authentication tag mismatch.',
        ),
      _ => NativeVaultFailure(
          error.message ?? 'Native platform operation failed (${error.code}).',
        ),
    };
  }
  return NativeVaultFailure(error.toString());
}

