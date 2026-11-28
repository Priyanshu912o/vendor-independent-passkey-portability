import 'package:equatable/equatable.dart';

sealed class Failure extends Equatable {
  final String message;

  const Failure(this.message);

  @override
  List<Object?> get props => [message];
}

final class NativeVaultFailure extends Failure {
  const NativeVaultFailure(super.message);
}

final class BiometricCancelledFailure extends Failure {
  const BiometricCancelledFailure([
    super.message = 'Biometric authentication was cancelled or failed.',
  ]);
}

final class TamperDetectedFailure extends Failure {
  const TamperDetectedFailure([
    super.message =
        'Cryptographic integrity check failed (AES-GCM authentication tag mismatch).',
  ]);
}

final class PairingTransportFailure extends Failure {
  const PairingTransportFailure(super.message);
}

final class ValidationFailure extends Failure {
  const ValidationFailure(super.message);
}

