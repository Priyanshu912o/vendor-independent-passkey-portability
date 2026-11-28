import 'package:equatable/equatable.dart';

final class CryptoBenchmarkReport extends Equatable {
  final int iterations;
  final double prfHmacMs;
  final double aesGcmUnwrapMs;
  final double unwrapTotalMs;
  final double hkdfDeriveMs;
  final double ecdsaSignMs;
  final double totalCeremonyMs;
  final double casperReferenceLoginOverheadMs;
  final int encryptedVaultBytes;
  final bool isStrongBoxBacked;

  const CryptoBenchmarkReport({
    required this.iterations,
    required this.prfHmacMs,
    required this.aesGcmUnwrapMs,
    required this.unwrapTotalMs,
    required this.hkdfDeriveMs,
    required this.ecdsaSignMs,
    required this.totalCeremonyMs,
    required this.casperReferenceLoginOverheadMs,
    required this.encryptedVaultBytes,
    required this.isStrongBoxBacked,
  });

  String toMarkdownReport() {
    return '''
| Metric | VIPP Prototype (Avg of $iterations runs) | CASPER Baseline (USENIX '25) |
| :--- | :--- | :--- |
| Keystore PRF HMAC (`chip_secret`) | ${prfHmacMs.toStringAsFixed(3)} ms | — |
| AES-256-GCM Seed Unwrap | ${aesGcmUnwrapMs.toStringAsFixed(3)} ms | — |
| HKDF-SHA256 + P-256 Key Derivation | ${hkdfDeriveMs.toStringAsFixed(3)} ms | 224.000 ms (PBKDF2) |
| ECDSA P-256 (`ES256`) Sign | ${ecdsaSignMs.toStringAsFixed(3)} ms | — |
| **Total Login Ceremony Overhead** | **${totalCeremonyMs.toStringAsFixed(3)} ms** | **+${casperReferenceLoginOverheadMs.toStringAsFixed(1)} ms** |
| **Persistent Vault Storage** | **$encryptedVaultBytes bytes (local, 0 cloud)** | **~13.86 GB / 1M users (cloud)** |
| **Hardware Security Module** | **${isStrongBoxBacked ? "StrongBox SE" : "Hardware TEE"}** | Cloud PMS + Client |
''';
  }

  @override
  List<Object?> get props => [
        iterations,
        prfHmacMs,
        aesGcmUnwrapMs,
        unwrapTotalMs,
        hkdfDeriveMs,
        ecdsaSignMs,
        totalCeremonyMs,
        casperReferenceLoginOverheadMs,
        encryptedVaultBytes,
        isStrongBoxBacked,
      ];
}

final class CeremonyTelemetry extends Equatable {
  final String operation;
  final String rpIdOrPeer;
  final double unwrapMs;
  final double deriveMs;
  final double signOrTransferMs;
  final double totalMs;
  final DateTime timestamp;

  const CeremonyTelemetry({
    required this.operation,
    required this.rpIdOrPeer,
    required this.unwrapMs,
    required this.deriveMs,
    required this.signOrTransferMs,
    required this.totalMs,
    required this.timestamp,
  });

  @override
  List<Object?> get props => [
        operation,
        rpIdOrPeer,
        unwrapMs,
        deriveMs,
        signOrTransferMs,
        totalMs,
        timestamp,
      ];
}

