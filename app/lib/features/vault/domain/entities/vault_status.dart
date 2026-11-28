import 'package:equatable/equatable.dart';

final class VaultStatus extends Equatable {
  final bool isInitialized;
  final String? vaultCredId;
  final String salt;
  final bool isStrongBoxBacked;
  final int encryptedBlobBytes;
  final DateTime? createdAt;
  final int registeredAccountsCount;
  final bool biometricReady;
  final bool providerEnabled;

  const VaultStatus({
    required this.isInitialized,
    required this.vaultCredId,
    required this.salt,
    required this.isStrongBoxBacked,
    required this.encryptedBlobBytes,
    required this.createdAt,
    required this.registeredAccountsCount,
    required this.biometricReady,
    required this.providerEnabled,
  });

  String get hardwareBackingLabel =>
      isStrongBoxBacked ? 'StrongBox SE' : 'Hardware TEE';

  @override
  List<Object?> get props => [
        isInitialized,
        vaultCredId,
        salt,
        isStrongBoxBacked,
        encryptedBlobBytes,
        createdAt,
        registeredAccountsCount,
        biometricReady,
        providerEnabled,
      ];
}

final class VaultUnlockProbe extends Equatable {
  final bool verified;
  final double unwrapMs;
  final double deriveMs;
  final bool isStrongBoxBacked;

  const VaultUnlockProbe({
    required this.verified,
    required this.unwrapMs,
    required this.deriveMs,
    required this.isStrongBoxBacked,
  });

  @override
  List<Object?> get props => [verified, unwrapMs, deriveMs, isStrongBoxBacked];
}

