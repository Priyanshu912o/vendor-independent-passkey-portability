import 'package:flutter/services.dart';
import 'package:app/core/error/exception_mapper.dart';
import 'package:app/core/result/result.dart';
import 'package:app/features/vault/domain/entities/vault_status.dart';
import 'package:app/features/vault/domain/repositories/vault_repository.dart';

abstract interface class VaultNativeDataSource {
  Future<VaultStatus> getVaultStatus();
  Future<VaultStatus> initializeVault();
  Future<VaultUnlockProbe> verifyVaultUnlock();
  Future<void> resetVault();
}

final class VaultNativeDataSourceImpl implements VaultNativeDataSource {
  final MethodChannel channel;

  const VaultNativeDataSourceImpl(this.channel);

  @override
  Future<VaultStatus> getVaultStatus() async {
    final raw =
        await channel.invokeMapMethod<String, dynamic>('getVaultStatus');
    return _mapVaultStatus(raw ?? const {});
  }

  @override
  Future<VaultStatus> initializeVault() async {
    final raw =
        await channel.invokeMapMethod<String, dynamic>('initializeVault');
    return _mapVaultStatus(raw ?? const {});
  }

  @override
  Future<VaultUnlockProbe> verifyVaultUnlock() async {
    final raw =
        await channel.invokeMapMethod<String, dynamic>('verifyVaultUnlock');
    final map = raw ?? const <String, dynamic>{};
    return VaultUnlockProbe(
      verified: map['verified'] as bool? ?? false,
      unwrapMs: (map['unwrapMs'] as num?)?.toDouble() ?? 0.0,
      deriveMs: (map['deriveMs'] as num?)?.toDouble() ?? 0.0,
      isStrongBoxBacked: map['isStrongBoxBacked'] as bool? ?? false,
    );
  }

  @override
  Future<void> resetVault() async {
    await channel.invokeMethod<bool>('resetVault');
  }

  VaultStatus _mapVaultStatus(Map<String, dynamic> map) {
    final createdMs = (map['createdAtEpochMs'] as num?)?.toInt() ?? 0;
    return VaultStatus(
      isInitialized: map['isInitialized'] as bool? ?? false,
      vaultCredId: map['vaultCredId'] as String?,
      salt: map['salt'] as String? ?? 'seed-wrap-v1',
      isStrongBoxBacked: map['isStrongBoxBacked'] as bool? ?? false,
      encryptedBlobBytes: (map['encryptedBlobBytes'] as num?)?.toInt() ?? 0,
      createdAt: createdMs > 0
          ? DateTime.fromMillisecondsSinceEpoch(createdMs)
          : null,
      registeredAccountsCount:
          (map['registeredAccountsCount'] as num?)?.toInt() ?? 0,
      biometricReady: map['biometricReady'] as bool? ?? false,
      providerEnabled: map['providerEnabled'] as bool? ?? false,
    );
  }
}

final class VaultRepositoryImpl implements VaultRepository {
  final VaultNativeDataSource dataSource;

  const VaultRepositoryImpl(this.dataSource);

  @override
  Future<Result<VaultStatus>> getVaultStatus() async {
    try {
      return Success(await dataSource.getVaultStatus());
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }

  @override
  Future<Result<VaultStatus>> initializeVault() async {
    try {
      return Success(await dataSource.initializeVault());
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }

  @override
  Future<Result<VaultUnlockProbe>> verifyVaultUnlock() async {
    try {
      return Success(await dataSource.verifyVaultUnlock());
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }

  @override
  Future<Result<void>> resetVault() async {
    try {
      await dataSource.resetVault();
      return const Success(null);
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }
}

