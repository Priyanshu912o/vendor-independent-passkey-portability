import 'package:app/core/result/result.dart';
import 'package:app/features/vault/domain/entities/vault_status.dart';

abstract interface class VaultRepository {
  Future<Result<VaultStatus>> getVaultStatus();
  Future<Result<VaultStatus>> initializeVault();
  Future<Result<VaultUnlockProbe>> verifyVaultUnlock();
  Future<Result<void>> resetVault();
}

