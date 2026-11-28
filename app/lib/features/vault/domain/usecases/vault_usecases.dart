import 'package:app/core/result/result.dart';
import 'package:app/core/usecase/usecase.dart';
import 'package:app/features/vault/domain/entities/vault_status.dart';
import 'package:app/features/vault/domain/repositories/vault_repository.dart';

final class GetVaultStatusUseCase implements UseCase<VaultStatus, NoParams> {
  final VaultRepository repository;
  const GetVaultStatusUseCase(this.repository);

  @override
  Future<Result<VaultStatus>> call(NoParams params) =>
      repository.getVaultStatus();
}

final class InitializeVaultUseCase implements UseCase<VaultStatus, NoParams> {
  final VaultRepository repository;
  const InitializeVaultUseCase(this.repository);

  @override
  Future<Result<VaultStatus>> call(NoParams params) =>
      repository.initializeVault();
}

final class VerifyVaultUnlockUseCase
    implements UseCase<VaultUnlockProbe, NoParams> {
  final VaultRepository repository;
  const VerifyVaultUnlockUseCase(this.repository);

  @override
  Future<Result<VaultUnlockProbe>> call(NoParams params) =>
      repository.verifyVaultUnlock();
}

final class ResetVaultUseCase implements UseCase<void, NoParams> {
  final VaultRepository repository;
  const ResetVaultUseCase(this.repository);

  @override
  Future<Result<void>> call(NoParams params) => repository.resetVault();
}

