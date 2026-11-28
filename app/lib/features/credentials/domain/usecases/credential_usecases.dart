import 'package:app/core/result/result.dart';
import 'package:app/core/usecase/usecase.dart';
import 'package:app/features/credentials/domain/entities/passkey_account.dart';
import 'package:app/features/credentials/domain/repositories/credential_repository.dart';

final class GetRegisteredPasskeysUseCase
    implements UseCase<List<PasskeyAccount>, NoParams> {
  final CredentialRepository repository;
  const GetRegisteredPasskeysUseCase(this.repository);

  @override
  Future<Result<List<PasskeyAccount>>> call(NoParams params) =>
      repository.getRegisteredPasskeys();
}

final class DeletePasskeyMetadataUseCase implements UseCase<void, String> {
  final CredentialRepository repository;
  const DeletePasskeyMetadataUseCase(this.repository);

  @override
  Future<Result<void>> call(String credentialIdB64Url) =>
      repository.deletePasskeyMetadata(credentialIdB64Url);
}

final class CheckProviderEnabledUseCase implements UseCase<bool, NoParams> {
  final CredentialRepository repository;
  const CheckProviderEnabledUseCase(this.repository);

  @override
  Future<Result<bool>> call(NoParams params) => repository.isProviderEnabled();
}

final class OpenProviderSettingsUseCase implements UseCase<void, NoParams> {
  final CredentialRepository repository;
  const OpenProviderSettingsUseCase(this.repository);

  @override
  Future<Result<void>> call(NoParams params) =>
      repository.openProviderSettings();
}

