import 'package:app/core/result/result.dart';
import 'package:app/features/credentials/domain/entities/passkey_account.dart';

abstract interface class CredentialRepository {
  Future<Result<List<PasskeyAccount>>> getRegisteredPasskeys();
  Future<Result<void>> deletePasskeyMetadata(String credentialIdB64Url);
  Future<Result<bool>> isProviderEnabled();
  Future<Result<void>> openProviderSettings();
}

