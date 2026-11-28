import 'package:app/core/error/exception_mapper.dart';
import 'package:app/core/result/result.dart';
import 'package:app/features/credentials/data/datasources/credential_native_datasource.dart';
import 'package:app/features/credentials/domain/entities/passkey_account.dart';
import 'package:app/features/credentials/domain/repositories/credential_repository.dart';

final class CredentialRepositoryImpl implements CredentialRepository {
  final CredentialNativeDataSource dataSource;
  const CredentialRepositoryImpl(this.dataSource);

  @override
  Future<Result<List<PasskeyAccount>>> getRegisteredPasskeys() async {
    try {
      return Success(await dataSource.getRegisteredPasskeys());
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }

  @override
  Future<Result<void>> deletePasskeyMetadata(String credentialIdB64Url) async {
    try {
      await dataSource.deletePasskeyMetadata(credentialIdB64Url);
      return const Success(null);
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }

  @override
  Future<Result<bool>> isProviderEnabled() async {
    try {
      return Success(await dataSource.isProviderEnabled());
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }

  @override
  Future<Result<void>> openProviderSettings() async {
    try {
      await dataSource.openProviderSettings();
      return const Success(null);
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }
}

