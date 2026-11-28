import 'package:flutter/services.dart';
import 'package:app/features/credentials/domain/entities/passkey_account.dart';

abstract interface class CredentialNativeDataSource {
  Future<List<PasskeyAccount>> getRegisteredPasskeys();
  Future<void> deletePasskeyMetadata(String credentialIdB64Url);
  Future<bool> isProviderEnabled();
  Future<void> openProviderSettings();
}

final class CredentialNativeDataSourceImpl
    implements CredentialNativeDataSource {
  final MethodChannel channel;
  const CredentialNativeDataSourceImpl(this.channel);

  @override
  Future<List<PasskeyAccount>> getRegisteredPasskeys() async {
    final rawList =
        await channel.invokeListMethod<dynamic>('getRegisteredPasskeys') ??
            const [];
    return rawList.map((item) {
      final map = Map<String, dynamic>.from(item as Map);
      return PasskeyAccount(
        credentialIdB64Url: map['credentialIdB64Url'] as String? ?? '',
        rpId: map['rpId'] as String? ?? '',
        rpName: map['rpName'] as String? ?? '',
        userName: map['userName'] as String? ?? '',
        userDisplayName: map['userDisplayName'] as String? ?? '',
        userHandleB64Url: map['userHandleB64Url'] as String? ?? '',
        createdAt: DateTime.fromMillisecondsSinceEpoch(
          (map['createdAtEpochMs'] as num?)?.toInt() ?? 0,
        ),
        lastUsedAt: DateTime.fromMillisecondsSinceEpoch(
          (map['lastUsedAtEpochMs'] as num?)?.toInt() ?? 0,
        ),
      );
    }).toList();
  }

  @override
  Future<void> deletePasskeyMetadata(String credentialIdB64Url) async {
    await channel.invokeMethod<bool>('deletePasskeyMetadata', {
      'credentialIdB64Url': credentialIdB64Url,
    });
  }

  @override
  Future<bool> isProviderEnabled() async {
    return await channel.invokeMethod<bool>('isProviderEnabled') ?? false;
  }

  @override
  Future<void> openProviderSettings() async {
    await channel.invokeMethod<bool>('openProviderSettings');
  }
}

