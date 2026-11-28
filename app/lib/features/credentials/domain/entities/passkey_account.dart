import 'package:equatable/equatable.dart';

final class PasskeyAccount extends Equatable {
  final String credentialIdB64Url;
  final String rpId;
  final String rpName;
  final String userName;
  final String userDisplayName;
  final String userHandleB64Url;
  final DateTime createdAt;
  final DateTime lastUsedAt;

  const PasskeyAccount({
    required this.credentialIdB64Url,
    required this.rpId,
    required this.rpName,
    required this.userName,
    required this.userDisplayName,
    required this.userHandleB64Url,
    required this.createdAt,
    required this.lastUsedAt,
  });

  String get shortCredId => credentialIdB64Url.length > 14
      ? '${credentialIdB64Url.substring(0, 8)}…${credentialIdB64Url.substring(credentialIdB64Url.length - 6)}'
      : credentialIdB64Url;

  @override
  List<Object?> get props => [
        credentialIdB64Url,
        rpId,
        rpName,
        userName,
        userDisplayName,
        userHandleB64Url,
        createdAt,
        lastUsedAt,
      ];
}

