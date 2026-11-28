import 'package:flutter/services.dart';
import 'package:app/features/pairing/domain/entities/pairing_entities.dart';

abstract interface class PairingNativeDataSource {
  Future<String> getDeviceName();
  Future<({String sessionId, String senderPublicKeyB64Url})> startSenderSession();
  Future<String> completeSenderHandshake({
    required String sessionId,
    required String receiverPublicKeyB64Url,
    required String peerDeviceName,
  });
  Future<({String nonceB64Url, String ciphertextB64Url, int accountsCount, double durationMs})>
      exportEncryptedVault(String sessionId);

  Future<({String receiverPublicKeyB64Url, String sasCode})> startReceiverSession({
    required String sessionId,
    required String senderPublicKeyB64Url,
    required String senderDeviceName,
  });
  Future<({int importedAccountsCount, double durationMs})> importEncryptedVault({
    required String sessionId,
    required String nonceB64Url,
    required String ciphertextB64Url,
  });

  Future<void> abortPairingSession();
  Future<List<PairedDevice>> getPairedDevices();
}

final class PairingNativeDataSourceImpl implements PairingNativeDataSource {
  final MethodChannel channel;
  const PairingNativeDataSourceImpl(this.channel);

  @override
  Future<String> getDeviceName() async {
    return await channel.invokeMethod<String>('getDeviceName') ??
        'Android Device';
  }

  @override
  Future<({String sessionId, String senderPublicKeyB64Url})>
      startSenderSession() async {
    final map =
        await channel.invokeMapMethod<String, dynamic>('startSenderSession') ??
            const {};
    return (
      sessionId: map['sessionId'] as String,
      senderPublicKeyB64Url: map['senderPublicKeyB64Url'] as String,
    );
  }

  @override
  Future<String> completeSenderHandshake({
    required String sessionId,
    required String receiverPublicKeyB64Url,
    required String peerDeviceName,
  }) async {
    final map = await channel
            .invokeMapMethod<String, dynamic>('completeSenderHandshake', {
          'sessionId': sessionId,
          'receiverPublicKeyB64Url': receiverPublicKeyB64Url,
          'peerDeviceName': peerDeviceName,
        }) ??
        const {};
    return map['sasCode'] as String;
  }

  @override
  Future<
      ({
        String nonceB64Url,
        String ciphertextB64Url,
        int accountsCount,
        double durationMs,
      })> exportEncryptedVault(String sessionId) async {
    final map = await channel.invokeMapMethod<String, dynamic>(
          'exportEncryptedVault',
          {'sessionId': sessionId},
        ) ??
        const {};
    return (
      nonceB64Url: map['nonceB64Url'] as String,
      ciphertextB64Url: map['ciphertextB64Url'] as String,
      accountsCount: (map['accountsCount'] as num?)?.toInt() ?? 0,
      durationMs: (map['durationMs'] as num?)?.toDouble() ?? 0.0,
    );
  }

  @override
  Future<({String receiverPublicKeyB64Url, String sasCode})>
      startReceiverSession({
    required String sessionId,
    required String senderPublicKeyB64Url,
    required String senderDeviceName,
  }) async {
    final map = await channel
            .invokeMapMethod<String, dynamic>('startReceiverSession', {
          'sessionId': sessionId,
          'senderPublicKeyB64Url': senderPublicKeyB64Url,
          'senderDeviceName': senderDeviceName,
        }) ??
        const {};
    return (
      receiverPublicKeyB64Url: map['receiverPublicKeyB64Url'] as String,
      sasCode: map['sasCode'] as String,
    );
  }

  @override
  Future<({int importedAccountsCount, double durationMs})> importEncryptedVault({
    required String sessionId,
    required String nonceB64Url,
    required String ciphertextB64Url,
  }) async {
    final map = await channel
            .invokeMapMethod<String, dynamic>('importEncryptedVault', {
          'sessionId': sessionId,
          'nonceB64Url': nonceB64Url,
          'ciphertextB64Url': ciphertextB64Url,
        }) ??
        const {};
    return (
      importedAccountsCount:
          (map['importedAccountsCount'] as num?)?.toInt() ?? 0,
      durationMs: (map['durationMs'] as num?)?.toDouble() ?? 0.0,
    );
  }

  @override
  Future<void> abortPairingSession() async {
    await channel.invokeMethod<bool>('abortPairingSession');
  }

  @override
  Future<List<PairedDevice>> getPairedDevices() async {
    final raw =
        await channel.invokeListMethod<dynamic>('getPairedDevices') ?? const [];
    return raw.map((item) {
      final map = Map<String, dynamic>.from(item as Map);
      return PairedDevice(
        sessionId: map['sessionId'] as String? ?? '',
        peerDeviceName: map['peerDeviceName'] as String? ?? 'Android Device',
        role: map['role'] as String? ?? 'sender',
        sasCode: map['sasCode'] as String? ?? '000000',
        durationMs: (map['durationMs'] as num?)?.toDouble() ?? 0.0,
        pairedAt: DateTime.fromMillisecondsSinceEpoch(
          (map['pairedAtEpochMs'] as num?)?.toInt() ?? 0,
        ),
      );
    }).toList();
  }
}

