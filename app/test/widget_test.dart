import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:app/core/network/local_network_info.dart';
import 'package:app/core/result/result.dart';
import 'package:app/features/pairing/data/datasources/pairing_native_datasource.dart';
import 'package:app/features/pairing/data/repositories/pairing_repository_impl.dart';
import 'package:app/features/pairing/domain/entities/pairing_entities.dart';
import 'package:app/features/vault/domain/entities/vault_status.dart';
import 'package:app/features/vault/domain/repositories/vault_repository.dart';
import 'package:app/features/vault/domain/usecases/vault_usecases.dart';
import 'package:app/features/vault/presentation/bloc/vault_bloc.dart';
import 'package:app/features/vault/presentation/pages/onboarding_page.dart';

class _FakeLocalNetworkInfo implements LocalNetworkInfo {
  @override
  Future<List<String>> getReachableIpv4Addresses() async => const ['127.0.0.1'];
}

class _FakePairingNativeDataSource implements PairingNativeDataSource {
  final String deviceName;
  static const String fixedSasCode = '482910';

  _FakePairingNativeDataSource({
    required this.deviceName,
  });

  @override
  Future<String> getDeviceName() async => deviceName;

  @override
  Future<({String sessionId, String senderPublicKeyB64Url})>
      startSenderSession() async {
    return (
      sessionId: 'sid-loopback-01',
      senderPublicKeyB64Url: 'sender-pub-key-b64url',
    );
  }

  @override
  Future<String> completeSenderHandshake({
    required String sessionId,
    required String receiverPublicKeyB64Url,
    required String peerDeviceName,
  }) async {
    return fixedSasCode;
  }

  @override
  Future<
      ({
        String nonceB64Url,
        String ciphertextB64Url,
        int accountsCount,
        double durationMs,
      })> exportEncryptedVault(String sessionId) async {
    return (
      nonceB64Url: 'bm9uY2UtMTItYnl0ZXM',
      ciphertextB64Url: 'Y2lwaGVydGV4dC1hbmQtdGFn',
      accountsCount: 3,
      durationMs: 18.4,
    );
  }

  @override
  Future<({String receiverPublicKeyB64Url, String sasCode})>
      startReceiverSession({
    required String sessionId,
    required String senderPublicKeyB64Url,
    required String senderDeviceName,
  }) async {
    return (
      receiverPublicKeyB64Url: 'receiver-pub-key-b64url',
      sasCode: fixedSasCode,
    );
  }

  @override
  Future<({int importedAccountsCount, double durationMs})> importEncryptedVault({
    required String sessionId,
    required String nonceB64Url,
    required String ciphertextB64Url,
  }) async {
    return (importedAccountsCount: 3, durationMs: 21.7);
  }

  @override
  Future<void> abortPairingSession() async {}

  @override
  Future<List<PairedDevice>> getPairedDevices() async => const [];
}

class _FakeVaultRepository implements VaultRepository {
  bool _initialized = false;

  @override
  Future<Result<VaultStatus>> getVaultStatus() async {
    return Success(
      VaultStatus(
        isInitialized: _initialized,
        vaultCredId: _initialized ? 'vault-demo01' : null,
        salt: 'seed-wrap-v1',
        isStrongBoxBacked: true,
        encryptedBlobBytes: _initialized ? 60 : 0,
        createdAt: _initialized ? DateTime(2026, 11, 26) : null,
        registeredAccountsCount: 1,
        biometricReady: true,
        providerEnabled: true,
      ),
    );
  }

  @override
  Future<Result<VaultStatus>> initializeVault() async {
    _initialized = true;
    return getVaultStatus();
  }

  @override
  Future<Result<VaultUnlockProbe>> verifyVaultUnlock() async {
    return const Success(
      VaultUnlockProbe(
        verified: true,
        unwrapMs: 2.1,
        deriveMs: 1.4,
        isStrongBoxBacked: true,
      ),
    );
  }

  @override
  Future<Result<void>> resetVault() async {
    _initialized = false;
    return const Success(null);
  }
}

void main() {
  test('PairingQrPayload round-trips vipp://pair URI accurately', () {
    const payload = PairingQrPayload(
      wsUrl: 'ws://192.168.43.1:51234/pair',
      sessionId: 'abc123def456',
      senderPublicKeyB64Url: 'BAbCdEf_123456',
      senderDeviceName: 'Pixel 8 Pro',
    );
    final encoded = payload.toUriString();
    final decoded = PairingQrPayload.tryParse(encoded);

    expect(decoded, equals(payload));
    expect(PairingQrPayload.tryParse('https://evil.example.com'), isNull);
  });

  test(
      'Loopback WebSocket pairing completes full ECDH + dual 6-digit SAS + encrypted vault transfer',
      () async {
    final senderRepo = PairingRepositoryImpl(
      nativeDataSource: _FakePairingNativeDataSource(deviceName: 'Device A'),
      networkInfo: _FakeLocalNetworkInfo(),
    );
    final receiverRepo = PairingRepositoryImpl(
      nativeDataSource: _FakePairingNativeDataSource(deviceName: 'Device B'),
      networkInfo: _FakeLocalNetworkInfo(),
    );

    final startRes = await senderRepo.startSenderHosting();
    expect(startRes.isSuccess, isTrue);
    final qrUri = senderRepo.currentSnapshot.qrPayload!.toUriString();

    final joinRes = await receiverRepo.joinAsReceiver(qrUri);
    expect(joinRes.isSuccess, isTrue);

    // Wait briefly for HELLO frame to arrive on Sender
    await Future<void>.delayed(const Duration(milliseconds: 80));

    expect(
      senderRepo.currentSnapshot.phase,
      equals(PairingPhase.awaitingSasConfirmation),
    );
    expect(
      receiverRepo.currentSnapshot.phase,
      equals(PairingPhase.awaitingSasConfirmation),
    );
    expect(
      senderRepo.currentSnapshot.sasCode,
      equals(receiverRepo.currentSnapshot.sasCode),
    );
    expect(senderRepo.currentSnapshot.formattedSasCode, equals('482 910'));

    // Both devices confirm matching 6-digit SAS code
    await receiverRepo.confirmSasMatch();
    await senderRepo.confirmSasMatch();

    await Future<void>.delayed(const Duration(milliseconds: 120));

    expect(senderRepo.currentSnapshot.phase, equals(PairingPhase.completed));
    expect(receiverRepo.currentSnapshot.phase, equals(PairingPhase.completed));
    expect(receiverRepo.currentSnapshot.transferredAccountsCount, equals(3));

    await senderRepo.cancelPairing();
    await receiverRepo.cancelPairing();
  });

  testWidgets('OnboardingPage renders Device A create and Device B import flows',
      (WidgetTester tester) async {
    final repo = _FakeVaultRepository();
    final bloc = VaultBloc(
      getVaultStatus: GetVaultStatusUseCase(repo),
      initializeVault: InitializeVaultUseCase(repo),
      verifyVaultUnlock: VerifyVaultUnlockUseCase(repo),
      resetVault: ResetVaultUseCase(repo),
    )..add(const VaultRefreshRequested());

    var importTapped = false;
    await tester.pumpWidget(
      MaterialApp(
        home: BlocProvider.value(
          value: bloc,
          child: OnboardingPage(
            onImportFromAnotherDevice: () => importTapped = true,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(
      find.text('Create New Hardware Vault (Device A)'),
      findsOneWidget,
    );
    final importFinder = find.text('Import Existing Vault via QR (Device B)');
    expect(importFinder, findsOneWidget);

    await tester.ensureVisible(importFinder);
    await tester.pumpAndSettle();
    await tester.tap(importFinder);
    await tester.pump();
    expect(importTapped, isTrue);

    await tester.runAsync(() => bloc.close());
  });
}
