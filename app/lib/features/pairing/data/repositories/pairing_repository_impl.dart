import 'dart:async';
import 'package:app/core/error/exception_mapper.dart';
import 'package:app/core/error/failures.dart';
import 'package:app/core/network/local_network_info.dart';
import 'package:app/core/result/result.dart';
import 'package:app/features/pairing/data/datasources/pairing_native_datasource.dart';
import 'package:app/features/pairing/data/datasources/websocket_pairing_transport.dart';
import 'package:app/features/pairing/domain/entities/pairing_entities.dart';
import 'package:app/features/pairing/domain/repositories/pairing_repository.dart';

final class PairingRepositoryImpl implements PairingRepository {
  final PairingNativeDataSource nativeDataSource;
  final LocalNetworkInfo networkInfo;
  final WebSocketPairingTransport transport;

  final StreamController<PairingSessionSnapshot> _controller =
      StreamController<PairingSessionSnapshot>.broadcast();

  PairingSessionSnapshot _snapshot = const PairingSessionSnapshot();
  String? _senderPubB64Url;
  String _ownDeviceName = 'Android Device';
  bool _localSasConfirmed = false;
  bool _peerSasConfirmed = false;
  bool _exportStarted = false;

  PairingRepositoryImpl({
    required this.nativeDataSource,
    required this.networkInfo,
    WebSocketPairingTransport? transport,
  }) : transport = transport ?? WebSocketPairingTransport();

  @override
  Stream<PairingSessionSnapshot> watchSession() => _controller.stream;

  @override
  PairingSessionSnapshot get currentSnapshot => _snapshot;

  void _emit(PairingSessionSnapshot next) {
    _snapshot = next;
    if (!_controller.isClosed) {
      _controller.add(next);
    }
  }

  @override
  Future<Result<PairingSessionSnapshot>> startSenderHosting({
    String? preferredIp,
  }) async {
    try {
      await _resetInternalState();
      _ownDeviceName = await nativeDataSource.getDeviceName();

      final ips = await networkInfo.getReachableIpv4Addresses();
      final chosenIp = preferredIp ??
          (ips.isNotEmpty ? ips.first : '127.0.0.1');

      final session = await nativeDataSource.startSenderSession();
      _senderPubB64Url = session.senderPublicKeyB64Url;

      final port = await transport.startServer(
        expectedSessionId: session.sessionId,
        onFrame: _handleIncomingFrameOnSender,
        onDisconnect: _handleUnexpectedDisconnect,
      );

      final qr = PairingQrPayload(
        wsUrl: 'ws://$chosenIp:$port/pair',
        sessionId: session.sessionId,
        senderPublicKeyB64Url: session.senderPublicKeyB64Url,
        senderDeviceName: _ownDeviceName,
      );

      final next = PairingSessionSnapshot(
        role: PairingRole.sender,
        phase: PairingPhase.hostingQr,
        sessionId: session.sessionId,
        availableIps: ips.isNotEmpty ? ips : const ['127.0.0.1'],
        selectedIp: chosenIp,
        listeningPort: port,
        qrPayload: qr,
      );
      _emit(next);
      return Success(next);
    } catch (e) {
      final failure = mapPlatformException(e);
      _emit(
        PairingSessionSnapshot(
          role: PairingRole.sender,
          phase: PairingPhase.failed,
          errorMessage: failure.message,
        ),
      );
      return Err(failure);
    }
  }

  @override
  Future<Result<PairingSessionSnapshot>> selectSenderIp(String ip) async {
    final port = _snapshot.listeningPort;
    final sid = _snapshot.sessionId;
    final apub = _senderPubB64Url;
    if (_snapshot.phase != PairingPhase.hostingQr ||
        port == null ||
        sid == null ||
        apub == null) {
      return const Err(ValidationFailure('QR session is not currently active.'));
    }

    final updatedQr = PairingQrPayload(
      wsUrl: 'ws://$ip:$port/pair',
      sessionId: sid,
      senderPublicKeyB64Url: apub,
      senderDeviceName: _ownDeviceName,
    );
    final next = _snapshot.copyWith(selectedIp: ip, qrPayload: updatedQr);
    _emit(next);
    return Success(next);
  }

  @override
  Future<Result<PairingSessionSnapshot>> joinAsReceiver(String rawQrUri) async {
    final parsed = PairingQrPayload.tryParse(rawQrUri);
    if (parsed == null) {
      return const Err(
        ValidationFailure('Invalid VIPP pairing QR code or URI.'),
      );
    }

    try {
      await _resetInternalState();
      _ownDeviceName = await nativeDataSource.getDeviceName();

      _emit(
        PairingSessionSnapshot(
          role: PairingRole.receiver,
          phase: PairingPhase.connectingToSender,
          sessionId: parsed.sessionId,
          peerDeviceName: parsed.senderDeviceName,
        ),
      );

      final receiverHandshake = await nativeDataSource.startReceiverSession(
        sessionId: parsed.sessionId,
        senderPublicKeyB64Url: parsed.senderPublicKeyB64Url,
        senderDeviceName: parsed.senderDeviceName,
      );

      await transport.connectToServer(
        wsUrl: parsed.wsUrl,
        sessionId: parsed.sessionId,
        onFrame: _handleIncomingFrameOnReceiver,
        onDisconnect: _handleUnexpectedDisconnect,
      );

      transport.sendFrame({
        'type': 'HELLO',
        'sessionId': parsed.sessionId,
        'receiverPublicKeyB64Url': receiverHandshake.receiverPublicKeyB64Url,
        'deviceName': _ownDeviceName,
      });

      final next = _snapshot.copyWith(
        phase: PairingPhase.awaitingSasConfirmation,
        sasCode: receiverHandshake.sasCode,
      );
      _emit(next);
      return Success(next);
    } catch (e) {
      await _resetInternalState();
      final failure = e is Failure
          ? e
          : PairingTransportFailure('Could not connect to peer: $e');
      _emit(
        PairingSessionSnapshot(
          role: PairingRole.receiver,
          phase: PairingPhase.failed,
          errorMessage: failure.message,
        ),
      );
      return Err(failure);
    }
  }

  @override
  Future<Result<void>> confirmSasMatch() async {
    if (_snapshot.phase != PairingPhase.awaitingSasConfirmation) {
      return const Err(
        ValidationFailure('Session is not awaiting SAS verification.'),
      );
    }

    try {
      _localSasConfirmed = true;
      transport.sendFrame({'type': 'SAS_CONFIRMED'});

      if (_snapshot.role == PairingRole.sender) {
        if (_peerSasConfirmed) {
          await _triggerSenderVaultExport();
        } else {
          _emit(
            _snapshot.copyWith(
              phase: PairingPhase.waitingForPeerSasConfirmation,
            ),
          );
        }
      } else {
        _emit(
          _snapshot.copyWith(
            phase: PairingPhase.waitingForPeerSasConfirmation,
          ),
        );
      }
      return const Success(null);
    } catch (e) {
      final failure = mapPlatformException(e);
      await cancelPairing(reason: failure.message);
      return Err(failure);
    }
  }

  @override
  Future<Result<void>> cancelPairing({String? reason}) async {
    try {
      if (transport.isConnected) {
        try {
          transport.sendFrame({
            'type': 'ABORT',
            'reason': reason ?? 'Cancelled by user',
          });
        } catch (_) {}
      }
      await _resetInternalState();
      if (reason != null) {
        _emit(
          PairingSessionSnapshot(
            phase: PairingPhase.failed,
            errorMessage: reason,
          ),
        );
      } else {
        _emit(const PairingSessionSnapshot());
      }
      return const Success(null);
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }

  @override
  Future<Result<List<PairedDevice>>> getPairedDevices() async {
    try {
      return Success(await nativeDataSource.getPairedDevices());
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }

  Future<void> _handleIncomingFrameOnSender(Map<String, dynamic> frame) async {
    final type = frame['type'] as String? ?? '';
    final sid = _snapshot.sessionId;
    if (sid == null) return;

    try {
      switch (type) {
        case 'HELLO':
          final receiverPub = frame['receiverPublicKeyB64Url'] as String? ?? '';
          final peerName = frame['deviceName'] as String? ?? 'Device B';
          final sasCode = await nativeDataSource.completeSenderHandshake(
            sessionId: sid,
            receiverPublicKeyB64Url: receiverPub,
            peerDeviceName: peerName,
          );
          _emit(
            _snapshot.copyWith(
              phase: PairingPhase.awaitingSasConfirmation,
              peerDeviceName: peerName,
              sasCode: sasCode,
            ),
          );

        case 'SAS_CONFIRMED':
          _peerSasConfirmed = true;
          if (_localSasConfirmed) {
            await _triggerSenderVaultExport();
          }

        case 'PAIR_ACK':
          final imported = (frame['importedCount'] as num?)?.toInt() ??
              _snapshot.transferredAccountsCount ??
              0;
          _emit(
            _snapshot.copyWith(
              phase: PairingPhase.completed,
              transferredAccountsCount: imported,
            ),
          );
          await transport.close();

        case 'ABORT':
          final reason = frame['reason'] as String? ?? 'Peer aborted pairing';
          await _resetInternalState();
          _emit(
            PairingSessionSnapshot(
              role: PairingRole.sender,
              phase: PairingPhase.failed,
              errorMessage: reason,
            ),
          );
      }
    } catch (e) {
      final failure = mapPlatformException(e);
      await cancelPairing(reason: failure.message);
    }
  }

  Future<void> _triggerSenderVaultExport() async {
    if (_exportStarted) return;
    _exportStarted = true;
    final sid = _snapshot.sessionId!;

    _emit(_snapshot.copyWith(phase: PairingPhase.transferringVault));
    final exported = await nativeDataSource.exportEncryptedVault(sid);

    transport.sendFrame({
      'type': 'ENCRYPTED_VAULT',
      'nonceB64Url': exported.nonceB64Url,
      'ciphertextB64Url': exported.ciphertextB64Url,
      'accountsCount': exported.accountsCount,
    });

    _emit(
      _snapshot.copyWith(
        transferredAccountsCount: exported.accountsCount,
        durationMs: exported.durationMs,
      ),
    );
  }

  Future<void> _handleIncomingFrameOnReceiver(Map<String, dynamic> frame) async {
    final type = frame['type'] as String? ?? '';
    final sid = _snapshot.sessionId;
    if (sid == null) return;

    try {
      switch (type) {
        case 'SAS_CONFIRMED':
          _peerSasConfirmed = true;

        case 'ENCRYPTED_VAULT':
          if (!_localSasConfirmed) {
            await cancelPairing(
              reason: 'Security violation: vault received before SAS confirmation.',
            );
            return;
          }
          _emit(_snapshot.copyWith(phase: PairingPhase.transferringVault));

          final nonce = frame['nonceB64Url'] as String? ?? '';
          final ct = frame['ciphertextB64Url'] as String? ?? '';
          final imported = await nativeDataSource.importEncryptedVault(
            sessionId: sid,
            nonceB64Url: nonce,
            ciphertextB64Url: ct,
          );

          transport.sendFrame({
            'type': 'PAIR_ACK',
            'success': true,
            'importedCount': imported.importedAccountsCount,
          });

          _emit(
            _snapshot.copyWith(
              phase: PairingPhase.completed,
              transferredAccountsCount: imported.importedAccountsCount,
              durationMs: imported.durationMs,
            ),
          );
          await transport.close();

        case 'ABORT':
          final reason = frame['reason'] as String? ?? 'Sender aborted pairing';
          await _resetInternalState();
          _emit(
            PairingSessionSnapshot(
              role: PairingRole.receiver,
              phase: PairingPhase.failed,
              errorMessage: reason,
            ),
          );
      }
    } catch (e) {
      final failure = mapPlatformException(e);
      await cancelPairing(reason: failure.message);
    }
  }

  void _handleUnexpectedDisconnect(String? reason) {
    if (_snapshot.phase == PairingPhase.completed ||
        _snapshot.phase == PairingPhase.idle ||
        _snapshot.phase == PairingPhase.failed) {
      return;
    }
    unawaited(_resetInternalState());
    _emit(
      _snapshot.copyWith(
        phase: PairingPhase.failed,
        errorMessage: 'Local connection closed before transfer completed.',
      ),
    );
  }

  Future<void> _resetInternalState() async {
    _localSasConfirmed = false;
    _peerSasConfirmed = false;
    _exportStarted = false;
    _senderPubB64Url = null;
    await transport.close();
    try {
      await nativeDataSource.abortPairingSession();
    } catch (_) {}
  }
}

