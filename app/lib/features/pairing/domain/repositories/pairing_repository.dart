import 'package:app/core/result/result.dart';
import 'package:app/features/pairing/domain/entities/pairing_entities.dart';

abstract interface class PairingRepository {
  Stream<PairingSessionSnapshot> watchSession();
  PairingSessionSnapshot get currentSnapshot;

  Future<Result<PairingSessionSnapshot>> startSenderHosting({String? preferredIp});
  Future<Result<PairingSessionSnapshot>> selectSenderIp(String ip);
  Future<Result<PairingSessionSnapshot>> joinAsReceiver(String rawQrUri);
  Future<Result<void>> confirmSasMatch();
  Future<Result<void>> cancelPairing({String? reason});
  Future<Result<List<PairedDevice>>> getPairedDevices();
}

