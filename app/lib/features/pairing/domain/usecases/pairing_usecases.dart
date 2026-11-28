import 'package:app/core/result/result.dart';
import 'package:app/core/usecase/usecase.dart';
import 'package:app/features/pairing/domain/entities/pairing_entities.dart';
import 'package:app/features/pairing/domain/repositories/pairing_repository.dart';

final class StartSenderPairingUseCase
    implements UseCase<PairingSessionSnapshot, String?> {
  final PairingRepository repository;
  const StartSenderPairingUseCase(this.repository);

  @override
  Future<Result<PairingSessionSnapshot>> call(String? preferredIp) =>
      repository.startSenderHosting(preferredIp: preferredIp);
}

final class JoinReceiverPairingUseCase
    implements UseCase<PairingSessionSnapshot, String> {
  final PairingRepository repository;
  const JoinReceiverPairingUseCase(this.repository);

  @override
  Future<Result<PairingSessionSnapshot>> call(String rawQrUri) =>
      repository.joinAsReceiver(rawQrUri);
}

final class ConfirmSasMatchUseCase implements UseCase<void, NoParams> {
  final PairingRepository repository;
  const ConfirmSasMatchUseCase(this.repository);

  @override
  Future<Result<void>> call(NoParams params) => repository.confirmSasMatch();
}

final class CancelPairingUseCase implements UseCase<void, String?> {
  final PairingRepository repository;
  const CancelPairingUseCase(this.repository);

  @override
  Future<Result<void>> call(String? reason) =>
      repository.cancelPairing(reason: reason);
}

final class GetPairedDevicesUseCase
    implements UseCase<List<PairedDevice>, NoParams> {
  final PairingRepository repository;
  const GetPairedDevicesUseCase(this.repository);

  @override
  Future<Result<List<PairedDevice>>> call(NoParams params) =>
      repository.getPairedDevices();
}

