import 'dart:async';
import 'package:equatable/equatable.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:app/core/usecase/usecase.dart';
import 'package:app/features/pairing/domain/entities/pairing_entities.dart';
import 'package:app/features/pairing/domain/repositories/pairing_repository.dart';
import 'package:app/features/pairing/domain/usecases/pairing_usecases.dart';

sealed class PairingEvent extends Equatable {
  const PairingEvent();

  @override
  List<Object?> get props => const [];
}

final class PairingHistoryRequested extends PairingEvent {
  const PairingHistoryRequested();
}

final class PairingStartSenderRequested extends PairingEvent {
  final String? preferredIp;
  const PairingStartSenderRequested({this.preferredIp});

  @override
  List<Object?> get props => [preferredIp];
}

final class PairingSelectIpRequested extends PairingEvent {
  final String ip;
  const PairingSelectIpRequested(this.ip);

  @override
  List<Object?> get props => [ip];
}

final class PairingJoinReceiverRequested extends PairingEvent {
  final String rawQrUri;
  const PairingJoinReceiverRequested(this.rawQrUri);

  @override
  List<Object?> get props => [rawQrUri];
}

final class PairingConfirmSasRequested extends PairingEvent {
  const PairingConfirmSasRequested();
}

final class PairingCancelRequested extends PairingEvent {
  final String? reason;
  const PairingCancelRequested({this.reason});

  @override
  List<Object?> get props => [reason];
}

final class _PairingSnapshotUpdated extends PairingEvent {
  final PairingSessionSnapshot snapshot;
  const _PairingSnapshotUpdated(this.snapshot);

  @override
  List<Object?> get props => [snapshot];
}

final class PairingState extends Equatable {
  final PairingSessionSnapshot session;
  final List<PairedDevice> history;

  const PairingState({
    this.session = const PairingSessionSnapshot(),
    this.history = const [],
  });

  PairingState copyWith({
    PairingSessionSnapshot? session,
    List<PairedDevice>? history,
  }) {
    return PairingState(
      session: session ?? this.session,
      history: history ?? this.history,
    );
  }

  @override
  List<Object?> get props => [session, history];
}

final class PairingBloc extends Bloc<PairingEvent, PairingState> {
  final PairingRepository repository;
  final StartSenderPairingUseCase startSender;
  final JoinReceiverPairingUseCase joinReceiver;
  final ConfirmSasMatchUseCase confirmSas;
  final CancelPairingUseCase cancelPairing;
  final GetPairedDevicesUseCase getPairedDevices;

  late final StreamSubscription<PairingSessionSnapshot> _sessionSub;

  PairingBloc({
    required this.repository,
    required this.startSender,
    required this.joinReceiver,
    required this.confirmSas,
    required this.cancelPairing,
    required this.getPairedDevices,
  }) : super(PairingState(session: repository.currentSnapshot)) {
    _sessionSub = repository.watchSession().listen((snap) {
      add(_PairingSnapshotUpdated(snap));
    });

    on<PairingHistoryRequested>(_onHistory);
    on<PairingStartSenderRequested>(_onStartSender);
    on<PairingSelectIpRequested>(_onSelectIp);
    on<PairingJoinReceiverRequested>(_onJoinReceiver);
    on<PairingConfirmSasRequested>(_onConfirmSas);
    on<PairingCancelRequested>(_onCancel);
    on<_PairingSnapshotUpdated>(_onSnapshotUpdated);
  }

  Future<void> _onHistory(
    PairingHistoryRequested event,
    Emitter<PairingState> emit,
  ) async {
    final res = await getPairedDevices(const NoParams());
    res.fold(
      onFailure: (_) {},
      onSuccess: (items) => emit(state.copyWith(history: items)),
    );
  }

  Future<void> _onStartSender(
    PairingStartSenderRequested event,
    Emitter<PairingState> emit,
  ) async {
    await startSender(event.preferredIp);
  }

  Future<void> _onSelectIp(
    PairingSelectIpRequested event,
    Emitter<PairingState> emit,
  ) async {
    await repository.selectSenderIp(event.ip);
  }

  Future<void> _onJoinReceiver(
    PairingJoinReceiverRequested event,
    Emitter<PairingState> emit,
  ) async {
    await joinReceiver(event.rawQrUri);
  }

  Future<void> _onConfirmSas(
    PairingConfirmSasRequested event,
    Emitter<PairingState> emit,
  ) async {
    await confirmSas(const NoParams());
  }

  Future<void> _onCancel(
    PairingCancelRequested event,
    Emitter<PairingState> emit,
  ) async {
    await cancelPairing(event.reason);
  }

  Future<void> _onSnapshotUpdated(
    _PairingSnapshotUpdated event,
    Emitter<PairingState> emit,
  ) async {
    emit(state.copyWith(session: event.snapshot));
    if (event.snapshot.phase == PairingPhase.completed) {
      final res = await getPairedDevices(const NoParams());
      res.fold(
        onFailure: (_) {},
        onSuccess: (items) => emit(state.copyWith(history: items)),
      );
    }
  }

  @override
  Future<void> close() async {
    await _sessionSub.cancel();
    return super.close();
  }
}
