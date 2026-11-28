import 'package:equatable/equatable.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:app/core/usecase/usecase.dart';
import 'package:app/features/vault/domain/entities/vault_status.dart';
import 'package:app/features/vault/domain/usecases/vault_usecases.dart';

sealed class VaultEvent extends Equatable {
  const VaultEvent();

  @override
  List<Object?> get props => const [];
}

final class VaultRefreshRequested extends VaultEvent {
  const VaultRefreshRequested();
}

final class VaultInitializeRequested extends VaultEvent {
  const VaultInitializeRequested();
}

final class VaultVerifyUnlockRequested extends VaultEvent {
  const VaultVerifyUnlockRequested();
}

final class VaultResetRequested extends VaultEvent {
  const VaultResetRequested();
}

final class VaultState extends Equatable {
  final bool isInitialLoading;
  final bool isBusy;
  final VaultStatus? status;
  final VaultUnlockProbe? lastProbe;
  final String? errorMessage;
  final String? infoMessage;

  const VaultState({
    this.isInitialLoading = true,
    this.isBusy = false,
    this.status,
    this.lastProbe,
    this.errorMessage,
    this.infoMessage,
  });

  VaultState copyWith({
    bool? isInitialLoading,
    bool? isBusy,
    VaultStatus? status,
    VaultUnlockProbe? lastProbe,
    bool clearProbe = false,
    String? errorMessage,
    String? infoMessage,
  }) {
    return VaultState(
      isInitialLoading: isInitialLoading ?? this.isInitialLoading,
      isBusy: isBusy ?? this.isBusy,
      status: status ?? this.status,
      lastProbe: clearProbe ? null : (lastProbe ?? this.lastProbe),
      errorMessage: errorMessage,
      infoMessage: infoMessage,
    );
  }

  @override
  List<Object?> get props => [
        isInitialLoading,
        isBusy,
        status,
        lastProbe,
        errorMessage,
        infoMessage,
      ];
}

final class VaultBloc extends Bloc<VaultEvent, VaultState> {
  final GetVaultStatusUseCase getVaultStatus;
  final InitializeVaultUseCase initializeVault;
  final VerifyVaultUnlockUseCase verifyVaultUnlock;
  final ResetVaultUseCase resetVault;

  VaultBloc({
    required this.getVaultStatus,
    required this.initializeVault,
    required this.verifyVaultUnlock,
    required this.resetVault,
  }) : super(const VaultState()) {
    on<VaultRefreshRequested>(_onRefresh);
    on<VaultInitializeRequested>(_onInitialize);
    on<VaultVerifyUnlockRequested>(_onVerifyUnlock);
    on<VaultResetRequested>(_onReset);
  }

  Future<void> _onRefresh(
    VaultRefreshRequested event,
    Emitter<VaultState> emit,
  ) async {
    final res = await getVaultStatus(const NoParams());
    res.fold(
      onFailure: (f) => emit(
        state.copyWith(
          isInitialLoading: false,
          isBusy: false,
          errorMessage: f.message,
        ),
      ),
      onSuccess: (status) => emit(
        state.copyWith(
          isInitialLoading: false,
          isBusy: false,
          status: status,
        ),
      ),
    );
  }

  Future<void> _onInitialize(
    VaultInitializeRequested event,
    Emitter<VaultState> emit,
  ) async {
    emit(state.copyWith(isBusy: true));
    final res = await initializeVault(const NoParams());
    res.fold(
      onFailure: (f) => emit(
        state.copyWith(isBusy: false, errorMessage: f.message),
      ),
      onSuccess: (status) => emit(
        state.copyWith(
          isInitialLoading: false,
          isBusy: false,
          status: status,
          infoMessage:
              'Hardware-sealed 60-byte master SEED created (${status.hardwareBackingLabel}).',
        ),
      ),
    );
  }

  Future<void> _onVerifyUnlock(
    VaultVerifyUnlockRequested event,
    Emitter<VaultState> emit,
  ) async {
    emit(state.copyWith(isBusy: true));
    final res = await verifyVaultUnlock(const NoParams());
    res.fold(
      onFailure: (f) => emit(
        state.copyWith(isBusy: false, errorMessage: f.message),
      ),
      onSuccess: (probe) => emit(
        state.copyWith(
          isBusy: false,
          lastProbe: probe,
          infoMessage:
              'PRF unwrap (${probe.unwrapMs.toStringAsFixed(2)} ms) + HKDF P-256 derive (${probe.deriveMs.toStringAsFixed(2)} ms) verified; RAM zeroized.',
        ),
      ),
    );
  }

  Future<void> _onReset(
    VaultResetRequested event,
    Emitter<VaultState> emit,
  ) async {
    emit(state.copyWith(isBusy: true));
    final res = await resetVault(const NoParams());
    if (res.isFailure) {
      res.fold(
        onFailure: (f) =>
            emit(state.copyWith(isBusy: false, errorMessage: f.message)),
        onSuccess: (_) {},
      );
      return;
    }
    final statusRes = await getVaultStatus(const NoParams());
    statusRes.fold(
      onFailure: (f) => emit(
        state.copyWith(
          isBusy: false,
          clearProbe: true,
          errorMessage: f.message,
        ),
      ),
      onSuccess: (status) => emit(
        state.copyWith(
          isBusy: false,
          status: status,
          clearProbe: true,
          infoMessage: 'Hardware vault and local metadata wiped from device.',
        ),
      ),
    );
  }
}
