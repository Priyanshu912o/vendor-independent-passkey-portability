import 'package:equatable/equatable.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:app/core/usecase/usecase.dart';
import 'package:app/features/benchmark/domain/entities/benchmark_entities.dart';
import 'package:app/features/benchmark/domain/repositories/benchmark_repository.dart';

sealed class BenchmarkEvent extends Equatable {
  const BenchmarkEvent();

  @override
  List<Object?> get props => const [];
}

final class BenchmarkLoadTelemetryRequested extends BenchmarkEvent {
  const BenchmarkLoadTelemetryRequested();
}

final class BenchmarkRunRequested extends BenchmarkEvent {
  final int iterations;
  const BenchmarkRunRequested(this.iterations);

  @override
  List<Object?> get props => [iterations];
}

final class BenchmarkIterationsChanged extends BenchmarkEvent {
  final int iterations;
  const BenchmarkIterationsChanged(this.iterations);

  @override
  List<Object?> get props => [iterations];
}

final class BenchmarkState extends Equatable {
  final bool isRunning;
  final int selectedIterations;
  final CryptoBenchmarkReport? report;
  final List<CeremonyTelemetry> telemetry;
  final String? errorMessage;

  const BenchmarkState({
    this.isRunning = false,
    this.selectedIterations = 25,
    this.report,
    this.telemetry = const [],
    this.errorMessage,
  });

  BenchmarkState copyWith({
    bool? isRunning,
    int? selectedIterations,
    CryptoBenchmarkReport? report,
    List<CeremonyTelemetry>? telemetry,
    String? errorMessage,
  }) {
    return BenchmarkState(
      isRunning: isRunning ?? this.isRunning,
      selectedIterations: selectedIterations ?? this.selectedIterations,
      report: report ?? this.report,
      telemetry: telemetry ?? this.telemetry,
      errorMessage: errorMessage,
    );
  }

  @override
  List<Object?> get props => [
        isRunning,
        selectedIterations,
        report,
        telemetry,
        errorMessage,
      ];
}

final class BenchmarkBloc extends Bloc<BenchmarkEvent, BenchmarkState> {
  final RunCryptoBenchmarkUseCase runCryptoBenchmark;
  final GetTelemetryHistoryUseCase getTelemetryHistory;

  BenchmarkBloc({
    required this.runCryptoBenchmark,
    required this.getTelemetryHistory,
  }) : super(const BenchmarkState()) {
    on<BenchmarkLoadTelemetryRequested>(_onLoadTelemetry);
    on<BenchmarkRunRequested>(_onRun);
    on<BenchmarkIterationsChanged>(_onIterationsChanged);
  }

  Future<void> _onLoadTelemetry(
    BenchmarkLoadTelemetryRequested event,
    Emitter<BenchmarkState> emit,
  ) async {
    final res = await getTelemetryHistory(const NoParams());
    res.fold(
      onFailure: (f) => emit(state.copyWith(errorMessage: f.message)),
      onSuccess: (items) => emit(state.copyWith(telemetry: items)),
    );
  }

  Future<void> _onRun(
    BenchmarkRunRequested event,
    Emitter<BenchmarkState> emit,
  ) async {
    emit(state.copyWith(isRunning: true));
    final res = await runCryptoBenchmark(event.iterations);
    res.fold(
      onFailure: (f) =>
          emit(state.copyWith(isRunning: false, errorMessage: f.message)),
      onSuccess: (report) => emit(
        state.copyWith(isRunning: false, report: report),
      ),
    );
  }

  void _onIterationsChanged(
    BenchmarkIterationsChanged event,
    Emitter<BenchmarkState> emit,
  ) {
    emit(state.copyWith(selectedIterations: event.iterations));
  }
}
