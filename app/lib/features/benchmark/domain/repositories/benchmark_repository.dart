import 'package:app/core/result/result.dart';
import 'package:app/core/usecase/usecase.dart';
import 'package:app/features/benchmark/domain/entities/benchmark_entities.dart';

abstract interface class BenchmarkRepository {
  Future<Result<CryptoBenchmarkReport>> runCryptoBenchmark({int iterations = 25});
  Future<Result<List<CeremonyTelemetry>>> getTelemetryHistory();
}

final class RunCryptoBenchmarkUseCase
    implements UseCase<CryptoBenchmarkReport, int> {
  final BenchmarkRepository repository;
  const RunCryptoBenchmarkUseCase(this.repository);

  @override
  Future<Result<CryptoBenchmarkReport>> call(int iterations) =>
      repository.runCryptoBenchmark(iterations: iterations);
}

final class GetTelemetryHistoryUseCase
    implements UseCase<List<CeremonyTelemetry>, NoParams> {
  final BenchmarkRepository repository;
  const GetTelemetryHistoryUseCase(this.repository);

  @override
  Future<Result<List<CeremonyTelemetry>>> call(NoParams params) =>
      repository.getTelemetryHistory();
}

