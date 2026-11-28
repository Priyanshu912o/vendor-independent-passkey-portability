import 'package:flutter/services.dart';
import 'package:app/core/error/exception_mapper.dart';
import 'package:app/core/result/result.dart';
import 'package:app/features/benchmark/domain/entities/benchmark_entities.dart';
import 'package:app/features/benchmark/domain/repositories/benchmark_repository.dart';

abstract interface class BenchmarkNativeDataSource {
  Future<CryptoBenchmarkReport> runCryptoBenchmark(int iterations);
  Future<List<CeremonyTelemetry>> getTelemetryHistory();
}

final class BenchmarkNativeDataSourceImpl implements BenchmarkNativeDataSource {
  final MethodChannel channel;
  const BenchmarkNativeDataSourceImpl(this.channel);

  @override
  Future<CryptoBenchmarkReport> runCryptoBenchmark(int iterations) async {
    final map = await channel.invokeMapMethod<String, dynamic>(
          'runCryptoBenchmark',
          {'iterations': iterations},
        ) ??
        const {};
    return CryptoBenchmarkReport(
      iterations: (map['iterations'] as num?)?.toInt() ?? iterations,
      prfHmacMs: (map['prfHmacMs'] as num?)?.toDouble() ?? 0.0,
      aesGcmUnwrapMs: (map['aesGcmUnwrapMs'] as num?)?.toDouble() ?? 0.0,
      unwrapTotalMs: (map['unwrapTotalMs'] as num?)?.toDouble() ?? 0.0,
      hkdfDeriveMs: (map['hkdfDeriveMs'] as num?)?.toDouble() ?? 0.0,
      ecdsaSignMs: (map['ecdsaSignMs'] as num?)?.toDouble() ?? 0.0,
      totalCeremonyMs: (map['totalCeremonyMs'] as num?)?.toDouble() ?? 0.0,
      casperReferenceLoginOverheadMs:
          (map['casperReferenceLoginOverheadMs'] as num?)?.toDouble() ?? 36.0,
      encryptedVaultBytes:
          (map['encryptedVaultBytes'] as num?)?.toInt() ?? 60,
      isStrongBoxBacked: map['isStrongBoxBacked'] as bool? ?? false,
    );
  }

  @override
  Future<List<CeremonyTelemetry>> getTelemetryHistory() async {
    final raw =
        await channel.invokeListMethod<dynamic>('getTelemetryHistory') ??
            const [];
    return raw.map((item) {
      final map = Map<String, dynamic>.from(item as Map);
      return CeremonyTelemetry(
        operation: map['operation'] as String? ?? 'login',
        rpIdOrPeer: map['rpIdOrPeer'] as String? ?? '',
        unwrapMs: (map['unwrapMs'] as num?)?.toDouble() ?? 0.0,
        deriveMs: (map['deriveMs'] as num?)?.toDouble() ?? 0.0,
        signOrTransferMs: (map['signOrTransferMs'] as num?)?.toDouble() ?? 0.0,
        totalMs: (map['totalMs'] as num?)?.toDouble() ?? 0.0,
        timestamp: DateTime.fromMillisecondsSinceEpoch(
          (map['timestampEpochMs'] as num?)?.toInt() ?? 0,
        ),
      );
    }).toList();
  }
}

final class BenchmarkRepositoryImpl implements BenchmarkRepository {
  final BenchmarkNativeDataSource dataSource;
  const BenchmarkRepositoryImpl(this.dataSource);

  @override
  Future<Result<CryptoBenchmarkReport>> runCryptoBenchmark({
    int iterations = 25,
  }) async {
    try {
      return Success(await dataSource.runCryptoBenchmark(iterations));
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }

  @override
  Future<Result<List<CeremonyTelemetry>>> getTelemetryHistory() async {
    try {
      return Success(await dataSource.getTelemetryHistory());
    } catch (e) {
      return Err(mapPlatformException(e));
    }
  }
}

