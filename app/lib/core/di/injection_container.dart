import 'package:flutter/services.dart';
import 'package:get_it/get_it.dart';
import 'package:app/core/network/local_network_info.dart';
import 'package:app/features/benchmark/data/benchmark_repository_impl.dart';
import 'package:app/features/benchmark/domain/repositories/benchmark_repository.dart';
import 'package:app/features/benchmark/presentation/bloc/benchmark_bloc.dart';
import 'package:app/features/credentials/data/datasources/credential_native_datasource.dart';
import 'package:app/features/credentials/data/repositories/credential_repository_impl.dart';
import 'package:app/features/credentials/domain/repositories/credential_repository.dart';
import 'package:app/features/credentials/domain/usecases/credential_usecases.dart';
import 'package:app/features/credentials/presentation/bloc/credentials_bloc.dart';
import 'package:app/features/pairing/data/datasources/pairing_native_datasource.dart';
import 'package:app/features/pairing/data/repositories/pairing_repository_impl.dart';
import 'package:app/features/pairing/domain/repositories/pairing_repository.dart';
import 'package:app/features/pairing/domain/usecases/pairing_usecases.dart';
import 'package:app/features/pairing/presentation/bloc/pairing_bloc.dart';
import 'package:app/features/vault/data/vault_repository_impl.dart';
import 'package:app/features/vault/domain/repositories/vault_repository.dart';
import 'package:app/features/vault/domain/usecases/vault_usecases.dart';
import 'package:app/features/vault/presentation/bloc/vault_bloc.dart';

final sl = GetIt.instance;

void initDependencies() {
  if (sl.isRegistered<MethodChannel>()) return;

  const channel = MethodChannel('passkey/core');
  sl.registerSingleton<MethodChannel>(channel);
  sl.registerLazySingleton<LocalNetworkInfo>(() => const LocalNetworkInfoImpl());

  // Data sources
  sl.registerLazySingleton<VaultNativeDataSource>(
    () => VaultNativeDataSourceImpl(sl()),
  );
  sl.registerLazySingleton<CredentialNativeDataSource>(
    () => CredentialNativeDataSourceImpl(sl()),
  );
  sl.registerLazySingleton<PairingNativeDataSource>(
    () => PairingNativeDataSourceImpl(sl()),
  );
  sl.registerLazySingleton<BenchmarkNativeDataSource>(
    () => BenchmarkNativeDataSourceImpl(sl()),
  );

  // Repositories
  sl.registerLazySingleton<VaultRepository>(() => VaultRepositoryImpl(sl()));
  sl.registerLazySingleton<CredentialRepository>(
    () => CredentialRepositoryImpl(sl()),
  );
  sl.registerLazySingleton<PairingRepository>(
    () => PairingRepositoryImpl(nativeDataSource: sl(), networkInfo: sl()),
  );
  sl.registerLazySingleton<BenchmarkRepository>(
    () => BenchmarkRepositoryImpl(sl()),
  );

  // Use cases
  sl.registerLazySingleton(() => GetVaultStatusUseCase(sl()));
  sl.registerLazySingleton(() => InitializeVaultUseCase(sl()));
  sl.registerLazySingleton(() => VerifyVaultUnlockUseCase(sl()));
  sl.registerLazySingleton(() => ResetVaultUseCase(sl()));

  sl.registerLazySingleton(() => GetRegisteredPasskeysUseCase(sl()));
  sl.registerLazySingleton(() => DeletePasskeyMetadataUseCase(sl()));
  sl.registerLazySingleton(() => CheckProviderEnabledUseCase(sl()));
  sl.registerLazySingleton(() => OpenProviderSettingsUseCase(sl()));

  sl.registerLazySingleton(() => StartSenderPairingUseCase(sl()));
  sl.registerLazySingleton(() => JoinReceiverPairingUseCase(sl()));
  sl.registerLazySingleton(() => ConfirmSasMatchUseCase(sl()));
  sl.registerLazySingleton(() => CancelPairingUseCase(sl()));
  sl.registerLazySingleton(() => GetPairedDevicesUseCase(sl()));

  sl.registerLazySingleton(() => RunCryptoBenchmarkUseCase(sl()));
  sl.registerLazySingleton(() => GetTelemetryHistoryUseCase(sl()));

  // BLoCs
  sl.registerFactory(
    () => VaultBloc(
      getVaultStatus: sl(),
      initializeVault: sl(),
      verifyVaultUnlock: sl(),
      resetVault: sl(),
    ),
  );
  sl.registerFactory(
    () => CredentialsBloc(
      getRegisteredPasskeys: sl(),
      deletePasskeyMetadata: sl(),
      checkProviderEnabled: sl(),
      openProviderSettings: sl(),
    ),
  );
  sl.registerFactory(
    () => PairingBloc(
      repository: sl(),
      startSender: sl(),
      joinReceiver: sl(),
      confirmSas: sl(),
      cancelPairing: sl(),
      getPairedDevices: sl(),
    ),
  );
  sl.registerFactory(
    () => BenchmarkBloc(
      runCryptoBenchmark: sl(),
      getTelemetryHistory: sl(),
    ),
  );
}
