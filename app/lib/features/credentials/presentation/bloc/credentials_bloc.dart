import 'package:equatable/equatable.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:app/core/usecase/usecase.dart';
import 'package:app/features/credentials/domain/entities/passkey_account.dart';
import 'package:app/features/credentials/domain/usecases/credential_usecases.dart';

sealed class CredentialsEvent extends Equatable {
  const CredentialsEvent();

  @override
  List<Object?> get props => const [];
}

final class CredentialsLoadRequested extends CredentialsEvent {
  const CredentialsLoadRequested();
}

final class CredentialDeleteRequested extends CredentialsEvent {
  final String credentialIdB64Url;
  const CredentialDeleteRequested(this.credentialIdB64Url);

  @override
  List<Object?> get props => [credentialIdB64Url];
}

final class CredentialOpenProviderSettingsRequested extends CredentialsEvent {
  const CredentialOpenProviderSettingsRequested();
}

final class CredentialsSearchChanged extends CredentialsEvent {
  final String query;
  const CredentialsSearchChanged(this.query);

  @override
  List<Object?> get props => [query];
}

final class CredentialsState extends Equatable {
  final bool isLoading;
  final bool providerEnabled;
  final List<PasskeyAccount> accounts;
  final String searchQuery;
  final String? errorMessage;

  const CredentialsState({
    this.isLoading = false,
    this.providerEnabled = false,
    this.accounts = const [],
    this.searchQuery = '',
    this.errorMessage,
  });

  List<PasskeyAccount> get filteredAccounts {
    final q = searchQuery.trim().toLowerCase();
    if (q.isEmpty) return accounts;
    return accounts.where((a) {
      return a.rpId.toLowerCase().contains(q) ||
          a.rpName.toLowerCase().contains(q) ||
          a.userName.toLowerCase().contains(q) ||
          a.userDisplayName.toLowerCase().contains(q);
    }).toList();
  }

  CredentialsState copyWith({
    bool? isLoading,
    bool? providerEnabled,
    List<PasskeyAccount>? accounts,
    String? searchQuery,
    String? errorMessage,
  }) {
    return CredentialsState(
      isLoading: isLoading ?? this.isLoading,
      providerEnabled: providerEnabled ?? this.providerEnabled,
      accounts: accounts ?? this.accounts,
      searchQuery: searchQuery ?? this.searchQuery,
      errorMessage: errorMessage,
    );
  }

  @override
  List<Object?> get props => [
        isLoading,
        providerEnabled,
        accounts,
        searchQuery,
        errorMessage,
      ];
}

final class CredentialsBloc extends Bloc<CredentialsEvent, CredentialsState> {
  final GetRegisteredPasskeysUseCase getRegisteredPasskeys;
  final DeletePasskeyMetadataUseCase deletePasskeyMetadata;
  final CheckProviderEnabledUseCase checkProviderEnabled;
  final OpenProviderSettingsUseCase openProviderSettings;

  CredentialsBloc({
    required this.getRegisteredPasskeys,
    required this.deletePasskeyMetadata,
    required this.checkProviderEnabled,
    required this.openProviderSettings,
  }) : super(const CredentialsState()) {
    on<CredentialsLoadRequested>(_onLoad);
    on<CredentialDeleteRequested>(_onDelete);
    on<CredentialOpenProviderSettingsRequested>(_onOpenSettings);
    on<CredentialsSearchChanged>(_onSearchChanged);
  }

  Future<void> _onLoad(
    CredentialsLoadRequested event,
    Emitter<CredentialsState> emit,
  ) async {
    emit(state.copyWith(isLoading: true));
    final enabledRes = await checkProviderEnabled(const NoParams());
    final listRes = await getRegisteredPasskeys(const NoParams());

    final enabled = enabledRes.fold(
      onFailure: (_) => false,
      onSuccess: (v) => v,
    );

    listRes.fold(
      onFailure: (f) => emit(
        state.copyWith(
          isLoading: false,
          providerEnabled: enabled,
          errorMessage: f.message,
        ),
      ),
      onSuccess: (items) => emit(
        state.copyWith(
          isLoading: false,
          providerEnabled: enabled,
          accounts: items,
        ),
      ),
    );
  }

  Future<void> _onDelete(
    CredentialDeleteRequested event,
    Emitter<CredentialsState> emit,
  ) async {
    final res = await deletePasskeyMetadata(event.credentialIdB64Url);
    if (res.isFailure) {
      res.fold(
        onFailure: (f) => emit(state.copyWith(errorMessage: f.message)),
        onSuccess: (_) {},
      );
      return;
    }
    add(const CredentialsLoadRequested());
  }

  Future<void> _onOpenSettings(
    CredentialOpenProviderSettingsRequested event,
    Emitter<CredentialsState> emit,
  ) async {
    await openProviderSettings(const NoParams());
  }

  void _onSearchChanged(
    CredentialsSearchChanged event,
    Emitter<CredentialsState> emit,
  ) {
    emit(state.copyWith(searchQuery: event.query));
  }
}
