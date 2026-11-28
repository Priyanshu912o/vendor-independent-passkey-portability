import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:material_ui/material_ui.dart';
import 'package:app/features/credentials/domain/entities/passkey_account.dart';
import 'package:app/features/credentials/presentation/bloc/credentials_bloc.dart';

class CredentialsPage extends StatelessWidget {
  const CredentialsPage({super.key});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return BlocBuilder<CredentialsBloc, CredentialsState>(
      builder: (context, state) {
        final items = state.filteredAccounts;

        return RefreshIndicator(
          onRefresh: () async {
            context
                .read<CredentialsBloc>()
                .add(const CredentialsLoadRequested());
          },
          child: ListView(
            padding: const EdgeInsets.all(20),
            children: [
              TextField(
                onChanged: (q) => context
                    .read<CredentialsBloc>()
                    .add(CredentialsSearchChanged(q)),
                decoration: InputDecoration(
                  hintText: 'Search relying party (e.g. github.com, localhost)…',
                  prefixIcon: const Icon(Icons.search_rounded),
                  filled: true,
                  fillColor: scheme.surfaceContainerHighest.withAlpha(100),
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(14),
                    borderSide: BorderSide.none,
                  ),
                ),
              ),
              const SizedBox(height: 16),
              if (items.isEmpty)
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(22),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Icon(Icons.public_rounded, color: scheme.primary),
                            const SizedBox(width: 10),
                            Text(
                              'Register With Real Sites or Demo RP',
                              style: theme.textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 10),
                        Text(
                          '1. Ensure VIPP Passkey is enabled in Android Passkey Settings.\n'
                          '2. Open Chrome on Android and visit github.com → Settings → Password and authentication → Add a passkey (or http://localhost:8080 with adb reverse).\n'
                          '3. Choose "VIPP Portable Vault" in the Android sheet.\n'
                          '4. Only non-secret account metadata is listed here; the ES256 private key is derived on demand via HKDF(SEED, rpId).',
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: scheme.onSurfaceVariant,
                            height: 1.5,
                          ),
                        ),
                      ],
                    ),
                  ),
                )
              else
                ...items.map((acc) => _PasskeyAccountCard(account: acc)),
            ],
          ),
        );
      },
    );
  }
}

class _PasskeyAccountCard extends StatelessWidget {
  final PasskeyAccount account;

  const _PasskeyAccountCard({required this.account});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Card(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  CircleAvatar(
                    backgroundColor: scheme.primaryContainer,
                    foregroundColor: scheme.onPrimaryContainer,
                    child: Text(
                      account.rpId.isNotEmpty
                          ? account.rpId[0].toUpperCase()
                          : 'P',
                      style: const TextStyle(fontWeight: FontWeight.w700),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          account.rpId,
                          style: theme.textTheme.titleSmall?.copyWith(
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        Text(
                          account.userName.isNotEmpty
                              ? account.userName
                              : account.userDisplayName,
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: scheme.onSurfaceVariant,
                          ),
                        ),
                      ],
                    ),
                  ),
                  IconButton(
                    tooltip: 'Remove local picker entry',
                    onPressed: () {
                      context.read<CredentialsBloc>().add(
                            CredentialDeleteRequested(
                              account.credentialIdB64Url,
                            ),
                          );
                    },
                    icon: Icon(
                      Icons.delete_outline_rounded,
                      color: scheme.error,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                runSpacing: 6,
                children: [
                  _Badge(label: 'ES256 (P-256)'),
                  _Badge(label: 'CredID: ${account.shortCredId}'),
                  const _Badge(label: 'Key: HKDF-Derived (0B stored)'),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _Badge extends StatelessWidget {
  final String label;
  const _Badge({required this.label});

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: scheme.surfaceContainerHighest,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Text(
        label,
        style: TextStyle(
          fontSize: 11,
          fontFamily: 'monospace',
          color: scheme.onSurfaceVariant,
        ),
      ),
    );
  }
}
