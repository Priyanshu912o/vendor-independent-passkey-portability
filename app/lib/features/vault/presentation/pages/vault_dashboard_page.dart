import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:material_ui/material_ui.dart';
import 'package:app/features/credentials/presentation/bloc/credentials_bloc.dart';
import 'package:app/features/vault/presentation/bloc/vault_bloc.dart';

class VaultDashboardPage extends StatelessWidget {
  const VaultDashboardPage({super.key});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return BlocBuilder<VaultBloc, VaultState>(
      builder: (context, state) {
        final status = state.status;
        if (status == null) {
          return const Center(child: CircularProgressIndicator());
        }

        return RefreshIndicator(
          onRefresh: () async {
            context.read<VaultBloc>().add(const VaultRefreshRequested());
          },
          child: ListView(
            padding: const EdgeInsets.all(20),
            children: [
              // Android 14+ Credential Provider status card
              Card(
                color: status.providerEnabled
                    ? const Color(0xFFECFDF5)
                    : const Color(0xFFFFFBEB),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(16),
                  side: BorderSide(
                    color: status.providerEnabled
                        ? const Color(0xFF6EE7B7)
                        : const Color(0xFFFCD34D),
                  ),
                ),
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Icon(
                            status.providerEnabled
                                ? Icons.verified_user_rounded
                                : Icons.warning_amber_rounded,
                            color: status.providerEnabled
                                ? const Color(0xFF047857)
                                : const Color(0xFFB45309),
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: Text(
                              status.providerEnabled
                                  ? 'Active as Android Preferred Passkey Service'
                                  : 'Set VIPP as Preferred Passkey Service',
                              style: theme.textTheme.titleSmall?.copyWith(
                                fontWeight: FontWeight.w700,
                                color: const Color(0xFF0F172A),
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 8),
                      Text(
                        status.providerEnabled
                            ? 'Brave, Chrome, and apps will route WebAuthn passkey requests directly to VIPP Portable Vault instead of Google PMS.'
                            : 'Tap below to set VIPP Passkey as Android\'s Preferred Service (Primary Autofill + Passkeys). Brave and Chrome require this so "Autofill using another service" routes WebAuthn here instead of Google.',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: const Color(0xFF334155),
                        ),
                      ),
                      if (!status.providerEnabled) ...[
                        const SizedBox(height: 12),
                        FilledButton.tonalIcon(
                          onPressed: () {
                            context.read<CredentialsBloc>().add(
                                  const CredentialOpenProviderSettingsRequested(),
                                );
                          },
                          icon: const Icon(Icons.settings_outlined, size: 18),
                          label: const Text('Set VIPP as Preferred Service'),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 16),

              // Hardware Vault Overview
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(20),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Container(
                            padding: const EdgeInsets.all(10),
                            decoration: BoxDecoration(
                              color: scheme.primaryContainer,
                              borderRadius: BorderRadius.circular(12),
                            ),
                            child: Icon(
                              Icons.lock_person_rounded,
                              color: scheme.onPrimaryContainer,
                            ),
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  'Hardware-Sealed Master Vault',
                                  style: theme.textTheme.titleMedium?.copyWith(
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                                Text(
                                  'Vault ID: ${status.vaultCredId ?? "—"}',
                                  style: theme.textTheme.bodySmall?.copyWith(
                                    fontFamily: 'monospace',
                                    color: scheme.onSurfaceVariant,
                                  ),
                                ),
                              ],
                            ),
                          ),
                          Chip(
                            label: Text(status.hardwareBackingLabel),
                            visualDensity: VisualDensity.compact,
                          ),
                        ],
                      ),
                      const Divider(height: 28),
                      _MetricRow(
                        label: 'Encrypted Seed on Disk',
                        value:
                            '${status.encryptedBlobBytes} bytes (12B IV + 32B CT + 16B GCM tag)',
                      ),
                      const SizedBox(height: 10),
                      _MetricRow(
                        label: 'PRF Domain Label (Salt)',
                        value: '"${status.salt}"',
                      ),
                      const SizedBox(height: 10),
                      const _MetricRow(
                        label: 'Cloud Backup / Vendor Sync',
                        value: '0 bytes (Strictly Local)',
                      ),
                      const SizedBox(height: 10),
                      _MetricRow(
                        label: 'Registered Site Accounts',
                        value: '${status.registeredAccountsCount} domains',
                      ),
                      const SizedBox(height: 18),
                      SizedBox(
                        width: double.infinity,
                        child: FilledButton.icon(
                          onPressed: state.isBusy
                              ? null
                              : () => context.read<VaultBloc>().add(
                                    const VaultVerifyUnlockRequested(),
                                  ),
                          icon: const Icon(Icons.fingerprint_rounded),
                          label: const Text(
                            'Test Biometric PRF Unwrap & HKDF',
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),

              if (state.infoMessage != null) ...[
                const SizedBox(height: 14),
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: scheme.secondaryContainer,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Text(
                    state.infoMessage!,
                    style: TextStyle(color: scheme.onSecondaryContainer),
                  ),
                ),
              ],
              if (state.errorMessage != null) ...[
                const SizedBox(height: 14),
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: scheme.errorContainer,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Text(
                    state.errorMessage!,
                    style: TextStyle(color: scheme.onErrorContainer),
                  ),
                ),
              ],

              const SizedBox(height: 16),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'What Is Secret vs. Plain on Disk',
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(height: 8),
                      Text(
                        '• chip_secret: Hardware-sealed in Android Keystore; never exported.\n'
                        '• wrapping_key: Never stored; recomputed via HMAC(chip_secret, salt).\n'
                        '• SEED & site private keys: Reconstructed in Kotlin RAM for <5 ms and zeroized immediately.',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: scheme.onSurfaceVariant,
                          height: 1.5,
                        ),
                      ),
                      const SizedBox(height: 12),
                      Align(
                        alignment: Alignment.centerRight,
                        child: TextButton.icon(
                          onPressed: state.isBusy
                              ? null
                              : () => _confirmReset(context),
                          style: TextButton.styleFrom(
                            foregroundColor: scheme.error,
                          ),
                          icon: const Icon(Icons.delete_forever_outlined),
                          label: const Text('Wipe Device Vault'),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        );
      },
    );
  }

  Future<void> _confirmReset(BuildContext context) async {
    final bloc = context.read<VaultBloc>();
    final credBloc = context.read<CredentialsBloc>();
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Wipe Local Hardware Vault?'),
        content: const Text(
          'Because VIPP has zero cloud backup by design, wiping this device deletes its encrypted SEED unless another paired device still holds a copy.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
            ),
            child: const Text('Wipe Vault'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      bloc.add(const VaultResetRequested());
      credBloc.add(const CredentialsLoadRequested());
    }
  }
}

class _MetricRow extends StatelessWidget {
  final String label;
  final String value;

  const _MetricRow({
    required this.label,
    required this.value,
  });

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          flex: 4,
          child: Text(
            label,
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
        ),
        const SizedBox(width: 8),
        Expanded(
          flex: 5,
          child: Text(
            value,
            textAlign: TextAlign.end,
            style: theme.textTheme.bodySmall?.copyWith(
              fontWeight: FontWeight.w600,
              fontFamily: 'monospace',
            ),
          ),
        ),
      ],
    );
  }
}
