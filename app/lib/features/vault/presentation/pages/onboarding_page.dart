import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:material_ui/material_ui.dart';
import 'package:app/features/vault/presentation/bloc/vault_bloc.dart';

class OnboardingPage extends StatelessWidget {
  final VoidCallback onImportFromAnotherDevice;

  const OnboardingPage({
    super.key,
    required this.onImportFromAnotherDevice,
  });

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return Scaffold(
      body: SafeArea(
        child: BlocBuilder<VaultBloc, VaultState>(
          builder: (context, state) {
            final biometricReady = state.status?.biometricReady ?? true;

            return SingleChildScrollView(
              padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 28),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Container(
                    padding: const EdgeInsets.all(20),
                    decoration: BoxDecoration(
                      gradient: LinearGradient(
                        colors: [
                          scheme.primary,
                          scheme.tertiary,
                        ],
                        begin: Alignment.topLeft,
                        end: Alignment.bottomRight,
                      ),
                      borderRadius: BorderRadius.circular(24),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Container(
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: Colors.white.withAlpha(40),
                            borderRadius: BorderRadius.circular(14),
                          ),
                          child: const Icon(
                            Icons.shield_outlined,
                            color: Colors.white,
                            size: 32,
                          ),
                        ),
                        const SizedBox(height: 16),
                        Text(
                          'Vendor-Independent\nPasskey Portability',
                          style: theme.textTheme.headlineSmall?.copyWith(
                            color: Colors.white,
                            fontWeight: FontWeight.w800,
                            height: 1.2,
                          ),
                        ),
                        const SizedBox(height: 8),
                        Text(
                          'FIDO2 / WebAuthn authenticator with hardware-sealed root SEED, deterministic HKDF keys, and offline QR + ECDH device pairing.',
                          style: theme.textTheme.bodyMedium?.copyWith(
                            color: Colors.white.withAlpha(230),
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 24),
                  _ArchitectureStepTile(
                    icon: Icons.memory_rounded,
                    title: '1. Hardware-Sealed 60-Byte Vault',
                    subtitle:
                        'Android Keystore (StrongBox / TEE) holds a non-exportable HMAC secret. Your 32-byte CSPRNG SEED is AES-256-GCM encrypted at rest and wiped from RAM immediately.',
                  ),
                  const SizedBox(height: 12),
                  _ArchitectureStepTile(
                    icon: Icons.key_rounded,
                    title: '2. Zero Per-Site Private Keys Stored',
                    subtitle:
                        'Site keys (e.g. github.com) are deterministically derived on demand via HKDF-SHA256(SEED, rpId) onto NIST P-256 (ES256).',
                  ),
                  const SizedBox(height: 12),
                  _ArchitectureStepTile(
                    icon: Icons.qr_code_scanner_rounded,
                    title: '3. Cloud-Free QR + ECDH Pairing',
                    subtitle:
                        'Move your vault directly to another Android device over local Wi-Fi or Hotspot with 6-digit SAS MITM verification—no Google PMS or iCloud.',
                  ),
                  const SizedBox(height: 20),
                  if (!biometricReady)
                    Container(
                      margin: const EdgeInsets.only(bottom: 16),
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: scheme.errorContainer,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Row(
                        children: [
                          Icon(
                            Icons.fingerprint_rounded,
                            color: scheme.onErrorContainer,
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Text(
                              'Enroll a fingerprint/biometric in Android Settings before initializing the hardware vault.',
                              style: TextStyle(color: scheme.onErrorContainer),
                            ),
                          ),
                        ],
                      ),
                    ),
                  if (state.errorMessage != null)
                    Container(
                      margin: const EdgeInsets.only(bottom: 16),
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
                  FilledButton.icon(
                    onPressed: state.isBusy
                        ? null
                        : () => context
                            .read<VaultBloc>()
                            .add(const VaultInitializeRequested()),
                    style: FilledButton.styleFrom(
                      padding: const EdgeInsets.symmetric(vertical: 16),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                      ),
                    ),
                    icon: state.isBusy
                        ? const SizedBox(
                            width: 18,
                            height: 18,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Icon(Icons.fingerprint_rounded),
                    label: const Text(
                      'Create New Hardware Vault (Device A)',
                      style: TextStyle(fontWeight: FontWeight.w700),
                    ),
                  ),
                  const SizedBox(height: 12),
                  OutlinedButton.icon(
                    onPressed: state.isBusy ? null : onImportFromAnotherDevice,
                    style: OutlinedButton.styleFrom(
                      padding: const EdgeInsets.symmetric(vertical: 16),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                      ),
                    ),
                    icon: const Icon(Icons.phonelink_setup_rounded),
                    label: const Text(
                      'Import Existing Vault via QR (Device B)',
                      style: TextStyle(fontWeight: FontWeight.w600),
                    ),
                  ),
                ],
              ),
            );
          },
        ),
      ),
    );
  }
}

class _ArchitectureStepTile extends StatelessWidget {
  final IconData icon;
  final String title;
  final String subtitle;

  const _ArchitectureStepTile({
    required this.icon,
    required this.title,
    required this.subtitle,
  });

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: scheme.primaryContainer,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Icon(icon, color: scheme.onPrimaryContainer, size: 22),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    subtitle,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: scheme.onSurfaceVariant,
                      height: 1.4,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
