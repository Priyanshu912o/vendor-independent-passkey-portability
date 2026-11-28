import 'package:flutter/services.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:material_ui/material_ui.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:app/core/widgets/qr_code_view.dart';
import 'package:app/features/credentials/presentation/bloc/credentials_bloc.dart';
import 'package:app/features/pairing/domain/entities/pairing_entities.dart';
import 'package:app/features/pairing/presentation/bloc/pairing_bloc.dart';
import 'package:app/features/vault/presentation/bloc/vault_bloc.dart';

class PairingPage extends StatelessWidget {
  final bool receiverOnlyMode;

  const PairingPage({
    super.key,
    this.receiverOnlyMode = false,
  });

  @override
  Widget build(BuildContext context) {
    return BlocConsumer<PairingBloc, PairingState>(
      listenWhen: (prev, curr) => prev.session.phase != curr.session.phase,
      listener: (context, state) {
        if (state.session.phase == PairingPhase.completed) {
          context.read<VaultBloc>().add(const VaultRefreshRequested());
          context.read<CredentialsBloc>().add(const CredentialsLoadRequested());
        }
      },
      builder: (context, state) {
        final session = state.session;

        return ListView(
          padding: const EdgeInsets.all(20),
          children: [
            switch (session.phase) {
              PairingPhase.idle => _IdlePairingHub(
                  receiverOnlyMode: receiverOnlyMode,
                  history: state.history,
                ),
              PairingPhase.hostingQr => _SenderQrCard(session: session),
              PairingPhase.connectingToSender => const _StatusProgressCard(
                  title: 'Connecting Over Local Channel…',
                  subtitle:
                      'Performing ephemeral secp256r1 ECDH handshake with peer over LAN / Hotspot WebSocket.',
                ),
              PairingPhase.awaitingSasConfirmation ||
              PairingPhase.waitingForPeerSasConfirmation =>
                _SasVerificationCard(session: session),
              PairingPhase.transferringVault => _StatusProgressCard(
                  title: session.role == PairingRole.sender
                      ? 'Biometric Unwrap & AES-GCM Transfer…'
                      : 'Verifying Auth Tag & Hardware-Sealing Vault…',
                  subtitle:
                      'Plaintext SEED remains strictly in Kotlin RAM and is zeroized immediately.',
                ),
              PairingPhase.completed => _CompletedCard(
                  session: session,
                  onDone: () {
                    context
                        .read<PairingBloc>()
                        .add(const PairingCancelRequested());
                    if (receiverOnlyMode && Navigator.of(context).canPop()) {
                      Navigator.of(context).pop();
                    }
                  },
                ),
              PairingPhase.failed => _FailedCard(
                  message: session.errorMessage ?? 'Pairing failed.',
                  onRetry: () => context
                      .read<PairingBloc>()
                      .add(const PairingCancelRequested()),
                ),
            },
          ],
        );
      },
    );
  }
}

class _IdlePairingHub extends StatelessWidget {
  final bool receiverOnlyMode;
  final List<PairedDevice> history;

  const _IdlePairingHub({
    required this.receiverOnlyMode,
    required this.history,
  });

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(Icons.wifi_tethering_rounded, color: scheme.primary),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'Cloud-Free Device Pairing',
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  'Connect both Android devices to the same Wi-Fi network—or turn on one phone\'s offline Mobile Hotspot (no internet needed). Transfers the root SEED via ephemeral ECDH + AES-256-GCM + 6-digit SAS verification.',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                    height: 1.45,
                  ),
                ),
                const SizedBox(height: 18),
                if (!receiverOnlyMode) ...[
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton.icon(
                      onPressed: () => context
                          .read<PairingBloc>()
                          .add(const PairingStartSenderRequested()),
                      icon: const Icon(Icons.qr_code_2_rounded),
                      label: const Text('Send Vault to New Device (Show QR)'),
                    ),
                  ),
                  const SizedBox(height: 10),
                ],
                SizedBox(
                  width: double.infinity,
                  child: OutlinedButton.icon(
                    onPressed: () => _openScannerSheet(context),
                    icon: const Icon(Icons.qr_code_scanner_rounded),
                    label: const Text('Receive Vault on This Device (Scan QR)'),
                  ),
                ),
                const SizedBox(height: 8),
                Center(
                  child: TextButton.icon(
                    onPressed: () => _openPasteUriDialog(context),
                    icon: const Icon(Icons.paste_rounded, size: 18),
                    label: const Text('Paste Pairing URI (Emulator / Manual)'),
                  ),
                ),
              ],
            ),
          ),
        ),
        if (history.isNotEmpty) ...[
          const SizedBox(height: 20),
          Text(
            'Recent Local Pairings',
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 8),
          ...history.map(
            (d) => Card(
              margin: const EdgeInsets.only(bottom: 8),
              child: ListTile(
                leading: Icon(
                  d.role == 'sender'
                      ? Icons.upload_rounded
                      : Icons.download_done_rounded,
                  color: scheme.primary,
                ),
                title: Text(d.peerDeviceName),
                subtitle: Text(
                  'SAS ${d.sasCode} • ${d.durationMs.toStringAsFixed(0)} ms',
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                ),
                trailing: Text(
                  d.role.toUpperCase(),
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    color: scheme.primary,
                  ),
                ),
              ),
            ),
          ),
        ],
      ],
    );
  }

  Future<void> _openScannerSheet(BuildContext context) async {
    final bloc = context.read<PairingBloc>();
    final scanned = await showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      builder: (ctx) => const _QrScannerBottomSheet(),
    );
    if (scanned != null && scanned.isNotEmpty) {
      bloc.add(PairingJoinReceiverRequested(scanned));
    }
  }

  Future<void> _openPasteUriDialog(BuildContext context) async {
    final controller = TextEditingController();
    final bloc = context.read<PairingBloc>();
    final submitted = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Enter VIPP Pairing URI'),
        content: TextField(
          controller: controller,
          decoration: const InputDecoration(
            hintText: 'vipp://pair?ws=ws://192.168...',
          ),
          maxLines: 3,
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(controller.text.trim()),
            child: const Text('Connect'),
          ),
        ],
      ),
    );
    if (submitted != null && submitted.isNotEmpty) {
      bloc.add(PairingJoinReceiverRequested(submitted));
    }
  }
}

class _SenderQrCard extends StatelessWidget {
  final PairingSessionSnapshot session;

  const _SenderQrCard({required this.session});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final qrUri = session.qrPayload?.toUriString() ?? '';

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          children: [
            Text(
              'Scan on Device B',
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              'Listening on ${session.qrPayload?.wsUrl ?? ""} (No cloud relay)',
              textAlign: TextAlign.center,
              style: theme.textTheme.bodySmall?.copyWith(
                fontFamily: 'monospace',
              ),
            ),
            const SizedBox(height: 16),
            if (qrUri.isNotEmpty) VippQrCodeView(data: qrUri, size: 240),
            if (session.availableIps.length > 1) ...[
              const SizedBox(height: 14),
              Wrap(
                spacing: 8,
                children: session.availableIps.map((ip) {
                  return ChoiceChip(
                    label: Text(ip),
                    selected: ip == session.selectedIp,
                    onSelected: (_) => context
                        .read<PairingBloc>()
                        .add(PairingSelectIpRequested(ip)),
                  );
                }).toList(),
              ),
            ],
            const SizedBox(height: 16),
            Row(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                OutlinedButton.icon(
                  onPressed: () async {
                    await Clipboard.setData(ClipboardData(text: qrUri));
                    if (context.mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        const SnackBar(
                          content: Text('Pairing URI copied to clipboard'),
                        ),
                      );
                    }
                  },
                  icon: const Icon(Icons.copy_rounded, size: 18),
                  label: const Text('Copy URI'),
                ),
                const SizedBox(width: 12),
                TextButton(
                  onPressed: () => context
                      .read<PairingBloc>()
                      .add(const PairingCancelRequested()),
                  child: const Text('Cancel'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _SasVerificationCard extends StatelessWidget {
  final PairingSessionSnapshot session;

  const _SasVerificationCard({required this.session});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final waitingPeer =
        session.phase == PairingPhase.waitingForPeerSasConfirmation;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          children: [
            Icon(Icons.verified_outlined, size: 40, color: scheme.primary),
            const SizedBox(height: 12),
            Text(
              'Confirm 6-Digit Security Code',
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              'Connected with ${session.peerDeviceName ?? "Peer Device"}. Verify this exact ECDH-derived code appears on BOTH screens to rule out a local Man-in-the-Middle:',
              textAlign: TextAlign.center,
              style: theme.textTheme.bodySmall?.copyWith(
                color: scheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 20),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 28, vertical: 16),
              decoration: BoxDecoration(
                color: scheme.primaryContainer,
                borderRadius: BorderRadius.circular(16),
              ),
              child: Text(
                session.formattedSasCode ?? '------',
                style: theme.textTheme.displaySmall?.copyWith(
                  fontFamily: 'monospace',
                  fontWeight: FontWeight.w800,
                  letterSpacing: 4,
                  color: scheme.onPrimaryContainer,
                ),
              ),
            ),
            const SizedBox(height: 20),
            if (waitingPeer)
              const Column(
                children: [
                  CircularProgressIndicator(),
                  SizedBox(height: 12),
                  Text('Confirmed here — waiting for other device to confirm…'),
                ],
              )
            else
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton(
                      onPressed: () => context.read<PairingBloc>().add(
                            const PairingCancelRequested(
                              reason:
                                  'Rejected by user due to SAS code mismatch.',
                            ),
                          ),
                      child: const Text('Mismatch — Abort'),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: FilledButton(
                      onPressed: () => context
                          .read<PairingBloc>()
                          .add(const PairingConfirmSasRequested()),
                      child: const Text('Codes Match'),
                    ),
                  ),
                ],
              ),
          ],
        ),
      ),
    );
  }
}

class _StatusProgressCard extends StatelessWidget {
  final String title;
  final String subtitle;

  const _StatusProgressCard({
    required this.title,
    required this.subtitle,
  });

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(28),
        child: Column(
          children: [
            const CircularProgressIndicator(),
            const SizedBox(height: 18),
            Text(
              title,
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
            ),
            const SizedBox(height: 8),
            Text(
              subtitle,
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ],
        ),
      ),
    );
  }
}

class _CompletedCard extends StatelessWidget {
  final PairingSessionSnapshot session;
  final VoidCallback onDone;

  const _CompletedCard({
    required this.session,
    required this.onDone,
  });

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          children: [
            const Icon(
              Icons.check_circle_rounded,
              size: 48,
              color: Color(0xFF059669),
            ),
            const SizedBox(height: 12),
            Text(
              'Offline Vault Pairing Complete',
              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
            ),
            const SizedBox(height: 8),
            Text(
              'Both devices now independently derive identical WebAuthn passkeys (${session.transferredAccountsCount ?? 0} site metadata entries synced) with zero cloud involvement.',
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const SizedBox(height: 16),
            FilledButton(
              onPressed: onDone,
              child: const Text('Done'),
            ),
          ],
        ),
      ),
    );
  }
}

class _FailedCard extends StatelessWidget {
  final String message;
  final VoidCallback onRetry;

  const _FailedCard({
    required this.message,
    required this.onRetry,
  });

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          children: [
            Icon(Icons.error_outline_rounded, size: 44, color: scheme.error),
            const SizedBox(height: 12),
            Text(
              message,
              textAlign: TextAlign.center,
              style: TextStyle(color: scheme.error),
            ),
            const SizedBox(height: 16),
            FilledButton.tonal(
              onPressed: onRetry,
              child: const Text('Back to Pairing'),
            ),
          ],
        ),
      ),
    );
  }
}

class _QrScannerBottomSheet extends StatefulWidget {
  const _QrScannerBottomSheet();

  @override
  State<_QrScannerBottomSheet> createState() => _QrScannerBottomSheetState();
}

class _QrScannerBottomSheetState extends State<_QrScannerBottomSheet> {
  bool _handled = false;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: 440,
      child: Column(
        children: [
          Padding(
            padding: const EdgeInsets.all(16),
            child: Row(
              children: [
                const Expanded(
                  child: Text(
                    'Scan Device A\'s VIPP QR Code',
                    style: TextStyle(fontWeight: FontWeight.w700, fontSize: 16),
                  ),
                ),
                IconButton(
                  onPressed: () => Navigator.of(context).pop(),
                  icon: const Icon(Icons.close_rounded),
                ),
              ],
            ),
          ),
          Expanded(
            child: ClipRRect(
              borderRadius: BorderRadius.circular(16),
              child: MobileScanner(
                onDetect: (capture) {
                  if (_handled) return;
                  for (final barcode in capture.barcodes) {
                    final raw = barcode.rawValue;
                    if (raw != null && raw.startsWith('vipp://pair')) {
                      _handled = true;
                      Navigator.of(context).pop(raw);
                      break;
                    }
                  }
                },
              ),
            ),
          ),
          const SizedBox(height: 16),
        ],
      ),
    );
  }
}
