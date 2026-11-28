import 'package:flutter/services.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:material_ui/material_ui.dart';
import 'package:app/features/benchmark/presentation/bloc/benchmark_bloc.dart';

class BenchmarkPage extends StatelessWidget {
  const BenchmarkPage({super.key});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return BlocBuilder<BenchmarkBloc, BenchmarkState>(
      builder: (context, state) {
        final report = state.report;

        return RefreshIndicator(
          onRefresh: () async {
            context
                .read<BenchmarkBloc>()
                .add(const BenchmarkLoadTelemetryRequested());
          },
          child: ListView(
            padding: const EdgeInsets.all(20),
            children: [
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(20),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Cryptographic Latency Evaluation',
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        'Measures hardware Keystore PRF HMAC + AES-GCM Seed Unwrap + HKDF P-256 Derivation + ECDSA ES256 Signing against CASPER (USENIX Security 2025, +36 ms login baseline).',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                      ),
                      const SizedBox(height: 14),
                      Wrap(
                        spacing: 8,
                        children: [10, 25, 50].map((n) {
                          return ChoiceChip(
                            label: Text('$n iterations'),
                            selected: state.selectedIterations == n,
                            onSelected: (_) => context
                                .read<BenchmarkBloc>()
                                .add(BenchmarkIterationsChanged(n)),
                          );
                        }).toList(),
                      ),
                      const SizedBox(height: 14),
                      SizedBox(
                        width: double.infinity,
                        child: FilledButton.icon(
                          onPressed: state.isRunning
                              ? null
                              : () => context.read<BenchmarkBloc>().add(
                                    BenchmarkRunRequested(
                                      state.selectedIterations,
                                    ),
                                  ),
                          icon: state.isRunning
                              ? const SizedBox(
                                  width: 18,
                                  height: 18,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                  ),
                                )
                              : const Icon(Icons.speed_rounded),
                          label: const Text('Run Hardware Benchmark'),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              if (report != null) ...[
                const SizedBox(height: 16),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(20),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Expanded(
                              child: Text(
                                'Measured Results (${report.iterations} runs)',
                                style: theme.textTheme.titleSmall?.copyWith(
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                            ),
                            TextButton.icon(
                              onPressed: () async {
                                await Clipboard.setData(
                                  ClipboardData(
                                    text: report.toMarkdownReport(),
                                  ),
                                );
                                if (context.mounted) {
                                  ScaffoldMessenger.of(context).showSnackBar(
                                    const SnackBar(
                                      content: Text(
                                        'Markdown report table copied!',
                                      ),
                                    ),
                                  );
                                }
                              },
                              icon: const Icon(Icons.copy_rounded, size: 16),
                              label: const Text('Copy Table'),
                            ),
                          ],
                        ),
                        const Divider(),
                        _LatencyLine(
                          label: 'Keystore PRF HMAC',
                          ms: report.prfHmacMs,
                        ),
                        _LatencyLine(
                          label: 'AES-256-GCM Unwrap',
                          ms: report.aesGcmUnwrapMs,
                        ),
                        _LatencyLine(
                          label: 'HKDF + P-256 Scalar Mul',
                          ms: report.hkdfDeriveMs,
                        ),
                        _LatencyLine(
                          label: 'ECDSA P-256 Sign',
                          ms: report.ecdsaSignMs,
                        ),
                        const Divider(),
                        _LatencyLine(
                          label: 'VIPP Total Ceremony Overhead',
                          ms: report.totalCeremonyMs,
                          bold: true,
                        ),
                        _LatencyLine(
                          label: 'CASPER Login Overhead (Ref)',
                          ms: report.casperReferenceLoginOverheadMs,
                        ),
                      ],
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 16),
              Text(
                'Live WebAuthn & Pairing Telemetry',
                style: theme.textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 8),
              if (state.telemetry.isEmpty)
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Text(
                      'No live ceremonies recorded yet. Register or sign in on github.com or localhost:8080 to capture real-world latency.',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                    ),
                  ),
                )
              else
                ...state.telemetry.map(
                  (t) => Card(
                    margin: const EdgeInsets.only(bottom: 8),
                    child: ListTile(
                      dense: true,
                      title: Text(
                        '${t.operation.toUpperCase()} • ${t.rpIdOrPeer}',
                        style: const TextStyle(fontWeight: FontWeight.w700),
                      ),
                      subtitle: Text(
                        'unwrap ${t.unwrapMs.toStringAsFixed(2)} ms | derive ${t.deriveMs.toStringAsFixed(2)} ms | op ${t.signOrTransferMs.toStringAsFixed(2)} ms',
                        style: const TextStyle(fontFamily: 'monospace'),
                      ),
                      trailing: Text(
                        '${t.totalMs.toStringAsFixed(1)} ms',
                        style: TextStyle(
                          fontWeight: FontWeight.w700,
                          fontFamily: 'monospace',
                          color: scheme.primary,
                        ),
                      ),
                    ),
                  ),
                ),
            ],
          ),
        );
      },
    );
  }
}

class _LatencyLine extends StatelessWidget {
  final String label;
  final double ms;
  final bool bold;

  const _LatencyLine({
    required this.label,
    required this.ms,
    this.bold = false,
  });

  @override
  Widget build(BuildContext context) {
    final style = TextStyle(
      fontWeight: bold ? FontWeight.w700 : FontWeight.w500,
      fontSize: 13,
    );
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(label, style: style),
          Text(
            '${ms.toStringAsFixed(3)} ms',
            style: style.copyWith(fontFamily: 'monospace'),
          ),
        ],
      ),
    );
  }
}
