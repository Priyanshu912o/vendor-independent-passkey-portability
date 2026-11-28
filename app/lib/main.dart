import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:material_ui/material_ui.dart';
import 'package:app/core/di/injection_container.dart';
import 'package:app/core/theme/app_theme.dart';
import 'package:app/features/benchmark/presentation/bloc/benchmark_bloc.dart';
import 'package:app/features/benchmark/presentation/pages/benchmark_page.dart';
import 'package:app/features/credentials/presentation/bloc/credentials_bloc.dart';
import 'package:app/features/credentials/presentation/pages/credentials_page.dart';
import 'package:app/features/pairing/presentation/bloc/pairing_bloc.dart';
import 'package:app/features/pairing/presentation/pages/pairing_page.dart';
import 'package:app/features/vault/presentation/bloc/vault_bloc.dart';
import 'package:app/features/vault/presentation/pages/onboarding_page.dart';
import 'package:app/features/vault/presentation/pages/vault_dashboard_page.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  initDependencies();
  runApp(const VippApp());
}

class VippApp extends StatelessWidget {
  const VippApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MultiBlocProvider(
      providers: [
        BlocProvider<VaultBloc>(
          create: (_) => sl<VaultBloc>()..add(const VaultRefreshRequested()),
        ),
        BlocProvider<CredentialsBloc>(
          create: (_) =>
              sl<CredentialsBloc>()..add(const CredentialsLoadRequested()),
        ),
        BlocProvider<PairingBloc>(
          create: (_) =>
              sl<PairingBloc>()..add(const PairingHistoryRequested()),
        ),
        BlocProvider<BenchmarkBloc>(
          create: (_) => sl<BenchmarkBloc>()
            ..add(const BenchmarkLoadTelemetryRequested()),
        ),
      ],
      child: MaterialApp(
        title: 'VIPP Passkey',
        debugShowCheckedModeBanner: false,
        theme: AppTheme.light,
        darkTheme: AppTheme.dark,
        home: const VippRootShell(),
      ),
    );
  }
}

class VippRootShell extends StatefulWidget {
  const VippRootShell({super.key});

  @override
  State<VippRootShell> createState() => _VippRootShellState();
}

class _VippRootShellState extends State<VippRootShell>
    with WidgetsBindingObserver {
  int _selectedIndex = 0;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && mounted) {
      context.read<VaultBloc>().add(const VaultRefreshRequested());
      context.read<CredentialsBloc>().add(const CredentialsLoadRequested());
      context
          .read<BenchmarkBloc>()
          .add(const BenchmarkLoadTelemetryRequested());
    }
  }

  @override
  Widget build(BuildContext context) {
    return BlocBuilder<VaultBloc, VaultState>(
      builder: (context, vaultState) {
        if (vaultState.isInitialLoading) {
          return const Scaffold(
            body: Center(child: CircularProgressIndicator()),
          );
        }

        final initialized = vaultState.status?.isInitialized ?? false;
        if (!initialized) {
          return OnboardingPage(
            onImportFromAnotherDevice: () {
              Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) => Scaffold(
                    appBar: AppBar(
                      title: const Text('Import Vault (Device B)'),
                    ),
                    body: const PairingPage(receiverOnlyMode: true),
                  ),
                ),
              );
            },
          );
        }

        const titles = [
          'VIPP Hardware Vault',
          'Passkey Directory',
          'Offline Pairing',
          'Latency Evaluation',
        ];

        return Scaffold(
          appBar: AppBar(
            title: Text(
              titles[_selectedIndex],
              style: const TextStyle(fontWeight: FontWeight.w800),
            ),
          ),
          body: IndexedStack(
            index: _selectedIndex,
            children: const [
              VaultDashboardPage(),
              CredentialsPage(),
              PairingPage(),
              BenchmarkPage(),
            ],
          ),
          bottomNavigationBar: NavigationBar(
            selectedIndex: _selectedIndex,
            onDestinationSelected: (idx) {
              setState(() => _selectedIndex = idx);
              if (idx == 1) {
                context
                    .read<CredentialsBloc>()
                    .add(const CredentialsLoadRequested());
              } else if (idx == 3) {
                context
                    .read<BenchmarkBloc>()
                    .add(const BenchmarkLoadTelemetryRequested());
              }
            },
            destinations: const [
              NavigationDestination(
                icon: Icon(Icons.shield_outlined),
                selectedIcon: Icon(Icons.shield_rounded),
                label: 'Vault',
              ),
              NavigationDestination(
                icon: Icon(Icons.key_outlined),
                selectedIcon: Icon(Icons.key_rounded),
                label: 'Passkeys',
              ),
              NavigationDestination(
                icon: Icon(Icons.qr_code_2_outlined),
                selectedIcon: Icon(Icons.qr_code_2_rounded),
                label: 'Pair Device',
              ),
              NavigationDestination(
                icon: Icon(Icons.speed_outlined),
                selectedIcon: Icon(Icons.speed_rounded),
                label: 'Evaluation',
              ),
            ],
          ),
        );
      },
    );
  }
}
