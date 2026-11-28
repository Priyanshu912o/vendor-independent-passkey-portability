import 'package:equatable/equatable.dart';

enum PairingRole { none, sender, receiver }

enum PairingPhase {
  idle,
  hostingQr,
  connectingToSender,
  awaitingSasConfirmation,
  waitingForPeerSasConfirmation,
  transferringVault,
  completed,
  failed,
}

final class PairingQrPayload extends Equatable {
  final String wsUrl;
  final String sessionId;
  final String senderPublicKeyB64Url;
  final String senderDeviceName;

  const PairingQrPayload({
    required this.wsUrl,
    required this.sessionId,
    required this.senderPublicKeyB64Url,
    required this.senderDeviceName,
  });

  String toUriString() {
    return Uri(
      scheme: 'vipp',
      host: 'pair',
      queryParameters: {
        'ws': wsUrl,
        'sid': sessionId,
        'apub': senderPublicKeyB64Url,
        'name': senderDeviceName,
      },
    ).toString();
  }

  static PairingQrPayload? tryParse(String raw) {
    try {
      final uri = Uri.parse(raw.trim());
      if (uri.scheme != 'vipp' || uri.host != 'pair') return null;
      final ws = uri.queryParameters['ws'];
      final sid = uri.queryParameters['sid'];
      final apub = uri.queryParameters['apub'];
      final name = uri.queryParameters['name'] ?? 'Device A';
      if (ws == null ||
          ws.isEmpty ||
          sid == null ||
          sid.isEmpty ||
          apub == null ||
          apub.isEmpty) {
        return null;
      }
      return PairingQrPayload(
        wsUrl: ws,
        sessionId: sid,
        senderPublicKeyB64Url: apub,
        senderDeviceName: name,
      );
    } catch (_) {
      return null;
    }
  }

  @override
  List<Object?> get props => [
        wsUrl,
        sessionId,
        senderPublicKeyB64Url,
        senderDeviceName,
      ];
}

final class PairingSessionSnapshot extends Equatable {
  final PairingRole role;
  final PairingPhase phase;
  final String? sessionId;
  final List<String> availableIps;
  final String? selectedIp;
  final int? listeningPort;
  final PairingQrPayload? qrPayload;
  final String? peerDeviceName;
  final String? sasCode;
  final int? transferredAccountsCount;
  final double? durationMs;
  final String? errorMessage;

  const PairingSessionSnapshot({
    this.role = PairingRole.none,
    this.phase = PairingPhase.idle,
    this.sessionId,
    this.availableIps = const [],
    this.selectedIp,
    this.listeningPort,
    this.qrPayload,
    this.peerDeviceName,
    this.sasCode,
    this.transferredAccountsCount,
    this.durationMs,
    this.errorMessage,
  });

  String? get formattedSasCode {
    final code = sasCode;
    if (code == null || code.length != 6) return code;
    return '${code.substring(0, 3)} ${code.substring(3)}';
  }

  PairingSessionSnapshot copyWith({
    PairingRole? role,
    PairingPhase? phase,
    String? sessionId,
    List<String>? availableIps,
    String? selectedIp,
    int? listeningPort,
    PairingQrPayload? qrPayload,
    String? peerDeviceName,
    String? sasCode,
    int? transferredAccountsCount,
    double? durationMs,
    String? errorMessage,
  }) {
    return PairingSessionSnapshot(
      role: role ?? this.role,
      phase: phase ?? this.phase,
      sessionId: sessionId ?? this.sessionId,
      availableIps: availableIps ?? this.availableIps,
      selectedIp: selectedIp ?? this.selectedIp,
      listeningPort: listeningPort ?? this.listeningPort,
      qrPayload: qrPayload ?? this.qrPayload,
      peerDeviceName: peerDeviceName ?? this.peerDeviceName,
      sasCode: sasCode ?? this.sasCode,
      transferredAccountsCount:
          transferredAccountsCount ?? this.transferredAccountsCount,
      durationMs: durationMs ?? this.durationMs,
      errorMessage: errorMessage,
    );
  }

  @override
  List<Object?> get props => [
        role,
        phase,
        sessionId,
        availableIps,
        selectedIp,
        listeningPort,
        qrPayload,
        peerDeviceName,
        sasCode,
        transferredAccountsCount,
        durationMs,
        errorMessage,
      ];
}

final class PairedDevice extends Equatable {
  final String sessionId;
  final String peerDeviceName;
  final String role;
  final String sasCode;
  final double durationMs;
  final DateTime pairedAt;

  const PairedDevice({
    required this.sessionId,
    required this.peerDeviceName,
    required this.role,
    required this.sasCode,
    required this.durationMs,
    required this.pairedAt,
  });

  @override
  List<Object?> get props => [
        sessionId,
        peerDeviceName,
        role,
        sasCode,
        durationMs,
        pairedAt,
      ];
}

