import 'dart:async';
import 'dart:convert';
import 'dart:io';

typedef FrameCallback = FutureOr<void> Function(Map<String, dynamic> frame);
typedef DisconnectCallback = void Function(String? reason);

/// Local LAN / Mobile-Hotspot WebSocket transport for offline peer-to-peer pairing.
/// Zero cloud relay and zero Google Play Services dependency.
final class WebSocketPairingTransport {
  HttpServer? _server;
  WebSocket? _activeSocket;
  StreamSubscription<dynamic>? _socketSub;

  int? get listeningPort => _server?.port;
  bool get isConnected => _activeSocket != null;

  Future<int> startServer({
    required String expectedSessionId,
    required FrameCallback onFrame,
    required DisconnectCallback onDisconnect,
  }) async {
    await close();
    final server = await HttpServer.bind(InternetAddress.anyIPv4, 0);
    _server = server;

    unawaited(
      server.forEach((HttpRequest req) async {
        if (req.uri.path != '/pair' ||
            !WebSocketTransformer.isUpgradeRequest(req)) {
          req.response.statusCode = HttpStatus.notFound;
          await req.response.close();
          return;
        }
        final sidParam = req.uri.queryParameters['sid'];
        if (sidParam != expectedSessionId || _activeSocket != null) {
          req.response.statusCode = HttpStatus.forbidden;
          await req.response.close();
          return;
        }
        final ws = await WebSocketTransformer.upgrade(req);
        _attachSocket(ws, onFrame: onFrame, onDisconnect: onDisconnect);
      }),
    );

    return server.port;
  }

  Future<void> connectToServer({
    required String wsUrl,
    required String sessionId,
    required FrameCallback onFrame,
    required DisconnectCallback onDisconnect,
  }) async {
    await close();
    final baseUri = Uri.parse(wsUrl);
    final connectUri = baseUri.replace(
      queryParameters: {...baseUri.queryParameters, 'sid': sessionId},
    );
    final ws = await WebSocket.connect(
      connectUri.toString(),
    ).timeout(const Duration(seconds: 10));
    _attachSocket(ws, onFrame: onFrame, onDisconnect: onDisconnect);
  }

  void sendFrame(Map<String, dynamic> frame) {
    final ws = _activeSocket;
    if (ws == null) {
      throw StateError('Pairing WebSocket is not connected.');
    }
    ws.add(jsonEncode(frame));
  }

  void _attachSocket(
    WebSocket ws, {
    required FrameCallback onFrame,
    required DisconnectCallback onDisconnect,
  }) {
    _activeSocket = ws;
    ws.pingInterval = const Duration(seconds: 10);
    _socketSub = ws.listen(
      (dynamic raw) {
        if (raw is String) {
          final decoded = jsonDecode(raw) as Map<String, dynamic>;
          onFrame(decoded);
        }
      },
      onError: (Object err) => onDisconnect(err.toString()),
      onDone: () => onDisconnect(ws.closeReason),
      cancelOnError: true,
    );
  }

  Future<void> close() async {
    await _socketSub?.cancel();
    _socketSub = null;
    try {
      await _activeSocket?.close();
    } catch (_) {}
    _activeSocket = null;
    try {
      await _server?.close(force: true);
    } catch (_) {}
    _server = null;
  }
}

