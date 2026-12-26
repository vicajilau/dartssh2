import 'dart:async';
import 'dart:io';

import 'package:dartssh2/src/forward/port_forward_types.dart';
import 'package:dartssh2/src/forward/socket_tunnel_io.dart';
import 'package:dartssh2/src/forward/ssh_forward.dart';

/// Listens on [bindHost]:[bindPort] here, and joins each connection to the
/// channel [dial] opens for it.
Future<SSHPortForward> startLocalPortForward({
  required String bindHost,
  required int? bindPort,
  required LocalPortForwardDial dial,
  SSHForwardErrorHandler? onConnectionError,
}) async {
  final server = await ServerSocket.bind(bindHost, bindPort ?? 0);
  return _LocalPortForward(server, dial, onConnectionError);
}

/// Has the server listen with [request], and joins each connection it accepts
/// to a socket to [localHost]:[localPort].
Future<SSHPortForward> startRemotePortForward({
  required String localHost,
  required int localPort,
  required Future<RemotePortListener> Function() request,
  SSHForwardErrorHandler? onConnectionError,
}) async {
  return _RemotePortForward(
    await request(),
    () => Socket.connect(localHost, localPort),
    onConnectionError,
  );
}

abstract class _PortForward extends PortForwardBase {
  _PortForward(this._onConnectionError);

  final SSHForwardErrorHandler? _onConnectionError;
  final _tunnels = <SocketTunnel>{};

  /// Runs [connect] on a new tunnel, which an error ends without affecting
  /// the others.
  Future<void> _open(Future<void> Function(SocketTunnel tunnel) connect) async {
    final tunnel = SocketTunnel();
    _tunnels.add(tunnel);
    try {
      await connect(tunnel);
    } catch (error, stackTrace) {
      _report(error, stackTrace);
    } finally {
      tunnel.destroy();
      _tunnels.remove(tunnel);
    }
  }

  void _report(Object error, StackTrace stackTrace) {
    // Closing the forward fails what was still connecting.
    if (!isClosed) _onConnectionError?.call(error, stackTrace);
  }

  void _destroyTunnels() {
    for (final tunnel in _tunnels.toList()) {
      tunnel.destroy();
    }
  }
}

class _LocalPortForward extends _PortForward {
  _LocalPortForward(this._server, this._dial, super.onConnectionError)
      : host = _server.address.host,
        port = _server.port {
    _subscription = _server.listen(_accept, onError: _report);
  }

  final ServerSocket _server;
  final LocalPortForwardDial _dial;
  late final StreamSubscription<Socket> _subscription;

  @override
  final String host;

  @override
  final int port;

  void _accept(Socket socket) {
    setNoDelay(socket);
    _open((tunnel) async {
      tunnel.socket = socket;
      final channel = tunnel.channel = await _dial(
        socket.remoteAddress.address,
        socket.remotePort,
      );
      if (isClosed) return;
      await joinSocket(socket, channel);
    });
  }

  @override
  Future<void> shutDown() async {
    await _subscription.cancel();
    await _server.close();
    _destroyTunnels();
  }
}

class _RemotePortForward extends _PortForward {
  _RemotePortForward(this._listener, this._connect, super.onConnectionError) {
    _subscription = _listener.connections.listen(_accept);
  }

  final RemotePortListener _listener;
  final Future<Socket> Function() _connect;
  late final StreamSubscription<SSHForwardChannel> _subscription;

  @override
  String get host => _listener.host;

  @override
  int get port => _listener.port;

  void _accept(SSHForwardChannel channel) {
    // Arrived while the server was stopping.
    if (isClosed) return channel.destroy();
    _open((tunnel) async {
      tunnel.channel = channel;
      final socket = tunnel.socket = await _connect();
      setNoDelay(socket);
      if (isClosed) return;
      await joinSocket(socket, channel);
    });
  }

  @override
  Future<void> shutDown() async {
    _destroyTunnels();
    await _listener.cancel();
    await _subscription.cancel();
  }
}
