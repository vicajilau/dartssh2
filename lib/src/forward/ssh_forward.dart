import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/src/socket/ssh_socket.dart';
import 'package:dartssh2/src/ssh_channel.dart';

/// Filters outbound targets requested through a dynamic forward (SOCKS proxy).
///
/// Return `true` to allow connecting to `[host]:[port]`, `false` to deny.
typedef SSHDynamicConnectionFilter = bool Function(String host, int port);

/// Configuration options for dynamic SOCKS forwarding.
class SSHDynamicForwardOptions {
  /// Maximum time allowed to complete the SOCKS5 handshake and target request.
  final Duration handshakeTimeout;

  /// Maximum time allowed to establish the SSH forwarded connection to target.
  final Duration connectTimeout;

  /// Maximum number of simultaneous SOCKS client connections.
  final int maxConnections;

  /// Creates configuration options for dynamic SOCKS forwarding.
  const SSHDynamicForwardOptions({
    this.handshakeTimeout = const Duration(seconds: 10),
    this.connectTimeout = const Duration(seconds: 15),
    this.maxConnections = 128,
  }) : assert(maxConnections > 0, 'maxConnections must be greater than zero');
}

/// Told of a forwarded connection that failed, such as one whose target
/// refused it.
typedef SSHForwardErrorHandler = void Function(
  Object error,
  StackTrace stackTrace,
);

/// A port whose connections `SSHClient` forwards, until it is closed or the
/// SSH connection ends.
abstract class SSHPortForward {
  /// The host or interface that is listening: on this side, or on the server
  /// for a remote forward.
  String get host;

  /// The port that is listening.
  int get port;

  /// Whether this has been closed, by [close] or with the SSH connection.
  bool get isClosed;

  /// Completes when this has closed, by [close] or with the SSH connection.
  Future<void> get done;

  /// Stops accepting connections and ends the open ones.
  Future<void> close();
}

/// A local dynamic forwarding server (SOCKS5 CONNECT) managed by `SSHClient`.
abstract class SSHDynamicForward implements SSHPortForward {}

final _sent = Expando<Future<void>>();

/// Completes once [channel]'s sink is closed and all it was given has been
/// sent, which may have to wait for the remote to make room for it.
///
/// For port forwarding, and not exported. A channel of another class only
/// tells when it is done.
Future<void> forwardChannelSent(SSHForwardChannel channel) =>
    _sent[channel] ?? channel.done;

/// Adapts an [SSHChannel] to behave as an [SSHSocket].
class SSHForwardChannel implements SSHSocket {
  final SSHChannel _channel;

  /// Creates an [SSHForwardChannel] wrapping an underlying [_channel].
  SSHForwardChannel(this._channel) {
    _sent[this] = _sinkController.stream
        .map((data) => data is Uint8List ? data : Uint8List.fromList(data))
        .map((data) => SSHChannelData(data))
        .pipe(_channel.sink);
  }

  final _sinkController = StreamController<List<int>>();

  /// Data received from the remote host.
  @override
  Stream<Uint8List> get stream => _channel.stream.map((data) => data.bytes);

  /// Write to this sink to send data to the remote host.
  @override
  StreamSink<List<int>> get sink => _sinkController.sink;

  /// Close our end of the channel. Returns a future that waits for the
  /// other side to close.
  @override
  Future<void> close() => _channel.close();

  /// A future that completes when both ends of the channel are closed.
  @override
  Future<void> get done => _channel.done;

  /// Destroys the socket in both directions.
  @override
  void destroy() {
    _channel.destroy();
  }

  /// Force flush any buffered outgoing data.
  @override
  Future<void> flush() async {
    await Future.microtask(() {});
    await _channel.flush();
  }
}

/// An [SSHForwardChannel] specifically representing an incoming X11 forwarded channel.
class SSHX11Channel extends SSHForwardChannel {
  /// Originator address reported by the SSH server for this X11 channel.
  final String originatorIP;

  /// Originator port reported by the SSH server for this X11 channel.
  final int originatorPort;

  /// Creates an [SSHX11Channel] with [originatorIP] and [originatorPort].
  SSHX11Channel(
    super.channel, {
    required this.originatorIP,
    required this.originatorPort,
  });
}
