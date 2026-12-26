import 'dart:async';
import 'dart:io';

import 'package:dartssh2/src/forward/ssh_forward.dart';

/// Joins [socket] to [channel], and completes once both directions have ended:
/// [socket] has all that [channel] received or has left, and [channel] has
/// sent everything that came from [socket].
///
/// Each side is paused while the other isn't reading. [input] is what is read
/// from [socket], for a caller that is already listening to it.
Future<void> joinSocket(
  Socket socket,
  SSHForwardChannel channel, {
  Stream<List<int>>? input,
}) async {
  // A reset ends it as closing does: what came before still has to be sent.
  channel.sink
      .addStream((input ?? socket).handleError((_) {}))
      .whenComplete(channel.sink.close)
      .ignore();
  try {
    await socket.addStream(channel.stream);
    // The channel has no more to send, but may still be receiving.
    await socket.close();
  } catch (_) {
    // The socket's peer left. Reading from it ends on its own, after what it
    // sent.
  }
  // What the socket's peer sent still has to reach the channel's.
  await Future.any([forwardChannelSent(channel), channel.done])
      .catchError((_) {});
}

/// Turns off Nagle's algorithm on [socket], as OpenSSH does on the sockets it
/// forwards. With it on, a small write waits for the one before it to be
/// acknowledged, about 40 ms when the peer is answering.
///
/// Like OpenSSH, carries on if it fails, which only makes [socket] slower.
void setNoDelay(Socket socket) {
  try {
    socket.setOption(SocketOption.tcpNoDelay, true);
  } on SocketException {
    // Such as a connection that is already gone.
  }
}

/// A socket and the channel it is joined to, once there is one.
class SocketTunnel {
  Socket? socket;
  SSHForwardChannel? channel;

  void destroy() {
    channel?.destroy();
    socket?.destroy();
  }
}

/// What every forward that listens on a port does when it is closed.
abstract class PortForwardBase implements SSHPortForward {
  final _done = Completer<void>();
  Future<void>? _closing;
  var _closed = false;

  @override
  bool get isClosed => _closed;

  @override
  Future<void> get done => _done.future;

  @override
  Future<void> close() {
    _closed = true;
    return _closing ??= shutDown().whenComplete(_done.complete);
  }

  /// Stops listening and ends the open connections. Called once.
  Future<void> shutDown();
}
