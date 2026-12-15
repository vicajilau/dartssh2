import 'dart:async';
import 'dart:io';

import 'package:dartssh2/src/forward/ssh_forward.dart';

/// Sends [socket] what [channel] receives, and completes once both directions
/// have ended: [socket] has all of it or has left, and [channel] has sent
/// everything it was given.
///
/// The caller passes what it reads from [socket] to [channel]'s sink, and
/// closes that sink when [socket] ends or fails.
Future<void> sendToSocket(Socket socket, SSHForwardChannel channel) async {
  try {
    // Pauses the channel while the socket isn't being read.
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

/// A socket and the channel it is joined to, once there is one.
class SocketTunnel {
  Socket? socket;
  SSHForwardChannel? channel;

  /// Passes data both ways until both have ended.
  Future<void> run(Socket socket, SSHForwardChannel channel) async {
    // Pauses the socket while the server isn't reading. A reset ends it as
    // closing does: what came before still has to be sent.
    channel.sink
        .addStream(socket.handleError((_) {}))
        .whenComplete(channel.sink.close)
        .ignore();
    await sendToSocket(socket, channel);
  }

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
