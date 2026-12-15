import 'package:dartssh2/src/forward/ssh_forward.dart';

/// Opens a channel for a connection from [originHost]:[originPort].
typedef LocalPortForwardDial = Future<SSHForwardChannel> Function(
  String originHost,
  int originPort,
);

/// A port the server listens on for this client.
typedef RemotePortListener = ({
  String host,
  int port,
  Stream<SSHForwardChannel> connections,
  Future<void> Function() cancel,
});
