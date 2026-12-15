import 'package:dartssh2/src/forward/port_forward_types.dart';
import 'package:dartssh2/src/forward/ssh_forward.dart';

/// Stub implementation for platforms without `dart:io`.
Future<SSHPortForward> startLocalPortForward({
  required String bindHost,
  required int? bindPort,
  required LocalPortForwardDial dial,
  SSHForwardErrorHandler? onConnectionError,
}) async {
  throw UnsupportedError(_message);
}

/// Stub implementation for platforms without `dart:io`.
Future<SSHPortForward> startRemotePortForward({
  required String localHost,
  required int localPort,
  required Future<RemotePortListener> Function() request,
  SSHForwardErrorHandler? onConnectionError,
}) async {
  throw UnsupportedError(_message);
}

const _message =
    'Port forwarding requires dart:io and is not supported on this platform.';
