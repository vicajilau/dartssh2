import 'dart:io';

import 'package:dartssh2/dartssh2.dart';

/// Example of forwarding a local TCP port to a remote Unix domain socket using `ssh -L localPort:remoteSocketPath`.
void main(List<String> args) async {
  final socket = await SSHSocket.connect('localhost', 22);

  final client = SSHClient(
    socket,
    username: 'root',
    onPasswordRequest: () {
      stdout.write('Password: ');
      stdin.echoMode = false;
      return stdin.readLineSync() ?? exit(1);
    },
  );

  await client.authenticated;

  final forward = await client.forwardLocalPortToUnix(
    '/var/run/docker.sock',
    bindPort: 8080,
    onConnectionError: (error, _) => print('Connection failed: $error'),
  );

  print('Listening on ${forward.host}:${forward.port}');

  // Forwards until the SSH connection ends.
  await client.done;
}
