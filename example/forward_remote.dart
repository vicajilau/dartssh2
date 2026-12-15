import 'dart:io';

import 'package:dartssh2/dartssh2.dart';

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

  final forward = await client.forwardRemotePort(
    'localhost',
    22,
    bindPort: 2222,
    onConnectionError: (error, _) => print('Connection failed: $error'),
  );

  print('Forwarding ${forward.host}:${forward.port} on the server to port 22');

  // Forwards until the SSH connection ends.
  await client.done;
}
