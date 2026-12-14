import 'dart:convert';
import 'dart:io';

import 'package:dartssh2/dartssh2.dart';

/// Connects to a target server through a jump server, as `ssh -J` does, and
/// checks each one's host key against `~/.ssh/known_hosts` under its own
/// name: the target's connection goes through the jump server, but it is the
/// target that has to prove who it is.
void main() async {
  final home =
      Platform.environment['HOME'] ?? Platform.environment['USERPROFILE'];
  final knownHosts =
      SSHKnownHosts.parse(await File('$home/.ssh/known_hosts').readAsString());

  final jumpServer = SSHClient(
    await SSHSocket.connect('<jump server>', 22),
    username: '...',
    onPasswordRequest: () => '...',
    algorithms: SSHAlgorithms(
      hostkey: knownHosts.hostKeyAlgorithms('<jump server>'),
    ),
    onVerifyHostKeyBlob: (_, __, hostKey) =>
        knownHosts.verify('<jump server>', hostKey) == SSHKnownHostStatus.known,
  );

  final client = SSHClient(
    await jumpServer.forwardLocal('<target server>', 22),
    username: '...',
    onPasswordRequest: () => '...',
    algorithms: SSHAlgorithms(
      hostkey: knownHosts.hostKeyAlgorithms('<target server>'),
    ),
    // The target's name, not the jump server's.
    onVerifyHostKeyBlob: (_, __, hostKey) =>
        knownHosts.verify('<target server>', hostKey) ==
        SSHKnownHostStatus.known,
  );

  print(utf8.decode(await client.run('hostname')));
  print(utf8.decode(await client.run('ifconfig')));

  client.close();
  jumpServer.close();
}
