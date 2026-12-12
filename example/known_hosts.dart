import 'dart:convert';
import 'dart:io';

import 'package:dartssh2/dartssh2.dart';

/// Connects as `ssh` does with the default `StrictHostKeyChecking ask`: the
/// host key is checked against `~/.ssh/known_hosts`, an unknown one is shown
/// to the user and recorded if they accept it, and a changed or revoked one
/// ends the connection. Without a terminal to ask on, an unknown key is
/// refused, as with `StrictHostKeyChecking yes`.
///
/// Usage: `dart run example/known_hosts.dart user@host [port]`
void main(List<String> args) async {
  if (args.isEmpty || !args.first.contains('@')) {
    stderr.writeln('Usage: dart run example/known_hosts.dart user@host [port]');
    exit(64);
  }
  final at = args.first.lastIndexOf('@');
  final username = args.first.substring(0, at);
  final host = args.first.substring(at + 1);
  final port = args.length > 1 ? int.parse(args[1]) : 22;

  final home =
      Platform.environment['HOME'] ?? Platform.environment['USERPROFILE'];
  final file = File('$home/.ssh/known_hosts');
  final knownHosts = SSHKnownHosts.parse(
    await file.exists() ? await file.readAsString() : '',
  );

  final client = SSHClient(
    await SSHSocket.connect(host, port),
    username: username,
    onPasswordRequest: () {
      stdout.write('Password: ');
      stdin.echoMode = false;
      return stdin.readLineSync() ?? exit(1);
    },
    // Ask for a key of a type on record first, as ssh does.
    algorithms: SSHAlgorithms(
      hostkey: knownHosts.hostKeyAlgorithms(host, port: port),
    ),
    onVerifyHostKeyBlob: (type, fingerprint, hostKey) async {
      switch (knownHosts.verify(host, hostKey, port: port)) {
        case SSHKnownHostStatus.known:
          return true;
        case SSHKnownHostStatus.changed:
          stderr.writeln('The host key for $host has changed: maybe an '
              'attack. Remove the old one with ssh-keygen -R if it is not.');
          return false;
        case SSHKnownHostStatus.revoked:
          stderr.writeln('The host key for $host is revoked.');
          return false;
        case SSHKnownHostStatus.unknown:
          if (!stdin.hasTerminal) {
            stderr.writeln('No host key is on record for $host.');
            return false;
          }
          stdout.write('The authenticity of host $host can\'t be '
              'established.\n${SSHHostKey.getType(hostKey)} key fingerprint '
              'is ${utf8.decode(fingerprint)}.\n'
              'Are you sure you want to continue connecting (yes/no)? ');
          if (stdin.readLineSync()?.trim() != 'yes') return false;
          final line = SSHKnownHosts.line(host, hostKey, port: port);
          await file.parent.create(recursive: true);
          await file.writeAsString('$line\n', mode: FileMode.append);
          return true;
      }
    },
  );

  print(utf8.decode(await client.run('hostname')));

  client.close();
  await client.done;
}
