// Port forwarding needs dart:io, as test_utils.dart does.
@TestOn('vm')
@Tags(['integration'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

/// Forwarded ports over the OpenSSH server started by
/// tool/start_test_sshd.sh.
void main() {
  late SSHClient client;
  late List<Object> errors;

  setUp(() async {
    errors = [];
    client = SSHClient(
      await SSHSocket.connect(localSshdHost, localSshdPort),
      username: localSshdUser,
      onPasswordRequest: () => localSshdPassword,
    );
    addTearDown(client.close);
    await client.authenticated;
  });

  /// Runs [command] on the server once [ready] succeeds there.
  Future<SSHSession> serve(String command, String ready) async {
    final session = await client.execute(command);
    final result = await client.runWithResult(
      'for i in \$(seq 100); do $ready && exit 0; sleep 0.1; done; exit 1',
    );
    expect(result.exitCode, 0, reason: 'nothing listens on the server');
    return session;
  }

  /// Without connecting, which would use up a one-shot listener.
  String listening(int port) => 'netstat -ltn | grep -q ":$port "';

  Future<int> download(int port) async {
    final socket = await Socket.connect('127.0.0.1', port);
    addTearDown(socket.destroy);
    return socket
        .fold<int>(0, (sum, data) => sum + data.length)
        .timeout(const Duration(seconds: 20));
  }

  test('a local port downloads whole, and outlives a refused one', () async {
    const size = 10000000;
    final forward = await client.forwardLocalPort(
      '127.0.0.1',
      9200,
      onConnectionError: (error, _) => errors.add(error),
    );
    expect(await download(forward.port), 0);
    expect(errors, [isA<SSHChannelOpenError>()]);

    await serve('head -c $size /dev/zero | nc -l -p 9200', listening(9200));
    expect(await download(forward.port), size);
    expect(errors, hasLength(1));
  });

  test('a local port uploads whole', () async {
    const size = 8000000;
    final server = await serve(
      'nc -l -p 9201 </dev/null | wc -c',
      listening(9201),
    );
    final counted = server.stdout.cast<List<int>>().transform(utf8.decoder);
    final forward = await client.forwardLocalPort('127.0.0.1', 9201);
    final socket = await Socket.connect('127.0.0.1', forward.port);
    addTearDown(socket.destroy);
    socket.add(Uint8List(size));
    await socket.close();
    expect(
      int.parse(
        (await counted.join().timeout(const Duration(seconds: 20))).trim(),
      ),
      size,
    );
  });

  test('a client that leaves closes its connection on the server', () async {
    final server = await serve('yes | nc -l -p 9202', listening(9202));
    final forward = await client.forwardLocalPort(
      '127.0.0.1',
      9202,
      onConnectionError: (error, _) => errors.add(error),
    );
    final socket = await Socket.connect('127.0.0.1', forward.port);
    await socket.first;
    socket.destroy();
    // nc exits once its connection is closed.
    await server.done.timeout(const Duration(seconds: 10));
    expect(errors, isEmpty);
  });

  test('a local port reaches a Unix socket', () async {
    const size = 1000000;
    const path = '/tmp/dartssh2-forward.sock';
    await serve(
      'rm -f $path; head -c $size /dev/zero | socat -u - UNIX-LISTEN:$path',
      '[ -S $path ]',
    );
    final forward = await client.forwardLocalPortToUnix(path);
    expect(await download(forward.port), size);
  });

  test('a port on the server reaches this machine until closed', () async {
    const size = 5000000;
    final target = await ServerSocket.bind('127.0.0.1', 0);
    addTearDown(target.close);
    target.listen((socket) {
      socket.listen((_) {});
      socket.add(Uint8List(size));
      socket.close();
    });
    final forward = await client.forwardRemotePort(
      '127.0.0.1',
      target.port,
      onConnectionError: (error, _) => errors.add(error),
    );
    final command = 'nc 127.0.0.1 ${forward.port} </dev/null | wc -c';

    for (var i = 0; i < 3; i++) {
      final result = await client.runWithResult(command);
      expect(int.parse(utf8.decode(result.stdout).trim()), size);
    }
    expect(errors, isEmpty);

    await forward.close();
    final check = await client.runWithResult(listening(forward.port));
    expect(check.exitCode, isNot(0));
  });

  test('a server that cannot listen on a port says so', () async {
    final first = await client.forwardRemotePort('127.0.0.1', 9);
    await expectLater(
      client.forwardRemotePort('127.0.0.1', 9, bindPort: first.port),
      throwsA(isA<SSHForwardError>()),
    );
  });
}
