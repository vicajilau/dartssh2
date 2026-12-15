// The SOCKS proxy needs dart:io, as test_utils.dart does.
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

/// How a connection through the SOCKS proxy ends, over the OpenSSH server
/// started by tool/start_test_sshd.sh, to an `nc` listening next to it.
void main() {
  late SSHClient client;
  late SSHDynamicForward forward;

  setUp(() async {
    client = SSHClient(
      await SSHSocket.connect(localSshdHost, localSshdPort),
      username: localSshdUser,
      onPasswordRequest: () => localSshdPassword,
    );
    addTearDown(client.close);
    await client.authenticated;
    forward = await client.forwardDynamic(
      bindHost: '127.0.0.1',
      options: const SSHDynamicForwardOptions(maxConnections: 1),
    );
    addTearDown(forward.close);
  });

  test('a download arrives whole, one after another', () async {
    const size = 10000000;
    for (var i = 0; i < 3; i++) {
      final server = await client.execute(
        'head -c $size /dev/zero | nc -l -p 910$i',
      );
      final download = (await _connect(forward.port, 9100 + i)).data;
      var received = 0;
      while (await download.moveNext()) {
        received += download.current.length;
      }
      expect(received, size, reason: 'download $i');
      await server.done.timeout(const Duration(seconds: 10));
    }
  });

  test('a cancelled download closes the connection to the server', () async {
    final server = await client.execute('yes | nc -l -p 9110');
    final download = (await _connect(forward.port, 9110)).data;
    expect(await download.moveNext(), isTrue);

    await download.cancel();

    // nc exits once its connection is closed.
    await server.done.timeout(const Duration(seconds: 10));
    expect((await client.runWithResult('echo after')).exitCode, 0);
  });

  test('the proxy and its downloads end with the SSH connection', () async {
    await client.execute('yes | nc -l -p 9130');
    final download = (await _connect(forward.port, 9130)).data;
    expect(await download.moveNext(), isTrue);

    await client.close();

    await () async {
      while (await download.moveNext()) {}
    }()
        .timeout(const Duration(seconds: 10));
    expect(forward.isClosed, isTrue);
  });

  for (final (name, port, command) in [
    // nc ends its side at once, and goes on receiving.
    (
      'the server has nothing to send',
      9120,
      'nc -l -p 9120 </dev/null | wc -c'
    ),
    (
      'the server answers after the client left',
      9121,
      '(sleep 1; yes | head -c 100000; sleep 2) | nc -l -p 9121 | wc -c',
    ),
  ]) {
    test('an upload arrives whole when $name', () async {
      const size = 8000000;
      final server = await client.execute(command);
      final counted = server.stdout.cast<List<int>>().transform(utf8.decoder);
      final upload = await _connect(forward.port, port);
      upload.socket.add(Uint8List(size));
      await upload.socket.flush();
      await Future<void>.delayed(const Duration(milliseconds: 200));
      upload.socket.destroy();

      expect(
        int.parse(
          (await counted.join().timeout(const Duration(seconds: 20))).trim(),
        ),
        size,
      );
    });
  }
}

/// A connection through the proxy, with what arrives after the reply.
typedef _Connection = ({Socket socket, StreamIterator<Uint8List> data});

/// Connects to [port] on the server through the SOCKS proxy, trying again
/// until something listens there.
Future<_Connection> _connect(int proxyPort, int port) async {
  int? code;
  for (var attempt = 0; attempt < 50; attempt++) {
    final socket = await Socket.connect('127.0.0.1', proxyPort);
    addTearDown(socket.destroy);
    socket.done.ignore();
    final data = StreamController<Uint8List>();
    final replied = Completer<int>();
    final header = BytesBuilder();
    final subscription = socket.listen(
      (chunk) {
        if (replied.isCompleted) return data.add(chunk);
        header.add(chunk);
        // The greeting's answer and the reply to CONNECT.
        if (header.length < 12) return;
        final bytes = header.takeBytes();
        replied.complete(bytes[3]);
        if (bytes.length > 12) data.add(Uint8List.sublistView(bytes, 12));
      },
      onError: (_) => data.close(),
      onDone: () {
        if (!replied.isCompleted) replied.complete(-1);
        data.close();
      },
    );
    data.onCancel = () async {
      await subscription.cancel();
      socket.destroy();
    };
    socket.add([5, 1, 0]); // version 5, no authentication
    socket.add([5, 1, 0, 1, 127, 0, 0, 1, port >> 8, port & 0xff]);
    code = await replied.future.timeout(const Duration(seconds: 10));
    if (code == 0) return (socket: socket, data: StreamIterator(data.stream));
    socket.destroy();
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }
  fail('The SOCKS proxy kept answering $code');
}
