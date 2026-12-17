import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:test/test.dart';

/// Closing a connection whose socket has failed (#280). An error nobody
/// handles fails the test it escapes from.
void main() {
  group('when the socket fails to close', () {
    test('close() completes, and destroys the socket', () async {
      final socket = _FailingSocket();
      final client = SSHClient(socket, username: 'user');
      client.authenticated.ignore();

      await client.close();

      expect(socket.destroyed, isTrue);
      await client.done;
    });

    test('the server closing first leaves no unhandled error', () async {
      final socket = _FailingSocket();
      final client = SSHClient(socket, username: 'user');

      unawaited(socket.incoming.close());

      await expectLater(
        client.authenticated,
        throwsA(isA<SSHAuthAbortError>()),
      );
      await pumpEventQueue();
      expect(socket.destroyed, isTrue);
    });
  });

  test(
    'a server that closes on accepting leaves no unhandled error',
    () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((socket) => socket.destroy());

      for (var i = 0; i < 50; i++) {
        final client = SSHClient(
          await SSHSocket.connect('127.0.0.1', server.port),
          username: 'user',
        );
        client.done.ignore();
        // Not awaited, so its error would have nowhere to go.
        if (i.isEven) unawaited(client.close());
        await expectLater(client.authenticated, throwsA(isA<SSHAuthError>()));
      }
      await pumpEventQueue();
    },
    testOn: 'vm',
  );
}

/// A socket that fails to close, with the error of an earlier write.
class _FailingSocket implements SSHSocket {
  final incoming = StreamController<Uint8List>();
  final _outgoing = StreamController<List<int>>()..stream.listen((_) {});

  var destroyed = false;

  @override
  Stream<Uint8List> get stream => incoming.stream;

  @override
  StreamSink<List<int>> get sink => _outgoing.sink;

  // Never completes: the stream's end arrives before the error does.
  @override
  final Future<void> done = Completer<void>().future;

  @override
  Future<void> close() async => throw StateError('Broken pipe');

  @override
  void destroy() => destroyed = true;

  @override
  Future<void> flush() async {}
}
