// Dynamic port forwarding is a stub that throws UnsupportedError on the web
// (see lib/src/forward/dynamic_forward_stub.dart) -- a deliberate platform
// limitation, not something this branch's fix touches.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/msg_userauth.dart';
import 'package:test/test.dart';

void main() {
  group('SSHClient.forwardDynamic', () {
    test('waits for authentication before starting', () async {
      final client = SSHClient(
        _FakeSSHSocket(),
        username: 'demo',
        keepAliveInterval: null,
      );

      // Simulate server auth success so forwardDynamic can proceed.
      scheduleMicrotask(() {
        client.handlePacket(SSH_Message_Userauth_Success().encode());
      });

      final dynamicForward = await client.forwardDynamic(
        bindHost: '127.0.0.1',
        bindPort: 0,
      );

      expect(dynamicForward.port, greaterThan(0));
      expect(dynamicForward.isClosed, isFalse);

      await dynamicForward.close();
      expect(dynamicForward.isClosed, isTrue);

      client.close();
      await client.done;
    });

    test('closes when the client is closed', () async {
      final client = _authenticatedClient(_FakeSSHSocket());
      final forward = await client.forwardDynamic();

      await client.close();
      await pumpEventQueue();

      expect(forward.isClosed, isTrue);
      await expectLater(
        Socket.connect('127.0.0.1', forward.port),
        throwsA(isA<SocketException>()),
      );
    });

    test('closes, with its clients, when the connection is lost', () async {
      final socket = _FakeSSHSocket();
      final client = _authenticatedClient(socket);
      client.done.ignore();
      final forward = await client.forwardDynamic();
      final local = await Socket.connect('127.0.0.1', forward.port);
      addTearDown(local.destroy);
      local.add([5, 1, 0]);
      final received = local.toList();

      socket.fail(StateError('connection lost'));

      await received.timeout(const Duration(seconds: 5));
      expect(forward.isClosed, isTrue);
    });

    test('closes if the connection ends while it is starting', () async {
      final client = _authenticatedClient(_FakeSSHSocket());
      await client.authenticated;
      final starting = client.forwardDynamic();
      await Future<void>.microtask(() {});
      await client.close();

      final forward = await starting;
      await pumpEventQueue();
      expect(forward.isClosed, isTrue);
    });

    test('fails once the connection has ended', () async {
      final client = _authenticatedClient(_FakeSSHSocket());
      await client.authenticated;
      await client.close();

      await expectLater(
        client.forwardDynamic(),
        throwsA(isA<SSHStateError>()),
      );
    });

    test('can be closed before the client is', () async {
      final client = _authenticatedClient(_FakeSSHSocket());
      final forward = await client.forwardDynamic();
      await forward.close();
      await client.close();
      await client.done;
    });
  });
}

SSHClient _authenticatedClient(SSHSocket socket) {
  final client = SSHClient(socket, username: 'demo', keepAliveInterval: null);
  scheduleMicrotask(() {
    client.handlePacket(SSH_Message_Userauth_Success().encode());
  });
  return client;
}

class _FakeSSHSocket implements SSHSocket {
  final _inputController = StreamController<Uint8List>();
  final _doneCompleter = Completer<void>();

  void fail(Object error) => _inputController.addError(error);

  @override
  Stream<Uint8List> get stream => _inputController.stream;

  @override
  StreamSink<List<int>> get sink => _NoopSink();

  @override
  Future<void> get done => _doneCompleter.future;

  @override
  Future<void> close() async {
    if (!_doneCompleter.isCompleted) {
      _doneCompleter.complete();
    }
    await _inputController.close();
  }

  @override
  void destroy() {
    if (!_doneCompleter.isCompleted) {
      _doneCompleter.complete();
    }
    unawaited(_inputController.close());
  }

  @override
  Future<void> flush() async {}
}

class _NoopSink implements StreamSink<List<int>> {
  @override
  void add(List<int> data) {}

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final _ in stream) {}
  }

  @override
  Future<void> close() async {}

  @override
  Future<void> get done async {}
}
