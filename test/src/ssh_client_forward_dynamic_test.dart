// Dynamic port forwarding is a stub that throws UnsupportedError on the web
// (see lib/src/forward/dynamic_forward_stub.dart) -- a deliberate platform
// limitation, not something this branch's fix touches.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/msg_userauth.dart';
import 'package:test/test.dart';

import '../forward_utils.dart';

void main() {
  group('SSHClient.forwardDynamic', () {
    test('waits for authentication before starting', () async {
      final client = SSHClient(
        FakeSSHSocket(),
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
      final client = authenticatedClient(FakeSSHSocket());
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
      final socket = FakeSSHSocket();
      final client = authenticatedClient(socket);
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
      final client = authenticatedClient(FakeSSHSocket());
      await client.authenticated;
      final starting = client.forwardDynamic();
      await Future<void>.microtask(() {});
      await client.close();

      final forward = await starting;
      await pumpEventQueue();
      expect(forward.isClosed, isTrue);
    });

    test('fails once the connection has ended', () async {
      final client = authenticatedClient(FakeSSHSocket());
      await client.authenticated;
      await client.close();

      await expectLater(
        client.forwardDynamic(),
        throwsA(isA<SSHStateError>()),
      );
    });

    test('can be closed before the client is', () async {
      final client = authenticatedClient(FakeSSHSocket());
      final forward = await client.forwardDynamic();
      await forward.close();
      await client.close();
      await client.done;
    });
  });
}
