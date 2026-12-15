@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/msg_channel.dart';
import 'package:dartssh2/src/message/msg_request.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:test/test.dart';

import '../forward_utils.dart';

/// How `SSHClient` starts and ends the forwards. What they do with each
/// connection is in port_forward_test.dart.
void main() {
  late FakeSSHSocket socket;
  late SSHClient client;

  setUp(() async {
    socket = FakeSSHSocket();
    client = authenticatedClient(socket);
    client.done.ignore();
    addTearDown(client.close);
    await client.authenticated;
  });

  /// Answers the request for a port on the server, once it is sent.
  Future<SSHPortForward> remotePort({int? bindPort, SSHMessage? reply}) async {
    final starting = client.forwardRemotePort(
      '127.0.0.1',
      9,
      bindPort: bindPort,
    )..ignore(); // It may fail before it is returned.
    await pumpEventQueue();
    client.handlePacket(
      (reply ?? SSH_Message_Request_Success(Uint8List(0))).encode(),
    );
    return starting;
  }

  final starts = <String, Future<SSHPortForward> Function()>{
    'forwardLocalPort': () => client.forwardLocalPort('example.com', 80),
    'forwardLocalPortToUnix': () =>
        client.forwardLocalPortToUnix('/run/app.sock'),
    'forwardRemotePort': () => remotePort(bindPort: 8080),
  };

  for (final MapEntry(key: name, value: start) in starts.entries) {
    group(name, () {
      test('closes when the client is closed', () async {
        final forward = await start();
        expect(forward.isClosed, isFalse);
        await client.close();
        await forward.done.timeout(const Duration(seconds: 5));
        expect(forward.isClosed, isTrue);
      });

      test('closes when the connection is lost', () async {
        final forward = await start();
        socket.fail(StateError('connection lost'));
        await forward.done.timeout(const Duration(seconds: 5));
      });

      test('fails once the connection has ended', () async {
        await client.close();
        await expectLater(start(), throwsA(isA<SSHStateError>()));
      });
    });
  }

  test('a local forward listens on a free port of this machine', () async {
    final forward = await client.forwardLocalPort('example.com', 80);
    expect(forward.host, '127.0.0.1');
    expect(forward.port, greaterThan(0));
    (await Socket.connect(forward.host, forward.port)).destroy();
  });

  test('closing the client reports no failed connections', () async {
    final errors = <Object>[];
    final forward = await client.forwardLocalPort(
      'example.com',
      80,
      onConnectionError: (error, _) => errors.add(error),
    );
    // The server never answers whether it can connect.
    final local = await Socket.connect('127.0.0.1', forward.port);
    addTearDown(local.destroy);
    await Future<void>.delayed(const Duration(milliseconds: 50));
    await client.close();
    await local.drain<void>().timeout(const Duration(seconds: 5));
    expect(errors, isEmpty);
  });

  test('a local forward fails if its port is taken', () async {
    final server = await ServerSocket.bind('127.0.0.1', 0);
    addTearDown(server.close);
    await expectLater(
      client.forwardLocalPort('example.com', 80, bindPort: server.port),
      throwsA(isA<SocketException>()),
    );
  });

  test('a remote forward tells the port the server picked', () async {
    final forward = await remotePort(
      reply:
          SSH_Message_Request_Success(Uint8List.fromList([0, 0, 0x9c, 0x40])),
    );
    expect((forward.host, forward.port), ('localhost', 40000));
  });

  test('a remote forward fails if the server refuses', () async {
    await expectLater(
      remotePort(bindPort: 80, reply: SSH_Message_Request_Failure()),
      throwsA(
        isA<SSHForwardError>()
            .having((e) => e.message, 'message', contains('localhost:80')),
      ),
    );
  });

  test('a remote forward connects what the server accepts', () async {
    final target = await ServerSocket.bind('127.0.0.1', 0);
    addTearDown(target.close);
    final starting =
        client.forwardRemotePort('127.0.0.1', target.port, bindPort: 8080);
    await pumpEventQueue();
    client.handlePacket(SSH_Message_Request_Success(Uint8List(0)).encode());
    await starting;

    client.handlePacket(
      SSH_Message_Channel_Open.forwardedTcpip(
        senderChannel: 7,
        initialWindowSize: mib,
        maximumPacketSize: 32768,
        host: 'localhost',
        port: 8080,
        originatorIP: '192.0.2.1',
        originatorPort: 5000,
      ).encode(),
    );
    final accepted = await target.first.timeout(const Duration(seconds: 5));
    addTearDown(accepted.destroy);
  });

  test('SSHRemoteForward can be closed after the connection ends', () async {
    final starting = client.forwardRemote(port: 8080);
    await pumpEventQueue();
    client.handlePacket(SSH_Message_Request_Success(Uint8List(0)).encode());
    final forward = await starting;
    await client.close();
    forward!.close();
    await pumpEventQueue();
  });
}
