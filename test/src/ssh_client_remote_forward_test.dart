import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/msg_channel.dart';
import 'package:dartssh2/src/message/msg_request.dart';
import 'package:dartssh2/src/ssh_client.dart' show clientTestHooks;
import 'package:dartssh2/src/ssh_packet.dart';
import 'package:dartssh2/src/ssh_transport.dart' show transportTestHooks;
import 'package:test/test.dart';

import '../forward_utils.dart';

/// How `SSHRemoteForward.connections` ends.
void main() {
  late FakeSSHSocket socket;
  late SSHClient client;
  late SSHRemoteForward forward;

  setUp(() async {
    socket = FakeSSHSocket();
    client = authenticatedClient(socket);
    client.done.ignore();
    addTearDown(client.close);
    await client.authenticated;

    final starting = client.forwardRemote(host: 'localhost', port: 8080);
    await pumpEventQueue();
    client.handlePacket(SSH_Message_Request_Success(Uint8List(0)).encode());
    forward = (await starting)!;
  });

  Uint8List connection(int id) => SSH_Message_Channel_Open.forwardedTcpip(
        senderChannel: id,
        initialWindowSize: mib,
        maximumPacketSize: 32768,
        host: 'localhost',
        port: 8080,
        originatorIP: '192.0.2.1',
        originatorPort: 5000,
      ).encode();

  final ends = <String, Future<void> Function()>{
    'the connection is lost': () async =>
        socket.fail(StateError('connection lost')),
    'the client is closed': () => client.close(),
    'it is closed': () async => forward.close(),
    'it is cancelled': () async {
      final cancelling = client.cancelForwardRemote(forward);
      await pumpEventQueue();
      client.handlePacket(SSH_Message_Request_Success(Uint8List(0)).encode());
      expect(await cancelling, isTrue);
    },
  };

  for (final MapEntry(key: name, value: end) in ends.entries) {
    test('ends when $name', () async {
      final connections = forward.connections.toList();
      client.handlePacket(connection(1));
      await end();
      expect(
        await connections.timeout(const Duration(seconds: 5)),
        hasLength(1),
      );
    });
  }

  test('is not given once the connection has ended', () async {
    final starting = client.forwardRemote(host: 'localhost', port: 8081);
    await pumpEventQueue();
    client.handlePacket(SSH_Message_Request_Success(Uint8List(0)).encode());
    // Before the answer gets to forwardRemote.
    unawaited(client.close());
    await expectLater(starting, throwsA(isA<SSHStateError>()));
  });

  test('closing it leaves the SSH connection open', () async {
    // Past the key exchange, to take packets from the socket.
    transportTestHooks(clientTestHooks(client).transport).kexInProgress = false;
    socket.receive(utf8.encode('SSH-2.0-test\r\n'));

    var count = 0;
    forward.connections.listen((_) {
      count++;
      forward.close();
    });
    // Arriving together, the second is handled while the first closes it.
    final packets = BytesBuilder();
    for (var id = 1; id <= 3; id++) {
      packets.add(SSHPacket.pack(connection(id), align: 8));
    }
    socket.receive(packets.takeBytes());
    await pumpEventQueue();

    expect(count, 1);
    expect(client.isClosed, isFalse);
  });
}
