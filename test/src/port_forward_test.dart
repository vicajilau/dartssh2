// Port forwarding needs dart:io.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/forward/port_forward_io.dart';
import 'package:test/test.dart';

import '../forward_utils.dart';
import '../socket_buffers.dart';

/// Forwards with real sockets and real channels, whose server side is a
/// [TestRemote]. An error nobody handles fails the test it escapes from.
void main() {
  late List<TestRemote> remotes;
  late List<Object> errors;

  setUp(() {
    remotes = [];
    errors = [];
  });

  TestRemote newRemote() {
    final remote = TestRemote();
    addTearDown(remote.controller.destroy);
    remotes.add(remote);
    return remote;
  }

  Future<SSHPortForward> startLocal({
    Future<SSHForwardChannel> Function(String host, int port)? dial,
  }) async {
    final forward = await startLocalPortForward(
      bindHost: '127.0.0.1',
      bindPort: null,
      dial: dial ?? (_, __) async => newRemote().channel,
      onConnectionError: (error, _) => errors.add(error),
    );
    addTearDown(forward.close);
    return forward;
  }

  Future<_Peer> connect(SSHPortForward forward) async {
    final count = remotes.length;
    final peer = _Peer(await Socket.connect(forward.host, forward.port));
    await until(() => remotes.length > count);
    return peer;
  }

  group('a local forward', () {
    test('carries data both ways', () async {
      final forward = await startLocal();
      final peer = await connect(forward);
      final remote = remotes.single..read();

      peer.socket.add(Uint8List(3 * mib));
      unawaited(remote.send(5 * mib).then((_) => remote.sendEOF()));
      await peer.ended;
      expect(peer.received, 5 * mib);
      unawaited(peer.socket.close());

      await until(() => remote.closed);
      expect(remote.received, 3 * mib);
      expect(errors, isEmpty);
    });

    test('tells where the connection came from', () async {
      final origins = <(String, int)>[];
      final forward = await startLocal(
        dial: (host, port) async {
          origins.add((host, port));
          return newRemote().channel;
        },
      );
      final peer = await connect(forward);
      expect(origins, [('127.0.0.1', peer.socket.port)]);
    });

    test('ends only the connection whose target refuses it', () async {
      var refuse = false;
      final forward = await startLocal(
        dial: (_, __) async {
          if (refuse) throw SSHChannelOpenError(2, 'Connection refused');
          return newRemote().channel;
        },
      );
      final open = await connect(forward);
      refuse = true;
      final refused = _Peer(await Socket.connect('127.0.0.1', forward.port));
      await refused.ended;
      expect(errors, [isA<SSHChannelOpenError>()]);

      refuse = false;
      await connect(forward);
      await remotes.first.send(100);
      await until(() => open.received == 100);
    });

    test('closes the channel when its client leaves', () async {
      final forward = await startLocal();
      final peer = await connect(forward);
      unawaited(remotes.single.send(1000 * mib));
      await until(() => peer.received > 0);
      peer.socket.destroy();
      await until(() => remotes.single.closed);
      expect(errors, isEmpty);
    });

    test('does not read more than the server does', () async {
      // A window, and what the socket held when it was read.
      final most = TestRemote.window + socketsHold + 8 * mib;
      final size = most + 32 * mib;
      final forward = await startLocal();
      final peer = await connect(forward);
      final remote = remotes.single;
      peer.socket.add(Uint8List(size));
      unawaited(peer.socket.close());
      await until(() => remote.channel.given > 0);
      await settled(() => remote.channel.given);
      expect(remote.channel.given, lessThan(most));

      remote.read();
      await until(() => remote.receivedEOF);
      expect(remote.received, size);
    });

    test('sends all of an upload whose client was reset', () async {
      const size = 4 * mib;
      final forward = await startLocal();
      final peer = await connect(forward);
      final remote = remotes.single..read();
      peer.socket.add(Uint8List(size));
      await until(() => remote.received == size);
      peer.socket.setRawOption(
        // SO_LINGER with no time, so that closing resets the connection.
        RawSocketOption(
          RawSocketOption.levelSocket,
          Platform.isLinux ? 13 : 0x80,
          Uint8List.fromList([1, 0, 0, 0, 0, 0, 0, 0]),
        ),
      );
      peer.socket.destroy();
      await until(() => remote.receivedEOF);
      expect(remote.received, size);
      expect(errors, isEmpty);
    });

    test('does not mind clients that leave at once', () async {
      final forward = await startLocal();
      for (var i = 0; i < 100; i++) {
        (await Socket.connect('127.0.0.1', forward.port)).destroy();
      }
      final peer = await connect(forward);
      await remotes.last.send(10);
      await until(() => peer.received == 10);
    });

    test('closed, ends its connections and frees the port', () async {
      final forward = await startLocal();
      final peers = [for (var i = 0; i < 3; i++) await connect(forward)];
      expect(forward.isClosed, isFalse);

      await forward.close();

      expect(forward.isClosed, isTrue);
      await forward.done;
      for (final peer in peers) {
        await peer.ended;
      }
      expect(remotes.every((remote) => remote.closed), isTrue);
      final server = await ServerSocket.bind('127.0.0.1', forward.port);
      await server.close();
      expect(errors, isEmpty);
    });

    test('closed while connecting, closes the channel it gets', () async {
      final channel = Completer<SSHForwardChannel>();
      final forward = await startLocal(dial: (_, __) => channel.future);
      final peer = _Peer(await Socket.connect('127.0.0.1', forward.port));
      await Future<void>.delayed(const Duration(milliseconds: 50));

      await forward.close();
      await peer.ended;
      final remote = newRemote();
      channel.complete(remote.channel);
      await until(() => remote.closed);
      expect(errors, isEmpty);
    });

    test('closed while connecting, does not report that it failed', () async {
      final channel = Completer<SSHForwardChannel>();
      final forward = await startLocal(dial: (_, __) => channel.future);
      final peer = _Peer(await Socket.connect('127.0.0.1', forward.port));
      await Future<void>.delayed(const Duration(milliseconds: 50));

      await forward.close();
      await peer.ended;
      channel.completeError(SSHStateError('SSH connection closed'));
      await pumpEventQueue();
      expect(errors, isEmpty);
    });

    test('closed twice, waits both times', () async {
      final forward = await startLocal();
      await connect(forward);
      final first = forward.close();
      expect(forward.close(), same(first));
      await first;
    });
  });

  group('a remote forward', () {
    late ServerSocket target;
    late List<_Peer> accepted;
    late StreamController<SSHForwardChannel> connections;
    late int cancelled;

    setUp(() async {
      target = await ServerSocket.bind('127.0.0.1', 0);
      addTearDown(target.close);
      accepted = [];
      target.listen((socket) => accepted.add(_Peer(socket)));
      connections = StreamController();
      cancelled = 0;
    });

    Future<SSHPortForward> startRemote({int? port}) async {
      final forward = await startRemotePortForward(
        localHost: '127.0.0.1',
        localPort: port ?? target.port,
        request: () async => (
          host: 'localhost',
          port: 2222,
          connections: connections.stream,
          cancel: () async {
            cancelled++;
          },
        ),
        onConnectionError: (error, _) => errors.add(error),
      );
      addTearDown(forward.close);
      return forward;
    }

    test('carries data both ways', () async {
      final forward = await startRemote();
      expect((forward.host, forward.port), ('localhost', 2222));
      final remote = newRemote()..read();
      connections.add(remote.channel);
      // Sent before this side has connected.
      unawaited(remote.send(5 * mib).then((_) => remote.sendEOF()));
      await until(() => accepted.isNotEmpty);

      final peer = accepted.single;
      peer.socket.add(Uint8List(3 * mib));
      await peer.ended;
      expect(peer.received, 5 * mib);
      unawaited(peer.socket.close());
      await until(() => remote.closed);
      expect(remote.received, 3 * mib);
    });

    test('ends only the connection nothing accepts here', () async {
      final unused = await ServerSocket.bind('127.0.0.1', 0);
      final port = unused.port;
      await unused.close();
      await startRemote(port: port);
      final refused = newRemote();
      connections.add(refused.channel);
      await until(() => refused.closed);
      expect(errors, [isA<SocketException>()]);

      final server = await ServerSocket.bind('127.0.0.1', port);
      addTearDown(server.close);
      server.listen((socket) => accepted.add(_Peer(socket)));
      connections.add(newRemote().channel);
      await until(() => accepted.isNotEmpty);
    });

    test('closed, tells the server and ends its connections', () async {
      final forward = await startRemote();
      connections.add(newRemote().channel);
      await until(() => accepted.isNotEmpty);

      await forward.close();
      await forward.close();

      expect(cancelled, 1);
      expect(remotes.single.closed, isTrue);
      await accepted.single.ended;
      expect(errors, isEmpty);
    });

    test('closes a connection that arrives while it is closing', () async {
      final late = newRemote();
      final forward = await startRemotePortForward(
        localHost: '127.0.0.1',
        localPort: target.port,
        request: () async => (
          host: 'localhost',
          port: 2222,
          connections: connections.stream,
          cancel: () async {
            connections.add(late.channel);
            await pumpEventQueue();
          },
        ),
      );
      await forward.close();
      expect(late.closed, isTrue);
      expect(accepted, isEmpty);
    });
  });
}

/// One end of a socket, counting what it gets.
class _Peer {
  _Peer(this.socket) {
    addTearDown(socket.destroy);
    socket.done.ignore();
    socket.listen(
      (data) => received += data.length,
      onError: (_) {},
      onDone: _ended.complete,
    );
  }

  final Socket socket;
  var received = 0;
  final _ended = Completer<void>();

  /// Completes when the other end has no more to send.
  Future<void> get ended => _ended.future.timeout(const Duration(seconds: 10));
}
