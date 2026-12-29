// The SOCKS proxy needs dart:io.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/msg_channel.dart';
import 'package:test/test.dart';

import '../forward_utils.dart';
import '../socket_buffers.dart';

/// What a connection can hold while one end isn't reading: a window, what
/// the sockets hold, and what is on its way. Not all of [_size].
final _most = TestRemote.window + socketsHold + 8 * mib;

/// More than [_most], in whole MiB.
final _size = (_most ~/ mib + 32) * mib;

/// How a SOCKS connection ends, with real clients and real channels, whose
/// server side is a [TestRemote]. An error nobody handles fails the test it
/// escapes from.
void main() {
  late List<TestRemote> remotes;
  late SSHDynamicForward forward;

  Future<void> start({int maxConnections = 128}) async {
    remotes = [];
    forward = await startDynamicForward(
      bindHost: '127.0.0.1',
      bindPort: 0,
      options: SSHDynamicForwardOptions(maxConnections: maxConnections),
      dial: (_, __) async {
        final remote = TestRemote();
        addTearDown(remote.controller.destroy);
        remotes.add(remote);
        return remote.channel;
      },
    );
    addTearDown(forward.close);
  }

  group('a download', () {
    test('arrives whole when the client is slower than the remote', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      final remote = remotes.single;
      client.pause();
      unawaited(remote.send(10 * mib).then((_) => remote.sendEOF()));
      await settled(() => remote.sent);
      client.resume();

      final received = await client.rest();
      expect(received.length, 10 * mib);
      for (var i = 0; i < received.length; i += TestRemote.packetSize) {
        expect(received[i], i ~/ TestRemote.packetSize % 256);
      }
    });

    test('waits for a client that is not reading', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      client.pause();
      unawaited(remotes.single.send(_size));

      await settled(() => remotes.single.sent);
      expect(remotes.single.sent, lessThan(_most));

      client.resume();
      await until(() => remotes.single.sent == _size);
    });

    test('cancelled by the client closes the channel', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      unawaited(remotes.single.send(1000 * mib));

      client.socket.destroy();

      await until(() => remotes.single.closed);
    });
  });

  group('an upload', () {
    test('arrives whole from a client that leaves before the answer', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      final remote = remotes.single;
      final size = await client.sendMoreThan(remote);
      client.socket.destroy();

      for (var i = 0; i < 5; i++) {
        await remote.send(100);
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      expect(remote.received, lessThan(size));
      expect(remote.closed, isFalse);

      remote.read();
      await until(() => remote.closed);
      expect(remote.received, size);
    });

    test('arrives whole from a client that resets the connection', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      final remote = remotes.single;
      final size = await client.sendMoreThan(remote);
      // Leaving with data unread resets the connection.
      client.pause();
      await remote.send(mib);
      await settled(() => remote.sent);
      client.socket.destroy();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(remote.closed, isFalse);

      // The channel closes after it, though the remote goes on.
      remote.read();
      await until(() => remote.closed);
      expect(remote.received, size);
    });

    test('waits for a remote that is not reading', () async {
      final size = _size ~/ mib;
      await start();
      final client = await _SocksClient.connect(forward.port);
      final remote = remotes.single;
      var sent = 0;
      unawaited(() async {
        for (; sent < size; sent++) {
          client.socket.add(Uint8List(mib));
          await client.socket.flush();
        }
        await client.socket.close();
      }());
      await settled(() => sent);
      expect(sent * mib, lessThan(_most));

      remote.read();
      await until(() => remote.receivedEOF);
      expect(remote.received, size * mib);
    });

    test('starts with what the client sent along with its request', () async {
      await start();
      final socket = await Socket.connect('127.0.0.1', forward.port);
      addTearDown(socket.destroy);
      socket.add([5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80, 1, 2, 3]);
      await until(() => remotes.isNotEmpty);
      await until(() => remotes.single.received == 3);
      socket.add([4, 5]);
      unawaited(socket.close());
      await until(() => remotes.single.receivedEOF);
      expect(remotes.single.received, 5);
    });

    test('arrives whole when the remote has nothing more to send', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      final remote = remotes.single..read();
      remote.sendEOF();
      await client.ended;

      client.socket.add(Uint8List(4 * mib));
      await client.socket.flush();
      unawaited(client.socket.close());

      await until(() => remote.closed);
      expect(remote.received, 4 * mib);
    });

    test('that ended still gets its answer', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      final remote = remotes.single..read();
      client.socket.add([1, 2, 3]);
      await client.socket.flush();
      unawaited(client.socket.close());

      await until(() => remote.receivedEOF);
      expect(remote.received, 3);
      expect(remote.closed, isFalse);
      await remote.send(1000);
      remote.sendEOF();

      expect(await client.rest(), hasLength(1000));
      await until(() => remote.closed);
    });
  });

  group('maxConnections', () {
    test('does not count connections that have finished', () async {
      await start(maxConnections: 2);
      for (var i = 0; i < 6; i++) {
        final client = await _SocksClient.connect(forward.port);
        expect(client.reply, 0, reason: 'connection $i');
        remotes.last.sendEOF();
        await client.rest();
        client.socket.destroy();
        await until(() => remotes.last.closed);
      }
    });

    test('does not count a client that stays after its channel closed',
        () async {
      await start(maxConnections: 1);
      final client = await _SocksClient.connect(forward.port);
      remotes.single.sendClose();
      await client.ended;
      await pumpEventQueue();

      expect((await _SocksClient.connect(forward.port)).reply, 0);
    });

    test('counts the ones still open', () async {
      await start(maxConnections: 2);
      expect((await _SocksClient.connect(forward.port)).reply, 0);
      expect((await _SocksClient.connect(forward.port)).reply, 0);
      expect((await _SocksClient.connect(forward.port)).reply, isNot(0));
    });
  });

  test('a dial that throws at once is answered', () async {
    final forward = await startDynamicForward(
      bindHost: '127.0.0.1',
      bindPort: 0,
      options: const SSHDynamicForwardOptions(),
      dial: (_, __) => throw StateError('Not connected'),
    );
    addTearDown(forward.close);
    final client = await _SocksClient.connect(forward.port);
    expect(client.reply, 4); // host unreachable
    await client.ended;
  });

  test('a channel that opens after connectTimeout is closed', () async {
    final channel = Completer<SSHForwardChannel>();
    final forward = await startDynamicForward(
      bindHost: '127.0.0.1',
      bindPort: 0,
      options: const SSHDynamicForwardOptions(
        connectTimeout: Duration(milliseconds: 10),
      ),
      dial: (_, __) => channel.future,
    );
    addTearDown(forward.close);
    final client = await _SocksClient.connect(forward.port);
    expect(client.reply, isNot(0));

    final remote = TestRemote();
    addTearDown(remote.controller.destroy);
    channel.complete(remote.channel);
    await until(() => remote.closed);
  });

  test('close() ends a client whose upload is waiting', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    client.socket.add(Uint8List(50 * mib));
    await until(() => remotes.single.channel.given > 0);
    await settled(() => remotes.single.channel.given);

    await forward.close().timeout(const Duration(seconds: 5));
    expect(remotes.single.closed, isTrue);
    await client.ended;
  });

  test('close() ends a client that does not read what it was sent', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    client.pause();
    unawaited(remotes.single.send(100 * mib));
    await settled(() => remotes.single.sent);
    expect(remotes.single.closed, isFalse);

    await forward.close().timeout(const Duration(seconds: 5));
    expect(remotes.single.closed, isTrue);
  });

  test('clients that leave during the handshake raise no error', () async {
    final forward = await startDynamicForward(
      bindHost: '127.0.0.1',
      bindPort: 0,
      options: const SSHDynamicForwardOptions(),
      filter: (_, __) => false,
      dial: (_, __) => fail('Not allowed by the filter'),
    );
    addTearDown(forward.close);
    for (var i = 0; i < 50; i++) {
      final socket = await Socket.connect('127.0.0.1', forward.port);
      socket.done.ignore();
      // Leaves with the greeting's answer unread, which resets the connection.
      socket.listen((_) {}, onError: (_) {}).pause();
      socket.add([5, 1, 0]);
      await socket.flush();
      await Future<void>.delayed(const Duration(milliseconds: 1));
      socket.add([5, 1, 0, 1, 127, 0, 0, 1, 0, 80]);
      socket.destroy();
    }
    await Future<void>.delayed(const Duration(milliseconds: 100));
  });

  test('a client that resets the connection closes an idle channel', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    // Little enough for the proxy to have written it all, so that only
    // reading tells it the client left.
    client.pause();
    await remotes.single.send(100);
    await Future<void>.delayed(const Duration(milliseconds: 50));

    client.socket.destroy();

    await until(() => remotes.single.closed);
  });

  test('a channel closed by the remote ends the client', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    remotes.single.sendClose();
    await client.rest().timeout(const Duration(seconds: 5));
    await until(() => remotes.single.closed);
  });

  test('a channel that fails ends the client', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    // More than a packet may carry.
    remotes.single.controller.handleMessage(
      SSH_Message_Channel_Data(
        recipientChannel: 0,
        data: Uint8List(TestRemote.packetSize + 1),
      ),
    );
    await client.ended.timeout(const Duration(seconds: 5));
    expect(remotes.single.closed, isTrue);
  });

  for (final fails in [false, true]) {
    test('takes a channel of another class that ${fails ? 'fails' : 'ends'}',
        () async {
      final channel = _OtherChannel();
      final forward = await startDynamicForward(
        bindHost: '127.0.0.1',
        bindPort: 0,
        options: const SSHDynamicForwardOptions(),
        dial: (_, __) async => channel,
      );
      addTearDown(forward.close);
      final client = await _SocksClient.connect(forward.port);
      channel.incoming.add(Uint8List(5));
      unawaited(channel.incoming.close());
      expect(await client.rest(), hasLength(5));

      fails
          ? channel.finished.completeError(StateError('failed'))
          : channel.finished.complete();
      await until(() => channel.destroyed);
    });
  }
}

/// A SOCKS client that asked for a connection and read the reply to it.
class _SocksClient {
  _SocksClient._(this.socket);

  final Socket socket;
  final _received = BytesBuilder();
  final _ended = Completer<void>();
  final _replied = Completer<void>();
  late final StreamSubscription<Uint8List> _subscription;

  static const _headerLength = 2 + 10;

  static Future<_SocksClient> connect(int port) async {
    final client = _SocksClient._(await Socket.connect('127.0.0.1', port));
    final socket = client.socket;
    addTearDown(socket.destroy);
    socket.done.ignore();
    client._subscription = socket.listen(
      (data) {
        client._received.add(data);
        if (client._received.length >= _headerLength &&
            !client._replied.isCompleted) {
          client._replied.complete();
        }
      },
      onError: (_) {},
      onDone: client._ended.complete,
    );
    socket.add([5, 1, 0]); // version 5, no authentication
    socket.add([5, 1, 0, 1, 127, 0, 0, 1, 0, 80]); // CONNECT 127.0.0.1:80
    await client._replied.future.timeout(const Duration(seconds: 5));
    return client;
  }

  /// Sends more than [remote] takes without reading, and waits for the proxy
  /// to have read it: what it hasn't when the client leaves may be lost.
  Future<int> sendMoreThan(TestRemote remote) async {
    // The first leaves room for the proxy to go on and read the second.
    for (final size in const [60000, 16384]) {
      final given = remote.channel.given + size;
      socket.add(Uint8List(size));
      await until(() => remote.channel.given == given);
    }
    return remote.channel.given;
  }

  int get reply => _received.toBytes()[3];

  /// Completes when the proxy has no more to send.
  Future<void> get ended => _ended.future;

  void pause() => _subscription.pause();

  void resume() => _subscription.resume();

  /// What came after the reply, once the proxy has no more to send.
  Future<Uint8List> rest() async {
    await ended;
    return Uint8List.sublistView(_received.toBytes(), _headerLength);
  }
}

class _OtherChannel implements SSHForwardChannel {
  final incoming = StreamController<Uint8List>();
  final _outgoing = StreamController<List<int>>()..stream.listen((_) {});
  final finished = Completer<void>();
  var destroyed = false;

  @override
  Stream<Uint8List> get stream => incoming.stream;

  @override
  StreamSink<List<int>> get sink => _outgoing.sink;

  @override
  Future<void> get done => finished.future;

  @override
  Future<void> close() async {}

  @override
  void destroy() => destroyed = true;

  @override
  Future<void> flush() async {}
}
