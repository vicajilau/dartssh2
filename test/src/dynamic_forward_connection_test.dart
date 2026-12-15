// The SOCKS proxy needs dart:io.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:test/test.dart';

/// How a SOCKS connection ends, with real clients and a fake remote channel.
/// An error nobody handles fails the test it escapes from.
void main() {
  late List<_FakeRemote> remotes;
  late SSHDynamicForward forward;

  Future<void> start({int maxConnections = 128}) async {
    remotes = [];
    forward = await startDynamicForward(
      bindHost: '127.0.0.1',
      bindPort: 0,
      options: SSHDynamicForwardOptions(maxConnections: maxConnections),
      dial: (_, __) async {
        final remote = _FakeRemote();
        remotes.add(remote);
        return remote;
      },
    );
    addTearDown(forward.close);
  }

  test('the client gets all the remote sent before it closed', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    const chunks = 320;
    for (var i = 0; i < chunks; i++) {
      remotes.single.incoming.add(Uint8List(32768)..fillRange(0, 32768, i));
    }
    unawaited(remotes.single.incoming.close());

    final received = await client.rest();
    expect(received.length, chunks * 32768);
    for (var i = 0; i < chunks; i++) {
      expect(received[i * 32768], i % 256);
      expect(received[i * 32768 + 32767], i % 256);
    }
  });

  test('a client that leaves while the remote is sending ends the channel',
      () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    final remote = remotes.single;
    final sending = Timer.periodic(
      const Duration(milliseconds: 1),
      (_) => remote.incoming.add(Uint8List(1024)),
    );
    addTearDown(sending.cancel);

    client.socket.destroy();

    await remote.destroyed.future.timeout(const Duration(seconds: 5));
  });

  test('a client that leaves before it got the rest ends the channel',
      () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    client.pause();
    remotes.single.incoming.add(Uint8List(32 << 20));
    unawaited(remotes.single.incoming.close());
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(remotes.single.destroyed.isCompleted, isFalse);

    client.socket.destroy();

    await remotes.single.destroyed.future.timeout(const Duration(seconds: 5));
  });

  test('finished connections no longer count towards maxConnections', () async {
    await start(maxConnections: 2);
    for (var i = 0; i < 6; i++) {
      final client = await _SocksClient.connect(forward.port);
      expect(client.reply, 0, reason: 'connection $i');
      unawaited(remotes.last.incoming.close());
      await client.rest();
      await remotes.last.destroyed.future.timeout(const Duration(seconds: 5));
    }
  });

  test('open connections still count towards maxConnections', () async {
    await start(maxConnections: 2);
    expect((await _SocksClient.connect(forward.port)).reply, 0);
    expect((await _SocksClient.connect(forward.port)).reply, 0);
    expect((await _SocksClient.connect(forward.port)).reply, isNot(0));
  });

  test('a client that only closes its sending half still gets the response',
      () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    final remote = remotes.single;
    client.socket.add([1, 2, 3]);
    await client.socket.flush();
    unawaited(client.socket.close());

    // The remote sees the request, then its end, and answers afterwards.
    expect(await remote.outgoing.stream.expand((data) => data).toList(), [
      1,
      2,
      3,
    ]);
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(remote.destroyed.isCompleted, isFalse);
    remote.incoming.add(Uint8List.fromList([4, 5, 6]));
    unawaited(remote.incoming.close());

    expect(await client.rest(), [4, 5, 6]);
  });

  test('close() ends a client that does not read what it was sent', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    client.pause();
    remotes.single.incoming.add(Uint8List(32 << 20));
    unawaited(remotes.single.incoming.close());
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(remotes.single.destroyed.isCompleted, isFalse);

    await forward.close().timeout(const Duration(seconds: 5));
    expect(remotes.single.destroyed.isCompleted, isTrue);
  });

  test('a remote that fails ends the client', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    remotes.single.incoming.addError(StateError('channel failed'));
    await client.rest().timeout(const Duration(seconds: 5));
    await remotes.single.destroyed.future;
  });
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

  int get reply => _received.toBytes()[3];

  void pause() => _subscription.pause();

  /// What came after the reply, once the proxy has closed the connection.
  Future<Uint8List> rest() async {
    await _ended.future;
    return Uint8List.sublistView(_received.toBytes(), _headerLength);
  }
}

class _FakeRemote implements SSHForwardChannel {
  final incoming = StreamController<Uint8List>();
  final outgoing = StreamController<List<int>>();
  final destroyed = Completer<void>();

  @override
  Stream<Uint8List> get stream => incoming.stream;

  @override
  StreamSink<List<int>> get sink => outgoing.sink;

  @override
  Future<void> get done => destroyed.future;

  @override
  Future<void> close() async {}

  @override
  void destroy() {
    if (!destroyed.isCompleted) destroyed.complete();
  }

  @override
  Future<void> flush() async {}
}
