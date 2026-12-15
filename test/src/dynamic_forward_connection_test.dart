// The SOCKS proxy needs dart:io.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/msg_channel.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:test/test.dart';

const _mib = 1 << 20;

/// How a SOCKS connection ends, with real clients and real channels, whose
/// server side is a [_Remote]. An error nobody handles fails the test it
/// escapes from.
void main() {
  late List<_Remote> remotes;
  late SSHDynamicForward forward;

  Future<void> start({int maxConnections = 128}) async {
    remotes = [];
    forward = await startDynamicForward(
      bindHost: '127.0.0.1',
      bindPort: 0,
      options: SSHDynamicForwardOptions(maxConnections: maxConnections),
      dial: (_, __) async {
        final remote = _Remote();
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
      unawaited(remote.send(10 * _mib).then((_) => remote.sendEOF()));
      await _settled(() => remote.sent);
      client.resume();

      final received = await client.rest();
      expect(received.length, 10 * _mib);
      for (var i = 0; i < received.length; i += _Remote.packetSize) {
        expect(received[i], i ~/ _Remote.packetSize % 256);
      }
    });

    test('waits for a client that is not reading', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      client.pause();
      unawaited(remotes.single.send(100 * _mib));

      await _settled(() => remotes.single.sent);
      // A window and what the sockets hold, not all of it in memory.
      expect(remotes.single.sent, lessThan(30 * _mib));

      client.resume();
      await _until(() => remotes.single.sent == 100 * _mib);
    });

    test('cancelled by the client closes the channel', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      unawaited(remotes.single.send(1000 * _mib));

      client.socket.destroy();

      await _until(() => remotes.single.closed);
    });
  });

  group('an upload', () {
    test('arrives whole from a client that leaves before the answer', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      final remote = remotes.single;
      client.socket.add(Uint8List(4 * _mib));
      await client.socket.flush();
      // A socket drops what is unread when a write to it fails.
      await _until(() => remote.channel.given == 4 * _mib);
      client.socket.destroy();

      for (var i = 0; i < 5; i++) {
        await remote.send(100);
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      expect(remote.received, lessThan(4 * _mib));
      expect(remote.closed, isFalse);

      remote.read();
      await _until(() => remote.closed);
      expect(remote.received, 4 * _mib);
    });

    test('arrives whole from a client that resets the connection', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      final remote = remotes.single;
      client.socket.add(Uint8List(4 * _mib));
      await client.socket.flush();
      await _until(() => remote.channel.given == 4 * _mib);
      // Leaving with data unread resets the connection.
      client.pause();
      await remote.send(_mib);
      await _settled(() => remote.sent);
      client.socket.destroy();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(remote.closed, isFalse);

      // The channel closes after it, though the remote goes on.
      remote.read();
      await _until(() => remote.closed);
      expect(remote.received, 4 * _mib);
    });

    test('arrives whole when the remote has nothing more to send', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      final remote = remotes.single..read();
      remote.sendEOF();
      await client.ended;

      client.socket.add(Uint8List(4 * _mib));
      await client.socket.flush();
      unawaited(client.socket.close());

      await _until(() => remote.closed);
      expect(remote.received, 4 * _mib);
    });

    test('that ended still gets its answer', () async {
      await start();
      final client = await _SocksClient.connect(forward.port);
      final remote = remotes.single..read();
      client.socket.add([1, 2, 3]);
      await client.socket.flush();
      unawaited(client.socket.close());

      await _until(() => remote.receivedEOF);
      expect(remote.received, 3);
      expect(remote.closed, isFalse);
      await remote.send(1000);
      remote.sendEOF();

      expect(await client.rest(), hasLength(1000));
      await _until(() => remote.closed);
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
        await _until(() => remotes.last.closed);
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

  test('close() ends a client that does not read what it was sent', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    client.pause();
    unawaited(remotes.single.send(100 * _mib));
    await _settled(() => remotes.single.sent);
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

    await _until(() => remotes.single.closed);
  });

  test('a channel closed by the remote ends the client', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    remotes.single.sendClose();
    await client.rest().timeout(const Duration(seconds: 5));
    await _until(() => remotes.single.closed);
  });

  test('a channel that fails ends the client', () async {
    await start();
    final client = await _SocksClient.connect(forward.port);
    // More than a packet may carry.
    remotes.single.controller.handleMessage(
      SSH_Message_Channel_Data(
        recipientChannel: 0,
        data: Uint8List(_Remote.packetSize + 1),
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
      await _until(() => channel.destroyed);
    });
  }
}

Future<void> _until(bool Function() condition) async {
  final watch = Stopwatch()..start();
  while (!condition()) {
    if (watch.elapsed > const Duration(seconds: 10)) fail('Timed out');
    await Future<void>.delayed(const Duration(milliseconds: 2));
  }
}

/// Waits until [value] stops changing.
Future<void> _settled(int Function() value) async {
  int before;
  do {
    before = value();
    await Future<void>.delayed(const Duration(milliseconds: 200));
  } while (value() != before);
}

/// The server's side of a channel. It sends within the window it is given,
/// and gives none beyond the first until told to [read].
class _Remote {
  static const packetSize = 32768;
  static const _window = 2 * _mib;

  late final controller = SSHChannelController(
    localId: 0,
    localMaximumPacketSize: packetSize,
    localInitialWindowSize: _window,
    remoteId: 0,
    remoteMaximumPacketSize: packetSize,
    remoteInitialWindowSize: 2 * packetSize,
    sendMessage: _handle,
  );

  late final channel = _CountingChannel(controller.channel);

  var sent = 0;
  var received = 0;
  var receivedEOF = false;
  var closed = false;

  var _credit = _window;
  var _ungranted = 0;
  var _reading = false;

  void _handle(SSHMessage message) {
    switch (message) {
      case SSH_Message_Channel_Data():
        expect(closed, isFalse);
        received += message.data.length;
        _ungranted += message.data.length;
        // Not from within the send, which hasn't counted it yet.
        if (_reading) scheduleMicrotask(_grant);
      case SSH_Message_Channel_Window_Adjust():
        _credit += message.bytesToAdd;
      case SSH_Message_Channel_EOF():
        receivedEOF = true;
      case SSH_Message_Channel_Close():
        closed = true;
    }
  }

  void read() {
    _reading = true;
    _grant();
  }

  void _grant() {
    if (_ungranted == 0) return;
    final bytes = _ungranted;
    _ungranted = 0;
    controller.handleMessage(
      SSH_Message_Channel_Window_Adjust(recipientChannel: 0, bytesToAdd: bytes),
    );
  }

  /// Sends [length] bytes, each packet filled with its number.
  Future<void> send(int length) async {
    for (var left = length, i = 0; left > 0 && !closed; i++) {
      final size = left < packetSize ? left : packetSize;
      while (_credit < size) {
        if (closed) return;
        await Future<void>.delayed(const Duration(milliseconds: 1));
      }
      _credit -= size;
      left -= size;
      sent += size;
      controller.handleMessage(
        SSH_Message_Channel_Data(
          recipientChannel: 0,
          data: Uint8List(size)..fillRange(0, size, i),
        ),
      );
      await Future<void>.delayed(Duration.zero);
    }
  }

  void sendEOF() =>
      controller.handleMessage(SSH_Message_Channel_EOF(recipientChannel: 0));

  void sendClose() =>
      controller.handleMessage(SSH_Message_Channel_Close(recipientChannel: 0));
}

/// Counts what the proxy has read from the client and given to the channel.
class _CountingChannel extends SSHForwardChannel {
  _CountingChannel(super.channel);

  var given = 0;

  @override
  late final StreamSink<List<int>> sink =
      _CountingSink(super.sink, (length) => given += length);
}

class _CountingSink implements StreamSink<List<int>> {
  _CountingSink(this._sink, this._count);

  final StreamSink<List<int>> _sink;
  final void Function(int length) _count;

  @override
  void add(List<int> data) {
    _count(data.length);
    _sink.add(data);
  }

  @override
  void addError(Object error, [StackTrace? stackTrace]) =>
      _sink.addError(error, stackTrace);

  @override
  Future<void> addStream(Stream<List<int>> stream) => _sink.addStream(stream);

  @override
  Future<void> close() => _sink.close();

  @override
  Future<void> get done => _sink.done;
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
