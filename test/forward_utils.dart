import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/msg_channel.dart';
import 'package:dartssh2/src/message/msg_userauth.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:test/test.dart';

const mib = 1 << 20;

/// Waits until [condition] holds.
Future<void> until(bool Function() condition) async {
  final watch = Stopwatch()..start();
  while (!condition()) {
    if (watch.elapsed > const Duration(seconds: 10)) fail('Timed out');
    await Future<void>.delayed(const Duration(milliseconds: 2));
  }
}

/// Waits until [value] stops changing.
Future<void> settled(int Function() value) async {
  int before;
  do {
    before = value();
    await Future<void>.delayed(const Duration(milliseconds: 200));
  } while (value() != before);
}

/// The server's side of a channel. It sends within the window it is given,
/// and gives none beyond the first until told to [read].
class TestRemote {
  static const packetSize = 32768;

  /// What it lets the channel send before it reads.
  static const window = 2 * mib;

  late final controller = SSHChannelController(
    localId: 0,
    localMaximumPacketSize: packetSize,
    localInitialWindowSize: window,
    remoteId: 0,
    remoteMaximumPacketSize: packetSize,
    remoteInitialWindowSize: 2 * packetSize,
    sendMessage: _handle,
  );

  /// This side of the channel.
  late final channel = CountingChannel(controller.channel);

  var sent = 0;
  var received = 0;
  var receivedEOF = false;
  var closed = false;

  var _credit = window;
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

/// Counts what has been read from the client and given to the channel.
class CountingChannel extends SSHForwardChannel {
  CountingChannel(super.channel);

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
  Future<void> addStream(Stream<List<int>> stream) => _sink.addStream(
        stream.map((data) {
          _count(data.length);
          return data;
        }),
      );

  @override
  Future<void> close() => _sink.close();

  @override
  Future<void> get done => _sink.done;
}

/// A client over [socket] that the server has let in.
SSHClient authenticatedClient(SSHSocket socket) {
  final client = SSHClient(socket, username: 'demo', keepAliveInterval: null);
  scheduleMicrotask(() {
    client.handlePacket(SSH_Message_Userauth_Success().encode());
  });
  return client;
}

/// A connection to a server that never sends anything.
class FakeSSHSocket implements SSHSocket {
  final _inputController = StreamController<Uint8List>();
  final _doneCompleter = Completer<void>();

  void fail(Object error) => _inputController.addError(error);

  void receive(Uint8List data) => _inputController.add(data);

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
