// The sockets need dart:io.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/forward/port_forward_io.dart';
import 'package:test/test.dart';

import '../forward_utils.dart';

/// Sockets have Nagle's algorithm off, as OpenSSH's do. With it on, a small
/// write waits until the one before it is acknowledged, and a peer that
/// answers delays its acknowledgements: about 40 ms a round trip. Each test
/// sends a request in two small writes a turn apart, and waits for the
/// answer, which the peer sends once it has both.
void main() {
  /// The mean time in milliseconds of [rounds] of [request] until [answers]
  /// goes up.
  Future<double> time(
    Future<void> Function() request,
    int Function() answers, {
    int rounds = 20,
  }) async {
    final watch = Stopwatch()..start();
    for (var i = 0; i < rounds; i++) {
      final before = answers();
      await request();
      await until(() => answers() > before);
    }
    return watch.elapsedMicroseconds / 1000 / rounds;
  }

  /// Well under the delay, and over the polling of [until].
  const fast = 20.0;

  /// Answers each 200 bytes [socket] receives with 100.
  void answer(Socket socket) {
    var pending = 0;
    socket.listen((data) {
      for (pending += data.length; pending >= 200; pending -= 200) {
        socket.add(Uint8List(100));
      }
    });
  }

  /// Sends a request from [remote] in two small packets.
  Future<void> request(TestRemote remote) async {
    await remote.send(100);
    await Future<void>.delayed(Duration.zero);
    await remote.send(100);
  }

  test('on the connection to the server', () async {
    final server = await ServerSocket.bind('127.0.0.1', 0);
    addTearDown(server.close);
    server.listen(answer);
    final socket = await SSHSocket.connect('127.0.0.1', server.port);
    addTearDown(socket.destroy);
    var answers = 0;
    socket.stream.listen((data) => answers += data.length);

    final ms = await time(() async {
      socket.sink.add(Uint8List(100));
      await Future<void>.delayed(Duration.zero);
      socket.sink.add(Uint8List(100));
    }, () => answers);
    expect(ms, lessThan(fast));
  });

  test('on the connections a local forward accepts', () async {
    final remote = TestRemote()..read();
    addTearDown(remote.controller.destroy);
    final forward = await startLocalPortForward(
      bindHost: '127.0.0.1',
      bindPort: null,
      dial: (_, __) async => remote.channel,
    );
    addTearDown(forward.close);
    final client = await Socket.connect('127.0.0.1', forward.port);
    addTearDown(client.destroy);
    answer(client);

    final ms = await time(() => request(remote), () => remote.received);
    expect(ms, lessThan(fast));
  });

  test('on the connections a remote forward makes', () async {
    final target = await ServerSocket.bind('127.0.0.1', 0);
    addTearDown(target.close);
    target.listen(answer);
    final connections = StreamController<SSHForwardChannel>();
    final forward = await startRemotePortForward(
      localHost: '127.0.0.1',
      localPort: target.port,
      request: () async => (
        host: 'localhost',
        port: 2222,
        connections: connections.stream,
        cancel: () async {},
      ),
    );
    addTearDown(forward.close);
    final remote = TestRemote()..read();
    addTearDown(remote.controller.destroy);
    connections.add(remote.channel);

    final ms = await time(() => request(remote), () => remote.received);
    expect(ms, lessThan(fast));
  });

  test('on the connections the SOCKS proxy accepts', () async {
    final remote = TestRemote()..read();
    addTearDown(remote.controller.destroy);
    final forward = await startDynamicForward(
      bindHost: '127.0.0.1',
      bindPort: 0,
      options: const SSHDynamicForwardOptions(),
      dial: (_, __) async => remote.channel,
    );
    addTearDown(forward.close);
    final client = await Socket.connect('127.0.0.1', forward.port);
    addTearDown(client.destroy);
    final replied = Completer<void>();
    var pending = -12; // the greeting's answer and the reply to CONNECT
    client.listen((data) {
      pending += data.length;
      if (pending >= 0 && !replied.isCompleted) replied.complete();
      for (; pending >= 200; pending -= 200) {
        client.add(Uint8List(100));
      }
    });
    client.add([5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80]);
    await replied.future;

    final ms = await time(() => request(remote), () => remote.received);
    expect(ms, lessThan(fast));
  });
}
