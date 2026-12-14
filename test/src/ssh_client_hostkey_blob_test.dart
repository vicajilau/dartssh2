import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:test/test.dart';

void main() {
  group('onVerifyHostKeyBlob', () {
    test('setting it with onVerifyHostKey is refused', () {
      expect(
        () => SSHClient(
          _IdleSocket(),
          username: 'u',
          onVerifyHostKey: (_, __) => true,
          onVerifyHostKeyBlob: (_, __, ___) => true,
        ),
        throwsArgumentError,
      );
    });

    test('SSHTransport refuses both callbacks too, in release builds', () {
      expect(
        () => SSHTransport(
          _IdleSocket(),
          onVerifyHostKey: (_, __) => true,
          onVerifyHostKeyBlob: (_, __, ___) => true,
        ),
        throwsArgumentError,
      );
    });
  });
}

class _IdleSocket implements SSHSocket {
  final _done = Completer<void>();

  @override
  Stream<Uint8List> get stream => const Stream.empty();

  @override
  StreamSink<List<int>> get sink => StreamController<List<int>>();

  @override
  Future<void> get done => _done.future;

  @override
  Future<void> close() async {
    if (!_done.isCompleted) _done.complete();
  }

  @override
  void destroy() {
    if (!_done.isCompleted) _done.complete();
  }

  @override
  Future<void> flush() async {}
}
