@TestOn('js')
library;

import 'dart:typed_data';

import 'package:dartssh2/src/utils/openssh_chacha20_poly1305.dart';
import 'package:test/test.dart';

void main() {
  test('refuses packets where integers have no 64 bits', () {
    final cipher = OpenSSHChaCha20Poly1305(Uint8List(64));
    expect(
        () => cipher.encryptPacket(Uint8List(20), 0), throwsUnsupportedError);
    expect(
        () => cipher.decryptPacket(Uint8List(36), 0), throwsUnsupportedError);
    expect(() => cipher.decryptPacketLength(Uint8List(4), 0),
        throwsUnsupportedError);
  });
}
