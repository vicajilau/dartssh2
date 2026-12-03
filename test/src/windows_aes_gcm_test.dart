import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/src/utils/windows_aes_gcm.dart';
import 'package:pointycastle/api.dart' show InvalidCipherTextException;
import 'package:test/test.dart';

void main() {
  final nonce = Uint8List(12);
  // SSH authenticates the cleartext, big-endian packet length as AAD.
  final aad = Uint8List.fromList([0, 0, 0, 16]);
  final plaintext = Uint8List.fromList(List.generate(16, (i) => i));
  final ciphertexts = {
    16: '0389d8cd64b3a595fb21c8b27dbff077d0588aa97f7d189bcf7431d9bd6dbb52',
    32: 'cea6423e49656d690f47cfd8b6fe93170c528adc6f601d01d51947484b9a6008',
  };
  for (final vector in ciphertexts.entries) {
    final key = Uint8List(vector.key);
    final ciphertext = Uint8List.fromList(hex.decode(vector.value));
    Uint8List? crypt(bool encrypt, Uint8List input, Uint8List aad) =>
        tryWindowsAesGcm(
          key: key,
          nonce: nonce,
          aad: aad,
          input: input,
          forEncryption: encrypt,
        );

    test('Windows AES-${key.length * 8}-GCM matches ciphertext and tag', () {
      expect(crypt(true, plaintext, aad), ciphertext);
      expect(crypt(false, ciphertext, aad), plaintext);
      for (final offset in [0, ciphertext.length - 1]) {
        final corrupt = Uint8List.fromList(ciphertext);
        corrupt[offset] ^= 1;
        expect(() => crypt(false, corrupt, aad),
            throwsA(isA<InvalidCipherTextException>()));
      }
      final wrongAad = Uint8List.fromList(aad)..[3] ^= 1;
      expect(() => crypt(false, ciphertext, wrongAad),
          throwsA(isA<InvalidCipherTextException>()));
      expect(() => crypt(false, Uint8List(15), aad),
          throwsA(isA<InvalidCipherTextException>()));
    }, testOn: 'vm && windows');

    test('selects portable AES-${key.length * 8}-GCM outside Windows VM', () {
      expect(crypt(true, plaintext, aad), isNull);
      expect(crypt(false, ciphertext, aad), isNull);
    }, testOn: 'browser || !windows');
  }

  test('Windows AES-GCM authenticates empty plaintext', () {
    final empty = Uint8List(0);
    final tag =
        Uint8List.fromList(hex.decode('58e2fccefa7e3061367f1d57a4e7455a'));
    Uint8List? crypt(bool encrypt, Uint8List input) => tryWindowsAesGcm(
          key: Uint8List(16),
          nonce: nonce,
          aad: empty,
          input: input,
          forEncryption: encrypt,
        );
    expect(crypt(true, empty), tag);
    expect(crypt(false, tag), empty);
  }, testOn: 'vm && windows');
}
