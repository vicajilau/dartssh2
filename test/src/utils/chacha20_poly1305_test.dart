@TestOn('vm')
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/src/utils/chacha20_poly1305.dart';
import 'package:dartssh2/src/utils/openssh_chacha20_poly1305.dart';
import 'package:pointycastle/export.dart' show InvalidCipherTextException;
import 'package:test/test.dart';

import 'rfc8439_vectors.dart';

Uint8List _hex(String text) => Uint8List.fromList(hex.decode(text));

void main() {
  test('ChaCha20 gives the vectors of RFC 8439', () {
    for (final (key, nonce, counter, text, result) in chacha20Vectors) {
      // The RFC counts blocks in 32 bits and has 96 bits of nonce. Its first
      // word is the upper half of the counter here: the same place in the state.
      final whole = _hex(nonce);
      final upper = ByteData.sublistView(whole).getUint32(0, Endian.little);
      final data = text.isEmpty ? Uint8List(64) : _hex(text);
      chacha20Xor(_hex(key), Uint8List.sublistView(whole, 4),
          upper << 32 | counter, data);
      expect(hex.encode(data), result);
    }
  });

  test('the counter goes on past 32 bits within one packet', () {
    final key = Uint8List.fromList(List.generate(32, (i) => i));
    final nonce = Uint8List(8);
    final both = Uint8List(128);
    chacha20Xor(key, nonce, 0xffffffff, both);
    final first = Uint8List(64), second = Uint8List(64);
    chacha20Xor(key, nonce, 0xffffffff, first);
    chacha20Xor(key, nonce, 0x100000000, second);
    expect(both, [...first, ...second]);
    final start = Uint8List(64);
    chacha20Xor(key, nonce, 0, start);
    expect(second, isNot(start));
  });

  test('Poly1305 gives the vectors of RFC 8439', () {
    for (final (key, text, tag) in poly1305Vectors) {
      expect(hex.encode(poly1305(_hex(key), _hex(text))), tag);
    }
  });

  test('every length around a block boundary is sealed and opened', () {
    final random = Random(1);
    Uint8List some(int length) =>
        Uint8List.fromList(List.generate(length, (_) => random.nextInt(256)));
    for (final length in [for (var i = 4; i <= 300; i++) i, 32768, 35000]) {
      final cipher = OpenSSHChaCha20Poly1305(some(64));
      final number = random.nextInt(1 << 32);
      final packet = some(length), kept = Uint8List.fromList(packet);
      final sealed = cipher.encryptPacket(packet, number);
      expect(packet, kept, reason: 'the packet given is left as it was');
      expect(cipher.decryptPacketLength(sealed, number),
          ByteData.sublistView(packet).getUint32(0));
      expect(cipher.decryptPacket(sealed, number), packet, reason: '$length');

      final bit = random.nextInt(sealed.length * 8);
      sealed[bit >> 3] ^= 1 << (bit & 7);
      expect(() => cipher.decryptPacket(sealed, number),
          throwsA(isA<InvalidCipherTextException>()),
          reason: '$length');
    }
  });

  test('Poly1305 agrees with BigInt at the edges of its limbs', () {
    for (final fill in [0x00, 0x01, 0xfb, 0xfc, 0xff]) {
      for (final keyFill in [0x00, 0x01, 0x0f, 0xff]) {
        for (var length = 0; length <= 130; length++) {
          final key = Uint8List(32)..fillRange(0, 32, keyFill);
          final data = Uint8List(length)..fillRange(0, length, fill);
          expect(poly1305(key, data), _poly1305ByDefinition(key, data),
              reason: '$fill $keyFill $length');
        }
      }
    }
  });
}

/// Section 2.5 of RFC 8439 as it is written there, in whole numbers.
Uint8List _poly1305ByDefinition(Uint8List key, Uint8List data) {
  BigInt number(Iterable<int> bytes) => bytes
      .toList()
      .reversed
      .fold(BigInt.zero, (sum, byte) => (sum << 8) | BigInt.from(byte));
  final p = (BigInt.one << 130) - BigInt.from(5);
  final r = number(key.take(16)) &
      BigInt.parse('0ffffffc0ffffffc0ffffffc0fffffff', radix: 16);
  var sum = BigInt.zero;
  for (var at = 0; at < data.length; at += 16) {
    sum = (sum + number([...data.skip(at).take(16), 1])) * r % p;
  }
  sum += number(key.skip(16));
  return Uint8List.fromList([
    for (var i = 0; i < 16; i++) ((sum >> (8 * i)) & BigInt.from(255)).toInt()
  ]);
}
