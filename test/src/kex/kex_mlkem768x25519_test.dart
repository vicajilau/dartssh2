import 'dart:typed_data';

import 'package:dartssh2/src/kex/kex_mlkem768x25519.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/kex/ml_kem.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:pointycastle/digests/sha256.dart';
import 'package:test/test.dart';

void main() {
  group('SSHKexMLKem768X25519', () {
    late SSHKexMLKem768X25519 kex;
    late Uint8List clientX25519;

    setUp(() {
      kex = SSHKexMLKem768X25519();
      clientX25519 =
          Uint8List.sublistView(kex.publicKey, MLKem768.encapsulationKeyLength);
    });

    test('C_INIT is the ML-KEM encapsulation key, then the X25519 key', () {
      expect(
        kex.publicKey,
        hasLength(MLKem768.encapsulationKeyLength + 32),
      );
      final encapsulationKey = Uint8List.sublistView(
        kex.publicKey,
        0,
        MLKem768.encapsulationKeyLength,
      );
      expect(MLKem768.isValidEncapsulationKey(encapsulationKey), isTrue);
    });

    test('agrees with the server on SHA-256(K_PQ || K_CL)', () {
      // What a server does with C_INIT (draft-ietf-sshm-mlkem-hybrid-kex).
      final encapsulationKey = Uint8List.sublistView(
        kex.publicKey,
        0,
        MLKem768.encapsulationKeyLength,
      );
      final encapsulation = MLKem768.encapsulate(encapsulationKey);
      final server = SSHKexX25519();
      final serverReply = Uint8List.fromList(
        [...encapsulation.ciphertext, ...server.publicKey],
      );
      final expected = SHA256Digest().process(Uint8List.fromList([
        ...encapsulation.sharedSecret,
        ...server.computeSharedKey(clientX25519),
      ]));

      expect(kex.computeSecret(serverReply), expected);
    });

    test('rejects a server reply of the wrong length', () {
      for (final length in [0, MLKem768.ciphertextLength, 1119, 1121]) {
        expect(
          () => kex.computeSecret(Uint8List(length)),
          throwsA(isA<SSHHandshakeError>()),
          reason: '$length bytes',
        );
      }
    });

    test('rejects an all-zero X25519 server key, as RFC 8731 requires', () {
      final serverReply = Uint8List(MLKem768.ciphertextLength + 32);
      expect(
        () => kex.computeSecret(serverReply),
        throwsA(isA<SSHHandshakeError>()),
      );
    });
  });

  test('the hybrid secret is hashed as a string, not an mpint', () {
    // A secret whose top bit is set is where the two encodings differ: an
    // mpint prepends a zero byte to keep it positive, a string does not.
    final secret = Uint8List.fromList([0x80, ...List.filled(31, 1)]);

    expect(
      SSHKexUtils.encodeStringSecret(secret),
      [0, 0, 0, 32, ...secret],
    );
    expect(
      SSHKexUtils.encodeMpintSecret(
        BigInt.parse('80${'01' * 31}', radix: 16),
      ),
      [0, 0, 0, 33, 0, ...secret],
    );
  });
}
