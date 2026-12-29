import 'dart:typed_data';

import 'package:dartssh2/src/utils/chacha20_poly1305.dart';
import 'package:dartssh2/src/utils/int.dart';
import 'package:pointycastle/export.dart';

/// The packet cipher defined by `chacha20-poly1305@openssh.com`.
///
/// This is not the RFC 8439 AEAD construction. OpenSSH uses two independent
/// ChaCha20 keys, encrypts the packet length separately, and authenticates the
/// raw encrypted length and body with Poly1305.
class OpenSSHChaCha20Poly1305 {
  static const keySize = 64;
  static const ivSize = 0;
  static const blockSize = 8;
  static const tagSize = 16;
  static const encryptedLengthSize = 4;

  OpenSSHChaCha20Poly1305(Uint8List keyMaterial) {
    if (keyMaterial.length != keySize) {
      throw ArgumentError.value(
        keyMaterial.length,
        'keyMaterial.length',
        'OpenSSH ChaCha20-Poly1305 requires exactly $keySize bytes',
      );
    }

    // PROTOCOL.chacha20poly1305 names these K_2 and K_1 respectively.
    _payloadKey = Uint8List.fromList(keyMaterial.sublist(0, 32));
    _lengthKey = Uint8List.fromList(keyMaterial.sublist(32, 64));
  }

  late final Uint8List _payloadKey;
  late final Uint8List _lengthKey;

  /// Encrypts `packet_length || padding_length || payload || padding`.
  Uint8List encryptPacket(Uint8List packet, int sequenceNumber) {
    if (packet.length < encryptedLengthSize) {
      throw ArgumentError.value(
        packet,
        'packet',
        'Packet must include a four-byte length field',
      );
    }

    final nonce = _nonce(sequenceNumber);
    final sealed = Uint8List(packet.length + tagSize)
      ..setRange(0, packet.length, packet);
    final length = Uint8List.sublistView(sealed, 0, encryptedLengthSize);
    final body =
        Uint8List.sublistView(sealed, encryptedLengthSize, packet.length);
    chacha20Xor(_lengthKey, nonce, 0, length);
    chacha20Xor(_payloadKey, nonce, 1, body);
    final tag = poly1305(
      _poly1305Key(nonce),
      Uint8List.sublistView(sealed, 0, packet.length),
    );
    return sealed..setRange(packet.length, sealed.length, tag);
  }

  /// Decrypts the encrypted four-byte packet length without authenticating it.
  ///
  /// SSH needs this value to determine how many bytes belong to the packet.
  /// Call [decryptPacket] before using any packet contents.
  int decryptPacketLength(Uint8List encryptedLength, int sequenceNumber) {
    if (encryptedLength.length < encryptedLengthSize) {
      throw ArgumentError.value(
        encryptedLength,
        'encryptedLength',
        'Encrypted packet length must contain at least four bytes',
      );
    }

    final plaintext = _cryptLength(
      Uint8List.sublistView(encryptedLength, 0, encryptedLengthSize),
      _nonce(sequenceNumber),
    );
    return ByteData.sublistView(plaintext).getUint32(0);
  }

  /// Authenticates and decrypts a complete OpenSSH ChaCha20-Poly1305 packet.
  ///
  /// The returned bytes include the decrypted four-byte packet length. No
  /// plaintext is returned unless the Poly1305 tag is valid.
  Uint8List decryptPacket(Uint8List packet, int sequenceNumber) {
    const minimumPacketSize = encryptedLengthSize + tagSize;
    if (packet.length < minimumPacketSize) {
      throw ArgumentError.value(
        packet,
        'packet',
        'Encrypted packet is too short',
      );
    }

    final ciphertextLength = packet.length - tagSize;
    final ciphertext = Uint8List.sublistView(packet, 0, ciphertextLength);
    final actualTag = Uint8List.sublistView(packet, ciphertextLength);

    final nonce = _nonce(sequenceNumber);
    final expectedTag = poly1305(_poly1305Key(nonce), ciphertext);
    if (!_constantTimeEquals(expectedTag, actualTag)) {
      throw InvalidCipherTextException(
        'OpenSSH ChaCha20-Poly1305 authentication failed',
      );
    }

    final plaintext = Uint8List.fromList(ciphertext);
    final length = Uint8List.sublistView(plaintext, 0, encryptedLengthSize);
    final body = Uint8List.sublistView(plaintext, encryptedLengthSize);
    chacha20Xor(_lengthKey, nonce, 0, length);
    chacha20Xor(_payloadKey, nonce, 1, body);
    return plaintext;
  }

  Uint8List _cryptLength(Uint8List input, Uint8List nonce) {
    final output = Uint8List.fromList(input);
    chacha20Xor(_lengthKey, nonce, 0, output);
    return output;
  }

  /// The first 32 bytes of the key stream at counter zero. The packet body
  /// begins at counter one.
  Uint8List _poly1305Key(Uint8List nonce) {
    final block = Uint8List(64);
    chacha20Xor(_payloadKey, nonce, 0, block);
    return Uint8List.sublistView(block, 0, 32);
  }

  Uint8List _nonce(int sequenceNumber) {
    if (sequenceNumber < 0 || sequenceNumber > 0xffffffff) {
      throw RangeError.range(
        sequenceNumber,
        0,
        0xffffffff,
        'sequenceNumber',
      );
    }

    final nonce = Uint8List(8);
    // Two 32-bit writes rather than setUint64, which throws when compiled
    // to JavaScript: see utils/int.dart. sequenceNumber is checked above to
    // fit in 32 bits, so this is always exact.
    ByteData.sublistView(nonce).setUint64Split(0, sequenceNumber);
    return nonce;
  }

  bool _constantTimeEquals(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var difference = 0;
    for (var i = 0; i < a.length; i++) {
      difference |= a[i] ^ b[i];
    }
    return difference == 0;
  }
}
