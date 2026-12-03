import 'dart:typed_data';

import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/kex/ml_kem.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:pointycastle/digests/sha256.dart';

/// `mlkem768x25519-sha256`: ML-KEM-768 combined with X25519, so the session
/// stays secure unless both are broken. OpenSSH has negotiated it by default
/// since 10.0.
///
/// Follows draft-ietf-sshm-mlkem-hybrid-kex: the client sends its ML-KEM
/// encapsulation key followed by its X25519 public key, the server replies
/// with an ML-KEM ciphertext followed by its X25519 public key, and the
/// shared secret is `SHA-256(K_PQ || K_CL)` of the two shared secrets.
class SSHKexMLKem768X25519 implements SSHKexHybrid {
  static const _x25519KeyLength = 32;

  final MLKemKeyPair _mlkem;

  final SSHKexX25519 _x25519;

  @override
  final Uint8List publicKey;

  factory SSHKexMLKem768X25519() {
    final mlkem = MLKem768.generateKeyPair();
    final x25519 = SSHKexX25519();
    return SSHKexMLKem768X25519._(
      mlkem,
      x25519,
      Uint8List.fromList([...mlkem.encapsulationKey, ...x25519.publicKey]),
    );
  }

  SSHKexMLKem768X25519._(this._mlkem, this._x25519, this.publicKey);

  @override
  Uint8List computeSecret(Uint8List serverReply) {
    const expected = MLKem768.ciphertextLength + _x25519KeyLength;
    if (serverReply.length != expected) {
      throw SSHHandshakeError(
        'Invalid mlkem768x25519 exchange: server reply is '
        '${serverReply.length} bytes, expected $expected',
      );
    }

    final ciphertext =
        Uint8List.sublistView(serverReply, 0, MLKem768.ciphertextLength);
    final serverX25519 =
        Uint8List.sublistView(serverReply, MLKem768.ciphertextLength);

    final pq = MLKem768.decapsulate(_mlkem.decapsulationKey, ciphertext);
    final classical = _x25519.computeSharedKey(serverX25519);

    return SHA256Digest().process(Uint8List.fromList([...pq, ...classical]));
  }
}
