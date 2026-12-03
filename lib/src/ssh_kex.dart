import 'dart:typed_data';

/// Interface for a class that implements key exchange logic.
abstract class SSHKex {}

/// Interface for a class that implements ECDH key exchange.
abstract class SSHKexECDH implements SSHKex {
  /// Public key computed from the private key.
  Uint8List get publicKey;

  BigInt computeSecret(Uint8List remotePublicKey);
}

/// Interface for a hybrid post-quantum key exchange such as
/// `mlkem768x25519-sha256`.
///
/// It uses the messages of ECDH (`SSH_MSG_KEX_ECDH_INIT` and `_REPLY`), but
/// the shared secret is a byte string that the exchange hash and the key
/// derivation take as an SSH `string`, not an mpint.
abstract class SSHKexHybrid implements SSHKex {
  /// The client's public value, `C_INIT`.
  Uint8List get publicKey;

  /// The shared secret for the server's reply, `S_REPLY`.
  Uint8List computeSecret(Uint8List serverReply);
}
