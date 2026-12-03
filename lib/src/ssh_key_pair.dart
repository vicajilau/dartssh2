import 'dart:typed_data';

import 'package:dartssh2/src/key_pair/openssh_key_pair.dart';
import 'package:dartssh2/src/key_pair/pkcs1_rsa_key_pair.dart';
import 'package:dartssh2/src/key_pair/sec1_ec_key_pair.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_hostkey.dart';
import 'package:dartssh2/src/ssh_identity.dart';
import 'package:dartssh2/src/ssh_pem.dart';

export 'package:dartssh2/src/key_pair/openssh_key_pair.dart';
export 'package:dartssh2/src/key_pair/pkcs1_rsa_key_pair.dart';
export 'package:dartssh2/src/key_pair/sec1_ec_key_pair.dart';

/// Base interface for in-memory SSH cryptographic key pairs.
///
/// Implements [SSHIdentity] for authentication and provides factory methods to
/// parse OpenSSH, PKCS#1 RSA, and SEC1 EC private key formats.
abstract class SSHKeyPair implements SSHIdentity {
  /// Decodes one or more [SSHKeyPair] instances from [pemText].
  ///
  /// If the private key is encrypted, [passphrase] is required.
  /// Supported formats:
  /// - `OPENSSH PRIVATE KEY` (OpenSSH format, including bcrypt KDF)
  /// - `RSA PRIVATE KEY` (PKCS#1 format)
  /// - `EC PRIVATE KEY` (SEC1 format)
  ///
  /// Throws [SSHKeyDecodeError] if [pemText] is not a well-formed key or
  /// cannot be decrypted with [passphrase] (for an OpenSSH key, a wrong
  /// passphrase is its subtype [SSHKeyDecryptError]), and [UnsupportedError]
  /// for a key type or cipher this library does not support.
  static List<SSHKeyPair> fromPem(String pemText, [String? passphrase]) =>
      _reportMalformed(() {
        final pem = SSHPem.decode(pemText);
        switch (pem.type) {
          case 'OPENSSH PRIVATE KEY':
            final pairs = OpenSSHKeyPairs.decode(pem.content);
            return pairs.getPrivateKeys(passphrase);
          case 'RSA PRIVATE KEY':
            final pair = RsaKeyPair.decode(pem);
            return [pair.getPrivateKeys(passphrase)];
          case 'EC PRIVATE KEY':
            final pair = EcKeyPair.decode(pem);
            return [pair.getPrivateKeys(passphrase)];
          default:
            throw UnsupportedError('Unsupported key type: ${pem.type}');
        }
      });

  /// Determines whether the private key in [pemText] is passphrase-protected.
  ///
  /// Throws [SSHKeyDecodeError] if [pemText] is not a well-formed key, and
  /// [UnsupportedError] for a key type this library does not support.
  static bool isEncryptedPem(String pemText) => _reportMalformed(() {
        final pem = SSHPem.decode(pemText);
        switch (pem.type) {
          case 'OPENSSH PRIVATE KEY':
            final pairs = OpenSSHKeyPairs.decode(pem.content);
            return pairs.isEncrypted;
          case 'RSA PRIVATE KEY':
            final pair = RsaKeyPair.decode(pem);
            return pair.isEncrypted;
          case 'EC PRIVATE KEY':
            final pair = EcKeyPair.decode(pem);
            return pair.isEncrypted;
          default:
            throw UnsupportedError('Unsupported key type: ${pem.type}');
        }
      });

  /// Runs [decode], reporting a malformed key as [SSHKeyDecodeError]. The
  /// parsers underneath report one in their own terms: `SSHPem.decode` and
  /// `OpenSSHKeyPairs.decode` throw [FormatException], and a truncated
  /// OpenSSH key runs the message reader past its end, which throws
  /// [SSHPacketError].
  static T _reportMalformed<T>(T Function() decode) {
    try {
      return decode();
    } on FormatException catch (e) {
      throw SSHKeyDecodeError('Malformed private key', e);
    } on SSHPacketError catch (e) {
      throw SSHKeyDecodeError('Malformed private key', e);
    }
  }

  /// The algorithm name used when serializing the key (e.g., `ssh-rsa`,
  /// `ssh-ed25519`, `ecdsa-sha2-nistp256`).
  String get name;

  /// The signature algorithm name used when signing challenges.
  @override
  String get type;

  /// In-memory key pairs do not use comment probing by default.
  @override
  String? get comment => null;

  /// In-memory key pairs do not require probing by default since signing is
  /// local and synchronous.
  @override
  bool get shouldProbe => false;

  /// Exports the public key portion of this key pair as an [SSHHostKey].
  @override
  SSHHostKey toPublicKey();

  /// Synchronously signs binary [data] with this private key.
  @override
  SSHSignature sign(Uint8List data);

  /// Encodes this key pair into PEM string format.
  String toPem();
}
