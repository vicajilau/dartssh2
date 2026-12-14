import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_hostkey_type.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/hostkey/hostkey_rsa.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_hostkey.dart';
import 'package:dartssh2/src/ssh_message.dart';

/// An OpenSSH certificate (`PROTOCOL.certkeys`), read from its blob.
///
/// Reading it checks only its layout. [signatureIsValid] checks the
/// certificate authority's signature; what the certificate is good for (a
/// host, a user, when, which names) is for the caller to check.
class OpenSSHCertificate {
  OpenSSHCertificate._({
    required this.type,
    required this.publicKey,
    required this.certificateType,
    required this.keyId,
    required this.principals,
    required this.validAfter,
    required this.validBefore,
    required this.criticalOptions,
    required this.signatureKey,
    required this.signature,
    required Uint8List signed,
  }) : _signed = signed;

  /// What certificate type names end with, as in
  /// `ssh-ed25519-cert-v01@openssh.com`.
  static const suffix = '-cert-v01@openssh.com';

  /// [certificateType] of a user certificate (`SSH2_CERT_TYPE_USER`).
  static const user = 1;

  /// [certificateType] of a host certificate (`SSH2_CERT_TYPE_HOST`).
  static const host = 2;

  /// Whether [type], a key or algorithm name, is a certificate's.
  static bool isCertificate(String type) => type.endsWith(suffix);

  /// Reads the certificate in [blob].
  ///
  /// Throws [FormatException] if [blob] is not a certificate this library can
  /// read: Ed25519, RSA or ECDSA, laid out as `PROTOCOL.certkeys` says.
  factory OpenSSHCertificate.parse(Uint8List blob) {
    try {
      final reader = SSHMessageReader(blob);
      final type = reader.readUtf8();
      if (!isCertificate(type)) {
        throw FormatException('Not a certificate: $type');
      }
      final keyType = type.substring(0, type.length - suffix.length);
      final fields = switch (keyType) {
        'ssh-ed25519' => 1,
        'ssh-rsa' => 2, // e, n
        'ecdsa-sha2-nistp256' ||
        'ecdsa-sha2-nistp384' ||
        'ecdsa-sha2-nistp521' =>
          2, // curve, Q
        _ => throw FormatException('Unsupported certificate type: $type'),
      };
      reader.readString(); // nonce
      // Every key field is a string or an mpint, which are laid out alike.
      final publicKey = SSHMessageWriter()..writeUtf8(keyType);
      for (var i = 0; i < fields; i++) {
        publicKey.writeString(reader.readString());
      }
      reader.readBytes(8); // serial
      final certificateType = reader.readUint32();
      final keyId = reader.readUtf8();
      final principals = <String>[];
      final principalReader = SSHMessageReader(reader.readString());
      while (!principalReader.isDone) {
        principals.add(principalReader.readUtf8());
      }
      final validAfter = _readUint64(reader);
      final validBefore = _readUint64(reader);
      final criticalOptions = reader.readString();
      reader.readString(); // extensions
      reader.readString(); // reserved
      final signatureKey = reader.readString();
      final signature = reader.readString();
      if (!reader.isDone) {
        throw FormatException('Trailing data after the certificate');
      }
      // Everything up to the signature, which is the last field.
      final signed = Uint8List.sublistView(
        blob,
        0,
        blob.length - 4 - signature.length,
      );
      return OpenSSHCertificate._(
        type: type,
        publicKey: publicKey.takeBytes(),
        certificateType: certificateType,
        keyId: keyId,
        principals: List.unmodifiable(principals),
        validAfter: validAfter,
        validBefore: validBefore,
        criticalOptions: criticalOptions,
        signatureKey: signatureKey,
        signature: signature,
        signed: signed,
      );
    } on SSHError catch (e) {
      // The reader reports running past the end as SSHPacketError.
      throw FormatException('Malformed certificate: $e');
    }
  }

  /// The certificate type name, such as `ssh-ed25519-cert-v01@openssh.com`.
  final String type;

  /// The certified key, as a plain public key blob.
  final Uint8List publicKey;

  /// [user] or [host], or another value no certificate should have.
  final int certificateType;

  /// The key ID the authority gave the certificate.
  final String keyId;

  /// The names the certificate is valid for.
  final List<String> principals;

  /// The certificate is valid from this time, in seconds since the epoch.
  final BigInt validAfter;

  /// The certificate is valid until before this time, in seconds since the
  /// epoch; 2^64 - 1 means forever.
  final BigInt validBefore;

  /// The critical options, as their wire encoding.
  final Uint8List criticalOptions;

  /// The certificate authority's public key blob.
  final Uint8List signatureKey;

  /// The certificate authority's signature blob.
  final Uint8List signature;

  final Uint8List _signed;

  /// The algorithm the authority signed with, such as `rsa-sha2-512`.
  String get signatureAlgorithm => SSHSignature.getType(signature);

  /// Whether [signature] is [signatureKey]'s signature of the certificate.
  /// A certificate cannot sign another: [verifySSHSignature] only takes plain
  /// keys.
  bool get signatureIsValid =>
      verifySSHSignature(signatureKey, signature, _signed);

  /// Whether the certificate is valid at [time], which is between
  /// [validAfter] and [validBefore].
  bool isValidAt(DateTime time) {
    final seconds = BigInt.from(time.millisecondsSinceEpoch ~/ 1000);
    return validAfter <= seconds && seconds < validBefore;
  }

  // Two 32-bit reads, exact on the web, where an int is a double.
  static BigInt _readUint64(SSHMessageReader reader) {
    final high = reader.readUint32();
    final low = reader.readUint32();
    return (BigInt.from(high) << 32) | BigInt.from(low);
  }
}

/// The certificate type each certificate host key algorithm takes, and the
/// signature algorithm its key signs with.
const certificateHostKeyAlgorithms = {
  SSHHostkeyType.ed25519Cert: (
    type: 'ssh-ed25519-cert-v01@openssh.com',
    signature: 'ssh-ed25519',
  ),
  SSHHostkeyType.rsaSha512Cert: (
    type: 'ssh-rsa-cert-v01@openssh.com',
    signature: 'rsa-sha2-512',
  ),
  SSHHostkeyType.rsaSha256Cert: (
    type: 'ssh-rsa-cert-v01@openssh.com',
    signature: 'rsa-sha2-256',
  ),
  SSHHostkeyType.ecdsa256Cert: (
    type: 'ecdsa-sha2-nistp256-cert-v01@openssh.com',
    signature: 'ecdsa-sha2-nistp256',
  ),
  SSHHostkeyType.ecdsa384Cert: (
    type: 'ecdsa-sha2-nistp384-cert-v01@openssh.com',
    signature: 'ecdsa-sha2-nistp384',
  ),
  SSHHostkeyType.ecdsa521Cert: (
    type: 'ecdsa-sha2-nistp521-cert-v01@openssh.com',
    signature: 'ecdsa-sha2-nistp521',
  ),
};

/// Whether [signature] is [key]'s signature of [data], both blobs in SSH wire
/// format, and, if given, [key] is of [keyType] and [signature] made with
/// [signatureType].
///
/// False for keys and signatures that cannot be read or are of a type this
/// library doesn't verify, certificates among them.
bool verifySSHSignature(
  Uint8List key,
  Uint8List signature,
  Uint8List data, {
  String? keyType,
  String? signatureType,
}) {
  try {
    final type = SSHSignature.getType(signature);
    if (keyType != null && SSHHostKey.getType(key) != keyType) return false;
    if (signatureType != null && type != signatureType) return false;
    switch (SSHHostKey.getType(key)) {
      case SSHEd25519PublicKey.type:
        return SSHEd25519PublicKey.decode(key)
            .verify(data, SSHEd25519Signature.decode(signature));
      case SSHRsaPublicKey.type:
        return SSHRsaPublicKey.decode(key)
            .verify(data, SSHRsaSignature.decode(signature));
      case 'ecdsa-sha2-nistp256':
      case 'ecdsa-sha2-nistp384':
      case 'ecdsa-sha2-nistp521':
        // An ECDSA signature names its curve as the key does.
        if (type != SSHHostKey.getType(key)) return false;
        return SSHEcdsaPublicKey.decode(key)
            .verify(data, SSHEcdsaSignature.decode(signature));
      default:
        return false;
    }
  } on Exception {
    // The decoders throw Exception and FormatException.
    return false;
  } on SSHError {
    // A blob that ends inside a field.
    return false;
  } on ArgumentError {
    // A blob too short to hold a type, or a point not on the curve.
    return false;
  }
}
