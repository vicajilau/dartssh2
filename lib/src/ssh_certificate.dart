import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_hostkey.dart';
import 'package:dartssh2/src/ssh_identity.dart';
import 'package:dartssh2/src/ssh_message.dart';

/// An identity that signs in with an OpenSSH user certificate
/// (`PROTOCOL.certkeys`): the server trusts the certificate's signer (its
/// `TrustedUserCAKeys`) rather than the key itself.
///
/// The certificate is sent as the public key, under the certificate
/// algorithm that matches [key]'s signature algorithm (for example
/// `ssh-ed25519-cert-v01@openssh.com`, or `rsa-sha2-256-cert-v01@openssh.com`
/// for an RSA key), and [key] signs.
class SSHCertificateIdentity implements SSHIdentity {
  SSHCertificateIdentity._(this.key, this.certificate, this.comment);

  /// Pairs [key] with [certificate], an OpenSSH certificate blob in SSH wire
  /// format.
  ///
  /// Throws [SSHKeyDecodeError] if [certificate] is malformed, isn't a user
  /// certificate, or certifies a different key.
  factory SSHCertificateIdentity(
    SSHIdentity key,
    Uint8List certificate, {
    String? comment,
  }) {
    _check(key.toPublicKey().encode(), certificate);
    return SSHCertificateIdentity._(
      key,
      Uint8List.fromList(certificate),
      comment ?? key.comment,
    );
  }

  /// Pairs [key] with the certificate in [text], as `ssh-keygen -s` writes it
  /// to `*-cert.pub`: `<type> <base64> [comment]`.
  ///
  /// Throws [SSHKeyDecodeError] as [SSHCertificateIdentity.new] does, or if
  /// [text] isn't in that form.
  factory SSHCertificateIdentity.fromText(SSHIdentity key, String text) {
    final fields = text.trim().split(RegExp(r'\s+'));
    if (fields.length < 2) {
      throw SSHKeyDecodeError(
          'Malformed certificate: expected "<type> <base64>"');
    }
    final Uint8List blob;
    try {
      blob = base64.decode(fields[1]);
    } on FormatException catch (e) {
      throw SSHKeyDecodeError('Malformed certificate: not base64', e);
    }
    if (_typeOf(blob) != fields[0]) {
      throw SSHKeyDecodeError(
        'Malformed certificate: its blob is not a ${fields[0]}',
      );
    }
    final comment = fields.length > 2 ? fields.sublist(2).join(' ') : null;
    return SSHCertificateIdentity(key, blob, comment: comment);
  }

  /// The key the certificate certifies, which signs.
  final SSHIdentity key;

  /// The certificate blob in SSH wire format.
  final Uint8List certificate;

  @override
  final String? comment;

  /// The certificate algorithm for [key]'s signature algorithm.
  @override
  String get type => '${key.type}$_certSuffix';

  @override
  bool get shouldProbe => key.shouldProbe;

  @override
  SSHHostKey toPublicKey() => SSHRawHostKey(certificate);

  @override
  FutureOr<SSHSignature> sign(Uint8List data) => key.sign(data);

  static const _certSuffix = '-cert-v01@openssh.com';

  /// The SSH user certificate type (`SSH2_CERT_TYPE_USER`).
  static const _userCertificate = 1;

  static String? _typeOf(Uint8List blob) {
    try {
      return SSHMessageReader(blob).readUtf8();
    } on Object {
      return null;
    }
  }

  /// Checks that [certificate] is a user certificate for [publicKey]: of the
  /// matching certificate type, and holding [publicKey]'s own key fields.
  static void _check(Uint8List publicKey, Uint8List certificate) {
    try {
      final keyReader = SSHMessageReader(publicKey);
      final keyType = keyReader.readUtf8();
      final keyFields = keyReader.readToEnd();

      final reader = SSHMessageReader(certificate);
      final certType = reader.readUtf8();
      if (certType != '$keyType$_certSuffix') {
        throw SSHKeyDecodeError(
          'Certificate is a $certType, not a certificate for a $keyType key',
        );
      }
      reader.readString(); // nonce
      final certifiedFields = reader.readBytes(keyFields.length);
      if (!_equal(certifiedFields, keyFields)) {
        throw SSHKeyDecodeError('Certificate certifies a different key');
      }
      reader.readBytes(8); // serial
      if (reader.readUint32() != _userCertificate) {
        throw SSHKeyDecodeError('Certificate is not a user certificate');
      }
    } on SSHKeyDecodeError {
      rethrow;
    } on SSHError catch (e) {
      // The reader reports running past the end as SSHPacketError.
      throw SSHKeyDecodeError('Malformed certificate', e);
    } on FormatException catch (e) {
      // A type string that is not valid UTF-8.
      throw SSHKeyDecodeError('Malformed certificate', e);
    }
  }

  // Public data: no constant-time comparison needed.
  static bool _equal(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }
}
