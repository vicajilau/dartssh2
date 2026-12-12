// Uses test_utils.dart, which imports dart:io.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/hostkey/hostkey_rsa.dart';
import 'package:test/test.dart';

import '../test_utils.dart';

SSHKeyPair _key(String name) =>
    SSHKeyPair.fromPem(fixture('ssh-cert/$name')).single;

void main() {
  final message = Uint8List.fromList(List.generate(64, (i) => (i * 7) % 256));

  group('SSHCertificateIdentity', () {
    for (final (name, certType, algorithm) in [
      (
        'id_ed25519',
        'ssh-ed25519-cert-v01@openssh.com',
        'ssh-ed25519-cert-v01@openssh.com',
      ),
      (
        'id_ecdsa',
        'ecdsa-sha2-nistp256-cert-v01@openssh.com',
        'ecdsa-sha2-nistp256-cert-v01@openssh.com',
      ),
      // RSA keys sign with rsa-sha2-256, so they authenticate under that
      // certificate algorithm while the blob stays an ssh-rsa certificate.
      (
        'id_rsa',
        'ssh-rsa-cert-v01@openssh.com',
        'rsa-sha2-256-cert-v01@openssh.com',
      ),
    ]) {
      test('$name: sends the certificate under $algorithm', () {
        final text = fixture('ssh-cert/$name-cert.pub');
        final identity = SSHCertificateIdentity.fromText(_key(name), text);

        expect(identity.type, algorithm);
        final blob = identity.toPublicKey().encode();
        expect(blob, base64.decode(text.split(' ')[1]));
        expect(SSHHostKey.getType(blob), certType);
        expect(identity.comment, isNotNull);
      });
    }

    test('signs with the certified key', () async {
      final key = _key('id_ed25519');
      final identity = SSHCertificateIdentity.fromText(
        key,
        fixture('ssh-cert/id_ed25519-cert.pub'),
      );
      final signature = await Future.value(identity.sign(message));
      final publicKey = key.toPublicKey() as SSHEd25519PublicKey;

      expect(signature.encode(), key.sign(message).encode());
      expect(
          publicKey.verify(message, signature as SSHEd25519Signature), isTrue);
    });

    test('signs RSA with rsa-sha2-256', () async {
      final key = _key('id_rsa');
      final identity = SSHCertificateIdentity.fromText(
        key,
        fixture('ssh-cert/id_rsa-cert.pub'),
      );
      final signature =
          await Future.value(identity.sign(message)) as SSHRsaSignature;

      expect(signature.type, SSHRsaSignatureType.sha256);
      expect(
        (key.toPublicKey() as SSHRsaPublicKey).verify(message, signature),
        isTrue,
      );
    });

    test('ECDSA certificates verify under the key too', () async {
      final key = _key('id_ecdsa');
      final identity = SSHCertificateIdentity.fromText(
        key,
        fixture('ssh-cert/id_ecdsa-cert.pub'),
      );
      final signature =
          await Future.value(identity.sign(message)) as SSHEcdsaSignature;
      expect(
        (key.toPublicKey() as SSHEcdsaPublicKey).verify(message, signature),
        isTrue,
      );
    });

    test('wraps any identity, keeping its comment and probing', () {
      final key = _key('id_ed25519');
      final certificate = base64.decode(
        fixture('ssh-cert/id_ed25519-cert.pub').split(' ')[1],
      );
      final signer = SSHIdentity.custom(
        type: key.type,
        publicKey: key.toPublicKey(),
        signer: key.sign,
        comment: 'hardware token',
        shouldProbe: true,
      );

      final identity = SSHCertificateIdentity(signer, certificate);

      expect(identity.comment, 'hardware token');
      expect(identity.shouldProbe, isTrue);
      expect(identity.toPublicKey().encode(), certificate);
      expect(identity.type, 'ssh-ed25519-cert-v01@openssh.com');
    });

    test('refuses a blob that ends inside its certificate type field', () {
      final key = _key('id_ed25519');
      final certificate = base64.decode(
        fixture('ssh-cert/id_ed25519-cert.pub').split(' ')[1],
      );
      // Type string, nonce string, the Ed25519 key string, the 8-byte serial,
      // then 2 of the 4 bytes of the certificate type.
      final reader = _Strings(certificate)
        ..skipString()
        ..skipString()
        ..skipString();
      final truncated = Uint8List.sublistView(
        certificate,
        0,
        reader.offset + 8 + 2,
      );

      expect(
        () => SSHCertificateIdentity(key, truncated),
        throwsA(isA<SSHKeyDecodeError>()),
      );
    });

    test('refuses a blob whose certificate type is not valid UTF-8', () {
      final notUtf8 = Uint8List.fromList([0, 0, 0, 2, 0xff, 0xfe, 1, 2, 3]);

      expect(
        () => SSHCertificateIdentity(_key('id_ed25519'), notUtf8),
        throwsA(isA<SSHKeyDecodeError>()),
      );
    });

    test('refuses a certificate for a different key', () {
      expect(
        () => SSHCertificateIdentity.fromText(
          _key('id_ed25519'),
          fixture('ssh-cert/id_other-cert.pub'),
        ),
        throwsA(isA<SSHKeyDecodeError>()),
      );
    });

    test('refuses a certificate for a key of another type', () {
      expect(
        () => SSHCertificateIdentity.fromText(
          _key('id_ecdsa'),
          fixture('ssh-cert/id_ed25519-cert.pub'),
        ),
        throwsA(isA<SSHKeyDecodeError>()),
      );
    });

    test('refuses a host certificate', () {
      // id_ed25519-host-cert.pub certifies id_other's key as a host; pair it
      // with an identity whose public key is that key.
      final text = fixture('ssh-cert/id_ed25519-host-cert.pub');
      final other = fixture('ssh-cert/id_other-cert.pub');
      final certifiedKey = _keyFieldsOf(text);
      expect(certifiedKey,
          _keyFieldsOf(other)); // the same key, so only the type differs
      final stub = SSHIdentity.custom(
        type: 'ssh-ed25519',
        publicKey: SSHRawHostKey(_publicKeyBlob('ssh-ed25519', certifiedKey)),
        signer: (_) => throw StateError('not used'),
      );

      expect(SSHCertificateIdentity.fromText(stub, other).type,
          'ssh-ed25519-cert-v01@openssh.com');
      expect(
        () => SSHCertificateIdentity.fromText(stub, text),
        throwsA(
          isA<SSHKeyDecodeError>().having(
            (e) => e.message,
            'message',
            contains('not a user certificate'),
          ),
        ),
      );
    });

    test('refuses a plain public key in place of a certificate', () {
      expect(
        () => SSHCertificateIdentity.fromText(
          _key('id_ed25519'),
          fixture('ssh-cert/id_ed25519.pub'),
        ),
        throwsA(isA<SSHKeyDecodeError>()),
      );
    });

    final real = fixture('ssh-cert/id_ed25519-cert.pub').split(' ')[1];
    for (final (what, text) in [
      ('one field', 'ssh-ed25519-cert-v01@openssh.com'),
      ('bad base64', 'ssh-ed25519-cert-v01@openssh.com !!!'),
      (
        'a type that does not match its blob',
        'ssh-rsa-cert-v01@openssh.com $real',
      ),
      (
        'a truncated blob',
        'ssh-ed25519-cert-v01@openssh.com ${real.substring(0, 80)}',
      ),
    ]) {
      test('refuses $what', () {
        expect(
          () => SSHCertificateIdentity.fromText(_key('id_ed25519'), text),
          throwsA(isA<SSHKeyDecodeError>()),
        );
      });
    }
  });
}

/// The key fields a certificate certifies: what follows its type and nonce,
/// for an Ed25519 key (one string).
Uint8List _keyFieldsOf(String certText) {
  final reader = _Strings(base64.decode(certText.split(' ')[1]));
  reader.skipString();
  reader.skipString();
  return reader.takeString();
}

Uint8List _publicKeyBlob(String type, Uint8List fields) {
  final typeBytes = utf8.encode(type);
  return Uint8List.fromList([
    ..._u32(typeBytes.length),
    ...typeBytes,
    ...fields,
  ]);
}

List<int> _u32(int n) => [n >> 24 & 255, n >> 16 & 255, n >> 8 & 255, n & 255];

/// Reads SSH strings, keeping each with its length prefix.
class _Strings {
  _Strings(this.data);
  final Uint8List data;
  var _offset = 0;

  int get offset => _offset;

  int _length() =>
      data[_offset] << 24 |
      data[_offset + 1] << 16 |
      data[_offset + 2] << 8 |
      data[_offset + 3];

  void skipString() => _offset += 4 + _length();

  Uint8List takeString() {
    final end = _offset + 4 + _length();
    final value = Uint8List.sublistView(data, _offset, end);
    _offset = end;
    return value;
  }
}
