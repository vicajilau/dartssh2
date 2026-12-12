import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/hostkey/hostkey_certificate.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/message/msg_kex_ecdh.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:test/test.dart';

Uint8List _blob(String base64Text) => base64.decode(base64Text);

/// What the authority signed in [cert]: all but the signature, its last field.
Uint8List _signedPart(String cert) {
  final blob = _blob(cert);
  final signature = OpenSSHCertificate.parse(blob).signature;
  return Uint8List.sublistView(blob, 0, blob.length - 4 - signature.length);
}

/// A blob that holds only the type name [type].
Uint8List _typeOnly(String type) =>
    (SSHMessageWriter()..writeUtf8(type)).takeBytes();

/// [cert] with the byte at [index] flipped.
Uint8List _tampered(String cert, int index) => _blob(cert)..[index] ^= 0x01;

void main() {
  group('OpenSSHCertificate', () {
    test('reads a host certificate', () {
      final cert = OpenSSHCertificate.parse(_blob(_validCert));
      expect(cert.type, 'ssh-ed25519-cert-v01@openssh.com');
      expect(cert.publicKey, _blob(_hostEd25519));
      expect(cert.certificateType, OpenSSHCertificate.host);
      expect(cert.keyId, 'valid');
      expect(cert.principals, ['example.com', '*.example.org']);
      expect(cert.validAfter, BigInt.zero);
      expect(cert.validBefore, (BigInt.one << 64) - BigInt.one);
      expect(cert.criticalOptions, isEmpty);
      expect(cert.signatureKey, _blob(_ca));
      expect(cert.signatureAlgorithm, 'ssh-ed25519');
      expect(cert.signatureIsValid, isTrue);
    });

    test('reads RSA and ECDSA certificates', () {
      for (final (cert, key, type) in [
        (_hostRsaCert, _hostRsa, 'ssh-rsa-cert-v01@openssh.com'),
        (
          _hostEcdsaCert,
          _hostEcdsa,
          'ecdsa-sha2-nistp256-cert-v01@openssh.com'
        ),
      ]) {
        final parsed = OpenSSHCertificate.parse(_blob(cert));
        expect(parsed.type, type);
        expect(parsed.publicKey, _blob(key));
        expect(parsed.signatureIsValid, isTrue);
      }
    });

    test('reads what each check looks at', () {
      expect(
        OpenSSHCertificate.parse(_blob(_userCert)).certificateType,
        OpenSSHCertificate.user,
      );
      expect(OpenSSHCertificate.parse(_blob(_noprincipalsCert)).principals,
          isEmpty);
      expect(
        OpenSSHCertificate.parse(_blob(_criticalCert)).criticalOptions,
        isNotEmpty,
      );
      expect(
        OpenSSHCertificate.parse(_blob(_sha1Cert)).signatureAlgorithm,
        'ssh-rsa',
      );
      expect(
        OpenSSHCertificate.parse(_blob(_sha512Cert)).signatureAlgorithm,
        'rsa-sha2-512',
      );
      final expired = OpenSSHCertificate.parse(_blob(_expiredCert));
      expect(expired.isValidAt(DateTime.utc(2020, 6)), isTrue);
      expect(expired.isValidAt(DateTime.now()), isFalse);
      final future = OpenSSHCertificate.parse(_blob(_futureCert));
      expect(future.isValidAt(DateTime.now()), isFalse);
      expect(future.isValidAt(DateTime.utc(2090, 6)), isTrue);
    });

    test('a changed byte breaks the signature', () {
      // The last byte of the key ID, 'valid'.
      final blob = _blob(_validCert);
      final keyId = utf8.encode('valid');
      var index = -1;
      for (var i = 0; i + keyId.length <= blob.length; i++) {
        if (blob.sublist(i, i + keyId.length).join() == keyId.join()) {
          index = i + keyId.length - 1;
        }
      }
      final cert = OpenSSHCertificate.parse(_tampered(_validCert, index));
      expect(cert.keyId, 'valie');
      expect(cert.signatureIsValid, isFalse);
    });

    test('refuses what is not a certificate it can read', () {
      final valid = _blob(_validCert);
      for (final blob in [
        _blob(_hostEd25519),
        Uint8List.sublistView(valid, 0, valid.length - 1),
        Uint8List.fromList([...valid, 0]),
      ]) {
        expect(() => OpenSSHCertificate.parse(blob), throwsFormatException);
      }
    });
  });

  group('verifySSHSignature', () {
    test('checks the signature algorithm when asked to', () {
      final cert = OpenSSHCertificate.parse(_blob(_sha512Cert));
      final signed = _blob(_sha512Cert);
      final data = Uint8List.sublistView(
        signed,
        0,
        signed.length - 4 - cert.signature.length,
      );
      expect(
          verifySSHSignature(cert.signatureKey, cert.signature, data), isTrue);
      expect(
        verifySSHSignature(
          cert.signatureKey,
          cert.signature,
          data,
          signatureType: 'rsa-sha2-512',
        ),
        isTrue,
      );
      expect(
        verifySSHSignature(
          cert.signatureKey,
          cert.signature,
          data,
          signatureType: 'rsa-sha2-256',
        ),
        isFalse,
      );
    });

    test('does not take a certificate as the key', () {
      // The host key a certificate certifies signed these bytes.
      final cert = OpenSSHCertificate.parse(_blob(_validCert));
      final data = Uint8List.fromList([1, 2, 3]);
      expect(
        verifySSHSignature(cert.publicKey, cert.signature, data),
        isFalse,
      );
      expect(
        verifySSHSignature(_blob(_validCert), cert.signature, data),
        isFalse,
      );
    });

    test('checks the key type when asked to', () {
      final cert = OpenSSHCertificate.parse(_blob(_validCert));
      final ca = _blob(_ca);
      final signed = _signedPart(_validCert);
      expect(
        verifySSHSignature(ca, cert.signature, signed, keyType: 'ssh-ed25519'),
        isTrue,
      );
      expect(
        verifySSHSignature(ca, cert.signature, signed, keyType: 'ssh-rsa'),
        isFalse,
      );
    });

    test('is false for blobs that end inside a field', () {
      final cert = OpenSSHCertificate.parse(_blob(_validCert));
      final ca = _blob(_ca);
      final signed = _signedPart(_validCert);
      for (final key in [
        _typeOnly('ssh-ed25519'),
        _typeOnly('ssh-rsa'),
        _typeOnly('ecdsa-sha2-nistp256'),
        Uint8List.sublistView(ca, 0, ca.length - 1),
      ]) {
        expect(verifySSHSignature(key, cert.signature, signed), isFalse);
      }
      expect(
        verifySSHSignature(ca, _typeOnly('ssh-ed25519'), signed),
        isFalse,
      );
    });
  });

  group('the transport', () {
    final exchangeHash = Uint8List.fromList(List.generate(32, (i) => i));
    final ed25519 = SSHKeyPair.fromPem(_hostEd25519Private).single;
    final rsa = SSHKeyPair.fromPem(_hostRsaPrivate).single;

    bool verify(SSHHostkeyType algorithm, String cert, SSHKeyPair signer) {
      final transport = SSHTransport(_NullSocket());
      final hooks = transportTestHooks(transport)..hostkeyType = algorithm;
      final result = hooks.verifyHostkey(
        keyBytes: _blob(cert),
        signatureBytes: signer.sign(exchangeHash).encode(),
        exchangeHash: exchangeHash,
      );
      transport.close();
      return result;
    }

    test('takes a certificate signed by its key, as the algorithm says', () {
      expect(verify(SSHHostkeyType.ed25519Cert, _validCert, ed25519), isTrue);
      // ssh-keygen signs RSA keys' certificates as ssh-rsa-cert-v01, which
      // both RSA certificate algorithms take; the signature must be the
      // algorithm's.
      expect(verify(SSHHostkeyType.rsaSha256Cert, _hostRsaCert, rsa), isTrue);
      expect(verify(SSHHostkeyType.rsaSha512Cert, _hostRsaCert, rsa), isFalse);
    });

    test('refuses a certificate it should not take', () {
      // Signed by another key.
      expect(
          verify(SSHHostkeyType.ed25519Cert, _hostRsaCert, ed25519), isFalse);
      // Its authority's signature broken.
      expect(
        verify(
          SSHHostkeyType.ed25519Cert,
          base64.encode(_tampered(_validCert, 60)),
          ed25519,
        ),
        isFalse,
      );
      // Not the certificate type the algorithm takes.
      expect(verify(SSHHostkeyType.ecdsa256Cert, _validCert, ed25519), isFalse);
      // A plain key where a certificate should be.
      expect(
          verify(SSHHostkeyType.ed25519Cert, _hostEd25519, ed25519), isFalse);
    });

    test('a rekey must present the same certificate', () async {
      Future<SSHTransport> rekeyWith(String second) async {
        final transport = SSHTransport(
          _NullSocket(),
          disableHostkeyVerification: true,
        );
        final hooks = transportTestHooks(transport)
          ..remoteVersion = 'SSH-2.0-test'
          ..localKexInit = Uint8List.fromList([20, 1, 2, 3])
          ..remoteKexInit = Uint8List.fromList([20, 4, 5, 6])
          ..kexType = SSHKexType.x25519
          ..hostkeyType = SSHHostkeyType.ed25519Cert
          ..clientCipherType = SSHCipherType.aes128gcm
          ..kexInProgress = false;
        Uint8List reply(String cert) {
          hooks.kex = SSHKexX25519();
          return (SSHMessageWriter()
                ..writeUint8(SSH_Message_KexECDH_Reply.messageId)
                ..writeString(_blob(cert))
                ..writeString(SSHKexX25519().publicKey)
                // Never checked: disableHostkeyVerification is true.
                ..writeString(Uint8List(4)))
              .takeBytes();
        }

        await hooks.handleMessageKexReply(reply(_validCert));
        expect(hooks.hostkeyVerified, isTrue);
        transport.done.ignore();
        await hooks.handleMessageKexReply(reply(second));
        return transport;
      }

      expect((await rekeyWith(_validCert)).isClosed, isFalse);
      // Another certificate for the same key: the callbacks approved only the
      // first.
      final changed = await rekeyWith(_criticalCert);
      expect(changed.isClosed, isTrue);
      await expectLater(changed.done, throwsA(isA<SSHHostkeyError>()));
    });

    test('fingerprints the key a certificate certifies', () {
      final transport = SSHTransport(_NullSocket());
      final hooks = transportTestHooks(transport)
        ..hostkeyType = SSHHostkeyType.ed25519Cert;
      expect(hooks.plainHostKey(_blob(_validCert)), _blob(_hostEd25519));
      hooks.hostkeyType = SSHHostkeyType.ed25519;
      expect(hooks.plainHostKey(_blob(_hostEd25519)), _blob(_hostEd25519));
      transport.close();
    });
  });

  group('SSHKnownHosts.verify for a host certificate', () {
    final authority = '@cert-authority example.com,*.example.org '
        'ssh-ed25519 $_ca';
    SSHKnownHostStatus verify(
      String file,
      String cert, {
      String host = 'example.com',
      int port = 22,
    }) =>
        SSHKnownHosts.parse(file).verify(host, _blob(cert), port: port);

    test('is known when a trusted authority signed it for the host', () {
      expect(verify(authority, _validCert), SSHKnownHostStatus.known);
      expect(
        verify(authority, _validCert, host: 'EXAMPLE.com'),
        SSHKnownHostStatus.known,
      );
      // A principal with a wildcard, as ssh matches them.
      expect(
        verify(authority, _validCert, host: 'a.example.org'),
        SSHKnownHostStatus.known,
      );
      // Over any plain line, as in ssh.
      expect(
        verify('$authority\nexample.com ssh-rsa $_hostRsa', _validCert),
        SSHKnownHostStatus.known,
      );
    });

    test('needs the authority on a line for the host', () {
      expect(
        verify(authority, _validCert, host: 'other.example.com'),
        SSHKnownHostStatus.unknown,
      );
      expect(
        verify('@cert-authority * ssh-ed25519 $_otherCa', _validCert),
        SSHKnownHostStatus.unknown,
      );
      // A plain line with the authority's key doesn't make it one.
      expect(
        verify('example.com ssh-ed25519 $_ca', _validCert),
        SSHKnownHostStatus.changed,
      );
    });

    test('needs the host among the principals', () {
      expect(
        verify('@cert-authority * ssh-ed25519 $_ca', _validCert,
            host: 'other.com'),
        SSHKnownHostStatus.unknown,
      );
    });

    test('refuses certificates ssh refuses, falling back to their key', () {
      final rsaAuthority = '@cert-authority example.com ssh-rsa $_rsaCa';
      for (final (file, cert, why) in [
        (authority, _expiredCert, 'expired'),
        (authority, _futureCert, 'not yet valid'),
        (authority, _userCert, 'a user certificate'),
        (authority, _noprincipalsCert, 'no principals'),
        (authority, _criticalCert, 'a critical option'),
        (authority, _othercaCert, 'another authority'),
        (rsaAuthority, _sha1Cert, 'signed with SHA-1'),
        (authority, base64.encode(_tampered(_validCert, 60)), 'tampered'),
      ]) {
        expect(verify(file, cert), SSHKnownHostStatus.unknown, reason: why);
        // As in ssh, the key it certifies is then looked up as a plain key.
        expect(
          verify('$file\nexample.com ssh-ed25519 $_hostEd25519', cert),
          SSHKnownHostStatus.known,
          reason: why,
        );
        expect(
          verify('$file\nexample.com ssh-rsa $_hostRsa', cert),
          SSHKnownHostStatus.changed,
          reason: why,
        );
      }
      expect(
        verify(rsaAuthority, _sha512Cert),
        SSHKnownHostStatus.known,
      );
    });

    test('is revoked if its key or its authority is', () {
      expect(
        verify('$authority\n@revoked * ssh-ed25519 $_hostEd25519', _validCert),
        SSHKnownHostStatus.revoked,
      );
      expect(
        verify('$authority\n@revoked * ssh-ed25519 $_ca', _validCert),
        SSHKnownHostStatus.revoked,
      );
      expect(
        verify(
          '$authority\n@revoked example.com ssh-ed25519 $_ca',
          _validCert,
          port: 2022,
        ),
        SSHKnownHostStatus.revoked,
      );
    });

    test('takes the bare host\'s authorities for other ports', () {
      expect(
        verify(authority, _validCert, port: 2022),
        SSHKnownHostStatus.known,
      );
      final portOnly = '@cert-authority [example.com]:2022 ssh-ed25519 $_ca';
      expect(
        verify(portOnly, _validCert, port: 2022),
        SSHKnownHostStatus.known,
      );
      expect(verify(portOnly, _validCert), SSHKnownHostStatus.unknown);
    });

    test('reads a blob that is no key as unknown', () {
      final file = SSHKnownHosts.parse(authority);
      for (final blob in [
        Uint8List(2),
        Uint8List.fromList([0, 0, 0, 9, 1]),
        _blob(_validCert).sublist(0, 80),
      ]) {
        expect(file.verify('example.com', blob), SSHKnownHostStatus.unknown);
      }
    });

    test('is unknown when the authority\'s key cannot be read', () {
      // A certificate that names, as its authority, a key cut after its type,
      // and a line that trusts that key.
      final key = _typeOnly('ssh-ed25519');
      final cert = OpenSSHCertificate.parse(_blob(_validCert));
      final signed = _signedPart(_validCert);
      final prefix = Uint8List.sublistView(
        signed,
        0,
        signed.length - 4 - cert.signatureKey.length,
      );
      final blob = (SSHMessageWriter()
            ..writeBytes(prefix)
            ..writeString(key)
            ..writeString(cert.signature))
          .takeBytes();
      expect(
        SSHKnownHosts.parse(
          '@cert-authority example.com ssh-ed25519 ${base64.encode(key)}',
        ).verify('example.com', blob),
        SSHKnownHostStatus.unknown,
      );
    });
  });

  group('SSHKnownHosts with host certificates', () {
    test('hostKeyAlgorithms puts certificates first for an authority', () {
      final file = SSHKnownHosts.parse(
        '@cert-authority *.example.com ssh-ed25519 $_ca',
      );
      expect(file.hostKeyAlgorithms('a.example.com'), [
        SSHHostkeyType.ed25519Cert,
        SSHHostkeyType.rsaSha512Cert,
        SSHHostkeyType.rsaSha256Cert,
        SSHHostkeyType.ecdsa521Cert,
        SSHHostkeyType.ecdsa384Cert,
        SSHHostkeyType.ecdsa256Cert,
        ...const SSHAlgorithms().hostkey,
      ]);
      expect(
        file.hostKeyAlgorithms(
          'a.example.com',
          algorithms: [SSHHostkeyType.rsaSha512, SSHHostkeyType.rsaSha1],
        ),
        [
          SSHHostkeyType.rsaSha512Cert,
          SSHHostkeyType.rsaSha512,
          SSHHostkeyType.rsaSha1,
        ],
      );
      expect(
        file.hostKeyAlgorithms('a.example.com', port: 2022).first,
        SSHHostkeyType.ed25519Cert,
      );
      expect(
        file.hostKeyAlgorithms('other.com'),
        const SSHAlgorithms().hostkey,
      );
    });

    test('hostKeyAlgorithms ranks a certificate algorithm by its key', () {
      final file = SSHKnownHosts.parse('example.com ssh-rsa $_hostRsa');
      expect(
        file.hostKeyAlgorithms(
          'example.com',
          algorithms: [
            SSHHostkeyType.ed25519Cert,
            SSHHostkeyType.ed25519,
            SSHHostkeyType.rsaSha512Cert,
            SSHHostkeyType.rsaSha512,
          ],
        ),
        [
          SSHHostkeyType.rsaSha512Cert,
          SSHHostkeyType.rsaSha512,
          SSHHostkeyType.ed25519Cert,
          SSHHostkeyType.ed25519,
        ],
      );
    });

    test('hostKeyAlgorithms ranks every certificate algorithm by its key', () {
      const algorithms = [
        SSHHostkeyType.ecdsa521Cert,
        SSHHostkeyType.ecdsa384Cert,
        SSHHostkeyType.ecdsa256Cert,
        SSHHostkeyType.rsaSha512Cert,
        SSHHostkeyType.rsaSha256Cert,
        SSHHostkeyType.ed25519Cert,
      ];
      for (final (key, type, first) in [
        (_hostEd25519, 'ssh-ed25519', [SSHHostkeyType.ed25519Cert]),
        (
          _hostRsa,
          'ssh-rsa',
          [SSHHostkeyType.rsaSha512Cert, SSHHostkeyType.rsaSha256Cert]
        ),
        (_hostEcdsa, 'ecdsa-sha2-nistp256', [SSHHostkeyType.ecdsa256Cert]),
      ]) {
        final file = SSHKnownHosts.parse('example.com $type $key');
        expect(
          file
              .hostKeyAlgorithms('example.com', algorithms: algorithms)
              .take(first.length),
          first,
          reason: type,
        );
      }
    });

    test('line records the key a certificate certifies', () {
      expect(
        SSHKnownHosts.line('example.com', _blob(_validCert)),
        'example.com ssh-ed25519 $_hostEd25519',
      );
    });
  });
}

// Generated with OpenSSH 10.5's ssh-keygen: certificate authorities, and host
// certificates they signed for one Ed25519 host key, each made to fail one
// check (see the key IDs).
const _ca =
    'AAAAC3NzaC1lZDI1NTE5AAAAIGLC9gjVL0zAInAnThFE5bQkefZSWnUsUW8SNMIIda1H';
const _otherCa =
    'AAAAC3NzaC1lZDI1NTE5AAAAIIBnkKYY0pLoqBaWeeG5L9/pUkT5f4d4/5vQMA+Navrk';
const _rsaCa =
    'AAAAB3NzaC1yc2EAAAADAQABAAABAQCxFH5lqmm63eTDcIx87zL3REEu+odT+aIx+4HyW7HNs8nZ3jXXNUm1qOJ853enDyiRyZc+z74Lz7ogbq9+IGPAFNJi+iQgcrkPsGCR8NVOuBv6BKiVzDELkncL4SrLoP4ufKf1QMcROxfo9N3pEbBXu2nzaxIAAg8tjG8hCg6MjDAL0hlbjpTX65iZ44m+Vr3cE50Vc1YOG7WFHYPBORIbXOQm26F3yEFcUyUBNZ926vqvUm/2EVbddE5kkMYLhFGZ7NaiIpA/W0RvVurU7q9oJldxUWV7rK0VfSMVZxLGD6zB4JfYxvfqW+hLfflkEYKrvdinJ+5H1iEb2/jwcjt9';
const _hostEd25519 =
    'AAAAC3NzaC1lZDI1NTE5AAAAIOu8OjHDELVYf3dqfZfMDkezxAgkRXaTkfXUoJfnsdsk';
const _hostRsa =
    'AAAAB3NzaC1yc2EAAAADAQABAAABAQC5TFNZUSbthwSLvIH9G5y3GLe1YtDcekJK2TBwiccnCiIOIMh8BDLMxVXrTq8K9noCJ+8h4sWihGkjx2iGwO0YWC/y0Lkr/dLvpaRyyPnTJ0E2c81QQaWiV4ZAT9F2jxCf80V1+eMkYXdXxLal0mxSuVjFOpdr/3c2ZHw/kdQfbukFX/rFr/OWOsUkSh7qYQBJFvIJb+dxnwoZdhpGyK1hgiAKxz/InvvO/oEzkpAXacN3TlZ5G78QhDEpF6xtp1DH2sso6+vLTm47rjzRS/B7ZXoOepWqLe5of/g/c++iPJNaxYu8KPyJMBGb6Yc/w64ufjlnW/DBizk39WC8n4BP';
const _hostEcdsa =
    'AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCSKe38X/KAyLoeerKTT5xR2cP4Nje28MpV8uqp0xFMY3fg18AopLjHDfNoGubxmskEA0693dUS9rvotW+sBsWU=';
const _validCert =
    'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIIjdv5LvDd8quqsugr2znLIlcCGlOfoKNUrE/05MvQ5yAAAAIOu8OjHDELVYf3dqfZfMDkezxAgkRXaTkfXUoJfnsdskAAAAAAAAAAAAAAACAAAABXZhbGlkAAAAIAAAAAtleGFtcGxlLmNvbQAAAA0qLmV4YW1wbGUub3JnAAAAAAAAAAD//////////wAAAAAAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAgYsL2CNUvTMAicCdOEUTltCR59lJadSxRbxI0wgh1rUcAAABTAAAAC3NzaC1lZDI1NTE5AAAAQBARQcl3IexQ+o0K6RYhx5F4jpfogsF2z0DI+yUdU1AqV7WkBjHFfJNYUHUveqD1JvyAvMBVj64X4xq/neEvLwM=';
const _expiredCert =
    'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAINhKy4FMtU0zav4UgFP/h+y/5NwRpRTkXYqAK8oyUNUdAAAAIOu8OjHDELVYf3dqfZfMDkezxAgkRXaTkfXUoJfnsdskAAAAAAAAAAAAAAACAAAAB2V4cGlyZWQAAAAPAAAAC2V4YW1wbGUuY29tAAAAAF4L0vAAAAAAX+5X8AAAAAAAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAgYsL2CNUvTMAicCdOEUTltCR59lJadSxRbxI0wgh1rUcAAABTAAAAC3NzaC1lZDI1NTE5AAAAQAN6bbypbbGJ5p2oy1dMBVThppb9tHKVUbcpwQwg27dj3QK6wvEYuVOpsh0jFO6kMn7KDbvkXzEjmDV3PxrDEAU=';
const _futureCert =
    'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIPBtBAgGp11LgPfDc46VdDvsXcl+KDFq+ZaizTB3HmNxAAAAIOu8OjHDELVYf3dqfZfMDkezxAgkRXaTkfXUoJfnsdskAAAAAAAAAAAAAAACAAAABmZ1dHVyZQAAAA8AAAALZXhhbXBsZS5jb20AAAAA4bei8AAAAADjmNZwAAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBiwvYI1S9MwCJwJ04RROW0JHn2Ulp1LFFvEjTCCHWtRwAAAFMAAAALc3NoLWVkMjU1MTkAAABAWkkYrp6u1bPFcllIFgh9qqCsRewQiPnpecgHnofUAyafN5SFoCJyaO7P/LLpjhGqrNsnKJbZ6iKDFYTI+uWeBA==';
const _userCert =
    'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIPDH8PXsQQQeMhCIKMgYcSLFq6ru9RZQQp6NHg8CEBiyAAAAIOu8OjHDELVYf3dqfZfMDkezxAgkRXaTkfXUoJfnsdskAAAAAAAAAAAAAAABAAAABHVzZXIAAAAPAAAAC2V4YW1wbGUuY29tAAAAAAAAAAD//////////wAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIGLC9gjVL0zAInAnThFE5bQkefZSWnUsUW8SNMIIda1HAAAAUwAAAAtzc2gtZWQyNTUxOQAAAECz2PgiMDNOjfRqskY/MCUlfHtiKqjlDSxoS8d1YFs51nH8pBQTwvra2OxUmjVkjisqWkf5XjAXe82u4lbtjpsL';
const _noprincipalsCert =
    'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIN1d8bGRvAOEFccyRJaxTErX4JVniLvTghDuDtv3ueZ1AAAAIOu8OjHDELVYf3dqfZfMDkezxAgkRXaTkfXUoJfnsdskAAAAAAAAAAAAAAACAAAADG5vcHJpbmNpcGFscwAAAAAAAAAAAAAAAP//////////AAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBiwvYI1S9MwCJwJ04RROW0JHn2Ulp1LFFvEjTCCHWtRwAAAFMAAAALc3NoLWVkMjU1MTkAAABAJ0iBYxi1KXxosjS/ZQmg9KMzwKnZygECE9OXFi8lh/0wfA1wCy/y9QptumCtxencHF5JqudSk66IXqmt8VkqDw==';
const _criticalCert =
    'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIIu2c1zGEBVop6kEb2GQPolHUEpBoSJQdQjTTB+9dxzzAAAAIOu8OjHDELVYf3dqfZfMDkezxAgkRXaTkfXUoJfnsdskAAAAAAAAAAAAAAACAAAACGNyaXRpY2FsAAAADwAAAAtleGFtcGxlLmNvbQAAAAAAAAAA//////////8AAAAXAAAAD3ZlcmlmeS1yZXF1aXJlZAAAAAAAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAgYsL2CNUvTMAicCdOEUTltCR59lJadSxRbxI0wgh1rUcAAABTAAAAC3NzaC1lZDI1NTE5AAAAQLwilu3DHe4nBl+dE4sGq/u2lmsAq9Fc2oq8xdIaG1/9ugRTxPZ3LYsyc039i/TG2tuAh8ypN7Y+e5wZ/Je/wgQ=';
const _othercaCert =
    'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIDKbfS5Gze4Eb64leOe5i0a1/F0sn72O5JmfT3v/2FjjAAAAIOu8OjHDELVYf3dqfZfMDkezxAgkRXaTkfXUoJfnsdskAAAAAAAAAAAAAAACAAAAB290aGVyY2EAAAAPAAAAC2V4YW1wbGUuY29tAAAAAAAAAAD//////////wAAAAAAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAggGeQphjSkuioFpZ54bkv3+lSRPl/h3j/m9AwD41q+uQAAABTAAAAC3NzaC1lZDI1NTE5AAAAQF4t0iEEDudXDoRYLhGdTeE3ab5WH0rwIKWG5k9QG3/igbNGpEN3sOGLjN1DlStNczFzYIFystPJP7yJQI6s2Qw=';
const _sha1Cert =
    'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIDQBCioBv5aT7M8vDrVLUqEIBAig04AQWRlHyBJdw8yfAAAAIOu8OjHDELVYf3dqfZfMDkezxAgkRXaTkfXUoJfnsdskAAAAAAAAAAAAAAACAAAABHNoYTEAAAAPAAAAC2V4YW1wbGUuY29tAAAAAAAAAAD//////////wAAAAAAAAAAAAAAAAAAARcAAAAHc3NoLXJzYQAAAAMBAAEAAAEBALEUfmWqabrd5MNwjHzvMvdEQS76h1P5ojH7gfJbsc2zydneNdc1SbWo4nznd6cPKJHJlz7PvgvPuiBur34gY8AU0mL6JCByuQ+wYJHw1U64G/oEqJXMMQuSdwvhKsug/i58p/VAxxE7F+j03ekRsFe7afNrEgACDy2MbyEKDoyMMAvSGVuOlNfrmJnjib5WvdwTnRVzVg4btYUdg8E5Ehtc5CbboXfIQVxTJQE1n3bq+q9Sb/YRVt10TmSQxguEUZns1qIikD9bRG9W6tTur2gmV3FRZXusrRV9IxVnEsYPrMHgl9jG9+pb6Et9+WQRgqu92Kcn7kfWIRvb+PByO30AAAEPAAAAB3NzaC1yc2EAAAEASZfX2xo006Kc2XpY/XzsOUBIZBJ6RPx9v3xhWzqO/JkDiTPgBD+6w7Y2UtyH/iQGWwRBVNZp0Jmd6w+H+parj7nT8qjzJ3gr/ux7g/nlbgx/TyqenVGvdCMx2QqNmt8ZySOo8Smhc/YTRewXAZzx/yqlD2km6W0LqqQUn33ATAVRvjPj21h8SST7QVatr6fzozWr5kPL9Nyjw10UYhzJxRCqmv7ZlD9RSmXoa/uDaQ/B65517EIQTurL0kXNpYytUEmKLyRQrEP3XkNpeOZusmaoNhzAku9NOEd8Wd0LhKrltPk7cyN+J13apGCnEVm1C1TC5z7jssCfSnMlKkiWJQ==';
const _sha512Cert =
    'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIFe/U4E2I0nlPXXDXs1O1xi+MIxMFQMMBbkmWzh3a8LjAAAAIOu8OjHDELVYf3dqfZfMDkezxAgkRXaTkfXUoJfnsdskAAAAAAAAAAAAAAACAAAABnNoYTUxMgAAAA8AAAALZXhhbXBsZS5jb20AAAAAAAAAAP//////////AAAAAAAAAAAAAAAAAAABFwAAAAdzc2gtcnNhAAAAAwEAAQAAAQEAsRR+Zapput3kw3CMfO8y90RBLvqHU/miMfuB8luxzbPJ2d411zVJtajifOd3pw8okcmXPs++C8+6IG6vfiBjwBTSYvokIHK5D7BgkfDVTrgb+gSolcwxC5J3C+Eqy6D+Lnyn9UDHETsX6PTd6RGwV7tp82sSAAIPLYxvIQoOjIwwC9IZW46U1+uYmeOJvla93BOdFXNWDhu1hR2DwTkSG1zkJtuhd8hBXFMlATWfdur6r1Jv9hFW3XROZJDGC4RRmezWoiKQP1tEb1bq1O6vaCZXcVFle6ytFX0jFWcSxg+sweCX2Mb36lvoS335ZBGCq73YpyfuR9YhG9v48HI7fQAAARQAAAAMcnNhLXNoYTItNTEyAAABACMjBVAOUjsYHYvsaNOlCe+b3dGZazmPYy5uzF1+o6JQ86JPoOL2WfbIF9rcLrHpcCZu7K5EN8GXJF+TkGKA9QtsVjam4R3t9hycp7zdGH8UxJJ/N8zHuurZhUSLe4sCpetv5uQKN/zgwcPWL7RMBVY2DTqmCO0avWYrUTXf6kAz6aJiQLQZDWpxE44c9Eo41Od1Qh3Zkd+38tLd8ymPrKhMa4Bv+OcQaP7s2YYdb7TnS3ipEZsqLek2Snmc7SCxSk9WUJBOrYVR2akfGK2udTMnzc6j6EiQz7CJmjU+ULqrXwH9Jre1h69dlstAn9UbYcroOvtGKuPCENYRIAl6x6c=';
const _hostRsaCert =
    'AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20AAAAglrWMNdbLjsXSleVxI3nf7tiUVssdRKjkHPL2w9t8rl0AAAADAQABAAABAQC5TFNZUSbthwSLvIH9G5y3GLe1YtDcekJK2TBwiccnCiIOIMh8BDLMxVXrTq8K9noCJ+8h4sWihGkjx2iGwO0YWC/y0Lkr/dLvpaRyyPnTJ0E2c81QQaWiV4ZAT9F2jxCf80V1+eMkYXdXxLal0mxSuVjFOpdr/3c2ZHw/kdQfbukFX/rFr/OWOsUkSh7qYQBJFvIJb+dxnwoZdhpGyK1hgiAKxz/InvvO/oEzkpAXacN3TlZ5G78QhDEpF6xtp1DH2sso6+vLTm47rjzRS/B7ZXoOepWqLe5of/g/c++iPJNaxYu8KPyJMBGb6Yc/w64ufjlnW/DBizk39WC8n4BPAAAAAAAAAAAAAAACAAAAA3JzYQAAAA8AAAALZXhhbXBsZS5jb20AAAAAAAAAAP//////////AAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBiwvYI1S9MwCJwJ04RROW0JHn2Ulp1LFFvEjTCCHWtRwAAAFMAAAALc3NoLWVkMjU1MTkAAABA36hjINdfhUvtsts+lBvBN2w9KaRYsak39q+FHfBK/PnsZHCpkto7axc8jmWEuzRl0wVn7qZkZhE7RYeiyXlCAA==';
const _hostEcdsaCert =
    'AAAAKGVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgBiqQd4hpE9ubOOWWpQbnOipTo9mlb4E669qTs32E4OwAAAAIbmlzdHAyNTYAAABBBCSKe38X/KAyLoeerKTT5xR2cP4Nje28MpV8uqp0xFMY3fg18AopLjHDfNoGubxmskEA0693dUS9rvotW+sBsWUAAAAAAAAAAAAAAAIAAAAFZWNkc2EAAAAPAAAAC2V4YW1wbGUuY29tAAAAAAAAAAD//////////wAAAAAAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAgYsL2CNUvTMAicCdOEUTltCR59lJadSxRbxI0wgh1rUcAAABTAAAAC3NzaC1lZDI1NTE5AAAAQBtZyTKPRsWOPadM0e3Lgps6XZpoPd5JUcWSEHsDFOQxqhLzPuGUQH4XNANcYFZeJsSdXMIaX9NDElepCosOHgM=';

/// The private halves of the throwaway host keys above, to sign as a server.
const _hostEd25519Private = '''
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDrvDoxwxC1WH93an2XzA5Hs8QIJEV2k5H11KCX57HbJAAAAIj/uCM0/7gj
NAAAAAtzc2gtZWQyNTUxOQAAACDrvDoxwxC1WH93an2XzA5Hs8QIJEV2k5H11KCX57HbJA
AAAEBs41uQf3GNL0M1HrZY3wCUb9Oris0OQA94hZsQhwwSzeu8OjHDELVYf3dqfZfMDkez
xAgkRXaTkfXUoJfnsdskAAAAAAECAwQF
-----END OPENSSH PRIVATE KEY-----
''';

const _hostRsaPrivate = '''
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn
NhAAAAAwEAAQAAAQEAuUxTWVEm7YcEi7yB/Ructxi3tWLQ3HpCStkwcInHJwoiDiDIfAQy
zMVV606vCvZ6AifvIeLFooRpI8dohsDtGFgv8tC5K/3S76Wkcsj50ydBNnPNUEGloleGQE
/Rdo8Qn/NFdfnjJGF3V8S2pdJsUrlYxTqXa/93NmR8P5HUH27pBV/6xa/zljrFJEoe6mEA
SRbyCW/ncZ8KGXYaRsitYYIgCsc/yJ77zv6BM5KQF2nDd05WeRu/EIQxKResbadQx9rLKO
vry05uO6480Uvwe2V6DnqVqi3uaH/4P3PvojyTWsWLvCj8iTARm+mHP8OuLn45Z1vwwYs5
N/VgvJ+ATwAAA7h715Z5e9eWeQAAAAdzc2gtcnNhAAABAQC5TFNZUSbthwSLvIH9G5y3GL
e1YtDcekJK2TBwiccnCiIOIMh8BDLMxVXrTq8K9noCJ+8h4sWihGkjx2iGwO0YWC/y0Lkr
/dLvpaRyyPnTJ0E2c81QQaWiV4ZAT9F2jxCf80V1+eMkYXdXxLal0mxSuVjFOpdr/3c2ZH
w/kdQfbukFX/rFr/OWOsUkSh7qYQBJFvIJb+dxnwoZdhpGyK1hgiAKxz/InvvO/oEzkpAX
acN3TlZ5G78QhDEpF6xtp1DH2sso6+vLTm47rjzRS/B7ZXoOepWqLe5of/g/c++iPJNaxY
u8KPyJMBGb6Yc/w64ufjlnW/DBizk39WC8n4BPAAAAAwEAAQAAAQAP0/W6R1Ge1rqSk+xU
nWzldPtbep18EwaiBx7GPJA7uCr3IvsmumMU4ikrLu7woRcEVrq5N2Cjaut71QPYOUpnZ6
ajRD7OnUfNFOY3Sdr3m76ymVfpEM2s6gxuzOkH10OklHt5juCSRUl6jU3Lj1Rib2OmThFy
9hqN4mDjCAb8rwlIpUuR7Gxlsjfm4xl7uTL7PBQ3yPSHzgj5rgcRYsxXeszCqPX7DEg8bm
Rc2jN9skm6rDGFHaEvLSOqx2TTsHEKRyxDKixXeTtL9Nl4MJMaoDUswd9IcJZcAFppq/B4
AJTQrgpLV1FgIBiwVqgrCzrQrvbM593TEYai8dKH0SGtAAAAgEBzSQPxvs4Ne8m1BAMCSk
Sni5gth6oiaH/l0Spaq4a+/pRq6tdibAp9JeRlDEuCGFl6i59Ub9wMFts0Rz+XXtmcoACT
pX5XSzYuWLTSPRd84JJqtA/yOsh5DkUpJ6w8SFOF8G3sLH355e+cvmmr7Z3Umdtgb/RYVx
sjqWRkgv/xAAAAgQDmu+f/XoylKdingnyII1aNM2tCvxUMYa4IH9gn83R7PHwTIxXmb07U
LzAz2TroZCkosVWKuZ4iU1Zzj785Tw1/epnEEJ0GjHX1Q8uI8XV3JQW6YThbVRA3ekI9QX
Mz7HkyKZfvXYC++FW6R1UUC4xr2v2bLMoltZSZkczYLFzaewAAAIEAzZa66oE+z9Z68nZ+
CMDfZ2PWobqIBbdedCllNRqnJgJKOiW6lacBUmiO8/QkfGvwDOTTIOtaONLbrAPbSEouy3
c7vnvDqWM6vPNluM6Lmv1sqIHRXDxrNCmGUROGhxPi9blp8qmpo5nLWtYVp5nkP2YcXrT3
gjFnlczaKbDQAz0AAAAAAQID
-----END OPENSSH PRIVATE KEY-----
''';

class _NullSocket implements SSHSocket {
  final _input = StreamController<Uint8List>();
  final _done = Completer<void>();

  @override
  Stream<Uint8List> get stream => _input.stream;

  @override
  StreamSink<List<int>> get sink => StreamController<List<int>>().sink;

  @override
  Future<void> get done => _done.future;

  @override
  Future<void> flush() async {}

  @override
  Future<void> close() async {
    if (!_done.isCompleted) _done.complete();
  }

  @override
  void destroy() {
    if (!_done.isCompleted) _done.complete();
  }
}
