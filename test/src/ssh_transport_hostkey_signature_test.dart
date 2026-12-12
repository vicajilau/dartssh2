import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/hostkey/hostkey_certificate.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_rsa.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:pointycastle/export.dart';
import 'package:test/test.dart';

/// The server's signature over the exchange hash must be made with the host
/// key algorithm negotiated, and an ECDSA key must be on the curve its type
/// names, as OpenSSH's kexgen.c, kex_verify_host_key, ssh_rsa_verify and
/// ssh_ecdsa_deserialize_public require.
void main() {
  final exchangeHash = Uint8List.fromList(List.generate(32, (i) => i));

  bool verify(SSHHostkeyType algorithm, Uint8List key, Uint8List signature) {
    final transport = SSHTransport(_NullSocket());
    final result =
        (transportTestHooks(transport)..hostkeyType = algorithm).verifyHostkey(
      keyBytes: key,
      signatureBytes: signature,
      exchangeHash: exchangeHash,
    );
    transport.close();
    return result;
  }

  group('RSA', () {
    final rsa = SSHKeyPair.fromPem(_rsaPrivate).single as OpenSSHRsaKeyPair;
    final key = rsa.toPublicKey().encode();
    final sha256 = rsa.sign(exchangeHash).encode();
    final signer = RSASigner(SHA1Digest(), '06052b0e03021a')
      ..init(
        true,
        PrivateKeyParameter<RSAPrivateKey>(
          RSAPrivateKey(rsa.n, rsa.d, rsa.p, rsa.q),
        ),
      );
    final sha1 = SSHRsaSignature(
      'ssh-rsa',
      signer.generateSignature(exchangeHash).bytes,
    ).encode();

    test('takes a signature made with the algorithm negotiated', () {
      expect(verify(SSHHostkeyType.rsaSha256, key, sha256), isTrue);
      // ssh-rsa stays usable when asked for.
      expect(verify(SSHHostkeyType.rsaSha1, key, sha1), isTrue);
    });

    test('refuses one made with another', () {
      expect(verify(SSHHostkeyType.rsaSha512, key, sha256), isFalse);
      // SHA-1, which leaving ssh-rsa out of the defaults is meant to avoid.
      expect(verify(SSHHostkeyType.rsaSha512, key, sha1), isFalse);
      expect(verify(SSHHostkeyType.rsaSha256, key, sha1), isFalse);
      expect(verify(SSHHostkeyType.rsaSha1, key, sha256), isFalse);
    });
  });

  group('ECDSA', () {
    final p256 = SSHKeyPair.fromPem(_p256Private).single as OpenSSHEcdsaKeyPair;
    final p384 = SSHKeyPair.fromPem(_p384Private).single as OpenSSHEcdsaKeyPair;
    final p384Key = SSHEcdsaPublicKey.decode(p384.toPublicKey().encode());
    final p384Signature = p384.sign(exchangeHash);
    // A P-384 key and signature that say they are P-256.
    final lyingKey = (SSHMessageWriter()
          ..writeUtf8('ecdsa-sha2-nistp256')
          ..writeUtf8(p384Key.curveId)
          ..writeString(p384Key.q))
        .takeBytes();
    final lyingSignature = SSHEcdsaSignature(
      'ecdsa-sha2-nistp256',
      p384Signature.r,
      p384Signature.s,
    ).encode();

    test('takes a key and signature of the type negotiated', () {
      expect(
        verify(
          SSHHostkeyType.ecdsa256,
          p256.toPublicKey().encode(),
          p256.sign(exchangeHash).encode(),
        ),
        isTrue,
      );
      expect(
        verify(
          SSHHostkeyType.ecdsa384,
          p384.toPublicKey().encode(),
          p384Signature.encode(),
        ),
        isTrue,
      );
    });

    test('refuses a key of another curve than negotiated', () {
      expect(
        verify(
          SSHHostkeyType.ecdsa256,
          p384.toPublicKey().encode(),
          p384Signature.encode(),
        ),
        isFalse,
      );
      expect(
        verify(SSHHostkeyType.ecdsa256, lyingKey, lyingSignature),
        isFalse,
      );
      // A signature that says P-256, by a key that says P-384.
      expect(
        verify(
          SSHHostkeyType.ecdsa256,
          p384.toPublicKey().encode(),
          lyingSignature,
        ),
        isFalse,
      );
      expect(
        verify(SSHHostkeyType.ecdsa256, lyingKey, p384Signature.encode()),
        isFalse,
      );
    });

    test('refuses a signature of another type than negotiated', () {
      expect(
        verify(
          SSHHostkeyType.ecdsa384,
          p384.toPublicKey().encode(),
          SSHEcdsaSignature(
            'ecdsa-sha2-nistp521',
            p384Signature.r,
            p384Signature.s,
          ).encode(),
        ),
        isFalse,
      );
    });

    test('verifySSHSignature refuses a signature that names another curve', () {
      // As the authority's signature of a certificate, where no algorithm was
      // negotiated.
      final key = p384.toPublicKey().encode();
      expect(
        verifySSHSignature(key, p384Signature.encode(), exchangeHash),
        isTrue,
      );
      expect(
        verifySSHSignature(key, lyingSignature, exchangeHash),
        isFalse,
      );
    });

    test('a key whose curve is not its type\'s cannot be read', () {
      expect(
        () => SSHEcdsaPublicKey.decode(lyingKey),
        throwsFormatException,
      );
    });
  });

  // Failing as a bad signature, so the connection ends with SSHHostkeyError.
  group('a key of another type than negotiated', () {
    final rsa = SSHKeyPair.fromPem(_rsaPrivate).single;
    final p256 = SSHKeyPair.fromPem(_p256Private).single;
    final rsaKey = rsa.toPublicKey().encode();
    final p256Key = p256.toPublicKey().encode();

    test('is refused', () {
      expect(
        verify(SSHHostkeyType.ed25519, rsaKey, rsa.sign(exchangeHash).encode()),
        isFalse,
      );
      expect(
        verify(
          SSHHostkeyType.rsaSha256,
          p256Key,
          p256.sign(exchangeHash).encode(),
        ),
        isFalse,
      );
      // Even with a signature of the type negotiated.
      expect(
        verify(
          SSHHostkeyType.ecdsa256,
          rsaKey,
          p256.sign(exchangeHash).encode(),
        ),
        isFalse,
      );
    });

    test('is refused when it cannot be read', () {
      final signature = rsa.sign(exchangeHash).encode();
      expect(
        verify(SSHHostkeyType.rsaSha256, Uint8List(2), signature),
        isFalse,
      );
      expect(
        verify(
          SSHHostkeyType.rsaSha256,
          (SSHMessageWriter()..writeUtf8('ssh-rsa')).takeBytes(),
          signature,
        ),
        isFalse,
      );
      expect(verify(SSHHostkeyType.rsaSha256, rsaKey, Uint8List(0)), isFalse);
    });
  });
}

/// Throwaway keys made with OpenSSH 10.5's ssh-keygen, to sign as a server.
const _rsaPrivate = '''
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

const _p256Private = '''
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQkint/F/ygMi6Hnqyk0+cUdnD+DY3t
vDKVfLqqdMRTGN34NfAKKS4xw3zaBrm8ZrJBANOvd3VEva76LVvrAbFlAAAAmPQUNj30FD
Y9AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCSKe38X/KAyLoee
rKTT5xR2cP4Nje28MpV8uqp0xFMY3fg18AopLjHDfNoGubxmskEA0693dUS9rvotW+sBsW
UAAAAgYHbGjjIGzjcgWowzHnVEoR1eVcaA3KV8GYBdhMuIItYAAAAA
-----END OPENSSH PRIVATE KEY-----
''';

const _p384Private = '''
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAiAAAABNlY2RzYS
1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQSPdDymnrTYRF7iHYhqI9GQeMCyO/nW
WnxR1cAECDbUt1NS7w9QqSTPxLvZQqTPHJaRIOi3dPKXim2ZLMu7OHQd040HjVt/sihkpM
rFtRUkUfUPlpnOsXAXIVPso7R+HsQAAADQEsynyRLMp8kAAAATZWNkc2Etc2hhMi1uaXN0
cDM4NAAAAAhuaXN0cDM4NAAAAGEEj3Q8pp602ERe4h2IaiPRkHjAsjv51lp8UdXABAg21L
dTUu8PUKkkz8S72UKkzxyWkSDot3Tyl4ptmSzLuzh0HdONB41bf7IoZKTKxbUVJFH1D5aZ
zrFwFyFT7KO0fh7EAAAAMQCgQ5IJnfwH89zt4yr1wM0Nc9Pu2l30tKgPZ96V4sfQQpCGQH
YE38pRPs0OwT0OdHkAAAAAAQIDBAUGBw==
-----END OPENSSH PRIVATE KEY-----
''';

class _NullSocket implements SSHSocket {
  final _done = Completer<void>();

  @override
  Stream<Uint8List> get stream => StreamController<Uint8List>().stream;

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
