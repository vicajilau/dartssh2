import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';

import 'package:test/test.dart';

void main() {
  test('SSHPem.decode works', () {
    final pem = SSHPem.decode(r'''-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBZnnnYZjFQ7Zt0gMyJ2YYmDINTucLFWY81/Wuv2aOIpAAAAKBQ6gOSUOoD
kgAAAAtzc2gtZWQyNTUxOQAAACBZnnnYZjFQ7Zt0gMyJ2YYmDINTucLFWY81/Wuv2aOIpA
AAAEAP8fq0hjlR3jhL7pg+26PSaMiC1V/RrinVbo/4eBMRNFmeedhmMVDtm3SAzInZhiYM
g1O5wsVZjzX9a6/Zo4ikAAAAGWpmb3V0dHNAVVNBSkZPVVRUU00ubG9jYWwBAgME
-----END OPENSSH PRIVATE KEY-----''');

    expect(pem.type, 'OPENSSH PRIVATE KEY');
  });

  test('SSHPem.decode works with crlf not just lf', () {
    final pem = SSHPem.decode('-----BEGIN OPENSSH PRIVATE KEY-----\r\n'
        'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\r\n'
        'QyNTUxOQAAACBZnnnYZjFQ7Zt0gMyJ2YYmDINTucLFWY81/Wuv2aOIpAAAAKBQ6gOSUOoD\r\n'
        'kgAAAAtzc2gtZWQyNTUxOQAAACBZnnnYZjFQ7Zt0gMyJ2YYmDINTucLFWY81/Wuv2aOIpA\r\n'
        'AAAEAP8fq0hjlR3jhL7pg+26PSaMiC1V/RrinVbo/4eBMRNFmeedhmMVDtm3SAzInZhiYM\r\n'
        'g1O5wsVZjzX9a6/Zo4ikAAAAGWpmb3V0dHNAVVNBSkZPVVRUU00ubG9jYWwBAgME\r\n'
        '-----END OPENSSH PRIVATE KEY-----\r\n');

    expect(pem.type, 'OPENSSH PRIVATE KEY');
  });

  test('SSHPem.decode can parse header', () {
    final pem = SSHPem.decode(r'''-----BEGIN OPENSSH PRIVATE KEY-----
Header1: Value1
Header2: Value2
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBZnnnYZjFQ7Zt0gMyJ2YYmDINTucLFWY81/Wuv2aOIpAAAAKBQ6gOSUOoD
kgAAAAtzc2gtZWQyNTUxOQAAACBZnnnYZjFQ7Zt0gMyJ2YYmDINTucLFWY81/Wuv2aOIpA
AAAEAP8fq0hjlR3jhL7pg+26PSaMiC1V/RrinVbo/4eBMRNFmeedhmMVDtm3SAzInZhiYM
g1O5wsVZjzX9a6/Zo4ikAAAAGWpmb3V0dHNAVVNBSkZPVVRUU00ubG9jYWwBAgME
-----END OPENSSH PRIVATE KEY-----''');

    expect(pem.headers, {
      'Header1': 'Value1',
      'Header2': 'Value2',
    });
  });

  test('SSHPem.decode throws on invalid PEM', () {
    expect(() => SSHPem.decode(''), throwsA(isA<FormatException>()));
  });

  test('SSHPem.encode keeps headers', () {
    final pem = SSHPem(
      'RSA PRIVATE KEY',
      {'Proc-Type': '4,ENCRYPTED', 'DEK-Info': 'AES-128-CBC,00112233'},
      Uint8List.fromList(List.generate(100, (i) => i)),
    );

    final decoded = SSHPem.decode(pem.encode());

    expect(decoded.type, pem.type);
    expect(decoded.headers, pem.headers);
    expect(decoded.content, pem.content);
  });

  test('SSHPem keeps a header value that contains a colon', () {
    final pem = SSHPem(
      'RSA PRIVATE KEY',
      {'Comment': 'user@host: laptop'},
      Uint8List(48),
    );

    expect(SSHPem.decode(pem.encode()).headers, pem.headers);
  });

  test('SSHPem.encode rejects a header it could not read back', () {
    for (final headers in [
      {'Name:': 'value'},
      {'Na\nme': 'value'},
      {'Name': 'line one\nline two'},
      {'Name': 'value\r'},
    ]) {
      expect(
        () => SSHPem('RSA PRIVATE KEY', headers, Uint8List(48)).encode(),
        throwsArgumentError,
        reason: '$headers',
      );
    }
  });
}
