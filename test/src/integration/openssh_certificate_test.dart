// Also uses test_utils.dart, which imports dart:io.
@TestOn('vm')
@Tags(['integration'])
library;

import 'dart:convert';

import 'package:dartssh2/dartssh2.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

/// User certificates against the OpenSSH server started by
/// tool/start_test_sshd.sh, which trusts test/fixtures/ssh-cert/user_ca.pub.
void main() {
  Future<SSHClient> connect(List<SSHIdentity> identities) async => SSHClient(
        await SSHSocket.connect(localSshdHost, localSshdPort),
        username: localSshdUser,
        identities: identities,
      );

  group('user certificates', () {
    for (final name in ['id_ed25519', 'id_ecdsa', 'id_rsa']) {
      test('$name signs in through its certificate', () async {
        final key = SSHKeyPair.fromPem(fixture('ssh-cert/$name')).single;
        final client = await connect([
          SSHCertificateIdentity.fromText(
            key,
            fixture('ssh-cert/$name-cert.pub'),
          ),
        ]);
        expect(utf8.decode(await client.run('whoami')).trim(), localSshdUser);
        client.close();
      });

      test('$name alone is refused (the server trusts only the CA)', () async {
        final key = SSHKeyPair.fromPem(fixture('ssh-cert/$name')).single;
        final client = await connect([key]);
        await expectLater(client.authenticated, throwsA(isA<SSHAuthError>()));
        client.close();
      });
    }
  });
}
