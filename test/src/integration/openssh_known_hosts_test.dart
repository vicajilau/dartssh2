// Also uses test_utils.dart, which imports dart:io.
@TestOn('vm')
@Tags(['integration'])
library;

import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

/// SSHKnownHosts against the OpenSSH server started by
/// tool/start_test_sshd.sh, which has Ed25519, ECDSA and RSA host keys.
void main() {
  group('SSHKnownHosts', () {
    test('hostKeyAlgorithms gets the key on record, not another one', () async {
      final rsa = await _hostKey([SSHHostkeyType.rsaSha512]);
      final knownHosts = SSHKnownHosts.parse(
        SSHKnownHosts.line(localSshdHost, rsa, port: localSshdPort),
      );

      // By default the server presents its Ed25519 key, which is not on
      // record while its RSA key is: as ssh would, verify calls it changed.
      final presented = await _hostKey(const SSHAlgorithms().hostkey);
      expect(SSHHostKey.getType(presented), 'ssh-ed25519');
      expect(
        knownHosts.verify(localSshdHost, presented, port: localSshdPort),
        SSHKnownHostStatus.changed,
      );

      // Asking for the type on record first gets the key on record.
      final ordered = await _hostKey(
        knownHosts.hostKeyAlgorithms(localSshdHost, port: localSshdPort),
      );
      expect(ordered, rsa);
      expect(
        knownHosts.verify(localSshdHost, ordered, port: localSshdPort),
        SSHKnownHostStatus.known,
      );
    });
  });
}

/// The host key the server presents when the client offers [algorithms].
Future<Uint8List> _hostKey(List<SSHHostkeyType> algorithms) async {
  Uint8List? hostKey;
  final client = SSHClient(
    await SSHSocket.connect(localSshdHost, localSshdPort),
    username: localSshdUser,
    onPasswordRequest: () => localSshdPassword,
    algorithms: SSHAlgorithms(hostkey: algorithms),
    onVerifyHostKeyBlob: (_, __, blob) {
      hostKey = blob;
      return true;
    },
  );
  await client.authenticated;
  client.close();
  return hostKey!;
}
