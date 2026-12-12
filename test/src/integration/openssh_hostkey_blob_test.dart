// Also uses test_utils.dart, which imports dart:io.
@TestOn('vm')
@Tags(['integration'])
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/utils/hostkey_fingerprint.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

/// onVerifyHostKeyBlob against the OpenSSH server started by
/// tool/start_test_sshd.sh.
void main() {
  group('onVerifyHostKeyBlob', () {
    test('is given the host key the server presented', () async {
      String? type;
      Uint8List? fingerprint;
      Uint8List? blob;
      final client = SSHClient(
        await SSHSocket.connect(localSshdHost, localSshdPort),
        username: localSshdUser,
        onPasswordRequest: () => localSshdPassword,
        algorithms: const SSHAlgorithms(hostkey: [SSHHostkeyType.ed25519]),
        onVerifyHostKeyBlob: (t, f, b) {
          type = t;
          fingerprint = f;
          blob = b;
          return true;
        },
      );
      await client.authenticated;
      client.close();

      expect(type, 'ssh-ed25519');
      expect(SSHHostKey.getType(blob!), 'ssh-ed25519');
      expect(fingerprint, hostkeyFingerprint(blob!));
      // The same key the server holds, as `ssh-keyscan` reports it.
      await _expectServerHostKey('ssh_host_ed25519_key.pub', blob!);
    });

    test('for an RSA host key, type is the negotiated algorithm', () async {
      String? type;
      Uint8List? blob;
      final client = SSHClient(
        await SSHSocket.connect(localSshdHost, localSshdPort),
        username: localSshdUser,
        onPasswordRequest: () => localSshdPassword,
        algorithms: const SSHAlgorithms(hostkey: [SSHHostkeyType.rsaSha512]),
        onVerifyHostKeyBlob: (t, _, b) {
          type = t;
          blob = b;
          return true;
        },
      );
      await client.authenticated;
      client.close();

      // known_hosts records the key type, ssh-rsa, which is in the blob.
      expect(type, 'rsa-sha2-512');
      expect(SSHHostKey.getType(blob!), 'ssh-rsa');
      await _expectServerHostKey('ssh_host_rsa_key.pub', blob!);
    });

    // OpenSSH's own signatures, checked with the algorithm negotiated, on
    // the first exchange and again on a rekey.
    for (final (algorithm, keyFile) in [
      (SSHHostkeyType.ed25519, 'ssh_host_ed25519_key.pub'),
      (SSHHostkeyType.rsaSha512, 'ssh_host_rsa_key.pub'),
      (SSHHostkeyType.rsaSha256, 'ssh_host_rsa_key.pub'),
      (SSHHostkeyType.ecdsa256, 'ssh_host_ecdsa_key.pub'),
    ]) {
      test('takes the server\'s ${algorithm.name} signature', () async {
        String? type;
        Uint8List? blob;
        final client = SSHClient(
          await SSHSocket.connect(localSshdHost, localSshdPort),
          username: localSshdUser,
          onPasswordRequest: () => localSshdPassword,
          algorithms: SSHAlgorithms(hostkey: [algorithm]),
          onVerifyHostKeyBlob: (t, _, b) {
            type = t;
            blob = b;
            return true;
          },
        );
        await client.authenticated;
        await client.rekey();
        expect(
          String.fromCharCodes(await client.run('echo after')).trim(),
          'after',
        );
        client.close();

        expect(type, algorithm.name);
        await _expectServerHostKey(keyFile, blob!);
      });
    }

    test('returning false aborts the connection', () async {
      final client = SSHClient(
        await SSHSocket.connect(localSshdHost, localSshdPort),
        username: localSshdUser,
        onPasswordRequest: () => localSshdPassword,
        onVerifyHostKeyBlob: (_, __, ___) => false,
      );
      await expectLater(
        client.authenticated,
        throwsA(
          isA<SSHAuthAbortError>()
              .having((e) => e.reason, 'reason', isA<SSHHostkeyError>()),
        ),
      );
      client.close();
    });
  });
}

/// Expects [blob] to be the server's host key [file]. Skipped when Docker
/// can't be asked, as in a local run without it, but not in CI, where a
/// failure to read the key must not let the check pass unnoticed.
Future<void> _expectServerHostKey(String file, Uint8List blob) async {
  final served = await _serverHostKey(file);
  if (served == null) {
    if (Platform.environment['CI'] == 'true') {
      fail('Could not read /etc/ssh/$file from the test sshd container');
    }
    return;
  }
  expect(base64.encode(blob), served);
}

/// The base64 blob of the server's host key [file], read from the container
/// tool/start_test_sshd.sh starts, or null when Docker can't be asked.
Future<String?> _serverHostKey(String file) async {
  final name =
      Platform.environment['SSHD_CONTAINER_NAME'] ?? 'dartssh2-test-sshd';
  try {
    final result =
        await Process.run('docker', ['exec', name, 'cat', '/etc/ssh/$file']);
    if (result.exitCode != 0) return null;
    return (result.stdout as String).trim().split(' ')[1];
  } on ProcessException {
    return null;
  }
}
