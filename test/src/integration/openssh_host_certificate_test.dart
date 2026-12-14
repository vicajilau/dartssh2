// Also uses test_utils.dart, which imports dart:io.
@TestOn('vm')
@Tags(['integration'])
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/hostkey/hostkey_certificate.dart';
import 'package:dartssh2/src/utils/hostkey_fingerprint.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

/// Host certificates against the OpenSSH server started by
/// tool/start_test_sshd.sh, which presents one for each of its host keys,
/// signed by a host CA it keeps in /etc/ssh/host_ca.pub, for 127.0.0.1 and
/// localhost.
void main() {
  late final String? hostCa;
  setUpAll(() async => hostCa = await _containerFile('host_ca.pub'));

  for (final (algorithm, keyFile) in [
    (SSHHostkeyType.ed25519Cert, 'ssh_host_ed25519_key.pub'),
    (SSHHostkeyType.rsaSha512Cert, 'ssh_host_rsa_key.pub'),
    (SSHHostkeyType.rsaSha256Cert, 'ssh_host_rsa_key.pub'),
    (SSHHostkeyType.ecdsa256Cert, 'ssh_host_ecdsa_key.pub'),
  ]) {
    test('${algorithm.name} is presented, checked and trusted', () async {
      if (hostCa == null) return _skipOutsideCi();
      final knownHosts = SSHKnownHosts.parse(
        '@cert-authority $localSshdHost,localhost $hostCa',
      );
      String? type;
      Uint8List? fingerprint;
      Uint8List? blob;
      SSHKnownHostStatus? status;
      final client = SSHClient(
        await SSHSocket.connect(localSshdHost, localSshdPort),
        username: localSshdUser,
        onPasswordRequest: () => localSshdPassword,
        algorithms: SSHAlgorithms(hostkey: [algorithm]),
        onVerifyHostKeyBlob: (t, f, b) {
          type = t;
          fingerprint = f;
          blob = b;
          status = knownHosts.verify(localSshdHost, b, port: localSshdPort);
          return status == SSHKnownHostStatus.known;
        },
      );
      await client.authenticated;

      expect(type, algorithm.name);
      final certificate = OpenSSHCertificate.parse(blob!);
      expect(status, SSHKnownHostStatus.known);
      // The certificate is for the server's own host key, and, as in
      // OpenSSH, the fingerprint is that key's.
      final hostKey = (await _containerFile(keyFile))!.split(' ')[1];
      expect(base64.encode(certificate.publicKey), hostKey);
      expect(fingerprint, hostkeyFingerprint(certificate.publicKey));

      // A rekey gets the same certificate, so the connection carries on.
      await client.rekey();
      expect(
        String.fromCharCodes(await client.run('echo after')).trim(),
        'after',
      );
      client.close();
    });
  }

  test('hostKeyAlgorithms asks for a certificate for a host with a CA',
      () async {
    if (hostCa == null) return _skipOutsideCi();
    final withCa =
        SSHKnownHosts.parse('@cert-authority $localSshdHost $hostCa');
    final withoutCa = SSHKnownHosts.parse('');
    for (final (knownHosts, presented) in [
      (withCa, SSHHostkeyType.ed25519Cert.name),
      (withoutCa, SSHHostkeyType.ed25519.name),
    ]) {
      String? type;
      final client = SSHClient(
        await SSHSocket.connect(localSshdHost, localSshdPort),
        username: localSshdUser,
        onPasswordRequest: () => localSshdPassword,
        algorithms: SSHAlgorithms(
          hostkey: knownHosts.hostKeyAlgorithms(
            localSshdHost,
            port: localSshdPort,
          ),
        ),
        onVerifyHostKeyBlob: (t, _, __) {
          type = t;
          return true;
        },
      );
      await client.authenticated;
      client.close();
      expect(type, presented);
    }
  });

  test('a certificate from an untrusted CA falls back to its key', () async {
    if (hostCa == null) return _skipOutsideCi();
    SSHKnownHostStatus? untrusted;
    SSHKnownHostStatus? withKey;
    final client = SSHClient(
      await SSHSocket.connect(localSshdHost, localSshdPort),
      username: localSshdUser,
      onPasswordRequest: () => localSshdPassword,
      algorithms: const SSHAlgorithms(hostkey: [SSHHostkeyType.ed25519Cert]),
      onVerifyHostKeyBlob: (_, __, blob) {
        untrusted = SSHKnownHosts.parse('').verify(
          localSshdHost,
          blob,
          port: localSshdPort,
        );
        withKey = SSHKnownHosts.parse(
          SSHKnownHosts.line(localSshdHost, blob, port: localSshdPort),
        ).verify(localSshdHost, blob, port: localSshdPort);
        return true;
      },
    );
    await client.authenticated;
    client.close();
    expect(untrusted, SSHKnownHostStatus.unknown);
    // line() records the certified key, which is then known as a plain key.
    expect(withKey, SSHKnownHostStatus.known);
  });
}

/// Returns without testing, outside CI, where Docker may not be there to ask.
void _skipOutsideCi() {
  if (Platform.environment['CI'] == 'true') {
    fail('Could not read the test sshd container');
  }
}

/// The trimmed contents of /etc/ssh/[file] in the container
/// tool/start_test_sshd.sh starts, or null when Docker can't be asked.
Future<String?> _containerFile(String file) async {
  final name =
      Platform.environment['SSHD_CONTAINER_NAME'] ?? 'dartssh2-test-sshd';
  try {
    final result =
        await Process.run('docker', ['exec', name, 'cat', '/etc/ssh/$file']);
    if (result.exitCode != 0) return null;
    return (result.stdout as String).trim();
  } on ProcessException {
    return null;
  }
}
