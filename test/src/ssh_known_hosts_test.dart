import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:pointycastle/export.dart';
import 'package:test/test.dart';

/// A host key blob of [type] whose key bytes are all [fill].
Uint8List _key(String type, int fill) => (SSHMessageWriter()
      ..writeUtf8(type)
      ..writeString(Uint8List(32)..fillRange(0, 32, fill)))
    .takeBytes();

String _b64(Uint8List key) => base64.encode(key);

void main() {
  group('matches host names as ssh-keygen -F does', () {
    final file = SSHKnownHosts.parse(_openSshFile);
    final keys = [
      for (final line in const LineSplitter().convert(_openSshFile))
        base64.decode(line.split(' ').last),
    ];

    test('parses every line', () {
      expect(file.entries, hasLength(keys.length));
    });

    _openSshMatches.forEach((query, expected) {
      test(query, () {
        final parts = query.split(' ');
        final found = [
          for (var i = 0; i < keys.length; i++)
            if (file.entries[i].matches(
              parts[0],
              port: int.parse(parts[1]),
            ))
              i,
        ];
        expect(found, expected);
      });
    });
  });

  group('verify', () {
    final ed25519 = _key('ssh-ed25519', 1);
    final otherEd25519 = _key('ssh-ed25519', 2);
    final rsa = _key('ssh-rsa', 3);

    test('known, changed and unknown', () {
      final file =
          SSHKnownHosts.parse('example.com ssh-ed25519 ${_b64(ed25519)}');
      expect(file.verify('example.com', ed25519), SSHKnownHostStatus.known);
      expect(
        file.verify('example.com', otherEd25519),
        SSHKnownHostStatus.changed,
      );
      expect(file.verify('other.com', ed25519), SSHKnownHostStatus.unknown);
    });

    test('patterns are lowercased only in A to Z', () {
      final file = SSHKnownHosts.parse('''
KEY.COM ssh-ed25519 ${_b64(ed25519)}
\u212AEY2.COM ssh-ed25519 ${_b64(otherEd25519)}
''');
      expect(file.verify('key.com', ed25519), SSHKnownHostStatus.known);
      expect(file.verify('key2.com', otherEd25519), SSHKnownHostStatus.unknown);
      expect(file.verify('\u212Aey.com', ed25519), SSHKnownHostStatus.unknown);
    });

    test('a * matches an empty run too', () {
      // As ssh-keygen -F finds example.com and example.comx, not example.co.
      final file =
          SSHKnownHosts.parse('example.com* ssh-ed25519 ${_b64(ed25519)}');
      expect(file.verify('example.com', ed25519), SSHKnownHostStatus.known);
      expect(file.verify('example.comx', ed25519), SSHKnownHostStatus.known);
      expect(file.verify('example.co', ed25519), SSHKnownHostStatus.unknown);
    });

    test('a key of another type is changed, as ssh reports it', () {
      // A host recorded with an Ed25519 key that presents an RSA one could be
      // an attacker who has no Ed25519 key to show.
      final file =
          SSHKnownHosts.parse('example.com ssh-ed25519 ${_b64(ed25519)}');
      expect(file.verify('example.com', rsa), SSHKnownHostStatus.changed);
    });

    test('a bare host applies to other ports when they say nothing', () {
      final file =
          SSHKnownHosts.parse('example.com ssh-ed25519 ${_b64(ed25519)}');
      expect(
        file.verify('example.com', ed25519, port: 2022),
        SSHKnownHostStatus.known,
      );
      // Only as a fallback for a key it has: another key is new for the port,
      // as ssh asks then, rather than changed.
      expect(
        file.verify('example.com', otherEd25519, port: 2022),
        SSHKnownHostStatus.unknown,
      );
    });

    test('[host]:port lines come before the bare host', () {
      final file = SSHKnownHosts.parse('''
[example.com]:2022 ssh-ed25519 ${_b64(otherEd25519)}
example.com ssh-ed25519 ${_b64(ed25519)}
''');
      expect(
        file.verify('example.com', ed25519, port: 2022),
        SSHKnownHostStatus.changed,
      );
      expect(
        file.verify('example.com', otherEd25519, port: 2022),
        SSHKnownHostStatus.known,
      );
      expect(
        file.verify('example.com', otherEd25519),
        SSHKnownHostStatus.changed,
      );
    });

    test('@revoked for the bare host applies to every port', () {
      final file = SSHKnownHosts.parse('''
[example.com]:2022 ssh-ed25519 ${_b64(ed25519)}
@revoked example.com ssh-ed25519 ${_b64(ed25519)}
''');
      expect(
        file.verify('example.com', ed25519, port: 2022),
        SSHKnownHostStatus.revoked,
      );
    });

    test('@revoked for [host]:port applies to that port only', () {
      final file = SSHKnownHosts.parse('''
example.com ssh-ed25519 ${_b64(ed25519)}
@revoked [example.com]:2022 ssh-ed25519 ${_b64(ed25519)}
''');
      expect(
        file.verify('example.com', ed25519, port: 2022),
        SSHKnownHostStatus.revoked,
      );
      expect(file.verify('example.com', ed25519), SSHKnownHostStatus.known);
    });

    test('a hashed host needs a 20-byte salt, as in ssh', () {
      // ssh-keygen -F finds none of these but the one with a 20-byte salt.
      String hashed(int saltLength) {
        final salt = Uint8List(saltLength)..fillRange(0, saltLength, 7);
        final hmac = HMac(SHA1Digest(), 64)..init(KeyParameter(salt));
        final digest = hmac.process(utf8.encode('example.com'));
        return '|1|${base64.encode(salt)}|${base64.encode(digest)}';
      }

      for (final (length, status) in [
        (20, SSHKnownHostStatus.known),
        (16, SSHKnownHostStatus.unknown),
        (32, SSHKnownHostStatus.unknown),
      ]) {
        final file = SSHKnownHosts.parse(
          '${hashed(length)} ssh-ed25519 ${_b64(ed25519)}',
        );
        expect(
          file.verify('example.com', ed25519),
          status,
          reason: '$length',
        );
      }
    });

    test('a hashed host only matches on its own', () {
      final hashed = SSHKnownHosts.line('example.com', ed25519, hash: true)
          .split(' ')
          .first;
      final file = SSHKnownHosts.parse('''
other.com,$hashed ssh-ed25519 ${_b64(ed25519)}
$hashed,another.com ssh-ed25519 ${_b64(ed25519)}
''');
      // As ssh, which reads a field starting with | as one hashed name, and
      // any other field as patterns, where a hashed name matches nothing.
      expect(file.entries, hasLength(2));
      expect(file.verify('other.com', ed25519), SSHKnownHostStatus.known);
      expect(file.verify('example.com', ed25519), SSHKnownHostStatus.unknown);
      expect(file.verify('another.com', ed25519), SSHKnownHostStatus.unknown);
    });

    test('a matching line with the key wins over one with another key', () {
      final file = SSHKnownHosts.parse('''
example.com ssh-ed25519 ${_b64(otherEd25519)}
example.com ssh-ed25519 ${_b64(ed25519)}
''');
      expect(file.verify('example.com', ed25519), SSHKnownHostStatus.known);
    });

    test('@revoked wins over a line that knows the key', () {
      final file = SSHKnownHosts.parse('''
example.com ssh-ed25519 ${_b64(ed25519)}
@revoked * ssh-ed25519 ${_b64(ed25519)}
''');
      expect(file.verify('example.com', ed25519), SSHKnownHostStatus.revoked);
      expect(
        file.verify('example.com', otherEd25519),
        SSHKnownHostStatus.changed,
      );
    });

    test('@revoked applies only to the hosts it names', () {
      final file = SSHKnownHosts.parse(
        '@revoked other.com ssh-ed25519 ${_b64(ed25519)}',
      );
      expect(file.verify('example.com', ed25519), SSHKnownHostStatus.unknown);
    });

    test('@cert-authority lines are kept but not used', () {
      final file = SSHKnownHosts.parse(
        '@cert-authority *.example.com ssh-ed25519 ${_b64(ed25519)}',
      );
      expect(file.entries.single.marker, '@cert-authority');
      expect(
        file.verify('a.example.com', ed25519),
        SSHKnownHostStatus.unknown,
      );
    });
  });

  group('parse', () {
    final key = _key('ssh-ed25519', 1);

    test('reads the marker, hosts, type, key and comment', () {
      final entry = SSHKnownHosts.parse(
        '@revoked a.com,b.com  ssh-ed25519 ${_b64(key)} a comment',
      ).entries.single;
      expect(entry.marker, '@revoked');
      expect(entry.hostPatterns, ['a.com', 'b.com']);
      expect(entry.keyType, 'ssh-ed25519');
      expect(entry.hostKey, key);
      expect(entry.comment, 'a comment');
    });

    test('ends lines at \\n only, as ssh does', () {
      // ssh-keygen -F finds b.com here but not a.com: a lone \r is not a
      // line break.
      final line = 'ssh-ed25519 ${_b64(key)}';
      final file = SSHKnownHosts.parse('b.com $line\ra.com $line\r\n');
      expect(file.entries.single.hostPatterns, ['b.com']);
    });

    test('skips comments, blank lines and lines it cannot read', () {
      final truncatedType = base64.encode([0, 0, 0, 20, 115, 115, 104]);
      final notUtf8Type = base64.encode([0, 0, 0, 2, 0xff, 0xfe]);
      final file = SSHKnownHosts.parse('''
# a comment

example.com ssh-ed25519 ${_b64(key)}
@unknown example.com ssh-ed25519 ${_b64(key)}
example.com ssh-ed25519
example.com ssh-ed25519 not*base64
example.com ssh-ed25519 AAAA
example.com ssh-ed25519 $truncatedType
example.com ssh-ed25519 $notUtf8Type
example.com ssh-rsa ${_b64(key)}
''');
      expect(file.entries, hasLength(1));
      expect(file.entries.single.hostPatterns, ['example.com']);
    });
  });

  group('line', () {
    final key = _key('ssh-ed25519', 1);

    test('records the host as ssh does', () {
      expect(
        SSHKnownHosts.line('Example.COM', key),
        'example.com ssh-ed25519 ${_b64(key)}',
      );
      expect(
        SSHKnownHosts.line('example.com', key, port: 2022, comment: 'note'),
        '[example.com]:2022 ssh-ed25519 ${_b64(key)} note',
      );
    });

    test('a hashed line hides the host, and is found again', () {
      for (final port in [22, 2022]) {
        final line =
            SSHKnownHosts.line('Example.com', key, port: port, hash: true);
        expect(line, startsWith('|1|'));
        expect(line, isNot(contains('example')));
        final file = SSHKnownHosts.parse(line);
        expect(
          file.verify('example.com', key, port: port),
          SSHKnownHostStatus.known,
        );
        expect(
          file.entries.single.matches(
            'example.com',
            port: port == 22 ? 2022 : 22,
          ),
          isFalse,
        );
      }
    });

    test('refuses a host or comment that would change the line', () {
      for (final host in [
        '',
        'a.com,b.com',
        '*',
        'a.com b.com',
        'a.com\n* ssh-ed25519 AAAA',
        '!a.com',
        '[a.com]:22',
        '|1|x|y',
        '@revoked',
        '#a.com',
      ]) {
        expect(
          () => SSHKnownHosts.line(host, key),
          throwsArgumentError,
          reason: host,
        );
        expect(
          () => SSHKnownHosts.line(host, key, hash: true),
          throwsArgumentError,
          reason: host,
        );
      }
      expect(
        () => SSHKnownHosts.line('a.com', key, comment: 'x\n* ssh-ed25519 A'),
        throwsArgumentError,
      );
      // Addresses are fine.
      expect(SSHKnownHosts.line('::1', key, port: 2022),
          startsWith('[::1]:2022 '));
      expect(
          SSHKnownHosts.line('fe80::1%eth0', key), startsWith('fe80::1%eth0 '));
    });

    test('two hashed lines for the same host use different salts', () {
      expect(
        SSHKnownHosts.line('example.com', key, hash: true),
        isNot(SSHKnownHosts.line('example.com', key, hash: true)),
      );
    });
  });

  group('hostKeyAlgorithms', () {
    final ed25519 = _key('ssh-ed25519', 1);
    final rsa = _key('ssh-rsa', 3);

    test('puts the recorded key types first, in the given order', () {
      final file = SSHKnownHosts.parse('''
example.com ssh-rsa ${_b64(rsa)}
@revoked example.com ssh-ed25519 ${_b64(ed25519)}
''');
      expect(file.hostKeyAlgorithms('example.com'), [
        SSHHostkeyType.rsaSha512,
        SSHHostkeyType.rsaSha256,
        SSHHostkeyType.ed25519,
        SSHHostkeyType.ecdsa521,
        SSHHostkeyType.ecdsa384,
        SSHHostkeyType.ecdsa256,
      ]);
      expect(
        file.hostKeyAlgorithms(
          'example.com',
          algorithms: [SSHHostkeyType.ed25519, SSHHostkeyType.rsaSha1],
        ),
        [SSHHostkeyType.rsaSha1, SSHHostkeyType.ed25519],
      );
    });

    test('counts the bare host for other ports', () {
      final file = SSHKnownHosts.parse('''
example.com ssh-rsa ${_b64(rsa)}
[other.com]:2022 ssh-rsa ${_b64(rsa)}
''');
      expect(
        file.hostKeyAlgorithms('example.com', port: 2022).first,
        SSHHostkeyType.rsaSha512,
      );
      expect(
        file.hostKeyAlgorithms('other.com').first,
        SSHHostkeyType.ed25519,
      );
    });

    test('counts the bare host only when the port says nothing', () {
      // As verify does: an Ed25519 key would be changed for this port.
      final file = SSHKnownHosts.parse('''
[example.com]:2022 ssh-rsa ${_b64(rsa)}
example.com ssh-ed25519 ${_b64(ed25519)}
''');
      expect(
        file.hostKeyAlgorithms('example.com', port: 2022).first,
        SSHHostkeyType.rsaSha512,
      );
      expect(
        file.verify('example.com', ed25519, port: 2022),
        SSHKnownHostStatus.changed,
      );
    });

    test('keeps the order for a host with nothing on record', () {
      final file = SSHKnownHosts.parse('example.com ssh-rsa ${_b64(rsa)}');
      expect(
        file.hostKeyAlgorithms('other.com'),
        const SSHAlgorithms().hostkey,
      );
    });
  });

  group('removeHost removes the lines ssh-keygen -R does', () {
    for (final (name, text, removed) in [
      ('plain', _removeFile, _removeMatches),
      ('hashed', _removeFileHashed, _removeMatchesHashed),
    ]) {
      removed.forEach((query, indices) {
        test('$name: $query', () {
          final parts = query.split(' ');
          final lines = text.split('\n');
          final expected = [
            for (var i = 0; i < lines.length; i++)
              if (!indices.contains(i)) lines[i],
          ].join('\n');
          expect(
            SSHKnownHosts.removeHost(
              text,
              parts[0],
              port: int.parse(parts[1]),
            ),
            expected,
          );
        });
      });
    }
  });

  group('removeHost', () {
    final key = _key('ssh-ed25519', 1);
    final line = 'example.com ssh-ed25519 ${_b64(key)}';

    test('keeps lines it cannot read, which ssh-keygen -R refuses', () {
      expect(
        SSHKnownHosts.removeHost('not a line\n$line\n', 'example.com'),
        'not a line\n',
      );
    });

    test('keeps the line endings', () {
      expect(
        SSHKnownHosts.removeHost('# a\r\n$line\r\n# b\r\n', 'Example.com'),
        '# a\r\n# b\r\n',
      );
      expect(SSHKnownHosts.removeHost('# a\n$line', 'example.com'), '# a');
    });

    test('then a new key can be recorded', () {
      final newKey = _key('ssh-ed25519', 2);
      final kept = SSHKnownHosts.removeHost('$line\n', 'example.com');
      final added = SSHKnownHosts.line('example.com', newKey, hash: true);
      final file = SSHKnownHosts.parse('$kept$added\n');
      expect(file.verify('example.com', newKey), SSHKnownHostStatus.known);
      expect(file.verify('example.com', key), SSHKnownHostStatus.changed);
    });
  });

  test('hostName spells the host and port as known_hosts does', () {
    expect(SSHKnownHosts.hostName('Example.com'), 'example.com');
    // Only A to Z, as ssh -G 'ÉXAMPLE.Com' gives Éxample.com, and the Kelvin
    // sign stays itself rather than becoming k.
    expect(SSHKnownHosts.hostName('ÉXAMPLE.Com'), 'Éxample.com');
    expect(SSHKnownHosts.hostName('\u212Aey.com'), '\u212Aey.com');
    expect(
      SSHKnownHosts.hostName('Example.com', port: 2022),
      '[example.com]:2022',
    );
  });
}

/// A known_hosts file built with OpenSSH 10.5: one Ed25519 key per line, lines
/// 15 to 17 hashed by `ssh-keygen -H`.
const _openSshFile = '''
example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHl+cmzipl7HdoBJGB9awOZhvduSs3fQE2zoiaQCEQbX
EXAMPLE.NET ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMHoWbmlD+GZD1ucl7jD++jsrIVQuOEiyfAdzAWgb7mu
host-a.example.com,host-b.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPIl/thcfnwfEREZqEEX3ADR6+ySx/PHum3SiqNZ873Z
*.wild.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBQsIOKSen9g54OIRsKojAhHwDZYXYjbbgpagYo4SNS4
web?.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOyEPkgybDmBML8n6/0jvjR9IIabC/af2h/vcIabC5uU
w*b.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDwmX379ksvY6KkjwPHY9o4Uw56pSv3doji/J92zPeP8
*.corp.example,!secret.corp.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMiEaCF1psJmU2xV1KPRSWdNgsqnaI3FVb1NgdxKxzD+
!x.neg.example,*.neg.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDPp1Jvfu2wpSSt4VnvOCwS+kcVDbkecC8FLKbJ5qy0F
[example.com]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFMAudktVrLIWuQKM86yDfCMtSpi2PH3nzGrWJ5Xt9/v
[*.ports.example]:2200 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINqUXQ5n3Clwl2rsfmklss171nyvGzuLNDKzB+PuLuKf
[db?.example.io]:5432 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICazzKE/NPGTBmSj+Zt9h0TIMHg/tza/BY+q22rGiXHu
192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEO48P0tXObYjPuiJ2NPoAJ4ABA5uBW91sldhDS7RYAl
192.0.2.* ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMEychTls5HyNYn1knyQUxTl5+s2CAJRuS4BWX5/p6Ju
[192.0.2.20]:2022 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPy2OkE4D6sBcfW2nmmtY2pBc14efPv/ewKLrDMvssB8
* ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAII+dj/JM0y/vtlIY0VVbCVBJZqgSzF/FX+m0RAb18DBG
|1|L2yXG3yigPCjvgr0KBo2v2IoSGo=|yC3ArQkr6BWRdYVZqZgWX0h0rdc= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF37Y0jWu0u6jLKbFxIoc3kxgjGlZABYbSYCLUtjq/E4
|1|LRPyJmpbeVVWFIKb2NN+UGF8jeE=|df476Re2ZbEJsk11GZ1XfNIgkag= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM0CPsPo/tas2XQ1qedhtvPsYgQl4CKHpz5HK5toEPR5
|1|6eOigqNEyhGVFU6jthiqd+dLylk=|WduurO7yFk5yJeYaSOnnhqscYQo= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM+KBcocjXOMc38MW6l+itfR16iPgvBarSZg+4+4Hb0G
a*b*c.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL/i5tEzQRM2Gg9NHmXuZWJd/eke3mZ3+/+9vFHo7hys
?.short.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGNZpOgAtK/8sbsTxlZI1QCmHygzygQ3+us81YnO1yLO
''';

/// For each host and port, the lines `ssh-keygen -F` found in [_openSshFile],
/// asked with the name as `ssh` spells it.
const _openSshMatches = {
  'example.com 22': [0, 14],
  'EXAMPLE.COM 22': [0, 14],
  'example.com 2222': [8, 14],
  'example.com 2200': [14],
  'example.net 22': [1, 14],
  'host-b.example.com 22': [2, 14],
  'host-c.example.com 22': [14],
  'a.wild.example.com 22': [3, 14],
  'wild.example.com 22': [14],
  'a.b.wild.example.com 22': [3, 14],
  'web1.example.org 22': [4, 14],
  'web12.example.org 22': [14],
  'web.example.org 22': [5, 14],
  'wb.example.org 22': [5, 14],
  'wxyzb.example.org 22': [5, 14],
  'ok.corp.example 22': [6, 14],
  'secret.corp.example 22': [14],
  'x.neg.example 22': [14],
  'y.neg.example 22': [7, 14],
  'a.ports.example 2200': [9, 14],
  'a.ports.example 22': [14],
  'db1.example.io 5432': [10, 14],
  'db12.example.io 5432': [14],
  'db1.example.io 22': [14],
  '192.0.2.10 22': [11, 12, 14],
  '192.0.2.99 22': [12, 14],
  '192.0.2.20 2022': [13, 14],
  '192.0.2.20 22': [12, 14],
  'hashme.example.com 22': [14, 15],
  'HASHME.EXAMPLE.COM 22': [14, 15],
  'hashme.example.com 2222': [14],
  'hashport.example.com 2022': [14, 16],
  'hashport.example.com 22': [14],
  'mixedcase.example.com 22': [14, 17],
  'abc.example.com 22': [14, 18],
  'axbyc.example.com 22': [14, 18],
  'ab.example.com 22': [14],
  'q.short.example 22': [14, 19],
  'qq.short.example 22': [14],
  'unrelated.example 22': [14],
};

/// A known_hosts file built with OpenSSH 10.5, one Ed25519 key per line, and
/// the same file after `ssh-keygen -H`, which writes a line per host.
const _removeFile = '''
# a comment
example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHl+cmzipl7HdoBJGB9awOZhvduSs3fQE2zoiaQCEQbX plain
example.com,other.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMHoWbmlD+GZD1ucl7jD++jsrIVQuOEiyfAdzAWgb7mu two hosts
*.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPIl/thcfnwfEREZqEEX3ADR6+ySx/PHum3SiqNZ873Z wildcard
example.*,!example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBQsIOKSen9g54OIRsKojAhHwDZYXYjbbgpagYo4SNS4 negated
[example.com]:2022 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOyEPkgybDmBML8n6/0jvjR9IIabC/af2h/vcIabC5uU port
@revoked example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDwmX379ksvY6KkjwPHY9o4Uw56pSv3doji/J92zPeP8 revoked
@cert-authority example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMiEaCF1psJmU2xV1KPRSWdNgsqnaI3FVb1NgdxKxzD+ ca
other.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDPp1Jvfu2wpSSt4VnvOCwS+kcVDbkecC8FLKbJ5qy0F other

EXAMPLE.COM ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFMAudktVrLIWuQKM86yDfCMtSpi2PH3nzGrWJ5Xt9/v upper
''';

/// For each host and port, the lines `ssh-keygen -R` removed from
/// [_removeFile], asked with the name as `ssh` spells it.
const _removeMatches = {
  'example.com 22': [1, 2, 4, 10],
  'example.com 2022': [5],
  'x.example.com 22': [3],
  'other.com 22': [2, 8],
  'example.org 22': [],
  'nothing.com 22': [],
};

const _removeFileHashed = '''
# a comment
|1|q+mG59evCUUf48hqwt50Ui1OfRg=|/hixGIeNnDFfFbSv89EcpwP9iKw= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHl+cmzipl7HdoBJGB9awOZhvduSs3fQE2zoiaQCEQbX plain
|1|lWhEGSdkCwpOTHFuMSP8KqZF7g0=|gUdwvhb9Lfvskl2TcfLfeVMTgcg= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMHoWbmlD+GZD1ucl7jD++jsrIVQuOEiyfAdzAWgb7mu two hosts
|1|N9jHEf3oDIENOTBV0tx/ZxNLdY4=|/0T30owvj/gHFujI/KP+sFc8E0o= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMHoWbmlD+GZD1ucl7jD++jsrIVQuOEiyfAdzAWgb7mu two hosts
*.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPIl/thcfnwfEREZqEEX3ADR6+ySx/PHum3SiqNZ873Z wildcard
example.*,!example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBQsIOKSen9g54OIRsKojAhHwDZYXYjbbgpagYo4SNS4 negated
|1|W4wddoF6dpdljPngxGPrAyDaP8M=|icrnWWFT3vuUfyx4IcMrxnnqEic= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOyEPkgybDmBML8n6/0jvjR9IIabC/af2h/vcIabC5uU port
@revoked example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDwmX379ksvY6KkjwPHY9o4Uw56pSv3doji/J92zPeP8 revoked
@cert-authority example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMiEaCF1psJmU2xV1KPRSWdNgsqnaI3FVb1NgdxKxzD+ ca
|1|ezKfQDzaUOc6+PSEa69w8uzXlg8=|pzZgKeACEvGe11j6bbhnmZCjIuk= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDPp1Jvfu2wpSSt4VnvOCwS+kcVDbkecC8FLKbJ5qy0F other

|1|MvznjchCpS+NDdDH5cuKdwmgb4Y=|2NQWt2gepslD4WSmmwvvbuX9Jkg= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFMAudktVrLIWuQKM86yDfCMtSpi2PH3nzGrWJ5Xt9/v upper
''';

/// The same for [_removeFileHashed].
const _removeMatchesHashed = {
  'example.com 22': [1, 2, 5, 11],
  'example.com 2022': [6],
  'x.example.com 22': [4],
  'other.com 22': [3, 9],
  'example.org 22': [],
  'nothing.com 22': [],
};
