import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:test/test.dart';

/// A host key blob of [type] whose key bytes are all [fill].
Uint8List _key(String type, int fill) => (SSHMessageWriter()
      ..writeUtf8(type)
      ..writeString(Uint8List(32)..fillRange(0, 32, fill)))
    .takeBytes();

String _b64(Uint8List key) => base64.encode(key);

void main() {
  group('matches host names as OpenSSH does', () {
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
            if (file.verify(parts[0], keys[i], port: int.parse(parts[1])) ==
                SSHKnownHostStatus.known)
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

    test('a * matches an empty run too', () {
      // As ssh-keygen -F finds example.com and example.comx, not example.co.
      final file =
          SSHKnownHosts.parse('example.com* ssh-ed25519 ${_b64(ed25519)}');
      expect(file.verify('example.com', ed25519), SSHKnownHostStatus.known);
      expect(file.verify('example.comx', ed25519), SSHKnownHostStatus.known);
      expect(file.verify('example.co', ed25519), SSHKnownHostStatus.unknown);
    });

    test('a key of another type is unknown, not changed', () {
      final file =
          SSHKnownHosts.parse('example.com ssh-ed25519 ${_b64(ed25519)}');
      expect(file.verify('example.com', rsa), SSHKnownHostStatus.unknown);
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
|1|c2FsdA==|aGFzaA==,example.com ssh-ed25519 ${_b64(key)}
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
          file.verify('example.com', key, port: port == 22 ? 2022 : 22),
          SSHKnownHostStatus.unknown,
        );
      }
    });

    test('two hashed lines for the same host use different salts', () {
      expect(
        SSHKnownHosts.line('example.com', key, hash: true),
        isNot(SSHKnownHosts.line('example.com', key, hash: true)),
      );
    });
  });

  test('hostName spells the host and port as known_hosts does', () {
    expect(SSHKnownHosts.hostName('Example.com'), 'example.com');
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
