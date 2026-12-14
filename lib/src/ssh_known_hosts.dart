import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_hostkey_type.dart';
import 'package:dartssh2/src/hostkey/hostkey_certificate.dart';
import 'package:dartssh2/src/ssh_algorithm.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_hostkey.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:pointycastle/export.dart';

/// What a `known_hosts` file says about a host key. See [SSHKnownHosts.verify].
///
/// "Lines for the host" are those for `[host]:port` when the port is not 22.
/// Lines for the bare host only add to them there: their `@revoked` keys are
/// revoked, and their keys known when the `[host]:port` lines have nothing,
/// but their other keys don't make a key [changed].
enum SSHKnownHostStatus {
  /// A line for the host has this key, or, for a host certificate, a
  /// `@cert-authority` line has the authority that signed it for the host.
  known,

  /// Lines for the host have other keys, but none has this one: the key has
  /// changed since it was recorded, or the server presented a key of another
  /// type, which is what OpenSSH reports as "REMOTE HOST IDENTIFICATION HAS
  /// CHANGED". See [SSHKnownHosts.hostKeyAlgorithms] to avoid the second.
  changed,

  /// A `@revoked` line for the host has this key. It must not be accepted.
  revoked,

  /// No line for the host has this key or another one.
  unknown,
}

/// A line of a `known_hosts` file. See [SSHKnownHosts].
class SSHKnownHostsEntry {
  SSHKnownHostsEntry._({
    required this.marker,
    required this.hostPatterns,
    required this.keyType,
    required this.hostKey,
    required this.comment,
  });

  /// `@cert-authority`, `@revoked`, or null for a plain line.
  final String? marker;

  /// The host patterns, as written: comma-separated in the file, here split.
  /// A field that starts with `|` is a hashed host, `|1|salt|hash`, and only
  /// matches when it stands alone, as in `ssh`.
  final List<String> hostPatterns;

  /// The key type, for example `ssh-ed25519` or `ssh-rsa`.
  final String keyType;

  /// The host key blob, as `SSHHostKey.encode` and the host key callbacks
  /// give it.
  final Uint8List hostKey;

  /// The comment at the end of the line, if any.
  final String? comment;

  /// Whether this line names [host] on [port]: the lines `ssh-keygen -F`
  /// finds, except that [host] is lowercased first, as `ssh` does, for
  /// hashed names too.
  ///
  /// This is the name match alone: unlike [SSHKnownHosts.verify], a line
  /// without a port does not match a port other than 22 here.
  bool matches(String host, {int port = 22}) =>
      _matches(SSHKnownHosts.hostName(host, port: port));

  bool _matches(String name) {
    if (hostPatterns.first.startsWith('|')) {
      return hostPatterns.length == 1 &&
          _hashedMatches(hostPatterns.first, name);
    }
    var matched = false;
    for (final pattern in hostPatterns) {
      final negated = pattern.startsWith('!');
      final glob = _lowercase(negated ? pattern.substring(1) : pattern);
      if (_globMatches(glob, name)) {
        // A matching negated pattern rules the line out whatever else matches.
        if (negated) return false;
        matched = true;
      }
    }
    return matched;
  }
}

/// A parsed OpenSSH `known_hosts` file, to check a server's host key against
/// and to record new ones, in the format `ssh` reads and writes.
///
/// ```dart
/// final knownHosts = SSHKnownHosts.parse(await file.readAsString());
/// switch (knownHosts.verify('example.com', hostKey)) { ... }
/// ```
///
/// It reads and writes text only, so it works on every platform; reading and
/// writing the file is left to the caller. Host names are matched as `ssh`
/// matches them: with A to Z lowercased, with `*` and `?` wildcards, `!`
/// negation, hashed names (`|1|...`), and `[host]:port` for ports other than
/// 22, falling back to the bare host as `ssh` does (see [verify]).
/// `@cert-authority` lines name the certificate authorities whose host
/// certificates [verify] accepts. Comments, blank lines, and lines that cannot
/// be parsed are skipped, as `ssh` skips them.
class SSHKnownHosts {
  SSHKnownHosts._(this.entries);

  /// Parses the contents of a `known_hosts` file.
  factory SSHKnownHosts.parse(String text) {
    final entries = <SSHKnownHostsEntry>[];
    // Lines end at \n, as ssh reads them; trimming drops the \r of \r\n.
    for (final line in text.split('\n')) {
      final entry = _parseLine(line);
      if (entry != null) entries.add(entry);
    }
    return SSHKnownHosts._(List.unmodifiable(entries));
  }

  /// The usable lines of the file, in order.
  final List<SSHKnownHostsEntry> entries;

  /// The name a `known_hosts` line records [host] and [port] under: the host,
  /// with A to Z lowercased as `ssh` does, or `[host]:port` for a port other
  /// than 22.
  static String hostName(String host, {int port = 22}) {
    final name = _lowercase(host);
    return port == 22 ? name : '[$name]:$port';
  }

  /// What this file says about [hostKey] for [host] on [port], as `ssh`
  /// decides it.
  ///
  /// [hostKey] is the key blob, as `onVerifyHostKeyBlob` gives it. A
  /// `@revoked` line with this key wins over everything else; then a line
  /// with this key makes it [SSHKnownHostStatus.known]; then a line with any
  /// other key, of whatever type, makes it [SSHKnownHostStatus.changed].
  ///
  /// For a port other than 22, lines for `[host]:port` come first. Lines for
  /// the bare host apply to every port, as in `ssh`: their `@revoked` keys are
  /// always revoked, and their keys are known when no `[host]:port` line says
  /// anything about the host.
  ///
  /// A host certificate is [SSHKnownHostStatus.known] if a `@cert-authority`
  /// line for the host has the authority that signed it, and it is valid for
  /// the host as `ssh` checks it: a host certificate, valid now, with no
  /// critical options, signed with an algorithm `ssh` accepts from an
  /// authority, and with [host] among its principals, which may have `*` and
  /// `?` wildcards. It is [SSHKnownHostStatus.revoked] if a `@revoked` line
  /// has its key or its authority. Otherwise, as in `ssh`, the key it
  /// certifies is looked up as a plain key.
  SSHKnownHostStatus verify(String host, Uint8List hostKey, {int port = 22}) {
    final certificate = _certificateIn(hostKey);
    if (certificate == null) return _verifyKey(host, hostKey, port);

    final names = [
      hostName(host, port: port),
      if (port != 22) hostName(host),
    ];
    for (final name in names) {
      if (_isRevoked(name, certificate.publicKey) ||
          _isRevoked(name, certificate.signatureKey)) {
        return SSHKnownHostStatus.revoked;
      }
    }
    if (names.any((name) => _trustsAuthority(name, certificate)) &&
        _isValidHostCertificate(certificate, host)) {
      return SSHKnownHostStatus.known;
    }
    return _verifyKey(host, certificate.publicKey, port);
  }

  /// The certificate [hostKey] is, or null if it is a plain key or a
  /// certificate this library can't read, which no line can have.
  static OpenSSHCertificate? _certificateIn(Uint8List hostKey) {
    try {
      if (!OpenSSHCertificate.isCertificate(SSHHostKey.getType(hostKey))) {
        return null;
      }
      return OpenSSHCertificate.parse(hostKey);
    } on FormatException {
      return null;
    } on ArgumentError {
      // Too short to hold a type.
      return null;
    } on SSHError {
      // Ends inside its type.
      return null;
    }
  }

  SSHKnownHostStatus _verifyKey(String host, Uint8List hostKey, int port) {
    final status = _verify(hostName(host, port: port), hostKey);
    if (port == 22) return status;
    final anyPort = _verify(hostName(host), hostKey);
    if (anyPort == SSHKnownHostStatus.revoked) return anyPort;
    if (status == SSHKnownHostStatus.unknown &&
        anyPort == SSHKnownHostStatus.known) {
      return anyPort;
    }
    return status;
  }

  bool _isRevoked(String name, Uint8List key) => entries.any(
        (entry) =>
            entry.marker == '@revoked' &&
            entry._matches(name) &&
            _equal(entry.hostKey, key),
      );

  bool _trustsAuthority(String name, OpenSSHCertificate certificate) =>
      entries.any(
        (entry) =>
            entry.marker == '@cert-authority' &&
            entry._matches(name) &&
            _equal(entry.hostKey, certificate.signatureKey),
      );

  SSHKnownHostStatus _verify(String name, Uint8List hostKey) {
    var known = false;
    var changed = false;
    for (final entry in entries) {
      if (entry.marker == '@cert-authority' || !entry._matches(name)) {
        continue;
      }
      final sameKey = _equal(entry.hostKey, hostKey);
      if (entry.marker == '@revoked') {
        if (sameKey) return SSHKnownHostStatus.revoked;
        continue;
      }
      if (sameKey) {
        known = true;
      } else {
        changed = true;
      }
    }
    if (known) return SSHKnownHostStatus.known;
    if (changed) return SSHKnownHostStatus.changed;
    return SSHKnownHostStatus.unknown;
  }

  /// [algorithms], by default those of [SSHAlgorithms], reordered so the ones
  /// whose key type is on record for [host] on [port] come first, as `ssh`
  /// orders them, for [SSHAlgorithms.hostkey].
  ///
  /// The server then presents a key [verify] can find, rather than one of
  /// another type it also has, which [verify] would report as
  /// [SSHKnownHostStatus.changed]. A host with nothing on record keeps the
  /// given order.
  ///
  /// When a `@cert-authority` line names the host, the host certificate
  /// algorithms for [algorithms] come first, as `ssh` puts them, so a server
  /// with a host certificate presents it. They are not among the defaults of
  /// [SSHAlgorithms], so this is how a client asks for one.
  List<SSHHostkeyType> hostKeyAlgorithms(
    String host, {
    int port = 22,
    List<SSHHostkeyType>? algorithms,
  }) {
    algorithms ??= const SSHAlgorithms().hostkey;
    final names = [
      hostName(host, port: port),
      if (port != 22) hostName(host),
    ];
    final hasAuthority = entries.any(
      (entry) => entry.marker == '@cert-authority' && names.any(entry._matches),
    );
    final certificates = hasAuthority
        ? {
            for (final algorithm in algorithms)
              if (certificateHostKeyAlgorithms.containsKey(algorithm))
                algorithm
              else if (_certificateFor[algorithm] case final certificate?)
                certificate,
          }
        : const <SSHHostkeyType>{};
    var recorded = _recordedKeyTypes(hostName(host, port: port));
    // As in verify, the bare host only counts when the port says nothing.
    if (recorded.isEmpty && port != 22) {
      recorded = _recordedKeyTypes(hostName(host));
    }
    bool isRecorded(SSHHostkeyType algorithm) =>
        recorded.contains(_keyTypeOf(algorithm));
    final rest = algorithms.where((a) => !certificates.contains(a));
    return [
      ...certificates,
      ...rest.where(isRecorded),
      ...rest.where((algorithm) => !isRecorded(algorithm)),
    ];
  }

  Set<String> _recordedKeyTypes(String name) => {
        for (final entry in entries)
          if (entry.marker == null && entry._matches(name)) entry.keyType,
      };

  /// [text], a `known_hosts` file, without the lines for [host] on [port], as
  /// `ssh-keygen -R` removes them: to record a new key for a host whose key
  /// has changed, remove the old lines and then append [line].
  ///
  /// A line goes whole, even if it also names other hosts, and so does a
  /// wildcard line that matches the host. `@revoked` and `@cert-authority`
  /// lines, comments, and everything else are kept as they are, including
  /// lines that cannot be read, where `ssh-keygen -R` refuses the whole file.
  /// As with `ssh-keygen -R`, lines for the bare host stay when [port] is not
  /// 22.
  static String removeHost(String text, String host, {int port = 22}) {
    final name = hostName(host, port: port);
    return text.split('\n').where((line) {
      final entry = _parseLine(line);
      return entry == null || entry.marker != null || !entry._matches(name);
    }).join('\n');
  }

  /// A `known_hosts` line recording [hostKey] for [host] on [port], to append
  /// to the file once the user has accepted the key.
  ///
  /// For a certificate, the line records the key it certifies, as `ssh` does
  /// when it asks about a certificate no `@cert-authority` line vouches for.
  ///
  /// With [hash], the host name is hashed as `ssh` does with `HashKnownHosts`,
  /// so the file doesn't reveal which hosts it lists.
  ///
  /// Throws [ArgumentError] if [host] is empty or has characters that would
  /// make the line say something else, such as `,` or `*` (which would record
  /// the key for other hosts), spaces or line breaks, or if [comment] has a
  /// line break.
  static String line(
    String host,
    Uint8List hostKey, {
    int port = 22,
    bool hash = false,
    String? comment,
  }) {
    if (host.isEmpty || host.contains(_invalidHostCharacters)) {
      throw ArgumentError.value(host, 'host', 'Not a host name');
    }
    if (comment != null && comment.contains(RegExp(r'[\r\n]'))) {
      throw ArgumentError.value(comment, 'comment', 'Has a line break');
    }
    hostKey = _certificateIn(hostKey)?.publicKey ?? hostKey;
    final name = hostName(host, port: port);
    final field = hash ? _hash(name, randomBytes(20)) : name;
    final type = SSHHostKey.getType(hostKey);
    final key = base64.encode(hostKey);
    return comment == null || comment.isEmpty
        ? '$field $type $key'
        : '$field $type $key $comment';
  }

  static SSHKnownHostsEntry? _parseLine(String line) {
    final trimmed = line.trim();
    if (trimmed.isEmpty || trimmed.startsWith('#')) return null;
    final fields = trimmed.split(RegExp(r'\s+'));
    var i = 0;
    String? marker;
    if (fields[0].startsWith('@')) {
      marker = fields[i++];
      if (marker != '@cert-authority' && marker != '@revoked') return null;
    }
    if (fields.length < i + 3) return null;
    final hosts = fields[i].split(',');
    final keyType = fields[i + 1];
    final Uint8List hostKey;
    try {
      hostKey = base64.decode(fields[i + 2]);
      if (SSHHostKey.getType(hostKey) != keyType) return null;
    } on FormatException {
      // Not base64, or a type that is not UTF-8.
      return null;
    } on ArgumentError {
      // A blob too short to hold a type.
      return null;
    } on SSHError {
      // A blob that ends inside its type.
      return null;
    }
    final comment =
        fields.length > i + 3 ? fields.sublist(i + 3).join(' ') : null;
    return SSHKnownHostsEntry._(
      marker: marker,
      hostPatterns: List.unmodifiable(hosts),
      keyType: keyType,
      hostKey: hostKey,
      comment: comment,
    );
  }
}

/// Characters `ssh` will not record a host name with, and those that separate
/// fields or patterns in a line.
final _invalidHostCharacters = RegExp(r'''[\s\x00-\x1f\x7f,!@?*#\[\]|'"\\]''');

/// The key type a `known_hosts` line records for keys of [algorithm], or
/// for the keys its certificates certify.
String _keyTypeOf(SSHHostkeyType algorithm) => switch (algorithm) {
      SSHHostkeyType.rsaSha256 ||
      SSHHostkeyType.rsaSha512 ||
      SSHHostkeyType.rsaSha256Cert ||
      SSHHostkeyType.rsaSha512Cert =>
        'ssh-rsa',
      SSHHostkeyType.ed25519Cert => 'ssh-ed25519',
      SSHHostkeyType.ecdsa256Cert => 'ecdsa-sha2-nistp256',
      SSHHostkeyType.ecdsa384Cert => 'ecdsa-sha2-nistp384',
      SSHHostkeyType.ecdsa521Cert => 'ecdsa-sha2-nistp521',
      _ => algorithm.name,
    };

/// The host certificate algorithm for each plain one.
const _certificateFor = {
  SSHHostkeyType.ed25519: SSHHostkeyType.ed25519Cert,
  SSHHostkeyType.rsaSha512: SSHHostkeyType.rsaSha512Cert,
  SSHHostkeyType.rsaSha256: SSHHostkeyType.rsaSha256Cert,
  SSHHostkeyType.ecdsa256: SSHHostkeyType.ecdsa256Cert,
  SSHHostkeyType.ecdsa384: SSHHostkeyType.ecdsa384Cert,
  SSHHostkeyType.ecdsa521: SSHHostkeyType.ecdsa521Cert,
};

/// The algorithms `ssh` accepts a certificate authority's signature in by
/// default (`CASignatureAlgorithms`), of those this library verifies: not
/// `ssh-rsa`, which signs with SHA-1.
const _certificateSignatureAlgorithms = {
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'rsa-sha2-512',
  'rsa-sha2-256',
};

/// Whether [certificate] is valid for [host], as `ssh` checks a host
/// certificate (`sshkey_cert_check_host`), and its authority signed it.
bool _isValidHostCertificate(OpenSSHCertificate certificate, String host) {
  if (certificate.certificateType != OpenSSHCertificate.host ||
      !certificate.isValidAt(DateTime.now()) ||
      certificate.criticalOptions.isNotEmpty ||
      !_certificateSignatureAlgorithms
          .contains(certificate.signatureAlgorithm) ||
      !certificate.signatureIsValid) {
    return false;
  }
  // The name ssh connects to, lowercased, against each principal as a
  // pattern, without lowercasing it. ssh refuses a certificate with no
  // principals, which here matches no name.
  final name = _lowercase(host);
  return certificate.principals
      .any((principal) => _globMatches(principal, name));
}

/// [text] with A to Z lowercased and nothing else, as `ssh` lowercases host
/// names: [String.toLowerCase] would also map other letters, some of them,
/// like the Kelvin sign, to ASCII ones.
String _lowercase(String text) => String.fromCharCodes([
      for (final unit in text.codeUnits)
        unit >= 0x41 && unit <= 0x5a ? unit + 0x20 : unit,
    ]);

/// `|1|base64(salt)|base64(HMAC-SHA1(salt, name))`, as `ssh` hashes names.
String _hash(String name, Uint8List salt) {
  final hmac = HMac(SHA1Digest(), 64)..init(KeyParameter(salt));
  final digest = hmac.process(Uint8List.fromList(utf8.encode(name)));
  return '|1|${base64.encode(salt)}|${base64.encode(digest)}';
}

bool _hashedMatches(String pattern, String name) {
  final parts = pattern.split('|');
  // '', '1', salt, hash.
  if (parts.length != 4 || parts[1] != '1') return false;
  try {
    final salt = base64.decode(parts[2]);
    // ssh only reads a 20-byte salt, as long as a SHA-1 digest.
    if (salt.length != 20) return false;
    final expected = base64.decode(parts[3]);
    final hmac = HMac(SHA1Digest(), 64)..init(KeyParameter(salt));
    final actual = hmac.process(Uint8List.fromList(utf8.encode(name)));
    return constantTimeEquals(actual, expected);
  } on FormatException {
    return false;
  }
}

/// [name] against [pattern], where `*` matches any run of characters and `?`
/// any single one. Both have A to Z lowercased.
bool _globMatches(String pattern, String name) {
  var p = 0, n = 0, star = -1, mark = 0;
  while (n < name.length) {
    if (p < pattern.length && (pattern[p] == '?' || pattern[p] == name[n])) {
      p++;
      n++;
    } else if (p < pattern.length && pattern[p] == '*') {
      star = p++;
      mark = n;
    } else if (star != -1) {
      p = star + 1;
      n = ++mark;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] == '*') {
    p++;
  }
  return p == pattern.length;
}

bool _equal(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
