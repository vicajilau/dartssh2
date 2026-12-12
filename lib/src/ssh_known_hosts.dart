import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_hostkey_type.dart';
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
  /// A line for the host has this key.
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
/// matches them: with A to Z lowercased, with `*` and `?` wildcards, `!` negation, hashed
/// names (`|1|...`), and `[host]:port` for ports other than 22, falling back
/// to the bare host as `ssh` does (see [verify]). Lines marked
/// `@cert-authority` are kept in [entries] but not used by [verify], since
/// host certificates are not supported. Comments, blank lines, and lines that
/// cannot be parsed are skipped, as `ssh` skips them.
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
  SSHKnownHostStatus verify(String host, Uint8List hostKey, {int port = 22}) {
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
  List<SSHHostkeyType> hostKeyAlgorithms(
    String host, {
    int port = 22,
    List<SSHHostkeyType>? algorithms,
  }) {
    algorithms ??= const SSHAlgorithms().hostkey;
    var recorded = _recordedKeyTypes(hostName(host, port: port));
    // As in verify, the bare host only counts when the port says nothing.
    if (recorded.isEmpty && port != 22) {
      recorded = _recordedKeyTypes(hostName(host));
    }
    bool isRecorded(SSHHostkeyType algorithm) =>
        recorded.contains(_keyTypeOf(algorithm));
    return [
      ...algorithms.where(isRecorded),
      ...algorithms.where((algorithm) => !isRecorded(algorithm)),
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

/// The key type a `known_hosts` line records for keys of [algorithm].
String _keyTypeOf(SSHHostkeyType algorithm) => switch (algorithm) {
      SSHHostkeyType.rsaSha256 || SSHHostkeyType.rsaSha512 => 'ssh-rsa',
      _ => algorithm.name,
    };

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
