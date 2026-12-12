import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_hostkey.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:pointycastle/export.dart';

/// What a `known_hosts` file says about a host key. See [SSHKnownHosts.verify].
enum SSHKnownHostStatus {
  /// A line for the host has this key.
  known,

  /// A line for the host has a different key of the same type: the key has
  /// changed since it was recorded, which is what OpenSSH reports as "REMOTE
  /// HOST IDENTIFICATION HAS CHANGED".
  changed,

  /// A `@revoked` line for the host has this key. It must not be accepted.
  revoked,

  /// No line for the host has a key of this type.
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
  /// A hashed host is a single `|1|salt|hash` entry.
  final List<String> hostPatterns;

  /// The key type, for example `ssh-ed25519` or `ssh-rsa`.
  final String keyType;

  /// The host key blob, as `SSHHostKey.encode` and the host key callbacks
  /// give it.
  final Uint8List hostKey;

  /// The comment at the end of the line, if any.
  final String? comment;

  /// Whether this line applies to the host [name], as
  /// [SSHKnownHosts.hostName] spells it.
  bool _matches(String name) {
    var matched = false;
    for (final pattern in hostPatterns) {
      if (pattern.startsWith('|')) {
        if (_hashedMatches(pattern, name)) matched = true;
        continue;
      }
      final negated = pattern.startsWith('!');
      final glob = (negated ? pattern.substring(1) : pattern).toLowerCase();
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
/// matches them: lowercased, with `*` and `?` wildcards, `!` negation, hashed
/// names (`|1|...`), and `[host]:port` for ports other than 22. Lines marked
/// `@cert-authority` are kept in [entries] but not used by [verify], since
/// host certificates are not supported. Comments, blank lines, and lines that
/// cannot be parsed are skipped, as `ssh` skips them.
class SSHKnownHosts {
  SSHKnownHosts._(this.entries);

  /// Parses the contents of a `known_hosts` file.
  factory SSHKnownHosts.parse(String text) {
    final entries = <SSHKnownHostsEntry>[];
    for (final line in const LineSplitter().convert(text)) {
      final entry = _parseLine(line);
      if (entry != null) entries.add(entry);
    }
    return SSHKnownHosts._(List.unmodifiable(entries));
  }

  /// The usable lines of the file, in order.
  final List<SSHKnownHostsEntry> entries;

  /// The name a `known_hosts` line records [host] and [port] under: the host,
  /// lowercased as `ssh` does, or `[host]:port` for a port other than 22.
  static String hostName(String host, {int port = 22}) {
    final name = host.toLowerCase();
    return port == 22 ? name : '[$name]:$port';
  }

  /// What this file says about [hostKey] for [host] on [port].
  ///
  /// [hostKey] is the key blob, as `onVerifyHostKeyBlob` gives it. A
  /// `@revoked` line with this key wins over everything else; then a line
  /// with this key makes it [SSHKnownHostStatus.known]; then a line with
  /// another key of the same type makes it [SSHKnownHostStatus.changed].
  /// Keys of other types do not count, as in `ssh`, so a host recorded only
  /// with an RSA key is [SSHKnownHostStatus.unknown] for an Ed25519 key.
  SSHKnownHostStatus verify(String host, Uint8List hostKey, {int port = 22}) {
    final name = hostName(host, port: port);
    final keyType = SSHHostKey.getType(hostKey);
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
      } else if (entry.keyType == keyType) {
        changed = true;
      }
    }
    if (known) return SSHKnownHostStatus.known;
    if (changed) return SSHKnownHostStatus.changed;
    return SSHKnownHostStatus.unknown;
  }

  /// A `known_hosts` line recording [hostKey] for [host] on [port], to append
  /// to the file once the user has accepted the key.
  ///
  /// With [hash], the host name is hashed as `ssh` does with `HashKnownHosts`,
  /// so the file doesn't reveal which hosts it lists.
  static String line(
    String host,
    Uint8List hostKey, {
    int port = 22,
    bool hash = false,
    String? comment,
  }) {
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
    // A hashed host stands alone on its line.
    if (hosts.length > 1 && hosts.any((host) => host.startsWith('|'))) {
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
    final expected = base64.decode(parts[3]);
    final hmac = HMac(SHA1Digest(), 64)..init(KeyParameter(salt));
    final actual = hmac.process(Uint8List.fromList(utf8.encode(name)));
    return constantTimeEquals(actual, expected);
  } on FormatException {
    return false;
  }
}

/// [name] against [pattern], where `*` matches any run of characters and `?`
/// any single one. Both are lowercase.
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
