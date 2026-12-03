import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

class SSHPem {
  final String type;

  final Map<String, String> headers;

  final Uint8List content;

  SSHPem(this.type, this.headers, this.content);

  static const _pemHeaderBegin = '-----BEGIN ';
  static const _pemFooterBegin = '-----END ';
  static const _pemEnd = '-----';

  factory SSHPem.decode(String pem) {
    final lines = pem.trim().split(RegExp(r"\r?\n"));
    final header = lines.first;
    final footer = lines.last;

    if (!header.startsWith(_pemHeaderBegin)) {
      throw FormatException('PEM header must start with $_pemHeaderBegin');
    }
    if (!footer.startsWith(_pemFooterBegin)) {
      throw FormatException('PEM footer must start with $_pemFooterBegin');
    }
    if (!header.endsWith(_pemEnd)) {
      throw FormatException('PEM header must end with $_pemEnd');
    }
    if (!footer.endsWith(_pemEnd)) {
      throw FormatException('PEM footer must end with $_pemEnd');
    }

    final type = header.substring(
      _pemHeaderBegin.length,
      header.length - _pemEnd.length,
    );
    final footerType = footer.substring(
      _pemFooterBegin.length,
      footer.length - _pemEnd.length,
    );

    if (type != footerType) {
      throw FormatException('Type mismatch: $type != $footerType');
    }

    final pemHeader = <String, String>{};

    final pemBodyLines = <String>[];

    for (final line in lines.sublist(1, lines.length - 1)) {
      if (line.trim().isEmpty) {
        continue;
      }

      if (line.contains(':')) {
        if (pemBodyLines.isNotEmpty) {
          throw FormatException('Unexpected header line: $line');
        } else {
          // Only the first colon separates name from value; a value such as
          // a comment may contain more.
          final colon = line.indexOf(':');
          pemHeader[line.substring(0, colon).trim()] =
              line.substring(colon + 1).trim();
          continue;
        }
      }

      pemBodyLines.add(line);
    }

    final pemBody = pemBodyLines.join('');

    final content = base64.decode(pemBody);

    return SSHPem(type, pemHeader, content);
  }

  /// Encodes this PEM, writing [headers] as `Name: value` lines.
  ///
  /// Throws [ArgumentError] for a header that [decode] could not read back: a
  /// name containing `:`, or a name or value spanning more than one line.
  String encode([int lineLength = 64]) {
    for (final header in headers.entries) {
      final name = header.key, value = header.value;
      if (name.contains(':') || name.contains(RegExp(r'[\r\n]'))) {
        throw ArgumentError.value(name, 'headers', 'invalid header name');
      }
      if (value.contains(RegExp(r'[\r\n]'))) {
        throw ArgumentError.value(value, 'headers', 'header value spans lines');
      }
    }
    final encoded = base64.encode(content);
    final builder = StringBuffer();
    builder.writeln('-----BEGIN $type-----');
    if (headers.isNotEmpty) {
      for (final header in headers.entries) {
        builder.writeln('${header.key}: ${header.value}');
      }
      builder.writeln();
    }
    for (var i = 0; i < encoded.length; i += lineLength) {
      final chunk = encoded.substring(i, min(i + lineLength, encoded.length));
      builder.writeln(chunk);
    }
    builder.writeln('-----END $type-----');
    return builder.toString();
  }

  @override
  String toString() {
    return '$runtimeType($type, length: ${content.length})';
  }
}
