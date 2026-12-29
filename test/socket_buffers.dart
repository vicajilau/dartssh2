import 'dart:io';

import 'forward_utils.dart';

/// The most that a connection over loopback can hold once its reader stops:
/// a send buffer at one end and a receive buffer at the other. Linux grows
/// both up to the maximum it is configured with, which some machines set far
/// above the default. Elsewhere, a figure above the defaults.
final int socketsHold = () {
  int maximum(String setting) {
    try {
      final values = File('/proc/sys/net/ipv4/$setting')
          .readAsStringSync()
          .trim()
          .split(RegExp(r'\s+'));
      return int.parse(values.last);
    } on Object {
      return 0;
    }
  }

  final linux = maximum('tcp_wmem') + maximum('tcp_rmem');
  return linux > 0 ? linux : 28 * mib;
}();
