import 'dart:io' show Platform;

import 'package:dartssh2/src/algorithm/ssh_cipher_type.dart';

/// The default cipher preference on the Dart VM, ordered by speed.
///
/// Elsewhere AES-GCM runs on PointyCastle, whose GHASH is the slowest of the
/// three, so ChaCha20-Poly1305 leads, as it does in OpenSSH. On Windows AES-GCM
/// runs on the system's CNG provider instead and is the fastest, so it leads
/// there.
List<SSHCipherType> defaultCipherTypes() =>
    Platform.isWindows ? _aesGcmFirst : _chaChaFirst;

const _chaChaFirst = [
  SSHCipherType.chacha20poly1305,
  SSHCipherType.aes256gcm,
  SSHCipherType.aes128gcm,
  SSHCipherType.aes256ctr,
  SSHCipherType.aes128ctr,
];

const _aesGcmFirst = [
  SSHCipherType.aes256gcm,
  SSHCipherType.aes128gcm,
  SSHCipherType.chacha20poly1305,
  SSHCipherType.aes256ctr,
  SSHCipherType.aes128ctr,
];
