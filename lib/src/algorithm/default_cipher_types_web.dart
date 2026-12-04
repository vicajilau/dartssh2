import 'package:dartssh2/src/algorithm/ssh_cipher_type.dart';

/// The default cipher preference in a browser. ChaCha20-Poly1305 cannot run
/// there, because PointyCastle's Poly1305 needs full-width 64-bit integers, so
/// AES-GCM leads and ChaCha20-Poly1305 only comes into play if a server offers
/// nothing earlier in the list, which then fails.
List<SSHCipherType> defaultCipherTypes() => const [
      SSHCipherType.aes256gcm,
      SSHCipherType.aes128gcm,
      SSHCipherType.chacha20poly1305,
      SSHCipherType.aes256ctr,
      SSHCipherType.aes128ctr,
    ];
