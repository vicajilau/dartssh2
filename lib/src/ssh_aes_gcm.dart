import 'dart:typed_data';

/// AES-GCM for one key in one direction, supplied by the app, for example to
/// use the processor's AES instructions through `dart:ffi` or `package:jni`.
/// Set `SSHClient.aesGcm` to use it.
///
/// Each key exchange creates one object for each direction for which
/// `aes128-gcm@openssh.com` or `aes256-gcm@openssh.com` is selected, so only
/// [encrypt] or only [decrypt] is called on it, once for each packet. The same
/// object never gets the same nonce twice. Negotiation, nonces, the packet
/// format and rekeying stay in this library.
///
/// The calls are synchronous, and must not call back into the client.
///
/// **Arguments** are only valid during the call. They may be views into larger
/// buffers, so mind their `offsetInBytes`. The nonce has 12 bytes. The length of
/// the plaintext differs from packet to packet: from 16 bytes to about 32 KiB in
/// a transfer, and there is no fixed maximum. The input may be overwritten, the
/// nonce and the additional data may not.
///
/// **Results** are copied before the next call, so they may be views of a
/// buffer that the object uses again, or of the input.
///
/// **Errors:** if [encrypt] or [decrypt] throws or returns a list of the wrong
/// length, the connection closes with an error, and the packet is not sent or
/// delivered. An error from [dispose] is only logged.
abstract interface class SSHAesGcm {
  /// Returns the ciphertext of [plaintext], followed by the tag of 16 bytes.
  Uint8List encrypt(Uint8List nonce, Uint8List aad, Uint8List plaintext);

  /// Returns the plaintext of [ciphertextAndTag], which ends with the tag of
  /// 16 bytes. Must throw if the tag is wrong; any exception will do.
  Uint8List decrypt(Uint8List nonce, Uint8List aad, Uint8List ciphertextAndTag);

  /// Releases what the object holds. Called exactly once, when new keys replace
  /// this one or the connection ends, and it is the last call.
  void dispose();
}

/// Creates the [SSHAesGcm] for [key], which has 16 or 32 bytes. The list is a
/// copy that the object may keep or erase. Like the object, it must not call
/// back into the client. If it throws, the connection closes with that error.
typedef SSHAesGcmFactory = SSHAesGcm Function(Uint8List key);
