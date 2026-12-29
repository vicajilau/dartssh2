import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:pointycastle/export.dart';

/// An [SSHAesGcm] as an app would supply one, here on PointyCastle, that keeps
/// count of its calls. Like one in native memory, it returns a view of the
/// same buffer every time, and cannot be used after [dispose].
class AppAesGcm implements SSHAesGcm {
  AppAesGcm(this.key);

  final Uint8List key;

  var encrypted = 0;
  var decrypted = 0;
  var disposed = 0;

  final _buffer = Uint8List(8 + 40000);

  @override
  Uint8List encrypt(Uint8List nonce, Uint8List aad, Uint8List plaintext) {
    encrypted++;
    return _process(true, nonce, aad, plaintext);
  }

  @override
  Uint8List decrypt(
    Uint8List nonce,
    Uint8List aad,
    Uint8List ciphertextAndTag,
  ) {
    decrypted++;
    return _process(false, nonce, aad, ciphertextAndTag);
  }

  Uint8List _process(
    bool forEncryption,
    Uint8List nonce,
    Uint8List aad,
    Uint8List input,
  ) {
    if (disposed > 0) throw StateError('Used after dispose');
    final cipher = GCMBlockCipher(AESEngine())
      ..init(
        forEncryption,
        AEADParameters(KeyParameter(key), 128, nonce, aad),
      );
    final Uint8List output;
    try {
      output = cipher.process(input);
    } on InvalidCipherTextException {
      // One of its own, since an app need not know PointyCastle's.
      throw Exception('wrong tag');
    }
    _buffer
      ..fillRange(0, _buffer.length, 0xee)
      ..setAll(8, output);
    return Uint8List.sublistView(_buffer, 8, 8 + output.length);
  }

  @override
  void dispose() => disposed++;
}
