import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:pointycastle/api.dart' show InvalidCipherTextException;

// Layout from Windows SDK bcrypt.h, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO.
final class _AuthInfo extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  external Pointer<Uint8> nonce;
  @Uint32()
  external int nonceSize;
  external Pointer<Uint8> aad;
  @Uint32()
  external int aadSize;
  external Pointer<Uint8> tag;
  @Uint32()
  external int tagSize;
  external Pointer<Uint8> macContext;
  @Uint32()
  external int macContextSize;
  @Uint32()
  external int processedAad;
  @Uint64()
  external int processedData;
  @Uint32()
  external int flags;
}

typedef _GenerateNative = Int32 Function(
  Pointer<Void>,
  Pointer<Pointer<Void>>,
  Pointer<Uint8>,
  Uint32,
  Pointer<Uint8>,
  Uint32,
  Uint32,
);
typedef _Generate = int Function(
  Pointer<Void>,
  Pointer<Pointer<Void>>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  int,
);
typedef _CryptNative = Int32 Function(
  Pointer<Void>,
  Pointer<Uint8>,
  Uint32,
  Pointer<_AuthInfo>,
  Pointer<Uint8>,
  Uint32,
  Pointer<Uint8>,
  Uint32,
  Pointer<Uint32>,
  Uint32,
);
typedef _Crypt = int Function(
  Pointer<Void>,
  Pointer<Uint8>,
  int,
  Pointer<_AuthInfo>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint32>,
  int,
);

DynamicLibrary _systemBCrypt() {
  final systemDirectory = DynamicLibrary.open('kernel32.dll').lookupFunction<
      Uint32 Function(Pointer<Uint16>, Uint32),
      int Function(Pointer<Uint16>, int)>('GetSystemDirectoryW');
  return using((arena) {
    const capacity = 32768;
    final buffer = arena<Uint16>(capacity);
    final length = systemDirectory(buffer, capacity);
    if (length == 0 || length >= capacity) {
      throw StateError('GetSystemDirectoryW failed');
    }
    final directory = buffer.cast<Utf16>().toDartString(length: length);
    return DynamicLibrary.open('$directory\\bcrypt.dll');
  });
}

final _library = _systemBCrypt();
bool _providerAvailable = true;
final _generate = _library.lookupFunction<_GenerateNative, _Generate>(
  'BCryptGenerateSymmetricKey',
);
final _encrypt = _library.lookupFunction<_CryptNative, _Crypt>('BCryptEncrypt');
final _decrypt = _library.lookupFunction<_CryptNative, _Crypt>('BCryptDecrypt');
final _destroy = _library
    .lookupFunction<Int32 Function(Pointer<Void>), int Function(Pointer<Void>)>(
  'BCryptDestroyKey',
);

void _check(int status, String operation) {
  if (status < 0) {
    throw StateError(
      '$operation failed (NTSTATUS 0x${status.toUnsigned(32).toRadixString(16)})',
    );
  }
}

/// Encrypts to ciphertext || tag, or returns authenticated plaintext.
/// A null result selects dartssh2's existing portable implementation.
Uint8List? tryWindowsAesGcm({
  required Uint8List key,
  required Uint8List nonce,
  required Uint8List aad,
  required Uint8List input,
  required bool forEncryption,
}) {
  if (!Platform.isWindows ||
      !_providerAvailable ||
      (key.length != 16 && key.length != 32)) {
    return null;
  }
  const tagSize = 16;
  if (nonce.length != 12) {
    throw ArgumentError('AES-GCM nonce must contain 12 bytes');
  }
  final length = forEncryption ? input.length : input.length - tagSize;
  if (length < 0) {
    throw InvalidCipherTextException('Input data too short');
  }
  if (length > 0xffffffff || aad.length > 0xffffffff) {
    throw RangeError('AES-GCM packet exceeds the Windows CNG length limit');
  }
  return using((arena) {
    final auth = arena<_AuthInfo>();
    auth
        .cast<Uint8>()
        .asTypedList(sizeOf<_AuthInfo>())
        .fillRange(0, sizeOf<_AuthInfo>(), 0);
    final handle = arena<Pointer<Void>>();
    final written = arena<Uint32>();
    written.value = 0;
    final scratchSize =
        key.length + nonce.length + aad.length + 2 * length + tagSize;
    final scratch = arena<Uint8>(scratchSize);
    final bytes = scratch.asTypedList(scratchSize);
    // Byte addresses work on older SDKs as well as those with Pointer.+.
    Pointer<Uint8> after(Pointer<Uint8> region, int byteCount) =>
        Pointer<Uint8>.fromAddress(region.address + byteCount);
    final nonceBuffer = after(scratch, key.length);
    final aadBuffer = after(nonceBuffer, nonce.length);
    final inBuffer = after(aadBuffer, aad.length);
    final outBuffer = after(inBuffer, length);
    final tagBuffer = after(outBuffer, length);
    try {
      bytes.setRange(0, key.length, key);
      nonceBuffer.asTypedList(nonce.length).setAll(0, nonce);
      aadBuffer.asTypedList(aad.length).setAll(0, aad);
      inBuffer.asTypedList(length).setRange(0, length, input);
      if (!forEncryption) {
        tagBuffer.asTypedList(tagSize).setRange(0, tagSize, input, length);
      }
      auth.ref
        ..size = sizeOf<_AuthInfo>()
        ..version = 1
        ..nonce = nonceBuffer
        ..nonceSize = nonce.length
        ..aad = aad.isEmpty ? nullptr : aadBuffer
        ..aadSize = aad.length
        ..tag = tagBuffer
        ..tagSize = tagSize;
      // Predefined Windows 10+ BCRYPT_AES_GCM_ALG_HANDLE. CNG manages
      // the key object's storage and releases it on BCryptDestroyKey.
      final generated = _generate(Pointer<Void>.fromAddress(0x1e1), handle,
          nullptr, 0, scratch, key.length, 0);
      // An older Windows provider may reject the predefined handle. Only
      // these setup errors select the portable cipher. Once a key exists,
      // encryption and authentication failures always propagate.
      final statusCode = generated.toUnsigned(32);
      if (statusCode == 0xc0000008 || statusCode == 0xc00000bb) {
        _providerAvailable = false;
        return null;
      }
      _check(generated, 'BCryptGenerateSymmetricKey');
      try {
        final status = (forEncryption ? _encrypt : _decrypt)(
          handle.value,
          length == 0 ? nullptr : inBuffer,
          length,
          auth,
          nullptr,
          0,
          length == 0 ? nullptr : outBuffer,
          length,
          written,
          0,
        );
        if (!forEncryption && status.toUnsigned(32) == 0xc000a002) {
          throw InvalidCipherTextException('Authentication tag check failed');
        }
        _check(status, forEncryption ? 'BCryptEncrypt' : 'BCryptDecrypt');
        if (written.value != length) {
          throw StateError('Unexpected AES-GCM output length');
        }
        return Uint8List.fromList(
          outBuffer.asTypedList(length + (forEncryption ? tagSize : 0)),
        );
      } finally {
        _check(_destroy(handle.value), 'BCryptDestroyKey');
      }
    } finally {
      // Also erase any native output produced before failed authentication.
      bytes.fillRange(0, scratchSize, 0);
    }
  }, malloc);
}
