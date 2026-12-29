import 'dart:typed_data';

// ChaCha20 and Poly1305 (RFC 8439) on words of 32 and 26 bits.
//
// No branch and no index here comes from a key or from data. An integer that
// doesn't fit a Smi is allocated when it is passed to a call or stored in an
// object, which takes a time of its own, so the words stay in local variables
// and typed lists.

/// Whether integers have 64 bits and are stored with the low byte first.
/// Compiled to JavaScript they don't, and the tags would silently be wrong.
final _hasWideIntegers = !identical(0, 0.0) && Endian.host == Endian.little;

void _checkPlatform() {
  if (!_hasWideIntegers) {
    throw UnsupportedError('ChaCha20-Poly1305 needs integers of 64 bits');
  }
}

const _mask32 = 0xffffffff;
const _mask26 = 0x3ffffff;

/// XORs [data] in place with the key stream of ChaCha20 (RFC 8439, with the
/// 64 bit [counter] and 64 bit [nonce] that OpenSSH uses).
void chacha20Xor(Uint8List key, Uint8List nonce, int counter, Uint8List data) {
  _checkPlatform();
  if (key.length != 32) throw ArgumentError.value(key.length, 'key.length');
  if (nonce.length != 8) {
    throw ArgumentError.value(nonce.length, 'nonce.length');
  }
  const le = Endian.little;
  final k = ByteData.sublistView(key), n = ByteData.sublistView(nonce);
  final k0 = k.getUint32(0, le), k1 = k.getUint32(4, le);
  final k2 = k.getUint32(8, le), k3 = k.getUint32(12, le);
  final k4 = k.getUint32(16, le), k5 = k.getUint32(20, le);
  final k6 = k.getUint32(24, le), k7 = k.getUint32(28, le);
  final n0 = n.getUint32(0, le), n1 = n.getUint32(4, le);
  // Read as bytes with the low one first, see [_hasWideIntegers].
  final words = Uint32List(16);
  final stream = Uint8List.sublistView(words);

  for (var at = 0; at < data.length; at += 64, counter++) {
    final low = counter & _mask32, high = (counter >>> 32) & _mask32;
    var a0 = 0x61707865, a1 = 0x3320646e, a2 = 0x79622d32, a3 = 0x6b206574;
    var b0 = k0, b1 = k1, b2 = k2, b3 = k3;
    var c0 = k4, c1 = k5, c2 = k6, c3 = k7;
    var d0 = low, d1 = high, d2 = n0, d3 = n1;
    for (var round = 0; round < 10; round++) {
      a0 = (a0 + b0) & _mask32;
      d0 ^= a0;
      d0 = ((d0 << 16) | (d0 >>> 16)) & _mask32;
      c0 = (c0 + d0) & _mask32;
      b0 ^= c0;
      b0 = ((b0 << 12) | (b0 >>> 20)) & _mask32;
      a0 = (a0 + b0) & _mask32;
      d0 ^= a0;
      d0 = ((d0 << 8) | (d0 >>> 24)) & _mask32;
      c0 = (c0 + d0) & _mask32;
      b0 ^= c0;
      b0 = ((b0 << 7) | (b0 >>> 25)) & _mask32;
      a1 = (a1 + b1) & _mask32;
      d1 ^= a1;
      d1 = ((d1 << 16) | (d1 >>> 16)) & _mask32;
      c1 = (c1 + d1) & _mask32;
      b1 ^= c1;
      b1 = ((b1 << 12) | (b1 >>> 20)) & _mask32;
      a1 = (a1 + b1) & _mask32;
      d1 ^= a1;
      d1 = ((d1 << 8) | (d1 >>> 24)) & _mask32;
      c1 = (c1 + d1) & _mask32;
      b1 ^= c1;
      b1 = ((b1 << 7) | (b1 >>> 25)) & _mask32;
      a2 = (a2 + b2) & _mask32;
      d2 ^= a2;
      d2 = ((d2 << 16) | (d2 >>> 16)) & _mask32;
      c2 = (c2 + d2) & _mask32;
      b2 ^= c2;
      b2 = ((b2 << 12) | (b2 >>> 20)) & _mask32;
      a2 = (a2 + b2) & _mask32;
      d2 ^= a2;
      d2 = ((d2 << 8) | (d2 >>> 24)) & _mask32;
      c2 = (c2 + d2) & _mask32;
      b2 ^= c2;
      b2 = ((b2 << 7) | (b2 >>> 25)) & _mask32;
      a3 = (a3 + b3) & _mask32;
      d3 ^= a3;
      d3 = ((d3 << 16) | (d3 >>> 16)) & _mask32;
      c3 = (c3 + d3) & _mask32;
      b3 ^= c3;
      b3 = ((b3 << 12) | (b3 >>> 20)) & _mask32;
      a3 = (a3 + b3) & _mask32;
      d3 ^= a3;
      d3 = ((d3 << 8) | (d3 >>> 24)) & _mask32;
      c3 = (c3 + d3) & _mask32;
      b3 ^= c3;
      b3 = ((b3 << 7) | (b3 >>> 25)) & _mask32;
      a0 = (a0 + b1) & _mask32;
      d3 ^= a0;
      d3 = ((d3 << 16) | (d3 >>> 16)) & _mask32;
      c2 = (c2 + d3) & _mask32;
      b1 ^= c2;
      b1 = ((b1 << 12) | (b1 >>> 20)) & _mask32;
      a0 = (a0 + b1) & _mask32;
      d3 ^= a0;
      d3 = ((d3 << 8) | (d3 >>> 24)) & _mask32;
      c2 = (c2 + d3) & _mask32;
      b1 ^= c2;
      b1 = ((b1 << 7) | (b1 >>> 25)) & _mask32;
      a1 = (a1 + b2) & _mask32;
      d0 ^= a1;
      d0 = ((d0 << 16) | (d0 >>> 16)) & _mask32;
      c3 = (c3 + d0) & _mask32;
      b2 ^= c3;
      b2 = ((b2 << 12) | (b2 >>> 20)) & _mask32;
      a1 = (a1 + b2) & _mask32;
      d0 ^= a1;
      d0 = ((d0 << 8) | (d0 >>> 24)) & _mask32;
      c3 = (c3 + d0) & _mask32;
      b2 ^= c3;
      b2 = ((b2 << 7) | (b2 >>> 25)) & _mask32;
      a2 = (a2 + b3) & _mask32;
      d1 ^= a2;
      d1 = ((d1 << 16) | (d1 >>> 16)) & _mask32;
      c0 = (c0 + d1) & _mask32;
      b3 ^= c0;
      b3 = ((b3 << 12) | (b3 >>> 20)) & _mask32;
      a2 = (a2 + b3) & _mask32;
      d1 ^= a2;
      d1 = ((d1 << 8) | (d1 >>> 24)) & _mask32;
      c0 = (c0 + d1) & _mask32;
      b3 ^= c0;
      b3 = ((b3 << 7) | (b3 >>> 25)) & _mask32;
      a3 = (a3 + b0) & _mask32;
      d2 ^= a3;
      d2 = ((d2 << 16) | (d2 >>> 16)) & _mask32;
      c1 = (c1 + d2) & _mask32;
      b0 ^= c1;
      b0 = ((b0 << 12) | (b0 >>> 20)) & _mask32;
      a3 = (a3 + b0) & _mask32;
      d2 ^= a3;
      d2 = ((d2 << 8) | (d2 >>> 24)) & _mask32;
      c1 = (c1 + d2) & _mask32;
      b0 ^= c1;
      b0 = ((b0 << 7) | (b0 >>> 25)) & _mask32;
    }
    words[0] = a0 + 0x61707865;
    words[1] = a1 + 0x3320646e;
    words[2] = a2 + 0x79622d32;
    words[3] = a3 + 0x6b206574;
    words[4] = b0 + k0;
    words[5] = b1 + k1;
    words[6] = b2 + k2;
    words[7] = b3 + k3;
    words[8] = c0 + k4;
    words[9] = c1 + k5;
    words[10] = c2 + k6;
    words[11] = c3 + k7;
    words[12] = d0 + low;
    words[13] = d1 + high;
    words[14] = d2 + n0;
    words[15] = d3 + n1;
    final end = data.length - at < 64 ? data.length - at : 64;
    for (var i = 0; i < end; i++) {
      data[at + i] ^= stream[i];
    }
  }
}

/// The tag of Poly1305 (RFC 8439) for [data] under the one-time [key].
Uint8List poly1305(Uint8List key, Uint8List data) {
  _checkPlatform();
  if (key.length != 32) throw ArgumentError.value(key.length, 'key.length');
  const le = Endian.little;
  final k = ByteData.sublistView(key);
  // Five limbs of 26 bits, "r" with the bits cleared that have to be.
  final r0 = k.getUint32(0, le) & 0x3ffffff;
  final r1 = (k.getUint32(3, le) >>> 2) & 0x3ffff03;
  final r2 = (k.getUint32(6, le) >>> 4) & 0x3ffc0ff;
  final r3 = (k.getUint32(9, le) >>> 6) & 0x3f03fff;
  final r4 = (k.getUint32(12, le) >>> 8) & 0x00fffff;
  final s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
  var h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;

  final whole = data.length & ~15;
  final rest = Uint8List(16);
  if (whole < data.length) {
    rest.setRange(0, data.length - whole, data, whole);
    rest[data.length - whole] = 1;
  }
  final body = ByteData.sublistView(data), tail = ByteData.sublistView(rest);
  for (var at = 0; at < data.length; at += 16) {
    final from = at < whole ? body : tail;
    final i = at < whole ? at : 0;
    final t0 = from.getUint32(i, le), t1 = from.getUint32(i + 4, le);
    final t2 = from.getUint32(i + 8, le), t3 = from.getUint32(i + 12, le);
    h0 += t0 & _mask26;
    h1 += ((t1 << 6) | (t0 >>> 26)) & _mask26;
    h2 += ((t2 << 12) | (t1 >>> 20)) & _mask26;
    h3 += ((t3 << 18) | (t2 >>> 14)) & _mask26;
    h4 += (t3 >>> 8) | (at < whole ? 1 << 24 : 0);
    // Each limb is below 2^28 here, also with a carry of the block before, and
    // each factor below 2^29. So no sum comes near 2^63.
    final p0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
    final p1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2 + (p0 >>> 26);
    final p2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3 + (p1 >>> 26);
    final p3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4 + (p2 >>> 26);
    final p4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0 + (p3 >>> 26);
    h0 = (p0 & _mask26) + (p4 >>> 26) * 5;
    h1 = (p1 & _mask26) + (h0 >>> 26);
    h0 &= _mask26;
    h2 = p2 & _mask26;
    h3 = p3 & _mask26;
    h4 = p4 & _mask26;
  }

  // Carries, until each limb has 26 bits.
  h2 += h1 >>> 26;
  h1 &= _mask26;
  h3 += h2 >>> 26;
  h2 &= _mask26;
  h4 += h3 >>> 26;
  h3 &= _mask26;
  h0 += (h4 >>> 26) * 5;
  h4 &= _mask26;
  h1 += h0 >>> 26;
  h0 &= _mask26;
  h2 += h1 >>> 26;
  h1 &= _mask26;
  h3 += h2 >>> 26;
  h2 &= _mask26;
  h4 += h3 >>> 26;
  h3 &= _mask26;

  // h - p, which is taken if it is not negative. Both are worked out, and a mask
  // picks: a branch here would tell something of the key.
  var g0 = h0 + 5;
  var g1 = h1 + (g0 >>> 26);
  var g2 = h2 + (g1 >>> 26);
  var g3 = h3 + (g2 >>> 26);
  final g4 = h4 + (g3 >>> 26) - (1 << 26);
  final keep = g4 >> 63;
  h0 = (h0 & keep) | (g0 & _mask26 & ~keep);
  h1 = (h1 & keep) | (g1 & _mask26 & ~keep);
  h2 = (h2 & keep) | (g2 & _mask26 & ~keep);
  h3 = (h3 & keep) | (g3 & _mask26 & ~keep);
  h4 = (h4 & keep) | (g4 & _mask26 & ~keep);

  // Plus "s", modulo 2^128.
  final tag = Uint8List(16), out = ByteData.sublistView(tag);
  var sum = ((h0 | (h1 << 26)) & _mask32) + k.getUint32(16, le);
  out.setUint32(0, sum & _mask32, le);
  sum = (((h1 >>> 6) | (h2 << 20)) & _mask32) +
      k.getUint32(20, le) +
      (sum >>> 32);
  out.setUint32(4, sum & _mask32, le);
  sum = (((h2 >>> 12) | (h3 << 14)) & _mask32) +
      k.getUint32(24, le) +
      (sum >>> 32);
  out.setUint32(8, sum & _mask32, le);
  sum = (((h3 >>> 18) | (h4 << 8)) & _mask32) +
      k.getUint32(28, le) +
      (sum >>> 32);
  out.setUint32(12, sum & _mask32, le);
  return tag;
}
