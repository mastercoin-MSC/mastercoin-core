/// Zero-dependency pure-Dart secp256k1 compressed pubkey decompression,
/// strict BIP-66 low-S DER parsing, and ECDSA signature verification.
///
/// Mirrors `rust/crates/mastercoin-tx/src/crypto.rs` (`validate_compressed_pubkey`,
/// `decode_der_sig`, `verify_ecdsa_der`) and `web/mastercoin-extension/crypto_secp256k1.js`
/// using only `dart:typed_data` and Dart's built-in `BigInt`.
library;

import 'dart:typed_data';

/// secp256k1 field prime `p = 2^256 - 2^32 - 977`.
final BigInt kSecp256k1P = BigInt.parse(
  'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f',
  radix: 16,
);

/// secp256k1 group order `n`.
final BigInt kSecp256k1N = BigInt.parse(
  'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
  radix: 16,
);

/// Half group order `floor(n / 2)` for BIP-62 / BIP-146 low-S enforcement.
final BigInt kSecp256k1HalfN = kSecp256k1N >> 1;

/// secp256k1 base point generator `G` coordinates.
final BigInt kSecp256k1Gx = BigInt.parse(
  '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
  radix: 16,
);
final BigInt kSecp256k1Gy = BigInt.parse(
  '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
  radix: 16,
);

final BigInt _secp256k1SqrtExp = (kSecp256k1P + BigInt.one) >> 2;
final BigInt _three = BigInt.from(3);
final BigInt _four = BigInt.from(4);
final BigInt _seven = BigInt.from(7);
final BigInt _eight = BigInt.from(8);

/// An affine point `(x, y)` on `secp256k1` (`y^2 = x^3 + 7 mod p`).
class Secp256k1AffinePoint {
  const Secp256k1AffinePoint(this.x, this.y);

  final BigInt x;
  final BigInt y;
}

/// Parsed strict BIP-66 low-S ECDSA signature components `(r, s)`.
class Secp256k1DerSignature {
  const Secp256k1DerSignature(this.r, this.s);

  final BigInt r;
  final BigInt s;
}

class _JacobianPoint {
  const _JacobianPoint(this.x, this.y, this.z, this.isInfinity);

  final BigInt x;
  final BigInt y;
  final BigInt z;
  final bool isInfinity;
}

final _JacobianPoint _pointInf =
    _JacobianPoint(BigInt.zero, BigInt.one, BigInt.zero, true);

final _JacobianPoint _pointG =
    _JacobianPoint(kSecp256k1Gx, kSecp256k1Gy, BigInt.one, false);

BigInt _modP(BigInt a) {
  final r = a % kSecp256k1P;
  return r.isNegative ? r + kSecp256k1P : r;
}

bool _isCanonicalLowercaseHex(String s) {
  if (s.isEmpty || s.length.isOdd) return false;
  for (var i = 0; i < s.length; i++) {
    final c = s.codeUnitAt(i);
    final digit = c >= 0x30 && c <= 0x39;
    final lower = c >= 0x61 && c <= 0x66;
    if (!digit && !lower) return false;
  }
  return true;
}

Uint8List _decodeCanonicalHex(String hex, String field) {
  if (!_isCanonicalLowercaseHex(hex)) {
    throw FormatException('Non-canonical hex in "$field"');
  }
  final out = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

BigInt _bytesToBigInt(List<int> bytes) {
  var acc = BigInt.zero;
  for (final b in bytes) {
    acc = (acc << 8) | BigInt.from(b & 0xff);
  }
  return acc;
}

_JacobianPoint _pointDouble(_JacobianPoint pt) {
  if (pt.isInfinity || pt.y == BigInt.zero) return _pointInf;
  final p = kSecp256k1P;
  final y2 = (pt.y * pt.y) % p;
  final s = (_four * pt.x * y2) % p;
  final x2 = (pt.x * pt.x) % p;
  final m = (_three * x2) % p;
  final x3 = _modP(m * m - BigInt.two * s);
  final y4 = (y2 * y2) % p;
  final y3 = _modP(m * (s - x3) - _eight * y4);
  final z3 = (BigInt.two * pt.y * pt.z) % p;
  if (z3 == BigInt.zero) return _pointInf;
  return _JacobianPoint(x3, y3, z3, false);
}

_JacobianPoint _pointAdd(_JacobianPoint p1, _JacobianPoint p2) {
  if (p1.isInfinity) return p2;
  if (p2.isInfinity) return p1;
  final p = kSecp256k1P;
  final z1z1 = (p1.z * p1.z) % p;
  final z2z2 = (p2.z * p2.z) % p;
  final u1 = (p1.x * z2z2) % p;
  final u2 = (p2.x * z1z1) % p;
  final s1 = (p1.y * p2.z * z2z2) % p;
  final s2 = (p2.y * p1.z * z1z1) % p;
  if (u1 == u2) {
    return s1 == s2 ? _pointDouble(p1) : _pointInf;
  }
  final h = _modP(u2 - u1);
  final r = _modP(s2 - s1);
  final h2 = (h * h) % p;
  final h3 = (h2 * h) % p;
  final u1h2 = (u1 * h2) % p;
  final x3 = _modP(r * r - h3 - BigInt.two * u1h2);
  final y3 = _modP(r * (u1h2 - x3) - s1 * h3);
  final z3 = (h * p1.z * p2.z) % p;
  if (z3 == BigInt.zero) return _pointInf;
  return _JacobianPoint(x3, y3, z3, false);
}

_JacobianPoint _pointMul(_JacobianPoint pt, BigInt scalar) {
  if (pt.isInfinity || scalar <= BigInt.zero) return _pointInf;
  var acc = _pointInf;
  var cur = pt;
  var k = scalar;
  while (k > BigInt.zero) {
    if (k.isOdd) {
      acc = _pointAdd(acc, cur);
    }
    cur = _pointDouble(cur);
    k >>= 1;
  }
  return acc;
}

Secp256k1AffinePoint? _pointToAffine(_JacobianPoint pt) {
  if (pt.isInfinity || pt.z == BigInt.zero) return null;
  final p = kSecp256k1P;
  final zInv = pt.z.modInverse(p);
  final zInv2 = (zInv * zInv) % p;
  final zInv3 = (zInv2 * zInv) % p;
  return Secp256k1AffinePoint(
    (pt.x * zInv2) % p,
    (pt.y * zInv3) % p,
  );
}

/// Validates and decompresses a 33-byte compressed `secp256k1` public key
/// encoded as 66 lowercase hex chars starting with `02` or `03`.
///
/// Enforces `1 <= x < p`, verifies `y^2 = x^3 + 7 (mod p)`, and selects the
/// `y` root matching the `02` (even) / `03` (odd) prefix.
Secp256k1AffinePoint decompressSecp256k1PubkeyHex(
  String hex, {
  String field = 'pubkey',
}) {
  if (hex.length != 66 || !_isCanonicalLowercaseHex(hex)) {
    throw FormatException('$field must be 66 lowercase hex chars (33 bytes)');
  }
  final prefix = hex.substring(0, 2);
  if (prefix != '02' && prefix != '03') {
    throw FormatException(
      '$field must start with 02 or 03 compressed pubkey prefix',
    );
  }
  final x = BigInt.parse(hex.substring(2), radix: 16);
  if (x <= BigInt.zero || x >= kSecp256k1P) {
    throw FormatException('$field x-coordinate out of range 1..p-1');
  }
  final rhs = (x.modPow(_three, kSecp256k1P) + _seven) % kSecp256k1P;
  var y = rhs.modPow(_secp256k1SqrtExp, kSecp256k1P);
  if ((y * y) % kSecp256k1P != rhs) {
    throw FormatException('$field is not a valid point on secp256k1');
  }
  final wantOdd = prefix == '03';
  if (y.isOdd != wantOdd) {
    y = kSecp256k1P - y;
  }
  if (y <= BigInt.zero || y >= kSecp256k1P || (y * y) % kSecp256k1P != rhs) {
    throw FormatException('$field decompressed y-coordinate is invalid');
  }
  return Secp256k1AffinePoint(x, y);
}

/// Parses and validates a strict BIP-66 + BIP-62/146 low-S DER-encoded ECDSA
/// signature hex string (`1 <= r < n`, `1 <= s <= n/2`).
Secp256k1DerSignature parseSecp256k1DerSignatureHex(
  String hex, {
  String field = 'sig',
}) {
  final bytes = _decodeCanonicalHex(hex, field);
  if (bytes.length < 8 || bytes.length > 72) {
    throw FormatException('$field DER length must be 8..=72 bytes');
  }
  if (bytes[0] != 0x30 || bytes[1] != bytes.length - 2) {
    throw FormatException('$field invalid DER SEQUENCE header');
  }
  if (bytes[2] != 0x02) {
    throw FormatException('$field invalid DER INTEGER tag for r');
  }
  final rLen = bytes[3];
  if (rLen < 1 || rLen > 33 || 4 + rLen + 2 >= bytes.length) {
    throw FormatException('$field invalid DER r length');
  }
  final rBytes = bytes.sublist(4, 4 + rLen);
  if ((rBytes[0] & 0x80) != 0) {
    throw FormatException('$field DER r must be positive');
  }
  if (rBytes[0] == 0x00 && (rLen == 1 || (rBytes[1] & 0x80) == 0)) {
    throw FormatException('$field non-minimal DER padding in r');
  }
  final rTrimmed = rBytes[0] == 0x00 ? rBytes.sublist(1) : rBytes;
  if (rTrimmed.length > 32) {
    throw FormatException('$field DER r exceeds 32 bytes');
  }
  final r = _bytesToBigInt(rTrimmed);
  if (r <= BigInt.zero || r >= kSecp256k1N) {
    throw FormatException('$field DER r out of range 1..n-1');
  }

  final sOff = 4 + rLen;
  if (bytes[sOff] != 0x02) {
    throw FormatException('$field invalid DER INTEGER tag for s');
  }
  final sLen = bytes[sOff + 1];
  if (sLen < 1 || sLen > 33 || sOff + 2 + sLen != bytes.length) {
    throw FormatException('$field invalid DER s length');
  }
  final sBytes = bytes.sublist(sOff + 2, sOff + 2 + sLen);
  if ((sBytes[0] & 0x80) != 0) {
    throw FormatException('$field DER s must be positive');
  }
  if (sBytes[0] == 0x00 && (sLen == 1 || (sBytes[1] & 0x80) == 0)) {
    throw FormatException('$field non-minimal DER padding in s');
  }
  final sTrimmed = sBytes[0] == 0x00 ? sBytes.sublist(1) : sBytes;
  if (sTrimmed.length > 32) {
    throw FormatException('$field DER s exceeds 32 bytes');
  }
  final s = _bytesToBigInt(sTrimmed);
  if (s <= BigInt.zero || s > kSecp256k1HalfN) {
    throw FormatException('$field DER s must satisfy low-S (1..=n/2)');
  }
  return Secp256k1DerSignature(r, s);
}

/// Cryptographically verifies a strict BIP-66 low-S DER secp256k1 ECDSA
/// signature ([signatureDerHex]) against a 33-byte compressed public key
/// ([sellerPubkeyHex]) and 32-byte message digest ([digest32]).
///
/// Fails closed (returns `false`) on any malformed key, non-canonical or
/// high-S DER signature, invalid digest length, point-at-infinity result,
/// or mathematical mismatch.
bool verifySecp256k1DerSignature(
  String sellerPubkeyHex,
  Uint8List digest32,
  String signatureDerHex,
) {
  if (digest32.length != 32) return false;
  final Secp256k1AffinePoint qAff;
  final Secp256k1DerSignature sig;
  try {
    qAff = decompressSecp256k1PubkeyHex(sellerPubkeyHex, field: 'pk');
    sig = parseSecp256k1DerSignatureHex(signatureDerHex, field: 'sig');
  } on FormatException {
    return false;
  }

  final n = kSecp256k1N;
  final z = _bytesToBigInt(digest32) % n;
  final w = sig.s.modInverse(n);
  final u1 = (z * w) % n;
  final u2 = (sig.r * w) % n;

  final q = _JacobianPoint(qAff.x, qAff.y, BigInt.one, false);
  final rPt = _pointAdd(_pointMul(_pointG, u1), _pointMul(q, u2));
  final rAff = _pointToAffine(rPt);
  if (rAff == null) return false;
  return (rAff.x % n) == sig.r;
}
