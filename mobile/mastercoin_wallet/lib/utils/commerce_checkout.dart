/// Pure-Dart Commerce Link & Trust Strip engine (Refs #806, #70).
///
/// Implements wire-compatible `mastercoin://pay?...` and
/// `mastercoin://escrow?...` parsing/building matching
/// `rust/crates/mastercoin-escrow/src/commerce_link.rs`, deterministic
/// asset-aware Trust Strip graduation, explicit cross-asset swap-quote
/// checkout pricing, 45-minute Undo Window holds, conserved `BigInt` split
/// payouts, selective-disclosure receipt JSON, and formula-injection-safe
/// CSV export.
library;

import 'dart:convert';
import 'dart:typed_data';

import '../models/commerce_models.dart';
import 'msc_uri_parser.dart';

export '../models/commerce_models.dart';

const int kMaxCommerceUriLength = 2048;
const int kMaxCommerceExpUnix = 4102444800; // 2100-01-01T00:00:00Z
const int kEscrowTimeoutMinBlocks = 6;
const int kEscrowTimeoutMaxBlocks = 100800;
const int kMaxArbiterFeeBps = 1000; // 10% hard cap matching commerce_link.rs
const int kMaxAcceptedRails = 16;
const int kDefaultBuyerProtectionFeeBps = 50;
const int kDefaultBuyerProtectionAutoRefundDays = 7;
const String kPayDirectLabel = 'Pay Direct · 0%';
const Duration kUndoWindowDuration = Duration(minutes: 45);

const String _kCommerceLinkDomain = 'Mastercoin:CommerceLink:v1\x00';
const String _kCommerceUriCsDomain = 'Mastercoin:CommerceLinkCS:v1\x00';

/// Maximum Omni / Mastercoin token atomic amount (`i64::MAX`).
final BigInt kMaxI64 = BigInt.parse('9223372036854775807');
final BigInt _atomicPerUnit = BigInt.from(100000000);
final BigInt _tenThousand = BigInt.from(10000);

// secp256k1 field prime p and group order n for compressed-pubkey & BIP-66
// low-S DER validation.
final BigInt _secp256k1P = BigInt.parse(
  'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f',
  radix: 16,
);
final BigInt _secp256k1SqrtExp = (_secp256k1P + BigInt.one) >> 2;
final BigInt _secp256k1N = BigInt.parse(
  'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
  radix: 16,
);
final BigInt _secp256k1HalfN = _secp256k1N >> 1;

/// Asset-aware high-ticket thresholds (atomic units, 8 decimals):
/// - `BTC`:   `>= 0.01 BTC` (`1,000,000` sats)
/// - `sUSDT`: `>= 1000 sUSDT` (`100,000,000,000` atomic)
/// - `MSC`:   `>= 100 MSC` (`10,000,000,000` atomic)
BigInt highTicketThresholdFor(PayAsset asset) => switch (asset) {
      PayAsset.btc => BigInt.from(1000000),
      PayAsset.susdt => BigInt.from(1000) * _atomicPerUnit,
      PayAsset.msc => BigInt.from(100) * _atomicPerUnit,
    };

/// Optional cryptographic signature verifier hook (e.g. wired to Rust FFI).
typedef CommerceSignatureVerifier = bool Function(
  String sellerPubkeyHex,
  Uint8List signingDigest32,
  String signatureDerHex,
);

// ---------------------------------------------------------------------------
// Pure-Dart FIPS 180-4 SHA-256 (zero external dependencies)
// ---------------------------------------------------------------------------

int _rotr32(int value, int shift) =>
    ((value & 0xffffffff) >>> shift) | ((value << (32 - shift)) & 0xffffffff);

/// First 32 bits of the fractional parts of cube roots of the first 64 primes.
final Uint32List _sha256RoundConstants = _deriveSha256Constants();

Uint32List _deriveSha256Constants() {
  final primes = <int>[];
  var candidate = 2;
  while (primes.length < 64) {
    var prime = true;
    for (var d = 2; d * d <= candidate; d++) {
      if (candidate % d == 0) {
        prime = false;
        break;
      }
    }
    if (prime) primes.add(candidate);
    candidate++;
  }
  final out = Uint32List(64);
  // Exact integer cube-root fractional extraction: floor(cbrt(p * 2^96)) - floor(cbrt(p)) * 2^32.
  final shift96 = BigInt.one << 96;
  final mask32 = BigInt.from(0xffffffff);
  for (var i = 0; i < 64; i++) {
    final scaled = BigInt.from(primes[i]) * shift96;
    final root = _integerCubeRoot(scaled);
    out[i] = (root & mask32).toInt();
  }
  return out;
}

BigInt _integerCubeRoot(BigInt n) {
  if (n <= BigInt.zero) return BigInt.zero;
  var x = BigInt.one << ((n.bitLength + 2) ~/ 3);
  while (true) {
    final next = (x * BigInt.two + n ~/ (x * x)) ~/ BigInt.from(3);
    if (next >= x) return x;
    x = next;
  }
}

/// Computes standard SHA-256 over [data], returning a 32-byte digest.
Uint8List sha256Bytes(List<int> data) {
  final msgLen = data.length;
  final paddedLen = ((msgLen + 9 + 63) ~/ 64) * 64;
  final padded = Uint8List(paddedLen);
  for (var i = 0; i < msgLen; i++) {
    padded[i] = data[i] & 0xff;
  }
  padded[msgLen] = 0x80;
  final bitLen = BigInt.from(msgLen) * BigInt.from(8);
  for (var i = 0; i < 8; i++) {
    padded[paddedLen - 1 - i] = ((bitLen >> (8 * i)) & BigInt.from(0xff)).toInt();
  }

  var h0 = 0x6a09e667;
  var h1 = 0xbb67ae85;
  var h2 = 0x3c6ef372;
  var h3 = 0xa54ff53a;
  var h4 = 0x510e527f;
  var h5 = 0x9b05688c;
  var h6 = 0x1f83d9ab;
  var h7 = 0x5be0cd19;

  final w = Uint32List(64);
  for (var off = 0; off < paddedLen; off += 64) {
    for (var i = 0; i < 16; i++) {
      final j = off + i * 4;
      w[i] = ((padded[j] << 24) |
              (padded[j + 1] << 16) |
              (padded[j + 2] << 8) |
              padded[j + 3]) &
          0xffffffff;
    }
    for (var i = 16; i < 64; i++) {
      final s0 =
          _rotr32(w[i - 15], 7) ^ _rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      final s1 =
          _rotr32(w[i - 2], 17) ^ _rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff;
    }

    var a = h0;
    var b = h1;
    var c = h2;
    var d = h3;
    var e = h4;
    var f = h5;
    var g = h6;
    var h = h7;

    for (var i = 0; i < 64; i++) {
      final s1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25);
      final ch = (e & f) ^ ((~e & 0xffffffff) & g);
      final t1 = (h + s1 + ch + _sha256RoundConstants[i] + w[i]) & 0xffffffff;
      final s0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22);
      final maj = (a & b) ^ (a & c) ^ (b & c);
      final t2 = (s0 + maj) & 0xffffffff;

      h = g;
      g = f;
      f = e;
      e = (d + t1) & 0xffffffff;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) & 0xffffffff;
    }

    h0 = (h0 + a) & 0xffffffff;
    h1 = (h1 + b) & 0xffffffff;
    h2 = (h2 + c) & 0xffffffff;
    h3 = (h3 + d) & 0xffffffff;
    h4 = (h4 + e) & 0xffffffff;
    h5 = (h5 + f) & 0xffffffff;
    h6 = (h6 + g) & 0xffffffff;
    h7 = (h7 + h) & 0xffffffff;
  }

  final digest = Uint8List(32);
  final words = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (var i = 0; i < 8; i++) {
    final v = words[i];
    digest[i * 4] = (v >>> 24) & 0xff;
    digest[i * 4 + 1] = (v >>> 16) & 0xff;
    digest[i * 4 + 2] = (v >>> 8) & 0xff;
    digest[i * 4 + 3] = v & 0xff;
  }
  return digest;
}

/// Encodes bytes as lowercase hexadecimal.
String bytesToHex(List<int> bytes) {
  final out = StringBuffer();
  for (final b in bytes) {
    out.write((b & 0xff).toRadixString(16).padLeft(2, '0'));
  }
  return out.toString();
}

/// Lowercase SHA-256 hex digest of [data].
String sha256Hex(List<int> data) => bytesToHex(sha256Bytes(data));

// ---------------------------------------------------------------------------
// Formatting helpers (exact integer math, zero double)
// ---------------------------------------------------------------------------

/// Formats atomic units (8 decimal places) with exact asset ticker, e.g.
/// `250000000, PayAsset.susdt` -> `"2.5 sUSDT"`.
String formatAtomicAmount(BigInt atomic, PayAsset asset) {
  final neg = atomic.isNegative;
  final abs = neg ? -atomic : atomic;
  final whole = abs ~/ _atomicPerUnit;
  final frac = abs % _atomicPerUnit;
  final sign = neg ? '-' : '';
  if (frac == BigInt.zero) {
    return '$sign$whole ${asset.token}';
  }
  var fracStr = frac.toString().padLeft(8, '0');
  while (fracStr.endsWith('0')) {
    fracStr = fracStr.substring(0, fracStr.length - 1);
  }
  return '$sign$whole.$fracStr ${asset.token}';
}

/// Formats basis points as an exact percentage string without floating point:
/// `50 -> "0.5%"`, `100 -> "1%"`, `125 -> "1.25%"`, `1000 -> "10%"`.
String formatBpsPercent(int bps) {
  if (bps < 0 || bps > 10000) {
    throw ArgumentError('bps out of range 0..=10000: $bps');
  }
  final whole = bps ~/ 100;
  final frac = bps % 100;
  if (frac == 0) return '$whole%';
  if (frac % 10 == 0) return '$whole.${frac ~/ 10}%';
  return '$whole.${frac.toString().padLeft(2, '0')}%';
}

// ---------------------------------------------------------------------------
// Canonical scalar, pubkey, DER signature, onion, & address validators
// ---------------------------------------------------------------------------

bool _isCanonicalDecimalInt(String s) {
  if (s.isEmpty) return false;
  if (s.length > 1 && s.codeUnitAt(0) == 0x30) return false;
  for (var i = 0; i < s.length; i++) {
    final c = s.codeUnitAt(i);
    if (c < 0x30 || c > 0x39) return false;
  }
  return true;
}

BigInt _parseCanonicalAmount(String raw, String field) {
  if (!_isCanonicalDecimalInt(raw)) {
    throw FormatException('$field must be a canonical decimal integer: $raw');
  }
  final v = BigInt.parse(raw);
  if (v <= BigInt.zero) {
    throw FormatException('$field must be greater than zero');
  }
  if (v > kMaxI64) {
    throw FormatException('$field exceeds i64::MAX atomic units');
  }
  return v;
}

int _parseCanonicalSmallInt(
  String raw,
  String field, {
  required int min,
  required int max,
}) {
  if (!_isCanonicalDecimalInt(raw)) {
    throw FormatException('$field must be a canonical decimal integer: $raw');
  }
  final v = BigInt.parse(raw);
  if (v < BigInt.from(min) || v > BigInt.from(max)) {
    throw FormatException('$field out of range $min..=$max: $raw');
  }
  return v.toInt();
}

bool isLowercaseHex(String s) {
  if (s.isEmpty || s.length.isOdd) return false;
  for (var i = 0; i < s.length; i++) {
    final c = s.codeUnitAt(i);
    final digit = c >= 0x30 && c <= 0x39;
    final lower = c >= 0x61 && c <= 0x66;
    if (!digit && !lower) return false;
  }
  return true;
}

Uint8List _decodeCanonicalHex(String raw, String field) {
  if (!isLowercaseHex(raw)) {
    throw FormatException('Non-canonical hex in commerce URI param "$field"');
  }
  final out = Uint8List(raw.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(raw.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

bool _isValidToken(String s, int maxLen) {
  if (s.isEmpty || s.length > maxLen) return false;
  for (var i = 0; i < s.length; i++) {
    final b = s.codeUnitAt(i);
    final ok = (b >= 0x30 && b <= 0x39) ||
        (b >= 0x41 && b <= 0x5a) ||
        (b >= 0x61 && b <= 0x7a) ||
        b == 0x2d || // -
        b == 0x5f || // _
        b == 0x2e || // .
        b == 0x3a; // :
    if (!ok) return false;
  }
  return true;
}

/// Validates a 33-byte compressed secp256k1 public key encoded as 66 lowercase
/// hex chars starting with `02` or `03` whose x-coordinate lies on
/// `y^2 = x^3 + 7 (mod p)`.
void validateCompressedPubkeyHex(String hex, String field) {
  if (hex.length != 66 || !isLowercaseHex(hex)) {
    throw FormatException('$field must be 66 lowercase hex chars (33 bytes)');
  }
  final prefix = hex.substring(0, 2);
  if (prefix != '02' && prefix != '03') {
    throw FormatException(
        '$field must start with 02 or 03 compressed pubkey prefix');
  }
  final x = BigInt.parse(hex.substring(2), radix: 16);
  if (x >= _secp256k1P) {
    throw FormatException('$field x-coordinate >= secp256k1 field prime');
  }
  final rhs = (x.modPow(BigInt.from(3), _secp256k1P) + BigInt.from(7)) %
      _secp256k1P;
  final y = rhs.modPow(_secp256k1SqrtExp, _secp256k1P);
  if ((y * y) % _secp256k1P != rhs) {
    throw FormatException('$field is not a valid point on secp256k1');
  }
}

BigInt _bytesToBigInt(List<int> bytes) {
  var acc = BigInt.zero;
  for (final b in bytes) {
    acc = (acc << 8) | BigInt.from(b & 0xff);
  }
  return acc;
}

/// Validates a strict BIP-66 low-S DER-encoded ECDSA signature hex string.
void validateDerSignatureHex(String hex, {String field = 'sig'}) {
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
  if (rLen > 1 && rBytes[0] == 0x00 && (rBytes[1] & 0x80) == 0) {
    throw FormatException('$field non-minimal DER padding in r');
  }
  final r = _bytesToBigInt(rBytes);
  if (r <= BigInt.zero || r >= _secp256k1N) {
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
  if (sLen > 1 && sBytes[0] == 0x00 && (sBytes[1] & 0x80) == 0) {
    throw FormatException('$field non-minimal DER padding in s');
  }
  final s = _bytesToBigInt(sBytes);
  if (s <= BigInt.zero || s > _secp256k1HalfN) {
    throw FormatException('$field DER s must satisfy low-S (1..=n/2)');
  }
}

/// Validates a Tor v3 `.onion:port` endpoint: 56 lowercase base32 chars,
/// `.onion:`, and canonical port in `1..=65535`.
bool isValidOnionEndpoint(String s) {
  const suffix = '.onion:';
  final idx = s.indexOf(suffix);
  if (idx < 0 || s.indexOf(suffix, idx + 1) != -1) return false;
  final host = s.substring(0, idx);
  final portStr = s.substring(idx + suffix.length);
  if (host.length != 56) return false;
  for (var i = 0; i < host.length; i++) {
    final c = host.codeUnitAt(i);
    final lower = c >= 0x61 && c <= 0x7a;
    final base32Digit = c >= 0x32 && c <= 0x37;
    if (!lower && !base32Digit) return false;
  }
  if (!_isCanonicalDecimalInt(portStr)) return false;
  final port = BigInt.parse(portStr);
  return port >= BigInt.one && port <= BigInt.from(65535);
}

const String _bech32Charset = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

bool _validBech32Data(String lower, int dataStart) {
  if (dataStart >= lower.length) return false;
  for (var i = dataStart; i < lower.length; i++) {
    if (!_bech32Charset.contains(lower[i])) return false;
  }
  return true;
}

/// Validates a Bitcoin / Mastercoin Bech32 or Base58 payout address using the
/// same conventions as [parseMastercoinUri], rejecting both mainnet and testnet
/// Exodus addresses and enforcing network parity when [network] is provided.
String validateRecipientAddress(
  String address, {
  CommerceNetwork? network,
  String field = 'recipient',
}) {
  if (address.isEmpty || address.length > 128) {
    throw FormatException('$field must be 1..128 characters');
  }
  for (var i = 0; i < address.length; i++) {
    final c = address.codeUnitAt(i);
    if (c <= 0x20 || c >= 0x7f) {
      throw FormatException('$field must be printable ASCII without spaces');
    }
  }
  if (address == kMainnetExodusAddress || address == kTestnetExodusAddress) {
    throw const FormatException(
      'Exodus address cannot be used as a Class C payment recipient',
    );
  }

  final lower = address.toLowerCase();
  String inferred;
  if (lower.startsWith('bc1q') || lower.startsWith('bc1p')) {
    if (address != lower && address != address.toUpperCase()) {
      throw const FormatException('Mixed-case Bech32/Bech32m address rejected');
    }
    if (address.length < 42 || address.length > 90 || !_validBech32Data(lower, 3)) {
      throw const FormatException('Invalid mainnet Bech32 address');
    }
    inferred = 'mainnet';
  } else if (lower.startsWith('tb1q') || lower.startsWith('tb1p')) {
    if (address != lower && address != address.toUpperCase()) {
      throw const FormatException('Mixed-case Bech32/Bech32m address rejected');
    }
    if (address.length < 42 || address.length > 90 || !_validBech32Data(lower, 3)) {
      throw const FormatException('Invalid testnet/signet Bech32 address');
    }
    inferred = 'testnet_or_signet';
  } else if (lower.startsWith('bcrt1q') || lower.startsWith('bcrt1p')) {
    if (address != lower && address != address.toUpperCase()) {
      throw const FormatException('Mixed-case Bech32/Bech32m address rejected');
    }
    if (address.length < 44 || address.length > 90 || !_validBech32Data(lower, 5)) {
      throw const FormatException('Invalid regtest Bech32 address');
    }
    inferred = 'regtest';
  } else if (RegExp(r'^[13][1-9A-HJ-NP-Za-km-z]{25,34}$').hasMatch(address)) {
    inferred = 'mainnet';
  } else if (RegExp(r'^[mn2][1-9A-HJ-NP-Za-km-z]{25,34}$').hasMatch(address)) {
    inferred = 'testnet_or_signet';
  } else {
    throw FormatException('Unsupported or malformed $field address: $address');
  }

  if (network != null) {
    final matches = switch (network) {
      CommerceNetwork.mainnet => inferred == 'mainnet',
      CommerceNetwork.signet => inferred == 'testnet_or_signet',
      CommerceNetwork.regtest =>
        inferred == 'regtest' || inferred == 'testnet_or_signet',
    };
    if (!matches) {
      throw FormatException(
        '$field address network ($inferred) mismatches expected network (${network.token})',
      );
    }
  }
  return address;
}

// ---------------------------------------------------------------------------
// Commerce Link checksum, signing digest, builder & parser
// ---------------------------------------------------------------------------

/// Computes the 4-byte (8 lowercase hex) URI checksum matching
/// `CommercePaymentLink::uri_checksum` in `commerce_link.rs`:
/// `SHA256("Mastercoin:CommerceLinkCS:v1\0" || uriBeforeCs)[0..4]`.
String commerceLinkChecksumHex(String uriBeforeCs) {
  final pre = <int>[
    ...utf8.encode(_kCommerceUriCsDomain),
    ...utf8.encode(uriBeforeCs),
  ];
  return bytesToHex(sha256Bytes(pre).sublist(0, 4));
}

void _pushU16Be(List<int> out, int v) {
  out.add((v >> 8) & 0xff);
  out.add(v & 0xff);
}

void _pushU32Be(List<int> out, int v) {
  out.add((v >>> 24) & 0xff);
  out.add((v >>> 16) & 0xff);
  out.add((v >>> 8) & 0xff);
  out.add(v & 0xff);
}

void _pushU64Be(List<int> out, BigInt v) {
  for (var shift = 56; shift >= 0; shift -= 8) {
    out.add(((v >> shift) & BigInt.from(0xff)).toInt());
  }
}

void _pushU128Be(List<int> out, BigInt v) {
  for (var shift = 120; shift >= 0; shift -= 8) {
    out.add(((v >> shift) & BigInt.from(0xff)).toInt());
  }
}

/// Validates all semantic & cryptographic-format invariants of [link]
/// (matching `CommercePaymentLink::validate_fields` in `commerce_link.rs`).
void validateCommerceLinkFields(
  CommerceLink link, {
  bool requireSignature = true,
}) {
  validateCompressedPubkeyHex(link.sellerPubkeyHex, 'pk');
  if (link.amountAtomic <= BigInt.zero || link.amountAtomic > kMaxI64) {
    throw const FormatException('amt out of range 1..=9223372036854775807');
  }
  if (link.acceptedRails.isEmpty ||
      link.acceptedRails.length > kMaxAcceptedRails) {
    throw const FormatException('rails must contain 1..=16 entries');
  }
  final seenRails = <String>{};
  for (final rail in link.acceptedRails) {
    if (!_isValidToken(rail, 32)) {
      throw FormatException('Invalid rail token: $rail');
    }
    if (!seenRails.add(rail)) {
      throw FormatException('Duplicate rail token: $rail');
    }
  }
  if (link.expiresAtUnix < 1 || link.expiresAtUnix > kMaxCommerceExpUnix) {
    throw const FormatException('exp out of range 1..=4102444800');
  }
  if (link.privateOnion != null && !isValidOnionEndpoint(link.privateOnion!)) {
    throw FormatException(
        'onion must be a valid 56-char Tor v3 .onion:port: ${link.privateOnion}');
  }
  if (link.memoHashHex != null) {
    if (link.memoHashHex!.length != 64 || !isLowercaseHex(link.memoHashHex!)) {
      throw const FormatException(
          'memo must be exactly 64 lowercase hex chars (32 bytes)');
    }
  }
  if (link.kind == CommerceLinkKind.escrow) {
    final terms = link.escrowTerms;
    if (terms == null) {
      throw const FormatException('escrow links require escrowTerms');
    }
    validateCompressedPubkeyHex(terms.arbiterPubkeyHex, 'arb');
    if (terms.arbiterPubkeyHex == link.sellerPubkeyHex) {
      throw const FormatException(
          'arb must be distinct from pk (self-arbitration rejected)');
    }
    if (terms.timeoutBlocks < kEscrowTimeoutMinBlocks ||
        terms.timeoutBlocks > kEscrowTimeoutMaxBlocks) {
      throw FormatException(
          'to out of range $kEscrowTimeoutMinBlocks..=$kEscrowTimeoutMaxBlocks');
    }
    if (terms.arbiterFeeBps < 0 || terms.arbiterFeeBps > kMaxArbiterFeeBps) {
      throw const FormatException('fee exceeds 10% cap (0..=1000 bps)');
    }
  } else if (link.escrowTerms != null) {
    throw const FormatException('pay links must not carry escrowTerms');
  }
  if (requireSignature) {
    validateDerSignatureHex(link.signatureHex, field: 'sig');
  }
}

/// Computes the canonical 32-byte domain-separated signing digest matching
/// `CommercePaymentLink::signing_digest` in `commerce_link.rs`.
Uint8List commerceLinkSigningDigest(CommerceLink link) {
  validateCommerceLinkFields(link, requireSignature: false);
  final pre = <int>[];
  pre.addAll(utf8.encode(_kCommerceLinkDomain));
  pre.add(link.kind.tagByte);
  pre.addAll(_decodeCanonicalHex(link.sellerPubkeyHex, 'pk'));

  final assetBytes = utf8.encode(link.asset.token);
  _pushU16Be(pre, assetBytes.length);
  pre.addAll(assetBytes);

  _pushU128Be(pre, link.amountAtomic);

  final netBytes = utf8.encode(link.network.token);
  _pushU16Be(pre, netBytes.length);
  pre.addAll(netBytes);

  _pushU16Be(pre, link.acceptedRails.length);
  for (final rail in link.acceptedRails) {
    final rb = utf8.encode(rail);
    _pushU16Be(pre, rb.length);
    pre.addAll(rb);
  }

  if (link.privateOnion != null) {
    pre.add(1);
    final ob = utf8.encode(link.privateOnion!);
    _pushU16Be(pre, ob.length);
    pre.addAll(ob);
  } else {
    pre.add(0);
  }

  if (link.memoHashHex != null) {
    pre.add(1);
    pre.addAll(_decodeCanonicalHex(link.memoHashHex!, 'memo'));
  } else {
    pre.add(0);
  }

  _pushU64Be(pre, BigInt.from(link.expiresAtUnix));

  if (link.escrowTerms != null) {
    final e = link.escrowTerms!;
    pre.add(1);
    pre.addAll(_decodeCanonicalHex(e.arbiterPubkeyHex, 'arb'));
    _pushU32Be(pre, e.timeoutBlocks);
    _pushU16Be(pre, e.arbiterFeeBps);
  } else {
    pre.add(0);
  }

  return sha256Bytes(pre);
}

/// Encodes [link] into the exact canonical, checksummed `mastercoin://pay?...`
/// or `mastercoin://escrow?...` URI emitted by `commerce_link.rs`.
String buildCommerceLink(CommerceLink link) {
  validateCommerceLinkFields(link, requireSignature: true);
  final body = StringBuffer()
    ..write('mastercoin://${link.kind.host}?')
    ..write('pk=${link.sellerPubkeyHex}')
    ..write('&asset=${link.asset.token}')
    ..write('&amt=${link.amountAtomic}')
    ..write('&net=${link.network.token}')
    ..write('&rails=${link.acceptedRails.join(',')}')
    ..write('&exp=${link.expiresAtUnix}');
  if (link.privateOnion != null) {
    body.write('&onion=${link.privateOnion}');
  }
  if (link.memoHashHex != null) {
    body.write('&memo=${link.memoHashHex}');
  }
  if (link.escrowTerms != null) {
    final e = link.escrowTerms!;
    body.write('&arb=${e.arbiterPubkeyHex}&to=${e.timeoutBlocks}&fee=${e.arbiterFeeBps}');
  }
  body.write('&sig=${link.signatureHex}');
  final withoutCs = body.toString();
  final cs = commerceLinkChecksumHex(withoutCs);
  final uri = '$withoutCs&cs=$cs';
  if (uri.length > kMaxCommerceUriLength) {
    throw const FormatException('Commerce link exceeds 2048-char limit');
  }
  return uri;
}

int? _paramRank(String k) => switch (k) {
      'pk' => 0,
      'asset' => 1,
      'amt' => 2,
      'net' => 3,
      'rails' => 4,
      'exp' => 5,
      'onion' => 6,
      'memo' => 7,
      'arb' => 8,
      'to' => 9,
      'fee' => 10,
      'sig' => 11,
      'cs' => 12,
      _ => null,
    };

/// Strictly parses, checksum-checks, expiry-checks, and optionally
/// ECDSA-verifies a canonical `mastercoin://pay?...` or
/// `mastercoin://escrow?...` URI matching `commerce_link.rs`.
CommerceLink parseCommerceLink(
  String rawUri, {
  required int nowUnix,
  CommerceSignatureVerifier? verifySignature,
}) {
  if (nowUnix < 0) {
    throw const FormatException('nowUnix must not be negative');
  }
  if (rawUri.isEmpty || rawUri.length > kMaxCommerceUriLength) {
    throw const FormatException('URI is empty or exceeds 2048-byte limit');
  }
  for (var i = 0; i < rawUri.length; i++) {
    final b = rawUri.codeUnitAt(i);
    if (b <= 0x20 || b >= 0x7f) {
      throw const FormatException(
          'Commerce URI must be printable ASCII with no whitespace');
    }
  }

  final CommerceLinkKind kind;
  final String query;
  if (rawUri.startsWith('mastercoin://pay?')) {
    kind = CommerceLinkKind.pay;
    query = rawUri.substring('mastercoin://pay?'.length);
  } else if (rawUri.startsWith('mastercoin://escrow?')) {
    kind = CommerceLinkKind.escrow;
    query = rawUri.substring('mastercoin://escrow?'.length);
  } else {
    throw const FormatException(
        'URI must start with mastercoin://pay? or mastercoin://escrow?');
  }
  if (query.isEmpty) {
    throw const FormatException('Commerce URI query must not be empty');
  }

  final csSplit = rawUri.lastIndexOf('&cs=');
  if (csSplit < 0) {
    throw const FormatException('Missing trailing &cs= checksum');
  }
  final withoutCs = rawUri.substring(0, csSplit);
  final csHex = rawUri.substring(csSplit + 4);
  if (csHex.length != 8 || !isLowercaseHex(csHex)) {
    throw const FormatException('Malformed &cs= checksum');
  }
  final expectedCs = commerceLinkChecksumHex(withoutCs);
  if (csHex != expectedCs) {
    throw const FormatException(
        'Commerce URI checksum mismatch (tampered or corrupted)');
  }

  final seen = <String>{};
  String? lastKey;
  int? lastRank;
  final params = <String, String>{};
  for (final pair in query.split('&')) {
    final eqIdx = pair.indexOf('=');
    if (eqIdx <= 0) {
      throw FormatException('Malformed query parameter: $pair');
    }
    final k = pair.substring(0, eqIdx);
    final v = pair.substring(eqIdx + 1);
    if (v.isEmpty || v.contains('=')) {
      throw FormatException('Malformed or empty value in param "$k"');
    }
    if (!seen.add(k)) {
      throw FormatException('Duplicate commerce URI param "$k"');
    }
    final rank = _paramRank(k);
    if (rank == null) {
      throw FormatException('Unknown commerce URI param "$k"');
    }
    if (lastRank != null && rank <= lastRank) {
      throw const FormatException(
          'Commerce URI params are not in canonical order');
    }
    lastRank = rank;
    lastKey = k;
    params[k] = v;
  }
  if (lastKey != 'cs') {
    throw const FormatException('Commerce URI checksum param "cs" must be last');
  }

  for (final req in const ['pk', 'asset', 'amt', 'net', 'rails', 'exp', 'sig']) {
    if (!params.containsKey(req)) {
      throw FormatException('Missing required param "$req"');
    }
  }

  final sellerPk = params['pk']!;
  validateCompressedPubkeyHex(sellerPk, 'pk');
  final asset = PayAsset.fromToken(params['asset']!);
  final amount = _parseCanonicalAmount(params['amt']!, 'amt');
  final network = CommerceNetwork.fromToken(params['net']!);

  final railsRaw = params['rails']!;
  final rails = railsRaw.split(',');
  if (rails.any((r) => r.isEmpty)) {
    throw const FormatException('Empty segment in rails list');
  }

  final exp = _parseCanonicalSmallInt(
    params['exp']!,
    'exp',
    min: 1,
    max: kMaxCommerceExpUnix,
  );
  if (nowUnix > exp) {
    throw FormatException('Commerce link expired (now=$nowUnix > exp=$exp)');
  }

  final onion = params['onion'];
  final memo = params['memo'];

  AdvertisedEscrowTerms? escrowTerms;
  if (kind == CommerceLinkKind.escrow) {
    final arb = params['arb'];
    final toRaw = params['to'];
    final feeRaw = params['fee'];
    if (arb == null || toRaw == null || feeRaw == null) {
      throw const FormatException(
          'escrow links require explicit arb, to, and fee parameters');
    }
    escrowTerms = AdvertisedEscrowTerms(
      arbiterPubkeyHex: arb,
      timeoutBlocks: _parseCanonicalSmallInt(
        toRaw,
        'to',
        min: kEscrowTimeoutMinBlocks,
        max: kEscrowTimeoutMaxBlocks,
      ),
      arbiterFeeBps: _parseCanonicalSmallInt(
        feeRaw,
        'fee',
        min: 0,
        max: kMaxArbiterFeeBps,
      ),
    );
  } else {
    if (params.containsKey('arb') ||
        params.containsKey('to') ||
        params.containsKey('fee')) {
      throw const FormatException(
          'escrow-terms params (arb/to/fee) are forbidden on mastercoin://pay');
    }
  }

  final sigHex = params['sig']!;
  final link = CommerceLink(
    kind: kind,
    sellerPubkeyHex: sellerPk,
    asset: asset,
    amountAtomic: amount,
    network: network,
    acceptedRails: List<String>.unmodifiable(rails),
    expiresAtUnix: exp,
    privateOnion: onion,
    memoHashHex: memo,
    escrowTerms: escrowTerms,
    signatureHex: sigHex,
  );

  validateCommerceLinkFields(link, requireSignature: true);
  if (verifySignature != null) {
    final digest = commerceLinkSigningDigest(link);
    if (!verifySignature(link.sellerPubkeyHex, digest, link.signatureHex)) {
      throw const FormatException('Commerce link ECDSA signature invalid');
    }
  }
  if (buildCommerceLink(link) != rawUri) {
    throw const FormatException('Non-canonical commerce URI');
  }
  return link;
}

/// Non-throwing variant of [parseCommerceLink].
CommerceLink? tryParseCommerceLink(
  String rawUri, {
  required int nowUnix,
  CommerceSignatureVerifier? verifySignature,
}) {
  try {
    return parseCommerceLink(
      rawUri,
      nowUnix: nowUnix,
      verifySignature: verifySignature,
    );
  } on FormatException {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Trust Strip (asset-aware high-ticket threshold)
// ---------------------------------------------------------------------------

/// Deterministically graduates a merchant into a Trust Strip verdict.
///
/// Established = (`wotVouches >= 3 && verifiedReceipts >= 10`), or an MSC
/// badge with (`wotVouches >= 2 && verifiedReceipts >= 10`). Known = at least
/// one vouch, at least five verified receipts, or a badge. Escrow / Buyer
/// Protection is recommended for any non-established merchant and for any
/// high-ticket trade (asset-aware threshold via [highTicketThresholdFor]).
TrustStrip evaluateTrustStrip(
  MerchantTrustInput input, {
  required BigInt amountAtomic,
  required PayAsset asset,
  int? advertisedFeeBps,
  int? advertisedTimeoutBlocks,
}) {
  if (input.wotVouches < 0 || input.verifiedReceipts < 0) {
    throw ArgumentError('Trust inputs must not be negative');
  }
  if (amountAtomic < BigInt.zero) {
    throw ArgumentError('amountAtomic must not be negative');
  }
  if (advertisedFeeBps != null &&
      (advertisedFeeBps < 0 || advertisedFeeBps > kMaxArbiterFeeBps)) {
    throw ArgumentError(
        'advertisedFeeBps out of range 0..=$kMaxArbiterFeeBps');
  }
  if (advertisedTimeoutBlocks != null &&
      (advertisedTimeoutBlocks < kEscrowTimeoutMinBlocks ||
          advertisedTimeoutBlocks > kEscrowTimeoutMaxBlocks)) {
    throw ArgumentError(
        'advertisedTimeoutBlocks out of range $kEscrowTimeoutMinBlocks..=$kEscrowTimeoutMaxBlocks');
  }

  final threshold = highTicketThresholdFor(asset);
  final isHighTicket = amountAtomic >= threshold;
  final established = (input.wotVouches >= 3 && input.verifiedReceipts >= 10) ||
      (input.hasMscBadge &&
          input.wotVouches >= 2 &&
          input.verifiedReceipts >= 10);
  final known = established ||
      input.wotVouches >= 1 ||
      input.verifiedReceipts >= 5 ||
      input.hasMscBadge;
  final tier = established
      ? TrustTier.established
      : known
          ? TrustTier.known
          : TrustTier.unknown;
  final protection = tier != TrustTier.established || isHighTicket;
  final effectiveFeeBps =
      advertisedFeeBps ?? (protection ? kDefaultBuyerProtectionFeeBps : 0);
  final effectiveDays = advertisedTimeoutBlocks != null
      ? (advertisedTimeoutBlocks / 144).ceil()
      : (protection ? kDefaultBuyerProtectionAutoRefundDays : 0);

  final label = advertisedFeeBps != null
      ? 'Escrow terms +${formatBpsPercent(effectiveFeeBps)} · ${advertisedTimeoutBlocks ?? 1008} blocks'
      : protection
          ? 'Buyer Protection recommended (+${formatBpsPercent(effectiveFeeBps)} typical · request escrow link)'
          : kPayDirectLabel;

  final reasons = <String>[
    if (tier == TrustTier.established)
      'Established vendor: ${input.wotVouches} network vouches, '
          '${input.verifiedReceipts} verified receipts'
    else if (tier == TrustTier.known)
      'Known merchant: ${input.wotVouches} network vouches, '
          '${input.verifiedReceipts} verified receipts'
    else
      'Unknown merchant: ${input.wotVouches} network vouches, '
          '${input.verifiedReceipts} verified receipts',
    if (input.hasMscBadge) 'MSC badge held',
    if (isHighTicket)
      'High-ticket trade (>= ${formatAtomicAmount(threshold, asset)})',
    if (protection)
      'Escrow / Buyer Protection recommended'
    else
      'Direct payment recommended',
  ];

  return TrustStrip(
    tier: tier,
    buyerProtectionRecommended: protection,
    protectionFeeBps: protection || advertisedFeeBps != null ? effectiveFeeBps : 0,
    autoRefundDays: protection || advertisedTimeoutBlocks != null ? effectiveDays : 0,
    isHighTicket: isHighTicket,
    highTicketThresholdAtomic: threshold,
    asset: asset,
    label: label,
    reasons: reasons,
  );
}

/// Buyer-protection fee in atomic units: `amount * bps / 10000`, floored.
/// Enforces the 10% (`kMaxArbiterFeeBps = 1000`) protocol cap.
BigInt buyerProtectionFeeAtomic(
  BigInt amountAtomic, {
  int feeBps = kDefaultBuyerProtectionFeeBps,
}) {
  if (amountAtomic < BigInt.zero || amountAtomic > kMaxI64) {
    throw ArgumentError('amountAtomic out of range 0..=i64::MAX');
  }
  if (feeBps < 0 || feeBps > kMaxArbiterFeeBps) {
    throw ArgumentError('feeBps out of range 0..=$kMaxArbiterFeeBps');
  }
  return (amountAtomic * BigInt.from(feeBps)) ~/ _tenThousand;
}

/// Builds a checked checkout quote.
///
/// Security invariants:
/// 1. Direct-pay links (`mastercoin://pay`) CANNOT enable `buyerProtection`
///    (they carry no arbiter/escrow terms).
/// 2. Escrow links (`mastercoin://escrow`) MUST keep `buyerProtection == true`
///    and carry valid `escrowTerms` with `feeBps <= 1000`.
/// 3. `settlementAmountAtomic + protectionFeeAtomic` and converted
///    `payTotalAtomic` must never exceed `kMaxI64` (`i64::MAX`).
/// 4. Cross-asset funding (`payWith != link.asset`) requires an explicit,
///    matching [SwapRateQuote] with positive `BigInt` numerator/denominator so
///    assets are never conflated 1:1.
CheckoutQuote quoteCheckout(CheckoutDraft draft) {
  final link = draft.link;
  validateCommerceLinkFields(link, requireSignature: false);

  final int feeBps;
  if (link.kind == CommerceLinkKind.escrow) {
    if (!draft.buyerProtection) {
      throw ArgumentError(
          'Escrow links require buyerProtection=true (cannot strip advertised escrow terms)');
    }
    feeBps = link.escrowTerms!.arbiterFeeBps;
  } else {
    if (draft.buyerProtection) {
      throw ArgumentError(
          'Buyer Protection requires a mastercoin://escrow link with valid arbiter terms');
    }
    feeBps = 0;
  }

  final amount = link.amountAtomic;
  final fee = draft.buyerProtection
      ? buyerProtectionFeeAtomic(amount, feeBps: feeBps)
      : BigInt.zero;
  final settlementTotal = amount + fee;
  if (settlementTotal > kMaxI64) {
    throw RangeError('Checkout settlement total exceeds i64::MAX atomic units');
  }

  final BigInt payTotal;
  if (draft.payWith == link.asset) {
    if (draft.swapQuote != null) {
      throw ArgumentError(
          'swapQuote must not be provided when payWith matches settlement asset');
    }
    payTotal = settlementTotal;
  } else {
    final sq = draft.swapQuote;
    if (sq == null) {
      throw ArgumentError(
        'Cross-asset checkout (${draft.payWith.token} -> ${link.asset.token}) '
        'requires an explicit SwapRateQuote',
      );
    }
    if (sq.settlementAsset != link.asset || sq.payAsset != draft.payWith) {
      throw ArgumentError(
        'SwapRateQuote (${sq.settlementAsset.token}->${sq.payAsset.token}) '
        'does not match checkout (${link.asset.token}->${draft.payWith.token})',
      );
    }
    if (sq.numerator <= BigInt.zero || sq.denominator <= BigInt.zero) {
      throw ArgumentError(
          'SwapRateQuote numerator and denominator must be > 0');
    }
    // Ceiling division ensures buyer funding never underpays the invoice.
    payTotal = (settlementTotal * sq.numerator + sq.denominator - BigInt.one) ~/
        sq.denominator;
    if (payTotal <= BigInt.zero || payTotal > kMaxI64) {
      throw RangeError('Converted payment total out of range 1..=i64::MAX');
    }
  }

  return CheckoutQuote(
    settlementAsset: link.asset,
    settlementAmountAtomic: amount,
    protectionFeeAtomic: fee,
    protectionFeeBps: feeBps,
    settlementTotalAtomic: settlementTotal,
    payWith: draft.payWith,
    payTotalAtomic: payTotal,
    buyerProtection: draft.buyerProtection,
    swapQuote: draft.swapQuote,
  );
}

/// Creates a 45-minute Undo Window hold starting at [now].
UndoHold startUndoHold({
  required UndoHoldDirection direction,
  required BigInt amountAtomic,
  required DateTime now,
}) {
  if (amountAtomic <= BigInt.zero || amountAtomic > kMaxI64) {
    throw ArgumentError('Held amount must be in 1..=i64::MAX');
  }
  return UndoHold(
    direction: direction,
    amountAtomic: amountAtomic,
    startedAt: now,
    state: UndoHoldState.held,
    window: kUndoWindowDuration,
  );
}

// ---------------------------------------------------------------------------
// Split payouts (BigInt conservation, zero double rounding, address hardened)
// ---------------------------------------------------------------------------

void _validateLegs(
  List<SplitLeg> legs,
  String field, {
  CommerceNetwork? network,
}) {
  if (legs.isEmpty) throw ArgumentError('$field must not be empty');
  var sum = 0;
  final seen = <String>{};
  for (final leg in legs) {
    try {
      validateRecipientAddress(leg.recipient, network: network, field: field);
    } on FormatException catch (e) {
      throw ArgumentError(e.message);
    }
    if (!seen.add(leg.recipient)) {
      throw ArgumentError('$field has a duplicate recipient: ${leg.recipient}');
    }
    if (leg.bps < 0 || leg.bps > 10000) {
      throw ArgumentError('$field bps out of range 0..=10000');
    }
    sum += leg.bps;
  }
  if (sum != 10000) {
    throw ArgumentError('$field bps must sum to exactly 10000 (got $sum)');
  }
}

/// Splits [amountAtomic] across [legs] by bps. Each leg floors; rounding dust
/// goes to the first leg with `bps > 0` (never a `0`-bps leg) so payouts always
/// sum exactly to [amountAtomic].
List<SplitPayout> splitPayout(
  BigInt amountAtomic,
  List<SplitLeg> legs, {
  CommerceNetwork? network,
}) {
  if (amountAtomic < BigInt.zero || amountAtomic > kMaxI64) {
    throw ArgumentError('amountAtomic out of range 0..=i64::MAX');
  }
  _validateLegs(legs, 'split legs', network: network);
  final payouts = <SplitPayout>[];
  var allocated = BigInt.zero;
  var dustRecipientIndex = -1;
  for (var i = 0; i < legs.length; i++) {
    final leg = legs[i];
    if (dustRecipientIndex < 0 && leg.bps > 0) {
      dustRecipientIndex = i;
    }
    final share = (amountAtomic * BigInt.from(leg.bps)) ~/ _tenThousand;
    payouts.add(SplitPayout(recipient: leg.recipient, amountAtomic: share));
    allocated += share;
  }
  final residual = amountAtomic - allocated;
  if (residual != BigInt.zero && dustRecipientIndex >= 0) {
    final target = payouts[dustRecipientIndex];
    payouts[dustRecipientIndex] = SplitPayout(
      recipient: target.recipient,
      amountAtomic: target.amountAtomic + residual,
    );
  }
  return payouts;
}

/// Chained split: splits [amountAtomic] by [primary], then splits the payout
/// of the primary leg at [secondaryLegIndex] by [secondary]. Rejects duplicate
/// recipients across the flattened result and conserves every atomic unit.
List<SplitPayout> chainedSplitPayout(
  BigInt amountAtomic,
  List<SplitLeg> primary,
  int secondaryLegIndex,
  List<SplitLeg> secondary, {
  CommerceNetwork? network,
}) {
  final first = splitPayout(amountAtomic, primary, network: network);
  if (secondaryLegIndex < 0 || secondaryLegIndex >= first.length) {
    throw RangeError.index(secondaryLegIndex, first, 'secondaryLegIndex');
  }
  final target = first[secondaryLegIndex];
  final sub = splitPayout(target.amountAtomic, secondary, network: network);

  final flattened = <SplitPayout>[
    for (var i = 0; i < first.length; i++)
      if (i == secondaryLegIndex) ...sub else first[i],
  ];
  final seen = <String>{};
  for (final p in flattened) {
    if (!seen.add(p.recipient)) {
      throw ArgumentError(
          'Chained split legs contain duplicate recipient: ${p.recipient}');
    }
  }
  return flattened;
}

// ---------------------------------------------------------------------------
// Storefront reviews (blind filter) & receipt export
// ---------------------------------------------------------------------------

/// Applies the blind-review lens. Throws [ArgumentError] on out-of-range
/// ratings (`< 1 || > 5`).
List<StorefrontReview> filterReviews(
  List<StorefrontReview> reviews,
  ReviewFilter filter,
) {
  for (final r in reviews) {
    if (r.rating < 1 || r.rating > 5) {
      throw ArgumentError('Review rating out of range 1..=5');
    }
  }
  return switch (filter) {
    ReviewFilter.myNetwork =>
      reviews.where((r) => r.inMyNetwork).toList(growable: false),
    ReviewFilter.verifiedBuyers =>
      reviews.where((r) => r.verifiedBuyer).toList(growable: false),
  };
}

/// Deterministic blinded label, e.g. `Verified Buyer · #3f9a`.
String blindedAuthorLabel(StorefrontReview review) {
  final digest = sha256Hex(utf8.encode('Mastercoin:ReviewAuthor:v1\x00${review.authorId}'));
  final tag = digest.substring(0, 4);
  return review.verifiedBuyer ? 'Verified Buyer · #$tag' : 'Buyer · #$tag';
}

/// Deterministic blinded widget key tag that never exposes raw `authorId` and
/// distinguishes multiple reviews from the same author.
String blindedReviewKeyTag(StorefrontReview review, int index) {
  final payload =
      'Mastercoin:ReviewKey:v1\x00$index\x00${review.authorId}\x00${review.createdAtUnix}\x00${review.text}';
  return '$index-${sha256Hex(utf8.encode(payload)).substring(0, 8)}';
}

/// Serializes [receipt] as deterministic JSON, emitting only [fields]
/// (emitted in canonical field order regardless of set iteration order).
/// Amounts are strings so JSON consumers never lose `BigInt` precision.
String exportReceiptJson(
  CommerceReceipt receipt, {
  Set<ReceiptField> fields = const {
    ReceiptField.orderId,
    ReceiptField.merchant,
    ReceiptField.amount,
    ReceiptField.asset,
    ReceiptField.status,
    ReceiptField.timestamp,
  },
}) {
  final out = <String, Object?>{};
  for (final field in ReceiptField.values) {
    if (!fields.contains(field)) continue;
    switch (field) {
      case ReceiptField.orderId:
        out['order_id'] = receipt.orderId;
      case ReceiptField.merchant:
        out['merchant'] = receipt.merchant;
      case ReceiptField.amount:
        out['amount_atomic'] = receipt.amountAtomic.toString();
      case ReceiptField.asset:
        out['asset'] = receipt.asset.token;
      case ReceiptField.status:
        out['status'] = receipt.status.label;
      case ReceiptField.txRef:
        if (receipt.txRefHex != null) out['tx_ref'] = receipt.txRefHex;
      case ReceiptField.timestamp:
        out['timestamp'] = receipt.timestampUnix;
    }
  }
  return jsonEncode(out);
}

// ---------------------------------------------------------------------------
// CSV export (spreadsheet formula-injection safe)
// ---------------------------------------------------------------------------

/// Neutralizes one CSV cell against formula injection:
/// 1. Checks raw leading `\t` / `\r` BEFORE collapsing/trimming.
/// 2. Collapses control/newline whitespace (`\r`, `\n`, `\t`, `\x0b`, `\x0c`)
///    to `' '`.
/// 3. Trims leading whitespace/control characters and checks whether the first
///    remaining char is `=`, `+`, `-`, `@`, or `|`.
/// 4. Prepends `'` whenever triggered, then applies RFC 4180 quoting if needed.
String sanitizeCsvCell(String raw) {
  final startsWithTabOrCr =
      raw.isNotEmpty && (raw.codeUnitAt(0) == 0x09 || raw.codeUnitAt(0) == 0x0d);
  final collapsed = raw.replaceAll(RegExp(r'[\r\n\t\x0b\x0c]'), ' ');
  final trimmed = collapsed.replaceFirst(RegExp(r'^[\s\x00-\x1f\x7f]+'), '');
  final startsFormula = trimmed.isNotEmpty &&
      const {'=', '+', '-', '@', '|'}.contains(trimmed[0]);
  var v = (startsWithTabOrCr || startsFormula) ? "'$collapsed" : collapsed;
  if (v.contains(',') || v.contains('"') || v.contains('\n') || v.contains('\r')) {
    v = '"${v.replaceAll('"', '""')}"';
  }
  return v;
}

/// Exports orders as CSV with every cell passed through [sanitizeCsvCell].
String ordersToCsv(List<CommerceOrder> orders) {
  final lines = <String>[
    'order_id,title,merchant,amount_atomic,asset,status,created_at_unix,tx_ref',
    for (final o in orders)
      [
        o.id,
        o.title,
        o.merchant,
        o.amountAtomic.toString(),
        o.asset.token,
        o.status.label,
        o.createdAtUnix.toString(),
        o.txRefHex ?? '',
      ].map(sanitizeCsvCell).join(','),
  ];
  return lines.join('\n');
}
