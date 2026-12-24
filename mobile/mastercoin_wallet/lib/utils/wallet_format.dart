/// Pure-Dart consumer-UX formatting helpers mirroring `mastercoin-desktop`
/// (PR #713): exact integer balance formatting, an address rail detector,
/// and a strict human-decimal -> atomic parser.
///
/// This library has no Flutter or FFI imports so it can be unit-tested
/// with plain `dart test` / `flutter test` offline.

/// Sending rail auto-detected from a pasted recipient address.
enum AddressRail {
  /// `msc1...` / `tmsc1...` / `rmsc1...` — Private PQ (Shielded).
  privatePq,

  /// `qs1...` / `qst1...` / `qsbt1...` — QSB (Quantum-Safe L1).
  qsb,

  /// `bc1...` / `tb1...` — public Bitcoin / Mastercoin L1.
  l1,

  /// Empty or unrecognised address.
  unknown,
}

extension AddressRailX on AddressRail {
  /// Rail identifier used by the Send estimator / FFI (`''` when unknown).
  String get railId => switch (this) {
        AddressRail.privatePq => 'shielded_pq',
        AddressRail.qsb => 'qsb_l1',
        AddressRail.l1 => 'public_l1',
        AddressRail.unknown => '',
      };

  /// Short human label for badges and chips.
  String get label => switch (this) {
        AddressRail.privatePq => 'Private PQ',
        AddressRail.qsb => 'QSB',
        AddressRail.l1 => 'L1',
        AddressRail.unknown => 'Unknown',
      };

  bool get isKnown => this != AddressRail.unknown;
}

/// Auto-detects the sending rail from a pasted recipient [address].
///
/// Matching is case-insensitive and ignores surrounding whitespace:
/// `msc1...`/`tmsc1...`/`rmsc1...` -> [AddressRail.privatePq],
/// `qs1...`/`qst1...`/`qsbt1...` -> [AddressRail.qsb],
/// `bc1...`/`tb1...` -> [AddressRail.l1]; anything else (including
/// empty input) -> [AddressRail.unknown].
AddressRail detectAddressRail(String address) {
  final low = address.trim().toLowerCase();
  if (low.isEmpty) return AddressRail.unknown;
  if (low.startsWith('rmsc1') ||
      low.startsWith('tmsc1') ||
      low.startsWith('msc1')) {
    return AddressRail.privatePq;
  }
  if (low.startsWith('qsbt1') ||
      low.startsWith('qst1') ||
      low.startsWith('qs1')) {
    return AddressRail.qsb;
  }
  if (low.startsWith('bc1') || low.startsWith('tb1')) {
    return AddressRail.l1;
  }
  return AddressRail.unknown;
}

bool _isDigits(String s) {
  for (var i = 0; i < s.length; i++) {
    final c = s.codeUnitAt(i);
    if (c < 0x30 || c > 0x39) return false;
  }
  return true;
}

/// Largest atomic value that fits a Dart (signed 64-bit) `int`.
final BigInt _maxAtomic = BigInt.from(9223372036854775807);
final BigInt _atomicPerUnit = BigInt.from(100000000);

/// Parses a human decimal amount (e.g. `"1.25"`) into atomic base units
/// (8 decimal places) using exact integer math — no floating point.
///
/// Returns `null` for empty, signed, non-numeric, or malformed input,
/// for more than 8 decimal places, and for values that would overflow
/// a signed 64-bit atomic amount.
int? tryParseDecimalToAtomic(String raw) {
  final t = raw.trim();
  if (t.isEmpty) return null;
  if (t.startsWith('-') || t.startsWith('+')) return null;
  final dot = t.indexOf('.');
  if (dot >= 0 && t.indexOf('.', dot + 1) >= 0) return null;
  final whole = dot < 0 ? t : t.substring(0, dot);
  final frac = dot < 0 ? '' : t.substring(dot + 1);
  if (whole.isEmpty && frac.isEmpty) return null;
  if (!_isDigits(whole) || !_isDigits(frac)) return null;
  if (frac.length > 8) return null;
  final wholeVal = whole.isEmpty ? BigInt.zero : BigInt.parse(whole);
  var fracVal = BigInt.zero;
  for (var i = 0; i < frac.length; i++) {
    fracVal = fracVal * BigInt.from(10) + BigInt.from(frac.codeUnitAt(i) - 0x30);
  }
  for (var i = frac.length; i < 8; i++) {
    fracVal *= BigInt.from(10);
  }
  final atomic = wholeVal * _atomicPerUnit + fracVal;
  if (atomic > _maxAtomic) return null;
  return atomic.toInt();
}

/// Throwing variant of [tryParseDecimalToAtomic].
int parseDecimalToAtomic(String raw) {
  final v = tryParseDecimalToAtomic(raw);
  if (v == null) {
    throw FormatException('invalid decimal amount', raw);
  }
  return v;
}

/// Formats atomic base units as a clean human decimal with trailing
/// fractional zeros trimmed, e.g. `125000000 -> "1.25"`,
/// `1 -> "0.00000001"`, `0 -> "0"`. Exact integer math only.
String formatAtomicHuman(int atomic) {
  var v = BigInt.from(atomic);
  final negative = v.isNegative;
  if (negative) v = -v;
  final whole = v ~/ _atomicPerUnit;
  final frac = v % _atomicPerUnit;
  final sign = negative ? '-' : '';
  if (frac == BigInt.zero) return '$sign$whole';
  var fracStr = frac.toString().padLeft(8, '0');
  while (fracStr.endsWith('0')) {
    fracStr = fracStr.substring(0, fracStr.length - 1);
  }
  return '$sign$whole.$fracStr';
}

/// Formats atomic units with a currency symbol, e.g. `"1.25 MSC"`.
String formatBalance(int atomic, String symbol) =>
    '${formatAtomicHuman(atomic)} $symbol';

/// Display metadata for a known asset id in the shielded balance map.
({String label, String symbol}) assetDisplay(String assetId) =>
    switch (assetId) {
      '0' => (label: 'Bitcoin', symbol: 'BTC/sBTC'),
      '1' => (label: 'Mastercoin', symbol: 'MSC'),
      '31' => (label: 'Tether', symbol: 'USDT'),
      _ => (label: 'Property #$assetId', symbol: 'Property #$assetId'),
    };
