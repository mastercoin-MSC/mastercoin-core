/// Pure-Dart, zero-dependency Mastercoin / BIP-21 payment URI parser with
/// adversarial parameter-pollution, Exodus-recipient, and network-mismatch
/// hardening (`BigInt`-exact 8-decimal willet math — zero IEEE-754 float drift).
///
/// Supported schemes:
/// - `mastercoin:<address>[?property=<u32>&amount=<dec>&label=<str>&message=<str>]`
/// - `bitcoin:<address>[?amount=<dec>&label=<str>&message=<str>]`
///
/// Security invariants:
/// 1. Rejects duplicate query keys (`amount=1&amount=999` parameter pollution).
/// 2. Rejects unknown BIP-21 critical `req-*` parameters.
/// 3. Rejects control characters (`\x00-\x1f`, `\x7f`), excessive field lengths,
///    scientific notation, negative/zero amounts, >8 fractional digits, and u64
///    overflow.
/// 4. Rejects Exodus addresses (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` /
///    `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`) because `omnicored` skips Exodus
///    when resolving Class C recipient outputs.
/// 5. Optionally validates expected network (`mainnet`, `testnet`, `signet`,
///    `regtest`) against address prefix so mainnet wallets never sign testnet
///    URIs (or vice versa).

const String kMainnetExodusAddress = '1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P';
const String kTestnetExodusAddress = 'mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv';
const int kMaxUriLength = 2048;
const int kMaxTextFieldLength = 256;
final BigInt kMaxU64 = (BigInt.one << 64) - BigInt.one;
final BigInt kWilletsPerUnit = BigInt.from(100000000);

enum MastercoinUriNetwork { mainnet, testnet, signet, regtest }

class ParsedMastercoinUri {
  const ParsedMastercoinUri({
    required this.scheme,
    required this.address,
    required this.inferredNetwork,
    this.propertyId,
    this.amountAtomic,
    this.label,
    this.message,
  });

  final String scheme;
  final String address;
  final String inferredNetwork; // "mainnet" | "testnet_or_signet" | "regtest"
  final int? propertyId;
  final BigInt? amountAtomic;
  final String? label;
  final String? message;
}

/// Parses a decimal string (up to 8 fractional digits, no sign, no scientific
/// notation) into an exact positive `BigInt` atomic willet count (`1..=u64::MAX`).
BigInt parseExactWillets(String raw) {
  final s = raw.trim();
  if (!RegExp(r'^\d+(?:\.\d{1,8})?$').hasMatch(s)) {
    throw FormatException('Invalid positive 8-decimal amount: $raw');
  }
  final parts = s.split('.');
  final whole = BigInt.parse(parts[0]);
  final fracStr = (parts.length == 2 ? parts[1] : '').padRight(8, '0');
  final frac = BigInt.parse(fracStr);
  final total = whole * kWilletsPerUnit + frac;
  if (total <= BigInt.zero) {
    throw const FormatException('Amount must be strictly greater than zero');
  }
  if (total > kMaxU64) {
    throw const FormatException('Amount exceeds u64::MAX atomic units');
  }
  return total;
}

String _inferAddressNetwork(String addr) {
  final lower = addr.toLowerCase();
  if (lower.startsWith('bc1q') || lower.startsWith('bc1p')) {
    if (addr != lower && addr != addr.toUpperCase()) {
      throw const FormatException('Mixed-case Bech32/Bech32m address rejected');
    }
    if (addr.length < 42 || addr.length > 90) {
      throw const FormatException('Invalid mainnet Bech32 address length');
    }
    return 'mainnet';
  }
  if (lower.startsWith('tb1q') || lower.startsWith('tb1p')) {
    if (addr != lower && addr != addr.toUpperCase()) {
      throw const FormatException('Mixed-case Bech32/Bech32m address rejected');
    }
    if (addr.length < 42 || addr.length > 90) {
      throw const FormatException('Invalid testnet/signet Bech32 address length');
    }
    return 'testnet_or_signet';
  }
  if (lower.startsWith('bcrt1q') || lower.startsWith('bcrt1p')) {
    if (addr != lower && addr != addr.toUpperCase()) {
      throw const FormatException('Mixed-case Bech32/Bech32m address rejected');
    }
    if (addr.length < 44 || addr.length > 90) {
      throw const FormatException('Invalid regtest Bech32 address length');
    }
    return 'regtest';
  }
  if (RegExp(r'^[13][1-9A-HJ-NP-Za-km-z]{25,34}$').hasMatch(addr)) {
    return 'mainnet';
  }
  if (RegExp(r'^[mn2][1-9A-HJ-NP-Za-km-z]{25,34}$').hasMatch(addr)) {
    return 'testnet_or_signet';
  }
  throw FormatException('Unsupported or malformed Bitcoin/Mastercoin address: $addr');
}

void _assertNoControlChars(String s, String field) {
  for (var i = 0; i < s.length; i++) {
    final code = s.codeUnitAt(i);
    if (code < 0x20 || code == 0x7f) {
      throw FormatException('$field contains forbidden control character');
    }
  }
}

/// Parses and validates a `mastercoin:` or `bitcoin:` payment URI.
ParsedMastercoinUri parseMastercoinUri(
  String rawUri, {
  MastercoinUriNetwork? expectedNetwork,
}) {
  if (rawUri.isEmpty || rawUri.length > kMaxUriLength) {
    throw const FormatException('URI is empty or exceeds 2048-byte limit');
  }
  _assertNoControlChars(rawUri, 'URI');
  final trimmed = rawUri.trim();
  final colonIdx = trimmed.indexOf(':');
  if (colonIdx <= 0) {
    throw const FormatException('Missing URI scheme');
  }
  final scheme = trimmed.substring(0, colonIdx).toLowerCase();
  if (scheme != 'mastercoin' && scheme != 'bitcoin') {
    throw FormatException('Unsupported URI scheme: $scheme');
  }
  final rest = trimmed.substring(colonIdx + 1);
  if (rest.startsWith('//')) {
    throw const FormatException('Authority prefix (//) is forbidden in payment URIs');
  }

  final qIdx = rest.indexOf('?');
  final address = (qIdx == -1 ? rest : rest.substring(0, qIdx)).trim();
  final rawQuery = qIdx == -1 ? '' : rest.substring(qIdx + 1);

  if (address.isEmpty) {
    throw const FormatException('Missing recipient address in URI');
  }
  if (address == kMainnetExodusAddress || address == kTestnetExodusAddress) {
    throw const FormatException(
      'Exodus address cannot be used as a Class C payment recipient',
    );
  }
  final inferredNetwork = _inferAddressNetwork(address);

  if (expectedNetwork != null) {
    final ok = switch (expectedNetwork) {
      MastercoinUriNetwork.mainnet => inferredNetwork == 'mainnet',
      MastercoinUriNetwork.testnet ||
      MastercoinUriNetwork.signet =>
        inferredNetwork == 'testnet_or_signet',
      MastercoinUriNetwork.regtest =>
        inferredNetwork == 'regtest' || inferredNetwork == 'testnet_or_signet',
    };
    if (!ok) {
      throw FormatException(
        'Address network ($inferredNetwork) mismatches expected wallet network (${expectedNetwork.name})',
      );
    }
  }

  final seenKeys = <String>{};
  int? propertyId;
  BigInt? amountAtomic;
  String? label;
  String? message;

  if (rawQuery.isNotEmpty) {
    for (final pair in rawQuery.split('&')) {
      if (pair.isEmpty) {
        throw const FormatException('Empty query segment in URI');
      }
      final eqIdx = pair.indexOf('=');
      if (eqIdx <= 0) {
        throw FormatException('Malformed query parameter: $pair');
      }
      final key = Uri.decodeQueryComponent(pair.substring(0, eqIdx));
      final val = Uri.decodeQueryComponent(pair.substring(eqIdx + 1));
      _assertNoControlChars(key, 'query key');
      _assertNoControlChars(val, 'query value');

      final keyLower = key.toLowerCase();
      if (!seenKeys.add(keyLower)) {
        throw FormatException('Duplicate query parameter rejected: $key');
      }

      if (keyLower.startsWith('req-')) {
        throw FormatException('Unsupported required BIP-21 parameter: $key');
      }

      switch (keyLower) {
        case 'property':
          if (!RegExp(r'^\d+$').hasMatch(val)) {
            throw FormatException('Invalid property ID: $val');
          }
          final pid = int.tryParse(val);
          if (pid == null || pid < 1 || pid > 0xFFFFFFFF) {
            throw FormatException('property ID out of u32 range (1..=2^32-1): $val');
          }
          propertyId = pid;
        case 'amount':
          amountAtomic = parseExactWillets(val);
        case 'label':
          if (val.length > kMaxTextFieldLength) {
            throw const FormatException('label exceeds 256 characters');
          }
          label = val;
        case 'message':
          if (val.length > kMaxTextFieldLength) {
            throw const FormatException('message exceeds 256 characters');
          }
          message = val;
        default:
          // Ignore unknown optional non-`req-*` BIP-21 metadata.
          break;
      }
    }
  }

  return ParsedMastercoinUri(
    scheme: scheme,
    address: address,
    inferredNetwork: inferredNetwork,
    propertyId: propertyId,
    amountAtomic: amountAtomic,
    label: label,
    message: message,
  );
}
