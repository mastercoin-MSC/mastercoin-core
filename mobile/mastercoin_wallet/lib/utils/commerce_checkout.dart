/// Pure-Dart Commerce Link & Trust Strip engine (Refs #806, #70).
///
/// Canonical `mastercoin://pay?...` / `mastercoin://escrow?...` links,
/// deterministic Trust Strip graduation, zero-gas pay-in-anything quotes,
/// 45-minute Undo Window holds, chained split payouts with `BigInt`
/// conservation, selective-disclosure receipt JSON, and
/// spreadsheet-injection-safe CSV export.
///
/// Strictness contract (parser rejects anything non-canonical):
/// - URI is 1..2048 chars, lowercase `mastercoin://` scheme, host exactly
///   `pay` or `escrow`, no userinfo/port/path/fragment, exactly one `?`.
/// - Query keys are lowercase, unique, in alphabetical order, and drawn from
///   the known key set for the link kind; values use canonical percent
///   encoding (unreserved bytes literal, everything else `%XX` uppercase
///   hex, never `+`).
/// - Integers are canonical decimal (`0` or a non-zero digit followed by
///   digits; no sign, leading zeros, fraction, or exponent) parsed with
///   `BigInt`; amounts are `1..=u64::MAX` atomic units.
/// - Hex references are lowercase, even-length, without a `0x` prefix.
/// - Merchant endpoints, when present, are `.onion:port` v3 onion services
///   (56 lowercase base32 chars) with a canonical port in `1..=65535`.
/// - Exodus addresses are rejected as recipients (mirrors
///   [parseMastercoinUri]: `omnicored` skips Exodus for Class C outputs).
library;

import 'dart:convert';

import '../models/commerce_models.dart';
import 'msc_uri_parser.dart';

export '../models/commerce_models.dart';

const int kMaxCommerceUriLength = 2048;
const String kPayDirectLabel = 'Pay Direct · 0%';
const String kBuyerProtectionLabel =
    'Add Buyer Protection +0.5% · 7d auto-refund';
const int kBuyerProtectionFeeBps = 50;
const int kBuyerProtectionAutoRefundDays = 7;
const Duration kUndoWindowDuration = Duration(minutes: 45);

/// Amount at/above which a trade counts as high-ticket (1000 whole units).
final BigInt kHighTicketAtomic = BigInt.from(1000) * BigInt.from(100000000);

final BigInt _maxU64 = (BigInt.one << 64) - BigInt.one;
final BigInt _tenThousand = BigInt.from(10000);

const Set<String> _payKeys = {
  'amount', 'asset', 'endpoint', 'exp', 'memo', 'ref', 'to',
};
const Set<String> _escrowKeys = {
  'amount', 'arbiter', 'asset', 'endpoint', 'exp', 'fee_bps', 'memo', 'ref',
  'to',
};

// ---------------------------------------------------------------------------
// Canonical scalar validators
// ---------------------------------------------------------------------------

bool _isCanonicalDecimalInt(String s) {
  if (s.isEmpty) return false;
  if (s.length > 1 && s.codeUnitAt(0) == 0x30) return false; // leading zero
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
  if (v > _maxU64) {
    throw FormatException('$field exceeds u64::MAX atomic units');
  }
  return v;
}

int _parseCanonicalSmallInt(String raw, String field,
    {required int min, required int max}) {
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

String _requireLowercaseHex(String raw, String field) {
  if (raw.length < 8 || raw.length > 128 || !isLowercaseHex(raw)) {
    throw FormatException(
        '$field must be 8..128 chars of even-length lowercase hex');
  }
  return raw;
}

/// Validates a merchant `.onion:port` endpoint: a 56-char lowercase base32
/// v3 onion host, `.onion`, and a canonical port in `1..=65535`.
bool isValidOnionEndpoint(String s) {
  const suffix = '.onion:';
  final idx = s.indexOf(suffix);
  if (idx < 0) return false;
  final host = s.substring(0, idx);
  final portStr = s.substring(idx + suffix.length);
  if (host.length != 56) return false;
  for (var i = 0; i < host.length; i++) {
    final c = host.codeUnitAt(i);
    final lower = c >= 0x61 && c <= 0x7a;
    final base32Digit = c >= 0x32 && c <= 0x37; // '2'..'7'
    if (!lower && !base32Digit) return false;
  }
  if (!_isCanonicalDecimalInt(portStr)) return false;
  final port = BigInt.parse(portStr);
  return port >= BigInt.one && port <= BigInt.from(65535);
}

String _validateRecipient(String raw, String field) {
  if (raw.isEmpty || raw.length > 128) {
    throw FormatException('$field must be 1..128 characters');
  }
  for (var i = 0; i < raw.length; i++) {
    final c = raw.codeUnitAt(i);
    final ok = (c >= 0x30 && c <= 0x39) ||
        (c >= 0x41 && c <= 0x5a) ||
        (c >= 0x61 && c <= 0x7a) ||
        c == 0x2d || c == 0x2e || c == 0x5f; // - . _
    if (!ok) throw FormatException('$field contains a forbidden character');
  }
  if (raw == kMainnetExodusAddress || raw == kTestnetExodusAddress) {
    throw FormatException(
        'Exodus address cannot be used as a Class C payment recipient');
  }
  return raw;
}

void _assertNoControlChars(String s, String field) {
  for (var i = 0; i < s.length; i++) {
    final c = s.codeUnitAt(i);
    if (c < 0x20 || c == 0x7f) {
      throw FormatException('$field contains a forbidden control character');
    }
  }
}

// ---------------------------------------------------------------------------
// Canonical percent encoding
// ---------------------------------------------------------------------------

bool _isUnreserved(int byte) =>
    (byte >= 0x41 && byte <= 0x5a) ||
    (byte >= 0x61 && byte <= 0x7a) ||
    (byte >= 0x30 && byte <= 0x39) ||
    byte == 0x2d || byte == 0x2e || byte == 0x5f || byte == 0x7e; // - . _ ~

String _canonicalEncode(String value) {
  final out = StringBuffer();
  for (final b in utf8.encode(value)) {
    if (_isUnreserved(b)) {
      out.writeCharCode(b);
    } else {
      out.write('%');
      out.write(b.toRadixString(16).toUpperCase().padLeft(2, '0'));
    }
  }
  return out.toString();
}

String _canonicalDecode(String raw, String field) {
  final bytes = <int>[];
  var i = 0;
  while (i < raw.length) {
    final c = raw.codeUnitAt(i);
    if (c == 0x25) {
      // '%'
      if (i + 2 >= raw.length) {
        throw FormatException('$field has a truncated percent escape');
      }
      final hex = raw.substring(i + 1, i + 3);
      for (var j = 0; j < 2; j++) {
        final h = hex.codeUnitAt(j);
        final ok = (h >= 0x30 && h <= 0x39) || (h >= 0x41 && h <= 0x46);
        if (!ok) {
          throw FormatException(
              '$field percent escapes must use uppercase hex: %$hex');
        }
      }
      bytes.add(int.parse(hex, radix: 16));
      i += 3;
    } else if (_isUnreserved(c)) {
      bytes.add(c);
      i++;
    } else {
      throw FormatException(
          '$field contains a character that must be percent-encoded');
    }
  }
  final decoded = utf8.decode(bytes);
  // Re-encoding must reproduce the input byte-for-byte, otherwise the link
  // was not in canonical form (e.g. an encoded unreserved character).
  if (_canonicalEncode(decoded) != raw) {
    throw FormatException('$field is not in canonical percent-encoded form');
  }
  _assertNoControlChars(decoded, field);
  return decoded;
}

// ---------------------------------------------------------------------------
// Commerce link parser / builder
// ---------------------------------------------------------------------------

/// Builds the canonical string form of [link]; `parseCommerceLink` of the
/// result round-trips to an equal [CommerceLink].
String buildCommerceLink(CommerceLink link) {
  _validateRecipient(link.to, 'to');
  if (link.amountAtomic <= BigInt.zero || link.amountAtomic > _maxU64) {
    throw const FormatException('amount out of range 1..=u64::MAX');
  }
  if (link.kind == CommerceLinkKind.escrow) {
    if (link.arbiter == null) {
      throw const FormatException('escrow links require an arbiter');
    }
    _validateRecipient(link.arbiter!, 'arbiter');
    if (link.arbiter == link.to) {
      throw const FormatException('arbiter must differ from recipient');
    }
    final fee = link.feeBps ?? kBuyerProtectionFeeBps;
    if (fee < 0 || fee > 10000) {
      throw const FormatException('fee_bps out of range 0..=10000');
    }
  } else if (link.arbiter != null || link.feeBps != null) {
    throw const FormatException('pay links must not carry arbiter/fee_bps');
  }
  if (link.refHex != null) _requireLowercaseHex(link.refHex!, 'ref');
  if (link.endpoint != null && !isValidOnionEndpoint(link.endpoint!)) {
    throw const FormatException('endpoint must be a .onion:port endpoint');
  }
  if (link.expiresAtUnix != null && link.expiresAtUnix! <= 0) {
    throw const FormatException('exp must be a positive unix timestamp');
  }
  if (link.memo != null) {
    _assertNoControlChars(link.memo!, 'memo');
    if (link.memo!.length > 256) {
      throw const FormatException('memo exceeds 256 characters');
    }
  }

  final params = <String, String>{
    'amount': link.amountAtomic.toString(),
    'asset': link.asset.token,
    'to': link.to,
    if (link.kind == CommerceLinkKind.escrow) 'arbiter': link.arbiter!,
    if (link.kind == CommerceLinkKind.escrow)
      'fee_bps': (link.feeBps ?? kBuyerProtectionFeeBps).toString(),
    if (link.endpoint != null) 'endpoint': link.endpoint!,
    if (link.expiresAtUnix != null) 'exp': link.expiresAtUnix!.toString(),
    if (link.memo != null) 'memo': link.memo!,
    if (link.refHex != null) 'ref': link.refHex!,
  };
  final keys = params.keys.toList()..sort();
  final query =
      keys.map((k) => '$k=${_canonicalEncode(params[k]!)}').join('&');
  final uri = 'mastercoin://${link.kind.host}?$query';
  if (uri.length > kMaxCommerceUriLength) {
    throw const FormatException('Commerce link exceeds 2048-char limit');
  }
  return uri;
}

/// Parses a strict canonical commerce link. Throws [FormatException] on any
/// deviation; see the library doc comment for the full contract.
CommerceLink parseCommerceLink(String rawUri) {
  if (rawUri.isEmpty || rawUri.length > kMaxCommerceUriLength) {
    throw const FormatException('URI is empty or exceeds 2048-char limit');
  }
  _assertNoControlChars(rawUri, 'URI');
  if (rawUri != rawUri.trim() || rawUri.contains(' ')) {
    throw const FormatException('URI must not contain whitespace');
  }
  const prefix = 'mastercoin://';
  if (!rawUri.startsWith(prefix)) {
    throw const FormatException(
        'Commerce links must start with lowercase mastercoin://');
  }
  final rest = rawUri.substring(prefix.length);
  if (rest.contains('#')) {
    throw const FormatException('URI fragments are forbidden');
  }
  final qIdx = rest.indexOf('?');
  if (qIdx <= 0 || rest.indexOf('?', qIdx + 1) != -1) {
    throw const FormatException(
        'Commerce link must carry exactly one query string');
  }
  final host = rest.substring(0, qIdx);
  final kind = CommerceLinkKind.fromHost(host);
  final rawQuery = rest.substring(qIdx + 1);
  if (rawQuery.isEmpty) {
    throw const FormatException('Commerce link query must not be empty');
  }
  final allowed = kind == CommerceLinkKind.pay ? _payKeys : _escrowKeys;

  final values = <String, String>{};
  String? previousKey;
  for (final pair in rawQuery.split('&')) {
    if (pair.isEmpty) {
      throw const FormatException('Empty query segment in commerce link');
    }
    final eqIdx = pair.indexOf('=');
    if (eqIdx <= 0) {
      throw FormatException('Malformed query parameter: $pair');
    }
    final key = pair.substring(0, eqIdx);
    if (!RegExp(r'^[a-z_]+$').hasMatch(key)) {
      throw FormatException('Query keys must be lowercase: $key');
    }
    if (!allowed.contains(key)) {
      throw FormatException(
          'Unknown or kind-forbidden query parameter: $key');
    }
    if (values.containsKey(key)) {
      throw FormatException('Duplicate query parameter rejected: $key');
    }
    if (previousKey != null && key.compareTo(previousKey) <= 0) {
      throw const FormatException(
          'Query parameters must be in canonical alphabetical order');
    }
    previousKey = key;
    values[key] = _canonicalDecode(pair.substring(eqIdx + 1), key);
  }

  for (final required in const ['amount', 'asset', 'to']) {
    if (!values.containsKey(required)) {
      throw FormatException('Missing required parameter: $required');
    }
  }

  final to = _validateRecipient(values['to']!, 'to');
  final asset = PayAsset.fromToken(values['asset']!);
  final amount = _parseCanonicalAmount(values['amount']!, 'amount');

  String? arbiter;
  int? feeBps;
  if (kind == CommerceLinkKind.escrow) {
    if (!values.containsKey('arbiter')) {
      throw const FormatException('escrow links require an arbiter');
    }
    arbiter = _validateRecipient(values['arbiter']!, 'arbiter');
    if (arbiter == to) {
      throw const FormatException('arbiter must differ from recipient');
    }
    feeBps = values.containsKey('fee_bps')
        ? _parseCanonicalSmallInt(values['fee_bps']!, 'fee_bps',
            min: 0, max: 10000)
        : kBuyerProtectionFeeBps;
  }

  final memo = values['memo'];
  if (memo != null && memo.length > 256) {
    throw const FormatException('memo exceeds 256 characters');
  }
  final refHex =
      values.containsKey('ref') ? _requireLowercaseHex(values['ref']!, 'ref') : null;
  final endpoint = values['endpoint'];
  if (endpoint != null && !isValidOnionEndpoint(endpoint)) {
    throw const FormatException('endpoint must be a .onion:port endpoint');
  }
  final exp = values.containsKey('exp')
      ? _parseCanonicalSmallInt(values['exp']!, 'exp',
          min: 1, max: 4102444800)
      : null;

  return CommerceLink(
    kind: kind,
    to: to,
    asset: asset,
    amountAtomic: amount,
    memo: memo,
    refHex: refHex,
    endpoint: endpoint,
    expiresAtUnix: exp,
    arbiter: arbiter,
    feeBps: feeBps,
  );
}

/// Non-throwing variant of [parseCommerceLink].
CommerceLink? tryParseCommerceLink(String rawUri) {
  try {
    return parseCommerceLink(rawUri);
  } on FormatException {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Trust Strip
// ---------------------------------------------------------------------------

/// Deterministically graduates a merchant into a Trust Strip verdict.
///
/// Established = (vouches >= 3 and receipts >= 10), or an MSC badge with
/// (vouches >= 2 and receipts >= 10). Known = at least one vouch or at least
/// five verified receipts (or a badge alone). Buyer Protection (+0.5%, 7-day
/// auto-refund) is recommended for every non-established merchant and for
/// any high-ticket trade, established or not.
TrustStrip evaluateTrustStrip(
  MerchantTrustInput input, {
  required BigInt amountAtomic,
}) {
  if (input.wotVouches < 0 || input.verifiedReceipts < 0) {
    throw ArgumentError('Trust inputs must not be negative');
  }
  if (amountAtomic < BigInt.zero) {
    throw ArgumentError('amountAtomic must not be negative');
  }
  final isHighTicket = amountAtomic >= kHighTicketAtomic;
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
    if (isHighTicket) 'High-ticket trade (>= 1000 units)',
    if (protection)
      'Buyer Protection recommended'
    else
      'Direct payment recommended',
  ];

  return TrustStrip(
    tier: tier,
    buyerProtectionRecommended: protection,
    protectionFeeBps: protection ? kBuyerProtectionFeeBps : 0,
    autoRefundDays: protection ? kBuyerProtectionAutoRefundDays : 0,
    isHighTicket: isHighTicket,
    label: protection ? kBuyerProtectionLabel : kPayDirectLabel,
    reasons: reasons,
  );
}

/// Buyer-protection fee in atomic units: `amount * bps / 10000`, floored.
/// Exact `BigInt` math; the remainder stays with the buyer/seller split as
/// computed by the caller, never rounded through a `double`.
BigInt buyerProtectionFeeAtomic(BigInt amountAtomic, {int feeBps = 50}) {
  if (amountAtomic < BigInt.zero) {
    throw ArgumentError('amountAtomic must not be negative');
  }
  if (feeBps < 0 || feeBps > 10000) {
    throw ArgumentError('feeBps out of range 0..=10000');
  }
  return (amountAtomic * BigInt.from(feeBps)) ~/ _tenThousand;
}

/// Builds a checkout quote. BTC gas is always sponsored, hence `0 BTC`.
CheckoutQuote quoteCheckout(CheckoutDraft draft) {
  final amount = draft.link.amountAtomic;
  final fee = draft.buyerProtection
      ? buyerProtectionFeeAtomic(amount,
          feeBps: draft.link.feeBps ?? kBuyerProtectionFeeBps)
      : BigInt.zero;
  return CheckoutQuote(
    settlementAmountAtomic: amount,
    protectionFeeAtomic: fee,
    totalAtomic: amount + fee,
    payWith: draft.payWith,
    buyerProtection: draft.buyerProtection,
  );
}

/// Creates a 45-minute Undo Window hold starting at [now].
UndoHold startUndoHold({
  required UndoDirection direction,
  required BigInt amountAtomic,
  required DateTime now,
}) {
  if (amountAtomic <= BigInt.zero) {
    throw ArgumentError('Held amount must be greater than zero');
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
// Split payouts (BigInt conservation, zero double rounding)
// ---------------------------------------------------------------------------

void _validateLegs(List<SplitLeg> legs, String field) {
  if (legs.isEmpty) throw ArgumentError('$field must not be empty');
  var sum = 0;
  final seen = <String>{};
  for (final leg in legs) {
    if (leg.recipient.isEmpty) {
      throw ArgumentError('$field recipient must not be empty');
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

/// Splits [amountAtomic] across [legs] by bps. Each leg floors; the residual
/// atomic units go to the first leg so payouts always sum to the input.
List<SplitPayout> splitPayout(BigInt amountAtomic, List<SplitLeg> legs) {
  if (amountAtomic < BigInt.zero) {
    throw ArgumentError('amountAtomic must not be negative');
  }
  _validateLegs(legs, 'split legs');
  final payouts = <SplitPayout>[];
  var allocated = BigInt.zero;
  for (final leg in legs) {
    final share = (amountAtomic * BigInt.from(leg.bps)) ~/ _tenThousand;
    payouts.add(SplitPayout(recipient: leg.recipient, amountAtomic: share));
    allocated += share;
  }
  final residual = amountAtomic - allocated;
  if (residual != BigInt.zero) {
    final first = payouts.first;
    payouts[0] = SplitPayout(
      recipient: first.recipient,
      amountAtomic: first.amountAtomic + residual,
    );
  }
  return payouts;
}

/// Chained split: splits [amountAtomic] by [primary], then splits the payout
/// of the primary leg at [secondaryLegIndex] by [secondary]. The flattened
/// result still sums exactly to [amountAtomic].
List<SplitPayout> chainedSplitPayout(
  BigInt amountAtomic,
  List<SplitLeg> primary,
  int secondaryLegIndex,
  List<SplitLeg> secondary,
) {
  final first = splitPayout(amountAtomic, primary);
  if (secondaryLegIndex < 0 || secondaryLegIndex >= first.length) {
    throw RangeError.index(secondaryLegIndex, first, 'secondaryLegIndex');
  }
  final target = first[secondaryLegIndex];
  final sub = splitPayout(target.amountAtomic, secondary);
  return [
    for (var i = 0; i < first.length; i++)
      if (i == secondaryLegIndex) ...sub else first[i],
  ];
}

// ---------------------------------------------------------------------------
// Storefront reviews (blind filter) & receipt export
// ---------------------------------------------------------------------------

/// Applies the blind-review lens. My Network keeps only reviews whose author
/// is in the local network; Verified Buyers keeps only verified purchases.
/// Input order is preserved and authorship stays blinded (see
/// [blindedAuthorLabel]).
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

/// Deterministic blinded label, e.g. `Verified Buyer · #3f9a`. This is a
/// display pseudonym (FNV-1a over the author id), not a security claim.
String blindedAuthorLabel(StorefrontReview review) {
  var hash = 0x811c9dc5;
  for (final b in utf8.encode(review.authorId)) {
    hash ^= b;
    hash = (hash * 0x01000193) & 0xffffffff;
  }
  final tag = hash.toRadixString(16).padLeft(8, '0').substring(0, 4);
  return review.verifiedBuyer ? 'Verified Buyer · #$tag' : 'Buyer · #$tag';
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

/// Neutralizes one CSV cell: formula-leading cells (`=`, `+`, `-`, `@`,
/// tab, CR — including after leading spaces) are prefixed with `'`, and
/// cells needing quoting are RFC 4180 quoted with doubled quotes.
String sanitizeCsvCell(String raw) {
  var v = raw;
  final trimmedLeft = v.trimLeft();
  if (trimmedLeft.isNotEmpty) {
    final first = trimmedLeft.codeUnitAt(0);
    if (first == 0x3d || // =
        first == 0x2b || // +
        first == 0x2d || // -
        first == 0x40 || // @
        first == 0x09 ||
        first == 0x0d) {
      v = "'$v";
    }
  }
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
