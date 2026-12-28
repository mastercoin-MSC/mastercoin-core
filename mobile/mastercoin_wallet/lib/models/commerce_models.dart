/// Commerce data model for the Mastercoin mobile Commerce Hub (Refs #806, #70).
///
/// Pure Dart: no Flutter or FFI imports, so every type here is unit-testable
/// with plain `flutter test` / `dart test` offline. All money is `BigInt`
/// atomic units (8 decimals); no `double` is used anywhere in this layer.
library;

/// Settlement / payment asset supported by Mastercoin Commerce Links.
///
/// Exact wire tokens match `rust/crates/mastercoin-escrow/src/commerce_link.rs`
/// (`"sUSDT"`, `"BTC"`, `"MSC"`). Payment rails (e.g. `msc-shielded`,
/// `btc-ln`) are carried separately in [CommerceLink.acceptedRails].
enum PayAsset {
  susdt,
  btc,
  msc;

  /// Canonical wire token used inside `mastercoin://` commerce links.
  String get token => switch (this) {
        PayAsset.susdt => 'sUSDT',
        PayAsset.btc => 'BTC',
        PayAsset.msc => 'MSC',
      };

  /// Human label for pickers and receipts.
  String get label => token;

  static PayAsset fromToken(String token) => switch (token) {
        'sUSDT' => PayAsset.susdt,
        'BTC' => PayAsset.btc,
        'MSC' => PayAsset.msc,
        _ => throw FormatException('Unknown pay asset token: $token'),
      };
}

/// Network domain matching `commerce_link.rs` (`mainnet`, `signet`, `regtest`).
enum CommerceNetwork {
  mainnet,
  signet,
  regtest;

  String get token => name;

  static CommerceNetwork fromToken(String token) => switch (token) {
        'mainnet' => CommerceNetwork.mainnet,
        'signet' => CommerceNetwork.signet,
        'regtest' => CommerceNetwork.regtest,
        _ => throw FormatException('Unsupported commerce network: $token'),
      };
}

/// Kind of commerce link: a direct payment or an escrow-terms advertisement.
enum CommerceLinkKind {
  pay,
  escrow;

  String get host => switch (this) {
        CommerceLinkKind.pay => 'pay',
        CommerceLinkKind.escrow => 'escrow',
      };

  /// Domain-separated signing tag byte matching `commerce_link.rs`.
  int get tagByte => switch (this) {
        CommerceLinkKind.pay => 1,
        CommerceLinkKind.escrow => 2,
      };

  static CommerceLinkKind fromHost(String host) => switch (host) {
        'pay' => CommerceLinkKind.pay,
        'escrow' => CommerceLinkKind.escrow,
        _ => throw FormatException('Unknown commerce link host: $host'),
      };
}

/// Proposed escrow terms advertised inside a `mastercoin://escrow?...` link.
///
/// Mirrors `AdvertisedEscrowTerms` in `commerce_link.rs`: these are proposed
/// terms signed by the seller and do not by themselves lock funds or create
/// an enforceable refund path until the buyer constructs & funds an escrow.
class AdvertisedEscrowTerms {
  const AdvertisedEscrowTerms({
    required this.arbiterPubkeyHex,
    required this.timeoutBlocks,
    required this.arbiterFeeBps,
  });

  /// 33-byte compressed secp256k1 public key (66 lowercase hex chars).
  final String arbiterPubkeyHex;

  /// Refund/dispute timeout in Bitcoin blocks (`6..=100800`).
  final int timeoutBlocks;

  /// Advertised arbiter fee in basis points (`0..=1000`, max 10%).
  final int arbiterFeeBps;

  @override
  bool operator ==(Object other) =>
      other is AdvertisedEscrowTerms &&
      other.arbiterPubkeyHex == arbiterPubkeyHex &&
      other.timeoutBlocks == timeoutBlocks &&
      other.arbiterFeeBps == arbiterFeeBps;

  @override
  int get hashCode =>
      Object.hash(arbiterPubkeyHex, timeoutBlocks, arbiterFeeBps);

  @override
  String toString() =>
      'AdvertisedEscrowTerms(arb=${arbiterPubkeyHex.substring(0, arbiterPubkeyHex.length < 10 ? arbiterPubkeyHex.length : 10)}..., '
      'to=$timeoutBlocks, fee=${arbiterFeeBps}bps)';
}

bool _listEquals(List<String> a, List<String> b) {
  if (identical(a, b)) return true;
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// A parsed, canonical `mastercoin://pay?...` / `mastercoin://escrow?...` link
/// with full wire parity to `rust/crates/mastercoin-escrow/src/commerce_link.rs`.
///
/// Canonical parameter order:
/// `pk`, `asset`, `amt`, `net`, `rails`, `exp`, `[onion]`, `[memo]`,
/// `[arb, to, fee]`, `sig`, `cs`.
class CommerceLink {
  const CommerceLink({
    required this.kind,
    required this.sellerPubkeyHex,
    required this.asset,
    required this.amountAtomic,
    required this.network,
    required this.acceptedRails,
    required this.expiresAtUnix,
    required this.signatureHex,
    this.privateOnion,
    this.memoHashHex,
    this.escrowTerms,
  });

  final CommerceLinkKind kind;

  /// Seller's 33-byte compressed secp256k1 public key (66 lowercase hex).
  final String sellerPubkeyHex;

  /// Target settlement asset (`BTC`, `MSC`, or `sUSDT`).
  final PayAsset asset;

  /// Exact requested settlement amount in atomic units (`1..=i64::MAX`).
  final BigInt amountAtomic;

  /// Network domain (`mainnet`, `signet`, `regtest`).
  final CommerceNetwork network;

  /// Accepted buyer rails (`1..=16` tokens, e.g. `['msc-shielded', 'btc-ln']`).
  final List<String> acceptedRails;

  /// Unix timestamp after which this link expires (`1..=4102444800`).
  final int expiresAtUnix;

  /// Optional Tor v3 56-char base32 `.onion:port` endpoint.
  final String? privateOnion;

  /// Optional 32-byte SHA-256 memo commitment (64 lowercase hex chars).
  final String? memoHashHex;

  /// Advertised escrow terms, present iff [kind] == [CommerceLinkKind.escrow].
  final AdvertisedEscrowTerms? escrowTerms;

  /// Strict BIP-66 low-S DER ECDSA signature hex by [sellerPubkeyHex].
  final String signatureHex;

  bool get isEscrow => kind == CommerceLinkKind.escrow;
  String? get arbiterPubkeyHex => escrowTerms?.arbiterPubkeyHex;
  int? get timeoutBlocks => escrowTerms?.timeoutBlocks;
  int? get arbiterFeeBps => escrowTerms?.arbiterFeeBps;

  @override
  bool operator ==(Object other) =>
      other is CommerceLink &&
      other.kind == kind &&
      other.sellerPubkeyHex == sellerPubkeyHex &&
      other.asset == asset &&
      other.amountAtomic == amountAtomic &&
      other.network == network &&
      _listEquals(other.acceptedRails, acceptedRails) &&
      other.expiresAtUnix == expiresAtUnix &&
      other.privateOnion == privateOnion &&
      other.memoHashHex == memoHashHex &&
      other.escrowTerms == escrowTerms &&
      other.signatureHex == signatureHex;

  @override
  int get hashCode => Object.hash(
        kind,
        sellerPubkeyHex,
        asset,
        amountAtomic,
        network,
        Object.hashAll(acceptedRails),
        expiresAtUnix,
        privateOnion,
        memoHashHex,
        escrowTerms,
        signatureHex,
      );

  @override
  String toString() =>
      'CommerceLink(${kind.host}, pk=${sellerPubkeyHex.substring(0, sellerPubkeyHex.length < 10 ? sellerPubkeyHex.length : 10)}..., '
      '${asset.token}, $amountAtomic, ${network.token})';
}

/// Trust tier graduated from a merchant's web-of-trust signals.
enum TrustTier { established, known, unknown }

/// Inputs to deterministic Trust Strip evaluation.
class MerchantTrustInput {
  const MerchantTrustInput({
    this.wotVouches = 0,
    this.verifiedReceipts = 0,
    this.hasMscBadge = false,
  });

  /// Vouches from merchants/people in the buyer's own network.
  final int wotVouches;

  /// Count of verified portable receipts the merchant has accumulated.
  final int verifiedReceipts;

  /// Whether the merchant carries an MSC badge.
  final bool hasMscBadge;

  @override
  bool operator ==(Object other) =>
      other is MerchantTrustInput &&
      other.wotVouches == wotVouches &&
      other.verifiedReceipts == verifiedReceipts &&
      other.hasMscBadge == hasMscBadge;

  @override
  int get hashCode => Object.hash(wotVouches, verifiedReceipts, hasMscBadge);
}

/// Result of Trust Strip evaluation: what the buyer sees before paying.
class TrustStrip {
  const TrustStrip({
    required this.tier,
    required this.buyerProtectionRecommended,
    required this.protectionFeeBps,
    required this.autoRefundDays,
    required this.isHighTicket,
    required this.highTicketThresholdAtomic,
    required this.asset,
    required this.label,
    required this.reasons,
  });

  final TrustTier tier;

  /// True when escrow / Buyer Protection is recommended for this merchant or
  /// ticket size.
  final bool buyerProtectionRecommended;

  /// Advertised (or typical recommended) fee in basis points when protection
  /// applies, else 0.
  final int protectionFeeBps;

  /// Approximate refund horizon in days when protection applies, else 0.
  final int autoRefundDays;

  final bool isHighTicket;
  final BigInt highTicketThresholdAtomic;
  final PayAsset asset;

  /// Human-readable recommendation summary.
  final String label;

  /// Deterministic, human-readable reasons (stable order) for the verdict.
  final List<String> reasons;
}

/// One leg of a split payout. [bps] is basis points of the whole (0..10000).
class SplitLeg {
  const SplitLeg({required this.recipient, required this.bps});

  final String recipient;
  final int bps;

  @override
  bool operator ==(Object other) =>
      other is SplitLeg && other.recipient == recipient && other.bps == bps;

  @override
  int get hashCode => Object.hash(recipient, bps);

  @override
  String toString() => 'SplitLeg($recipient, ${bps}bps)';
}

/// A computed payout for one [SplitLeg]; [amountAtomic] sums are conserved.
class SplitPayout {
  const SplitPayout({required this.recipient, required this.amountAtomic});

  final String recipient;
  final BigInt amountAtomic;

  @override
  bool operator ==(Object other) =>
      other is SplitPayout &&
      other.recipient == recipient &&
      other.amountAtomic == amountAtomic;

  @override
  int get hashCode => Object.hash(recipient, amountAtomic);

  @override
  String toString() => 'SplitPayout($recipient, $amountAtomic)';
}

/// Exact rational exchange rate for cross-asset settlement (`BigInt` only).
///
/// Converts a settlement total in [settlementAsset] to the funding amount
/// required in [payAsset] via ceiling integer division:
/// `payAtomic = ceil(settlementAtomic * numerator / denominator)`.
class SwapRateQuote {
  const SwapRateQuote({
    required this.settlementAsset,
    required this.payAsset,
    required this.numerator,
    required this.denominator,
  });

  final PayAsset settlementAsset;
  final PayAsset payAsset;
  final BigInt numerator;
  final BigInt denominator;

  @override
  bool operator ==(Object other) =>
      other is SwapRateQuote &&
      other.settlementAsset == settlementAsset &&
      other.payAsset == payAsset &&
      other.numerator == numerator &&
      other.denominator == denominator;

  @override
  int get hashCode =>
      Object.hash(settlementAsset, payAsset, numerator, denominator);

  @override
  String toString() =>
      'SwapRateQuote(${settlementAsset.token}->${payAsset.token}: $numerator/$denominator)';
}

/// Buyer-facing checkout state: what to pay, from which balance, with which
/// protections switched on, and an explicit [swapQuote] whenever
/// `payWith != link.asset`.
class CheckoutDraft {
  const CheckoutDraft({
    required this.link,
    required this.payWith,
    this.buyerProtection = false,
    this.undoWindow = false,
    this.swapQuote,
  });

  final CommerceLink link;

  /// Asset the buyer pays from. When different from [link.asset], [swapQuote]
  /// is required so cross-asset units are never conflated 1:1.
  final PayAsset payWith;

  /// Must be `true` for [CommerceLinkKind.escrow] and `false` for
  /// [CommerceLinkKind.pay] (direct-pay links carry no arbiter/escrow terms).
  final bool buyerProtection;
  final bool undoWindow;
  final SwapRateQuote? swapQuote;
}

/// Computed checkout totals. [gasBtcAtomic] is always zero: the BTC gas is
/// sponsored, which the UI shows as a `0 BTC` indicator.
class CheckoutQuote {
  const CheckoutQuote({
    required this.settlementAsset,
    required this.settlementAmountAtomic,
    required this.protectionFeeAtomic,
    required this.protectionFeeBps,
    required this.settlementTotalAtomic,
    required this.payWith,
    required this.payTotalAtomic,
    required this.buyerProtection,
    this.swapQuote,
  });

  final PayAsset settlementAsset;
  final BigInt settlementAmountAtomic;
  final BigInt protectionFeeAtomic;
  final int protectionFeeBps;
  final BigInt settlementTotalAtomic;
  final PayAsset payWith;
  final BigInt payTotalAtomic;
  final bool buyerProtection;
  final SwapRateQuote? swapQuote;

  /// Total amount debited from the buyer in [payWith] atomic units.
  BigInt get totalAtomic => payTotalAtomic;

  BigInt get gasBtcAtomic => BigInt.zero;
  bool get gasSponsored => true;
  String get gasLabel => '0 BTC · Gas sponsored';
}

/// Lifecycle of the optional 45-minute reversible Undo Window hold.
enum UndoHoldState { held, finalized, undone }

/// Direction of a held transfer from the local user's point of view.
///
/// Named [UndoHoldDirection] so it never collides with Flutter's
/// `package:flutter/services.dart` `UndoDirection`.
enum UndoHoldDirection { incoming, outgoing }

/// An unfinalized hold. While [UndoHoldState.held], funds are never
/// spendable; the UI labels the hold `Pending · Final in 45 min` (with the
/// real remaining minutes substituted as time passes).
class UndoHold {
  const UndoHold({
    required this.direction,
    required this.amountAtomic,
    required this.startedAt,
    required this.state,
    this.window = const Duration(minutes: 45),
  });

  final UndoHoldDirection direction;
  final BigInt amountAtomic;
  final DateTime startedAt;
  final UndoHoldState state;
  final Duration window;

  DateTime get finalizesAt => startedAt.add(window);

  bool isSpendableAt(DateTime now) =>
      state == UndoHoldState.finalized ||
      (state == UndoHoldState.held && !now.isBefore(finalizesAt));

  /// Whole minutes remaining, rounded up so `44:01` still reads `45 min`
  /// at creation and never reads `0 min` while still pending.
  int remainingMinutesAt(DateTime now) {
    final diff = finalizesAt.difference(now);
    if (diff.isNegative || diff == Duration.zero) return 0;
    return (diff.inSeconds + 59) ~/ 60;
  }

  String statusLabelAt(DateTime now) {
    switch (state) {
      case UndoHoldState.undone:
        return 'Undone · Funds returned';
      case UndoHoldState.finalized:
        return 'Final';
      case UndoHoldState.held:
        if (isSpendableAt(now)) return 'Final';
        return 'Pending · Final in ${remainingMinutesAt(now)} min';
    }
  }

  UndoHold advance(DateTime now) {
    if (state == UndoHoldState.held && isSpendableAt(now)) {
      return UndoHold(
        direction: direction,
        amountAtomic: amountAtomic,
        startedAt: startedAt,
        state: UndoHoldState.finalized,
        window: window,
      );
    }
    return this;
  }

  UndoHold undo(DateTime now) {
    if (state != UndoHoldState.held) {
      throw StateError('Only a held transfer can be undone (state: $state)');
    }
    if (!now.isBefore(finalizesAt)) {
      throw StateError('Undo Window has closed; the transfer is final');
    }
    return UndoHold(
      direction: direction,
      amountAtomic: amountAtomic,
      startedAt: startedAt,
      state: UndoHoldState.undone,
      window: window,
    );
  }

  @override
  bool operator ==(Object other) =>
      other is UndoHold &&
      other.direction == direction &&
      other.amountAtomic == amountAtomic &&
      other.startedAt == startedAt &&
      other.state == state &&
      other.window == window;

  @override
  int get hashCode =>
      Object.hash(direction, amountAtomic, startedAt, state, window);
}

/// Order lifecycle shown in the Order Hub timeline, in display order.
enum OrderStatus {
  paid,
  shipped,
  protected,
  delivered;

  String get label => switch (this) {
        OrderStatus.paid => 'Paid',
        OrderStatus.shipped => 'Shipped',
        OrderStatus.protected => 'Protected',
        OrderStatus.delivered => 'Delivered',
      };

  OrderStatus? get next =>
      index + 1 < OrderStatus.values.length ? OrderStatus.values[index + 1] : null;
}

/// A portable commerce order (Order Hub card + receipt source).
class CommerceOrder {
  const CommerceOrder({
    required this.id,
    required this.title,
    required this.merchant,
    required this.amountAtomic,
    required this.asset,
    required this.status,
    required this.createdAtUnix,
    this.txRefHex,
  });

  final String id;
  final String title;
  final String merchant;
  final BigInt amountAtomic;
  final PayAsset asset;
  final OrderStatus status;
  final int createdAtUnix;
  final String? txRefHex;

  CommerceOrder advance() {
    final n = status.next;
    if (n == null) {
      throw StateError('Order $id is already Delivered and cannot advance');
    }
    return CommerceOrder(
      id: id,
      title: title,
      merchant: merchant,
      amountAtomic: amountAtomic,
      asset: asset,
      status: n,
      createdAtUnix: createdAtUnix,
      txRefHex: txRefHex,
    );
  }

  @override
  bool operator ==(Object other) =>
      other is CommerceOrder &&
      other.id == id &&
      other.title == title &&
      other.merchant == merchant &&
      other.amountAtomic == amountAtomic &&
      other.asset == asset &&
      other.status == status &&
      other.createdAtUnix == createdAtUnix &&
      other.txRefHex == txRefHex;

  @override
  int get hashCode => Object.hash(
      id, title, merchant, amountAtomic, asset, status, createdAtUnix, txRefHex);
}

/// A portable storefront review. Authorship is blinded in the UI; the raw
/// [authorId] is only used locally for the My Network filter.
class StorefrontReview {
  const StorefrontReview({
    required this.authorId,
    required this.rating,
    required this.text,
    required this.verifiedBuyer,
    required this.inMyNetwork,
    required this.createdAtUnix,
  });

  final String authorId;
  final int rating; // 1..5
  final String text;
  final bool verifiedBuyer;
  final bool inMyNetwork;
  final int createdAtUnix;
}

/// Which blind-review lens the Storefront Passport filter applies.
enum ReviewFilter {
  myNetwork,
  verifiedBuyers;

  String get label => switch (this) {
        ReviewFilter.myNetwork => 'My Network',
        ReviewFilter.verifiedBuyers => 'Verified Buyers',
      };
}

/// Fields a receipt export may disclose; anything not selected is omitted.
enum ReceiptField { orderId, merchant, amount, asset, status, txRef, timestamp }

/// A verified receipt backing a [CommerceOrder], exportable as JSON with
/// selective disclosure.
class CommerceReceipt {
  const CommerceReceipt({
    required this.orderId,
    required this.merchant,
    required this.amountAtomic,
    required this.asset,
    required this.status,
    required this.timestampUnix,
    this.txRefHex,
  });

  factory CommerceReceipt.fromOrder(CommerceOrder order) => CommerceReceipt(
        orderId: order.id,
        merchant: order.merchant,
        amountAtomic: order.amountAtomic,
        asset: order.asset,
        status: order.status,
        timestampUnix: order.createdAtUnix,
        txRefHex: order.txRefHex,
      );

  final String orderId;
  final String merchant;
  final BigInt amountAtomic;
  final PayAsset asset;
  final OrderStatus status;
  final int timestampUnix;
  final String? txRefHex;
}
