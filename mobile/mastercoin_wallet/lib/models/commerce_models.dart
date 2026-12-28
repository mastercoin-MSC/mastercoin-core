/// Commerce data model for the Mastercoin mobile Commerce Hub (Refs #806, #70).
///
/// Pure Dart: no Flutter or FFI imports, so every type here is unit-testable
/// with plain `flutter test` / `dart test` offline. All money is `BigInt`
/// atomic units (8 decimals); no `double` is used anywhere in this layer.
library;

/// Asset a checkout settles in / the buyer pays from.
enum PayAsset {
  susdt,
  btc,
  msc,
  shielded;

  /// Canonical uppercase token used inside `mastercoin://` commerce links.
  String get token => switch (this) {
        PayAsset.susdt => 'SUSDT',
        PayAsset.btc => 'BTC',
        PayAsset.msc => 'MSC',
        PayAsset.shielded => 'SHIELDED',
      };

  /// Human label for pickers and receipts.
  String get label => switch (this) {
        PayAsset.susdt => 'sUSDT',
        PayAsset.btc => 'BTC',
        PayAsset.msc => 'MSC',
        PayAsset.shielded => 'Shielded balance',
      };

  static PayAsset fromToken(String token) => switch (token) {
        'SUSDT' => PayAsset.susdt,
        'BTC' => PayAsset.btc,
        'MSC' => PayAsset.msc,
        'SHIELDED' => PayAsset.shielded,
        _ => throw FormatException('Unknown pay asset token: $token'),
      };
}

/// Kind of commerce link: a direct payment or a protected escrow trade.
enum CommerceLinkKind {
  pay,
  escrow;

  String get host => switch (this) {
        CommerceLinkKind.pay => 'pay',
        CommerceLinkKind.escrow => 'escrow',
      };

  static CommerceLinkKind fromHost(String host) => switch (host) {
        'pay' => CommerceLinkKind.pay,
        'escrow' => CommerceLinkKind.escrow,
        _ => throw FormatException('Unknown commerce link host: $host'),
      };
}

/// A parsed, canonical `mastercoin://pay?...` / `mastercoin://escrow?...` link.
///
/// Amounts are atomic units. [refHex] is an optional lowercase-hex reference
/// (e.g. an invoice or receipt hash fragment); [endpoint] is an optional
/// merchant `.onion:port` contact endpoint. [arbiter] / [feeBps] are only
/// meaningful for [CommerceLinkKind.escrow] links.
class CommerceLink {
  const CommerceLink({
    required this.kind,
    required this.to,
    required this.asset,
    required this.amountAtomic,
    this.memo,
    this.refHex,
    this.endpoint,
    this.expiresAtUnix,
    this.arbiter,
    this.feeBps,
  });

  final CommerceLinkKind kind;
  final String to;
  final PayAsset asset;
  final BigInt amountAtomic;
  final String? memo;
  final String? refHex;
  final String? endpoint;
  final int? expiresAtUnix;
  final String? arbiter;
  final int? feeBps;

  @override
  bool operator ==(Object other) =>
      other is CommerceLink &&
      other.kind == kind &&
      other.to == to &&
      other.asset == asset &&
      other.amountAtomic == amountAtomic &&
      other.memo == memo &&
      other.refHex == refHex &&
      other.endpoint == endpoint &&
      other.expiresAtUnix == expiresAtUnix &&
      other.arbiter == arbiter &&
      other.feeBps == feeBps;

  @override
  int get hashCode => Object.hash(kind, to, asset, amountAtomic, memo, refHex,
      endpoint, expiresAtUnix, arbiter, feeBps);

  @override
  String toString() =>
      'CommerceLink(${kind.host}, to=$to, ${asset.token}, $amountAtomic)';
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
}

/// Result of Trust Strip evaluation: what the buyer sees before paying.
class TrustStrip {
  const TrustStrip({
    required this.tier,
    required this.buyerProtectionRecommended,
    required this.protectionFeeBps,
    required this.autoRefundDays,
    required this.isHighTicket,
    required this.label,
    required this.reasons,
  });

  final TrustTier tier;

  /// True when the UI defaults the Buyer Protection toggle on.
  final bool buyerProtectionRecommended;

  /// 50 (0.5%) when protection is recommended, else 0.
  final int protectionFeeBps;

  /// 7 when protection applies, else 0.
  final int autoRefundDays;

  final bool isHighTicket;

  /// `Pay Direct · 0%` or `Add Buyer Protection +0.5% · 7d auto-refund`.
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

/// Buyer-facing checkout state: what to pay, from which balance, with which
/// protections switched on.
class CheckoutDraft {
  const CheckoutDraft({
    required this.link,
    required this.payWith,
    this.buyerProtection = false,
    this.undoWindow = false,
  });

  final CommerceLink link;

  /// Balance the buyer pays from; may differ from the settlement asset.
  final PayAsset payWith;

  final bool buyerProtection;
  final bool undoWindow;
}

/// Computed checkout totals. [gasBtcAtomic] is always zero: the BTC gas is
/// sponsored, which the UI shows as a `0 BTC` indicator.
class CheckoutQuote {
  const CheckoutQuote({
    required this.settlementAmountAtomic,
    required this.protectionFeeAtomic,
    required this.totalAtomic,
    required this.payWith,
    required this.buyerProtection,
  });

  final BigInt settlementAmountAtomic;
  final BigInt protectionFeeAtomic;
  final BigInt totalAtomic;
  final PayAsset payWith;
  final bool buyerProtection;

  BigInt get gasBtcAtomic => BigInt.zero;
  bool get gasSponsored => true;
  String get gasLabel => '0 BTC · Gas sponsored';
}

/// Lifecycle of the optional 45-minute reversible Undo Window hold.
enum UndoHoldState { held, finalized, undone }

/// Direction of a held transfer from the local user's point of view.
enum UndoDirection { incoming, outgoing }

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

  final UndoDirection direction;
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
