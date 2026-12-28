import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mastercoin_wallet/models/commerce_models.dart';
import 'package:mastercoin_wallet/screens/checkout_screen.dart';
import 'package:mastercoin_wallet/screens/merchant_pos_screen.dart';
import 'package:mastercoin_wallet/screens/order_hub_screen.dart';
import 'package:mastercoin_wallet/utils/commerce_checkout.dart';

const _addr = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const _arbiter = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
final _onion = '${'a' * 56}.onion:9735';

CommerceLink _payLink({BigInt? amount}) => CommerceLink(
      kind: CommerceLinkKind.pay,
      to: _addr,
      asset: PayAsset.susdt,
      amountAtomic: amount ?? BigInt.from(250000000),
      memo: 'Invoice 42',
      refHex: 'deadbeefcafe1234',
    );

void main() {
  group('canonical commerce link builder/parser', () {
    test('builds canonical sorted pay link and round-trips', () {
      final uri = buildCommerceLink(_payLink());
      expect(
        uri,
        'mastercoin://pay?amount=250000000&asset=SUSDT&memo=Invoice%2042'
        '&ref=deadbeefcafe1234&to=$_addr',
      );
      final parsed = parseCommerceLink(uri);
      expect(parsed, _payLink());
      expect(buildCommerceLink(parsed), uri);
    });

    test('escrow link requires arbiter and defaults fee_bps to 50', () {
      const uri =
          'mastercoin://escrow?amount=1000&arbiter=$_arbiter&asset=MSC&to=$_addr';
      final parsed = parseCommerceLink(uri);
      expect(parsed.kind, CommerceLinkKind.escrow);
      expect(parsed.arbiter, _arbiter);
      expect(parsed.feeBps, 50);
      expect(
        buildCommerceLink(parsed),
        'mastercoin://escrow?amount=1000&arbiter=$_arbiter&asset=MSC'
        '&fee_bps=50&to=$_addr',
      );
    });

    test('accepts a valid .onion:port endpoint and exp', () {
      final uri =
          'mastercoin://pay?amount=5&asset=BTC&endpoint=$_onion&exp=1893456000&to=$_addr';
      final parsed = parseCommerceLink(uri);
      expect(parsed.endpoint, _onion);
      expect(parsed.expiresAtUnix, 1893456000);
    });

    test('tryParse returns null instead of throwing', () {
      expect(tryParseCommerceLink('https://example.com'), isNull);
      expect(tryParseCommerceLink(buildCommerceLink(_payLink())), isNotNull);
    });
  });

  group('commerce link rejection (non-canonical input)', () {
    final bad = <String, String>{
      'empty': '',
      'uppercase scheme': 'Mastercoin://pay?amount=5&asset=BTC&to=$_addr',
      'wrong scheme': 'bitcoin://pay?amount=5&asset=BTC&to=$_addr',
      'unknown host': 'mastercoin://shop?amount=5&asset=BTC&to=$_addr',
      'host port': 'mastercoin://pay:8080?amount=5&asset=BTC&to=$_addr',
      'fragment': 'mastercoin://pay?amount=5&asset=BTC&to=$_addr#x',
      'two query marks': 'mastercoin://pay?amount=5?asset=BTC&to=$_addr',
      'duplicate key': 'mastercoin://pay?amount=5&amount=6&asset=BTC&to=$_addr',
      'unsorted keys': 'mastercoin://pay?asset=BTC&amount=5&to=$_addr',
      'unknown key': 'mastercoin://pay?amount=5&asset=BTC&to=$_addr&zzz=1',
      'pay with arbiter':
          'mastercoin://pay?amount=5&arbiter=$_arbiter&asset=BTC&to=$_addr',
      'escrow without arbiter': 'mastercoin://escrow?amount=5&asset=BTC&to=$_addr',
      'arbiter equals recipient':
          'mastercoin://escrow?amount=5&arbiter=$_addr&asset=BTC&to=$_addr',
      'lowercase asset': 'mastercoin://pay?amount=5&asset=btc&to=$_addr',
      'leading-zero amount': 'mastercoin://pay?amount=007&asset=BTC&to=$_addr',
      'decimal amount': 'mastercoin://pay?amount=1.5&asset=BTC&to=$_addr',
      'signed amount': 'mastercoin://pay?amount=-5&asset=BTC&to=$_addr',
      'zero amount': 'mastercoin://pay?amount=0&asset=BTC&to=$_addr',
      'u64 overflow amount':
          'mastercoin://pay?amount=18446744073709551616&asset=BTC&to=$_addr',
      'uppercase hex ref':
          'mastercoin://pay?amount=5&asset=BTC&ref=DEADBEEF&to=$_addr',
      'odd hex ref': 'mastercoin://pay?amount=5&asset=BTC&ref=abc&to=$_addr',
      '0x hex ref': 'mastercoin://pay?amount=5&asset=BTC&ref=0xdeadbeef&to=$_addr',
      'plus in value': 'mastercoin://pay?amount=5&asset=BTC&memo=a+b&to=$_addr',
      'lowercase percent escape':
          'mastercoin://pay?amount=5&asset=BTC&memo=a%2fb&to=$_addr',
      'encoded unreserved char':
          'mastercoin://pay?amount=5&asset=BTC&memo=%41&to=$_addr',
      'exodus recipient':
          'mastercoin://pay?amount=5&asset=BTC&to=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P',
      'onion port zero':
          'mastercoin://pay?amount=5&asset=BTC&endpoint=${'a' * 56}.onion:0&to=$_addr',
      'onion port too large':
          'mastercoin://pay?amount=5&asset=BTC&endpoint=${'a' * 56}.onion:65536&to=$_addr',
      'onion port leading zero':
          'mastercoin://pay?amount=5&asset=BTC&endpoint=${'a' * 56}.onion:09735&to=$_addr',
      'short onion host':
          'mastercoin://pay?amount=5&asset=BTC&endpoint=abc.onion:9735&to=$_addr',
      'uppercase onion host':
          'mastercoin://pay?amount=5&asset=BTC&endpoint=${'A' * 56}.onion:9735&to=$_addr',
      'missing amount': 'mastercoin://pay?asset=BTC&to=$_addr',
      'zero exp': 'mastercoin://pay?amount=5&asset=BTC&exp=0&to=$_addr',
    };
    bad.forEach((name, uri) {
      test('rejects $name', () {
        expect(() => parseCommerceLink(uri), throwsFormatException);
      });
    });

    test('rejects URIs over 2048 chars', () {
      final uri = 'mastercoin://pay?amount=5&asset=BTC&memo=${'x' * 2100}&to=$_addr';
      expect(uri.length, greaterThan(2048));
      expect(() => parseCommerceLink(uri), throwsFormatException);
    });

    test('rejects whitespace and control characters', () {
      expect(
        () => parseCommerceLink(
            ' mastercoin://pay?amount=5&asset=BTC&to=$_addr'),
        throwsFormatException,
      );
      expect(
        () => parseCommerceLink(
            'mastercoin://pay?amount=5&asset=BTC&memo=bad%0Aline&to=$_addr'),
        throwsFormatException,
      );
    });
  });

  group('Trust Strip graduation', () {
    test('established vendor pays direct at 0%', () {
      final strip = evaluateTrustStrip(
        const MerchantTrustInput(wotVouches: 3, verifiedReceipts: 10),
        amountAtomic: BigInt.from(100),
      );
      expect(strip.tier, TrustTier.established);
      expect(strip.buyerProtectionRecommended, isFalse);
      expect(strip.protectionFeeBps, 0);
      expect(strip.label, 'Pay Direct · 0%');
    });

    test('MSC badge graduates a 2-vouch, 10-receipt merchant', () {
      final strip = evaluateTrustStrip(
        const MerchantTrustInput(
            wotVouches: 2, verifiedReceipts: 10, hasMscBadge: true),
        amountAtomic: BigInt.from(100),
      );
      expect(strip.tier, TrustTier.established);
      expect(strip.reasons, contains('MSC badge held'));
    });

    test('unknown merchant defaults to Buyer Protection +0.5%, 7d', () {
      final strip = evaluateTrustStrip(
        const MerchantTrustInput(),
        amountAtomic: BigInt.from(100),
      );
      expect(strip.tier, TrustTier.unknown);
      expect(strip.buyerProtectionRecommended, isTrue);
      expect(strip.protectionFeeBps, 50);
      expect(strip.autoRefundDays, 7);
      expect(strip.label, 'Add Buyer Protection +0.5% · 7d auto-refund');
    });

    test('high-ticket trade recommends protection even when established', () {
      final strip = evaluateTrustStrip(
        const MerchantTrustInput(wotVouches: 9, verifiedReceipts: 99),
        amountAtomic: kHighTicketAtomic,
      );
      expect(strip.tier, TrustTier.established);
      expect(strip.isHighTicket, isTrue);
      expect(strip.buyerProtectionRecommended, isTrue);
    });

    test('known merchant sits between unknown and established', () {
      final strip = evaluateTrustStrip(
        const MerchantTrustInput(wotVouches: 1),
        amountAtomic: BigInt.from(100),
      );
      expect(strip.tier, TrustTier.known);
      expect(strip.buyerProtectionRecommended, isTrue);
    });

    test('protection fee is floored BigInt math, never double-rounded', () {
      expect(buyerProtectionFeeAtomic(BigInt.from(250000000)),
          BigInt.from(1250000));
      expect(buyerProtectionFeeAtomic(BigInt.from(199)), BigInt.zero);
      expect(buyerProtectionFeeAtomic(BigInt.from(201)), BigInt.one);
    });

    test('checkout quote sponsors BTC gas at exactly 0', () {
      final quote = quoteCheckout(CheckoutDraft(
        link: _payLink(),
        payWith: PayAsset.btc,
        buyerProtection: true,
      ));
      expect(quote.protectionFeeAtomic, BigInt.from(1250000));
      expect(quote.totalAtomic, BigInt.from(251250000));
      expect(quote.gasBtcAtomic, BigInt.zero);
      expect(quote.gasLabel, '0 BTC · Gas sponsored');
    });

    test('every PayAsset can fund a checkout', () {
      for (final asset in PayAsset.values) {
        final quote = quoteCheckout(
            CheckoutDraft(link: _payLink(), payWith: asset));
        expect(quote.payWith, asset);
        expect(quote.totalAtomic, BigInt.from(250000000));
      }
    });
  });

  group('Undo Window hold', () {
    final t0 = DateTime.utc(2026, 1, 1, 12);

    test('held funds are labelled pending and never spendable early', () {
      final hold = startUndoHold(
        direction: UndoDirection.incoming,
        amountAtomic: BigInt.from(500),
        now: t0,
      );
      expect(hold.statusLabelAt(t0), 'Pending · Final in 45 min');
      expect(hold.isSpendableAt(t0), isFalse);
      expect(hold.isSpendableAt(t0.add(const Duration(minutes: 44))),
          isFalse);
      expect(hold.statusLabelAt(t0.add(const Duration(minutes: 44))),
          'Pending · Final in 1 min');
    });

    test('hold finalizes at 45 minutes and only then is spendable', () {
      final hold = startUndoHold(
        direction: UndoDirection.outgoing,
        amountAtomic: BigInt.from(500),
        now: t0,
      );
      final later = hold.advance(t0.add(const Duration(minutes: 45)));
      expect(later.state, UndoHoldState.finalized);
      expect(later.statusLabelAt(t0.add(const Duration(minutes: 45))),
          'Final');
      expect(later.isSpendableAt(t0.add(const Duration(minutes: 45))),
          isTrue);
      // Advancing early is a no-op.
      expect(hold.advance(t0.add(const Duration(minutes: 10))).state,
          UndoHoldState.held);
    });

    test('undo works inside the window and is refused after it', () {
      final hold = startUndoHold(
        direction: UndoDirection.outgoing,
        amountAtomic: BigInt.from(500),
        now: t0,
      );
      final undone = hold.undo(t0.add(const Duration(minutes: 44)));
      expect(undone.state, UndoHoldState.undone);
      expect(undone.statusLabelAt(t0), 'Undone · Funds returned');
      expect(
        () => hold.undo(t0.add(const Duration(minutes: 45))),
        throwsStateError,
      );
      expect(
        () => undone.undo(t0),
        throwsStateError,
      );
    });
  });

  group('split payout conservation (BigInt, zero double rounding)', () {
    test('floor shares plus residual on the first leg sum exactly', () {
      final payouts = splitPayout(BigInt.from(100), const [
        SplitLeg(recipient: 'a', bps: 3333),
        SplitLeg(recipient: 'b', bps: 3333),
        SplitLeg(recipient: 'c', bps: 3334),
      ]);
      expect(payouts.map((p) => p.amountAtomic),
          [BigInt.from(34), BigInt.from(33), BigInt.from(33)]);
      expect(payouts.fold<BigInt>(BigInt.zero, (s, p) => s + p.amountAtomic),
          BigInt.from(100));
    });

    test('a single atomic unit is conserved', () {
      final payouts = splitPayout(BigInt.one, const [
        SplitLeg(recipient: 'a', bps: 5000),
        SplitLeg(recipient: 'b', bps: 5000),
      ]);
      expect(payouts.fold<BigInt>(BigInt.zero, (s, p) => s + p.amountAtomic),
          BigInt.one);
    });

    test('large amounts conserve with no floating point involved', () {
      final amount = BigInt.parse('123456789012345678');
      final payouts = splitPayout(amount, const [
        SplitLeg(recipient: 'a', bps: 1),
        SplitLeg(recipient: 'b', bps: 9999),
      ]);
      expect(payouts.fold<BigInt>(BigInt.zero, (s, p) => s + p.amountAtomic),
          amount);
    });

    test('chained splits flatten and still conserve', () {
      final payouts = chainedSplitPayout(
        BigInt.from(1001),
        const [
          SplitLeg(recipient: 'shop', bps: 5000),
          SplitLeg(recipient: 'courier', bps: 5000),
        ],
        0,
        const [
          SplitLeg(recipient: 'shop-owner', bps: 5000),
          SplitLeg(recipient: 'shop-vault', bps: 5000),
        ],
      );
      expect(payouts.map((p) => p.recipient),
          ['shop-owner', 'shop-vault', 'courier']);
      expect(payouts.fold<BigInt>(BigInt.zero, (s, p) => s + p.amountAtomic),
          BigInt.from(1001));
    });

    test('bps must sum to exactly 10000 with unique recipients', () {
      expect(
        () => splitPayout(BigInt.from(10),
            const [SplitLeg(recipient: 'a', bps: 9999)]),
        throwsArgumentError,
      );
      expect(
        () => splitPayout(BigInt.from(10), const [
              SplitLeg(recipient: 'a', bps: 5000),
              SplitLeg(recipient: 'a', bps: 5000),
            ]),
        throwsArgumentError,
      );
    });
  });

  group('Order Hub, reviews, and receipt export', () {
    CommerceOrder order(OrderStatus status) => CommerceOrder(
          id: 'ORD-1',
          title: 'Widget',
          merchant: 'alice-shop',
          amountAtomic: BigInt.from(250000000),
          asset: PayAsset.susdt,
          status: status,
          createdAtUnix: 1893456000,
          txRefHex: 'deadbeefcafe1234',
        );

    test('orders advance Paid -> Shipped -> Protected -> Delivered', () {
      var o = order(OrderStatus.paid);
      o = o.advance();
      expect(o.status, OrderStatus.shipped);
      o = o.advance();
      expect(o.status, OrderStatus.protected);
      o = o.advance();
      expect(o.status, OrderStatus.delivered);
      expect(() => o.advance(), throwsStateError);
    });

    test('blind review filters keep only the selected lens', () {
      const reviews = [
        StorefrontReview(
            authorId: 'alice-secret-id',
            rating: 5,
            text: 'Great',
            verifiedBuyer: true,
            inMyNetwork: true,
            createdAtUnix: 1),
        StorefrontReview(
            authorId: 'bob-secret-id',
            rating: 4,
            text: 'Good',
            verifiedBuyer: true,
            inMyNetwork: false,
            createdAtUnix: 2),
        StorefrontReview(
            authorId: 'carol-secret-id',
            rating: 3,
            text: 'Ok',
            verifiedBuyer: false,
            inMyNetwork: true,
            createdAtUnix: 3),
      ];
      expect(filterReviews(reviews, ReviewFilter.myNetwork).length, 2);
      expect(filterReviews(reviews, ReviewFilter.verifiedBuyers).length, 2);
      final label = blindedAuthorLabel(reviews.first);
      expect(label, startsWith('Verified Buyer · #'));
      expect(label, isNot(contains('alice-secret-id')));
      expect(blindedAuthorLabel(reviews.first), label); // deterministic
    });

    test('receipt JSON discloses only the selected fields', () {
      final receipt = CommerceReceipt.fromOrder(order(OrderStatus.paid));
      final all = jsonDecode(exportReceiptJson(receipt)) as Map;
      expect(all['amount_atomic'], '250000000'); // string: no precision loss
      expect(all['asset'], 'SUSDT');
      final narrow = jsonDecode(exportReceiptJson(receipt,
          fields: const {ReceiptField.orderId, ReceiptField.status})) as Map;
      expect(narrow.keys.toSet(), {'order_id', 'status'});
      expect(narrow['status'], 'Paid');
    });
  });

  group('CSV formula-injection neutralization', () {
    test('formula-leading cells are prefixed with an apostrophe', () {
      expect(sanitizeCsvCell('=2+5'), "'=2+5");
      expect(sanitizeCsvCell('+SUM(A1)'), "'+SUM(A1)");
      expect(sanitizeCsvCell('-2+5'), "'-2+5");
      expect(sanitizeCsvCell('@SUM(A1)'), "'@SUM(A1)");
      expect(sanitizeCsvCell('  =2+5'), "'  =2+5");
      expect(sanitizeCsvCell('plain'), 'plain');
      expect(sanitizeCsvCell('123'), '123');
    });

    test('cells with commas or quotes are RFC 4180 quoted', () {
      expect(sanitizeCsvCell('a,b'), '"a,b"');
      expect(sanitizeCsvCell('say "hi"'), '"say ""hi"""');
    });

    test('order CSV never emits a live formula cell', () {
      final csv = ordersToCsv([
        CommerceOrder(
          id: 'ORD-9',
          title: '=cmd',
          merchant: '@evil',
          amountAtomic: BigInt.from(5),
          asset: PayAsset.msc,
          status: OrderStatus.paid,
          createdAtUnix: 1,
        ),
      ]);
      expect(csv, contains("'=cmd"));
      expect(csv, contains("'@evil"));
      expect(csv.split('\n').first,
          'order_id,title,merchant,amount_atomic,asset,status,created_at_unix,tx_ref');
    });
  });

  group('commerce screens (widget smoke)', () {
    testWidgets('checkout shows Trust Strip, 0 BTC gas, and pay choices',
        (tester) async {
      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: CheckoutScreen(
            link: _payLink(),
            trustInput: const MerchantTrustInput(
                wotVouches: 3, verifiedReceipts: 10),
            now: () => DateTime.utc(2026, 1, 1, 12),
          ),
        ),
      ));
      expect(find.byKey(const Key('trust-strip')), findsOneWidget);
      expect(find.text('Pay Direct · 0%'), findsWidgets);
      expect(find.byKey(const Key('gas-sponsored-chip')), findsOneWidget);
      expect(find.text('0 BTC · Gas sponsored'), findsOneWidget);
      for (final asset in PayAsset.values) {
        expect(find.byKey(Key('pay-with-${asset.token}')), findsOneWidget);
      }
      await tester.ensureVisible(find.byKey(const Key('undo-window-toggle')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('undo-window-toggle')));
      await tester.pump();
      await tester.ensureVisible(find.byKey(const Key('confirm-checkout')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('confirm-checkout')));
      await tester.pump();
      expect(find.text('Pending · Final in 45 min'), findsOneWidget);
      expect(find.text('Not spendable until final'), findsOneWidget);
    });

    testWidgets('order hub renders the timeline and blind review filter',
        (tester) async {
      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: OrderHubScreen(
            orders: [
              CommerceOrder(
                id: 'ORD-1',
                title: 'Widget',
                merchant: 'alice-shop',
                amountAtomic: BigInt.from(250000000),
                asset: PayAsset.susdt,
                status: OrderStatus.shipped,
                createdAtUnix: 1893456000,
              ),
            ],
            reviews: const [
              StorefrontReview(
                  authorId: 'alice-secret-id',
                  rating: 5,
                  text: 'Great',
                  verifiedBuyer: true,
                  inMyNetwork: true,
                  createdAtUnix: 1),
            ],
          ),
        ),
      ));
      expect(find.text('Paid'), findsOneWidget);
      expect(find.text('Shipped'), findsOneWidget);
      expect(find.text('Protected'), findsOneWidget);
      expect(find.text('Delivered'), findsOneWidget);
      expect(find.textContaining('Verified Buyer · #'), findsOneWidget);
      expect(find.textContaining('alice-secret-id'), findsNothing);
    });

    testWidgets('merchant POS renders the canonical pay link as a QR',
        (tester) async {
      await tester.pumpWidget(const MaterialApp(
        home: Scaffold(
          body: MerchantPosScreen(merchantAddress: _addr),
        ),
      ));
      expect(find.byKey(const Key('pos-pay-link')), findsOneWidget);
      final linkText = tester
          .widget<SelectableText>(find.byKey(const Key('pos-pay-link')))
          .data!;
      expect(parseCommerceLink(linkText).to, _addr);
    });
  });
}
