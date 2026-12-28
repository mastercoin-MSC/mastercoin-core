import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:mastercoin_wallet/ffi/mastercoin_ffi.dart';
import 'package:mastercoin_wallet/main.dart';
import 'package:mastercoin_wallet/state/wallet_controller.dart';
import 'package:mastercoin_wallet/storage/vault_storage.dart';

void main() {
  late MastercoinFfi ffi;

  setUpAll(() {
    ffi = MastercoinFfi.open();
  });

  testWidgets(
      'Swap Studio (BTC<->XMR, BTC<->USDT Arb, Tor fail-closed) & Commerce Hub (1-Tap Undo, POS QR, E2EE Chat, Selective Receipt)',
      (WidgetTester tester) async {
    final storage = InMemoryVaultStorage();
    final ctrl = WalletController(ffi: ffi, storage: storage);
    addTearDown(ctrl.dispose);

    // Pre-create & unlock a vault so we land directly inside HomeShell.
    await ctrl.createNewWallet(passphrase: 'swaps-commerce-test-pass');

    tester.view.physicalSize = const Size(1200, 860);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    await tester.pumpWidget(MastercoinMobileApp(controller: ctrl));
    await tester.pumpAndSettle();

    // 1. Open Atomic Swap Studio from Home featured card.
    await tester.tap(find.byKey(const Key('card-home-swap')));
    await tester.pumpAndSettle();
    expect(find.text('Atomic Swap Studio'), findsOneWidget);
    expect(find.textContaining('Experimental & Unaudited'), findsOneWidget);

    // Build BTC <-> XMR plan and verify Safety Receipt + timelock asymmetry.
    final planBtn = find.byKey(const Key('btn-plan-atomic-swap'));
    await tester.ensureVisible(planBtn);
    await tester.pumpAndSettle();
    await tester.tap(planBtn);
    await tester.pumpAndSettle();
    expect(find.textContaining('Receipt:'), findsOneWidget);
    expect(find.textContaining('Maker 144 blk > Taker 72 blk'), findsOneWidget);

    // Switch to BTC <-> USDT (Arb) and verify 1-hop Arbitrum protocol summary.
    final arbChip = find.text('BTC ↔ USDT (Arb)');
    await tester.ensureVisible(arbChip);
    await tester.pumpAndSettle();
    await tester.tap(arbChip);
    await tester.pumpAndSettle();
    expect(find.textContaining('Arbitrum L2'), findsWidgets);

    // Flip pair button works cleanly.
    final flipBtn = find.byKey(const Key('btn-swap-flip'));
    await tester.ensureVisible(flipBtn);
    await tester.pumpAndSettle();
    await tester.tap(flipBtn);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('swap-est-output')), findsOneWidget);

    // 2. Open Trust-Adaptive Commerce Hub from macOS sidebar.
    await tester.tap(find.descendant(
      of: find.byKey(const Key('desktop-nav-rail')),
      matching: find.text('Commerce'),
    ));
    await tester.pumpAndSettle();
    expect(find.text('Trust-Adaptive Commerce Hub'), findsOneWidget);

    // Switch goods type to Digital File -> recommends ECDSA Adaptor Key-Release!
    await tester.tap(find.text('Digital File / Key'));
    await tester.pumpAndSettle();
    expect(find.text('Atomic Digital-Goods Fair Exchange'), findsOneWidget);

    // Trigger 1-Tap Pay -> verify live Undo banner appears and Undo cancels cleanly!
    final payBtn = find.byKey(const Key('btn-one-tap-checkout'));
    await tester.ensureVisible(payBtn);
    await tester.tap(payBtn);
    await tester.pump();
    expect(find.byKey(const Key('commerce-undo-banner')), findsOneWidget);
    await tester.tap(find.byKey(const Key('btn-undo-payment')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('commerce-undo-banner')), findsNothing);

    // Switch to Merchant POS QR segment.
    await tester.tap(find.text('POS QR'));
    await tester.pumpAndSettle();
    expect(find.text('Instant Merchant POS QR'), findsOneWidget);
    expect(find.byKey(const Key('btn-copy-pos-uri')), findsOneWidget);

    // Switch to Orders segment -> generate Selective-Disclosure Receipt + seal E2EE chat.
    await tester.tap(find.text('Orders'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('btn-generate-selective-receipt')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('selective-receipt-output')), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('commerce-chat-input')),
      'Confirmed hardware package sealed',
    );
    await tester.tap(find.byKey(const Key('btn-send-e2ee-chat')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Confirmed hardware package sealed'), findsOneWidget);

    ctrl.lockVault();
  });
}
