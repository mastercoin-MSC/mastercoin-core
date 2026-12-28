import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:mastercoin_wallet/ffi/mastercoin_ffi.dart';
import 'package:mastercoin_wallet/main.dart';
import 'package:mastercoin_wallet/state/wallet_controller.dart';
import 'package:mastercoin_wallet/storage/vault_storage.dart';
import 'package:mastercoin_wallet/widgets/coin_logos.dart';

void main() {
  late MastercoinFfi ffi;

  setUpAll(() {
    ffi = MastercoinFfi.open();
  });

  testWidgets(
      'Swap Studio (Token Picker, Flip Orb, Route & Timelock Gauge, Review Sheet) & Commerce Hub (1-Tap Undo, POS QR, E2EE Chat, Selective Receipt)',
      (WidgetTester tester) async {
    final storage = InMemoryVaultStorage();
    final ctrl = WalletController(ffi: ffi, storage: storage);
    addTearDown(ctrl.dispose);

    await ctrl.createNewWallet(passphrase: 'swaps-commerce-test-pass');

    tester.view.physicalSize = const Size(1200, 860);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    await tester.pumpWidget(MastercoinMobileApp(controller: ctrl));
    await tester.pumpAndSettle();

    // 1. Open redesigned Atomic Swap Studio from Home featured card.
    await tester.tap(find.byKey(const Key('card-home-swap')));
    await tester.pumpAndSettle();
    expect(find.text('You Pay'), findsOneWidget);
    expect(find.text('You Receive'), findsOneWidget);
    expect(find.text('DLEQ Adaptor'), findsOneWidget);
    expect(find.text('Timelock Safety Asymmetry'), findsOneWidget);
    expect(find.byType(CoinLogoBadge), findsWidgets);
    expect(find.text('ɱ'), findsNothing);

    // Open tactile Token Picker sheet and switch receive asset to USDT (Arbitrum).
    await tester.tap(find.byKey(const Key('btn-swap-to-token')));
    await tester.pumpAndSettle();
    expect(find.byType(CoinLogoBadge), findsWidgets);
    await tester.tap(find.byKey(const Key('pick-token-USDT_ARB')));
    await tester.pumpAndSettle();
    expect(find.text('1-Hop secp256k1'), findsOneWidget);

    // Flip pair via spinning Flip Orb.
    await tester.tap(find.byKey(const Key('btn-swap-flip')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('swap-est-output')), findsOneWidget);

    // Open Review Atomic Swap modal -> verify Safety Receipt + Signet dry-run stepper.
    await tester.tap(find.byKey(const Key('btn-review-atomic-swap')));
    await tester.pumpAndSettle();
    expect(find.text('Review Atomic Swap'), findsOneWidget);
    expect(find.textContaining('Receipt: msw1_'), findsOneWidget);

    await tester.tap(find.byKey(const Key('btn-simulate-signet-swap')));
    await tester.pump(const Duration(seconds: 3));
    expect(find.byKey(const Key('swap-lifecycle-stepper')), findsOneWidget);

    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();

    // 2. Open Trust-Adaptive Commerce Hub from macOS sidebar.
    await tester.tap(find.descendant(
      of: find.byKey(const Key('desktop-nav-rail')),
      matching: find.text('Commerce'),
    ));
    await tester.pumpAndSettle();
    expect(find.text('Trust-Adaptive Commerce Hub'), findsOneWidget);

    await tester.tap(find.text('Digital File / Key'));
    await tester.pumpAndSettle();
    expect(find.text('Atomic Digital-Goods Fair Exchange'), findsOneWidget);

    final payBtn = find.byKey(const Key('btn-one-tap-checkout'));
    await tester.ensureVisible(payBtn);
    await tester.tap(payBtn);
    await tester.pump();
    expect(find.byKey(const Key('commerce-undo-banner')), findsOneWidget);
    await tester.tap(find.byKey(const Key('btn-undo-payment')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('commerce-undo-banner')), findsNothing);

    await tester.tap(find.text('POS QR'));
    await tester.pumpAndSettle();
    expect(find.text('Instant Merchant POS QR'), findsOneWidget);
    expect(find.byKey(const Key('btn-copy-pos-uri')), findsOneWidget);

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
    expect(find.textContaining('Confirmed hardware package sealed'),
        findsOneWidget);

    ctrl.lockVault();
  });
}
