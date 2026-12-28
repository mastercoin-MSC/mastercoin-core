import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mastercoin_wallet/ffi/mastercoin_ffi.dart';
import 'package:mastercoin_wallet/main.dart';
import 'package:mastercoin_wallet/platform/apple_native_bridge.dart';
import 'package:mastercoin_wallet/state/wallet_controller.dart';
import 'package:mastercoin_wallet/storage/vault_storage.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late MastercoinFfi ffi;

  setUpAll(() {
    ffi = MastercoinFfi.open();
  });

  test('AppleNativeBridge handles Face ID, QR scan, copySecure, and initial URI', () async {
    const channel = MethodChannel('org.mastercoin.wallet/apple_native_unit');
    String? storedPass;
    String? copiedText;
    int? copiedTtl;

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'biometricsInfo':
          return {
            'available': true,
            'biometryType': 'faceId',
            'hasCameraQr': true,
            'platform': 'ios',
          };
        case 'saveBiometricPassphrase':
          storedPass = (call.arguments as Map)['passphrase'] as String;
          return true;
        case 'hasBiometricPassphrase':
          return storedPass != null;
        case 'readBiometricPassphrase':
          return storedPass;
        case 'clearBiometricPassphrase':
          storedPass = null;
          return true;
        case 'scanQrCode':
          return 'mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?property=1&amount=2.5&message=coffee';
        case 'copySecure':
          final args = call.arguments as Map;
          copiedText = args['text'] as String;
          copiedTtl = args['ttlSeconds'] as int;
          return true;
        case 'getInitialUri':
          return 'mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?property=1&amount=1.25';
        default:
          return null;
      }
    });

    final bridge = AppleNativeBridge(channel: channel);
    final info = await bridge.getBiometricsInfo();
    expect(info.available, isTrue);
    expect(info.displayLabel, 'Face ID');
    expect(info.hasCameraQr, isTrue);
    expect(info.platform, 'ios');

    expect(await bridge.hasBiometricPassphrase(), isFalse);
    expect(await bridge.saveBiometricPassphrase('correct-horse-99'), isTrue);
    expect(await bridge.hasBiometricPassphrase(), isTrue);
    expect(await bridge.readBiometricPassphrase(), 'correct-horse-99');

    await bridge.clearBiometricPassphrase();
    expect(await bridge.hasBiometricPassphrase(), isFalse);

    final scanned = await bridge.scanQrCode();
    expect(scanned, contains('property=1&amount=2.5'));

    await bridge.copySecure('secret words', ttlSeconds: 45);
    expect(copiedText, 'secret words');
    expect(copiedTtl, 45);

    expect(await bridge.getInitialUri(), contains('amount=1.25'));
  });

  testWidgets(
      'Adaptive Mac NavigationRail, Face ID unlock, QR scan, and deep-link Send auto-fill',
      (tester) async {
    const channel = MethodChannel('org.mastercoin.wallet/apple_native_widget');
    String? storedPass;

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'biometricsInfo':
          return {
            'available': true,
            'biometryType': 'touchId',
            'hasCameraQr': true,
            'platform': 'macos',
          };
        case 'saveBiometricPassphrase':
          storedPass = (call.arguments as Map)['passphrase'] as String;
          return true;
        case 'hasBiometricPassphrase':
          return storedPass != null;
        case 'readBiometricPassphrase':
          return storedPass;
        case 'clearBiometricPassphrase':
          storedPass = null;
          return true;
        case 'scanQrCode':
          return 'mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?property=1&amount=3.5&message=lunch';
        case 'copySecure':
          return true;
        case 'getInitialUri':
          return null;
        default:
          return null;
      }
    });

    final storage = InMemoryVaultStorage();
    final bridge = AppleNativeBridge(channel: channel);
    final controller = WalletController(
      ffi: ffi,
      storage: storage,
      appleBridge: bridge,
    );

    // Pre-create & lock a real encrypted MCW1 vault, then enable Touch ID.
    final created = await controller.createNewWallet(
      passphrase: 'apple-silicon-pass-2026',
    );
    expect(created, isNotNull);
    await controller.init();
    expect(await controller.enableBiometricUnlock('apple-silicon-pass-2026'), isTrue);
    controller.lockVault();
    expect(controller.isUnlocked, isFalse);

    // Wide macOS viewport (1200x800) should render NavigationRail after Touch ID unlock.
    tester.view.physicalSize = const Size(1200, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    await tester.pumpWidget(MastercoinMobileApp(controller: controller));
    await tester.pumpAndSettle();

    // Verify Touch ID unlock button appears and unlocks the vault!
    final bioBtn = find.byKey(const Key('onboarding-biometric-unlock'));
    expect(bioBtn, findsOneWidget);
    await tester.tap(bioBtn);
    await tester.pumpAndSettle();

    expect(controller.isUnlocked, isTrue);
    expect(find.byKey(const Key('desktop-nav-rail')), findsOneWidget);
    expect(find.byKey(const Key('mobile-nav-bar')), findsNothing);

    // Toggle balance privacy mask -> hides balances behind bullets
    expect(find.text('•••••• MSC'), findsNothing);
    await tester.tap(find.byKey(const Key('btn-toggle-balance-privacy')));
    await tester.pumpAndSettle();
    expect(find.text('•••••• MSC'), findsWidgets);
    await tester.tap(find.byKey(const Key('btn-toggle-balance-privacy')));
    await tester.pumpAndSettle();

    // Jump to Receive tab and verify live payment-request URI QR builder
    await tester.tap(find.byKey(const Key('btn-home-receive')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('receive-amount-input')), '2.5');
    await tester.enterText(find.byKey(const Key('receive-memo-input')), 'coffee');
    await tester.pumpAndSettle();
    expect(find.text('Copy Payment URI'), findsOneWidget);
    expect(find.textContaining('amount=2.5'), findsOneWidget);

    // Simulate an incoming mastercoin:// deep-link — should jump to Send Studio & pre-fill!
    controller.setPendingPaymentUri(
      'mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?property=1&amount=4.25&message=mac-test',
    );
    await tester.pumpAndSettle();

    final destField = tester.widget<TextField>(find.byKey(const Key('send-dest-input')));
    expect(destField.controller?.text, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
    final amtField = tester.widget<TextField>(find.byKey(const Key('send-amount-input')));
    expect(amtField.controller?.text, '4.25');

    // Tap Scan QR button -> fills Send Studio with scanned mastercoin: URI!
    await tester.tap(find.byKey(const Key('btn-scan-qr')));
    await tester.pumpAndSettle();
    expect(amtField.controller?.text, '3.5');

    // Switch to narrow iPhone viewport (390x844) -> switches cleanly to bottom NavigationBar!
    tester.view.physicalSize = const Size(390, 844);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('mobile-nav-bar')), findsOneWidget);
    expect(find.byKey(const Key('desktop-nav-rail')), findsNothing);

    controller.lockVault();
  });
}
