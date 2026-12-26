import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:mastercoin_wallet/models/wallet_models.dart';
import 'package:mastercoin_wallet/storage/vault_storage.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('PlatformSecureVaultStorage seals MCW1 and contacts over MethodChannel',
      () async {
    final backedStore = <String, String>{};
    const channel = PlatformSecureVaultStorage.defaultChannel;

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (MethodCall call) async {
      final args = (call.arguments as Map).cast<String, dynamic>();
      final key = args['key'] as String;
      switch (call.method) {
        case 'read':
          return backedStore[key];
        case 'write':
          backedStore[key] = args['value'] as String;
          return true;
        case 'delete':
          backedStore.remove(key);
          return true;
        default:
          return null;
      }
    });

    addTearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
    });

    const storage = PlatformSecureVaultStorage();
    expect(await storage.loadEncryptedMcwBase64(), isNull);

    await storage.saveEncryptedMcwBase64('TUNXMQtestblob==');
    expect(await storage.loadEncryptedMcwBase64(), 'TUNXMQtestblob==');

    await storage.saveContacts([
      ContactEntry(
        id: 'alice',
        name: 'Alice',
        shieldedAddress: 'msc1alice',
        qsbAddress: '',
        l1Address: '',
      ),
    ]);
    final loaded = await storage.loadContacts();
    expect(loaded.length, 1);
    expect(loaded.first.name, 'Alice');

    await storage.clearEncryptedMcw();
    expect(await storage.loadEncryptedMcwBase64(), isNull);
  });
}
