import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import '../models/wallet_models.dart';

/// Encrypted-at-rest vault storage abstraction.
///
/// Stores ONLY the authenticated passphrase-encrypted `MCW1` blob (never
/// plaintext seeds or passphrases) alongside non-secret contact cards.
///
/// On production iOS/Android builds, implement this interface backed by
/// iOS Keychain / Secure Enclave (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`)
/// and Android Keystore (`EncryptedSharedPreferences`).
abstract class VaultStorage {
  Future<String?> loadEncryptedMcwBase64();
  Future<void> saveEncryptedMcwBase64(String mcwBase64);
  Future<void> clearEncryptedMcw();

  Future<List<ContactEntry>> loadContacts();
  Future<void> saveContacts(List<ContactEntry> contacts);
}

class InMemoryVaultStorage implements VaultStorage {
  String? _mcw;
  List<ContactEntry> _contacts = const [];

  @override
  Future<String?> loadEncryptedMcwBase64() async => _mcw;

  @override
  Future<void> saveEncryptedMcwBase64(String mcwBase64) async {
    _mcw = mcwBase64;
  }

  @override
  Future<void> clearEncryptedMcw() async {
    _mcw = null;
  }

  @override
  Future<List<ContactEntry>> loadContacts() async => List.of(_contacts);

  @override
  Future<void> saveContacts(List<ContactEntry> contacts) async {
    _contacts = List.of(contacts);
  }
}

/// Local filesystem storage for Linux/macOS/dev runs (writes `MCW1` base64 &
/// contacts atomically inside the chosen directory).
class LocalFileVaultStorage implements VaultStorage {
  final Directory dir;
  LocalFileVaultStorage(this.dir);

  File get _mcwFile => File('${dir.path}/vault.mcw.b64');
  File get _contactsFile => File('${dir.path}/contacts.json');

  @override
  Future<String?> loadEncryptedMcwBase64() async {
    if (!await _mcwFile.exists()) return null;
    final raw = (await _mcwFile.readAsString()).trim();
    return raw.isEmpty ? null : raw;
  }

  @override
  Future<void> saveEncryptedMcwBase64(String mcwBase64) async {
    await dir.create(recursive: true);
    final tmp = File('${_mcwFile.path}.tmp');
    await tmp.writeAsString(mcwBase64.trim(), flush: true);
    await tmp.rename(_mcwFile.path);
  }

  @override
  Future<void> clearEncryptedMcw() async {
    if (await _mcwFile.exists()) {
      await _mcwFile.delete();
    }
  }

  @override
  Future<List<ContactEntry>> loadContacts() async {
    if (!await _contactsFile.exists()) return [];
    final decoded = jsonDecode(await _contactsFile.readAsString());
    if (decoded is! List) return [];
    return decoded
        .whereType<Map<String, dynamic>>()
        .map(ContactEntry.fromJson)
        .toList();
  }

  @override
  Future<void> saveContacts(List<ContactEntry> contacts) async {
    await dir.create(recursive: true);
    final tmp = File('${_contactsFile.path}.tmp');
    await tmp.writeAsString(
      jsonEncode(contacts.map((c) => c.toJson()).toList()),
      flush: true,
    );
    await tmp.rename(_contactsFile.path);
  }
}

/// Hardware-backed secure vault storage for iOS & Android via the native
/// `org.mastercoin.wallet/secure_vault` MethodChannel:
/// - **iOS:** Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, never iCloud-synced)
/// - **Android:** `AndroidKeyStore` AES-256-GCM wrapping into app-private `SharedPreferences`
///
/// Uses zero external `pub.dev` dependencies.
class PlatformSecureVaultStorage implements VaultStorage {
  static const MethodChannel defaultChannel =
      MethodChannel('org.mastercoin.wallet/secure_vault');
  static const String mcwKey = 'mcw_base64';
  static const String contactsKey = 'contacts_json';

  final MethodChannel _channel;
  const PlatformSecureVaultStorage({MethodChannel channel = defaultChannel})
      : _channel = channel;

  @override
  Future<String?> loadEncryptedMcwBase64() async {
    final raw = await _channel.invokeMethod<String>('read', {'key': mcwKey});
    if (raw == null || raw.trim().isEmpty) return null;
    return raw.trim();
  }

  @override
  Future<void> saveEncryptedMcwBase64(String mcwBase64) async {
    await _channel.invokeMethod<bool>(
      'write',
      {'key': mcwKey, 'value': mcwBase64.trim()},
    );
  }

  @override
  Future<void> clearEncryptedMcw() async {
    await _channel.invokeMethod<bool>('delete', {'key': mcwKey});
  }

  @override
  Future<List<ContactEntry>> loadContacts() async {
    final raw =
        await _channel.invokeMethod<String>('read', {'key': contactsKey});
    if (raw == null || raw.trim().isEmpty) return [];
    final decoded = jsonDecode(raw);
    if (decoded is! List) return [];
    return decoded
        .whereType<Map<String, dynamic>>()
        .map(ContactEntry.fromJson)
        .toList();
  }

  @override
  Future<void> saveContacts(List<ContactEntry> contacts) async {
    await _channel.invokeMethod<bool>(
      'write',
      {
        'key': contactsKey,
        'value': jsonEncode(contacts.map((c) => c.toJson()).toList()),
      },
    );
  }
}
