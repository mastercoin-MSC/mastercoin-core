import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import '../models/wallet_models.dart';

typedef _AllocNative = Pointer<Uint8> Function(IntPtr len);
typedef _AllocDart = Pointer<Uint8> Function(int len);

typedef _FreeBytesNative = Void Function(Pointer<Uint8> ptr, IntPtr len);
typedef _FreeBytesDart = void Function(Pointer<Uint8> ptr, int len);

typedef _FreeStrNative = Void Function(Pointer<Uint8> ptr);
typedef _FreeStrDart = void Function(Pointer<Uint8> ptr);

typedef _NoArgStrNative = Pointer<Uint8> Function();
typedef _NoArgStrDart = Pointer<Uint8> Function();

typedef _StrArgNative = Pointer<Uint8> Function(Pointer<Uint8> arg);
typedef _StrArgDart = Pointer<Uint8> Function(Pointer<Uint8> arg);

typedef _HandleArgNative = Pointer<Uint8> Function(Uint64 handle);
typedef _HandleArgDart = Pointer<Uint8> Function(int handle);

typedef _HandleStrNative = Pointer<Uint8> Function(
    Uint64 handle, Pointer<Uint8> arg);
typedef _HandleStrDart = Pointer<Uint8> Function(
    int handle, Pointer<Uint8> arg);

typedef _HandleU32Native = Pointer<Uint8> Function(Uint64 handle, Uint32 val);
typedef _HandleU32Dart = Pointer<Uint8> Function(int handle, int val);

typedef _HandleU32U32Native = Pointer<Uint8> Function(
    Uint64 handle, Uint32 a, Uint32 b);
typedef _HandleU32U32Dart = Pointer<Uint8> Function(int handle, int a, int b);

class MastercoinFfiException implements Exception {
  final String message;
  const MastercoinFfiException(this.message);

  @override
  String toString() => message;
}

/// Direct `dart:ffi` binding to `libmastercoin_mobile` (`rust/crates/mastercoin-mobile-ffi`).
///
/// Uses zero external `pub.dev` dependencies: input buffers are allocated via
/// Rust's `mastercoin_mobile_alloc_bytes` and volatile-zeroized on release via
/// `mastercoin_mobile_free_bytes`.
class MastercoinFfi {
  final DynamicLibrary _lib;

  late final _AllocDart _allocBytes;
  late final _FreeBytesDart _freeBytes;
  late final _FreeStrDart _freeString;

  late final _NoArgStrDart _version;
  late final _StrArgDart _walletCreate;
  late final _StrArgDart _walletUnlock;
  late final _HandleArgDart _walletLock;
  late final _HandleArgDart _walletStatus;
  late final _HandleU32U32Dart _walletSubaddress;
  late final _HandleStrDart _walletBackupMcw;
  late final _HandleStrDart _walletExportRecovery;
  late final _HandleArgDart _walletSync;
  late final _HandleStrDart _walletSendShielded;
  late final _HandleU32Dart _walletSendCover;
  late final _HandleStrDart _walletExportAuditKey;
  late final _StrArgDart _validateAddress;
  late final _StrArgDart _estimateSend;
  late final _StrArgDart _buildL1SimpleSend;
  late final _StrArgDart _auditQsbBundle;
  late final _StrArgDart _parsePaymentUri;
  late final _StrArgDart _buildPaymentUri;
  late final _StrArgDart _walletDetectImport;
  late final _StrArgDart _walletImport;
  late final _StrArgDart _batcherStatus;
  late final _StrArgDart _batcherSubmitZeroFee;
  late final _StrArgDart _batcherSettleNow;
  late final _StrArgDart _batcherReceipt;
  late final _StrArgDart _batcherEscape;
  late final _StrArgDart _mcpm2Seal;
  late final _StrArgDart _mcpm2Scan;
  late final _StrArgDart _mcpm2VerifyTvk;
  late final _StrArgDart _batcherAutoSplitPlan;

  // Optional swap & commerce C-ABI hooks (present when built with swap_bridge / commerce_bridge).
  _NoArgStrDart? _swapSupportedPairs;
  _StrArgDart? _swapPlan;
  _StrArgDart? _swapSafetyCheck;
  _StrArgDart? _swapMakerUrlCheck;
  _StrArgDart? _commerceEvaluateCheckout;
  _StrArgDart? _commercePosInvoice;
  _StrArgDart? _commerceChatSeal;
  _StrArgDart? _commerceChatOpen;
  _StrArgDart? _commerceSelectiveReceipt;

  _NoArgStrDart? _tryLookupNoArg(String symbol) {
    try {
      return _lib.lookupFunction<_NoArgStrNative, _NoArgStrDart>(symbol);
    } catch (_) {
      return null;
    }
  }

  _StrArgDart? _tryLookupStrArg(String symbol) {
    try {
      return _lib.lookupFunction<_StrArgNative, _StrArgDart>(symbol);
    } catch (_) {
      return null;
    }
  }

  MastercoinFfi(this._lib) {
    _allocBytes =
        _lib.lookupFunction<_AllocNative, _AllocDart>('mastercoin_mobile_alloc_bytes');
    _freeBytes = _lib.lookupFunction<_FreeBytesNative, _FreeBytesDart>(
        'mastercoin_mobile_free_bytes');
    _freeString = _lib.lookupFunction<_FreeStrNative, _FreeStrDart>(
        'mastercoin_mobile_free_string');

    _version = _lib.lookupFunction<_NoArgStrNative, _NoArgStrDart>(
        'mastercoin_mobile_version');
    _walletCreate = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_wallet_create');
    _walletUnlock = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_wallet_unlock');
    _walletLock = _lib.lookupFunction<_HandleArgNative, _HandleArgDart>(
        'mastercoin_mobile_wallet_lock');
    _walletStatus = _lib.lookupFunction<_HandleArgNative, _HandleArgDart>(
        'mastercoin_mobile_wallet_status');
    _walletSubaddress =
        _lib.lookupFunction<_HandleU32U32Native, _HandleU32U32Dart>(
            'mastercoin_mobile_wallet_subaddress');
    _walletBackupMcw = _lib.lookupFunction<_HandleStrNative, _HandleStrDart>(
        'mastercoin_mobile_wallet_backup_mcw');
    _walletExportRecovery =
        _lib.lookupFunction<_HandleStrNative, _HandleStrDart>(
            'mastercoin_mobile_wallet_export_recovery');
    _walletSync = _lib.lookupFunction<_HandleArgNative, _HandleArgDart>(
        'mastercoin_mobile_wallet_sync');
    _walletSendShielded =
        _lib.lookupFunction<_HandleStrNative, _HandleStrDart>(
            'mastercoin_mobile_wallet_send_shielded');
    _walletSendCover = _lib.lookupFunction<_HandleU32Native, _HandleU32Dart>(
        'mastercoin_mobile_wallet_send_cover');
    _walletExportAuditKey =
        _lib.lookupFunction<_HandleStrNative, _HandleStrDart>(
            'mastercoin_mobile_wallet_export_audit_key');
    _validateAddress = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_validate_address');
    _estimateSend = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_estimate_send');
    _buildL1SimpleSend = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_build_l1_simple_send');
    _auditQsbBundle = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_audit_qsb_bundle');
    _parsePaymentUri = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_parse_payment_uri');
    _buildPaymentUri = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_build_payment_uri');
    _walletDetectImport = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_wallet_detect_import');
    _walletImport = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_wallet_import');
    _batcherStatus = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_batcher_status');
    _batcherSubmitZeroFee = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_batcher_submit_zero_fee');
    _batcherSettleNow = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_batcher_settle_now');
    _batcherReceipt = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_batcher_receipt');
    _batcherEscape = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_batcher_escape');
    _mcpm2Seal = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_mcpm2_seal');
    _mcpm2Scan = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_mcpm2_scan');
    _mcpm2VerifyTvk = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_mcpm2_verify_tvk');
    _batcherAutoSplitPlan = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_batcher_auto_split_plan');

    _swapSupportedPairs = _tryLookupNoArg('mastercoin_mobile_swap_supported_pairs');
    _swapPlan = _tryLookupStrArg('mastercoin_mobile_swap_plan');
    _swapSafetyCheck = _tryLookupStrArg('mastercoin_mobile_swap_safety_check');
    _swapMakerUrlCheck = _tryLookupStrArg('mastercoin_mobile_swap_maker_url_check');
    _commerceEvaluateCheckout =
        _tryLookupStrArg('mastercoin_mobile_commerce_evaluate_checkout');
    _commercePosInvoice =
        _tryLookupStrArg('mastercoin_mobile_commerce_pos_invoice');
    _commerceChatSeal = _tryLookupStrArg('mastercoin_mobile_commerce_chat_seal');
    _commerceChatOpen = _tryLookupStrArg('mastercoin_mobile_commerce_chat_open');
    _commerceSelectiveReceipt =
        _tryLookupStrArg('mastercoin_mobile_commerce_selective_receipt');
  }

  /// Opens `libmastercoin_mobile` for the current platform (iOS staticlib,
  /// Android/Linux `.so`, macOS `.dylib`, Windows `.dll`).
  factory MastercoinFfi.open({String? explicitPath}) {
    if (explicitPath != null && explicitPath.isNotEmpty) {
      return MastercoinFfi(DynamicLibrary.open(explicitPath));
    }
    final envPath = Platform.environment['MASTERCOIN_MOBILE_LIB'];
    if (envPath != null && envPath.isNotEmpty && File(envPath).existsSync()) {
      return MastercoinFfi(DynamicLibrary.open(envPath));
    }
    if (Platform.isIOS) {
      return MastercoinFfi(DynamicLibrary.process());
    }
    if (Platform.isAndroid) {
      return MastercoinFfi(DynamicLibrary.open('libmastercoin_mobile.so'));
    }
    final libName = Platform.isMacOS
        ? 'libmastercoin_mobile.dylib'
        : Platform.isWindows
            ? 'mastercoin_mobile.dll'
            : 'libmastercoin_mobile.so';

    if (Platform.isMacOS) {
      // Inside a standalone Mastercoin.app bundle, load from Contents/Frameworks/.
      final appFrameworks =
          '${File(Platform.resolvedExecutable).parent.parent.path}/Frameworks/$libName';
      if (File(appFrameworks).existsSync()) {
        return MastercoinFfi(DynamicLibrary.open(appFrameworks));
      }
    }

    for (final candidate in [
      libName,
      '../../rust/target/release/$libName',
      '../../rust/target/debug/$libName',
      'rust/target/release/$libName',
      'rust/target/debug/$libName',
    ]) {
      if (File(candidate).existsSync()) {
        return MastercoinFfi(DynamicLibrary.open(candidate));
      }
    }
    return MastercoinFfi(DynamicLibrary.open(libName));
  }

  Map<String, dynamic> _decodeResult(Pointer<Uint8> ptr) {
    if (ptr == nullptr) {
      throw const MastercoinFfiException('FFI returned null pointer');
    }
    try {
      var len = 0;
      while (ptr[len] != 0) {
        len++;
      }
      final bytes = ptr.asTypedList(len);
      final text = utf8.decode(bytes);
      final parsed = jsonDecode(text);
      if (parsed is! Map<String, dynamic>) {
        throw const MastercoinFfiException('FFI returned non-object JSON');
      }
      if (parsed['ok'] != true) {
        throw MastercoinFfiException(
          (parsed['error'] as String?) ?? 'unknown Mastercoin FFI error',
        );
      }
      return parsed;
    } finally {
      _freeString(ptr);
    }
  }

  Map<String, dynamic> _callWithStr(
    String input,
    Pointer<Uint8> Function(Pointer<Uint8>) fn,
  ) {
    final encoded = utf8.encode(input);
    final totalLen = encoded.length + 1;
    final ptr = _allocBytes(totalLen);
    if (ptr == nullptr) {
      throw const MastercoinFfiException('failed to allocate FFI input buffer');
    }
    try {
      final view = ptr.asTypedList(totalLen);
      view.setAll(0, encoded);
      view[encoded.length] = 0;
      return _decodeResult(fn(ptr));
    } finally {
      _freeBytes(ptr, totalLen);
    }
  }

  Map<String, dynamic> version() => _decodeResult(_version());

  CreatedWalletBundle createWallet({
    required String passphrase,
    String poolAddr = '127.0.0.1:18700',
    String socks5Proxy = '',
  }) {
    final res = _callWithStr(
      jsonEncode({
        'passphrase': passphrase,
        'pool_addr': poolAddr,
        'socks5_proxy': socks5Proxy,
      }),
      _walletCreate,
    );
    return CreatedWalletBundle(
      session: MobileWalletSessionInfo.fromJson(res),
      recoveryPhrase: (res['recovery_phrase'] as String?) ?? '',
      recoveryCode: (res['recovery_code'] as String?) ?? '',
      mcwBase64: (res['mcw_base64'] as String?) ?? '',
      mcwSha256: (res['mcw_sha256'] as String?) ?? '',
      mcwBytes: (res['mcw_bytes'] as num?)?.toInt() ?? 0,
    );
  }

  MobileWalletSessionInfo unlockFromMcw({
    required String mcwBase64,
    required String passphrase,
    String? poolAddr,
    String socks5Proxy = '',
  }) {
    final payload = <String, dynamic>{
      'mcw_base64': mcwBase64,
      'passphrase': passphrase,
      'socks5_proxy': socks5Proxy,
    };
    if (poolAddr != null && poolAddr.trim().isNotEmpty) {
      payload['pool_addr'] = poolAddr.trim();
    }
    final res = _callWithStr(jsonEncode(payload), _walletUnlock);
    return MobileWalletSessionInfo.fromJson(res);
  }

  MobileWalletSessionInfo unlockFromRecoveryCode({
    required String recoveryCode,
    String poolAddr = '127.0.0.1:18700',
    String socks5Proxy = '',
  }) {
    final res = _callWithStr(
      jsonEncode({
        'recovery_code': recoveryCode.trim(),
        'pool_addr': poolAddr,
        'socks5_proxy': socks5Proxy,
      }),
      _walletUnlock,
    );
    return MobileWalletSessionInfo.fromJson(res);
  }

  MobileWalletSessionInfo unlockFromRecoveryPhrase({
    required String recoveryPhrase,
    String poolAddr = '127.0.0.1:18700',
    String socks5Proxy = '',
  }) {
    final res = _callWithStr(
      jsonEncode({
        'recovery_phrase': recoveryPhrase.trim(),
        'pool_addr': poolAddr,
        'socks5_proxy': socks5Proxy,
      }),
      _walletUnlock,
    );
    return MobileWalletSessionInfo.fromJson(res);
  }

  bool lockWallet(int handle) {
    final res = _decodeResult(_walletLock(handle));
    return (res['locked'] as bool?) ?? false;
  }

  MobileWalletSessionInfo walletStatus(int handle) =>
      MobileWalletSessionInfo.fromJson(_decodeResult(_walletStatus(handle)));

  SubaddressEntry deriveSubaddress(int handle, int account, int index) =>
      SubaddressEntry.fromJson(
          _decodeResult(_walletSubaddress(handle, account, index)));

  Map<String, dynamic> backupMcw(int handle, String passphrase) =>
      _callWithStr(
        jsonEncode({'passphrase': passphrase, 'confirm': true}),
        (ptr) => _walletBackupMcw(handle, ptr),
      );

  Map<String, dynamic> exportRecoveryCode(int handle) => _callWithStr(
        jsonEncode({'confirm_reveal_secret': true}),
        (ptr) => _walletExportRecovery(handle, ptr),
      );

  Map<String, dynamic> syncPool(int handle) =>
      _decodeResult(_walletSync(handle));

  Map<String, dynamic> sendShielded({
    required int handle,
    required String address,
    required int assetId,
    required int amount,
    String memo = '',
    bool batched = true,
  }) =>
      _callWithStr(
        jsonEncode({
          'address': address.trim(),
          'asset_id': assetId,
          'amount': amount,
          'memo': memo,
          'batched': batched,
        }),
        (ptr) => _walletSendShielded(handle, ptr),
      );

  Map<String, dynamic> sendCoverTraffic(int handle, int assetId) =>
      _decodeResult(_walletSendCover(handle, assetId));

  Map<String, dynamic> exportAuditKey(int handle) => _callWithStr(
        jsonEncode({'confirm': true}),
        (ptr) => _walletExportAuditKey(handle, ptr),
      );

  AddressClassification validateAddress(String address) =>
      AddressClassification.fromJson(_callWithStr(address, _validateAddress));

  SendEstimate estimateSend({
    required String rail,
    int feeRateSatVb = 5,
    bool requireQuantumSafe = false,
    bool sourceIsShielded = true,
  }) =>
      SendEstimate.fromJson(
        _callWithStr(
          jsonEncode({
            'rail': rail,
            'fee_rate_sat_vb': feeRateSatVb,
            'require_quantum_safe': requireQuantumSafe,
            'source_is_shielded': sourceIsShielded,
          }),
          _estimateSend,
        ),
      );

  Map<String, dynamic> buildL1SimpleSend(Map<String, dynamic> params) =>
      _callWithStr(jsonEncode(params), _buildL1SimpleSend);

  QsbAuditResult auditQsbBundle({
    required String bundleJson,
    String provider = 'morpheus',
  }) =>
      QsbAuditResult.fromJson(
        _callWithStr(
          jsonEncode({'bundle_json': bundleJson, 'provider': provider}),
          _auditQsbBundle,
        ),
      );

  Map<String, dynamic> parsePaymentUri(Map<String, dynamic> params) =>
      _callWithStr(jsonEncode(params), _parsePaymentUri);

  Map<String, dynamic> buildPaymentUri(Map<String, dynamic> params) =>
      _callWithStr(jsonEncode(params), _buildPaymentUri);

  /// Zero-secret auto-detection for any supported wallet import format
  /// (BIP-39, WIF, xprv/yprv/zprv, xpub/ypub/zpub, BIP-380 descriptor,
  /// Bitcoin Core dumpwallet, MCW1, mscseed1, or raw 64-hex seed).
  Map<String, dynamic> detectImportFormat(String input) =>
      _callWithStr(jsonEncode({'input': input}), _walletDetectImport);

  /// Universal wallet import: normalizes any supported wallet format into an
  /// encrypted MCW1 Mastercoin vault + active session handle (or watch-only descriptor).
  Map<String, dynamic> importUniversalWallet({
    required String input,
    String? vaultPassphrase,
    String? bip39Passphrase,
    String poolAddr = '127.0.0.1:18700',
    String socks5Proxy = '',
  }) {
    final payload = <String, dynamic>{
      'input': input,
      'pool_addr': poolAddr,
      'socks5_proxy': socks5Proxy,
    };
    if (vaultPassphrase != null && vaultPassphrase.isNotEmpty) {
      payload['vault_passphrase'] = vaultPassphrase;
    }
    if (bip39Passphrase != null && bip39Passphrase.isNotEmpty) {
      payload['bip39_passphrase'] = bip39Passphrase;
    }
    return _callWithStr(jsonEncode(payload), _walletImport);
  }

  Map<String, dynamic> batcherStatus({
    String batcherAddr = '127.0.0.1:18900',
    String socks5Proxy = '',
  }) =>
      _callWithStr(
        jsonEncode({
          'batcher_addr': batcherAddr.trim(),
          'socks5_proxy': socks5Proxy.trim(),
        }),
        _batcherStatus,
      );

  Map<String, dynamic> batcherSubmitZeroFee({
    required String wireHex,
    String batcherAddr = '127.0.0.1:18900',
    String senderTag = 'mobile-wallet',
    String fundingDepositIdHex = '',
    String socks5Proxy = '',
    int? powNonce,
  }) =>
      _callWithStr(
        jsonEncode({
          'batcher_addr': batcherAddr.trim(),
          'wire_hex': wireHex.trim(),
          'sender_tag': senderTag.trim(),
          if (fundingDepositIdHex.trim().isNotEmpty)
            'funding_deposit_id_hex': fundingDepositIdHex.trim(),
          if (socks5Proxy.trim().isNotEmpty) 'socks5_proxy': socks5Proxy.trim(),
          if (powNonce != null) 'pow_nonce': powNonce,
        }),
        _batcherSubmitZeroFee,
      );

  Map<String, dynamic> batcherSettleNow({
    required String sponsorTxid,
    required int sponsorValueSats,
    String sponsorChangeSpkHex = '',
    int sponsorVout = 0,
    int feeSats = 500,
    String batcherAddr = '127.0.0.1:18900',
    String adminToken = '',
    String socks5Proxy = '',
  }) =>
      _callWithStr(
        jsonEncode({
          'batcher_addr': batcherAddr.trim(),
          'sponsor_txid': sponsorTxid.trim(),
          'sponsor_vout': sponsorVout,
          'sponsor_value_sats': sponsorValueSats,
          'sponsor_change_spk_hex': sponsorChangeSpkHex.trim(),
          'fee_sats': feeSats,
          if (adminToken.isNotEmpty) 'admin_token': adminToken,
          if (socks5Proxy.trim().isNotEmpty) 'socks5_proxy': socks5Proxy.trim(),
        }),
        _batcherSettleNow,
      );

  Map<String, dynamic> batcherReceipt({
    required String transferDigest,
    String batcherAddr = '127.0.0.1:18900',
    String socks5Proxy = '',
  }) =>
      _callWithStr(
        jsonEncode({
          'batcher_addr': batcherAddr.trim(),
          'transfer_digest': transferDigest.trim(),
          if (socks5Proxy.trim().isNotEmpty) 'socks5_proxy': socks5Proxy.trim(),
        }),
        _batcherReceipt,
      );

  Map<String, dynamic> batcherEscape({
    required String transferDigest,
    String batcherAddr = '127.0.0.1:18900',
    String socks5Proxy = '',
  }) =>
      _callWithStr(
        jsonEncode({
          'batcher_addr': batcherAddr.trim(),
          'transfer_digest': transferDigest.trim(),
          if (socks5Proxy.trim().isNotEmpty) 'socks5_proxy': socks5Proxy.trim(),
        }),
        _batcherEscape,
      );

  Map<String, dynamic> mcpm2Seal({
    required String recipientVpkHex,
    required String recipientPkHashHex,
    required int asset,
    required int amount,
    required String saltHex,
    String network = 'signet',
  }) =>
      _callWithStr(
        jsonEncode({
          'network': network,
          'recipient_vpk_hex': recipientVpkHex.trim(),
          'recipient_pk_hash_hex': recipientPkHashHex.trim(),
          'asset': asset,
          'amount': amount,
          'salt_hex': saltHex.trim(),
        }),
        _mcpm2Seal,
      );

  Map<String, dynamic> mcpm2Scan({
    required String viewSkHex,
    required String recipientVpkHex,
    required String commitmentHex,
    required String envelopeHex,
  }) =>
      _callWithStr(
        jsonEncode({
          'view_sk_hex': viewSkHex.trim(),
          'recipient_vpk_hex': recipientVpkHex.trim(),
          'commitment_hex': commitmentHex.trim(),
          'envelope_hex': envelopeHex.trim(),
        }),
        _mcpm2Scan,
      );

  Map<String, dynamic> mcpm2VerifyTvk({
    required String envelopeHex,
    required String tvkHex,
    required String commitmentHex,
    required String recipientPkHashHex,
  }) =>
      _callWithStr(
        jsonEncode({
          'envelope_hex': envelopeHex.trim(),
          'tvk_hex': tvkHex.trim(),
          'commitment_hex': commitmentHex.trim(),
          'recipient_pk_hash_hex': recipientPkHashHex.trim(),
        }),
        _mcpm2VerifyTvk,
      );

  Map<String, dynamic> batcherAutoSplitPlan({
    required List<int> noteAmounts,
    int targetReadyNotes = 3,
    int minNoteAmount = 1000000,
  }) =>
      _callWithStr(
        jsonEncode({
          'note_amounts_csv': noteAmounts.join(','),
          'target_ready_notes': targetReadyNotes,
          'min_note_amount': minNoteAmount,
        }),
        _batcherAutoSplitPlan,
      );

  Map<String, dynamic>? trySwapSupportedPairs() {
    final fn = _swapSupportedPairs;
    if (fn == null) return null;
    try {
      return _decodeResult(fn());
    } catch (_) {
      return null;
    }
  }

  Map<String, dynamic>? trySwapPlan(Map<String, dynamic> params) {
    final fn = _swapPlan;
    if (fn == null) return null;
    try {
      return _callWithStr(jsonEncode(params), fn);
    } catch (_) {
      return null;
    }
  }

  Map<String, dynamic>? trySwapSafetyCheck(Map<String, dynamic> params) {
    final fn = _swapSafetyCheck;
    if (fn == null) return null;
    try {
      return _callWithStr(jsonEncode(params), fn);
    } catch (_) {
      return null;
    }
  }

  Map<String, dynamic>? trySwapMakerUrlCheck(Map<String, dynamic> params) {
    final fn = _swapMakerUrlCheck;
    if (fn == null) return null;
    try {
      return _callWithStr(jsonEncode(params), fn);
    } catch (_) {
      return null;
    }
  }

  Map<String, dynamic>? tryCommerceEvaluateCheckout(Map<String, dynamic> params) {
    final fn = _commerceEvaluateCheckout;
    if (fn == null) return null;
    try {
      return _callWithStr(jsonEncode(params), fn);
    } catch (_) {
      return null;
    }
  }

  Map<String, dynamic>? tryCommercePosInvoice(Map<String, dynamic> params) {
    final fn = _commercePosInvoice;
    if (fn == null) return null;
    try {
      return _callWithStr(jsonEncode(params), fn);
    } catch (_) {
      return null;
    }
  }

  Map<String, dynamic>? tryCommerceChatSeal(Map<String, dynamic> params) {
    final fn = _commerceChatSeal;
    if (fn == null) return null;
    try {
      return _callWithStr(jsonEncode(params), fn);
    } catch (_) {
      return null;
    }
  }

  Map<String, dynamic>? tryCommerceChatOpen(Map<String, dynamic> params) {
    final fn = _commerceChatOpen;
    if (fn == null) return null;
    try {
      return _callWithStr(jsonEncode(params), fn);
    } catch (_) {
      return null;
    }
  }

  Map<String, dynamic>? tryCommerceSelectiveReceipt(Map<String, dynamic> params) {
    final fn = _commerceSelectiveReceipt;
    if (fn == null) return null;
    try {
      return _callWithStr(jsonEncode(params), fn);
    } catch (_) {
      return null;
    }
  }
}
