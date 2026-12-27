import 'dart:async';

import 'package:flutter/services.dart';

/// Capabilities reported by the native Apple (`iOS` / `macOS`) platform bridge.
class AppleBiometricsInfo {
  final bool available;
  final String biometryType; // "faceId" | "touchId" | "opticId" | "none"
  final bool hasCameraQr;
  final String platform; // "ios" | "macos" | "other"

  const AppleBiometricsInfo({
    required this.available,
    required this.biometryType,
    required this.hasCameraQr,
    required this.platform,
  });

  static const AppleBiometricsInfo unavailable = AppleBiometricsInfo(
    available: false,
    biometryType: 'none',
    hasCameraQr: false,
    platform: 'other',
  );

  String get displayLabel {
    switch (biometryType) {
      case 'faceId':
        return 'Face ID';
      case 'touchId':
        return 'Touch ID';
      case 'opticId':
        return 'Optic ID';
      default:
        return 'Biometrics';
    }
  }

  factory AppleBiometricsInfo.fromMap(Map<Object?, Object?> map) {
    return AppleBiometricsInfo(
      available: map['available'] == true,
      biometryType: (map['biometryType'] as String?) ?? 'none',
      hasCameraQr: map['hasCameraQr'] == true,
      platform: (map['platform'] as String?) ?? 'other',
    );
  }
}

/// Zero-dependency MethodChannel bridge to native Apple (`iOS` & `macOS`) APIs:
/// - Face ID / Touch ID (`LocalAuthentication` + hardware Keychain)
/// - Native `AVFoundation` QR code camera scanner (iOS)
/// - `mastercoin://` & `bitcoin:` URL scheme deep-link delivery
/// - Local-only auto-expiring clipboard (`UIPasteboard` / `NSPasteboard`)
class AppleNativeBridge {
  static const MethodChannel defaultChannel =
      MethodChannel('org.mastercoin.wallet/apple_native');

  final MethodChannel _channel;
  void Function(String uri)? _uriHandler;

  AppleNativeBridge({MethodChannel channel = defaultChannel})
      : _channel = channel {
    _channel.setMethodCallHandler(_handleNativeCall);
  }

  Future<dynamic> _handleNativeCall(MethodCall call) async {
    if (call.method == 'onIncomingUri') {
      final raw = call.arguments;
      if (raw is String && raw.trim().isNotEmpty) {
        _uriHandler?.call(raw.trim());
      }
    }
    return null;
  }

  void setIncomingUriHandler(void Function(String uri)? handler) {
    _uriHandler = handler;
  }

  Future<AppleBiometricsInfo> getBiometricsInfo() async {
    try {
      final res = await _channel.invokeMethod<Object?>('biometricsInfo');
      if (res is Map<Object?, Object?>) {
        return AppleBiometricsInfo.fromMap(res);
      }
      return AppleBiometricsInfo.unavailable;
    } on MissingPluginException {
      return AppleBiometricsInfo.unavailable;
    } on PlatformException {
      return AppleBiometricsInfo.unavailable;
    }
  }

  Future<bool> hasBiometricPassphrase() async {
    try {
      return (await _channel.invokeMethod<bool>('hasBiometricPassphrase')) ==
          true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<bool> saveBiometricPassphrase(String passphrase) async {
    try {
      return (await _channel.invokeMethod<bool>(
            'saveBiometricPassphrase',
            {'passphrase': passphrase},
          )) ==
          true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<String?> readBiometricPassphrase({
    String reason = 'Unlock Mastercoin Vault',
  }) async {
    try {
      final res = await _channel.invokeMethod<String>(
        'readBiometricPassphrase',
        {'reason': reason},
      );
      if (res == null || res.isEmpty) return null;
      return res;
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  Future<void> clearBiometricPassphrase() async {
    try {
      await _channel.invokeMethod<bool>('clearBiometricPassphrase');
    } on MissingPluginException {
      // No-op on non-Apple platforms.
    } on PlatformException {
      // Best-effort clear.
    }
  }

  /// Launches the native iOS AVFoundation QR scanner. Returns the decoded
  /// QR payload, or `null` if cancelled or unsupported on this platform.
  Future<String?> scanQrCode() async {
    try {
      final res = await _channel.invokeMethod<String>('scanQrCode');
      if (res == null || res.trim().isEmpty) return null;
      return res.trim();
    } on MissingPluginException {
      return null;
    }
  }

  /// Copies sensitive text to a local-only, auto-expiring Apple pasteboard
  /// (falls back to standard Flutter clipboard + timer on other platforms).
  Future<void> copySecure(String text, {int ttlSeconds = 60}) async {
    try {
      final ok = await _channel.invokeMethod<bool>(
        'copySecure',
        {'text': text, 'ttlSeconds': ttlSeconds},
      );
      if (ok == true) return;
    } on MissingPluginException {
      // Fallback below.
    } on PlatformException {
      // Fallback below.
    }
    await Clipboard.setData(ClipboardData(text: text));
    Timer(Duration(seconds: ttlSeconds), () async {
      try {
        final cur = await Clipboard.getData(Clipboard.kTextPlain);
        if (cur?.text == text) {
          await Clipboard.setData(const ClipboardData(text: ''));
        }
      } catch (_) {}
    });
  }

  Future<String?> getInitialUri() async {
    try {
      final res = await _channel.invokeMethod<String>('getInitialUri');
      if (res == null || res.trim().isEmpty) return null;
      return res.trim();
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }
}
