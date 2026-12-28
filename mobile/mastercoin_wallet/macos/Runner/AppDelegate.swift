import Cocoa
import FlutterMacOS
import LocalAuthentication
import Security

@main
class AppDelegate: FlutterAppDelegate {
  private var nativeChannel: FlutterMethodChannel?
  private var pendingInitialUri: String?

  override func applicationDidFinishLaunching(_ notification: Notification) {
    NSAppleEventManager.shared().setEventHandler(
      self,
      andSelector: #selector(handleGetURLEvent(_:withReplyEvent:)),
      forEventClass: AEEventClass(kInternetEventClass),
      andEventID: AEEventID(kAEGetURL)
    )
    super.applicationDidFinishLaunching(notification)
  }

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }

  @objc private func handleGetURLEvent(
    _ event: NSAppleEventDescriptor,
    withReplyEvent replyEvent: NSAppleEventDescriptor
  ) {
    guard let urlStr = event.paramDescriptor(forKeyword: AEKeyword(keyDirectObject))?.stringValue else {
      return
    }
    deliverIncomingUri(urlStr)
  }

  override func application(_ application: NSApplication, open urls: [URL]) {
    for url in urls {
      deliverIncomingUri(url.absoluteString)
    }
  }

  func attachNativeChannels(to controller: FlutterViewController) {
    let messenger = controller.engine.binaryMessenger

    // 1. Hardware-sealed macOS Keychain vault channel (same contract as iOS/Android)
    let vaultChannel = FlutterMethodChannel(
      name: "org.mastercoin.wallet/secure_vault",
      binaryMessenger: messenger
    )
    let allowedKeys: Set<String> = ["mcw_base64", "contacts_json"]
    vaultChannel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return }
      let args = call.arguments as? [String: Any]
      guard let key = args?["key"] as? String, allowedKeys.contains(key) else {
        result(FlutterError(code: "INVALID_ARG", message: "invalid or unsupported vault key", details: nil))
        return
      }
      switch call.method {
      case "read":
        result(self.readKeychain(account: key))
      case "write":
        guard let value = args?["value"] as? String else {
          result(FlutterError(code: "INVALID_ARG", message: "missing value", details: nil))
          return
        }
        if self.writeKeychain(account: key, value: value) {
          result(true)
        } else {
          result(FlutterError(code: "KEYCHAIN_ERROR", message: "failed to seal item in macOS Keychain", details: nil))
        }
      case "delete":
        self.deleteKeychain(account: key)
        result(true)
      default:
        result(FlutterMethodNotImplemented)
      }
    }

    // 2. Native Apple platform capabilities (Touch ID, deep links, ephemeral pasteboard)
    let appleChannel = FlutterMethodChannel(
      name: "org.mastercoin.wallet/apple_native",
      binaryMessenger: messenger
    )
    self.nativeChannel = appleChannel
    appleChannel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return }
      let args = call.arguments as? [String: Any]
      switch call.method {
      case "biometricsInfo":
        result(self.biometricsInfo())
      case "authenticateBiometrics":
        let reason = (args?["reason"] as? String) ?? "Unlock Mastercoin Vault"
        self.authenticateBiometrics(reason: reason, result: result)
      case "saveBiometricPassphrase":
        guard let pass = args?["passphrase"] as? String, !pass.isEmpty else {
          result(FlutterError(code: "INVALID_ARG", message: "missing passphrase", details: nil))
          return
        }
        let ok = self.writeKeychain(account: "biometric_unlock_passphrase", value: pass)
        result(ok)
      case "readBiometricPassphrase":
        let reason = (args?["reason"] as? String) ?? "Unlock Mastercoin Vault with Touch ID"
        self.authenticateBiometrics(reason: reason) { authRes in
          if let ok = authRes as? Bool, ok {
            result(self.readKeychain(account: "biometric_unlock_passphrase"))
          } else {
            result(nil)
          }
        }
      case "hasBiometricPassphrase":
        result(self.readKeychain(account: "biometric_unlock_passphrase") != nil)
      case "clearBiometricPassphrase":
        self.deleteKeychain(account: "biometric_unlock_passphrase")
        result(true)
      case "copySecure":
        let text = (args?["text"] as? String) ?? ""
        let ttlSeconds = (args?["ttlSeconds"] as? Int) ?? 60
        self.copySecure(text: text, ttlSeconds: ttlSeconds)
        result(true)
      case "getInitialUri":
        let uri = self.pendingInitialUri
        self.pendingInitialUri = nil
        result(uri)
      case "scanQrCode":
        // Native camera QR scanning is iOS-only; macOS returns nil gracefully.
        result(nil)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  private func deliverIncomingUri(_ uri: String) {
    let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return }
    if let ch = nativeChannel {
      DispatchQueue.main.async {
        ch.invokeMethod("onIncomingUri", arguments: trimmed)
      }
    } else {
      pendingInitialUri = trimmed
    }
  }

  private func biometricsInfo() -> [String: Any] {
    let ctx = LAContext()
    var err: NSError?
    let canBiometric = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    let biometryType: String
    if canBiometric {
      switch ctx.biometryType {
      case .touchID: biometryType = "touchId"
      case .faceID: biometryType = "faceId"
      case .opticID: biometryType = "opticId"
      default: biometryType = "none"
      }
    } else {
      biometryType = "none"
    }
    return [
      "available": canBiometric,
      "biometryType": biometryType,
      "hasCameraQr": false,
      "platform": "macos",
    ]
  }

  private func authenticateBiometrics(reason: String, result: @escaping FlutterResult) {
    let ctx = LAContext()
    ctx.localizedFallbackTitle = "Use Passphrase"
    var err: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
      result(false)
      return
    }
    ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, _ in
      DispatchQueue.main.async {
        result(ok)
      }
    }
  }

  private func copySecure(text: String, ttlSeconds: Int) {
    let pb = NSPasteboard.general
    pb.clearContents()
    // Mark concealed + transient so macOS clipboard managers & Universal Clipboard ignore it.
    let item = NSPasteboardItem()
    item.setString(text, forType: .string)
    item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
    item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
    item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType"))
    pb.writeObjects([item])
    let capturedChangeCount = pb.changeCount
    let clampedTtl = max(5, min(ttlSeconds, 300))
    DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(clampedTtl)) {
      if NSPasteboard.general.changeCount == capturedChangeCount {
        NSPasteboard.general.clearContents()
      }
    }
  }

  private let serviceName = "org.mastercoin.wallet.vault"

  private func readKeychain(account: String) -> String? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let data = item as? Data else {
      return nil
    }
    return String(data: data, encoding: .utf8)
  }

  private func writeKeychain(account: String, value: String) -> Bool {
    guard let data = value.data(using: .utf8) else { return false }
    let matchQuery: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: account,
    ]
    let updateAttrs: [String: Any] = [
      kSecValueData as String: data,
      kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    ]
    let updateStatus = SecItemUpdate(matchQuery as CFDictionary, updateAttrs as CFDictionary)
    if updateStatus == errSecSuccess {
      return true
    }
    if updateStatus != errSecItemNotFound {
      return false
    }
    var addQuery = matchQuery
    addQuery[kSecValueData as String] = data
    addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
  }

  private func deleteKeychain(account: String) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: account,
    ]
    SecItemDelete(query as CFDictionary)
  }
}
