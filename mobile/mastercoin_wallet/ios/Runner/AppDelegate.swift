import Flutter
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate {
  private let channelName = "org.mastercoin.wallet/secure_vault"
  private let serviceName = "org.mastercoin.wallet.vault"
  private let allowedKeys: Set<String> = ["mcw_base64", "contacts_json"]
  private var privacyCurtain: UIVisualEffectView?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    GeneratedPluginRegistrant.register(with: self)

    if let controller = window?.rootViewController as? FlutterViewController {
      let channel = FlutterMethodChannel(
        name: channelName,
        binaryMessenger: controller.binaryMessenger
      )
      channel.setMethodCallHandler { [weak self] call, result in
        guard let self = self else { return }
        let args = call.arguments as? [String: Any]
        guard let key = args?["key"] as? String, self.allowedKeys.contains(key) else {
          result(FlutterError(code: "INVALID_ARG", message: "invalid or unsupported vault key", details: nil))
          return
        }
        switch call.method {
        case "read":
          result(self.readKeychain(key: key))
        case "write":
          guard let value = args?["value"] as? String else {
            result(FlutterError(code: "INVALID_ARG", message: "missing value", details: nil))
            return
          }
          let ok = self.writeKeychain(key: key, value: value)
          if ok {
            result(true)
          } else {
            result(FlutterError(code: "KEYCHAIN_ERROR", message: "failed to seal item", details: nil))
          }
        case "delete":
          self.deleteKeychain(key: key)
          result(true)
        default:
          result(FlutterMethodNotImplemented)
        }
      }
    }

    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  override func applicationWillResignActive(_ application: UIApplication) {
    // Prevent iOS app-switcher snapshots from capturing displayed recovery phrases/keys.
    if privacyCurtain == nil, let win = window {
      let blur = UIVisualEffectView(effect: UIBlurEffect(style: .dark))
      blur.frame = win.bounds
      blur.autoresizingMask = [.flexibleWidth, .flexibleHeight]
      win.addSubview(blur)
      privacyCurtain = blur
    }
    super.applicationWillResignActive(application)
  }

  override func applicationDidBecomeActive(_ application: UIApplication) {
    privacyCurtain?.removeFromSuperview()
    privacyCurtain = nil
    super.applicationDidBecomeActive(application)
  }

  private func readKeychain(key: String) -> String? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: key,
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

  private func writeKeychain(key: String, value: String) -> Bool {
    guard let data = value.data(using: .utf8) else { return false }
    // Atomic update first (avoids deleting an existing vault before the new write succeeds).
    let matchQuery: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: key,
    ]
    let updateAttrs: [String: Any] = [
      kSecValueData as String: data,
      // Hardware-sealed, unlocked-only, never backed up to iCloud.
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

  private func deleteKeychain(key: String) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: key,
    ]
    SecItemDelete(query as CFDictionary)
  }
}
