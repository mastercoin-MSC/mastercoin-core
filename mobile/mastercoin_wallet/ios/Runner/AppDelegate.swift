import AVFoundation
import Flutter
import LocalAuthentication
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate {
  private let vaultChannelName = "org.mastercoin.wallet/secure_vault"
  private let appleChannelName = "org.mastercoin.wallet/apple_native"
  private let serviceName = "org.mastercoin.wallet.vault"
  private let allowedVaultKeys: Set<String> = ["mcw_base64", "contacts_json"]

  private var channelsAttached = false
  private var appleChannel: FlutterMethodChannel?
  private var pendingInitialUri: String?
  private var privacyCurtain: UIVisualEffectView?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    GeneratedPluginRegistrant.register(with: self)
    if let url = launchOptions?[.url] as? URL {
      deliverIncomingUri(url.absoluteString)
    }
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  override func application(
    _ app: UIApplication,
    open url: URL,
    options: [UIApplication.OpenURLOptionsKey: Any] = [:]
  ) -> Bool {
    deliverIncomingUri(url.absoluteString)
    return true
  }

  override func applicationWillResignActive(_ application: UIApplication) {
    showPrivacyCurtain(in: window)
    super.applicationWillResignActive(application)
  }

  override func applicationDidBecomeActive(_ application: UIApplication) {
    hidePrivacyCurtain()
    super.applicationDidBecomeActive(application)
  }

  func showPrivacyCurtain(in targetWindow: UIWindow?) {
    guard privacyCurtain == nil, let win = targetWindow ?? window else { return }
    let blur = UIVisualEffectView(effect: UIBlurEffect(style: .dark))
    blur.frame = win.bounds
    blur.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    win.addSubview(blur)
    privacyCurtain = blur
  }

  func hidePrivacyCurtain() {
    privacyCurtain?.removeFromSuperview()
    privacyCurtain = nil
  }

  func deliverIncomingUri(_ uri: String) {
    let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return }
    if let ch = appleChannel {
      DispatchQueue.main.async {
        ch.invokeMethod("onIncomingUri", arguments: trimmed)
      }
    } else {
      pendingInitialUri = trimmed
    }
  }

  func attachChannels(to controller: FlutterViewController) {
    guard !channelsAttached else { return }
    channelsAttached = true

    let vaultChannel = FlutterMethodChannel(
      name: vaultChannelName,
      binaryMessenger: controller.binaryMessenger
    )
    vaultChannel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return }
      let args = call.arguments as? [String: Any]
      guard let key = args?["key"] as? String, self.allowedVaultKeys.contains(key) else {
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
        if self.writeKeychain(key: key, value: value) {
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

    let native = FlutterMethodChannel(
      name: appleChannelName,
      binaryMessenger: controller.binaryMessenger
    )
    appleChannel = native
    native.setMethodCallHandler { [weak self, weak controller] call, result in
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
        result(self.writeBiometricKeychain(value: pass))
      case "readBiometricPassphrase":
        let reason = (args?["reason"] as? String) ?? "Unlock Mastercoin Vault with Face ID"
        self.readBiometricKeychain(reason: reason, result: result)
      case "hasBiometricPassphrase":
        result(self.hasBiometricKeychainItem())
      case "clearBiometricPassphrase":
        self.deleteKeychain(key: "biometric_unlock_passphrase")
        result(true)
      case "copySecure":
        let text = (args?["text"] as? String) ?? ""
        let ttlSeconds = max(5, min((args?["ttlSeconds"] as? Int) ?? 60, 300))
        let expiry = Date().addingTimeInterval(TimeInterval(ttlSeconds))
        UIPasteboard.general.setItems(
          [[UIPasteboard.typeAutomatic: text]],
          options: [
            .localOnly: true,
            .expirationDate: expiry,
          ]
        )
        result(true)
      case "getInitialUri":
        let uri = self.pendingInitialUri
        self.pendingInitialUri = nil
        result(uri)
      case "scanQrCode":
        guard let host = controller else {
          result(nil)
          return
        }
        self.presentNativeQrScanner(from: host, result: result)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  private func biometricsInfo() -> [String: Any] {
    let ctx = LAContext()
    var err: NSError?
    let canBio = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    let biometryType: String
    if canBio {
      switch ctx.biometryType {
      case .faceID: biometryType = "faceId"
      case .touchID: biometryType = "touchId"
      case .opticID: biometryType = "opticId"
      default: biometryType = "none"
      }
    } else {
      biometryType = "none"
    }
    let hasCamera = UIImagePickerController.isSourceTypeAvailable(.camera)
    return [
      "available": canBio,
      "biometryType": biometryType,
      "hasCameraQr": hasCamera,
      "platform": "ios",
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

  private func presentNativeQrScanner(from host: UIViewController, result: @escaping FlutterResult) {
    DispatchQueue.main.async {
      let auth = AVCaptureDevice.authorizationStatus(for: .video)
      let launch = {
        let scanner = MastercoinQrScannerViewController { scanned in
          result(scanned)
        }
        scanner.modalPresentationStyle = .fullScreen
        host.present(scanner, animated: true)
      }
      switch auth {
      case .authorized:
        launch()
      case .notDetermined:
        AVCaptureDevice.requestAccess(for: .video) { granted in
          DispatchQueue.main.async {
            if granted {
              launch()
            } else {
              result(FlutterError(code: "CAMERA_DENIED", message: "Camera permission denied", details: nil))
            }
          }
        }
      default:
        result(FlutterError(code: "CAMERA_DENIED", message: "Enable camera access in Settings to scan QR codes", details: nil))
      }
    }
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
    let matchQuery: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: key,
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

  private func writeBiometricKeychain(value: String) -> Bool {
    guard let data = value.data(using: .utf8) else { return false }
    deleteKeychain(key: "biometric_unlock_passphrase")
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      nil,
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      .biometryCurrentSet,
      &error
    ) else {
      return false
    }
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: "biometric_unlock_passphrase",
      kSecValueData as String: data,
      kSecAttrAccessControl as String: access,
    ]
    return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
  }

  private func hasBiometricKeychainItem() -> Bool {
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: "biometric_unlock_passphrase",
      kSecUseAuthenticationContext as String: ctx,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    let status = SecItemCopyMatching(query as CFDictionary, nil)
    return status == errSecSuccess || status == errSecInteractionNotAllowed
  }

  private func readBiometricKeychain(reason: String, result: @escaping FlutterResult) {
    DispatchQueue.global(qos: .userInitiated).async {
      let ctx = LAContext()
      ctx.localizedReason = reason
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: self.serviceName,
        kSecAttrAccount as String: "biometric_unlock_passphrase",
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
        kSecUseAuthenticationContext as String: ctx,
      ]
      var item: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &item)
      let decoded: String? = (status == errSecSuccess)
        ? (item as? Data).flatMap { String(data: $0, encoding: .utf8) }
        : nil
      DispatchQueue.main.async {
        result(decoded)
      }
    }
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

/// Zero-dependency native AVFoundation QR scanner for Mastercoin, Bitcoin, and Monero URIs.
final class MastercoinQrScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
  private let onResult: (String?) -> Void
  private var captureSession: AVCaptureSession?
  private var previewLayer: AVCaptureVideoPreviewLayer?
  private var didEmit = false
  private var torchOn = false

  init(onResult: @escaping (String?) -> Void) {
    self.onResult = onResult
    super.init(nibName: nil, bundle: nil)
  }

  required init?(coder: NSCoder) {
    fatalError("init(coder:) has not been implemented")
  }

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black
    setupCamera()
    setupOverlay()
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    previewLayer?.frame = view.layer.bounds
  }

  override func viewWillDisappear(_ animated: Bool) {
    super.viewWillDisappear(animated)
    stopSession()
  }

  private func setupCamera() {
    let session = AVCaptureSession()
    guard let device = AVCaptureDevice.default(for: .video),
          let input = try? AVCaptureDeviceInput(device: device),
          session.canAddInput(input) else {
      finish(with: nil)
      return
    }
    session.addInput(input)

    let metadataOutput = AVCaptureMetadataOutput()
    guard session.canAddOutput(metadataOutput) else {
      finish(with: nil)
      return
    }
    session.addOutput(metadataOutput)
    metadataOutput.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
    metadataOutput.metadataObjectTypes = [.qr]

    let preview = AVCaptureVideoPreviewLayer(session: session)
    preview.videoGravity = .resizeAspectFill
    preview.frame = view.layer.bounds
    view.layer.addSublayer(preview)
    self.previewLayer = preview
    self.captureSession = session

    DispatchQueue.global(qos: .userInitiated).async {
      session.startRunning()
    }
  }

  private func setupOverlay() {
    let reticle = UIView()
    reticle.translatesAutoresizingMaskIntoConstraints = false
    reticle.layer.borderColor = UIColor(red: 0.22, green: 0.74, blue: 0.97, alpha: 0.95).cgColor
    reticle.layer.borderWidth = 2.5
    reticle.layer.cornerRadius = 18
    view.addSubview(reticle)

    let titleLabel = UILabel()
    titleLabel.translatesAutoresizingMaskIntoConstraints = false
    titleLabel.text = "Scan Mastercoin / BTC / XMR QR"
    titleLabel.textColor = .white
    titleLabel.font = .systemFont(ofSize: 16, weight: .semibold)
    titleLabel.textAlignment = .center
    view.addSubview(titleLabel)

    let cancelBtn = UIButton(type: .system)
    cancelBtn.translatesAutoresizingMaskIntoConstraints = false
    cancelBtn.setTitle("Cancel", for: .normal)
    cancelBtn.setTitleColor(.white, for: .normal)
    cancelBtn.titleLabel?.font = .systemFont(ofSize: 16, weight: .semibold)
    cancelBtn.backgroundColor = UIColor.black.withAlphaComponent(0.6)
    cancelBtn.layer.cornerRadius = 20
    cancelBtn.contentEdgeInsets = UIEdgeInsets(top: 10, left: 18, bottom: 10, right: 18)
    cancelBtn.addTarget(self, action: #selector(handleCancel), for: .touchUpInside)
    view.addSubview(cancelBtn)

    let torchBtn = UIButton(type: .system)
    torchBtn.translatesAutoresizingMaskIntoConstraints = false
    torchBtn.setTitle("Flashlight", for: .normal)
    torchBtn.setTitleColor(.white, for: .normal)
    torchBtn.titleLabel?.font = .systemFont(ofSize: 16, weight: .semibold)
    torchBtn.backgroundColor = UIColor.black.withAlphaComponent(0.6)
    torchBtn.layer.cornerRadius = 20
    torchBtn.contentEdgeInsets = UIEdgeInsets(top: 10, left: 18, bottom: 10, right: 18)
    torchBtn.addTarget(self, action: #selector(handleTorch), for: .touchUpInside)
    view.addSubview(torchBtn)

    NSLayoutConstraint.activate([
      reticle.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      reticle.centerYAnchor.constraint(equalTo: view.centerYAnchor),
      reticle.widthAnchor.constraint(equalToConstant: 260),
      reticle.heightAnchor.constraint(equalToConstant: 260),

      titleLabel.bottomAnchor.constraint(equalTo: reticle.topAnchor, constant: -24),
      titleLabel.centerXAnchor.constraint(equalTo: view.centerXAnchor),

      cancelBtn.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
      cancelBtn.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -28),

      torchBtn.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
      torchBtn.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -28),
    ])
  }

  @objc private func handleCancel() {
    finish(with: nil)
  }

  @objc private func handleTorch() {
    guard let device = AVCaptureDevice.default(for: .video), device.hasTorch else { return }
    do {
      try device.lockForConfiguration()
      torchOn.toggle()
      device.torchMode = torchOn ? .on : .off
      device.unlockForConfiguration()
    } catch {}
  }

  func metadataOutput(
    _ output: AVCaptureMetadataOutput,
    didOutput metadataObjects: [AVMetadataObject],
    from connection: AVCaptureConnection
  ) {
    guard !didEmit,
          let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
          let str = obj.stringValue,
          !str.isEmpty else {
      return
    }
    let haptic = UINotificationFeedbackGenerator()
    haptic.notificationOccurred(.success)
    finish(with: str)
  }

  private func stopSession() {
    if let session = captureSession, session.isRunning {
      DispatchQueue.global(qos: .userInitiated).async {
        session.stopRunning()
      }
    }
  }

  private func finish(with value: String?) {
    guard !didEmit else { return }
    didEmit = true
    stopSession()
    dismiss(animated: true) { [onResult] in
      onResult(value)
    }
  }
}
