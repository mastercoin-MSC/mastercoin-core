# Apple Guide — Mastercoin on Mac (Apple Silicon) and iPhone

Build, codesign, notarize, and run the two Apple clients:

- **Mastercoin-Qt.app / Mastercoin.app on macOS** — the Qt desktop wallet
  plus the optional Flutter `Mastercoin.app`, packaged by
  [bundle_macos_release.sh](../../contrib/mastercoin/tools/bundle_macos_release.sh).
- **Mastercoin Mobile on iPhone** — the Flutter wallet in
  `mobile/mastercoin_wallet/`, shipped via Xcode / TestFlight or run in
  the Simulator.

Related design records: [MOBILE-WALLET-DESIGN.md](MOBILE-WALLET-DESIGN.md)
and [DESKTOP-AND-QUANTUM-GUIDE.md](DESKTOP-AND-QUANTUM-GUIDE.md).

> **Experimental / unaudited disclaimer.** Atomic swaps (including
> BTC/Omni <-> Monero swaps) are **experimental and unaudited**. Do not
> use them with mainnet funds you cannot afford to lose. The same
> caution applies to any pre-release Apple build produced with this
> guide: verify checksums, prefer signet/regtest first, and keep seed
> backups offline.

## macOS — build on Apple Silicon

Prerequisites: Xcode Command Line Tools, Homebrew Qt 5 (`qt@5`), and a
built tree (`./autogen.sh && ./configure && make`) plus the Rust suite
(`cargo build --release --manifest-path rust/Cargo.toml`).

Ad-hoc bundle (unchanged default, no Apple Developer account needed):

```sh
contrib/mastercoin/tools/bundle_macos_release.sh --tag v24.1.0 --dmg --allow-missing-rust
```

This produces `dist/mastercoin-core-<tag>-arm64-apple-darwin.tar.gz`
and, with `--dmg`, a drag-and-drop `.dmg` containing
`Mastercoin-Qt.app`. Every Mach-O is ad-hoc signed
(`codesign --force --sign -`), which Apple Silicon requires to launch.

To include the Flutter macOS app alongside `Mastercoin-Qt.app` in the
stage and DMG:

```sh
# In mobile/mastercoin_wallet: flutter build macos --release
contrib/mastercoin/tools/bundle_macos_release.sh --tag v24.1.0 --dmg \
  --flutter-app mobile/mastercoin_wallet/build/macos/Build/Products/Release/Mastercoin.app
```

## macOS — Developer ID signing (hardened runtime)

For distribution outside the Mac App Store, sign with a
*Developer ID Application* certificate so Gatekeeper accepts the apps:

```sh
security find-identity -v -p codesigning   # find your Developer ID
contrib/mastercoin/tools/bundle_macos_release.sh --tag v24.1.0 --dmg \
  --sign-identity "Developer ID Application: Example Corp (TEAMID1234)" \
  --flutter-app mobile/mastercoin_wallet/build/macos/Build/Products/Release/Mastercoin.app
```

With `--sign-identity`, the script signs every dylib, CLI binary,
`Mastercoin-Qt.app`, and the Flutter app with
`codesign --options runtime --timestamp` (hardened runtime). Without
it, behaviour is byte-for-byte the previous ad-hoc flow.

Verify locally:

```sh
codesign --verify --deep --strict --verbose=2 dist/*/Mastercoin-Qt.app
spctl --assess --type execute --verbose dist/*/Mastercoin-Qt.app   # after notarization
```

## macOS — notarization

Store notary credentials once, then pass the profile name:

```sh
xcrun notarytool store-credentials "mastercoin-notary" \
  --apple-id "you@example.com" --team-id TEAMID1234
contrib/mastercoin/tools/bundle_macos_release.sh --tag v24.1.0 --dmg \
  --sign-identity "Developer ID Application: Example Corp (TEAMID1234)" \
  --notarize-profile mastercoin-notary \
  --flutter-app mobile/mastercoin_wallet/build/macos/Build/Products/Release/Mastercoin.app
```

`--notarize-profile` requires `--sign-identity` (Apple only notarizes
Developer ID-signed software). The script runs
`xcrun notarytool submit --keychain-profile <profile> --wait` and
`xcrun stapler staple` (plus `stapler validate`) on each `.app` and on
the `.dmg`. Apps are zipped with `ditto -c -k --keepParent` for
submission; the stapled ticket travels inside the app/DMG itself.

## macOS — run Mastercoin Desktop as a LaunchAgent

`mastercoin-desktop` serves its UI on loopback only
(`--listen 127.0.0.1:8080`). The template
[org.mastercoin.desktop.plist](../../contrib/mastercoin/macos/org.mastercoin.desktop.plist)
installs it as a per-user LaunchAgent with `RunAtLoad` and `KeepAlive`:

```sh
mkdir -p ~/Library/Logs/Mastercoin ~/Library/LaunchAgents
sed "s|__HOME__|$HOME|g; s|__MASTERCOIN_DESKTOP_BIN__|/usr/local/bin/mastercoin-desktop|g" \
  contrib/mastercoin/macos/org.mastercoin.desktop.plist \
  > ~/Library/LaunchAgents/org.mastercoin.desktop.plist
plutil -lint ~/Library/LaunchAgents/org.mastercoin.desktop.plist
launchctl load ~/Library/LaunchAgents/org.mastercoin.desktop.plist
tail -f ~/Library/Logs/Mastercoin/mastercoin-desktop.log
```

Point `__MASTERCOIN_DESKTOP_BIN__` at the `bin/mastercoin-desktop`
from the release bundle if you did not install it system-wide.
Unload with `launchctl unload ~/Library/LaunchAgents/org.mastercoin.desktop.plist`.

## iPhone — build Mastercoin Mobile

The iOS app declares its privacy posture in
[PrivacyInfo.xcprivacy](../../mobile/mastercoin_wallet/ios/Runner/PrivacyInfo.xcprivacy):
`NSPrivacyTracking` is false, no tracking domains, no collected data
types, and the required-reason APIs the Flutter engine touches
(`UserDefaults` `CA92.1`, file timestamps `C617.1`). Validate any edit:

```sh
plutil -lint mobile/mastercoin_wallet/ios/Runner/PrivacyInfo.xcprivacy
cd mobile/mastercoin_wallet && flutter build ios --release   # or open ios/Runner.xcworkspace in Xcode
```

### TestFlight / App Store Connect

1. In Xcode, select the `Runner` scheme with *Any iOS Device* and set
   your signing team (a paid Apple Developer account is required).
2. `Product > Archive`, then *Distribute App > TestFlight & App Store*.
3. In App Store Connect, confirm the privacy manifest is accepted —
   a missing or inaccurate `PrivacyInfo.xcprivacy` is the most common
   rejection for Flutter wallets.
4. Invite testers in TestFlight; they install the same signed build
   that App Review sees.

### Simulator, Face ID, and QR scanning

```sh
cd mobile/mastercoin_wallet
flutter run -d "iPhone 16"        # or: open -a Simulator
```

- **Face ID:** the Simulator cannot do real biometrics. Use
  *Features > Face ID > Enrolled* and *Matching Face / Non-matching
  Face* to exercise the `local_auth` success and failure paths. On a
  physical iPhone, Face ID prompts come from the system — the wallet
  never sees biometric data.
- **QR scanner:** the camera feed uses AVFoundation (via the QR
  scanning plugin) and needs `NSCameraUsageDescription` in
  `Info.plist` on device. The Simulator has no camera: use its
  photo-library / drag-and-drop image import path, or test scanning
  on hardware before a TestFlight build.

## Checklist before shipping an Apple build

- [ ] `bash -n contrib/mastercoin/tools/bundle_macos_release.sh`
- [ ] `plutil -lint` passes on `PrivacyInfo.xcprivacy` and the LaunchAgent plist
- [ ] `python3 -m unittest contrib/mastercoin/tools/tests/test_apple_packaging.py`
- [ ] `python3 contrib/mastercoin/tools/check_doc_links.py`
- [ ] DMG opens on a clean Apple Silicon Mac; `spctl` accepts the stapled apps
- [ ] TestFlight build installs on a physical iPhone; Face ID unlock and QR scan verified
