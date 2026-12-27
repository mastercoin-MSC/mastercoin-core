# Linux, Windows & Android Native Install Guide

Mastercoin Desktop runs natively on Linux, Windows 10/11, and Android 11+
with full operating-system integration — `mastercoin://` payment links,
chromeless `--app-window` mode, hardened background services, and
per-user installs that never require Administrator or `root` rights.
For the wallet itself (privacy rails, quantum-safe sends, contacts), see
the [Desktop & Quantum Guide](DESKTOP-AND-QUANTUM-GUIDE.md); for the
mobile design, see the [Mobile Wallet Design](MOBILE-WALLET-DESIGN.md).

> **Security & Experimental Disclaimer.** Atomic swaps and the
> experimental shielded/batcher rails are **unaudited**. Test on
> Signet/Stagenet first with small amounts, and back up your 24-word
> recovery phrase **offline** (paper or metal, never a cloud note or a
> photo) before sending real funds on any platform.

---

## Linux

### Choose a package

| Package | Best for | Privileges |
| --- | --- | --- |
| Portable `.tar.gz` | Any `x86_64`/`aarch64` distro, air-gapped machines | None (per-user) |
| `.deb` | Debian/Ubuntu and derivatives | Standard package install |
| `AppImage` | Fedora, Arch, and everything else (single file) | None (per-user) |

All three ship the same binaries (`mastercoin-desktop`, `mastercoin-qt`,
`mastercoind`, `mastercoin-cli` and the Rust suite), the FreeDesktop
entries ([`mastercoin-desktop.desktop`](../../contrib/mastercoin/linux/mastercoin-desktop.desktop)
and [`mastercoin-qt.desktop`](../../contrib/mastercoin/linux/mastercoin-qt.desktop)),
the scalable [`mastercoin.svg`](../../contrib/mastercoin/linux/mastercoin.svg)
(hicolor icon theme), and the hardened
[`mastercoin-desktop.service`](../../contrib/mastercoin/linux/mastercoin-desktop.service)
systemd user unit. Verify every download against the `SHA256SUMS` that
ships with the release (`sha256sum -c SHA256SUMS`) and, when present, its
detached `SHA256SUMS.asc` GPG signature.

### Portable tarball (any distro)

```sh
tar -xzf mastercoin-core-<version>-x86_64-linux-gnu.tar.gz
cd mastercoin-core-<version>-x86_64-linux-gnu
./bin/mastercoin-desktop --managed --app-window   # chromeless native-style window
./bin/mastercoin-desktop --managed --open        # browser mode at http://127.0.0.1:8080
./bin/mastercoin-qt                              # full-node Qt wallet
```

To install per-user, copy `bin/*` to `~/.local/bin/`, the `.desktop`
files to `~/.local/share/applications/`, the icon to
`~/.local/share/icons/hicolor/scalable/apps/mastercoin.svg`, and refresh
the caches when the tools are present:

```sh
update-desktop-database ~/.local/share/applications
gtk-update-icon-cache -q ~/.local/share/icons/hicolor
```

### Debian/Ubuntu (`.deb`)

```sh
sudo apt install ./mastercoin-core_<version>_amd64.deb
```

The package installs into `/usr/bin`, `/usr/share/applications`,
`/usr/share/icons/hicolor/scalable/apps`, and
`/usr/lib/systemd/user/`. Its `postinst` runs `update-desktop-database`
and `gtk-update-icon-cache` when present, so Mastercoin appears in the
launcher immediately. Remove it with `sudo apt remove mastercoin-core`.

### AppImage (Fedora, Arch, and others)

```sh
chmod +x Mastercoin-<version>-x86_64.AppImage
./Mastercoin-<version>-x86_64.AppImage --app-window
```

The AppDir is self-contained (`AppRun`, the `.desktop` entry,
`mastercoin.svg`, and `.DirIcon`) and needs no install step. Deleting the
single file removes the app.

### `mastercoin://` payment links

Both `.desktop` entries declare
`MimeType=x-scheme-handler/mastercoin;x-scheme-handler/bitcoin;`, with
`Exec=mastercoin-desktop --managed --app-window --uri %u`. After
installing, prefer Mastercoin Desktop explicitly with:

```sh
xdg-mime default mastercoin-desktop.desktop x-scheme-handler/mastercoin
xdg-mime default mastercoin-desktop.desktop x-scheme-handler/bitcoin
xdg-open 'mastercoin:1YourAddress?amount=0.1'   # opens the app window
```

Right-clicking the launcher offers Desktop Actions (**Open Payment URI**
and **Open in Browser Mode**). `mastercoin-qt %u` handles the same
schemes from the full-node wallet.

### Hardened background service (systemd --user)

For an always-available loopback wallet, enable the user unit instead of
leaving a terminal open:

```sh
mkdir -p ~/.config/systemd/user
cp /usr/lib/systemd/user/mastercoin-desktop.service ~/.config/systemd/user/
# or, from a portable tree:
# cp lib/systemd/user/mastercoin-desktop.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now mastercoin-desktop.service
systemctl --user status mastercoin-desktop.service
journalctl --user -u mastercoin-desktop.service -f
```

The unit runs `mastercoin-desktop --managed --listen 127.0.0.1:8080`
(loopback only) under strict sandboxing: `NoNewPrivileges=yes`,
`PrivateTmp=yes`, `ProtectSystem=strict`, `UMask=0077`,
`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`,
`LockPersonality=yes`, `MemoryDenyWriteExecute=yes`,
`Restart=on-failure`, and `RestartSec=5`. Point `ReadWritePaths` at your
data directory if you keep it outside `~/.local/share/mastercoin`.

### Building a Linux release (maintainers)

Build with [`bundle_linux_release.sh`](../../contrib/mastercoin/tools/bundle_linux_release.sh),
which mirrors [`bundle_macos_release.sh`](../../contrib/mastercoin/tools/bundle_macos_release.sh).
Always preview with `--dry-run` on an unbuilt tree first:

```sh
contrib/mastercoin/tools/bundle_linux_release.sh --version v24.1.0 --dry-run
cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-desktop
contrib/mastercoin/tools/bundle_linux_release.sh --version v24.1.0 \
  --bin-dir rust/target/release --out-dir dist \
  --deb --appimage --check-portability
```

`--check-portability` audits `readelf -d` / `ldd` output for unexpected
shared dependencies, `--gpg-key <fingerprint>` adds a detached ASCII-
armored `SHA256SUMS.asc`, and every artifact lands in `SHA256SUMS`.

---

## Windows

### Wizard installer (recommended)

Run `Mastercoin-Setup-<version>-x86_64.exe`, which is built from
[`mastercoin-desktop.iss`](../../contrib/mastercoin/windows/mastercoin-desktop.iss)
(Inno Setup 6, modern wizard, LZMA2 compression). It installs per-user
to `%LOCALAPPDATA%\Programs\Mastercoin` by default with
`PrivilegesRequired=lowest` — **no Administrator prompt** — and offers:

- Start Menu and optional Desktop shortcuts launching
  `mastercoin-desktop.exe --managed --app-window`.
- Per-user `HKCU` registration of `mastercoin://` links, removed
  automatically on uninstall (`uninsdeletekey`).
- A "Launch Mastercoin Desktop" checkbox on the final page.

`--app-window` opens the wallet in a chromeless Edge/Chrome app window
(a native-feeling window with no tabs or address bar). If no Chromium-
based browser is available, use `--managed --open` to open
`http://127.0.0.1:8080` in your default browser instead.

### Portable zip (no install)

Extract `mastercoin-core-<version>-x86_64-windows.zip` anywhere and run
`mastercoin-desktop.exe --managed --app-window`. To register payment
links and a Start Menu shortcut for a portable copy (per-user, zero
Administrator rights), run
[`register-mastercoin-uri.ps1`](../../contrib/mastercoin/windows/register-mastercoin-uri.ps1):

```powershell
powershell -ExecutionPolicy Bypass -File register-mastercoin-uri.ps1
powershell -ExecutionPolicy Bypass -File register-mastercoin-uri.ps1 -ExePath "$env:LOCALAPPDATA\Programs\Mastercoin\mastercoin-desktop.exe"
powershell -ExecutionPolicy Bypass -File register-mastercoin-uri.ps1 -NoShortcut -WhatIf
powershell -ExecutionPolicy Bypass -File register-mastercoin-uri.ps1 -Uninstall
```

The script strictly validates the `.exe` path (existing, absolute, no
control characters or embedded quotes/metacharacters), writes only
`HKCU:\Software\Classes\mastercoin\shell\open\command` as
`"<exe>" --managed --app-window --uri "%1"` (plus `bitcoin` unless
`-NoBitcoinScheme` is given), creates the `Mastercoin Desktop.lnk`
shortcut via `WScript.Shell`, and supports `-WhatIf`
(`SupportsShouldProcess`). `-Uninstall` removes the keys and shortcut.

### Building a Windows release (maintainers)

Build and sign with [`bundle_windows_release.ps1`](../../contrib/mastercoin/tools/bundle_windows_release.ps1):

```powershell
powershell -ExecutionPolicy Bypass -File contrib/mastercoin/tools/bundle_windows_release.ps1 -Version v24.1.0 -BinDir .\bin -OutDir dist -DryRun
powershell -ExecutionPolicy Bypass -File contrib/mastercoin/tools/bundle_windows_release.ps1 -Version v24.1.0 -BinDir .\bin -OutDir dist -BuildInstaller
powershell -ExecutionPolicy Bypass -File contrib/mastercoin/tools/bundle_windows_release.ps1 -Version v24.1.0 -BinDir .\bin -OutDir dist -BuildInstaller -SignThumbprint <40-hex-thumbprint>
```

`-BuildInstaller` invokes Inno Setup (`iscc.exe`) on
`mastercoin-desktop.iss`. Authenticode signing uses `signtool.exe` with
SHA-256 and an RFC 3161 timestamp (`-TimestampUrl`, default
`https://timestamp.digicert.com`) via either a certificate-store
`-SignThumbprint` or `-SignPfx` (password read from the environment
variable named by `-SignPfxPasswordEnv`, never hard-coded). Hashes are
written to `SHA256SUMS.txt` with `Get-FileHash -Algorithm SHA256`.

---

## Android

The Android wallet lives under `mobile/mastercoin_wallet` and mirrors
the desktop feature set with hardware-backed key protection. See the
[Mobile Wallet Design](MOBILE-WALLET-DESIGN.md) for the full spec.

- **StrongBox Hardware Keystore.** Spending keys are generated and held
  in the Android Keystore, backed by StrongBox / Titan M (falling back
  to the Trusted Execution Environment on devices without StrongBox),
  with AES-256-GCM wrapping. Keys never leave the secure element.
- **Native `BiometricPrompt`.** Unlock and signing require a Class-3
  biometric (fingerprint/face) or device credential via
  `BiometricPrompt` with `setUserAuthenticationRequired(true)` and
  `setInvalidatedByBiometricEnrollment(true)`, so a new fingerprint
  invalidates the key.
- **Android 13+ sensitive clipboard.** Copied addresses, recovery
  phrases, and payment codes are flagged with
  `EXTRA_IS_SENSITIVE` (hidden previews) and auto-cleared after a short
  timeout, so secrets do not linger in clipboard history.
- **Home Screen App Shortcuts.** Long-pressing the app icon offers
  Send, Receive/QR, Scan, and Privacy shortcuts straight into the
  matching screens.
- **Deep links.** The app declares an intent-filter for
  `mastercoin://` (and `bitcoin:`) so tapping a payment link in a
  browser or messenger opens the send screen pre-filled. Malformed or
  oversized URIs are rejected and the amount/address are always shown
  for confirmation before signing.
- **Reproducible release builds.** Maintainers produce signed
  APK/AAB artifacts with the `build_android_release.sh` release script
  and publish `SHA256SUMS` alongside them; verify the hash (and the
  signer's certificate fingerprint) before installing a sideloaded APK,
  and prefer the official store build when available.

> **Security & Experimental Disclaimer (applies to Android too).**
> Atomic swaps and shielded/batcher rails are unaudited and
> experimental. Use Signet/Stagenet for testing, keep amounts small on
> mainnet, and store the 24-word recovery phrase offline — StrongBox
> protects the phone, not a phrase typed into a cloud app.

---

## Verifying any release

1. Confirm the `SHA256SUMS` entry for your artifact
   (Linux/macOS: `sha256sum -c SHA256SUMS`; Windows:
   `Get-FileHash .\<artifact> -Algorithm SHA256`).
2. Verify the detached signature on `SHA256SUMS.asc` when one is
   published, against the release key documented in
   [`SECURITY.md`](../../SECURITY.md).
3. On Windows, confirm the Authenticode signature in Explorer
   (Properties → Digital Signatures) for signed installers.
4. Start on Signet/Stagenet, make a small end-to-end transfer, and
   confirm wallet backup/restore works before moving larger amounts.

For macOS/iOS installs, follow the platform notes that ship with the
macOS bundle and the [Desktop & Quantum Guide](DESKTOP-AND-QUANTUM-GUIDE.md).
