# Mastercoin Hardware Wallets & DIY Air-Gapped Android Signer Guide

Mastercoin supports **every major Bitcoin hardware wallet** via standard **BIP-174 PSBT** and **strict Class C output discipline** — with zero proprietary tollmen, zero cloud custody, and zero third-party browser bridges.

---

## Supported Hardware Signers

| Signer | Browser (`wallet.mastercoin.org`) | Desktop (`mastercoin-desktop`) | Protocol |
|---|---|---|---|
| **Ledger** (Nano S+, Nano X, Flex, Stax) | Direct **WebHID** (Chrome / Brave / Edge) + Air-Gapped PSBT | USB (`hwi`) + Air-Gapped PSBT | Bitcoin App v2 APDU + BIP-174 |
| **Trezor** (Safe 3, Safe 5, Model T, Model One) | Direct **WebUSB** (Chrome / Brave / Edge) + Air-Gapped PSBT | USB (`hwi`) + Air-Gapped PSBT | Trezor Wire Protocol + BIP-174 |
| **Coldcard, Passport, Keystone, SeedSigner, Jade, BitBox02, Sparrow** | Watch-Only `xpub`/Descriptor + Air-Gapped `.psbt` | USB (`hwi`) + Air-Gapped `.psbt` | BIP-174 PSBT |
| **DIY Old Android Phone (\$0)** | Watch-Only `xpub`/Descriptor + Air-Gapped `.psbt` | Watch-Only + Air-Gapped `.psbt` | AndroidKeyStore AES-256-GCM + BIP-174 |

### Critical Mastercoin Class C Safety Guarantees
Every PSBT built by `mastercoin-wasm` and `mastercoin-desktop` enforces:
1. **`OP_RETURN` at `vout 0`**, optional BTC change at `vout 1`, and **recipient reference output ALWAYS at the highest `vout`** — so `omnicored` never misroutes tokens to your change address.
2. **Explicit refusal of `ExodusAddress`** (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` / `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`) as recipient or change.
3. **Watch-Only strictness:** Watch-only registration **refuses** any string containing `xprv`/`tprv`/WIF keys, `mscseed1`, or BIP-39 mnemonics.

---

## How to Turn an Old Android Phone Into a \$0 Air-Gapped Hardware Wallet

If you don't own a Ledger, Trezor, or Coldcard yet, an old Android phone sitting in a drawer can serve as a dedicated offline hardware signer using **AndroidKeyStore hardware-backed encryption**.

### Step 1: Sanitize & Permanently Air-Gap the Phone
1. **Remove the SIM card** and any old SD cards.
2. Perform a full **Factory Reset** (*Settings → System → Reset options → Erase all data*).
3. During initial Android setup, **skip Google Account sign-in** and **skip Wi-Fi setup** completely.
4. Turn **Airplane Mode ON** permanently. Double-check that **Wi-Fi**, **Bluetooth**, **NFC**, and **Location** are all **OFF**.
5. Set a strong **Screen Lock PIN / Passphrase** (Android ties hardware-backed Keystore keys to the lock screen).

### Step 2: Transfer Verified Mastercoin Wallet Software Offline
On your online computer:
1. Download the signed **Mastercoin Mobile** APK (or `mastercoin-web-wallet-*.zip`) and `SHA256SUMS` from [GitHub Releases](https://github.com/mastercoin-MSC/mastercoin-core/releases).
2. Verify the SHA-256 checksum on your online machine before copying:
   ```sh
   sha256sum -c SHA256SUMS
   ```
3. Copy the verified APK to the air-gapped Android phone over a clean USB cable (MTP/File Transfer) or freshly formatted microSD card, then **unplug the USB cable**.
4. Install the APK on the offline phone.

### Step 3: Generate Your Vault Offline
1. Open **Mastercoin Mobile** on the air-gapped Android phone and create a new wallet with a strong passphrase.
   - Your encrypted `MCW1` vault is sealed using **AndroidKeyStore AES-256-GCM** (`FLAG_SECURE` enabled, cloud backup disabled).
2. **Write down the 24-word recovery phrase on paper/steel** and store it offline. Never photograph it.
3. Export **only** your **public `xpub` / output descriptor** (never `xprv` or seed words) to your daily online wallet (`wallet.mastercoin.org` → **Hardware Wallets → Register Watch-Only**).

### Step 4: Sign Transactions Air-Gapped (BIP-174 PSBT)
1. On your online browser (`wallet.mastercoin.org`) or `mastercoin-desktop`:
   - Build an unsigned Mastercoin Class C **`.psbt`** file.
   - Verify the recipient, asset ID, and amount.
2. Move the unsigned `.psbt` to your air-gapped Android phone (via microSD or QR/USB transfer).
3. Inspect and sign the `.psbt` offline on the Android phone.
4. Bring the signed `.psbt` back to your online machine, verify it with **Inspect PSBT** (`is_signed: true`, `exodus_safe: true`, `recipient_vout` = highest output), and broadcast!

### Honest Security Caveats
- A dedicated **Secure Element** hardware wallet (Coldcard, Ledger, Trezor Safe 3/5, Passport, BitBox02) is still stronger against physical extraction than an older consumer phone without recent Android security patches.
- An air-gapped old Android phone is dramatically safer than a hot wallet on your daily phone/laptop, costs **\$0**, and uses the exact same BIP-174 PSBT standard so you can migrate to a dedicated hardware wallet anytime with zero lock-in.
