# Mastercoin Commerce — Listing Studio User Guide

Create clean, tamper-proof listings with photos and short videos, verify every item before you pay, and let your wallet automatically block any transaction or privacy mode that your current app cannot safely protect.

> **Status notice:** Mastercoin Commerce & Listing Studio are currently for **local, Signet, and regtest testing**. Do not use unaudited pre-release web or wallet builds with mainnet funds.

---

## 1. 60-Second Quickstart

### Selling an Item (Public Commerce — Web or Native)
1. Open **Listing Studio** (`web/mastercoin-classifieds/studio.html`, `mastercoin-desktop`, or `mastercoin-qt`).
2. Pick a **Template** (*Electronics & Hardware*, *Local Pickup*, *Atomic Digital Download*, or *Milestone Custom Service*).
3. Enter a **Title**, exact **Price**, **Settlement Mode** (*2-of-3 WoT Escrow* is recommended for strangers; *Direct Pay* is 0% fee for trusted peers), and optional coarse **ZIP-3** (3 digits only — never a street address).
4. **Drop up to 12 photos or short videos** (`WebP`, `JPEG`, `PNG`, `WebM`, `MP4`):
   - Every photo is **automatically re-encoded locally** to strip EXIF, GPS coordinates, camera serial numbers, timestamps, and ICC profiles.
   - Click **Redact** on any photo to permanently black out faces, license plates, serial labels, or house numbers *before* hashing.
   - Click **Set Cover** to choose the lead thumbnail.
5. Keep **Privacy Tier = Public Commerce** if you are selling openly, or choose a higher privacy tier (see [Section 3](#3-privacy-levels-public-to-stronger-than-tor)).
6. Click **Publish Listing** (or **Export `.mclisting` Offline Bundle** to share or hand off to `mastercoin-qt` / `mastercoin-desktop`).

### Buying an Item Safely
1. Open the listing in the **Buyer Gallery** (or import a `.mclisting` file sent by a seller).
2. Confirm the green **`SHA-256 Verified`** badge — your app hashes every downloaded photo and video clip locally before displaying it, so a malicious mirror can never swap product photos.
3. Click **Inspect Gallery & Details** to view full-resolution photos/video, specs, and optional **Mastercoin Records (`DCAN` v1)** ownership/warranty provenance.
4. Pick your **Wallet** in the **Wallet Checkout & Safety Cut-Off Gate**:
   - If your wallet can safely sign the transaction, copy or open the `mastercoin-draft://checkout?...` link.
   - If your wallet is **cut off** for safety or privacy reasons (for example, trying to sign a 2-of-3 escrow or Mixnet listing in a web PWA), follow the 1-click handoff to **`mastercoin-qt`** or **`mastercoin-desktop`**.

---

## 2. Which App & Wallet Should I Use? (Fail-Closed Safety Matrix)

Every Mastercoin app speaks the **exact same portable `.mclisting` format**, so you can draft anywhere. However, **each app and wallet automatically closes down anything it cannot safely protect**:

| App / Wallet | Best For | Allowed Live Privacy & Transport | Allowed Settlement & Spend Cap | What Is Automatically Cut Off (Fail-Closed) |
| --- | --- | --- | --- | --- |
| **`mastercoin-qt`** (Full Node + Wallet) | Maximum security, high-value escrow, L1 `DCAN` anchoring, full sovereignty | **All tiers** (`Public`, `Tor`, `FBP1`, `MSCM1`) & **All transports** (`HTTPS`, `Tor .onion`, `I2P`, `Mixnet`, `Air-Gapped`) | **All 5 modes** (Direct, 2-of-3 Escrow, Digital Download, Milestones, Auction) · **No hot-wallet cap** | Nothing (enforces user spend limits & local WoT arbiter checks) |
| **`mastercoin-desktop`** (Native Rust App) | Daily power sellers & buyers, hardware-signer PSBT, private commerce | **All tiers** & **All transports** (`HTTPS`, `Tor .onion`, `I2P`, `Mixnet`, `Air-Gapped`) | **All 5 modes** · **No hot-wallet cap** · Direct `DCAN` v1 anchoring | Nothing (enforces user spend limits & local WoT arbiter checks) |
| **Mobile Wallet** (`mastercoin-mobile-ffi`) | On-the-go buying/selling, Doorstep QR meetups, native Tor | `Public`, `Tor .onion`, `FBP1`, `MSCM1` (`HTTPS`, `Tor .onion`, `Air-Gapped`) | **All 5 modes** up to **0.5 BTC** (`50,000,000` sats) | Live `Mixnet`/`I2P`, direct L1 `DCAN` anchor broadcast, and spends `> 0.5 BTC` → hands off to `mastercoin-qt` / `mastercoin-desktop` |
| **Browser Extension** (`web/mastercoin-extension`) | Fast everyday **public commerce** checkout in a browser | **Public Commerce only** (`clearnet_https`, `airgapped_bundle`) | Direct Pay, 2-of-3 Escrow, Digital Download up to **0.1 BTC** (`10,000,000` sats) | All `Tor`/`I2P`/`Mixnet`/`FBP1`/`MSCM1` live txs, Milestones/Auctions, L1 `DCAN` anchoring, and spends `> 0.1 BTC` |
| **Web PWA Wallet** (`web/mastercoin-wallet`) | Quick small **public commerce** purchases without installing software | **Public Commerce only** (`clearnet_https`, `airgapped_bundle`) | Direct Pay & Digital Download up to **0.025 BTC** (`2,500,000` sats) | **2-of-3 Escrow**, Milestones, Auctions (browser storage is unsafe for long-lived escrow keys), all private tiers/transports, L1 `DCAN` anchoring, and spends `> 0.025 BTC` |
| **Tor Browser (`.onion`)** | Browsing & `.onion` publishing without installing a native app | `Public`, `Tor .onion`, `FBP1` (`.onion` & `airgapped_bundle`) | Depends on connected wallet | Live `Mixnet`, `I2P`, and `MSCM1` publishing → locked to **Offline `.mclisting` Export** |

> **Why do web apps lock down private modes?** A standard web browser cannot guarantee IP anonymity, prevent extension/fingerprint leaks, or run native Nym/Sphinx mixnet or I2P sockets. Rather than giving you a false sense of security, the Listing Studio lets **public commerce** work freely in the browser and **hard-closes** private live publishing to **Offline `.mclisting` Export** for `mastercoin-qt` or `mastercoin-desktop`.

---

## 3. Privacy Levels (Public to Stronger-Than-Tor)

Choose the level that matches your real-world need:

1. **Public Commerce (`public_clearnet`)**
   - Normal open marketplace listing (works in web browsers, mobile, desktop, and `mastercoin-qt`).
   - Photos are still automatically EXIF/GPS-scrubbed and `SHA-256` verified.
   - Supports optional fast-chat handoff (Telegram, Signal, SimpleX, Matrix, Nostr) with anti-scam verification codes.

2. **Public Pseudonymous over Tor (`public_tor`)**
   - Hosted on `.onion` mirrors with zero clearnet image loads and zero external chat handles.
   - Buyers fetch raw bytes over Tor, verify `SHA-256` locally, and render in-memory.

3. **Circle-Sealed Encrypted (`circle_sealed_fbp1`)**
   - Every photo and video clip is **padded to uniform fixed-size chunks** (`64 KiB`, `256 KiB`, `1 MiB`, or `4 MiB`) and encrypted locally with **`AES-256-GCM`** before leaving your device.
   - Mirrors only store opaque ciphertext blobs — even the mirror operator cannot see what is being sold or fingerprint photos by exact file size.
   - Only members holding the 64-hex **Circle Key** can decrypt and view the gallery.

4. **1-to-1 Private (`direct_mscm1`)**
   - Keep sensitive photos (serial numbers, proof-of-life, detailed inspection shots) off public feeds and send encrypted blobs/keys directly to one verified buyer over **`MSCM1` hybrid post-quantum stealth chat**.

5. **Stronger-Than-Tor Transports (Native Clients & Offline Bundles)**
   - **Nym / Sphinx Mixnet (`mixnet_sphinx`):** Adds random per-hop delays, fixed-size packets, and cover traffic to defeat global timing correlation that can deanonymize low-latency Tor sessions.
   - **Coarse Timestamp + Publish Jitter:** Rounds listing timestamps to 1-hour or 6-hour buckets and delays broadcast by a random window so nobody can correlate *"came online at 09:14 → posted at 09:14"*.
   - **Air-Gapped `.mclisting` Dead-Drop (`airgapped_bundle`):** Draft, scrub, redact, encrypt, pad, and export completely offline (e.g., Tails / Whonix / offline laptop), then broadcast later from another machine or native node.

---

## 4. Photos & Short Videos Best Practices

| Media Type | Allowed Formats | Max Size | Metadata Protection |
| --- | --- | --- | --- |
| **Photos** | `WebP`, `JPEG`, `PNG` (SVG/HTML blocked) | `4 MiB` per photo (up to 12 items total) | **Automatic** local `<canvas>` re-encode strips EXIF, GPS, camera serials, timestamps, and ICC profiles + built-in **Blackout Redaction Brush** |
| **Short Videos** | `WebM`, `MP4` | `25 MiB` per clip (counts toward the 12-item cap) | Automatic magic-byte & container metadata scan (`MP4 udta/meta/©xyz` GPS, `WebM Tags`) |

### Scrubbing Video Metadata & Audio Before Private Listings
Browsers cannot reliably strip MP4/WebM container metadata or microphone acoustic fingerprints. For **high-privacy listings (`Tor`, `FBP1`, `MSCM1`, `Mixnet`)**, scrub your short product clip locally before adding it:

```sh
# Strip all container metadata (GPS, device, timestamps) AND remove audio track:
ffmpeg -i raw_clip.mp4 -map_metadata -1 -an -c:v libvpx-vp9 -crf 32 -b:v 0 clean_clip.webm
```

For everyday **Public Commerce**, short unstripped clips are permitted with `SHA-256` verification, though stripping metadata is always good practice.

---

## 5. Using Telegram, Signal, or SimpleX Safely (Defeating Bot & Mirrored Chatrooms)

When speed matters in public commerce, you may want to negotiate in **Telegram, Signal, SimpleX, Matrix, or Nostr**. However, sophisticated scammers run **bot-filled groups** and even **real-time mirrored chatrooms** that clone real conversations and swap out only the payment address or "escrow admin."

Mastercoin protects you if you follow **4 simple rules**:

1. **Never pay an address or escrow arbiter pasted in chat.** Chat is for talking only — never for payment coordinates.
2. **Always share the Studio's Safe Chat Snippet.** It pins:
   - `Bundle SHA-256` (commits to exact title, price, specs, and every photo/video hash)
   - `Verify Code (MC-XXXXXXXX)` (8-character cryptographic check code)
3. **Verify inside your wallet before paying.** Import the `.mclisting` bundle or `mastercoin-draft://` link into `mastercoin-qt`, `mastercoin-desktop`, or your wallet and confirm the **Verify Code** and **2-of-3 Arbiter** against your own local Web of Trust (never against chatroom "vouches").
4. **Private listings strip handles automatically.** If you select `Tor`, `FBP1`, or `MSCM1`, Listing Studio automatically disables and strips external chat handles so you cannot accidentally leak a personal username on an anonymous listing.

---

## 6. Quick Troubleshooting

- **"Publish Listing button is disabled / FAIL-CLOSED banner shown":** You selected a privacy tier or transport (e.g., `FBP1`, `MSCM1`, `Tor`, `I2P`, or `Mixnet`) that your current web browser cannot guarantee. Click **Export `.mclisting` Offline Bundle** and open it in `mastercoin-qt` or `mastercoin-desktop` to publish safely — or switch to **Public Commerce** if you intend to list openly.
- **"Wallet Cut Off" in Buyer Gallery:** Your selected wallet (e.g., Web PWA or Browser Extension) is intentionally blocked from signing that contract type, amount, or privacy tier. Copy the `mastercoin-draft://` URI or `.mclisting` file and open it in **`mastercoin-qt`** or **`mastercoin-desktop`**.
- **Encrypted gallery shows "LOCK":** Paste the 64-hex `FBP1` Circle Key into the Buyer Gallery unlock box. Even while locked, the app verifies the ciphertext `SHA-256` so you know the mirror did not tamper with the encrypted blob.

---

## Related Documentation
- [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) — Protocol architecture for invoices, receipts, and commerce primitives
- [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) — Privacy threat model and cryptographic foundations
- [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) — Overall Mastercoin Core roadmap
