# Opt-In MSC Ownership Badges, Private L2 Discussion Forums & Voluntary Skin-in-the-Game

**Status:** Design specification + zero-dependency Rust reference crate (`rust/crates/mastercoin-badge`)
**Related:** `doc/mastercoin/MASTERCOIN-SPEC.md`, `doc/mastercoin/REVIVAL-ROADMAP.md`, issue `#70`

---

## 1. Core Principle: Zero Tolling, Zero Burns, 100% Opt-In

Mastercoin (`MSC`, Property ID `1`, fixed ~619,478 MSC supply) has **no required tolling** and **no protocol burns**, with one legacy exception still live today:

- Nobody is forced to hold or spend `MSC` to issue, send, swap, escrow, or shield assets on Mastercoin, except that Send-To-Owners (`MSC_TYPE_SEND_TO_OWNERS = 3`) still charges `0.00000001` MSC (or TMSC) per recipient until its planned removal activates (maintainer decision, 30 Dec 2026; see `MASTERCOIN-SPEC.md` §2.1).
- Instead, `MSC` functions as a **voluntary cryptographic signal of skin-in-the-game** — an opt-in, scarce, on-chain "holder / patron / bonded operator" credential that holders can choose to prove publicly (L1) or privately (L2 zero-knowledge) without diluting supply or taxing users.

Three concrete, purely opt-in uses share the exact same cryptographic primitive:

1. **Tiered Ownership Badges:** Display a verifiable badge such as `[0.01+ MSC]`, `[1+ MSC]`, `[10+ MSC]`, `[100+ MSC]`, `[1,000+ MSC]`, or a custom willet threshold — optionally **without revealing your exact balance, Bitcoin address, or wallet**.
2. **Private Gated Mastercoin Discussion Forums (Hybrid L2 + Off-Chain E2EE):** Member-only or tier-flaired discussion rooms with anti-Sybil nullifiers, zero passwords/emails/KYC, off-chain encrypted transport, and optional 75-byte Bitcoin L1 tamper-evident history anchors.
3. **Voluntary Escrow Bonds & Sponsor/Relayer Reputation:** Escrow arbiters (`mastercoin-escrow`), gasless sponsors (`mastercoin-sponsor`), and swap makers (`mastercoin-swap`) can optionally attach a verifiable `MSC` tier badge or bond attestation as a voluntary trust signal.

---

## 2. Standard Tiers (Strictly Optional & Customizable)

All balances are measured in **willets** (`1 MSC = 100,000,000 willets`, Property ID `1`, capped at `619,478.60000000 MSC`):

| Tier | Display Label | Minimum Balance (MSC) | Minimum Balance (willets) |
|---|---|---:|---:|
| `Spark` | `[0.01+ MSC]` | `0.01 MSC` | `1,000,000` |
| `Holder` | `[1+ MSC]` | `1 MSC` | `100,000,000` |
| `Steward` | `[10+ MSC]` | `10 MSC` | `1,000,000,000` |
| `Patron` | `[100+ MSC]` | `100 MSC` | `10,000,000,000` |
| `Whale` | `[1,000+ MSC]` | `1,000 MSC` | `100,000,000,000` |
| `Custom(w)` | `[custom]` | `w / 1e8 MSC` | `1 <= w <= 61,947,860,000,000` |

A holder with `17.5 MSC` can choose to prove `[1+ MSC]` (or `[10+ MSC]`) — revealing **only** that their balance meets the chosen threshold, never the full balance.

---

## 3. Mode A — L1 Public Signed Badge (Live on Bitcoin Mainnet Today)

For public profiles, escrow arbiter directories, or sponsor listings where address transparency is acceptable:

1. Holder selects `(network, scope_id, epoch, block_height, min_age_blocks, tier_willets, handle, posting_pubkey)`.
2. Holder computes the domain-separated digest:
   ```text
   challenge = SHA-256("MCBG-L1-V1\0" || network_tag || len(scope_id) || scope_id
                       || u64_be(epoch) || u32_be(block_height) || u32_be(min_age_blocks)
                       || u64_be(tier_willets) || len(handle) || handle
                       || posting_pubkey_xonly[32] || holder_pubkey_xonly[32])
   ```
3. Holder signs `challenge` using BIP-340 Schnorr (`sign_bip340`) with the Bitcoin key controlling `MSC` on L1.
4. Any verifier checks:
   - Valid BIP-340 Schnorr signature over `challenge`,
   - Snapshot identity and network binding (`snapshot.network == expected_network`, `snapshot.holder_pubkey_xonly == claim.holder_pubkey_xonly`), and
   - `omni_getbalance(holder_address, 1)` at `block_height` (from `mastercoin-indexer` or `omnicored`) is `>= tier_willets` and held for at least the verifier-enforced `min_required_age_blocks` (`claim.min_age_blocks >= min_required_age_blocks` and `snapshot.held_age_blocks >= claim.min_age_blocks`) to prevent flash-borrow badges.

---

## 4. Mode B — L2 Private Zero-Knowledge Badge (Zero Balance & Address Leakage)

For private Mastercoin discussion forums or pseudonymous reputation where holders must **not** dox their Bitcoin address or exact balance:

### Public Input (Anonymity Set)
A snapshot ring of `N >= 2` shielded Property `1` (`MSC`) notes from the shielded pool:
- Each entry `i in 0..N` is `(PK_i, C_i)` where:
  - `PK_i = sk_i * G` (note ownership public key)
  - `C_i = v_i * H_msc + r_i * G` (Pedersen commitment to `MSC` value `v_i` with `H_msc = asset_generator(1)`)

### Zero-Knowledge Statement
The prover demonstrates knowledge of a secret index `l in 0..N`, secret key `sk_l`, balance `v_l >= tier_willets`, and blinding `r_l` such that:

1. **64-bit Bulletproofs Range Proof (`v_l >= tier_willets`):**
   - Prover computes `delta = v_l - tier_willets`, samples fresh random blinding `r_delta`, forms `C_delta = delta * H_msc + r_delta * G`, and creates a 64-bit Bulletproofs range proof over `(C_delta, H_msc)` proving `0 <= delta < 2^64`.
   - Verifier computes `C_target = C_delta + tier_willets * H_msc` and shifted commitments `D_i = C_i - C_target`. For the real note `l`, `D_l = (r_l - r_delta) * G` (zero `H_msc` component).
2. **Simultaneous Dual-Key Linkable Ring Signature + Scoped Anti-Sybil Nullifier:**
   - Scope generator: `U_scope = hash_to_curve("MCBG-SCOPE-GEN-V1\0", len(network_tag) || network_tag || len(scope_id) || scope_id || u64_be(epoch))`.
   - Deterministic scoped nullifier (key image): `I_scope = sk_l * U_scope`.
   - Over the ring `[(PK_i, D_i)]_{i=0..N-1}`, a single shared-challenge AOS ring loop proves simultaneous knowledge of:
     - `sk_l` satisfying **both** `PK_l = sk_l * G` and `I_scope = sk_l * U_scope`, **and**
     - `x_2 = r_l - r_delta` satisfying `D_l = x_2 * G` **at the exact same secret index `l`**.
   - Every challenge step hashes the full transcript digest binding the entire ring, `C_delta`, `I_scope`, `tier_willets`, `scope_id`, `epoch`, `posting_pubkey`, and `handle`.

### Security Properties
- **Balance privacy:** Exact `v_l` is hidden by Pedersen blinding + Bulletproofs; verifier learns only `v_l >= tier_willets`.
- **Holder anonymity:** Secret index `l` is witness-indistinguishable across the `N`-note anonymity set.
- **No mix-and-match:** Because `PK_i` and `D_i` share the same per-step challenge `c_i`, a holder of a `0.01 MSC` note (`PK_a`) cannot pair it with a whale's `1,000 MSC` commitment (`C_b`).
- **Anti-Sybil per `(scope_id, epoch)`:** `I_scope = sk_l * U_scope` is uniquely determined by `sk_l` and `(scope_id, epoch)`. A holder cannot mint two distinct badges from the same note in the same forum epoch.
- **Cross-forum unlinkability:** `U_{forum_A}` and `U_{forum_B}` are independent random-oracle curve points, so `I_{forum_A}` and `I_{forum_B}` are computationally unlinkable (DDH).

---

## 5. Private Gated Mastercoin Discussion Forums (Hybrid L2 + Off-Chain E2EE)

Hosting full forum posts directly in Bitcoin L1 `OP_RETURN` (80 bytes) is expensive, slow, and permanently public. Instead, Mastercoin forums use a clean 3-layer split:

1. **Identity & Tier Gate (`mastercoin-badge`):**
   - A member generates an ephemeral posting keypair `posting_sk / posting_pk` for `(forum_id, epoch)` and binds `posting_pk` inside their ZK `MSC` badge proof (`ZkMscBadgeProof`).
   - Room relays enforce `tier_willets >= room_min_tier` and reject duplicate `I_scope` nullifiers within the same epoch.
2. **Off-Chain Encrypted Message Layer (P2P / Tor / Self-Hosted Relay):**
   - Posts are signed by `posting_sk` (BIP-340 Schnorr) and encrypted under a per-`(forum_id, epoch)` subkey derived from the room's epoch key using Encrypt-then-MAC (`SHAKE256` keystream + keyed `SHA3-256` MAC with constant-time verification over associated data binding `(forum_id, epoch, post_seq, author_nullifier, tier_willets, author_handle, posting_pubkey)`).
   - Clients verify every decrypted envelope directly against the sender's verified `AdmittedMember` record (`posting_pubkey_xonly`, `scoped_nullifier`, `tier`, `handle`) so neither a low-tier member nor an untrusted relay can forge tier flair, handles, or nullifiers.
   - Relays see only authenticated metadata and opaque ciphertext; posts never touch Bitcoin L1.
3. **Optional Censorship-Evident History Anchor (Bitcoin L1 `AnyData`):**
   - Periodically (e.g., hourly/daily), a room relay may commit an RFC 9162 §2.1 SHA-256 Merkle root over envelope hashes into a compact `OP_RETURN` anchor on Bitcoin L1 — making silent history rewriting publicly detectable for a few hundred satoshis with **zero private message text or handles on-chain**.

---

## 6. Voluntary Escrow Bonds & Sponsor Reputation

- **Escrow (`mastercoin-escrow`):** Arbiters can optionally publish an L1 or ZK `MSC` tier badge (or a time-locked L1 `MSC` bond) alongside their arbiter descriptor. Parties choose whether to care; the protocol enforces zero tolling.
- **Gasless Sponsors & Swap Makers (`mastercoin-sponsor`, `mastercoin-swap`):** Sponsors and RFQ makers can optionally attach an `MSC` tier badge to directory ads/quotes as a voluntary reputation signal.

---

## 7. Non-Goals & Honest Limitations

- **Zero L1 consensus changes:** Everything lives in `rust/crates/mastercoin-badge/` and optional off-chain relays.
- **Not a spend lock (unless paired with a bond):** A ZK badge proves control of a shielded note in snapshot root `R`; if a forum requires continuous holding, it rotates `epoch` and refreshes against a recent pool snapshot root.
- **Room key distribution:** Private invite-only rooms distribute the 32-byte `ForumRoomKey` out-of-band (or via `mastercoin-shielded` hybrid ML-KEM-768 + X25519 encrypted invites to verified badge holders); rotating the room key per epoch limits exposure if a member leaves.
