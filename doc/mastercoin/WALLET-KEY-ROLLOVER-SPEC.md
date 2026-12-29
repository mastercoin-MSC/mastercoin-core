# Mastercoin Wallet Rollover / Key Migration Spec

Bounded design for **Roll / Upgrade Old Wallet** (`roll_wallet`, `sweep_plan`,
`migration_psbt`). This is a non-consensus wallet workflow. It does not change
Omni Core `v0.12.0.1` parsing, validation, or state. Property ID 1 is **MSC**.
Existing RPC names such as `omni_sendall` stay as they are.

## 1. Purpose

Holders of older Bitcoin / Mastercoin keys — legacy `1...` P2PKH, `3...` P2SH,
aged 2013–2017 backups, and hardware-wallet keys whose public keys may already
sit on-chain — need a deterministic way to move **MSC, every other Mastercoin
property, and the remaining BTC** onto a fresh destination without stranding
tokens.

Destinations:

- A newly sealed encrypted **`MCW1`** vault whose everyday private address is
  unified **`msc1...`** (PQ-ready L2). L1 Class C still cannot credit `msc1...`
  directly, so the L1 sweep lands on a hashed-at-rest Bitcoin address
  (`1...` / `3...` on mainnet) that the holder controls, after which MSC can be
  shielded to `msc1...`.
- A verified external or hardware-wallet Bitcoin address.

The planner never broadcasts. High-value legacy keys can stay offline: the
output of `build_rollover_plan` is unsigned BIP-174 PSBT (`migration_psbt`).

## 2. Threat model

| Threat | Why it matters | Planner response |
| --- | --- | --- |
| **Exposed pubkey after a prior spend** | Once a P2PKH/P2SH/P2WPKH output is spent, the secp256k1 public key is on-chain. Address reuse then leaves remaining coins hashed-at-rest in name only. A future quantum adversary (or any later key compromise) can target that revealed key. | `assess_address_exposure` flags `pubkey_exposed` when `spent_from` or `first_reveal_txid` is set, and recommends an immediate rollover. |
| **Legacy P2PKH / P2SH, non-PQ script** | `1...` and `3...` hide the key only until the first spend. They are not hash-only post-quantum scripts. | Flags `legacy_p2pkh` / `legacy_p2sh` and `non_pq_script`. Destination must itself be hashed-at-rest; a P2TR destination is refused because the output key sits in `scriptPubKey`. |
| **Aged / possibly copied backups (2013–2017)** | Early web wallets, paper backups, and reused keys may already be exposed off-chain even if the address has never spent. | Inspect is read-only and accepts a watch-only `xpub` label. Any import field that looks like a WIF, seed, mnemonic, or xprv is rejected fail-closed. Signing material is never logged or persisted. |
| **BTC-before-MSC stranding trap** | Mastercoin Class C spends need BTC for fees **and** a dust reference output. Sweeping BTC first leaves MSC and other properties on an address that can no longer pay a fee. | `build_rollover_plan` always schedules Mastercoin **Send All** (tx type 4) **before** the BTC remainder sweep. A caller-requested `btc_first` order is refused. |
| **Dust stranding** | If the Send All change left on the source is below the later BTC-sweep fee plus destination dust, the remainder cannot move. | The planner reserves exact sweep fee + destination dust on the source and refuses to build when that reserve cannot be met. |
| **Class C misrouting** | Omni Core picks the **highest-vout** spendable output as the recipient and skips Exodus. A witness (`bc1...`) reference on mainnet is ignored (`WITNESS_V0_BLOCK` is not active). | Send All uses the existing Class C builder: `OP_RETURN`, change back to the **source**, recipient last. Exodus and mainnet witness recipients are refused. |
| **Key retention** | Browser or process memory that keeps a WIF/seed after signing is a standing leak. | Inspect and plan accept no secrets. `wipe_secret_bytes` volatile-zeros caller buffers. The web panel never asks for a WIF; air-gapped PSBT is the high-value path. |

Out of scope: live chain scanning, broadcasting, consensus changes, and
fabricating PQ recovery roots.

## 3. Four-step UX and protocol flow

### Step 1 — Read-only inspect

Input: a Bitcoin address, or a watch-only `xpub` plus the address/UTXO set the
caller already fetched. The planner does not derive child keys from an `xpub`
in this slice; the `xpub` is validated as watch-only metadata and secrets are
rejected.

Output:

- BTC UTXOs (txid, vout, sats, dust flag)
- MSC (property 1) and every other supplied Mastercoin property
- Risk badges: `pubkey_exposed`, `legacy_p2pkh`, `legacy_p2sh`, `non_pq_script`,
  `dust_utxo`

No keys. No network. No signing.

### Step 2 — Fresh destination

The holder either:

1. Creates a fresh encrypted `MCW1` vault (existing wallet create path) and
   records its `msc1...` address as the **shield target**, plus a hashed-at-rest
   Bitcoin **L1 destination** they control; or
2. Pastes a verified external / hardware-wallet Bitcoin address.

Validation is fail-closed:

- L1 destination must parse, match the source network, and be hashed-at-rest.
- On mainnet the Class C recipient must be P2PKH or P2SH.
- Destination must not equal the source address and must not be Exodus.
- A bare `msc1...` with no L1 destination is refused: Class C cannot pay
  `msc1...`.

### Step 3 — Safe ordered sweep plan + air-gapped PSBT

Order is mandatory whenever any unlocked Mastercoin property balance is
non-zero:

1. **Send All (type 4) first**, one transaction per ecosystem that still holds
   unlocked tokens (`1` = main, `2` = test). Change returns to the **source**
   address so fee BTC stays available. Recipient reference is the highest vout.
2. **BTC remainder sweep last**, spending the reserved source change (two-stage:
   wait for Send All to confirm, then sweep).

The planner refuses to build when:

- requested order is BTC first while tokens remain;
- total BTC cannot pay Send All fee + Omni reference dust + later BTC-sweep
  fee + destination dust;
- any input/output would strand below dust.

Each step emits:

- unsigned transaction hex
- BIP-174 PSBT hex and base64 (`migration_psbt`)
- fee, vsize, and reserved sats

The holder signs offline (hardware wallet or air-gapped Core) and broadcasts
Send All, then the BTC sweep.

### Step 4 — Zero-retention wipe and migration receipt

After any imported signing material is used, `wipe_secret_bytes` volatile-zeros
the buffer. The planner emits a local receipt:

- source address, L1 destination, optional `msc1...` shield target
- ordered txids of the unsigned templates (not broadcast ids)
- amounts reserved and swept
- risk flags observed at inspect time
- optional `anchor_record` hook: a 32-byte hex digest the holder may later
  commit with existing L1 anchor tooling. This slice does not write the chain.

The receipt contains no keys, WIFs, or seeds.

## 4. Rust and WASM surface

Crate: `mastercoin-tx` (`std`-only).

| Function | Role |
| --- | --- |
| `assess_address_exposure` | Read-only risk assessor |
| `build_rollover_plan` | Deterministic ordered sweep + PSBT |
| `wipe_secret_bytes` | Volatile zeroize |
| `assess_address_exposure_json` / `build_rollover_plan_json` | JSON ABI used by WASM |

WASM (`mastercoin-wasm`) adds **only** new exports, appended after the existing
set so open PRs that touch `wasm_free_string` or `wasm_verify_l1_anchor` do not
share symbols:

- `wasm_assess_address_exposure`
- `wasm_build_rollover_plan`

## 5. Web wallet

`web/mastercoin-wallet` gains a **Roll / Upgrade Wallet** panel:

- inspect address + pasted UTXO/property JSON (read-only)
- destination picker (fresh-vault shield target and/or custom L1 address)
- ordered preview (Send All, then BTC sweep)
- copy / download unsigned PSBT

The panel never collects a WIF or seed.

## 6. Invariants (must hold in tests)

1. Exposed-pubkey detection flips a hashed-at-rest address to exposed.
2. Legacy P2PKH / P2SH are flagged `non_pq_script`; P2WPKH is hashed-at-rest
   but still non-PQ; hash-only QSB is not treated as legacy P2PKH.
3. `btc_first` is rejected when unlocked tokens remain.
4. Insufficient BTC for fees + reserves is rejected (dust-stranding).
5. Multiple properties collapse into Send All per ecosystem, still before BTC.
6. `wipe_secret_bytes` leaves an all-zero buffer.
7. The same plan inputs produce identical PSBT bytes.
