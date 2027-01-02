# Privacy Pools Redemption-Desk & ASP Operator Runbook

**Status:** Operational runbook for **test networks only** (`signet`, `regtest`, `testnet`). `PRIVATE_TRANSFER` remains **off on Bitcoin mainnet** (`NEVER_ACTIVATED_BLOCK`), and every API and CLI command documented here refuses `mainnet` and mainnet `0x80` WIF keys.
**Companion specification:** [PRIVACY-POOLS-POI.md](PRIVACY-POOLS-POI.md) · **Correlation mitigations:** [PRIVACY-EDGE-CORRELATION.md](PRIVACY-EDGE-CORRELATION.md) · **Protocol foundation:** [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) · **STARK wire & AIR spec:** [STARK-PRIVATE-TRANSFER-SPEC.md](STARK-PRIVATE-TRANSFER-SPEC.md) · **Node & issuer setup:** [ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md), [OPERATOR-CONFIG.md](OPERATOR-CONFIG.md), [state-backup.md](state-backup.md).

> **Implementation note on CLI surfaces in this tree:** The cryptographic Association Set Provider (ASP) and Proof-of-Innocence (POI) subcommands (`pq-asp-keygen`, `pq-asp-create`, `pq-asp-verify`, `pq-asp-admit-spend`, `pq-poi-verify`, and `pq-shielded-send --asp-manifest ...`) are implemented in `rust/crates/mastercoin-private-sender` (`src/innocence.rs`, `src/bin/mastercoin-private-sender.rs`). The `mastercoin-issuer poi-check` subcommand documented below is the redemption-desk policy and nullifier-replay wrapper interface (pure-`std` policy checks plus subprocess delegation to `mastercoin-private-sender pq-poi-verify`). Check `mastercoin-issuer --help` in your deployed release binary to confirm the subcommand is enabled before automating desk scripts.

---

## 1. Purpose & Architecture

This runbook explains how a managed-property stablecoin issuer (e.g., proxy-USDC / proxy-USDT redemption desk) pairs a **voluntary** Association Set Provider (ASP) with `mastercoin-issuer poi-check` to accept clean exits from the Mastercoin shielded pool — **without compromising the permissionless L1 shielded pool**.

### Core Invariants

1. **Permissionless L1 Pool:** Consensus nodes (`omnicored` / `mastercoind`) never inspect blacklists, whitelists, or ASP signatures. Anyone with a valid note in the global Poseidon2 `NoteTree` can shield, transfer, or unshield on L1.
2. **Zero Consensus or Circuit Changes:** Off-chain Privacy Pools (`mc_asp_v1` + `mc_poi_v1`) reuse `mastercoin-stark`'s frozen, unmodified 2-in/2-out `TransferAir` circuit (69 BabyBear public inputs). There is no protocol backdoor, no viewing-key escrow, and no new `crates.io` dependency.
3. **Dual-Proof Separation:**
   - **On-chain proof:** Proved against the global pool root (`onchain_stmt.merkle_root`) and carried in the Bitcoin tapscript `MCPT` envelope.
   - **Off-chain POI proof (`mc_poi_v1`):** Proved over the exact same private witness against the ASP's BIP-340-signed clean `NoteTree` root (`asp_merkle_root`).
4. **Two-Layer Redemption Gate:**
   - **Pure-`std` policy & replay gate (`mastercoin-issuer poi-check`):** Validates strict JSON parsing, pinned ASP pubkey, network, property ID, expiry window, `desk-pubkey` recipient binding, redemption amount bounds (`--min-redeem` / `--expected-amount`), and local nullifier replay protection (`--spent-nullifiers`).
   - **Cryptographic STARK delegation (`mastercoin-private-sender pq-poi-verify`):** Verifies the ASP manifest's recomputed 20-level Poseidon2 root and BIP-340 Schnorr signature, verifies the on-chain `MCPT` STARK proof, checks field-by-field statement binding, substitutes `merkle_root = asp_merkle_root`, and verifies `poi_stark_proof`.
5. **Independent Chain Confirmation (Mandatory):** Neither `mastercoin-issuer poi-check` nor `mastercoin-private-sender pq-poi-verify` performs network or RPC calls. The redemption desk **must** independently confirm via its own node that the `MCPT` reveal transaction is mined, sufficiently deep, and credited to the desk address before settling off-chain value.

```text
  Global L1 Shielded Pool (100% permissionless)
  [Clean cm_A] [Clean cm_C] [Bad-Apple cm_H] [Bob T1 outputs cm_B, cm_chg]
       |            |              X (excluded)         |
       +------------+-------> ASP Clean NoteTree -------+
                              (mc_asp_v1, BIP-340 signed)
                                       |
  Honest User (Alice/Bob)              v
    1. On-chain MCPT reveal -----> mastercoind (independent conf check!)
    2. poi.json + asp.json ------> mastercoin-issuer poi-check
                                     |-- pure-std policy & --spent-nullifiers gate
                                     +-- delegates to mastercoin-private-sender pq-poi-verify
                                            |-- verifies global MCPT STARK proof
                                            |-- verifies mc_asp_v1 root + BIP-340 sig
                                            +-- verifies poi_stark_proof against asp_merkle_root
```

---

## 2. CLI Reference

### 2.1 Redemption-Desk Gate: `mastercoin-issuer poi-check`

Exact CLI contract:

```sh
mastercoin-issuer poi-check \
  --manifest <asp.json> \
  --poi <poi.json> \
  --asp-pubkey <64hex> \
  --network <signet|regtest|testnet> \
  --property <id> \
  --desk-pubkey <66hex> \
  --now <unix> \
  [--min-redeem <willets>] \
  [--expected-amount <willets>] \
  [--spent-nullifiers <file>] \
  [--sender-bin <path> --onchain-wire <file> | --policy-only]
```

| Flag | Required | Format / Meaning |
| :--- | :--- | :--- |
| `--manifest <asp.json>` | Yes | Path to canonical `mc_asp_v1` manifest JSON (`<= 8 MiB`). |
| `--poi <poi.json>` | Yes | Path to canonical `mc_poi_v1` Proof-of-Innocence JSON (`<= 2 MiB`). |
| `--asp-pubkey <64hex>` | Yes | Pinned ASP BIP-340 x-only public key (64 lowercase hex chars). Must come from out-of-band operator configuration, never from the user's request payload. |
| `--network <signet\|regtest\|testnet>` | Yes | Target test network. `mainnet` is always refused. |
| `--property <id>` | Yes | Expected Mastercoin property ID (`u32`, `>= 1`), e.g., test proxy-USDC/USDT property ID. |
| `--desk-pubkey <66hex>` | Yes | Redemption desk's compressed secp256k1 public key (33 bytes, 66 lowercase hex chars). Must match `poi.bound_account` (prevents front-running/redirection). |
| `--now <unix>` | Yes | Current UTC Unix timestamp (`u64`). Enforces `issued_at_unix <= now <= expiry_unix`. |
| `--min-redeem <willets>` | No | Minimum accepted `delta_amount` in base units (willets). Rejects dust/sub-threshold redemptions. |
| `--expected-amount <willets>` | No | Exact `delta_amount` expected for an invoice/ticket-bound redemption order. |
| `--spent-nullifiers <file>` | No (strongly recommended in prod) | Persistent file (`<= 64 MiB`) tracking already-redeemed nullifiers across requests so a confirmed POI cannot be redeemed twice at the desk. |
| `--sender-bin <path>` | With `--onchain-wire` | Path to the trusted `mastercoin-private-sender` binary invoked as a subprocess to run `pq-poi-verify`. |
| `--onchain-wire <file>` | With `--sender-bin` | Raw binary `MCPT` wire file (`<= 2 MiB`, starting with `MCPT`) or trimmed hex wire extracted from the confirmed reveal transaction. |
| `--policy-only` | Mutually exclusive with `--sender-bin` + `--onchain-wire` | Skips subprocess delegation to `mastercoin-private-sender pq-poi-verify`. |

> [!CAUTION]
> **`--policy-only` does NOT verify Poseidon2 Merkle roots or Plonky3 STARK proofs.**
> It performs strict JSON/policy checks, pinned key equality, domain-separated BIP-340 Schnorr signature verification (`MC_ASP_ROOT_V1`), time window, network/property ID, `desk-pubkey`, amount bounds, and `--spent-nullifiers` — but `mastercoin-issuer` carries zero Plonky3 dependencies, so it **cannot** recompute Poseidon2 `NoteTree` roots, check BabyBear canonicality, decode on-chain `MCPT` proofs, or verify Plonky3 STARK proofs in-process. Never release funds, credit balances, or approve withdrawals based on `--policy-only`. Use `--policy-only` strictly for pre-flight syntax/policy triage or air-gapped intake queuing before running full verification with `--sender-bin` and `--onchain-wire`.

### 2.2 ASP & User CLI: `mastercoin-private-sender`

All subcommands below run completely offline (zero network access), refuse `mainnet`, never accept secrets on argv, and never broadcast Bitcoin transactions:

- `pq-asp-keygen --network <signet|regtest|testnet> --out-wif <path>`
  Generates a secp256k1 signing key, writes a `0600` WIF file (refusing to overwrite existing files), and prints `asp_pubkey_xonly=<64hex>`.
- `pq-asp-create --network <signet|regtest|testnet> --asset <id> --asp-id <id> --epoch <n> --issued-at <unix> --expiry <unix> (--commitments-file <file> | --commitment <64hex>...) --asp-wif-file <path> --out <asp.json>`
  Builds the 20-level Poseidon2 `NoteTree`, signs the `MC_ASP_ROOT_V1` tagged hash with BIP-340 Schnorr, and writes canonical `mc_asp_v1` JSON.
- `pq-asp-verify --manifest <asp.json> --asp-pubkey <64hex> --network <signet|regtest|testnet> --asset <id> --now <unix>`
  Verifies schema, network, asset, `asp_id`, epoch, time window, pinned pubkey, canonical unique BabyBear leaves, recomputed Merkle root, and BIP-340 signature.
- `pq-shielded-send ... --asp-manifest <asp.json> --asp-pubkey <64hex> --poi-out <poi.json> --now <unix>`
  Selects up to 2 clean unspent notes strictly inside `asp.clean_commitments`, writes both the on-chain `MCPT` wire (`--out-wire`) and `mc_poi_v1` proof (`--poi-out`). Refuses `--shield` and refuses partial POI flag sets before proving.
- `pq-poi-verify --manifest <asp.json> --poi <poi.json> --asp-pubkey <64hex> (--onchain-wire <file> | --onchain-wire-hex <hex>) --network <signet|regtest|testnet> --now <unix>`
  Full cryptographic verification of both the on-chain `MCPT` STARK proof and `poi_stark_proof` against `asp_merkle_root`.
- `pq-asp-admit-spend --network <signet|regtest|testnet> --manifest <asp.json> --poi <poi.json> (--onchain-wire <file> | --onchain-wire-hex <hex|->) --asp-wif-file <path> --issued-at <unix> --expiry <unix> --now <unix> --out <asp_next.json>`
  Verifies the spend's on-chain proof and POI against the current manifest, requires at least one new canonical output commitment, appends both `new_commitments[0..2]` together, increments `epoch` by `1`, and signs the next manifest.

### 2.3 Canonical Limits & Parser Rules (`src/innocence.rs`)

Both `mc_asp_v1` and `mc_poi_v1` use a strict, zero-dependency canonical flat JSON codec. Operators writing glue scripts must preserve these exact bounds:

| Constant / Rule | Value | Notes |
| :--- | :--- | :--- |
| `ASP_SCHEMA_V1` / `POI_SCHEMA_V1` | `"mc_asp_v1"` / `"mc_poi_v1"` | Exact match required; unknown schemas rejected. |
| `ASP_SIGNING_TAG` | `"MC_ASP_ROOT_V1"` | BIP-340 Schnorr over `tagged_hash("MC_ASP_ROOT_V1", preimage)`. |
| `MAX_ASP_ID_LEN` | `64` bytes | Non-empty ASCII `[A-Za-z0-9._:-]`. |
| `MAX_ASP_COMMITMENTS` | `65_536` | Non-empty, deduplicated, canonical BabyBear digests (`<= NOTE_TREE_CAPACITY = 1_048_576`). |
| `MAX_ASP_MANIFEST_BYTES` | `8 MiB` (`8_388_608`) | Hard intake cap on manifest JSON. |
| `MAX_POI_JSON_BYTES` | `2 MiB` (`2_097_152`) | Hard intake cap on POI JSON. |
| `MAX_STARK_PROOF_BYTES` | `256 KiB` (`262_144`) | `poi_stark_proof` must be `1..=262_144` bytes. |
| `--onchain-wire` file cap | `2 MiB` (`2_097_152`) | Accepts raw binary starting with `MCPT` or trimmed hex. |
| `MAX_WIF_FILE_BYTES` | `256` bytes | Testnet WIF only (`0x80` mainnet WIF rejected). |
| JSON formatting | Canonical flat only | Rejects control chars, backslash escapes, leading zeros, negatives, floats, duplicate/unknown/missing keys, trailing bytes, and uppercase hex. |
| `epoch` / `asset` | `>= 1` | `u64` epoch / `u32` property ID. |
| Time window | `0 < issued_at_unix < expiry_unix` | Verification requires `issued_at_unix <= now_unix <= expiry_unix`. |

---

## 3. Step-by-Step Operator Workflow (Signet / Regtest)

All commands below assume `signet`. For local `regtest`, replace `signet` with `regtest` everywhere and substitute your node's `-regtest` flag.

### Step 0 — Build Binaries & Set Environment

```sh
cargo build --release --manifest-path rust/Cargo.toml \
  --bin mastercoin-private-sender \
  --bin mastercoin-issuer

SENDER_BIN=rust/target/release/mastercoin-private-sender
ISSUER_BIN=rust/target/release/mastercoin-issuer
NET=signet
PROP_ID=2147483651                 # Example test-ecosystem managed property ID
ASP_ID="asp.issuer-example:v1"
DESK_PUBKEY="<66-char-lowercase-compressed-pubkey-hex>"
```

Confirm your `mastercoind` / `mastercoin-cli` node is synced on the same network (see [ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md)). For `regtest`, mine 101 blocks first so coinbase rewards mature.

### Step 1 — ASP Bootstrap (`pq-asp-keygen`)

Run on an isolated signing host (or HSM-backed offline environment):

```sh
mkdir -p /var/lib/mc-asp && chmod 700 /var/lib/mc-asp
"$SENDER_BIN" pq-asp-keygen \
  --network "$NET" \
  --out-wif /var/lib/mc-asp/asp.wif
```

Output:

```text
asp_pubkey_xonly=<ASP_PK_64HEX>
```

Operational rules:
- Verify file permissions on `asp.wif` are `0600`. `pq-asp-keygen` refuses to overwrite an existing WIF file.
- Publish `ASP_PK_64HEX` through **authenticated, out-of-band channels** (signed release notes, TLS-pinned API config, operator DNS TXT / PGP notice) so redemption desks pin it independently of user submissions.
- Back up `asp.wif` offline immediately (see §6).

### Step 2 — Clean Deposit Intake & Commitment Extraction

Shield deposits (`PrivateDeltaMode::Shield`) happen permissionlessly on L1 and **cannot** carry a POI (they have no input notes).

When a depositor requests admission into the ASP's clean association set:

1. **Verify L1 finality independently** on your own `mastercoind` node: confirm the Shield reveal txid is mined to your confirmation threshold (do not accept unconfirmed mempool transactions).
2. **Apply the ASP's published inclusion policy** (e.g., source address screening, KYC attestation for an issuer-run ASP, or public chain-analytics criteria). Record the decision and txid in an immutable operator audit log.
3. **Extract the Shield's output commitment** (`new_commitments[0]`, 64 lowercase hex chars — the canonical BabyBear `StarkDigest` leaf committed in the `MCPT` reveal envelope).
4. **Append unique canonical commitments** to `clean_cms.txt` (one 64-char lowercase hex commitment per line; `#` comments and blank lines are allowed by `pq-asp-create`).

```text
# clean_cms.txt — admitted clean shield commitments for epoch 1
<alice_cm_64hex>
<carol_cm_64hex>
```

Do **not** admit duplicates or non-canonical digests — `build_asp_note_tree` rejects both.

### Step 3 — Epoch Publishing (`pq-asp-create` + `pq-asp-verify`)

```sh
NOW=$(date -u +%s)
EXPIRY=$((NOW + 86400))            # 24-hour validity window (adjust per §6)

"$SENDER_BIN" pq-asp-create \
  --network "$NET" \
  --asset "$PROP_ID" \
  --asp-id "$ASP_ID" \
  --epoch 1 \
  --issued-at "$NOW" \
  --expiry "$EXPIRY" \
  --commitments-file /var/lib/mc-asp/clean_cms.txt \
  --asp-wif-file /var/lib/mc-asp/asp.wif \
  --out /var/lib/mc-asp/manifests/asp_v1.json.tmp

# Verify before atomic promotion!
"$SENDER_BIN" pq-asp-verify \
  --manifest /var/lib/mc-asp/manifests/asp_v1.json.tmp \
  --asp-pubkey "$ASP_PK_64HEX" \
  --network "$NET" \
  --asset "$PROP_ID" \
  --now "$NOW"

mv /var/lib/mc-asp/manifests/asp_v1.json.tmp \
   /var/lib/mc-asp/manifests/asp_v1.json
```

Checklist before publishing `asp_v1.json`:
- Verify `epoch` is strictly greater than the previous published epoch.
- Check file size is well below `8 MiB` and commitment count is below `65_536`.
- Serve manifests statically with HTTP `Cache-Control: immutable` per epoch filename (e.g., `asp_v1.json`, `asp_v2.json`) plus a `latest.json` pointer updated atomically.
- Never silently overwrite an already-published epoch file.

### Step 4 — Redemption Desk Verification (`mastercoin-issuer poi-check` + Node Check)

The user performs a direct `Unshield` to `--unshield-to "$DESK_PUBKEY"` with `--asp-manifest asp_v1.json --asp-pubkey "$ASP_PK_64HEX" --out-wire exit.mcpt --poi-out exit.poi.json --now "$NOW"`, broadcasts commit then reveal, and submits:
- Reveal `txid`
- `exit.poi.json` (`mc_poi_v1`)
- `exit.mcpt` (or the desk extracts the `MCPT` wire bytes directly from the confirmed reveal tx witness — **preferred** so the desk never relies on user-supplied wire bytes).

**4a. Mandatory independent on-chain confirmation check:**

```sh
# 1. Confirm the reveal transaction is mined and at target confirmation depth
mastercoin-cli -"$NET" getrawtransaction "<REVEAL_TXID>" true
#    Check: "confirmations" >= DESK_MIN_CONFS (e.g. 2+ on signet/regtest; higher per risk policy)

# 2. Confirm the node's Omni/Mastercoin state reflects the unshielded balance at the desk address
mastercoin-cli -"$NET" omni_getbalance "<DESK_ADDRESS>" "$PROP_ID"

# 3. Extract/cross-check that the MCPT wire bytes inside exit.mcpt match the witness
#    committed in <REVEAL_TXID> (never trust an unconfirmed or unrelated wire file).
```

**4b. Full policy + replay + cryptographic STARK verification:**

```sh
NOW=$(date -u +%s)
"$ISSUER_BIN" poi-check \
  --manifest /var/lib/mc-asp/manifests/asp_v1.json \
  --poi /var/spool/mc-desk/exit.poi.json \
  --asp-pubkey "$ASP_PK_64HEX" \
  --network "$NET" \
  --property "$PROP_ID" \
  --desk-pubkey "$DESK_PUBKEY" \
  --now "$NOW" \
  --min-redeem 10000 \
  --expected-amount 60000 \
  --spent-nullifiers /var/lib/mc-desk/spent_nullifiers.txt \
  --sender-bin "$SENDER_BIN" \
  --onchain-wire /var/spool/mc-desk/exit.mcpt
```

Only proceed to off-chain fiat / stablecoin settlement when **all three** hold:
1. Independent node confirms `<REVEAL_TXID>` is mined to required depth and the unshielded tokens are credited to the desk's key.
2. `mastercoin-issuer poi-check` exits `0` **without** `--policy-only` (meaning both policy checks and `mastercoin-private-sender pq-poi-verify` passed).
3. Both nullifiers of the redeemed spend are durably recorded in `--spent-nullifiers` (with `fsync` + backup) so a replay against another redemption ticket fails closed.

*Air-gapped / dry-run pre-screening only:* You may invoke `poi-check` with `--policy-only` (omitting `--sender-bin` and `--onchain-wire`) to drop malformed, expired, wrong-property, wrong-desk, or replayed submissions early before queueing them for full proving-host verification — but **never settle** on a `--policy-only` result.

### Step 5 — Multi-Hop Unlinkable Renewal (`pq-asp-admit-spend`)

When Alice pays Bob privately (`T1`) inside the pool, Bob should **not** have to prove back to Alice's deposit. Instead:

1. **Alice creates `T1` + `t1.poi.json`** against `asp_v1.json`:

   ```sh
   "$SENDER_BIN" pq-shielded-send \
     --wallet alice.wallet \
     --network "$NET" \
     --asset "$PROP_ID" \
     --amount 60000 \
     --to "<BOB_SMSC1_ADDR>" \
     --utxos alice_utxos.txt \
     --out t1.packet \
     --out-tx t1.tx \
     --out-wire t1.mcpt \
     --asp-manifest /var/lib/mc-asp/manifests/asp_v1.json \
     --asp-pubkey "$ASP_PK_64HEX" \
     --poi-out t1.poi.json \
     --now "$NOW"
   ```

2. **Alice broadcasts `T1` commit + reveal** and delivers `t1.packet` privately to Bob.
3. **ASP independently verifies `T1` is confirmed on-chain** (same node check as Step 4a — `pq-asp-admit-spend` is offline!).
4. **ASP admits `T1`'s output commitments into `asp_v2.json`:**

   ```sh
   NOW=$(date -u +%s)
   EXPIRY2=$((NOW + 86400))

   "$SENDER_BIN" pq-asp-admit-spend \
     --network signet \
     --manifest /var/lib/mc-asp/manifests/asp_v1.json \
     --poi t1.poi.json \
     --onchain-wire t1.mcpt \
     --asp-wif-file /var/lib/mc-asp/asp.wif \
     --issued-at "$NOW" \
     --expiry "$EXPIRY2" \
     --now "$NOW" \
     --out /var/lib/mc-asp/manifests/asp_v2.json
   ```

   Key privacy property: `asp_admit_spend` verifies both `T1`'s on-chain STARK proof and `t1.poi.json` against `asp_v1.json`, then appends **both** hiding output commitments (`new_commitments[0..2]`) together and increments `epoch` (`1 -> 2`). The ASP does not learn which slot is Bob's payment vs. Alice's change or dummy. Replaying `T1` with `t1.poi.json` against `asp_v2.json` fails closed (`asp_epoch` mismatch / already admitted).
5. **Bob imports `t1.packet` and exits directly against `asp_v2.json`:**

   ```sh
   "$SENDER_BIN" pq-shielded-import-note --wallet bob.wallet --packet t1.packet

   "$SENDER_BIN" pq-shielded-send \
     --wallet bob.wallet \
     --network "$NET" \
     --asset "$PROP_ID" \
     --amount 60000 \
     --unshield-to "$DESK_PUBKEY" \
     --utxos bob_utxos.txt \
     --out-wire bob_exit.mcpt \
     --asp-manifest /var/lib/mc-asp/manifests/asp_v2.json \
     --asp-pubkey "$ASP_PK_64HEX" \
     --poi-out bob_exit.poi.json \
     --now "$NOW"
   ```

   The redemption desk verifies Bob's exit in **one single STARK proof** against `asp_v2.json` — with **zero link back to Alice or `T1`**.

### Step 6 — Partial-Unshield Change Admission

When Alice unshields `40_000` of a `100_000` clean note against `asp_v1.json`, `TransferAir` emits a `60_000` change note in `exit1.pt.statement.new_commitments`.

1. Wait for `exit1` to confirm on-chain.
2. Run `pq-asp-admit-spend` (same command shape as Step 5.4, passing `exit1.poi.json` and `exit1.mcpt`) to publish `asp_v2.json` containing both output commitments of `exit1`.
3. Alice can then unshield the remaining `60_000` against `asp_v2.json` with a fresh `mc_poi_v1` proof (verified identically by Step 4).

*Tip:* For end-to-end automated regression verification of Steps 1–5 on your build host, run:

```sh
cargo test --release --manifest-path rust/Cargo.toml \
  -p mastercoin-private-sender cli_e2e_privacy_pools_poi_workflow
```

---

## 4. Incident Response Playbook: Bad-Apple Deposit

**Scenario:** A tainted deposit (`cm_H`, e.g., stolen funds, exploit proceeds, or sanctioned-source deposit under an issuer's legal policy) enters the global permissionless L1 shielded pool alongside honest deposits (`cm_A`, `cm_C`).

### What Does *Not* Happen
- The L1 shielded pool is **not** halted, forked, or frozen.
- Honest users are **not** locked out of L1 or forced to disclose which clean deposit (`cm_A` vs. `cm_C`) they own.
- Existing honest notes remain valid in the global pool and in every clean ASP manifest that omits `cm_H`.

### Case A — `cm_H` Was Never Admitted to the ASP (Normal Case)

1. **Confirm non-inclusion:** Check `grep -i "<cm_H_64hex>" /var/lib/mc-asp/clean_cms.txt` and verify `cm_H` is absent from the active `asp_v{N}.json`.
2. **Record exclusion:** Log `cm_H`, source L1 txid, timestamp, and policy reason code in the ASP's exclusion ledger (do **not** publish any user PII).
3. **Continue normal operations:** Redemption desks pinned to `asp_v{N}.json` automatically reject `cm_H`:
   - Replaying the hacker's on-chain STARK proof fails `verify_stark_proof` under `merkle_root = asp_merkle_root`.
   - Dummy-flipping fails `nullifiers` equality.
   - Swapping Alice's POI fails `nullifiers` / `new_commitments` equality.
4. **Honest user impact:** Zero action required. Alice and Carol keep generating POIs against `asp_v{N}.json` without ever revealing whether they own `cm_A` or `cm_C`.

### Case B — `cm_H` Was Erroneously Admitted in `asp_v{K}` (Containment & Recovery)

1. **Contain immediately:**
   - Remove `cm_H` from the canonical commitment staging file.
   - Publish `asp_v{K+1}.json` with `epoch = K + 1`, a fresh `issued_at_unix`, and a **shortened `expiry_unix`** until audit completes.
   - Push a **minimum epoch floor** (`min_epoch >= K + 1`) to all cooperating redemption desks so stale `asp_v{K}` proofs are refused immediately (even before `asp_v{K}.expiry_unix` passes).
2. **Freeze downstream renewal temporarily (if `cm_H` had time to hop via `asp_admit_spend`):**
   - Pause `pq-asp-admit-spend` jobs referencing `epoch == K`.
   - Audit every `asp_admit_spend` audit entry executed since `epoch == K` was issued. Because every admission records `(txid, old_epoch, new_commitments[0..2])`, note clearly that tainted descendants emitted inside `epoch == K` cannot be cryptographically separated from honest `epoch == K` transfers without the sender's voluntary cooperation — honest users with pre-`K` unspent clean notes remain provable under `asp_v{K+1}`, while operators decide whether to fork the ASP ID (`asp.example:v2`) for post-incident renewals.
3. **Re-prove honest exits without doxxing:**
   - Honest users simply refresh their local manifest to `asp_v{K+1}.json` and re-generate their `mc_poi_v1` proof. They **never** send their note index, salt, or deposit txid to the desk or ASP.
4. **Post-incident review:**
   - If the signing key `asp.wif` was compromised (unauthorized `asp_v{K}` signature), execute emergency key rotation (§6.1) immediately and revoke the old pubkey at all desks.

### Case C — Mixed Wallet Holds Both Clean and Tainted Notes

If an honest user accidentally receives a tainted note alongside clean notes, `Wallet::select_in_set` refuses to mix them and selects **only** positive unspent notes present in `asp.clean_commitments`. If clean notes alone cannot cover the requested amount, proving fails closed — preventing accidental contamination of the user's clean balance.

---

## 5. Federated Multi-ASP Web-of-Trust

Mastercoin intentionally avoids a single global ASP:

- **Multiple independent ASPs:** Issuers, compliance cooperatives, exchange consortia, DAOs, and community privacy auditors can each run independent `mc_asp_v1` feeds with distinct `asp_id` values and BIP-340 keys (`asp_pubkey_xonly`).
- **User sovereignty:** Users choose which ASP manifest satisfies their counterparty's policy — or attach **no POI at all** for peer-to-peer shielded transfers.
- **Desk policy flexibility:** A redemption desk pins one or more trusted `asp_pubkey_xonly` keys out-of-band (e.g., per redemption tier or jurisdiction). If one ASP goes offline or censors legitimate depositors unfairly, users can switch to any competing ASP accepted by that desk without moving funds out of the shielded pool.
- **Transparency best practice:** Publish deterministic inclusion rules, machine-readable epoch archives, and `leaves_sha256` summaries so independent watchers can audit whether an ASP's exclusion policy matches its stated charter.

---

## 6. Key Rotation, Expiry Windows, Backup & Recovery

### 6.1 Planned ASP Key Rotation

1. Generate the successor key `asp_next.wif` (`0600`) using `pq-asp-keygen` on the offline signing host.
2. Announce `asp_next_pubkey_xonly` through authenticated out-of-band channels at least **7 days** before cutover, specifying the exact activation timestamp and new `asp_id` suffix (e.g., `asp.issuer-example:v2`).
3. **Overlap window:** Redemption desks pin **both** old and new `asp_pubkey_xonly` keys during the transition window (e.g., 48–72 hours), accepting valid manifests from either while publishing epochs with the new key.
4. **Sunset:** Remove the old key from desk allowlists after the final old-key manifest expires, zeroize/archive the old WIF offline only as needed for historical audit signatures (never reuse it to sign new epochs), and publish a signed deprecation notice.

### 6.2 Recommended Expiry Windows & Clock Hygiene

| Deployment Role | Suggested TTL (`expiry - issued_at`) | Rationale |
| :--- | :--- | :--- |
| Active redemption desk (hot path) | `1h – 24h` | Limits stale-epoch exposure after an exclusion update. |
| Periodic renewal / consumer wallets | `24h – 7d` | Reduces re-proving friction for offline users while keeping epochs bounded. |
| Emergency incident containment | `15m – 1h` | Forces rapid refresh during Case B remediation. |

- Synchronize signing hosts and redemption desks with redundant NTP/chrony sources. `verify_asp_manifest` fails closed if `now_unix < issued_at_unix` (future-dated manifest) or `now_unix > expiry_unix` (expired).
- Remember `asp_admit_spend` enforces `new_issued_at_unix >= current.issued_at_unix` and `new_expiry_unix > new_issued_at_unix`.

### 6.3 Backup & Recovery

Back up and protect the following assets (see also [state-backup.md](state-backup.md) for node state backups):

| Asset | Storage / Protection | Recovery Verification |
| :--- | :--- | :--- |
| `asp.wif` | `0600` on signing host; encrypted offline backup (e.g., split Shamir / cold vault). **Never** pass on CLI argv or store in Git/logs. | Confirm restored WIF derives the exact pinned `asp_pubkey_xonly` (`pq-asp-verify` on a signed test manifest). |
| `clean_cms.txt` & admission ledger | Append-only, versioned, checksummed across >= 2 failure domains. | Rebuild `NoteTree` and confirm root matches the latest archived `asp_v{N}.json`. |
| Published `asp_v*.json` archive | Immutable object storage / replicated disk, SHA-256 indexed. | Run `pq-asp-verify` against the last archived manifest with `--now <issued_at>` to confirm integrity. |
| Monotonic `epoch` counter | Persisted atomically alongside the latest manifest archive. | On disaster recovery, **strictly advance** `epoch` past the highest ever published value (never regress to `1`, or old proofs could align with unintended epochs). |
| `--spent-nullifiers` DB (redemption desk) | Atomic append + `fsync` + synchronous backup/replica before releasing settlement funds. | Never start a recovered desk with an empty nullifier file — restore from latest replicated snapshot first and cross-check against completed settlement ledgers. |

---

## 7. Honest Limitations & Threat Model

Operators and compliance teams must account for these explicit boundaries:

1. **Test networks only (`MAINNET OFF`):** `PRIVATE_TRANSFER` remains disabled at `NEVER_ACTIVATED_BLOCK` on Bitcoin mainnet. Every `innocence.rs` function and CLI command refuses `mainnet` and `0x80` mainnet WIF keys.
2. **Offline verification ≠ chain finality:** `verify_proof_of_innocence_against_transfer`, `pq-poi-verify`, and `asp_admit_spend` never talk to a Bitcoin node. Always confirm the reveal transaction and unshielded credit independently via `mastercoind` / `mastercoin-cli` before settling funds or admitting spend outputs.
3. **`--policy-only` is not cryptographic verification:** As warned in §2.1, never release funds using `--policy-only`.
4. **Amount and timing correlation are separate problems:** A valid POI proves clean ancestry inside the ASP's set; it does **not** eliminate exact-amount or deposit-to-withdrawal timing correlation. Combine Privacy Pools with canonical denomination buckets and randomized withdrawal queueing windows as specified in [PRIVACY-EDGE-CORRELATION.md](PRIVACY-EDGE-CORRELATION.md).
5. **Anonymity set shrinks to the clean subset:** Excluding bad-apple deposits narrows the proven anonymity set from the entire global pool to the ASP's admitted set. Keep inclusion criteria broad, objective, and auditable.
6. **ASP trust is purely exclusion-policy trust:** A compromised or dishonest ASP cannot steal funds, forge STARK proofs, or censor the L1 pool. It *can* exclude honest deposits or admit tainted deposits into its own signed set — which is why desks pin keys carefully and the ecosystem supports federated multi-ASP choice.
7. **2-input note ceiling per spend:** Matching `TransferAir`'s fixed 2-in/2-out circuit, `Wallet::select_in_set` picks at most 2 clean unspent notes per spend. Users holding 3+ fragmented clean notes must consolidate or drain first.
8. **Nullifier uniqueness & desk replay hygiene:** `TransferAir` guarantees `nullifiers[0] != nullifiers[1]`, and the redemption desk must record **both** nullifier slots from every accepted exit into `--spent-nullifiers` (and maintain cross-desk deduplication if multiple payout desks share one settlement pool).
9. **No secret leakage in logs:** Never log `asp.wif`, wallet seeds, note salts, or unredacted `t1.packet` files in desk ticket systems or SIEM pipelines.

### Redemption-Desk Pre-Settlement Checklist

- [ ] Target network is `signet`, `regtest`, or `testnet` (never `mainnet`).
- [ ] `asp_pubkey_xonly` is pinned from out-of-band operator config (not caller-supplied).
- [ ] `epoch >= desk_min_epoch` (post-incident floor enforced if applicable).
- [ ] `mastercoin-issuer poi-check` ran **without** `--policy-only`, with `--sender-bin`, `--onchain-wire`, `--desk-pubkey`, `--property`, `--now`, and `--spent-nullifiers`.
- [ ] Independent `mastercoind` node confirms the `MCPT` reveal txid is mined to required depth and matches the wire bytes passed to `poi-check`.
- [ ] `omni_getbalance` confirms the unshielded balance was credited to the desk's address.
- [ ] Both nullifiers are durably persisted to `--spent-nullifiers` before releasing fiat/L1 settlement.
