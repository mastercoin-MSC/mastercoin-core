# Signet Shielding Soak Playbook

Operator- and tester-ready field guide for exercising Mastercoin's private MSC / Omni token shielding, zero-fee STARK batcher, native BTC (`sBTC`) P2WSH vault exits, and recursive `P3A4` STARK verifier on **Bitcoin Signet and Regtest** prior to any mainnet activation decision.

---

## 1. Purpose & Safety Boundary

This playbook turns Mastercoin's design specifications and adversarial review artifacts into repeatable Signet/Regtest drills with objective pass/fail gates.

- **Signet / Regtest only:** Every live drill in this document executes exclusively on Bitcoin Signet (`-signet`) or local Regtest (`-regtest`). Do **not** fund drill wallets or rehearsal vaults with real mainnet BTC or mainnet Omni assets.
- **Mainnet consensus stays locked:** All new L1 consensus features — including private STARK pool consensus activation — remain locked at `NEVER_ACTIVATED_BLOCK` on `main` (see [`FEATURE-GATES.md`](./FEATURE-GATES.md), [`REVIVAL-ROADMAP.md`](./REVIVAL-ROADMAP.md), and [`AGENTS.md`](../../AGENTS.md)). Changing any activation height from `NEVER_ACTIVATED_BLOCK` to a live block height is a **maintainer-only (`@voantony`)** action in a separate, explicit change after every Go / No-Go gate in Section 5 is green.
- **Fail-closed client guards:**
  - [`mastercoin-private-sender`](../../rust/crates/mastercoin-private-sender/src/bin/mastercoin-private-sender.rs) hard-refuses `mainnet`, never accepts seeds or private keys via `argv`, and emits raw transactions without broadcasting them.
  - [`web/mastercoin-btc-exit/`](../../web/mastercoin-btc-exit/README.md) hard-refuses mainnet network mode and rejects `bc1...`, `1...`, and `3...` destination addresses.
- **Disclosed privacy & custody boundaries:** Operators and testers must read the honest limits in [`PRIVACY-FOUNDATION.md`](./PRIVACY-FOUNDATION.md) (§2.4.4 Force-Exit Invariant) and [`QUORUM-DEATH-EXIT-PROBLEM.md`](./QUORUM-DEATH-EXIT-PROBLEM.md) (constraints C1–C5) before running drills. Never represent a pending-rotation L2 balance as unilaterally exitable before its L1 vault UTXO confirms.
- **Responsible disclosure:** If any drill uncovers a live cryptographic, consensus, or fund-safety bug, report it privately following [`SECURITY.md`](../../SECURITY.md) before posting reproducers publicly.

### Shared Build & Environment Setup

Build the Rust workspace in `--release` mode so pure-Rust cryptography and Plonky3 STARK proving/verification run at full speed:

```sh
# 1. Build Signet shielding & batcher binaries (workspace manifest under rust/)
cargo build --release --locked --manifest-path rust/Cargo.toml \
  --bin mastercoin-private-sender \
  --bin mastercoin-batcher \
  --bin mastercoin-shielded-pool \
  --bin mastercoin-shielded-wallet \
  --bin mastercoin-shielded-bridge

# 2. Verify mirrored shielded modules (12/12 byte-for-byte parity)
python3 contrib/mastercoin/tools/check_shielded_mirror.py

# 3. Verify live Signet milestone proofs (#30, #65, #751)
python3 contrib/mastercoin/tools/verify_milestones.py --live --json
```

For obtaining Signet coins (`sBTC`) and running a pruned Signet `mastercoind` / `mastercoin-qt` node (`~550 MB`) without syncing mainnet, follow [`SIGNET-QSB-PRIVACY-PLAYBOOK.md`](./SIGNET-QSB-PRIVACY-PLAYBOOK.md) (public faucets: `https://faucet.mastercoin.org/`, `https://signetfaucet.com/`, `https://alt.signetfaucet.com/`).

---

## 2. Drill 1 — Private MSC / Omni Token Shielding & Zero-Fee Batcher Soak

**Goal:** Exercise the full private MSC / Omni token lifecycle (`shield` → off-chain zero-fee STARK batching → `signet.mastercoin.org` browser proof verification → L1 `MCPT` nullifier reconciliation), including both **benign self-escape** and **conflicting L1 escape halt** failure modes.

**Key references:** [`STARK-PRIVATE-TRANSFER-SPEC.md`](./STARK-PRIVATE-TRANSFER-SPEC.md), [`STARK-BATCHING-DESIGN.md`](./STARK-BATCHING-DESIGN.md), [`design/BATCHED-SETTLEMENT.md`](./design/BATCHED-SETTLEMENT.md), [`design/SHIELDED-CONSENSUS-POOL.md`](./design/SHIELDED-CONSENSUS-POOL.md), [`mastercoin-private-sender.rs`](../../rust/crates/mastercoin-private-sender/src/bin/mastercoin-private-sender.rs), [`mastercoin-batcher/src/main.rs`](../../rust/crates/mastercoin-batcher/src/main.rs), [`mastercoin-batcher/src/sequencer.rs`](../../rust/crates/mastercoin-batcher/src/sequencer.rs).

### 2.1 Generate Signet Private Wallets (`mastercoin-private-sender`)

Create two Signet wallets (`alice` and `bob`). Secrets stay in the wallet files (never passed on `argv` and never printed):

```sh
./rust/target/release/mastercoin-private-sender pq-shielded-keygen \
  --network signet --wallet /tmp/soak-alice.wallet

./rust/target/release/mastercoin-private-sender pq-shielded-keygen \
  --network signet --wallet /tmp/soak-bob.wallet
```

Record each wallet's printed `private_address` (`smsc1...`), `shield_address`, and `carrier_address`. Fund Alice's `carrier_address` with Signet `sBTC` (for Taproot commit/reveal fees) and Alice's `shield_address` with Signet MSC (`asset=1`) or a test-ecosystem Omni property, then export Alice's carrier UTXOs into `/tmp/alice-utxos.txt` (one `txid:vout:satoshis` per line).

### 2.2 Build Shield, Private Transfer, Sync, and Drain-Exit Transactions

```sh
# 1. Shield L1 MSC into a private note (builds raw commit+reveal txs; never broadcasts)
./rust/target/release/mastercoin-private-sender pq-shielded-send \
  --wallet /tmp/soak-alice.wallet --network signet \
  --asset 1 --amount 100000000 --shield \
  --utxos /tmp/alice-utxos.txt --fee-rate 2 \
  --out /tmp/shield-note.pkt --out-tx /tmp/shield-raw.txt

# 2. Private shielded transfer: Alice -> Bob's smsc1... address
BOB_ADDR=$(./rust/target/release/mastercoin-private-sender pq-shielded-receive \
  --wallet /tmp/soak-bob.wallet --network signet | cut -d= -f2)

./rust/target/release/mastercoin-private-sender pq-shielded-send \
  --wallet /tmp/soak-alice.wallet --network signet \
  --asset 1 --amount 50000000 --to "$BOB_ADDR" \
  --utxos /tmp/alice-utxos.txt --fee-rate 2 \
  --out /tmp/alice-to-bob.pkt --out-tx /tmp/transfer-raw.txt

# 3. Bob imports the transfer packet and inspects unspent notes
./rust/target/release/mastercoin-private-sender pq-shielded-import-note \
  --wallet /tmp/soak-bob.wallet --packet /tmp/alice-to-bob.pkt
./rust/target/release/mastercoin-private-sender pq-shielded-notes \
  --wallet /tmp/soak-bob.wallet

# 4. Sync wallet state from a private-pool WAL snapshot and test full drain unshield
./rust/target/release/mastercoin-private-sender pq-shielded-sync \
  --wallet /tmp/soak-bob.wallet --wal /path/to/privatepool.wal
./rust/target/release/mastercoin-private-sender pq-shielded-drain-exit \
  --wallet /tmp/soak-bob.wallet --network signet \
  --asset 1 --unshield-to <BOB_33B_COMPRESSED_PUBKEY_HEX> \
  --utxos /tmp/bob-utxos.txt --fee-rate 2 --out-tx /tmp/bob-drain.txt
```

Broadcast the commit then reveal transactions on Signet via `mastercoin-cli -signet sendrawtransaction` and wait for confirmation.

### 2.3 Run `mastercoin-batcher` Soak with L1 Nullifier Reconciliation

Start `mastercoin-batcher` with a durable `--state-file` (which `fsync`s every accepted submission and settlement before issuing a receipt) and a high-entropy `--admin-token` (admin routes fail closed when omitted):

```sh
ADMIN_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')

./rust/target/release/mastercoin-batcher \
  --listen 127.0.0.1:18900 \
  --network signet \
  --pow-bits 12 \
  --target-batch 64 \
  --admin-token "$ADMIN_TOKEN" \
  --state-file /tmp/batcher-signet-soak.snap \
  --l1-rpc-url http://127.0.0.1:38332
```

*(Note: `--l1-rpc-url` wires automatic confirmed-block Bitcoin L1 `MCPT` nullifier scanning via `ConfirmedChainView` / `Plonky3PrivateVerifier`; on builds prior to the L1-reconcile branch landing on `main`, start `mastercoin-batcher` without `--l1-rpc-url` and run the sequencer soak + escape-carrier export checks below.)*

**Sequencer HTTP endpoints to exercise during the soak:**

| Endpoint | Purpose in Soak Drill |
| --- | --- |
| `GET /v1/status` | Confirm `network=Signet`, `user_fee_sats=0`, sponsor pot readiness, and L1 reconciliation / conflict-halt telemetry |
| `POST /v1/sponsor/fund` | Admin-authenticated (`x-batcher-admin`) sponsor pot top-up for Mode 2 L1 anchor fees |
| `POST /v1/l1-deposit/approve` | Pre-approve confirmed L1 shield deposit value binding before admitting L1→L2 shields |
| `POST /v1/submit` | Submit PoW-gated zero-fee transfers; record returned `transfer_digest` and receipt |
| `GET /v1/receipt/<digest_hex>` | Confirm receipt persists across a kill-9 / restart of `mastercoin-batcher` with `--state-file` |
| `GET /v1/escape/<digest_hex>` | Export the exact unilateral `PrivateTransfer` wire bytes for L1 self-escape |
| `POST /v1/settle-now` | Force epoch aggregation and inspect `GET /v1/settled-batch/<id>` and `/anchor` |

### 2.4 Browser STARK Verification (`signet.mastercoin.org`)

Verify every broadcast Signet `MCPT` transaction independently in the browser verifier (source: [`web/mastercoin-signet/README.md`](../../web/mastercoin-signet/README.md)):

1. Open `https://signet.mastercoin.org/` (or build locally with `python3 web/mastercoin-signet/build_standalone.py` and run `node web/mastercoin-signet/test/smoke.mjs`).
2. Paste each Signet reveal `txid` and `smsc1...` transaction into the verifier.
3. Confirm the verifier validates the Plonky3 STARK proof via `https://signet-api.mastercoin.org`, displays matching input nullifiers / output commitments / `delta_amount`, and links cleanly to `https://mempool.space/signet`.

### 2.5 Benign Self-Escape vs. Conflicting L1 Escape Halt Drill

Run both cases on an isolated Signet or Regtest `mastercoin-batcher` instance wired with `--l1-rpc-url`:

1. **Anti-poisoning sanity check (unproved junk on L1):**
   - Broadcast a malformed or unproved Taproot witness envelope carrying the `MCPT` prefix on Regtest/Signet.
   - **Expected:** The L1 reconciler verifies every carrier off-lock with `Plonky3PrivateVerifier` before trusting any nullifier; malformed or invalid-proof carriers are silently ignored, zero nullifiers are marked spent, and the sequencer does **not** halt.
2. **Benign self-escape (same `transfer_digest`):**
   - Submit a valid private transfer `T` to `POST /v1/submit` and note its `transfer_digest = sha256(wire_bytes)`.
   - Fetch its unilateral escape carrier via `GET /v1/escape/<digest_hex>`, wrap and broadcast the exact same `PrivateTransfer` wire bytes on Bitcoin L1, and mine to the configured confirmation depth (`DEFAULT_L1_MIN_CONFIRMATIONS = 6` on Signet, or lower on Regtest).
   - **Expected:** L1 reconciliation matches `sha256(wire_bytes) == ZeroFeeReceipt::transfer_digest`, increments `benign_self_escapes`, durably marks the nullifier L1-reconciled, and keeps `conflict_halted == false` so normal sequencing continues uninterrupted.
3. **Conflicting L1 escape halt (double-spend on same nullifier, different `transfer_digest`):**
   - On a dedicated Regtest/Signet fault-injection instance, submit transfer `T_A` spending nullifier `N` to `mastercoin-batcher` (`transfer_digest = digest_A`).
   - Before `T_A` settles on L1, craft and mine a *different* valid STARK-proven L1 `MCPT` transfer `T_B` spending the **same** nullifier `N` (`transfer_digest = digest_B != digest_A`) and confirm it past `min_confirmations`.
   - **Expected:** L1 reconciliation detects `digest_B != digest_A` for nullifier `N`, records a durable `L1NullifierConflict`, sets `conflict_halted = true`, persists the halt across `--state-file` restart, and **fails closed** on all subsequent `POST /v1/submit` and `POST /v1/settle-now` calls until operator intervention.
4. **Reorg fail-closed check (Regtest):**
   - Invalidate the last reconciled block (`invalidateblock`) and mine a competing chain.
   - **Expected:** Cursor `(height, block_hash)` verification fails closed with `ReorgDetected` and previously ingested L1 nullifiers are **never** un-spent.

**Automated Drill 1 regression suite:**

```sh
cargo test --release --locked --manifest-path rust/Cargo.toml \
  -p mastercoin-batcher -p mastercoin-private-sender
```

---

## 3. Drill 2 — Native BTC (`sBTC`) Vault Peg-In, Seed-Only Recovery (`#1189`), BIP-125 RBF (`#1195`), and Quorum-Death Unilateral Exit

**Goal:** Prove end-to-end on Signet/Regtest that a non-operator user can shield BTC into a client-verified Ruling-5 P2WSH vault, lose **all** operators, servers, and local wallet files, recover the vault strictly from a 32-byte seed, unilaterally exit after CLTV to **any** external `tb1q...` or `tb1p...` address with BIP-125 opt-in RBF fee bumping, and verify L1 exit evidence ingestion via `exit_l1`.

**Key references:** [`design/FORCE-EXIT.md`](./design/FORCE-EXIT.md), [`QUORUM-DEATH-EXIT-PROBLEM.md`](./QUORUM-DEATH-EXIT-PROBLEM.md), [`web/mastercoin-btc-exit/README.md`](../../web/mastercoin-btc-exit/README.md), [`web/mastercoin-btc-exit/index.html`](../../web/mastercoin-btc-exit/index.html), [`exit_wallet.rs`](../../rust/crates/mastercoin-shielded/src/exit_wallet.rs), [`exit_l1.rs`](../../rust/crates/mastercoin-shielded/src/exit_l1.rs), [`force_exit.rs`](../../rust/crates/mastercoin-shielded/src/force_exit.rs).

### 3.1 Verify Vault Script & Honest 2-State Finality in the Exit Lab

Open `https://signet.mastercoin.org/exit-lab/` (route deployment tracked in PR `#1253`) or run the zero-dependency offline app directly from [`web/mastercoin-btc-exit/index.html`](../../web/mastercoin-btc-exit/index.html):

```sh
# Run the deterministic JS/Rust cross-language parity & UI engine tests
node --test web/mastercoin-btc-exit/test/exit_lab_test.mjs
```

Verify all five lab checks before funding any Signet vault:

1. **Ruling-5 Opcode Audit:** Disassemble the generated P2WSH `witnessScript` and confirm the holder's compressed pubkey is required on **both** branches — `OP_IF` (cooperative holder + 2-of-3 quorum spend) and `OP_ELSE` (unilateral holder + preimage + `OP_CHECKLOCKTIMEVERIFY` spend) — with **zero** operator-only sweep path.
2. **Tamper Rejection:** Click **Test Tamper Rejection** and confirm any modified quorum key, denomination, or opcode fails the audit immediately.
3. **Fixed Denominations:** Use one of the four anti-correlation denominations (`10,000`, `100,000`, `1,000,000`, or `10,000,000` sats).
4. **Honest 2-State Finality:**
   - **Shielded (Pending Rotation):** Spendable privately immediately, with disclosed C4 intra-epoch exposure until the next batched L1 vault rotation confirms with your holder pubkey.
   - **Vault-Backed (Exit Ready):** Your holder key is live on the confirmed L1 P2WSH UTXO; unilateral exit requires zero operators.
5. **Mainnet Guard:** Enter a mainnet address (`bc1q...`, `1...`, `3...`) as destination and confirm the lab refuses it.

### 3.2 Peg-In a Signet Rehearsal Vault & Simulate Quorum Death

1. Create a synthetic 32-byte Signet test seed stored in a mode-`0600` file (e.g., `./my-signet-seed.hex` — never pass secrets on `argv`).
2. Fund the verified Signet P2WSH vault address (`tb1q...` P2WSH) with an exact denomination (e.g., `100,000` sats = `0.001` sBTC) using a Signet rehearsal CLTV delay (default `6` blocks / ~1 hour; mainnet stays immutable at `26,208` blocks / ~6 months). Record `funding_height`, `txid`, and `vout`.
3. **Kill the entire L2 stack and drop all local state:**
   - Stop every operator daemon, batcher, and pool server.
   - Move or delete all local `ExitPosition`, `ExitPackage`, and `VaultDescriptor` files.
   - Retain **only** the 32-byte seed file, the public 3-of-3 quorum pubkeys, and public Bitcoin Signet chain data.

### 3.3 Seed-Only Vault Recovery (`#1189`) & Arbitrary `tb1q`/`tb1p` Unilateral Exit with BIP-125 RBF (`#1195`)

Seed-only recovery (merged in PR `#1189` in [`exit_wallet.rs`](../../rust/crates/mastercoin-shielded/src/exit_wallet.rs)) deterministically re-derives `(holder_pk, exit_preimage, preimage_hash, note_commitment)` across `(index, rebind_steps)` and matches candidate L1 P2WSH UTXOs without any local backup file. Arbitrary external `tb1q...` (P2WPKH/P2WSH) and `tb1p...` (Taproot P2TR) destination overrides plus the `mastercoin-shielded-exit` CLI are tracked in Milestone `#1216` / PR `#1221`:

```sh
# 1. Verify merged seed-only recovery (#1189) + BIP-125 RBF (#1195) Rust test suites
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test exit_wallet_seed_recovery \
  --test exit_wallet \
  --test exit_wallet_audit_540 \
  --test exit_wallet_curve_attack_598

# 2. Rehearse CLI seed-only recovery to any Signet tb1q... or tb1p... address
#    (uses the exact command shape generated by web/mastercoin-btc-exit/index.html;
#     binary provided by PR #1221 / Milestone #1216)
mastercoin-shielded-exit exit-recover \
  --network signet \
  --seed-file ./my-signet-seed.hex \
  --quorum <OP1_33B_HEX>,<OP2_33B_HEX>,<OP3_33B_HEX> \
  --utxos-file ./signet-vault-utxos.json \
  --payout-address <ANY_SIGNET_TB1Q_OR_TB1P_ADDRESS> \
  --at-height <CLTV_UNLOCK_HEIGHT> \
  --fee-rate 1 \
  --rbf-fee-rate 4 \
  --cltv-delays 6,26208
```

**Verify every wire invariant before broadcasting (enforced by [`exit_wallet.rs`](../../rust/crates/mastercoin-shielded/src/exit_wallet.rs) and [`exit_l1.rs`](../../rust/crates/mastercoin-shielded/src/exit_l1.rs)):**

- `nVersion == 2` and `nLockTime == cltv_height` (absolute block height `< 500_000_000`; no CSV).
- `nSequence == 0xFFFF_FFFD` (`EXIT_SEQUENCE`, merged in `#1195`): simultaneously enables BIP-65 `OP_CHECKLOCKTIMEVERIFY` and **BIP-125 opt-in RBF**.
- Exact 3-output shape:
  1. `vout[0]`: holder payout to chosen `tb1q...` or `tb1p...` address (`>= MIN_PAYOUT_SATS = 5,460` sats; fee never silently clamped and payout never silently shrunk below the floor).
  2. `vout[1]`: `0`-sat `OP_RETURN "MCEX" || nullifier` (`36` bytes payload).
  3. `vout[2]`: `1,000`-sat holder-controlled CPFP anchor (`CPFP_ANCHOR_SATS`).
- Witness stack (MINIMALIF-compliant): `[der_sig || SIGHASH_ALL, preimage, "", witnessScript]` (empty vector `""` selects `OP_ELSE`; `0x00` is non-standard and rejected).
- **BIP-125 Rule 3 pinning defense:** Exit unilaterally to your **own** cold Signet address first rather than a third-party exchange deposit address so no third party can pin `vout[0]` before confirmation.

**Live RBF confirmation drill:**
1. Once Signet reaches `cltv_height`, broadcast the `1 sat/vB` unilateral exit (`sendrawtransaction`) and verify it enters the mempool (`getmempoolentry`).
2. Before confirmation, broadcast the `4 sat/vB` replacement exit spending the same vault outpoint with strictly higher absolute fee and fee rate. Confirm Bitcoin Core accepts the BIP-125 replacement (`testmempoolaccept` / `sendrawtransaction`) and wait for confirmation on `mempool.space/signet`.

### 3.4 `exit_l1` Scanner & Evidence Import Verification

After the unilateral exit confirms on Signet or Regtest, verify that the L1 evidence scanner and pool import path retire the exited note fail-closed ([`exit_l1.rs`](../../rust/crates/mastercoin-shielded/src/exit_l1.rs)):

- `scan_confirmed_block` / `scan_block_at_height` parses the raw block (bounded at `MAX_RAW_BLOCK_BYTES = 8 MiB`), verifies header hash + parent linkage and transaction Merkle root, enforces minimum confirmation depth, and classifies vault spends strictly by the **witness `OP_ELSE` branch** (never trusting the uncovenanted `MCEX` `OP_RETURN` marker alone: a marker-less unilateral spend still retires the note, while a cooperative `OP_IF` spend carrying a spoofed `MCEX` marker never falsely burns a note).
- `import_scanned_exit` re-validates the scanned transaction against the current best chain before calling `ExitLedger::import_confirmed_exit`, rejecting fabricated or reorged-out exits.

Run the `exit_l1` and canonical `SpentRegistry` suites:

```sh
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test exit_l1 \
  --test exit_l1_regtest_e2e \
  --test exit_l1_signet_e2e \
  --test exit_import_nullifier_release \
  --test canonical_spent_registry_306 \
  --test pool_fail_closed_exits \
  --test vault_guaranteed_exit_e2e
```

*(Optional follow-on drill once PR `#1204` lands: repeat Section 3.2–3.3 with an opt-in Hybrid QSB post-quantum escape leaf and verify the escape witness on `signet.mastercoin.org`.)*

---

## 4. Drill 3 — Recursive STARK `P3A4` Verification & Adversarial Regression Checklist

**Goal:** Independently verify the `P3A4` recursive STARK verifier components on `main` (and staged recursion PRs), confirm tamper/mutation rejection across all AIR and MMCS boundaries, and track every adversarial item in [`ATTACK-CARDS.md`](./ATTACK-CARDS.md) and [`CRYPTOGRAPHER-REVIEW-PACKET-299.md`](./CRYPTOGRAPHER-REVIEW-PACKET-299.md) (`#299`).

### 4.1 `P3A4` Verification Scope & Commands

| `P3A4` Stage | Module / PR | What It Verifies | Status |
| --- | --- | --- | --- |
| **Phase 1 — Explicit `EF5` OOD Evaluator** | [`verifier_ood_eval.rs`](../../rust/crates/mastercoin-stark/src/verifier_ood_eval.rs) (`#1201`) | Evaluates all `448` `BatchTransferAir` constraints directly at OOD point `zeta` in `BinomialExtensionField<BabyBear, 5>` and Horner-folds with `alpha` without trusting any externally supplied `constraints[448]` vector | **Merged** |
| **Phase 2 — Full `26 × 7` MMCS Verifier** | [`verifier_mmcs.rs`](../../rust/crates/mastercoin-stark/src/verifier_mmcs.rs) (`#1205`) | Independently replays `DuplexChallenger` and verifies all `26 × 7 = 182` `MerkleTreeHidingMmcs` openings (`random`, `trace`, `quotient_chunks`, `fri_commit_0..3`; `2,730` `Poseidon2BabyBear<24>` perms / `13,650` rows per inner `P3I3` proof) without delegating to `p3_uni_stark::verify` | **Merged** |
| **Phase 3 — Unified `InnerVerifierAir` (`K=1`)** | PR `#1226` (refs `#1151`) | In-circuit `P3A4` `K=1` prove/verify binding Phase 1 OOD evaluation + Phase 2 MMCS openings | Open (in review) |
| **Phase 4 — Multi-Leaf Binary Merkle Folding (`N=1..=4`)** | PR `#1232` (refs `#1151`) | Multi-leaf `InnerVerifierAir` and in-circuit binary Merkle folding for batched epochs | Open (in review) |

Run the full `mastercoin-stark` verification & adversarial mutation suite (including [`recursive_aggregator.rs`](../../rust/crates/mastercoin-stark/src/recursive_aggregator.rs) and the Phase 1/Phase 2 differential and tamper tests):

```sh
# Full mastercoin-stark unit + integration + adversarial attack suites
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-stark

# Targeted P3A4 Phase 1 (EF5 OOD) and Phase 2 (26x7 MMCS) verification
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-stark \
  --lib verifier_ood_eval
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-stark \
  --lib verifier_mmcs

# Adversarial STARK mutation, OOM/codec DoS, legacy FRI PoW, and recursive suites
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-stark \
  --test stark_plonky3_attack_suite \
  --test stark_batch_e2e_and_attacks \
  --test stark_proof_decode_mutations \
  --test stark_codec_oom_dos \
  --test stark_recursive_aggregator_e2e \
  --test stark_recursive_ood_e2e \
  --test stark_recursive_fri_e2e \
  --test stark_recursive_sponge_e2e \
  --test v1_legacy_fri_pow \
  --test cargo_lock_pin_suite
```

**Honest security-parameter reminder (`#299`):** Per [`CRYPTOGRAPHER-REVIEW-PACKET-299.md`](./CRYPTOGRAPHER-REVIEW-PACKET-299.md) (Target 4), the pinned `Plonky3 =0.8.0` `HidingFriPcs` parameters deliver `132.40–141.37`-bit conjectured classical batching RLC, `123.63`-bit `P3I3` digest collision, `80.96–83.81`-bit proven Johnson LDR, and `72.23–75.15`-bit conjectured (`40.48–41.90`-bit proven) Grover-adjusted PQ query soundness. Do **not** claim `≥128`-bit PQ soundness in release notes or audit sign-offs unless a parameter bump is implemented and verified.

### 4.2 Adversarial Regression Checklist (`ATTACK-CARDS.md` & `#299`)

Before signing off any Signet soak cycle, verify each relevant card from [`ATTACK-CARDS.md`](./ATTACK-CARDS.md) and [`CRYPTOGRAPHER-REVIEW-PACKET-299.md`](./CRYPTOGRAPHER-REVIEW-PACKET-299.md):

- [ ] **Card #1 — Canonical `SpentRegistry` (`#1171`, fix PR `#1254`):** Vault-bound in-pool spend refused fail-closed (`VaultBoundNoteCannotSpendInPool`); `SolvencyFaultRecord` halts pool on legacy conflict; blinded `state_root()` defeats `/v2/status` + `/v2/notes` brute-force linkability; nullifier-aware exit eviction prevents `flush_epoch` freeze and stale locked-swap claims.
- [ ] **Card #5 — Public Claims vs. Code (`#1173`, merged `#1207`):** Docs, web verifiers, and soak reports state exact 2-state finality, exact STARK PQ bounds, and `NEVER_ACTIVATED_BLOCK` mainnet status with zero overclaims.
- [ ] **Card #6 — Silent / Skipped Tests (`#1174`, fix PR `#1190`):** Zero silent skips in Rust E2E or `contrib/mastercoin` suites; full pass/fail/ignored counts posted verbatim on every PR.
- [ ] **Card #8 — Exit Liveness (`#306`, merged `#1189` + `#1195`; follow-ons `#1221`, `#1231`):** Seed-only recovery verified without local files; `EXIT_SEQUENCE = 0xFFFF_FFFD` BIP-125 RBF replacement confirmed; CPFP anchor and payout floor (`MIN_PAYOUT_SATS = 5,460`) enforced.
- [ ] **Card #11 — QSB Witness & Grinder Malleability (`mastercoin-pqsb`):** Verify `mainnet_guard.rs`, witness non-malleability, and distance bounds if testing Hybrid QSB vault escapes (`#1204`).
- [ ] **Card #12 — WOTS+ Leaf Pinning (`#482`, `#1081`, `#932` / `#971`):** No cross-context or post-rollback leaf reuse across `mastercoin-wire`, `mastercoin-tx`, and `mastercoin-escrow`.
- [ ] **Card #13 — Shielded Bridge Reorg & Wallet Recovery (`mastercoin-shielded`, `#1045`, `#1048`):** Multi-block reorg + subaddress recovery + note deduplication exercised together with zero balance inflation or missed notes.
- [ ] **Card #14 — Private-Sender Seed & Memo Recovery (`mastercoin-private-sender`, `#1044`):** Corrupted, truncated, oversized, and replayed memo envelopes rejected cleanly without scanner desync.
- [ ] **Card #15 — Sponsor & Proxy Relay DoS (`mastercoin-sponsor`, `mastercoin-proxy`):** Fee-drain griefing, memory/connection caps, and Class C payload validation hold under load.
- [ ] **Audit Wave 2 & External `#299` Packet:** All open items in [`PRIVACY-HARDENING-AUDIT.md`](./PRIVACY-HARDENING-AUDIT.md) and [`CRYPTOGRAPHER-REVIEW-PACKET-299.md`](./CRYPTOGRAPHER-REVIEW-PACKET-299.md) (Targets 1–5) resolved or explicitly bounded in writing.

---

## 5. Objective Go / No-Go Mainnet Activation Scorecard

Mainnet activation of any shielded consensus feature requires **every** mandatory gate below to be **PASS** — **zero** exceptions. Any single **NO-GO** keeps mainnet activation heights locked at `NEVER_ACTIVATED_BLOCK`.

| Gate | Category | Objective Pass Criterion | Evidence / Tracking | Current Status | Owner |
| --- | --- | --- | --- | --- | --- |
| **G1** | **Security PRs (Shielded & `#299`)** | All critical/high Round 1 Attack Card & `#299` security fixes merged and re-verified on `main` (incl. Card `#1` PR `#1254`, `#306` hardening `#1231`/`#913`, CI discovery `#1190`, and open `#299` criticals `#947`, `#969`, `#977`, `#1202`, `#1225`, `#1199`, `#1200`) | Merged commits on `main` + zero open P0/P1 findings in [`ATTACK-CARDS.md`](./ATTACK-CARDS.md) | **NO-GO** (PRs open in review) | Contributors + QA |
| **G2** | **2-of-2 Distinct-Lineage QA** | Every PR touching crypto/fund-safety crates (`mastercoin-shielded`, `mastercoin-stark`, `mastercoin-ledger-core`, `mastercoin-consensus-ffi`, `mastercoin-pqsb`, `mastercoin-swap`, `mastercoin-perps`) carries green CI + **2-of-2 distinct-lineage QA PASS** verdicts per [`AGENTS.md`](../../AGENTS.md) | Signed PR review comments with verbatim suite counts | **IN PROGRESS** (enforced per PR) | Independent QA lineages |
| **G3** | **External `#299` Cryptographer Sign-Off** | Written independent cryptographer review sign-off covering [`CRYPTOGRAPHER-REVIEW-PACKET-299.md`](./CRYPTOGRAPHER-REVIEW-PACKET-299.md) Targets 1–5, including `P3A4` Phases 1–4 (`#1201`, `#1205`, `#1226`, `#1232`) soundness and explicitly accepted classical/PQ security bounds | Signed report linked on `#299` + [`PRIVACY-HARDENING-AUDIT.md`](./PRIVACY-HARDENING-AUDIT.md) | **NO-GO** (Phases 3–4 `#1226`/`#1232` open; external sign-off pending) | External cryptographer + `@voantony` |
| **G4** | **Signet Soak Metrics (Drill 1 & Drill 2)** | ≥14 consecutive days of public Signet soak with: (a) ≥100 zero-fee batched transfers settled cleanly, (b) `0` unrecovered crashes across `--state-file` restarts, (c) `0` false-positive conflict halts, (d) confirmed public Signet txids for benign self-escape, cooperative unshield, seed-only quorum-death exit to arbitrary `tb1q`/`tb1p`, and BIP-125 RBF replacement, all green on `signet.mastercoin.org` and `verify_milestones.py --live --json` | Public Signet txids posted on `#751` and `#1216`; `web/mastercoin-btc-exit` + `web/mastercoin-signet` green | **NO-GO** (Signet rehearsal live; full 14-day soak & `#1216` CLI `#1221` / route `#1253` open) | Operators + testers |
| **G5** | **L1 / L2 Reconciliation & Mirror Parity** | (a) `mastercoin-batcher --l1-rpc-url` passes anti-poisoning, benign self-escape, conflicting-L1-escape fail-closed halt, and Regtest reorg detection with `0` L1↔L2 nullifier divergence; (b) `exit_l1` scanner + `import_scanned_exit` passes Signet/Regtest E2E with `0` phantom or missed exits; (c) `check_shielded_mirror.py` reports `12/12` byte-for-byte parity | `cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-batcher -p mastercoin-shielded -p mastercoin-stark` + `check_shielded_mirror.py` | **NO-GO** (`--l1-rpc-url` branch in progress; `exit_l1` & mirror parity green on `main`) | Core engineers + QA |
| **G6** | **Explicit Maintainer Activation Sign-Off** | All gates G1–G5 are **PASS**, consensus-hash oracle parity holds, and `@voantony` merges a dedicated, explicit activation-height PR (`NEVER_ACTIVATED_BLOCK` → chosen mainnet height) accompanied by reproducible Guix builds and GPG-signed `SHA256SUMS` | Dedicated activation PR + GPG-signed release tag | **LOCKED (`NEVER_ACTIVATED_BLOCK`)** | `@voantony` alone |

### Signet Soak Run Log Template (Post on `#751` / `#1216`)

```markdown
- **Commit SHA (`main` / PRs tested):** `<sha>`
- **Network & Block Range:** Signet `#<start>` → `#<end>` (duration: `<N>` days)
- **Drill 1 (Private MSC + Batcher):**
  - Shield / private-transfer / drain-exit txids: `<txids>`
  - `signet.mastercoin.org` verification: PASS / FAIL
  - Benign self-escape: `benign_self_escapes=<n>`, `conflict_halted=false`
  - Conflicting L1 escape halt (isolated instance): `conflict_halted=true`, persisted across restart: PASS / FAIL
  - Regtest reorg detection (`ReorgDetected`): PASS / FAIL
- **Drill 2 (`sBTC` Vault + Quorum-Death Exit):**
  - Vault funding txid (`P2WSH`, denomination, CLTV height): `<txid>`
  - Seed-only recovery (`#1189`) with local files deleted: PASS / FAIL
  - Unilateral `OP_ELSE` exit txid + BIP-125 RBF (`#1195`) replacement txid (`tb1q`/`tb1p`): `<init_txid>` → `<rbf_txid>`
  - `exit_l1` scan & `import_scanned_exit`: PASS / FAIL
- **Drill 3 (`P3A4` + Adversarial Suites):**
  - `mastercoin-stark` suite counts: `<passed> passed, <failed> failed, <ignored> ignored`
  - `mastercoin-shielded` + `mastercoin-batcher` + `mastercoin-private-sender` counts: `<counts>`
  - `check_shielded_mirror.py`: OK (12/12)
  - `node --test web/mastercoin-btc-exit/test/exit_lab_test.mjs`: `<counts>`
- **Anomalies / New Attack Cards Filed:** `<none or issue/PR links>`
```
