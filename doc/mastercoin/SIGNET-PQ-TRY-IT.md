# 2-Minute Signet Try-It: Everyday Mastercoin-Layer PQ Shielded Transfers (#751)

Anyone hearing the Mainnet **#65** (QSB) announcement can use this guide to test **everyday Mastercoin-layer post-quantum shielded transfers** on **public Bitcoin Signet** in under 2 minutes — **instant proving, zero GPU grinding, ordinary Bitcoin transaction cost**, and **zero real BTC at risk**.

---

## Honest Framing (Read First)

| Rail | Role | Speed / Cost | Status Today |
| --- | --- | --- | --- |
| **Native Mastercoin-Layer PQ** (`MCQR` hash-only L1 recovery + Plonky3 STARK shielded pool `smsc1...` pool-less Plonky3 (deferred pool prototype `smscpool1...`)) | **Everyday workhorse** — private, post-quantum transfers inside the Mastercoin layer | Seconds on CPU (sub-second in `--release`), **zero GPU grinding**, ordinary transaction cost | **Live on public Bitcoin Signet** ([signet.mastercoin.org](https://signet.mastercoin.org/)); **OFF on Mainnet** (`NEVER_ACTIVATED_BLOCK`) |
| **QSB / PQSB-SegWit (#65)** (`3...` / `2...` P2SH-P2WSH) | **Narrower Bitcoin L1 cold-vault complement** — protects raw L1 UTXOs behind a hash-based Bitcoin Script | GPU hash-grinding applies only at this L1 vault boundary | Public Signet proof confirmed (block `336,575`); mainnet ceremony tracked in #65 |

> **Mainnet Activation Gate (#751 / #306):** Mainnet shielded activation (**#751**) remains **parked at `NEVER_ACTIVATED_BLOCK`** and strictly gated on **#306** (independent adversarial audit, canonical spent-registry repair, and guaranteed unilateral exit bar). Running this Signet rehearsal verifies the machinery live on Signet — it does **not** pass #751 and does **not** pre-authorize mainnet activation.

---

## Address Prefix Cheat Sheet (Zero Confusion)

Mastercoin currently has two shielded address formats on Signet (see [ADDRESS-FORMATS.md](ADDRESS-FORMATS.md) for the full matrix):

- **`smscpool1...`** (~2,050 chars, `mastercoin-shielded-wallet`): Signet **internal / deferred Phase-2 pool prototype** Hybrid-PQ (`ML-KEM-768 + X25519 + secp256k1`) address used by `mastercoin-desktop` and the 2-of-3 federation pool (`mastercoin-shielded-pool`); Testnet is `tmscpool1...`. Not for everyday use — see [ADDRESS-FORMATS.md](ADDRESS-FORMATS.md).
- **`smsc1...`** (64 chars `v0` / 117 chars `v1`, `mastercoin-private-sender`): Signet **pool-less** on-chain Plonky3 STARK private transfer address verified natively by `omnicored` (#767) via standard Taproot commit/reveal — no central pool server needed (`tmsc1...` is the Testnet twin; Mainnet is `msc1...`, 63 chars `v0` / 116 chars `v1`, refused by CLI until activated).
- **`tb1...` / `m...` / `n...` / `2...`**: Public Bitcoin Signet L1 addresses used for faucet claims, Taproot carrier funding, and #65 PQSB vaults.

---

## One-Command 2-Minute Rehearsal

Run the zero-dependency Python 3 script (aligned with `contrib/mastercoin/tools/skeptic_verify.py`):

```sh
# Local rehearsal (builds binaries if needed, generates 2 tmsc1... Signet addresses,
# runs offline Signet Plonky3 Shield -> Transfer -> Unshield loop, and runs the
# in-process consensus pool acceptance test):
python3 contrib/mastercoin/tools/signet_pq_try_it.py

# Include live public Signet checks (faucet reachability + live #767 verifier proofs):
python3 contrib/mastercoin/tools/signet_pq_try_it.py --online

# Machine-readable JSON output (or verify your own broadcast Signet txid):
python3 contrib/mastercoin/tools/signet_pq_try_it.py --online --json
python3 contrib/mastercoin/tools/signet_pq_try_it.py --verify-txid <64_HEX_SIGNET_TXID>
```

> **Build speed tip:** `signet_pq_try_it.py` uses the default `dev` profile when building missing binaries (skipping slow LTO linking; each STARK proof takes a few seconds on CPU). Pass `--release` if you want sub-second LTO-optimized proving, or `--no-cargo` if binaries are already built.

---

## Step-by-Step Manual Walkthrough

### Step 1 — Get Free Public Signet Coins

1. Open the **Mastercoin Public Signet Faucet**: **https://faucet.mastercoin.org/**
2. Paste any Signet `tb1...` address (for example, your `carrier_address` from Step 3 below) and claim **50,000 Signet sats** (drip limit: 50,000 sats per address/IP per 24h; zero real value).
   - *Tip for live Taproot STARK carriers:* A single ~239 KB Plonky3 Taproot commit/reveal pair needs ~160k–230k Signet sats (including 100k sats recycled back to your wallet as reveal change). If you are broadcasting multiple live Taproot pairs in one day, you can supplement with a public Signet faucet such as `https://signetfaucet.com/` or `https://alt.signetfaucet.com/`.
   - *Getting Test MSC (Property `#1`) on Signet:* Send a small amount of Signet sBTC (e.g. `0.002 sBTC`) from your P2PKH `shield_address` to the Signet/Testnet Exodus address `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv` (100 Test MSC per 1 sBTC).

### Step 2 — Generate & Verify Two `tmsc1...` Quantum-Shielded Addresses

Build `mastercoin-shielded-wallet` (zero external `crates.io` dependencies):

```sh
cargo build --manifest-path rust/Cargo.toml -p mastercoin-shielded --bin mastercoin-shielded-wallet
```

Generate two Signet `tmsc1...` subaddresses (use encrypted `--wallet-file` for any persistent wallet; `--seed-hex` below is strictly for throwaway Signet testing):

```sh
WALLET=./rust/target/debug/mastercoin-shielded-wallet

# Alice & Bob throwaway Signet seeds (never reuse on mainnet)
ALICE_SEED="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
BOB_SEED="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

ALICE_TMSC1="$("$WALLET" subaddress --seed-hex "$ALICE_SEED" --account 0 --index 1 --network signet | python3 -c 'import json,sys; print(json.load(sys.stdin)["address"])')"
BOB_TMSC1="$("$WALLET" subaddress --seed-hex "$BOB_SEED" --account 0 --index 2 --network signet | python3 -c 'import json,sys; print(json.load(sys.stdin)["address"])')"

# Verify both for Signet (and confirm fail-closed rejection on mainnet)
"$WALLET" subaddress-verify --address "$ALICE_TMSC1" --network signet
"$WALLET" subaddress-verify --address "$BOB_TMSC1" --network signet
```

To run the full local 3-operator + pool + 2-wallet `tmsc1...` daemon transfer stack (peg-in -> batched M2 Triptych transfer -> 48-byte `MSC1` checkpoint), run the existing end-to-end harness:

```sh
python3 contrib/mastercoin/tools/regtest_shielded_e2e.py --pool-only
```

### Step 3 — Run the Full Shield -> Everyday PQ Transfer -> Unshield Loop

Build `mastercoin-private-sender` (pool-less Plonky3 STARK CLI — refuses mainnet, never broadcasts):

```sh
cargo build --manifest-path rust/Cargo.toml -p mastercoin-private-sender --bin mastercoin-private-sender
SENDER=./rust/target/debug/mastercoin-private-sender
```

1. **Generate two Signet `smsc1...` wallets (Alice & Bob):**
   ```sh
   "$SENDER" pq-shielded-keygen --network signet --wallet alice.wallet
   "$SENDER" pq-shielded-keygen --network signet --wallet bob.wallet
   ```
   Each prints `private_address=smsc1...`, `shield_address=m...` (P2PKH for MSC tally), and `carrier_address=tb1q...` (P2WPKH for Taproot carrier fees).

2. **Shield 1.0 MSC (`asset=1`, `100000000` base units):**
   ```sh
   # utxos.txt contains one `txid:vout:satoshis` line per confirmed UTXO paying carrier_address
   "$SENDER" pq-shielded-send --wallet alice.wallet --network signet \
     --asset 1 --amount 100000000 --shield \
     --utxos alice.utxos --fee-rate 1 --out-tx shield.tx
   ```
   *(Offline rehearsal: inspect `shield.tx` without broadcasting. Live Signet: broadcast `commit_tx`, wait 1 Signet block, then broadcast `reveal_tx`.)*

3. **Everyday PQ Shielded Transfer (Alice -> Bob, 0.6 MSC, zero grinding):**
   ```sh
   "$SENDER" pq-shielded-send --wallet alice.wallet --network signet \
     --asset 1 --amount 60000000 --to "<BOB_SMSC1_ADDRESS>" \
     --utxos alice.utxos --fee-rate 1 --out bob_note.pctx --out-tx transfer.tx

   # Bob imports the private note packet and confirms receipt
   "$SENDER" pq-shielded-import-note --wallet bob.wallet --packet bob_note.pctx
   "$SENDER" pq-shielded-notes --wallet bob.wallet
   ```

4. **Unshield (Bob -> public 33-byte compressed pubkey, 0.6 MSC):**
   ```sh
   "$SENDER" pq-shielded-send --wallet bob.wallet --network signet \
     --asset 1 --amount 60000000 --unshield-to "<PUBKEY33_HEX>" \
     --utxos bob.utxos --fee-rate 1 --out-tx unshield.tx
   ```

### Step 4 — Verify Live on Public Bitcoin Signet vs Local Regtest

- **Live Public Signet Verifier:** Open **https://signet.mastercoin.org/** (JSON API: `https://signet-api.mastercoin.org/summary` and `/tx/<txid>`).
  - Paste any broadcast Signet reveal `txid` to inspect the `#767` Mastercoin consensus verdict (`valid: applied by Mastercoin Core #767 consensus`), Taproot envelope slice count, and independent cross-check link to `https://mempool.space/signet`.
  - The verifier home page already lists a live confirmed public Signet `#767` Shield -> Private Transfer -> Unshield sequence that `signet_pq_try_it.py --online` checks automatically.
- **Local Regtest Fallback (no Signet coins or network needed):**
  - Fast in-process consensus pool verification (exact `mastercoin-consensus-ffi::Pool` code linked into `omnicored`):
    ```sh
    cargo test --manifest-path rust/Cargo.toml -p mastercoin-private-sender \
      shield_transfer_unshield_accepted_by_consensus_pool
    ```
  - Full `omnicored -regtest` consensus replay functional test (when `omnicored` is built):
    ```sh
    python3 test/functional/omni_privatetransfer.py
    ```

---

## Related Docs & Verifiers

- [ADDRESS-FORMATS.md](ADDRESS-FORMATS.md) — Complete prefix matrix (`1...`/`3...`, `qs1...`, `smsc1...`/`msc1...`, `tmsc1...`)
- [SIGNET-QSB-PRIVACY-PLAYBOOK.md](SIGNET-QSB-PRIVACY-PLAYBOOK.md) — Two-person light-mode GUI & GPU QSB playbook
- [STARK-PRIVATE-TRANSFER-SPEC.md](STARK-PRIVATE-TRANSFER-SPEC.md) — Frozen Plonky3 STARK private transfer specification
- [HASH-ONLY-CRYPTO-RESILIENCE.md](HASH-ONLY-CRYPTO-RESILIENCE.md) — `MCQR` hash-only L1 emergency recovery binding & Tier 0–3 threat model
- [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) — Hybrid-PQ `mastercoin-shielded` architecture
- [design/FORCE-EXIT.md](design/FORCE-EXIT.md) — #306 unilateral exit design gating mainnet shielded activation
