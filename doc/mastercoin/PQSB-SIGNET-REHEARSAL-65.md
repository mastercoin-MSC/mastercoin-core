# #65 PQSB-SegWit Signet Rehearsal — Report & Mainnet Preflight Checklist

Post-#741 (`mastercoin-pqsb` lock-repair, merged to `main`). This is a
**rehearsal report, not a mainnet release approval**. Nothing here was
broadcast to any network, and no real funds, private keys, or seed words
were handled or printed.

> **HARD RULE (unchanged):** NEVER broadcast a mainnet transaction from
> this checklist until every STOP gate in §4 is cleared by a maintainer
> in a separate, explicit change. The shipped CLI refuses mainnet spends
> today (see §4.1) — that refusal is a safety feature, not a bug to work
> around in the ceremony.

## 1. What was actually run (this job, 2026-12-21)

| Item | Result | Evidence |
| --- | --- | --- |
| Sync to merged `main` incl. #741 | DONE | Branch `muse/pqsb-65-signet-rehearsal` at `584ced027e` ("Muse Code: 20261220-2221-734-lock-repair (#741)"), up to date with local `origin/main` |
| `cargo test -p mastercoin-pqsb` | **PASS (observed)** | Workspace-local Rust 1.100.1 (`stable-x86_64-pc-windows-gnu`, installed under `.rustlocal/` — untracked, not committed; the MSVC toolchain can't link here because this host's VS 2022 has no C++ workload / `link.exe`). `cargo +stable-x86_64-pc-windows-gnu test --release --manifest-path rust/Cargo.toml -p mastercoin-pqsb` → **66 unit + 3 `prototype_e2e` passed, 0 failed** (incl. `full_2526_byte_segwit_grind_prove_execute_and_adversarial_tamper_suite`, `published_witness_script_is_exact_2526_bytes_and_201_ops_across_all_profiles`, burn/replay and network-mismatch tests). PowerShell shows the run's exit as 1 from stderr-as-`NativeCommandError` noise; the test-result lines above are cargo's own verdict. GitHub Actions on the draft PR remains the cross-platform tester of record. |
| Gate 2 math (`pqsb_gate2_math.py`) | **PASS (observed)** | Ran `python contrib/mastercoin/tools/pqsb_gate2_math.py` (Python 3.12.10) → ends `GATE 2 DERIVATION OK`; numbers in §2 |
| Offline Signet dry-run (built CLI, §3) | **PASS (observed)** | `lock-info --create-lock-registry … --network signet --profile rehearsal56` (public fixture seed `51…`, `HOME` pointed inside the workspace so the one-time registry stayed sandboxed) → `p2sh_address=2NFE7XhdtYsmHxYAPsUfu2VUQLzSrCmKoyQ`, `witness_script_len=2526`, `witness_script_ops=201`, `is_rehearsal=true`, `nominal_in_flight_bits=56`. Then offline `spend-class-c` against a **fictional** prevout (`11…:0`, 100 000 sat, MTP 1796000000) → `vsize=1243`, `weight=4971`, `serialized_bytes=4416`, `trials=31`, `mu=1`, `locktime=1795999999` (`< MTP`), `witness_items_before_script=44`, txid `1c84d939…fbf9c14` — independently reproducing the recorded Gate 1 size. A second spend on the same lock was refused (`one-time PQSB lock already used or burned`), and a mainnet attempt was refused before any burn (§4.1). **Nothing was broadcast** — the prevout does not exist on any chain. |
| Live Signet broadcast / faucet spend | **NOT RUN** | No Signet node credentials/faucet configured here; lane rules also forbid touching the public-signet node in WSL from this sandbox. Funding the lock address above and broadcasting remain human steps on a host that has a Signet node (§3, step 3). |
| Live regtest `omnicored` Gate 1 re-run | **NOT RUN here** | `regtest_pqsb_gate1.py` needs a built `src/omnicored` (`--omnicored`) plus the Rust bins in `rust/target/release`; no `omnicored` exists on this host and the C++ Core 24.1 autotools build can't run in this Windows sandbox (no WSL, no MSVC C++ workload). The Gate 1 attribution/tamper verdicts quoted from the **recorded #741 result** are labelled recorded wherever used; the offline dry-run above does independently reproduce its 1,243 vB / 4,971 WU spend size. Re-run on a Linux/build host: `python3 contrib/mastercoin/tools/regtest_pqsb_gate1.py`. |
| Mainnet broadcast / real funds | **NOT DONE (by rule)** | — |

Reproduce the Rust run exactly (sandbox-local toolchain; a normal host
can drop the `+stable-x86_64-pc-windows-gnu` and `CARGO_*` overrides):

```sh
export RUSTUP_HOME=$PWD/.rustlocal/rustup CARGO_HOME=$PWD/.rustlocal/cargo \
  CARGO_TARGET_DIR=$PWD/.rustlocal/target TEMP=$PWD/.rustlocal/tmp TMP=$PWD/.rustlocal/tmp
cargo +stable-x86_64-pc-windows-gnu test  --release --manifest-path rust/Cargo.toml -p mastercoin-pqsb
cargo +stable-x86_64-pc-windows-gnu build --release --manifest-path rust/Cargo.toml --bin mastercoin-pqsb
python3 contrib/mastercoin/tools/pqsb_gate2_math.py
python3 contrib/mastercoin/tools/regtest_pqsb_gate1.py   # needs built src/omnicored
```

## 2. Verified vectors (source constants + observed Gate 2 output)

Construction constants are read from
[`rust/crates/mastercoin-pqsb/src/params.rs`](../../rust/crates/mastercoin-pqsb/src/params.rs),
[`src/segwit_v0.rs`](../../rust/crates/mastercoin-pqsb/src/segwit_v0.rs),
[`src/template.rs`](../../rust/crates/mastercoin-pqsb/src/template.rs),
and [`src/bin/mastercoin-pqsb.rs`](../../rust/crates/mastercoin-pqsb/src/bin/mastercoin-pqsb.rs)
at `584ced027e`:

| Vector | Value |
| --- | --- |
| Witness script | **2,526 B, 201 counted ops** (= standard P2WSH op cap), 105 `HASH160(Σ_j)` commitments, 8 selections, 3 pins (`p1=j2−j1+51`, `p2=\|j4−j3\|`, `p3=j5+j6−j7`), 47× `OP_2DROP`, 8 paired `OP_CHECKSIGVERIFY` blocks over 8 `OP_CODESEPARATOR`s, 33 B co-signer `OP_CHECKSIG` |
| Witness stack | **44 items before the script** (policy cap 100), **33 ECDSA checks** total; script is the final witness item (BIP 141 P2WSH) |
| Lock form | `P2SH-P2WSH`: funding `scriptPubKey` is classical **P2SH (23 B)**; `scriptSig` is the single 34 B redeemScript push (35 B) |
| Lock single-use | Burn-first: `lock-info --create-lock-registry` creates the canonical OS-locked `SingleUseStore` registry (keyed by co-signer pubkey, no caller-supplied path); `spend-class-c` **burns before grinding** and only *opens* an existing registry — a deleted registry refuses the spend, and a failed grind (`--max-trials 0`) leaves the lock burned (`LockAlreadyUsed` on retry) |
| Unlock / grind nonce | Locktime/sequence only (single Omni `OP_RETURN` untouched): `500_000_000 ≤ nLockTime < MTP` (BIP 113 strict `<`), `vin[0].nSequence ≥ 0x8000_0000` (BIP 68 disabled); 9 chained BIP 143 digests `z_0..z_8`; off-chain mirror (`verify_segwit_spend` + full `script_eval`) must accept before the CLI emits `tx_hex` |
| Rehearsal schedule | `rehearsal56` = `ThresholdSchedule::rehearsal_56()` (`[59; 8]`, `mu=1`, ~56-bit in-flight, ~27 expected CPU trials) on the **identical** 2,526 B / 201-op script. **Forbidden on `Network::Mainnet`** (refused in `segwit_v0.rs`) and never a production security figure |
| Production profiles | `bits80` / `bits88` / `bits95 (mu=2)` / `bits96 (mu=1)`; at-rest `160 − log2(105) = 153.29` bits (quoted ~150) |
| Omni Class C shape | Outputs `[OP_RETURN, (change)?, recipient]` — recipient is the **highest-`vout` spendable** output; change goes *before* it; recipient/change must be classical P2PKH/P2SH and must not be Exodus, the retiring lock itself, a witness program, empty, or cross-network (all refused in `template.rs`, incl. raw Exodus `scriptPubKey` hash checks for both networks) |
| Omni payload framing | `OP_RETURN <"omni" ‖ payload>`, one output only. Simple Send (type 0) payload = `version u16 BE ‖ type u16 BE ‖ propertyId u32 BE ‖ amount u64 BE`. Test-fixture vector (property 2, amount `0x98968000` low bytes) from `tests/prototype_e2e.rs`: `--omni-payload-hex 00000000000000020000000098968000` (16 B; **fixture only — confirm the real property ID and amount in willets before any ceremony**, §4) |

Size / fee (Gate 2 script output observed in §1, plus the recorded Gate 1
live figure from the #741 commit message — with change, hence larger):

```text
witness script 2526 B <= 3600 policy; 44 witness items <= 100; largest item 72 B <= 80 policy; 201 counted ops = cap
native P2WSH spend (published): 1139 vB
+ P2SH wrapper scriptSig: +35 vB
+ Omni OP_RETURN output (32 B payload): +43 vB
= prototype spend ~1217 vB (design doc quotes 1,180-1,220 across payload sizes)
spend fee at 2.3 sat/vB: ~2,799 sat
```

| Spend form | vsize | Fee @ 1 sat/vB | @ 2.3 sat/vB | @ 5 sat/vB | @ 10 sat/vB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1-in, recipient + OP_RETURN, no change (Gate 2 arithmetic) | ~1,217 vB | 1,217 sat | 2,799 sat | 6,085 sat | 12,170 sat |
| 1-in, change + recipient + OP_RETURN (Gate 1 live regtest, **recorded in #741, not re-run here**) | 1,243 vB / 4,971 WU | 1,243 sat | 2,859 sat | 6,215 sat | 12,430 sat |

Fee is not chosen by the crate: `fee = prev_sats − recipient_sats −
change_sats` (the builder refuses `outputs ≥ prevout`). For the ceremony,
pick the fee rate first, then set `--change-sats = prev_sats −
recipient_sats − fee`. Keep the recipient output at or above the node's
dust/relay minimum (Omni reference outputs are conventionally 546 sat);
the CLI only refuses zero.

Owner grind expectation (Gate 2, observed): `bits80 2^28.69`,
`bits88 2^36.69`, `bits95 2^44.11`, `bits96 2^44.69` trials. The shipped
CPU grinder defaults to `--max-trials 100000`, which suits `rehearsal56`
only — a production-profile grind is GPU/long-run territory (design doc
§2.2: ~0.11 s at 80-bit to ~2 h at 96-bit on an RTX-5090-class GPU;
laptop CPU is far slower). Budget the ceremony around that, not around
the rehearsal's ~27 trials.

## 3. Signet rehearsal — exact offline dry-run commands

The CLI maps `--network signet` and `--network testnet` to the same
classical testnet address family (`Network::Testnet`); Bitcoin Signet uses
those prefixes for classical addresses, so the artefacts below are
Signet-shaped. Use throwaway test seeds only — never a seed that has
touched, or will touch, mainnet value. (The hex seeds below are the
public regtest fixtures from `regtest_pqsb_gate1.py`, safe to print
because they protect nothing.)

```sh
# 0. Build (on a host with cargo):
cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-pqsb
PQSB=rust/target/release/mastercoin-pqsb        # .exe on Windows

# 1. Create the one-time lock (Signet, rehearsal schedule) and print its
#    P2SH funding address. --create-lock-registry is required exactly once
#    per fresh lock; omitting it refuses a missing registry by design.
$PQSB lock-info --create-lock-registry \
  --seed-hex 5151515151515151515151515151515151515151515151515151515151515151 \
  --network signet --profile rehearsal56
# Expect JSON incl.: "p2sh_address": "2...", "witness_script_len": 2526,
# "witness_script_ops": 201, "is_rehearsal": true,
# "nominal_in_flight_bits": 56. Fund that 2... address on Signet
# (BTC for fees + any Omni tokens via an ordinary Class C send to it).

# 2. Build the spend (OFFLINE — prints tx_hex, broadcasts nothing).
#    Replace every <...> ; get <MTP> from the Signet node tip's
#    mediantime (getblockheader <tip> .mediantime) immediately before,
#    because the grind requires nLockTime < MTP at relay time.
$PQSB spend-class-c \
  --seed-hex 5151515151515151515151515151515151515151515151515151515151515151 \
  --network signet --profile rehearsal56 \
  --prev-txid <funding-txid> --prev-vout <vout> --prev-sats <funded-sats> \
  --recipient <classical-m/n/2...-address> --recipient-sats 546 \
  --change <fresh-classical-change-address> --change-sats <prev-546-fee> \
  --omni-payload-hex 00000000000000020000000098968000 \
  --mtp <mediantime> --max-trials 100000 \
  --hit-out ./pqsb-hit.json
# Expect JSON incl.: "vsize": ~1243, "weight": ~4971 (with change),
# "witness_items_before_script": 44, "mu": 1, plus "tx_hex".
# WARNING: this burns the lock even if the grind then fails. Never
# re-run spend-class-c for the same seed/lock expecting a second spend.

# 3. Only on a host with a synced Signet omnicored, and only after
#    eyeballing the decoded tx: testmempoolaccept '["<tx_hex>"]' first
#    (expect allowed=true, vsize matching step 2), then a human decides
#    whether to sendrawtransaction on SIGNET. That broadcast step is out
#    of scope for this report and was not performed here.
```

Negative rehearsal cases worth keeping in the ceremony muscle memory
(all refused by construction, covered by unit/Gate 1 fixtures): bech32
(`tb1…`) or Taproot recipient → `InvalidRecipient`; Exodus recipient by
address *or* raw script → refused; mainnet (`1…`/`3…`) recipient under
`--network signet` → network mismatch; recipient or change equal to the
lock's own P2SH script → refused; `--network mainnet` spend → CLI dies
before burning (next section); second `spend-class-c` on a burned lock →
`LockAlreadyUsed`; 1-byte recipient or witness-pin tamper after signing →
`testmempoolaccept` rejection (recorded Gate 1 fixture).

## 4. Mainnet Preflight & Ceremonial Send Checklist (Antony → David)

**Read this as a preflight, not a launch sequence.** As shipped at
`584ced027e`, a mainnet ceremonial send **cannot** be executed with this
CLI, for three independent reasons (STOP gates). Each needs its own
maintainer-reviewed change; bypassing any of them ad hoc voids the
rehearsal.

### 4.1 STOP gates — all must clear before any mainnet step

1. **CLI mainnet refusal.** `spend-class-c --network mainnet` exits with
   `mainnet spending is disabled in this prototype CLI; Config A QSB
   remains the treasury line` *before* any burn. `lib.rs` states the same
   ("nothing in this crate can spend mainnet funds" via the CLI path).
   Clearing this means a deliberate, reviewed mainnet-enable change —
   plus the two-QA-verdict treatment this repo requires for
   cryptographic/funds-touching code. **Do not patch the check out
   locally for the ceremony.**
2. **Mainnet Omni ignores witness-output destinations (security
   checklist B2).** This does *not* block PQSB's shape, but it strictly
   bounds it: the lock is spent **from** a classical **P2SH** address
   (`3…` on mainnet) — a P2SH-P2WSH *input*, attributed by `omnicored` to
   that P2SH sender (proven on regtest in Gate 1) — while David's
   destination and any change **must be classical P2PKH (`1…`) or P2SH
   (`3…`)**. A `bc1q…` (SegWit) or `bc1p…` (Taproot) destination would be
   refused by `template.rs` and, if forced by other tooling, risks the
   tokens being ignored/misattributed on mainnet Omni. "PQSB-SegWit"
   describes the lock's witness, **not** a SegWit destination.
3. **Production grind + rehearsal ban.** `rehearsal56` (~56-bit) is
   refused on mainnet and must never protect real value. A real send
   needs a `bits80`+ lock (fresh seed, generated offline, never printed
   or shared) and a grind budget of `2^28.7` (80-bit) to `2^44.7`
   (96-bit) expected trials — plan GPU/time accordingly, and state the
   chosen profile's **80–96-bit in-flight window** (≈150-bit at rest)
   in any announcement. Config A QSB remains the high-assurance treasury
   line; PQSB-SegWit does not supersede it.
4. **One lock, one attempt.** The burn happens before grinding: a failed
   or aborted mainnet attempt retires that lock's pool forever (funds
   then need the pre-agreed recovery path, **not** a re-grind). Decide
   the abort/recovery procedure with the maintainer *before* funding,
   and rehearse the exact command lines on Signet with the production
   profile's CLI flags (rehearsal schedule) end-to-end first.

### 4.2 What David Johnston needs to provide (no secrets, ever)

1. **Destination address:** one mainnet **classical** address he
   controls — P2PKH `1…` or P2SH `3…` only. Explicitly **not** `bc1q…`,
   not `bc1p…`, not Exodus `1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`. He should
   confirm he can spend from it (his own wallet check, on his side).
2. **What he expects to receive:** property ID and amount (e.g. property
   + amount in willets, `1 coin = 100_000_000` for a divisible property)
   so Antony encodes the Simple Send payload as
   `0000 0000 <propertyId:u32 BE> <amount:u64 BE>` (hex, bidirectional
   read-back before building).
3. **Confirmation channel:** how he'll verify receipt (`omni_gettransaction`
   showing `valid: true`, `sendingaddress == <Antony's 3… PQSB lock>`,
   `referenceaddress == <his address>`) and a reachable contact for the
   broadcast window.
4. **Nothing else.** If instead the ceremony is "fund a PQSB lock David
   owns", the only extra item is the **public** lock output from his own
   `lock-info` run (`p2sh_address`, `profile`, `witness_script_len/ops`)
   — never his seed, secret pool, co-signer secret, or any private key,
   and Antony must never send him Antony's seed either. The CLI spend
   shape implemented today is Antony-spends-his-lock → David's classical
   address; the fund-David's-lock variant is a funding tx, not a
   `spend-class-c`.

### 4.3 Preflight checklist (tick in order; stop at the first failure)

- [ ] Maintainer-approved mainnet-enable change merged (STOP gate 1) and
      this checklist re-validated against that exact binary/commit.
- [ ] Fresh production-profile lock (`bits80` minimum; record which)
      generated **offline**; seed stored by Antony only, never printed,
      pasted, or committed; lock registry created via
      `lock-info --create-lock-registry --network mainnet --profile bitsNN`;
      `p2sh_address` (`3…`), `witness_script_len == 2526`,
      `witness_script_ops == 201` verified from the JSON.
- [ ] David's `1…`/`3…` destination received over an authenticated
      channel and echoed back character-for-character; Exodus/bech32/
      Taproot forms rejected on sight.
- [ ] Property ID + amount confirmed both directions; payload hex built
      and independently re-decoded (`version 0, type 0, property, amount`).
- [ ] Lock funded on mainnet with BTC covering `recipient (≥546 sat) +
      fee` at the planned rate (use §2's table: ~1,243 vB with change;
      e.g. 2,859 sat @ 2.3 sat/vB, 6,215 sat @ 5 sat/vB) **and** holding
      the Omni balance to send (`omni_getbalance <lock-3…-address>
      <property>` ≥ amount) after ≥1 confirmation (prefer more).
- [ ] Fresh classical change address ready (never the lock address,
      never David's address); `change_sats = prev_sats − 546 − fee > 0`
      (or omit `--change/--change-sats` together only if intentionally
      leaving `prev − 546` as fee — not recommended).
- [ ] Node fully synced; `<MTP>` read from the current tip immediately
      before building; both parties online for the mempool window
      (in-flight security is the profile's 80–96 bits only until buried).
- [ ] Full Signet dress rehearsal of the *identical* flags (except
      `--network`/`--profile`) already done and decoded output archived.
- [ ] Build the spend offline; before any broadcast, decode `tx_hex`
      and verify: single input (the lock prevout), outputs exactly
      `[OP_RETURN omni…, change, David]` in that order, recipient last,
      amounts and fee as planned, `vsize/weight` as expected, witness
      44 items + 2,526 B script. `testmempoolaccept` on a synced node
      (`allowed=true`) is a *check*, not a broadcast.
- [ ] **Human go/no-go by Antony.** Only then broadcast, watch for
      1+ confirmations, and have David confirm via `omni_gettransaction`
      (`valid: true`, sending/reference addresses as above). Archive
      txid, `pqsb-hit.json`, and both confirmations; treat the lock/seed
      as permanently retired afterwards — residual balances, if any,
      follow the pre-agreed recovery path, never a second spend.

## 5. Security-checklist notes (lane §B, PQSB scope)

PASS by construction at this commit (source-read, tests not re-run here):
(1) no per-coin timelock is relied on for token safety — the grind nonce
is BIP 113 locktime/sequence data, not a CSV/CLTV token guard;
(2) destinations restricted to P2PKH/P2SH, Exodus (address *and* raw
script, both networks) + lock-self + empty/zero-hash refused;
(4) burn-first single-use registry, no replay path, deleted-registry
refusal; (7) network bound in params, address validation, and CLI
(`signet`/`testnet` share the classical testnet family — noted in §3);
(9) burn/persist before release: hit record `fsync`ed before witness
emission, lock stays burned on every post-burn failure;
(8)/(10)/(11) bounded witness/policy constants (2,526 ≤ 3,600 B,
201 ops, 44 ≤ 100 items, ≤80 B items), checked output-sum arithmetic,
zero-value outputs refused, strict flag/payload/MTP pre-validation
before any lock state is touched.
N/A here: (3) reorg journal, (5) note nullifiers, (6) tree anchors —
shielded-pool machinery the PQSB Class C path does not touch.
(12) Mutation anchors are asserted in-crate (e.g. network-mismatch,
mu-in-the-bound tests) and **passed in the observed cargo run** (§1);
CI on the draft PR must still show them green cross-platform.
No audit or red-team claim is made anywhere in this report (§C).

