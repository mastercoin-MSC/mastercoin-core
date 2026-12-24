# #65 PQSB-SegWit Signet Rehearsal — Report & Mainnet Preflight Checklist

Post-#741 (`mastercoin-pqsb` lock-repair, merged to `main`). This is a
**rehearsal report, not a mainnet release approval**. Nothing here was
broadcast to any network, and no real funds, private keys, or seed words
were handled or printed.

> **HARD RULE (unchanged):** NEVER broadcast a mainnet transaction from
> this checklist until every STOP gate in §4 is cleared by a maintainer
> in a separate, explicit change. The CLI refuses mainnet spends by
> default; the guarded opt-in in §4.1 (draft, owner-approved
> 2026-12-21) is a safety feature, not a formality to work around in
> the ceremony.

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
lock's own P2SH script → refused; `--network mainnet` spend without the
§4.1 opt-in → CLI dies before burning (next section); second
`spend-class-c` on a burned lock → `LockAlreadyUsed`; 1-byte recipient
or witness-pin tamper after signing → `testmempoolaccept` rejection
(recorded Gate 1 fixture).

## 4. Mainnet Preflight & Ceremonial Send Checklist (Antony → David)

**Read this as a preflight, not a launch sequence.** The draft
mainnet-enable change (owner-approved Antony, 2026-12-21) replaces the
blanket CLI mainnet refusal at `584ced027e` with a guarded opt-in
(§4.1, gate 1). Until that draft is reviewed, QA'd, and merged, a
mainnet ceremonial send still **cannot** be executed with a shipped
CLI. Bypassing any STOP gate ad hoc voids the rehearsal.

### 4.1 STOP gates — all must clear before any mainnet step

1. **Guarded CLI mainnet opt-in (draft; merge + QA still gate).**
   `spend-class-c --network mainnet` still exits *before* any burn by
   default. It may proceed only when every check in
   `rust/crates/mastercoin-pqsb/src/mainnet_guard.rs`
   (`validate_mainnet_spend`, wired into Phase 1 of `spend-class-c`,
   plus the pre-burn registry check in Phase 2) passes:
   - the explicit valueless flag `--enable-mainnet`;
   - the typed confirmation
     `--mainnet-confirmation I-UNDERSTAND-MAINNET-PQSB-ONE-ATTEMPT`
     (exact, case-sensitive — friction against muscle-memory flag
     reuse, not a secret);
   - a `bits80` or stronger profile (§4.1 gate 3);
   - an existing one-time lock registry (created once by
     `lock-info --create-lock-registry`; the spend path never creates
     one, so a deleted registry still refuses the spend);
   - classical P2PKH/P2SH recipient and change scripts only
     (§4.1 gate 2; bech32/Taproot/Exodus/empty refused by the same
     `template.rs` validator as every other network);
   - a sane fee: `fee_floor ≤ fee ≤ 100,000 sat`, where the floor
     is the larger of `MAINNET_MIN_FEE_SATS` (1,250 sat) and the
     minimum relay fee computed from the spend's actual serialized
     size — real Class C payload (an 83-byte OP_RETURN script at the
     maximum, ~1,304 vB in the largest output shape), real output
     scripts, worst-case witness items — at `omnicored`'s
     1,000 sat/kvB rate (`MAINNET_MAX_FEE_SATS` is the ceiling,
     ~80 sat/vB at 1,243 vB, a typo/missing-change bound rather
     than fee estimation). A sub-relay spend therefore cannot burn
     the lock and then strand at any accepted payload size; changing
     either bound needs a reviewed code change. Claimed change value
     with no change output is refused, so the fee cannot be
     understated;
   - the seed supplied via `--seed-file <path>` only — `--seed-hex`
     is refused on mainnet because a plaintext seed on the command
     line is exposed in process listings and shell history for the
     whole grind (it remains available off mainnet for fixtures).
   Mainnet opt-in flags supplied on a non-mainnet spend are also
   refused (operator confusion fails closed). The CLI still never
   broadcasts: it prints `tx_hex` (plus `fee_sats` and
   `"broadcast": false`) and exits. Every refusal above is covered by
   negative tests in `mainnet_guard.rs` and
   `rust/crates/mastercoin-pqsb/tests/mainnet_guard_e2e.rs`, which
   prove each refusal happens *before* the burn and that a replay
   after a failed attempt is refused as already-used. Clearing this
   gate for real still means merging that draft with the two-QA-verdict
   treatment this repo requires for cryptographic/funds-touching code.
   **Do not patch the check out locally for the ceremony.**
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
   refused on mainnet (in the guard, in `lock-info`, and in
   `segwit_v0.rs` lock/prover construction) and must never protect real
   value. A real send needs a `bits80`+ lock (fresh seed, generated
   offline, never printed or shared) and the grind budget sized in
   §4.4 — plan GPU/time accordingly, and state the chosen profile's
   **80–96-bit in-flight window** (≈150-bit at rest) in any
   announcement. Config A QSB remains the high-assurance treasury
   line; PQSB-SegWit does not supersede it.
4. **One lock, one attempt.** The burn happens before grinding: a failed
   or aborted mainnet attempt retires that lock's pool forever. The
   recovery/abort plan is §4.5 — read its headline now: **the current
   2,526-byte script has no recovery path**, so there is no pre-agreed
   on-chain way back for funds in a burned-but-unspent lock. Agree that
   with the maintainer *before* funding, fund only the ceremonial
   amount, and rehearse the exact command lines on Signet with the
   production profile's CLI flags (rehearsal schedule) end-to-end first.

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
      this checklist re-validated against that exact binary/commit,
      including its `mainnet_guard` / `mainnet_guard_e2e` negative
      tests green in CI on that commit.
- [ ] Grind sized and measured per §4.4 on the actual ceremony host
      (`grind-bench` output archived: profile, trials/sec,
      projected seconds); `--max-trials` chosen at ≥20× the profile's
      expected trials and written into the command line (the CLI
      default of 100,000 suits `rehearsal56` only).
- [ ] Recovery/abort plan (§4.5) read and accepted by both parties,
      including the no-recovery-path headline; funded amount limited
      to what the ceremony can afford to strand.
- [ ] Fresh production-profile lock (`bits80` minimum; record which)
      generated **offline**; seed stored by Antony only in a file
      (32 raw bytes or 64 hex characters), never printed, pasted, or
      committed, and passed as `--seed-file <path>` (`--seed-hex` is
      refused on mainnet); lock registry created via
      `lock-info --create-lock-registry --seed-file <path> --network mainnet --profile bitsNN`;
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
      leaving `prev − 546` as fee — not recommended). The resulting
      fee must be at least the guard's size-derived floor (1,250 sat
      for the 16-byte Simple Send payload, up to ~1,304 sat for a
      maximum-size payload) and at most 100,000 sat or the guard
      refuses the spend; whoever
      controls the change output must be reachable for a CPFP fee-bump
      during the broadcast window (§4.5).
- [ ] Node fully synced; `<MTP>` read from the current tip immediately
      before building; both parties online for the mempool window
      (in-flight security is the profile's 80–96 bits only until buried).
- [ ] Full Signet dress rehearsal of the *identical* flags (except
      `--network`/`--profile`) already done and decoded output archived.
- [ ] Build the spend offline with the guarded opt-in on the command
      line (`--seed-file <path> --network mainnet --profile bitsNN
      --max-trials <sized per §4.4> --enable-mainnet
      --mainnet-confirmation I-UNDERSTAND-MAINNET-PQSB-ONE-ATTEMPT`);
      capture the full stdout
      JSON redundantly *immediately* — `tx_hex` is the one attempt
      (§4.5). Before any broadcast, decode `tx_hex` and verify: single
      input (the lock prevout), outputs exactly
      `[OP_RETURN omni…, change, David]` in that order, recipient last,
      amounts and fee as planned (`fee_sats` in the JSON),
      `vsize/weight` as expected, witness 44 items + 2,526 B script.
      `testmempoolaccept` on a synced node (`allowed=true`) is a
      *check*, not a broadcast.
- [ ] **Human go/no-go by Antony.** Only then broadcast, watch for
      1+ confirmations, and have David confirm via `omni_gettransaction`
      (`valid: true`, sending/reference addresses as above). Archive
      txid, `pqsb-hit.json`, and both confirmations; treat the lock/seed
      and the lock address as permanently retired afterwards — any
      funds later sent to that address are stranded (§4.5), never a
      second spend.

### 4.4 Grind sizing (expected trials + measured throughput)

Expected owner trials come from the code, not from folklore:
`ThresholdSchedule::log2_expected_owner_trials()` in `segwit_v0.rs`
derives `1 / ((105)_8 · Π p_l · p_tot)` from the schedule's actual
DER-length bands (`D=59 → p=2^-7`, `D=58 → p=2^-15` per position),
agreeing with `SecurityProfile::log2_expected_owner_trials()` in
`params.rs` and with `contrib/mastercoin/tools/pqsb_gate2_math.py`.
The Gate 2 script was re-run for this draft (2026-12-21, Python
3.12, ends `GATE 2 DERIVATION OK`) and printed the production
exponents below; the rehearsal row is the same formula at 56 bits
(`log2(105)_8 = 53.3197` observed in that run).

| Profile | DER schedule | mu | Expected trials (code) |
| --- | --- | ---: | --- |
| `rehearsal56` (never mainnet) | `[59; 8]` | 1 | `2^4.69 ≈ 26` |
| `bits80` | `5×59 + 3×58` | 1 | `2^28.69 ≈ 4.32×10^8` |
| `bits88` | `4×59 + 4×58` | 1 | `2^36.69 ≈ 1.11×10^11` |
| `bits95` | `3×59 + 5×58` | ≤2 | `2^44.11 ≈ 1.90×10^13` |
| `bits96` | `3×59 + 5×58` | 1 | `2^44.69 ≈ 2.83×10^13` |

Throughput must be measured on the ceremony host — do not carry a
number from another machine:

```sh
cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-pqsb
PQSB=rust/target/release/mastercoin-pqsb        # .exe on Windows
$PQSB grind-bench --profile bits80 --trials 20000
# Sanity first: $PQSB grind-bench --profile rehearsal56 --trials 2000
```

`grind-bench` runs the real per-trial CPU grind loop (`nonce_at` →
stamp → chained BIP 143 digests → `select_for_digests`) over a
fictional regtest template and prints `trials_per_sec`,
`log2_expected_owner_trials`, `expected_owner_trials`, and
`projected_expected_seconds_at_measured_rate` (= expected ÷ measured
rate; a projection, not a measurement). It creates no registry,
burns no lock, releases no witness, and broadcasts nothing, so it is
safe to run any number of times. **Status for this draft: throughput
is UNMEASURED** — the sandbox that prepared it had no Rust toolchain
and could not download one, so no trials/sec figure is claimed here;
the ceremony host must run the bench and archive its JSON (§4.3).
The design doc's GPU figures (§2: ~0.11 s at 80-bit to ~2 h at 96-bit
on an RTX-5090-class GPU) are likewise quoted, not measured here;
note the shipped `spend-class-c` grinder is the CPU loop the bench
measures.

Budget rule: with expected trials `E`, the chance of no hit in `N`
trials is ≈ `e^(−N/E)`, so set `--max-trials ≥ 20·E` (failure odds
≈ 2×10^-9; 10·E ≈ 4.5×10^-5, 5·E ≈ 0.7%). Because a failed grind
burns the lock (§4.5), an undersized budget is a funds-loss risk,
not a retry prompt. The `(locktime, sequence)` nonce space is not
the constraint at these sizes (`nonce_at` stays valid for roughly
`2^31 · (MTP − 500,000,000)` trials, far past `20 · 2^44.69`).

### 4.5 Recovery / abort plan (one lock, one attempt)

**Plainly: no recovery path exists in the current script.** Verified
against `build_published_witness_script` in `segwit_v0.rs`, the
2,526-byte witness script is a single linear path — 105 `HASH160`
commitment pushes, the 8 selections and 3 pins, 47× `OP_2DROP`, the
8 paired-`OP_CHECKSIGVERIFY` distance blocks across 8
`OP_CODESEPARATOR`s, and the final co-signer `OP_CHECKSIG`. There is
no `OP_IF`/`OP_ELSE` branch, no `OP_CHECKLOCKTIMEVERIFY` or
`OP_CHECKSEQUENCEVERIFY` timeout, and no alternate key path: the
co-signer signature is a conjoint final check that is unreachable
unless every distance check passes, so **the co-signer key alone
cannot spend, sweep, or rescue a lock**. The P2SH-P2WSH wrapper in
`script.rs` commits to exactly that one script, and funding pays
`HASH160(redeemScript)`, so no recovery branch can be retrofitted
onto an already-funded UTXO by any software change. A future lock
design could add a timelocked fallback, but that is a different
script, a different address, and a separate reviewed design.

With that fixed, the plan by stage:

1. **Before funding:** abort is free. A lock exists only as a seed, a
   registry entry, and an unfunded `3…` address.
2. **Funded, before `spend-class-c`:** the lock is intact and nothing
   expires. Re-plan, re-price the fee, or wait indefinitely; every
   guard refusal (§4.1) also lands here — refusals burn nothing, as
   the `mainnet_guard_e2e` tests prove by reaching the grind stage
   after ten consecutive refusals on one lock.
3. **Burned, grind/prove failed, no `tx_hex`:** **stop.** The pool is
   retired and there is no on-chain recovery path (headline above);
   the BTC and Omni balances on that UTXO must be treated as
   stranded. Never delete the registry file, never re-run
   `lock-info --create-lock-registry` at a fresh path, and never
   re-grind — resurrecting a burned one-time pool is exactly what the
   single-use registry rules out, and the operator cannot prove from
   outside the process that no witness material was released.
   Record the incident (commit, command line with the seed redacted,
   stderr) and write the amount off. This is why §4.4's margin rule
   and the fund-only-the-ceremonial-amount rule exist: prevention is
   the entire recovery budget at this stage.
4. **Burned, `tx_hex` built, not yet broadcast:** the exact hex —
   and only that hex — is the attempt. Save the full stdout JSON in
   at least two places immediately (the hit record is already
   `fsync`ed to `--hit-out` before witness emission, but it does not
   contain the transaction). Broadcasting that same hex later is the
   same attempt, not a second spend; its `nLockTime < MTP` stays
   final as MTP only grows. Building anything else is forbidden.
5. **Broadcast, unconfirmed:** wait for confirmation inside the
   profile's in-flight window. Whether the transaction signals
   BIP 125 depends on the winning sequence value, but replacement is
   unusable either way: a replacement changes the sighash chain, so
   it would need a fresh witness — exactly the second proof the
   burned lock forbids. The fee-bump lever is CPFP: Antony's change
   output (or David's recipient output) spent again at a high fee to
   pull the parent in. Rebroadcasting the identical hex (same txid)
   after a mempool eviction is also the same attempt.
6. **Confirmed:** done. Retire the seed, the lock address, and the
   registry record. Never reuse the `3…` address and tell both
   parties never to pay it again: later funds sent there have no
   spend path under the one-attempt rule.

If any stage-3+ outcome is unacceptable for the amount involved,
the correct action is *not to fund this lock design with that
amount* — keep the value on the Config A QSB line and use PQSB-SegWit
only for amounts whose loss the ceremony has accepted in advance.

#### 4.5.1 Optional timelocked recovery branch — feasibility (2026-12-21): DOES NOT FIT

Owner request (Antony, 21 Dec 2026): add an *optional* (testing-only)
timelocked recovery branch, e.g. `OP_IF <PQSB path> OP_ELSE <locktime>
OP_CHECKLOCKTIMEVERIFY OP_DROP <recovery pubkey> OP_CHECKSIG
OP_ENDIF`, to the P2SH-P2WSH lock. **Verdict: DOES NOT FIT. The
option was not implemented.** Every encoding exceeds the 201
counted-op cap, which for witness-v0 scripts is a **consensus** rule,
not just relay policy, so no fee, nonstandard-relay, or
miner-submission workaround exists.

How the numbers were obtained: the base figures are the builder
constants (`WITNESS_SCRIPT_LEN = 2,526`, `WITNESS_SCRIPT_OPS = 201`,
`WITNESS_ITEMS = 44` in `params.rs`; `build_published_witness_script`
in `segwit_v0.rs` refuses to emit a script that is not exactly
2,526 B / 201 ops). The candidate deltas were built as explicit bytes
in a throwaway probe that mirrors the crate's `count_ops`
(`script.rs`) exactly, and the limits below were read from this
repo's Bitcoin Core 24.1 sources (`src/script/script.h`,
`src/script/interpreter.cpp`, `src/policy/policy.h`,
`src/policy/policy.cpp`). Weight deltas are computed from the
recorded Gate 1 spend (§1/§2: 4,416 serialized bytes, 4,971 WU,
1,243 vB, with change). Rows marked "est." were not measured on a
node; no Rust was built for this check (no cargo on the host), and no
code changed.

**Opcode counting rule (the decisive point).** Bitcoin Core's
interpreter increments `nOpCount` for every opcode `> OP_16` (0x60)
in `BASE`/`WITNESS_V0` scripts *before* the execution (`fExec`)
check (`interpreter.cpp` lines 449–454, execution later at line
482), and rejects the script with `SCRIPT_ERR_OP_COUNT` past
`MAX_OPS_PER_SCRIPT = 201` (`script.h`). **Opcodes in the unexecuted
branch therefore count in full** — on the normal path the recovery
ops count, and on the recovery path all 201 PQSB ops count. The
crate's `count_ops` implements the same rule. `OP_IF` (0x63),
`OP_ELSE` (0x67), `OP_ENDIF` (0x68), `OP_DROP` (0x75),
`OP_CHECKLOCKTIMEVERIFY` (0xb1), `OP_CHECKSEQUENCEVERIFY` (0xb2) and
`OP_CHECKSIG` (0xac) each count one; the locktime and pubkey *pushes*
(push opcodes 0x01–0x4b) count zero.

| Measure | Today | With recovery branch | Limit | Fits? |
| --- | ---: | ---: | ---: | --- |
| Witness script size | 2,526 B | 2,571 B (A) / 2,536 B (B) / 2,569 B (CSV variant) | 3,600 B standard (`MAX_STANDARD_P2WSH_SCRIPT_SIZE`); 10,000 B consensus (`MAX_SCRIPT_SIZE`) | Yes |
| Counted (non-push) ops | 201 | **207 (A) / 206 (B) / 207 (CSV)** | **201** consensus + policy (`MAX_OPS_PER_SCRIPT`) | **No** |
| Witness items before script | 44 | 45 normal path (adds one branch-selector item, 1 B `0x01` or empty under `MINIMALIF` policy); 2 on recovery path (sig + empty selector) | 100 standard (`MAX_STANDARD_P2WSH_STACK_ITEMS`, `IsWitnessStandard`) | Yes |
| Largest witness item | 72 B | 72 B normal; ≤73 B recovery sig (est.) | 80 B standard (`MAX_STANDARD_P2WSH_STACK_ITEM_SIZE`); 520 B consensus element (`MAX_SCRIPT_ELEMENT_SIZE`) | Yes |
| P2SH redeemScript / scriptSig | 34 B / 35 B | unchanged, 34 B / 35 B (the branch lives inside the SHA256-committed witness script) | redeemScript is one pushed element ≤520 B (consensus element size); scriptSig standardness is not binding at 35 B | Yes |
| Spend weight / vsize (1-in, change + recipient + OP_RETURN) | 4,971 WU / 1,243 vB (recorded) | normal path 5,018 WU / 1,255 vB (computed: +45 script bytes, +2 selector bytes; script length varint stays 3 B); recovery path ≈3,391 WU / 848 vB (est., assumes a 72 B recovery sig and identical outputs) | block weight / standard tx weight — not binding at this size | Yes |
| Sigops (`GetSigOpCount`, static, includes unexecuted branch) | 33 | 34 (A) / 33 (B) | standard tx sigop cost 16,000 (`MAX_BLOCK_SIGOPS_COST/5`); block 80,000; `MAX_P2SH_SIGOPS = 15` applies only to the 34 B redeemScript, which contains 0 sigops (`AreInputsStandard`) | Yes |

Candidates measured: **(A)** the requested form — separate recovery
pubkey, `OP_IF <2,526 B PQ path> OP_ELSE <locktime> CLTV DROP
<33 B pubkey> CHECKSIG OP_ENDIF` = +45 B / +6 counted ops with a
4-byte timestamp locktime (2,570 B / 207 ops with a 3-byte
block-height locktime). **(B)** the cheapest encoding found — share
the PQ path's existing final `<cosigner> OP_CHECKSIG` after
`OP_ENDIF`, so the recovery key *is* the co-signer key: +10 B / +5
ops = 2,536 B / **206 ops**, still over. **(CSV)** candidate A with
`OP_CHECKSEQUENCEVERIFY` instead of CLTV: 2,569 B / 207 ops (a CSV
value of 144 encodes in 2 pushed bytes). No encoding with a real
branch can cost zero counted ops, and the published script already
sits at exactly 201, so *any* `OP_IF … OP_ELSE … OP_ENDIF` recovery
branch — in fact any single added counted opcode — makes the lock
unspendable under consensus.

**CLTV vs CSV, and the grind nonce (moot for fit, recorded for any
future redesign).** If a future script ever has op headroom,
absolute `OP_CHECKLOCKTIMEVERIFY` is the right primitive here:
checklist item B1 (Omni balances belong to addresses, not coins, so a
per-coin relative CSV lock does not govern the token balance the
ceremony cares about), and an absolute deadline is settable at lock
creation instead of being relative to whenever funding confirms.
CLTV execution (`CheckLockTime` in `interpreter.cpp`) additionally
requires the transaction's `nLockTime` to be the same type (height
vs timestamp, threshold 500,000,000) as the script operand, the
operand to be `<= tx.nLockTime`, and the spending input's sequence
to not be `0xffffffff`; normal transaction finality (BIP 113) then
governs the first block that can include it. Neither CLTV nor CSV
conflicts with the PQ grind *on the PQ path*: the grind varies
`nLockTime` in `[500,000,000, MTP)` and `vin[0].nSequence >=
0x8000_0000` (`nonce.rs`, `grinder.rs`), but an unexecuted
`OP_ELSE`-branch CLTV/CSV is never evaluated on that path (only
_counted_, per above), and a recovery transaction is a separate,
non-ground transaction free to choose its own `nLockTime`/sequence.
The one interaction to keep in a future design: grind trial 0 uses
sequence `0xffffffff`, which would defeat a CLTV check if a recovery
spend ever reused grind-stamped fields. Two properties any future
recovery branch would also carry, stated plainly as requested:
**after the timelock expires the coins are protected only by a
classical (not quantum-safe) key**, and a lock created with such a
branch has a *different address*, so it could never rescue an
already-funded lock (§4.5 headline); it was requested for testing
only (regtest/signet/testnet), with mainnet refusing it — all of
which is moot until the op budget below is solved.

**Alternatives, with costs.**

1. *Trim >=6 counted ops from the PQ path* (>=5 for the shared-key
   variant B) and re-derive the construction. Every counted class in
   the published script is load-bearing in the current accounting:
   the 65 selection/pin ops, the 47x `OP_2DROP` pool cleanup (the
   largest single class; it exists because 105 commitments are
   pushed and only 8 + 3 are consumed), and the 88 ops of the 8
   chained `OP_CHECKSIGVERIFY` distance blocks across 8
   `OP_CODESEPARATOR`s. Freeing ops means changing N, h, the pin
   schedule, or the cleanup layout, which changes the at-rest and
   in-flight security figures (§2, Gate 2) — that is a new script, a
   new address, a new Gate 2 derivation and a separately reviewed
   design, not an optional flag on this one.
2. *Native P2WSH without the P2SH wrapper.* Saves the 35 B
   scriptSig (weight only) and **zero** counted ops — the witness
   script, the 201 consensus cap and the 3,600 B / 100-item / 80 B
   standardness caps are identical — while breaking the classical
   `3…`/`2…` sender attribution the whole lock form exists for
   (§4.1 gate 2; a `bc1q…` lock address runs into the mainnet-Omni
   witness-output problem of checklist B2 for funding and
   attribution). Rejected: pays the Omni cost and does not solve the
   blocker.
3. *A different script system (e.g. Tapscript, which has no 201-op
   cap).* The PQSB-SegWit construction is inseparable from witness
   v0: BIP 143 `OP_CODESEPARATOR` suffix digest chains and ECDSA
   `OP_CHECKSIGVERIFY` introspection do not exist in BIP 341/342
   (Schnorr, no CODESEPARATOR chain), and mainnet Omni ignores
   Taproot (`bc1p…`) destinations/attribution. This is a different
   scheme, not a wrapper change.
4. *Separate pre-funded arrangements that need no script change.*
   Split ceremony value across several independent locks (one burned
   lock strands only its own slice), keep the bulk of the value on
   the Config A QSB / classical line until the single PQSB attempt,
   and rehearse the exact grind budget per §4.4. No pre-signed
   recovery transaction can exist for a burned-but-unground lock,
   because the only spend path requires the grind output itself.
5. *Status quo (§4.5 as written):* fund only an amount the ceremony
   can afford to lose. Until alternative 1 is taken on as its own
   reviewed design, this remains the recovery plan.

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

