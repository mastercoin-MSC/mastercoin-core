# PQSB-SegWit Clean-Room Implementation & Gate 1 Regtest Proof — Milestone (issue #65, sub-jobs 2 & 3)

## 0. READ THIS FIRST — the 80–96-bit in-flight window, and Config A

**PQSB-SegWit protects a spend at 80–96 bits of classical forgery
resistance while that spend is unconfirmed in the mempool**, and at
~150-bit classical security at rest before anything is revealed. The
in-flight window is the deliberate price of standard P2WSH mempool
relay, and it must be stated up front in every document, CLI banner,
and release note that describes this construction — including here,
not buried.

**Config A QSB remains Mastercoin's high-assurance treasury line, and
this implementation does not supersede, demote, or remove it.**
PQSB-SegWit is the relay-friendly *operational-spend* line (standard
`P2SH-P2WSH`, bounded honest in-flight window); Config A is the
*high-assurance treasury* line (bare ~9.8 kB legacy script, miner
handoff, deep HORS margin). Neither line's parameters may be quoted as
the other's. Full comparison table and Gate 2 derivation:
[PQSB-SEGWIT-DESIGN.md](PQSB-SEGWIT-DESIGN.md) sections 0 and 4,
`contrib/mastercoin/tools/pqsb_gate2_math.py`.

**Test/rehearsal parameters are not a production security profile.**
Automated tests exercise two deliberately fast schedules so CI finishes
in seconds:
- `ThresholdSchedule::rehearsal_56()` in `segwit_v0.rs` (`[59; 8]`,
  `mu = 1`, ~56-bit in-flight, ~27 expected owner trials on CPU), which
  runs the **exact same 2,526-byte, 201-counted-op, 105-commitment,
  3-pin, 44-witness-item, 33-ECDSA-check `P2SH-P2WSH` witness script**
  on live `omnicored` regtest and is explicitly forbidden on
  `Network::Mainnet`.
- `PuzzleParams::prototype_test()` (`N=16, h=3, L=2^248`) for the
  earlier `schedule-v0` pure-hash membership tests.

Quoting either test schedule's grind time as production forgery
resistance would be a category error; the production profiles are the
80–96-bit `SecurityProfile` targets (`Bits80`, `Bits88`, `Bits95`,
`Bits96`).

## 1. What this milestone delivers (sub-jobs 2 & 3 of 3)

In `rust/crates/mastercoin-pqsb/` (MIT, `std`-only, zero external
`crates.io` dependencies; workspace-internal reuse of `mastercoin-wire`
and `mastercoin-tx` only) and `contrib/mastercoin/tools/`:

| Piece | Module(s) / Tool | Notes |
| --- | --- | --- |
| 256-bit arithmetic mod `q` | `u256.rs` | `add/sub/neg/double/shr` for the pure-integer grind loop; `half_q` and `mul_mod_q` used once post-grind for ECDSA witness assembly |
| Distance predicate `d = 2(z0 - z1) mod q` | `distance.rs` | planted positive & wrapping negative catch vectors, boundary and tamper cases |
| Keygen + sorted solver table | `keygen.rs`, `segwit_v0.rs` | 105-bucketed BIP 62 Low-S hemisphere keygen (`s_j in [1, (q-1)/2]`, `W_{L_59} +/- s_j` pairwise disjoint across all 210 intervals, keyed Fisher-Yates shuffled, zeroized on `Drop`) + sorted `2N` target binary-search table |
| Published 2,526 B / 201-op witness script | `segwit_v0.rs` | `105` `HASH160(Sigma_j)` pushes (`2,205 B, 0 ops`) + `8` selections & `3` multi-position pins (`119 B, 65 ops`, 26 fixed stack depths in `95..=126`, pigeonhole-sound tag depths) + `47 x OP_2DROP` (`47 B, 47 ops`) + `8` paired-`OP_CHECKSIGVERIFY` distance blocks (`120 B, 88 ops`) + `<33B cosigner> OP_CHECKSIG` (`35 B, 1 op`) = **2,526 B, 201 ops** across all profiles |
| Multi-position pins & `mu` audit | `segwit_v0.rs` | `p_1 = j_2 - j_1 + 51`, `p_2 = \|j_4 - j_3\|`, `p_3 = j_5 + j_6 - j_7`; empirical check reproduces published `P_VAL ≈ 0.4351`, `F_MU1 ≈ 0.5722`, `P_TOT(mu=1) ≈ 0.2490`, `P_TOT(mu<=2) ≈ 0.3719` |
| Burn-first one-time lock (memory + disk) | `lock.rs` | `OneTimeLock` in-memory state machine + `burn_lock_file_once` atomic `O_CREAT \| O_EXCL` (`create_new` + `sync_all`) crash-safe on-disk single-use guard |
| BIP 143 chained digests & BIP 113-safe grinder | `sighash.rs`, `nonce.rs`, `grinder.rs`, `segwit_v0.rs` | 9 chained digests `z_0..z_8` over 8 `OP_CODESEPARATOR` suffixes; strict BIP 113 mempool finality (`500_000_000 <= nLockTime < MTP`) and BIP 68-disabled `vin[0].nSequence >= 0x8000_0000`, leaving the single `OP_RETURN` untouched for Omni Class C |
| Full ECDSA + `MINIMALDATA` verifier mirror | `script_eval.rs`, `segwit_v0.rs` | Executes all 201 opcodes and 33 real `secp256k1` ECDSA checks (`MINIMALDATA`, `LOW_S`, `STRICTENC`, `NULLFAIL`, `WITNESS_PUBKEYTYPE`, `CLEANSTACK`) plus independent algebraic Distance Puzzle and `mu` audit |
| Class C template & CLI | `template.rs`, `src/bin/mastercoin-pqsb.rs` | Classical-only recipient, Exodus & self-lock reuse refused, change placed before recipient, highest-`vout` classical recipient, single `OP_RETURN`, synchronous `persist_hit_record` + `fsync` before cleanup |
| Gate 1 live `omnicored` regtest proof | `contrib/mastercoin/tools/regtest_pqsb_gate1.py` | Live `omnicored -regtest -acceptnonstdtxn=0` proof of standard mempool relay, `P2SH-P2WSH` Omni sender attribution, highest-`vout` recipient attribution, adversarial misrouting fixtures, tamper rejection, and crash-safe burn persistence |

## 2. Gate 1 findings on live `omnicored`

Running `contrib/mastercoin/tools/regtest_pqsb_gate1.py` against a live
`src/omnicored -regtest -acceptnonstdtxn=0` daemon proved every
hypothesis from [PQSB-SEGWIT-DESIGN.md](PQSB-SEGWIT-DESIGN.md) §5 — and
caught a real BIP 113 finality off-by-one bug in the initial nonce
ceiling:

1. **BIP 113 `IsFinalTx` strict inequality (`nLockTime < MTP`) caught
   and fixed:** Bitcoin Core's mempool `CheckFinalTx` evaluates
   `tx.nLockTime < tip.GetMedianTimePast()` (strict `<`) whenever any
   input sequence is below `0xFFFF_FFFF`. Allowing `nLockTime == MTP`
   caused `omnicored` to reject every ground sequence `< 0xFFFF_FFFF`
   with `reject-reason: non-final`. `GrindNonce::validate` and
   `grinder::nonce_at` now enforce strict `nLockTime < MTP` (`<= MTP - 1`)
   with a dedicated regression test.
2. **Sender & recipient attribution proven on live `omnicored`:**
   Funding the 2,526-byte / 201-op `P2SH-P2WSH` PQSB lock (`2...`
   address) with BTC + Omni tokens and broadcasting the ground 44-item
   witness Class C spend passes `testmempoolaccept` under
   `-acceptnonstdtxn=0` (~1,243 vB with change + Class C `OP_RETURN`),
   confirming in `omni_gettransaction` with `valid: true`,
   `sendingaddress == <PQSB P2SH-P2WSH lock>`, and
   `referenceaddress == <classical recipient>`.
3. **Adversarial Class C misrouting proven & excluded:** On live
   `omnicored`, placing a fresh non-sender change output after the
   recipient (`vout[2] = fresh_change`) or placing `ExodusAddress` at
   highest `vout` silently misroutes tokens to `fresh_change`;
   `mastercoin-pqsb` refuses `ExodusAddress`, Bech32 witness
   destinations, cross-network addresses, and lock self-reuse, and
   always places change before the recipient.
4. **Crash-safe burn-first persistence proven across processes:** A
   forced grind failure (`--max-trials 0`) leaves the lock file burned
   on disk (`BURNED ...`), and subsequent retries exit non-zero with
   `LockAlreadyUsed`.

## 3. Clean-room provenance (Gate 3 hard rule)

Licence: MIT (workspace). **ZERO Espresso source code:** upstream
`EspressoSystems/PQSB` carries no licence, and no file from it was ever
opened, browsed, searched, read, translated, copied, or paraphrased for
this implementation. Every equation, stack depth, multi-position pin
formula, bucketed Low-S hemisphere keygen rule, and paired
`OP_CHECKSIGVERIFY` block was derived from first principles from the
published specifications listed in
[PQSB-SEGWIT-DESIGN.md](PQSB-SEGWIT-DESIGN.md) §6:

1. gets, B. Fisch, B. Bünz, *Practical Quantum Safe Bitcoin*, Delving
   Bitcoin topic 3228 (2026-12-05).
2. gets, B. Fisch, B. Bünz, *Practical Quantum-Safe Bitcoin Without
   Soft Forks* (published paper).
3. Decentralized Thoughts, *Post-Quantum Bitcoin Without a Soft Fork:
   Introspection Signatures and the Distance Puzzle* (2026-12-07).
4. BIPs 62, 66, 68, 113, 125, 141, 143, 146.

## 4. Run it

```sh
# 1. Gate 2 reproducible security derivation:
python3 contrib/mastercoin/tools/pqsb_gate2_math.py

# 2. Crate unit + E2E tests & CLI build:
cargo test  --release --manifest-path rust/Cargo.toml -p mastercoin-pqsb
cargo build --release --manifest-path rust/Cargo.toml \
  --bin mastercoin-pqsb --bin mastercoin-tx --bin mastercoin-issuer

# 3. Gate 1 live regtest proof on omnicored (-acceptnonstdtxn=0):
python3 contrib/mastercoin/tools/regtest_pqsb_gate1.py
```
