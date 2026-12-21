# PQSB-SegWit Section 6.4 Schedule + Sigma Openings — Milestone (issue #65)

## 0. READ THIS FIRST — the 80–96-bit in-flight window, and Config A

**PQSB-SegWit protects a spend at 80–96 bits of classical forgery
resistance while unconfirmed in the mempool** (and ~150-bit
classical security at rest). The in-flight window is the deliberate
price of standard P2WSH mempool relay and is stated up front in
every document describing this construction, including this one.

**Config A remains Mastercoin's documented high-assurance treasury
line and is not superseded by this work.** PQSB-SegWit is the
relay-friendly operational-spend line; Config A is the
high-assurance treasury line. Neither line's parameters may be
quoted as the other's. See
[PQSB-SEGWIT-DESIGN.md](PQSB-SEGWIT-DESIGN.md) sections 0 and 4.

This milestone is stacked on PR #718
(`muse/20261220-issue65-pqsb-prototype`). It closes gaps 1 and 2 of
[PQSB-PROTOTYPE-MILESTONE.md](PQSB-PROTOTYPE-MILESTONE.md) section 2:
the witness script is now the published pool schedule at
N=105/h=8, and openings are Sigma values whose distance relation is
forced on-chain by paired CHECKSIGs. It does **not** close Gate 1
(no live `omnicored` regtest attribution proof yet), production
key generation, or GPU grinding — see section 4.

## 1. What this milestone delivers

In `rust/crates/mastercoin-pqsb/` (MIT; workspace-internal reuse of
`mastercoin-wire` hashing and `mastercoin-tx` BIP 143 sighash +
secp256k1):

| Piece | Module(s) | Notes |
| --- | --- | --- |
| Section 6.4 witness script | `script.rs` (`build_schedule64_witness_script`, `build_witness_script`) | Exactly 2,526 bytes / 201 counted ops at every profile: 105 commitment pushes (2,205 B), 8 selections + 3 pins (119 B / 65 ops; pins 8+8+9), 47 `OP_2DROP`, 8 ECDSA blocks (120 B / 88 ops), ordinary pubkey + `OP_CHECKSIG` (35 B / 1 op). Refuses with computed totals if a simulation ever leaves budget. |
| Sigma openings | `sigma.rs` | `Sigma_j = (r, s_j)` strict-DER + SIGHASH_ALL for `R = 2^-1·G`, `Len(r) = 21`; commitments `HASH160(Sigma)`, tags `SHA256(Sigma)`; exact-length `T` ranges per profile (D1 ∈ {56, 55, 54}, D2..8 = 59); A/B key derivation; pool-rule simulation and arrangement counting. |
| Prover (Sigma path) | `prover.rs` | `select_pairs_exact` (exact-length + band + pool-validity), `assemble_sigma` (44-item witness), burn-first `prove_sigma_with_lock`. Search stays integer-only; EC arithmetic runs once at assembly. |
| Script evaluation | `script_eval.rs` | Interpreter extended to the schedule subset (`OP_PICK`/`OP_ROLL`, arithmetic, `OP_SIZE`, `OP_RIPEMD160`, `OP_2DROP`, …) with real CHECKSIG: BIP 143 sighash over the current OP_CODESEPARATOR suffix + strict-DER low-s secp256k1 verification. |
| Verifier mirror | `verifier.rs` (`verify_sigma_spend`, `verify_sigma_with_script`) | Re-runs the on-chain checks in order: layout, pool membership/distinctness, pool rule vs supplied depths, pin tags, 4×8 ECDSA equations + ordinary co-signature, ideal predicate, mu bound. |
| Attack tests | `tests/schedule64_sigma_e2e.rs` | Honest spend evaluates to true; stranger opening, duplicate opening, tampered digest (value and recipient), wrong scalar (t±1 and wrong pool entry), out-of-bound t, and permuted openings (mu) all fail **at script evaluation**, and the mirror agrees. |

### The pool rule as implemented

Entries leave the stack pool in the order positions 1, 2, pin 1,
positions 3, 4, pin 2, positions 5, 6, 7, pin 3, position 8.
Position depths `j1..j8` are witness-supplied 0-based depths at
removal time. Pins remove depths `p1 = j2 − j1 + 51`,
`p2 = |j4 − j3|`, `p3 = j5 + j6 − j7` and check only their tags via
`OP_RIPEMD160` (Delving Bitcoin 3228 pin formulas). Each selection
is 5 counted ops (copy witness number, variable `OP_ROLL`, copy
opening, `OP_HASH160`, `OP_EQUALVERIFY`); position 8 consumes its
own number. Each ECDSA block is the published 11-op form:
`Sigma` under A and `T` under B at the pre-separator digest, an
`OP_SIZE` exact-length check on `T`, then `Sigma` under B and `T`
under A at the post-separator digest — the four equations whose
difference is the distance relation (paper 5.2.3).

The fixed fetch depths are **not transcribed from anywhere**: the
builder runs a symbolic stack simulation over the published layout
and emits each target item's actual depth at that point, then
asserts the whole script lands on the published 2,526/201 budget
(all depths keep 2-byte pushes). A schedule is a function of a
layout; ours is proven by execution, not by byte equality with any
reference implementation.

### Published-source discrepancy, recorded

The two allowed published sources disagree with each other today.
Delving Bitcoin topic 3228 and this repo's design record
(`PQSB-SEGWIT-DESIGN.md`, Gate 2) specify the **105-commitment /
2,526-byte** lock with the pins above. The paper PDF currently
linked from the post specifies a **113-commitment / 2,686-byte**
variant in its section 7 / Appendix D (pins checked *before* the
positions they bind, different pin formulas). This milestone
implements the 105 lock that issue #65, the design record, and the
prototype's `params.rs` constants name, assembled from the
published component budgets, pin formulas, distance-puzzle
relations, and ECDSA block pattern shared by both texts. Nothing
here was derived from Espresso source code (section 3).

## 2. Test evidence (in-crate, CI-visible)

- `script::tests::schedule64_builds_published_parameters_within_budget` —
  all four profiles build at exactly 2,526 bytes / 201 ops with
  8 code separators and the 44-item layout.
- `sigma::tests::*` — fixed `r` reproduces the published short
  value (also computed independently in Python); DER/exact-range
  boundaries; `derive_ab` satisfies all four ECDSA equations under
  an independent verifier; pool-rule simulation cross-checked
  against a hand simulation; arrangement counting.
- `tests/schedule64_sigma_e2e.rs` — full Class C template → grind
  (test lengths D=59) → assemble → **script evaluation true** →
  mirror; canonical attacks fail at script evaluation; burn-first
  Sigma release. One grind is shared across the file's tests.
  Note: in debug builds this file takes about a minute, dominated
  by secp256k1 verification inside evaluation.
- Existing prototype (schedule v0) tests are unchanged and pass,
  with two deliberate, recorded exceptions:
  1. `script::tests::published_parameters_refuse_with_computed_policy_error`
     was retargeted from `build_witness_script` (which now builds
     the real schedule) to the v0 builder it measured; v0 still
     refuses at published parameters with the same computed fact.
  2. `u256::tests::ordering_and_shifts` shipped on the prototype
     branch with byte indices taken from a trimmed representation
     and failed against the correct `shr` (verified against an
     independent bignum); the assertions now use the correct
     indices. No production code changed for that fix.

## 3. Clean-room provenance (Gate 3 hard rule)

Licence: MIT (workspace). **ZERO Espresso source code:** no file
from EspressoSystems/PQSB was opened, read, translated, copied, or
paraphrased for this milestone. Published sources actually used:
Delving Bitcoin topic 3228 (the full 105-lock description: pool,
pin formulas, resource table, ECDSA check table) and the paper
PDF linked from it (downloaded as a PDF only; sections 5.2 and 7,
Appendix D for the distance relation, exact-length semantics,
witness-layout and ECDSA-block patterns). Constants such as `r`
and `Len(r) = 21`, and the arithmetic test vectors, were
recomputed independently (Python bignum / secp256k1) and are
asserted in tests. If a future behaviour turns out knowable only
from Espresso source, the rule stands: stop and report the gap.

## 4. What this milestone explicitly does NOT claim

1. **No regtest attribution proof (Gate 1).** The interpreter
   mirrors consensus CHECKSIG behaviour but is not a differential
   against `omnicored`/Bitcoin Core's script engine, and Omni
   sender attribution for a P2SH-P2WSH prevout is still unproven
   against a live daemon.
2. **Sighash-type generality.** The interpreter/mirror model
   SIGHASH_ALL only (other hash-type bytes push false). The
   chain's relaxed predicate prices exotic types in the paper's
   `Delta_D` term; honest witnesses never use them (the committed
   Sigma byte fixes SIGHASH_ALL). The mirror is conservative: it
   never accepts on a hash type it does not model.
3. **No production key generation.** Deterministic test seeds
   remain test-only; the paper's bucketed-partition sampling
   (5.2.1) with OS entropy, and crash-safe wallet persistence of
   the burn state, are still owed before any mainnet consideration.
   The Sigma release path does enforce, per opened entry,
   canonical low-s encoding and the key-generation band.
4. **No GPU grinder and no profile-length grind in tests.** Tests
   grind only at D=59 test lengths; the 80–96-bit profiles share
   the same script and are builder-tested, but their expected
   owner trial counts (2^28.73–2^44.73, Gate 2) are GPU territory.
5. **No mainnet broadcast, no spends.** Nothing here opens a
   socket or signs with a funded key.

## 5. Run it

```sh
cargo test  --release --manifest-path rust/Cargo.toml -p mastercoin-pqsb
cargo test  --release --manifest-path rust/Cargo.toml -p mastercoin-pqsb --test schedule64_sigma_e2e -- --nocapture
```

Expected: lib tests pass in well under a second (release); the
Sigma e2e file grinds hundreds of trials and evaluates the honest
spend plus every canonical attack in a few seconds (release).
