# PQSB-SegWit Pure-Hash Prototype — Milestone (issue #65, sub-job 2)

## 0. READ THIS FIRST — the 80–96-bit in-flight window, and Config A

**PQSB-SegWit protects a spend at 80–96 bits of classical forgery
resistance while that spend is unconfirmed in the mempool**, and at
~150-bit classical security at rest before anything is revealed. The
in-flight window is the deliberate price of standard P2WSH mempool
relay, and it must be stated up front in every document that describes
this construction — including this milestone, here, not buried.

**Config A QSB remains Mastercoin's high-assurance treasury line, and
this prototype does not supersede, demote, or remove it.** PQSB-SegWit
is the relay-friendly *operational-spend* line (standard P2SH-P2WSH,
bounded honest in-flight window); Config A is the *high-assurance
treasury* line (bare ~9.8 kB legacy script, miner handoff, deep HORS
margin). Neither line's parameters may be quoted as the other's. Full
comparison table and Gate 2 derivation:
[PQSB-SEGWIT-DESIGN.md](PQSB-SEGWIT-DESIGN.md) sections 0 and 4,
`contrib/mastercoin/tools/pqsb_gate2_math.py`.

**Prototype test parameters are not a security profile.** The tests in
this milestone run at `PuzzleParams::prototype_test()` (N=16, h=3,
L=2^248), whose grind needs on the order of 10^2 candidates so the
suite finishes in seconds. Quoting that grind time as forgery
resistance would be a category error; the production numbers are the
80–96-bit profiles above.

## 1. What this milestone delivers (sub-job 2 of 3)

In `rust/crates/mastercoin-pqsb/` (MIT, std-only, zero external crates;
workspace-internal reuse of `mastercoin-wire` hashing and
`mastercoin-tx`'s BIP 143 sighash only):

| Piece | Module(s) | Notes |
| --- | --- | --- |
| 256-bit arithmetic mod q | `u256.rs` | compare/add/sub/neg/double/shift only; no EC math anywhere in the search loop |
| Distance predicate d = 2(z0−z1) mod q, 1 ≤ t ≤ L | `distance.rs` | planted hand-computed vectors for both signs, boundary and tamper cases |
| Keygen + sorted solver table | `keygen.rs` | deterministic (test) and bucketed/disjoint-enforcing generation; sorted 2N signed-target binary-search table, brute-force-agreement tested |
| Prover | `prover.rs` | distinct-index backtracking selection, mu permutation audit (h! DFS), burn-first `prove_with_lock` over the one-time lock |
| Verifier mirror | `verifier.rs` | shape, distinct pool membership, per-position predicate recomputation, mu bound; forgery cases (stranger opening, duplicate opening, tampered digest, wrong scalar, shape attacks) |
| BIP 143 chained digests | `sighash.rs` | z_0..z_h over OP_CODESEPARATOR scriptCode suffixes; nonce fields re-roll the whole chain (tested) |
| Grind nonce on locktime/sequence | `grinder.rs`, `nonce.rs` | injective enumeration inside the safe space (timestamp-form locktime ≤ MTP, BIP 68 disable flag always set); the single Omni OP_RETURN is never touched (tested byte-identical outputs) |
| Witness script + wrapper | `script.rs`, `script_eval.rs` | our own schedule-v0 membership script (156 counted ops, ~1.17 kB at prototype parameters) + exact BIP 141 P2SH-P2WSH wrapper; minimal interpreter executes the emitted subset |
| Class C template/finalize | `template.rs` | recipient classical-only, Exodus refused, change before recipient, recipient = highest-vout spendable, exactly one OP_RETURN re-validated on the final tx |
| End-to-end + demo | `tests/prototype_e2e.rs`, `examples/prototype_demo.rs` | full keygen→script→wrap→template→grind→prove→verify→finalize path; demo prints summary |

**Result-handling rule, implemented as code:** a grind hit is flushed
to its destination *before* any best-effort temp cleanup
(`grinder::persist_hit_record` writes and flushes synchronously; the
demo flushes its stdout result, including a persisted hit record,
before removing its scratch file, and a unit test asserts the
write-then-flush order). Cleanup never eats the outcome.

## 2. What this milestone explicitly does NOT claim

**Addendum (schedule-6.4 milestone, stacked PR):** gaps 1 and 2
below are closed by
[PQSB-SCHEDULE64-SIGMA-MILESTONE.md](PQSB-SCHEDULE64-SIGMA-MILESTONE.md)
— the builder now emits the published 2,526-byte / 201-op pool
schedule at N=105/h=8, openings are Sigma values, and the distance
relation is enforced on-chain by paired CHECKSIGs with the
verifier mirror and script interpreter updated to match. Gaps
3–5 stand. The original text below is kept as the record of the
prototype milestone.

These are the honest gaps between this prototype and a spendable
published-profile PQSB-SegWit lock. They are stated here so no reader
— and no release note — over-claims:

1. **Schedule v0 is not the published witness script.** The published
   construction fits N=105/h=8 into a 2,526 B script at exactly 201
   counted ops via a pool-of-commitments stack schedule with
   witness-supplied depths and c=3 multi-position pins. Our original
   schedule v0 checks pool membership by OR-accumulation at 3 counted
   ops per commitment per position; at published parameters the builder
   *computes* 2,552 counted ops (and 20,201 bytes) and refuses with
   `ScriptPolicy`. The pin-index arithmetic and full stack schedule
   must still be transcribed from the paper's section 6.4 text (a
   published source) — recognised in the design doc since sub-job 1.
2. **Openings are scalars, not ECDSA Sigma values.** In the full
   construction each entry opens to Σ_j = (r, s_j) for the fixed point
   R = 2^-1·G and paired CHECKSIGs force the distance relation
   on-chain. In this pure-hash prototype the opening is the 32-byte
   scalar and HASH160(scalar) is the commitment; on-chain, schedule v0
   therefore enforces *pool membership*, while the distance relation,
   distinctness, t bounds, and mu bound are enforced by the off-chain
   verifier mirror. A schedule-v0 lock must not hold value.
3. **No regtest attribution proof (Gate 1).** Whether `omnicored`
   attributes a P2SH-P2WSH prevout spend as expected for Omni sender
   accounting is sub-job 3's burden against a live daemon; the
   interpreter in `script_eval.rs` is a mirror of the emitted subset,
   not a differential against stock Script execution.
4. **No production entropy, persistence, or wallet integration.**
   `SecretPool::from_seed` is deterministic-by-design for reproducible
   tests; production keygen must use OS entropy with the bucketed
   generator, and the one-time lock's burn state must be persisted
   crash-safely by the wallet layer before any mainnet consideration.
5. **No mainnet broadcast, no spends.** Nothing in this crate opens a
   socket or signs with a funded key; all fixtures are regtest-shaped
   values in memory.

## 3. Clean-room provenance (Gate 3 hard rule)

Licence: MIT (workspace). **ZERO Espresso source code:** upstream
EspressoSystems/PQSB carries no licence, and no file from it was
opened, read, translated, copied, or paraphrased for this milestone —
especially not around the solver's secret-scalar table. The solver
here derives from two published-specification inputs only: (a) the
Distance Puzzle predicate definition (design doc section 1.1), from
which correctness is fully determined, and (b) the specification's own
published statement that the signer holds its scalars sorted and
binary-searches them, implemented as an original sorted-neighbourhood
search in `keygen::SolverTable` and cross-checked against brute-force
linear scan in tests. The schedule-v0 stack design (OVER/EQUAL/BOOLOR
membership accumulation) is original to this prototype and documented
as such in `script.rs`; it was stack-simulated independently before
implementation. BIP 143 sighash construction reuses this repository's
own `mastercoin-tx` implementation. Published sources: Delving
Bitcoin topic 3228 (gets/Fisch/Buenz, 2026-12-05); the PQSB paper
linked from it; Decentralized Thoughts explainer (2026-12-07);
BIPs 141/143/68/125. If a future behaviour turns out knowable only
from Espresso source, the rule stands: stop and report the gap.

## 4. Run it

```sh
cargo test  --release --manifest-path rust/Cargo.toml -p mastercoin-pqsb
cargo run   --release --manifest-path rust/Cargo.toml -p mastercoin-pqsb --example prototype_demo
```

Expected: all unit + integration tests pass in seconds; the demo
grinds at prototype difficulty (hundreds of candidates), verifies,
flushes its printed result, then cleans its scratch file.

## 5. Next (sub-job 3 / Gate 1)

Transcribe the published section 6.4 stack schedule from the paper
text; Sigma-value openings and CHECKSIG distance blocks; live
regtest proof that `omnicored` relays, accepts, and attributes the
spend; differential the Rust verifier mirror against stock Script
execution. Config A treasury documentation is unchanged throughout.

*(First two items done by the stacked schedule-6.4 milestone above;
the regtest/Gate 1 items remain next.)*
