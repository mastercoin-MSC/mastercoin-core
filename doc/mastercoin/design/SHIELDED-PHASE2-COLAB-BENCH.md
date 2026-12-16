# Shielded Phase 2-d — Colab benchmark job specification (NOT filed, NOT run)

- Type: `colab` via `muse-jobs`. This file is the job specification only.
- Status: SPEC READY — the run itself is BLOCKED (see §1). No Colab
  session was launched and no job was submitted from this document.
- Job branch: `muse/shielded-phase2-d-colab-spec` (from
  `muse/shielded-phase2-c-stark-options`).
- Date: 16 Dec 2026.
- Relation under test: `doc/mastercoin/SHIELDED-V3-STARK.md` on branch
  `muse/20261215-0830-271-v3-stark-spec` (draft PR #349, unmerged),
  §2.3 constraints 1–8 over the shipped
  `rust/crates/mastercoin-wire/src/shielded_v3.rs` /
  `pq_hash.rs` types (PRs #274, #284).
- Parent options doc:
  `doc/mastercoin/design/SHIELDED-PHASE2-STARK-OPTIONS.md` (Phase 2-c);
  its §4 lists what must be measured, this document is the job that
  measures it.

Every number quoted from other documents below keeps its original
ESTIMATE label. This spec contains no measured numbers and invents none:
every value in §5 is filled in by the run, not by this text.

## 1. Gate: the run waits for Antony's library decision

Only an implementation allowed by Antony's decision may be benchmarked.
The decision is Phase 2-c §5 (dependency policy = spec Q5, build shape
options (i)–(iv), recursion requirement). Filing or running this job
before the decision is NOT authorized by this document.

What each outcome unlocks:

| Decision outcome | What may be benchmarked |
|---|---|
| (i) hand-rolled std-only STARK | The new in-tree crate only, once its §9 KATs pass |
| (ii) vendored permissive code | The vendored snapshot only, after licence verification + in-tree KATs pass |
| (iii) outside crates | The decided crates only, after the exception is granted + KATs pass |
| (iv) reuse (e.g. zkCoins) | The decided candidate only, in the decided shape, after licence verification + KATs pass |

If the decided shape needs outside code that is not yet in the tree
(or not yet vendored / depended upon under a granted exception), the run
waits: there is nothing to measure until that code lands and the
`SHIELDED-V3-STARK.md` §9 KAT gates (hash KATs, positive bundle,
negatives, Frozen-Heart regression) pass on it. As of this writing the
prover/verifier crate does not exist in the tree (no
`rust/crates/mastercoin-stark-v3/`), so the job is blocked on
decision + build regardless.

No option permits reading, copying, or benchmarking outside code before
Antony decides. This job read no outside code.

## 2. What is not measured yet (and why this job exists)

`SHIELDED-V3-STARK.md` §8 gives parameters as choices and
sizes/times as ESTIMATES with "no prototype was built in this job":

- Parameters (choices, not measurements): Goldilocks field
  (p = 2^64 − 2^32 + 1), blowup rate ρ = 1/8, 80 FRI queries,
  SHA-256 FRI commitments, trace ~2^17–2^18 rows (ESTIMATE).
- Proof size ~120–250 KB (ESTIMATE).
- Prover time ~10–60 s per max-size bundle, std-only Rust (ESTIMATE).
- Verifier time ~50–200 ms incl. WOTS+ checks (ESTIMATE).

Phase 2-c §4 adds that recursion/composition cost for PCD is entirely
unknown — the spec defines no recursion interface (§2 of the options
doc), so overhead is unmeasurable until the chosen option defines one.

This job replaces the ESTIMATES above with runs, at three shapes, and
derives per-block verifier cost for a Mastercoin node from the measured
verify time. It does not re-decide parameters: the run records the
parameters it actually used alongside every number (§7).

## 3. Shapes and inputs (all synthetic)

Three bundle shapes, all single-asset (spec §2.4; multi-asset is open
question Q1 and is NOT benchmarked):

| Shape | Inputs | Outputs | Note |
|---|---|---|---|
| S1 small | 1 | 2 | 1-in/2-out per Phase 2-c §4 |
| S2 small | 2 | 2 | 2-in/2-out per Phase 2-c §4 |
| S8 max | 8 | 8 | Shipped maxima; saturates the §4.2 trace (~208 SHA-256 compressions) |

Input generation (harness `gen` module, §6):

- Deterministic seeded generator. Seed is a run parameter recorded in
  the output; default seed fixed by the harness, plus one second seed
  as a robustness check (same shapes, seed+1).
- Openings: random `asset_id` (non-zero), random amounts summing to a
  fixed total per shape (conservation holds by construction),
  random `owner_pq_root` / blinding / PRF seeds. Amounts include one
  boundary case per shape: an output of 0 and an input at a large
  (but ≤ `i64::MAX`) value.
- Merkle paths: synthetic 20-sibling paths over a synthetic tree the
  harness builds; anchor = implied root. No L1 data, no mainnet notes.
- WOTS+ signatures: real `HashMerkle` signatures over the bundle
  sighash with freshly generated synthetic keys (`w = 16`, `len = 67`
  per spec §5). Keys are ephemeral and discarded with the run.
- SYNTHETIC DATA ONLY. The notebook must not fetch, mount, or paste
  any mainnet/testnet data, any real wallet material, or any
  credential. A grep-able marker (`SYNTHETIC-BENCH-ONLY`) is embedded
  in every generated bundle's test log line.

## 4. Repetitions and timing method

- Warmup: 1 untimed prove + 1 untimed verify per shape ( excluded ).
- Prove time: 5 timed repetitions per shape per seed. Report median,
  min, max. (Proving is the slow step — the spec's own estimate is
  10–60 s — so reps stay small; the run aborts a shape above a
  pre-declared per-proof timeout, records `timeout` instead of a
  number, and continues with the next shape.)
- Verify time: 30 timed repetitions per shape per seed. Report median,
  min, max. Timed in three nested scopes (§5, M3): full pass, STARK
  verify alone, WOTS+/HashMerkle + `validate_structure` alone.
- Proof size: exact bytes of the serialized proof per shape; assert
  byte-identical across repetitions (deterministic prover) or report
  min/max if the prover is randomized — recorded, not assumed.
- Clock: wall-clock milliseconds per repetition (monotonic clock),
  plus process CPU time where the platform exposes it. No averaging
  across shapes or seeds; every cell keeps its own distribution.

## 5. Measurements (the deliverable list)

| ID | Measurement | Shapes | Unit |
|---|---|---|---|
| M1 | Proof size, serialized bytes | S1, S2, S8 | bytes (exact) |
| M2 | Prove time per bundle proof | S1, S2, S8 | ms wall (median/min/max over 5 reps × 2 seeds) |
| M3a | Verify time, full pass (STARK verify + §5 WOTS+/HashMerkle checks + `validate_structure`) | S1, S2, S8 | ms wall (median/min/max over 30 reps × 2 seeds) |
| M3b | Verify time, STARK verify alone | S1, S2, S8 | ms wall, same reps |
| M3c | Verify time, WOTS+/HashMerkle + `validate_structure` alone | S1, S2, S8 | ms wall, same reps |
| M4 | Recursion / PCD step overhead (CONDITIONAL, see below) | defined by the recursion interface | ms + bytes per step/level |
| M5 | Verifier cost per block for a Mastercoin node (DERIVED from M3a, not separately timed) | S8 assumed worst case | ms/block at stated proofs-per-block |

M1–M3 notes:

- The statement proved is exactly spec §2.3; the verifier MUST run the
  §5 signature checks and `validate_structure` in the same pass (M3a),
  because a conservation proof without authorization binding is the
  forgery the spec's Frozen-Heart rules exist to prevent.
- M3b/M3c exist so a slow full pass can be attributed: FRI proof
  verification vs the 1–8 WOTS+ verifications that scale with inputs.
- Every number is reported with the parameters actually used (field,
  rate, FRI queries, hash, build flags, code ref — see §7/§8).

M4 recursion / PCD step overhead — conditional:

- Measured ONLY if the chosen option supports recursion AND defines
  the recursion interface (the spec defines none; Phase 2-c §2/§4).
  Otherwise the run records `M4: not supported — <reason>` and that
  is a complete result, not a failure.
- If supported, measure per aggregation level L = 1, 2 (one recursion
  step, then recursion over recursion): prover ms per step, proof
  bytes at each level (growth vs M1), and verifier ms at each level
  (growth vs M3a). Two levels are enough to show whether growth is
  flat, additive, or multiplicative; deeper trees are out of scope.

M5 verifier cost per block — derived:

- Formula (computed in the report, not timed): for N proofs per block,
  `block_verify_ms(N) = N × M3a_median(S8)`, single-threaded, plus a
  second row with `M3a_median(S1)` to show the small-shape bound.
  Report N = 1, 10, 100. Worst case uses S8 (max-shape proofs).
- The run also records machine cores (see §7) but MUST NOT claim
  parallel speedup it did not measure; an optional measured extra is
  a 4-way parallel verify of 4× S8 proofs if the implementation is
  thread-safe, reported as its own row or omitted.
- M5 is CPU cost only. On-chain bytes per transfer (the 16–19 vB
  Phase 2 model estimate at batch 100–1,000) are a separate computed
  model and are NOT re-measured here.

## 6. Harness layout

The harness is part of the benchmarked crate's repo tree (so the run
is reproducible from a commit), invoked by a thin notebook:

```text
rust/crates/<decided-stark-crate>/
  benches/shielded_phase2/
    gen.rs       # §3 synthetic bundle builder (seeded, deterministic)
    run.rs       # §4 repetition loop + clocks + timeout guard
    report.rs    # §8 JSON + Markdown table writer
    main.rs      # CLI: --shape S1|S2|S8 --seed N --reps-prove 5 ...
colab/shielded_phase2_bench.ipynb   # thin driver: clone ref, build,
                                    # run shapes, collect §8 artifacts
```

- The notebook holds no proving logic: it pins the code ref (commit
  SHA), builds with recorded flags, runs `main.rs` per shape/seed,
  dumps hardware (§7), and writes the §8 artifacts. If the notebook
  cannot reproduce the numbers from a clean checkout + pinned ref, the
  run is invalid.
- Build profile: `--release` with recorded `RUSTFLAGS`; a second
  configuration (e.g. portable vs native CPU features) is allowed only
  as an explicitly labelled extra column, never silently.
- std-only vs dependencies follows the §1 decision: under outcome (i)
  the harness is std-only like the rest of `rust/`; under (ii)–(iv) it
  may use whatever the decision granted the crate, and the output
  records the dependency set (lockfile hash or vendored snapshot SHA).
- Negative control (1 rep, untimed): the fabricated-nullifier bundle
  from spec §9 MUST fail verification in the benchmarked build before
  any timing starts. If it verifies, the run stops — timing an unsound
  prover is worse than no numbers.

## 7. Hardware: record at run time, claim nothing in advance

This spec states NOTHING about what Colab offers. The run records what
it actually got; every number is meaningless without this block:

- Backend as reported by the runtime (e.g. CPU/GPU/TPU flag the
  platform exposes — recorded, not requested as a guarantee).
- CPU model (`/proc/cpuinfo`), core/thread count, RAM
  (`/proc/meminfo`), accelerator string if present (`nvidia-smi -L`
  or "none"), OS + kernel.
- Toolchain: `rustc --version`, `cargo --version`, build flags,
  code ref (commit SHA + dirty/clean), FRI/field parameters used.
- Colab unit consumption of the run as reported back to the filer
  (for planning the next run, not for billing disputes).

If the backend changes mid-run (reconnect / new VM), the harness
re-dumps hardware and marks which cells ran where. Mixed-hardware
cells are reported separately, never merged.

## 8. Output format: JSON + table

Two artifacts, written by `report.rs`, committed to the results PR by
the filer (never pushed from the notebook — see §9):

1. `phase2_bench_<yyyymmdd>_<shortsha>.json` — schema:

```json
{
  "job": "shielded-phase2-colab-bench",
  "code_ref": "<commit SHA>",
  "params": {"field": "goldilocks", "rate": "1/8", "fri_queries": 80,
             "fri_hash": "sha256", "rustc": "<recorded>", "flags": "<recorded>"},
  "hardware": {"cpu": "<recorded>", "cores": 0, "ram_gb": 0.0,
               "accelerator": "<recorded|none>", "os": "<recorded>"},
  "seed_default": 0, "timeout_per_proof_s": 0,
  "shapes": {
    "<S1|S2|S8>": {
      "inputs": 0, "outputs": 0,
      "proof_bytes": 0,
      "prove_ms": {"reps": 0, "median": 0.0, "min": 0.0, "max": 0.0},
      "verify_full_ms": {"reps": 0, "median": 0.0, "min": 0.0, "max": 0.0},
      "verify_stark_only_ms": {"reps": 0, "median": 0.0, "min": 0.0, "max": 0.0},
      "verify_wots_only_ms": {"reps": 0, "median": 0.0, "min": 0.0, "max": 0.0}
    }
  },
  "recursion": {"supported": false, "reason_or_levels": "<text or per-level rows>"},
  "per_block_ms": {"S8": {"1": 0.0, "10": 0.0, "100": 0.0},
                   "S1": {"1": 0.0, "10": 0.0, "100": 0.0}},
  "negative_control": "pass|FAIL"
}
```

2. A Markdown table with one row per shape (median + min/max) plus the
   M4 and M5 rows, using the same numbers as the JSON (generated from
   it, never hand-copied). Column set: shape, proof bytes, prove ms,
   verify-full ms, verify-STARK ms, verify-WOTS ms, hardware id.

JSON and table MUST agree cell-for-cell; the results PR checks this by
regenerating the table from the JSON.

## 9. Run rules (binding on the filer and the runner)

1. INCLUDED COLAB UNITS ONLY — NEVER BUY UNITS. The job is sized to
   fit (bounded reps, per-proof timeout, three shapes). If units run
   out, the run stops and reports partial results as partial; buying
   compute to finish is forbidden.
2. NO PUSHES from the run. The notebook and the VM push nothing, open
   nothing, and write to no remote. Artifacts leave Colab by download;
   the filer commits them to a results branch/PR from their own
   checkout with DCO sign-off.
3. SYNTHETIC DATA ONLY (§3). No chain data, no real keys, no
   credentials on the VM. The notebook contains no tokens; anyone
   reading it must be able to re-run it without secrets.
4. No scope creep at run time: unlisted shapes, parameters, or
   implementations are not measured "while we have the VM". If the
   run surfaces a needed extra, it goes in the results report as a
   follow-up, not into this run.
5. Estimates stay estimates: the results report compares measured
   M1–M3 against the spec §8 ESTIMATES without editing history — the
   spec's numbers stand as the pre-registration this run tests.

## 10. Filing checklist (before `muse-jobs` accepts this)

- [ ] §1 decision recorded (which of (i)–(iv), recursion required or
      deferred, who verified licences for (ii)–(iv)).
- [ ] Benchmarked code in-tree (or granted exception used), spec §9
      KAT gates green on the exact pinned ref.
- [ ] Harness (§6) present at the pinned ref; notebook reproduces the
      negative control + one S1 cell end-to-end in a dry run.
- [ ] Per-proof timeout and unit budget written into the filed job
      (values chosen at filing time from the implementation's
      profile — this spec sets no numbers for machines it cannot see).
- [ ] Results destination named (results branch/PR number).

Non-goals: multi-asset shapes (Q1), SHA-3 diversification (Q2),
seed↔owner binding (Q3), activation (Q4 — nothing here authorizes any
activation; any new gate stays at `NEVER_ACTIVATED_BLOCK`), prover
soundness audit, and any choice among Phase 2-c options (i)–(iv) —
this spec lays out the measurement; Antony decides.
