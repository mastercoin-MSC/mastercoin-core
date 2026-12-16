# Shielded Phase 2-c — STARK proof system options vs the no-outside-libraries rule

**Status: OPTIONS - no decision made.** This document lays out options only.
It makes no recommendation and picks no winner. All choices are Antony's.

- Job branch: `muse/shielded-phase2-c-stark-options` (from `origin/main`).
- Date: 16 Dec 2026. Scope: Phase 2 quantum-safe shielded pool for
  Mastercoin-native assets — Shielded-CSV-style proof-carrying data (PCD)
  on a hash-only proof system (STARK + SLH-DSA / WOTS+-Merkle).
- Every estimate in this document is labelled as an estimate. No numbers
  here are measured; measured numbers do not exist yet (see §4).

## 1. The rule, as the repo states it

The `rust/` workspace is `std`-only with zero `crates.io` dependencies.
Three sources state it; quotes follow with file and line.

`AGENTS.md:38-43`:

> New components — indexers, relays, swap/escrow/issuer tooling, desktop &
> services — are written in Rust under `rust/` (or
> `contrib/mastercoin/poc-rs/`) with **zero external `crates.io`
> dependencies** so offline and sandboxed builds work everywhere.

`rust/README.md:3-6`:

> Zero-dependency Rust crates for Mastercoin's non-consensus layers
> (Phase 2+ ...). All crates compile offline with zero external
> dependencies for air-gapped signing, Guix reproducibility, and minimal
> supply-chain surface.

`rust/Cargo.toml:1-16` carries the structural side: a 12-member workspace
with no workspace-level `[dependencies]` at all. Each member manifest was
checked in this job: every `[dependencies]` and `[dev-dependencies]`
entry is a workspace-internal `path = "../..."` reference, and
`rust/crates/mastercoin-wire/Cargo.toml:9` has an empty `[dependencies]`
section. No member names a `crates.io` version requirement; e.g.
`rust/crates/mastercoin-tx/Cargo.toml:13-14` depends only on
`mastercoin-wire` by path.

Supporting statements: `CONTRIBUTING.md:39` ("12 crates with **zero
external `crates.io` dependencies**"), `CONTRIBUTING.md:148-150`
("strictly `std`-only so offline, sandboxed, and reproducible builds work
without third-party crate supply-chain risk"), and
`doc/mastercoin/REVIVAL-ROADMAP.md:320-326` (Rust-first architecture
policy, adopted 11 Dec 2026).

Meaning for Phase 2-c: a STARK prover/verifier placed in `rust/` either
stays `std`-only or needs an explicit policy decision from Antony. There
is no third reading of the rule as written.

## 2. What SHIELDED-V3-STARK.md says about implementation cost and Q5

Source: `doc/mastercoin/SHIELDED-V3-STARK.md` on branch
`muse/20261215-0830-271-v3-stark-spec` (draft PR #349, unmerged). Line 3:

> Status: DESIGN SPEC ONLY — no code, no activation. Filed under issue #271.

The spec defines the STARK conservation relation (the statement that
`ShieldedV3Bundle::verify_with_openings` returns `true`, proved in zero
knowledge) over the shipped `shielded_v3.rs` / `pq_hash.rs` types. On
implementation cost it says, in §8 (`SHIELDED-V3-STARK.md:312-319`):

> **Std-only Rust cost, stated honestly:** the wire crate is std-only with
> zero external crates, and SHA-256 there is hand-rolled. A production STARK
> prover in pure std-only Rust with no FFT-optimized field arithmetic is a
> large undertaking (field arithmetic, NTT, FRI, transcript, plus the SHA-256
> AIR gadget) — realistically the prover/verifier should live in a NEW crate
> that MAY take dependencies (see §9), keeping `mastercoin-wire` itself
> std-only. Claiming this fits in the existing std-only crate unchanged
> would be dishonest; this spec does not claim it.

Its build plan (§9, step 4, `SHIELDED-V3-STARK.md:360-363`) estimates the
prover/verifier crate at ~6,000–10,000 lines of Rust plus ~2,000 lines of
tests (ESTIMATE, the spec's own label), as a multi-slice build job with
KAT acceptance gates per slice. Its §8 parameter table gives proof size
~120–250 KB, prover time ~10–60 s per max-size bundle, verifier time
~50–200 ms — all explicitly labelled ESTIMATES with "no prototype was
built in this job."

Its open question Q5 (`SHIELDED-V3-STARK.md:379-381`) is the dependency
policy this options document exists to serve:

> **Q5. Dependency policy.** §8/§9 assume the new crate may take external
> dependencies (field/FRI libraries) instead of hand-rolling everything
> std-only. Confirm, or the build plan's size estimate roughly doubles.

Two further facts about the spec matter for the options below. First,
recursion / proof composition for PCD is not specified anywhere in it:
the relation covers one bundle, and recursive verification would be
additional design. Second, the spec assumes SHA-256 everywhere (§3) with
SHA-3 diversification deferred to its open question Q2.

Related but out of scope: draft PR #340 (v3 settlement layer,
wire/reference only), the Phase 0 design doc
`doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md` (open PR #336,
unmerged), and `doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md` §4.2,
which pins shielded v3 to hash-only soundness.

## 3. Options (no decision)

Summary table. Detail follows per option. "ESTIMATE" marks every
effort guess; none is measured.

| Option | Rule compatible? | Effort (ESTIMATE) | Recursion for PCD |
|---|---|---|---|
| (i) Hand-rolled std-only STARK/FRI, new crate | Yes, as written | Largest upfront build | Extra design + build, unspecified |
| (ii) Vendored permissive code copied in-tree | Letter yes, spirit needs a ruling | Smaller upfront, ongoing re-audit | Depends on candidate, must check |
| (iii) Outside crates as dependencies | No — needs an exception (Q5) | Smallest upfront, ongoing maintenance | Depends on candidate, must check |
| (iv) Reuse an open implementation (e.g. zkCoins) | Depends on reuse shape, undecided | Unknown until evaluated | Depends on candidate, must check |

### (i) Hand-rolled std-only STARK/FRI in a new crate

- **Rule compatibility:** Fully compatible with the rule as written
  (§1). No policy change needed. Matches the spec's fallback if Q5 is
  answered "stay std-only."
- **Estimated effort:** ESTIMATE — the largest upfront build of the four
  options. The spec's own Q5 note says forcing std-only roughly doubles
  its ~6,000–10,000-line estimate (spec's statement, not this doc's).
  Multi-slice build with KAT gates per the spec's §9. No timeline is
  estimated here.
- **Audit surface:** Large new hand-rolled cryptography owned by this
  repo: field arithmetic, NTT, FRI, Fiat-Shamir transcript, SHA-256 AIR
  gadget. Everything is reviewable in-tree and there is no third-party
  code; the cost is that every line of soundness-critical code is ours
  to audit and maintain indefinitely. The spec's SHA-256-everywhere
  choice (§3) keeps one gadget and one assumption.
- **Recursion support for PCD:** Not specified in the spec. PCD needs
  composable/recursive proofs, so recursion would be further design and
  build work on top of the single-bundle relation (ESTIMATE: significant
  extra scope, unquantified). Its overhead is unknown until designed.
- **Licence questions:** None new. New code follows the repo's existing
  MIT + DCO-sign-off contribution path.
- **Risks:** Soundness bugs in a from-scratch proof system are the
  highest-consequence bug class (forged conservation proofs could mean
  undetectable in-pool inflation); long build before any measurements
  exist; pure-`std` prover performance is unverified until prototyped
  (the spec's 10–60 s is its own estimate); the maintenance burden stays
  in-repo permanently.

### (ii) Vendored permissively licensed code copied into the tree

- **Rule compatibility:** Compatible with the letter of the rule (no
  `crates.io` dependency; the tree still builds offline), but vendoring
  third-party cryptography into `rust/` changes what the rule protects
  in spirit. Whether vendoring counts as acceptable needs Antony's
  ruling, plus a vendoring policy (attribution, refresh cadence,
  diff-review on refresh) if allowed.
- **Estimated effort:** ESTIMATE — smaller upfront than (i) because no
  from-scratch prover is written, but integration and adaptation to the
  §2 relation plus ongoing re-vendoring and re-audit on every refresh.
  No size or timeline is estimated here.
- **Audit surface:** The vendored snapshot must be audited as if it were
  ours, because it becomes ours: upstream fixes have to be ported by
  hand, and a "vendored but locally modified" fork loses the value of
  upstream review. The boundary between vendored machinery and our
  relation/transcript (§6 transcript rules) still needs full review.
- **Recursion support for PCD:** Depends entirely on the vendored
  codebase. Must be checked per candidate against PCD needs; nothing is
  assumed here.
- **Licence questions:** Each candidate's licence must be verified as
  permissive and compatible with this MIT repo before anything is
  copied: licence text, attribution/notice requirements, patent terms.
  No code is copied and no candidate is evaluated until Antony decides;
  this job read no outside code.
- **Risks:** Licence mis-verification; a stale snapshot missing upstream
  soundness fixes; adaptation bugs at the vendored/ours boundary;
  silent divergence from upstream over time.

### (iii) Outside crates as dependencies

- **Rule compatibility:** Not compatible with the rule as written. This
  is exactly the exception the spec's Q5 asks Antony to confirm: it
  would be the first `crates.io` dependency in `rust/`, where all 12
  member manifests are path-only today (§1).
- **Estimated effort:** ESTIMATE — the smallest upfront build (field,
  FRI, and prover machinery reused) with ongoing dependency maintenance
  and update auditing. No size or timeline is estimated here.
- **Audit surface:** The supply-chain surface the rule exists to avoid
  (`CONTRIBUTING.md:148-150`). Offline, air-gapped, sandboxed, and Guix
  reproducible builds would need re-examination (lockfiles, vendored
  registries, or whatever mechanism is chosen — itself a decision); each
  upstream update re-opens the audit.
- **Recursion support for PCD:** Depends entirely on the chosen crates.
  Must be checked per candidate; nothing is assumed here.
- **Licence questions:** Each candidate crate's licence AND its
  transitive dependencies' licences must be checked for MIT
  compatibility. Copyleft anywhere in the transitive closure would be a
  blocker question for Antony. No candidate is evaluated in this job.
- **Risks:** Supply-chain compromise; yanked or breaking upstream
  releases; offline/sandboxed build breakage; governance precedent —
  once one exception exists, later exceptions are easier to grant, which
  is a risk to name, not a decision to make here.

### (iv) Reuse of an existing open implementation such as zkCoins, licence permitting

- **Rule compatibility:** Undecided, because it depends on the reuse
  shape: reuse-as-dependency lands under (iii); reuse-as-vendored-copy
  lands under (ii); protocol/interface reuse with our own code lands
  closer to (i). Both the reuse and its shape are Antony's undecided
  call. This job evaluated no implementation and read no outside code.
- **Estimated effort:** ESTIMATE — unknown until a candidate is
  evaluated. It could be the fastest path if a mature implementation
  fits the §2 relation, or a large adaptation if the relation must
  change to fit the implementation. No size or timeline is estimated
  here.
- **Audit surface:** Depends on the candidate's maturity and audit
  history, which must be checked rather than assumed. The boundary
  between reused machinery and our statement, relation, and transcript
  still needs review either way.
- **Recursion support for PCD:** Depends on the candidate and must be
  checked; PCD needs composable proofs and the spec defines no recursion
  interface yet, so "supports recursion" alone does not settle fit.
- **Licence questions:** The candidate's licence must be verified as
  permitting reuse in this MIT repo (permissive vs copyleft terms,
  attribution, patent grants) before any reuse. This job performed no
  licence verification.
- **Risks:** Fit risk — the §2 relation is SHA-256 /
  SHIELDED-V3-specific, and a generic implementation may not match
  without adaptation; the quantum-soundness assumptions must be
  re-verified against the Tier-3 hash-only posture
  (`HASH-ONLY-CRYPTO-RESILIENCE.md` §4.2); the vendoring/dependency
  risks of (ii)/(iii) apply according to the chosen shape.

## 4. What must be measured before choosing

For the Colab benchmark spec job. No choice among (i)–(iv) can be
grounded until these exist as runs rather than estimates:

1. **Proof size** — bytes per bundle proof at the max shape (8 inputs,
   8 outputs per the spec §2.1 bounds) and at small shapes (1-in/2-out
   and 2-in/2-out). Phase 2
   puts only small nullifiers on-chain, but PCD gossip, storage, and
   aggregation still pay proof size.
2. **Prove time** — seconds per bundle proof at max shape and small
   shapes, on stated hardware, for a std-only build and (if evaluated)
   an optimized build separately.
3. **Verify time** — milliseconds per bundle verification including the
   WOTS+ / HashMerkle signature checks that the spec keeps outside the
   proof (spec §5, §8), on stated hardware.
4. **Recursion overhead** — cost of one recursion/composition step for
   PCD: prover time per step, proof-size growth per aggregation level,
   and verifier-cost growth. This needs a defined recursion interface
   first, since the spec does not specify one (§2).

Measurement conditions, so numbers are comparable: the same relation
(spec §2.3), stated parameters (spec §8: Goldilocks field, rate 1/8, 80
FRI queries, or a stated alternative), stated hardware and build flags,
and soundness parameters reported alongside every number. No invented
numbers: every value comes from a run.

## 5. Decision for Antony

OPTIONS - no decision made. The choices, listed without a pick:

1. **Dependency policy (spec Q5):** keep `std`-only absolute for the
   STARK crate; allow vendoring only; allow outside crates; or decide
   per candidate.
2. **Build shape:** option (i), (ii), (iii), or (iv) — or a hybrid or
   sequencing of them, or deferral pending the §4 measurements.
3. **Benchmarks first:** whether to commission the Colab benchmark spec
   job (§4) before deciding, or decide the shape first and measure it.
4. **Recursion as a requirement:** whether recursion support for PCD is
   a must-have for the choice (it constrains all four options) or a
   later upgrade.
5. **Licence verification:** who verifies candidate licences and how,
   before any reuse or copying under (ii)–(iv).

**Status restated: OPTIONS - no decision made.**
