# Shielded Phase 2 prerequisite gates — inventory

**INVENTORY - status as found** (16 Dec 2026, branch
`muse/shielded-phase2-g2-gates`, base `origin/main` @ `0a026d8db8`).

Phase 2 is the quantum-safe, cheap shielded pool for Mastercoin-native
assets: Shielded-CSV-style proof-carrying data on a hash-only proof system
(STARK + SLH-DSA / WOTS+-Merkle), so only small nullifiers go on-chain
(about 16-19 vB per transfer at batch 100-1,000, a computed model
estimate). It merges with #271 PR-3.

Status values are exactly: **done** (on `main`), **in progress** (draft
exists, unmerged), **open** (no implementation or undecided). Estimates are
labelled as estimates. This inventory was compiled offline from local git
refs; PR numbers below come from the job brief and were not re-verified
against GitHub (sandbox has no network).

## Gate table

| # | Prerequisite gate | Status | Evidence | Cleared by | Blocks |
|---|---|---|---|---|---|
| 1 | #271 PR-1: hash-only primitives on `main` | done | PR #274 (`4dfda81203`, `pq_hash.rs`), PR #284 (`fdcf80ee82`, `shielded_v3.rs`); QA scope commit `bf51cd2a59` | — (landed) | Nothing further; foundation for gates 3-5 |
| 2 | #271 PR-2: optional 256-bit PSK in note envelopes | open (unblocked) | Spec: `HASH-ONLY-CRYPTO-RESILIENCE.md:143`; combiner on main (`pq_hash.rs`, `derive_psk_hybrid_key`); zero `psk` hits in `mastercoin-shielded/src` + `poc-rs` mirror; preconditions #263/#265/#268 all merged | Muse Code (implement `--psk-file`), Muse QA | Tier-3 envelope confidentiality only — NOT Phase 2 soundness |
| 3 | #271 PR-3a: STARK conservation-relation spec (PR #349) | in progress | Branch `origin/muse/20261215-0830-271-v3-stark-spec` @ `7b11ca7805` (15 Dec 2026): `doc/mastercoin/SHIELDED-V3-STARK.md` (337 lines, spec-only, Q1-Q5 open); 43 commits behind `main` | Muse Code (rebase + review), Antony (Q1-Q5), Muse QA | Relation finality; gate 5 slices |
| 4 | #271 PR-3b: v3 settlement layer (PR #340) | in progress | Branch `origin/muse/20261215-0829-271-v3-settlement` @ `c7b579a10d` (16 Dec 2026): `shielded_v3_settlement.rs` (407 lines, wire/reference only) + `lib.rs`; 43 commits behind `main` | Muse Code (rebase + review), Muse QA | Cross-bundle double-spend / leaf-reuse reference |
| 5 | PR-3 implementation slices (`SHIELDED-V3-STARK.md` §9) | open | Spec §9: new crate `mastercoin-stark-v3/` (`field.rs`, `sha256_air.rs`, `relation.rs`, `transcript.rs`, `fri.rs`, `prove.rs`/`verify.rs`); ~6,000-10,000 lines + ~2,000 test lines (ESTIMATE, spec's own); multi-slice | Muse Code (build), Muse QA (KATs) | A working hash-only prover/verifier |
| 6 | Hash-only spend authorization: SLH-DSA vs HashMerkle | open (partial: HashMerkle done) | §4.2 allows either; `HashMerkle` implemented (`pq_hash.rs`); SLH-DSA is identifier-only (`McqrScheme::SlhDsaSha2_128s = 0x02`, `pq_hash.rs:814-815`, CLI labels, no sign/verify code in `rust/`); WOTS+ leaf-reuse finding per #284 QA verdict (`bf51cd2a59`): intra-bundle enforced (`shielded_v3.rs`, `validate_structure` + test), cross-bundle is settlement/wallet duty (`shielded_v3.rs:733-735`) | Antony (scheme choice), Muse Code (implement/track) | Input-authorization finality; STARK §5 binding |
| 7 | Phase 0 design PR #336 (Antony's merge) | in progress | Branch `origin/docs/shielded-consensus-pool-phase0` @ `592a2f36ed` (on current tip): `design/SHIELDED-CONSENSUS-POOL.md` + spec placement (blockquote under `MASTERCOIN-SPEC.md` §1.2, status bullet in §5.1; no §3.1/§3.2 registry rows) | Antony (merge) | Design anchor for Phase 1/2 spec work |
| 8 | Phase 1-a spec: push + feature-id collision | in progress | Local-only branch `spec/shielded-consensus-p1` @ `320fd1ec5` (not on GitHub, per brief); proposed `FEATURE_SHIELDED_CONSENSUS = 25` collides with `FEATURE_VOTING = 25` (`DAC-VOTING-DESIGN.md:19,37,141,180`, `MASTERCOIN-SPEC.md:81` SPECIFIED) | Lenovo branch owner (push + re-id to a free id), Antony (confirm id) | Gate id + type numbers for §3.1/§3.2 rows |
| 9 | Phase 1-b C++ consensus state | in progress | Local-only branch `feat/shielded-consensus-p1-state` @ `2fe781527` (not on GitHub, per brief); NOT BUILT, NOT TESTED (this job ran no builds) | Lenovo branch owner (push + tests), Muse QA | Consensus-state patterns Phase 2 reuses (turnstile, gates) |
| 10 | On-chain carrier + data availability (sibling job G1) | open | Carrier undecided (`SHIELDED-CONSENSUS-POOL.md` §5: Class B chunks vs witness-behind-P2SH vs other); Class C capped at 83 B (`MASTERCOIN-SPEC.md` §3.3, `FEES.md`); federation DA (`GET /transcript`, `PRIVACY-FOUNDATION.md:99,371`) does not apply to a consensus pool | Sibling job G1 (sizing/relay), Antony (carrier decision) | Wire format, vB economics, §3.3 spec rows, proof-DA story |
| 11 | Outside libraries / zkCoins decision + STARK Q5 | open | No `zkcoins` hits in `doc/`+`rust/`+`contrib/` on `main`; `std`-only rule (`AGENTS.md` rule 4, `MASTERCOIN-SPEC.md` §5.7); STARK §8/§9 assume the new crate MAY take deps, else build size roughly doubles (spec's words); Q5 undecided | Antony (decision) | §9 build-plan shape, crate placement |
| 12 | STARK open questions Q1-Q4 | open | `SHIELDED-V3-STARK.md` §10: Q1 multi-asset (shipped bundle is single-asset, §2.4), Q2 hash diversification, Q3 seed↔owner binding, Q4 activation path | Antony | Relation details; §9 slice contents |
| 13 | Outside audit | open | No auditor named in docs; Phase 0 §7 requires outside audit before mainnet (precedent: QSB blocked on #118 audit, resilience doc §2) | Antony (engage), outside auditor | Mainnet (not dev) |
| 14 | Activation height | open | All gates at `NEVER_ACTIVATED_BLOCK` (`AGENTS.md` rule 1, `MASTERCOIN-SPEC.md` §1.1 law 1, `FEATURE-GATES.md`); any new gate stays NEVER until the maintainer sets a height | Antony | Mainnet activation only (not dev) |
| 15 | `MASTERCOIN-SPEC.md` changes for Phase 2 (list only — this job edits nothing in the spec) | open | See "Spec changes needed" below | Muse Code (draft), Antony (approve) | Spec coherence for activation |

## Notes per gate

- **Gate 1 (done).** `rust/crates/mastercoin-wire/src/pq_hash.rs`
  (WOTS+-SHA256, `HashMerkle`, `hash_commit_256`,
  `derive_psk_hybrid_key`) landed via PR #274; `shielded_v3.rs`
  (HMAC-SHA256 nullifiers, note Merkle tree, `ShieldedV3Bundle`) via
  PR #284. Follow-up `bf51cd2a59` records the QA verdict scoping the
  public verifier: fabricated nullifiers pass
  `verify_public_authorization` (`shielded_v3.rs:737`), and
  cross-bundle WOTS+ leaf reuse is a settlement-layer duty, not a
  bundle-local guarantee.
- **Gate 2 (open; does NOT gate Phase 2 soundness).** §4.1 wires an
  optional 256-bit out-of-band PSK into `pq_kem.rs` (+ `poc-rs`
  mirror) via `--psk-file`, after #263/#265/#268 — all three are
  merged (`89f84e8402`, `befa4cea63`, `c80baf986a`), so PR-2 is
  unblocked but unstarted: no `psk` wiring exists in
  `rust/crates/mastercoin-shielded/src` or
  `contrib/mastercoin/poc-rs/src`, and none of the #271 branches
  touches `pq_kem.rs`. Per the §2 survival table, the PSK protects
  note-envelope confidentiality under Tier 3 (HNDL); pool soundness
  comes from hash commitments + the STARK relation (§4.2), so Phase 2
  soundness does not depend on PR-2.
- **Gates 3-4 (in progress, unmerged drafts).** Both branches contain
  PR-1 code (#284 is an ancestor of each) but sit 43 commits behind
  `origin/main`, and `mastercoin-wire` advanced 2 commits since their
  base — each needs a rebase + re-verify before merge (no conflicting
  `main`-side edits to their touched doc/lib files were found, so the
  rebase is expected to be mechanical, but it is still required).
  Neither draft activates anything.
- **Gate 5 (open).** §9 files the build as slices per module with
  KATs as the acceptance gate per slice, including making the
  private `DOMAIN_*_V3` constants public-or-KAT-duplicated (silent
  duplication forbidden), and the fabricated-nullifier / transcript-
  transplant / Frozen-Heart negatives. Slices depend on gates 11-12
  (dependency policy, Q1/Q3).
- **Gate 6 (open).** Implemented today: stateful `HashMerkle`
  (≤1,024 leaves, monotonic `next_leaf`, one-time-use latch).
  Not implemented: stateless SLH-DSA-SHA2-128s (scheme byte only).
  The choice interacts with Q3 (seed↔owner binding) and wallet leaf
  management; the #284 QA verdict (gate 1 note) is the standing
  red-team-style finding on leaf reuse.
- **Gate 7 (in progress).** PR #336 is open, not merged. Its spec
  placement is two prose additions (layer note + §5.1 status bullet);
  it deliberately assigns no gate id and no type numbers — those are
  gates 8/15.
- **Gate 8 (in progress, at risk).** The `25` collision is real at
  spec level: `FEATURE_VOTING = 25` is SPECIFIED in two docs
  (`DAC-VOTING-DESIGN.md`, `MASTERCOIN-SPEC.md:81`), while
  `rules.h` on `main` tops out at 21/22, so the fix is a doc-level
  re-id (next free id after 22/23/24/25), not a code migration.
  The branch itself is local-only and unverifiable from here.
- **Gate 10 (open).** Phase 2's "only small nullifiers on-chain"
  claim depends on this sibling job: which carrier holds nullifiers,
  where proofs live and how verifiers fetch them (proof DA), and
  measured relay behaviour. Until G1 lands, gate 15's §3.3 rows and
  the 16-19 vB estimate stay ungrounded.
- **Gate 11 (open).** Options only, no decision (per hard rules):
  (a) new `mastercoin-stark-v3` crate takes outside field/FRI
  libraries; (b) hand-rolled `std`-only prover (spec: roughly
  doubles build size, an estimate); (c) reuse zkCoins or another
  outside codebase — zero doc footprint on `main`, purely Antony's
  call. All three keep `mastercoin-wire` itself `std`-only.

## Extra gates found (not in the brief)

| # | Gate | Status | Evidence | Cleared by | Blocks |
|---|---|---|---|---|---|
| X1 | Rebase + re-verify of both PR-3 drafts onto current `main` | open | 43 commits behind; wire crate advanced (see gates 3-4 note) | Muse Code | Merging gates 3-4 |
| X2 | L1 reserve turnstile (#271 turnstile slice) | in progress | Branch `origin/muse/20261215-0948-271-turnstile` (`l1_bridge.rs` + tests, unmerged); Phase 0 §3 says Phase 1 should reuse its findings | Muse Code, Muse QA | Turnstile reuse for Phase 1/2 |
| X3 | Per-block verification cap + measured parameters | open | Phase 0 §4 leaves the cap unset; STARK §8 verifier/prover figures are ESTIMATES with no prototype | Muse Code (benchmarks), Antony (parameter) | DoS-safe consensus limits |

Explicitly **not** a Phase 2 gate: the #306 federation force-exit
(design work on `origin/design/306-force-exit`). The federation pool
stays signet/prototype-only per Phase 0; Phase 2's exit is an
ordinary unshield transaction, so #306 must not be pulled into
Phase 2 scope.

## `MASTERCOIN-SPEC.md` changes needed for Phase 2 (list only)

This job does not edit the spec. A follow-up spec job needs, at
minimum:

1. §3.1: new `FEATURE_SHIELDED_CONSENSUS` row (id TBD, not 25 —
   gate 8) at `NEVER`, disposition SPECIFIED.
2. §3.2: `SHIELD` / `SHIELDED_TRANSFER` / `UNSHIELD` type numbers
   (TBD; note 57-62, 73-74, 80-82 are taken).
3. §3.3: carrier/wire-prefix rows for nullifier-carrying
   transactions (depends on gate 10).
4. §1.2: move the consensus-enforced pool from L2-Only to L1/Dual
   (proofs stay client-side; verification is consensus).
5. §5.1: hash-only v3 pool subsection (STARK conservation + §4.2
   spend authorization), distinct from the federation pool text.
6. §6: verification-posture additions (prover KATs, differential
   testing against `verify_with_openings`, per-block cap
   methodology for X3).

## Method

Read on `main`: `HASH-ONLY-CRYPTO-RESILIENCE.md`,
`MASTERCOIN-SPEC.md`, `FEATURE-GATES.md`, `DAC-VOTING-DESIGN.md`,
`PRIVACY-FOUNDATION.md`, `FEES.md`, `pq_hash.rs`, `shielded_v3.rs`.
Read from local refs: `SHIELDED-V3-STARK.md` + settlement module +
`SHIELDED-CONSENSUS-POOL.md` via `git show` (see gates 3, 4, 7).
Checked file lists of all six `muse/20261215-*271*` branches,
`origin/design/306-force-exit`, and `git log --all` for this
filename (no prior work covers this scope). Lenovo-only branches
(gates 8-9) and GitHub PR states could not be verified offline and
are reported per the job brief.
