# Shielded v3 — STARK Conservation Relation: Design Specification

Status: DESIGN SPEC ONLY — no code, no activation. Filed under issue #271.
Branch: `muse/20261215-0830-271-v3-stark-spec`. Base: `main` @ 9173494e5f32.
Companion: [HASH-ONLY-CRYPTO-RESILIENCE.md](HASH-ONLY-CRYPTO-RESILIENCE.md) §4.2,
which pins shielded v3 to hash-only soundness and names this relation as
future work ("STARK value proofs remain future work"). This document removes
that gap on paper: a follow-up build job can be filed verbatim from §9.

All type and function names below are the shipped ones in
`rust/crates/mastercoin-wire/src/shielded_v3.rs` (978 lines, PR #284) and
`rust/crates/mastercoin-wire/src/pq_hash.rs`. Where this spec needs something
the shipped types do not have, it says so explicitly instead of assuming it.

---

## 1. Purpose and non-goals

The shipped public verifier, `ShieldedV3Bundle::verify_public_authorization`
(`shielded_v3.rs:737`), checks structure, Merkle inclusion against
`anchor_root`, spent-nullifier non-membership, and the HashMerkle (WOTS+)
signature on each input. Its own doc comment states the gap plainly: it does
NOT check nullifier derivation, so a fabricated nullifier passes it, and the
same note could then be spent again under its true nullifier. The private
path, `verify_with_openings` (`shielded_v3.rs:759`), checks everything — but
only by revealing every `NoteOpeningV3` and every nullifier PRF seed, which
destroys the privacy the pool exists for.

The STARK relation in this spec is exactly the statement that
`verify_with_openings` returns `true`, proved in zero knowledge: the prover
shows a bundle is value-conserving, membership-valid, nullifier-correct and
WOTS+-authorized, without revealing openings, amounts, blindings or PRF seeds.

Non-goals (explicitly NOT proved by this relation — see §7):
cross-bundle WOTS+ leaf reuse, spent-set non-membership over time, anchor
freshness, and L1 deposit/withdraw settlement. Those stay settlement-layer
duties, as §4.2 of the resilience doc already states.

## 2. The exact relation

### 2.1 Public statement (instance)

Everything the verifier already sees in a `ShieldedV3Bundle`, plus the proof:

| Field | Source type / field | Size |
|---|---|---|
| `version` | `ShieldedV3Bundle.version` (= `SHIELDED_V3_VERSION`, 3) | 1 B |
| `network` | `ShieldedV3Bundle.network` (`ShieldedV3Network`) | 1 B |
| `asset_id` | `ShieldedV3Bundle.asset_id` (non-zero `u32`) | 4 B |
| `anchor_root` | `ShieldedV3Bundle.anchor_root` | 32 B |
| per input: `leaf_position`, `note_commitment`, `nullifier`, `owner_pq_root` | `ShieldedV3AuthorizedInput` + its `NoteMerkleProofV3` | 100 B each |
| per input: the WOTS+ signature itself | `ShieldedV3AuthorizedInput.pq_signature` (`HashMerkleSignature`) | public, checked outside the AIR (§5) |
| `output_commitments[]` | `ShieldedV3Bundle.output_commitments` | 32 B each |
| `public_deposit_amount`, `public_withdraw_amount` | `ShieldedV3Bundle` | 8 B each |
| `public_binding_context` | `ShieldedV3Bundle` | 32 B |
| `sighash` | derived: `ShieldedV3Bundle::sighash()` over `DOMAIN_BUNDLE_SIGHASH_V3` = `"Mastercoin:ShieldedV3:BundleSighash:v1\0"` | 32 B |

Bounds from the shipped code, enforced as statement validity before proving:
`inputs.len() <= MAX_SHIELDED_V3_INPUTS` (8), `outputs.len() <=
MAX_SHIELDED_V3_OUTPUTS` (8), every amount `<= MAX_SHIELDED_V3_AMOUNT`
(`i64::MAX`), `leaf_position < MAX_SHIELDED_V3_TREE_LEAVES` (2^20).

### 2.2 Private witness

Per input `i`: the full `NoteOpeningV3` (`asset_id`, `amount`,
`owner_pq_root`, `blinding` — field names as shipped), the nullifier PRF seed
(the `ZeroizingSeed` produced by `derive_nullifier_prf_seed`, domain
`"Mastercoin:ShieldedV3:NullifierPrfKey:v1"`), and the 20 siblings of
`NoteMerkleProofV3` (`SHIELDED_V3_MERKLE_DEPTH` = 20).
Per output `j`: the full `NoteOpeningV3` for that output commitment.
Nothing else is witness: in particular no WOTS+ secret material — signatures
are public and verified outside the proof (§5).

### 2.3 Constraints (the relation R)

For each input `i`, with commitment `C_i`, position `p_i`, nullifier `nf_i`:

1. **Opening / commitment correctness.**
   `C_i == SHA256(DOMAIN_NOTE_COMMIT_V3 || asset_id_be32 || amount_be64 ||
   owner_pq_root || blinding)` where `DOMAIN_NOTE_COMMIT_V3` =
   `"Mastercoin:NoteCommit:v3\0"` — byte-for-byte the preimage built in
   `NoteOpeningV3::commitment()` (`shielded_v3.rs:210`). The in-circuit
   SHA-256 must reproduce this layout exactly, including the trailing NUL in
   the domain string and big-endian scalar encodings.
2. **Asset and owner binding.** Witness `asset_id == statement asset_id`,
   witness `owner_pq_root == statement owner_pq_root` for input `i`
   (mirrors the `ct_eq_32` checks in `verify_with_openings`).
3. **Range / validity.** Witness `asset_id != 0`, `amount <= i64::MAX`,
   `owner_pq_root != 0^32`, `blinding != 0^32` (the `NoteOpeningV3::new` /
   `validate` rules).
4. **Merkle membership.** Starting from `leaf = note_leaf_hash_v3(p_i, C_i)`
   (domain `"Mastercoin:ShieldedV3:NoteLeaf:v1\0"`, preimage = domain ||
   `p_i` be32 || `C_i`), fold the 20 witness siblings with
   `merkle_node_hash_v3(level, left, right)` (domain
   `"Mastercoin:ShieldedV3:Node:v1\0"`, preimage includes the level byte;
   left/right order selected by bit `level` of `p_i`, exactly as
   `NoteMerkleProofV3::implied_root`, `shielded_v3.rs:431`). The result must
   equal statement `anchor_root`. Empty-subtree hashes
   (`empty_leaf_hash_v3`, `precompute_empty_subtree_hashes_v3`) are NOT part
   of the relation — the proof path is fully witnessed.
5. **Nullifier correctness.**
   `nf_i == HMAC-SHA256(key = DOMAIN_NULLIFIER_V3, msg = prf_seed_i ||
   C_i || p_i_be32)` where `DOMAIN_NULLIFIER_V3` =
   `"Mastercoin:Nullifier:v3"` (note: no trailing NUL in the shipped
   constant — the circuit must copy the constant, not the pattern of the
   others), and `prf_seed_i` is itself constrained as derived in §5 note:
   the relation takes `prf_seed_i` as witness and does NOT prove its
   derivation from the owner's master seed (that derivation,
   `derive_nullifier_prf_seed`, is wallet-side; see open question Q3).
   This is byte-for-byte `derive_nullifier_v3` (`shielded_v3.rs:243`).
   In-circuit this is two SHA-256 compression-function applications for the
   HMAC inner hash and two for the outer, over the shipped padding rules.
6. **Output opening correctness.** For each output `j`:
   `output_commitments[j] == commitment(opening_j)` (same constraint as 1),
   with `opening_j.asset_id == statement asset_id` and the validity rules
   of 3.
7. **Conservation (64-bit, no negative wrap).**
   `public_deposit_amount + Σ amount_in_i == public_withdraw_amount +
   Σ amount_out_j`, computed in 128-bit accumulation exactly as
   `verify_with_openings` does (`total_in`/`total_out: u128`), AND each
   total `<= MAX_SHIELDED_V3_AMOUNT` (`i64::MAX`) — the shipped code rejects
   totals above that cap even when the two sides are equal, and the relation
   must too. Every individual amount is already range-constrained to
   `[0, 2^63-1]` by 3/6, so no limb can wrap a 64-bit accumulator silently;
   the AIR enforces this with the range checks of §4.3 rather than trusting
   the field arithmetic.
8. **Uniqueness within the bundle.** Distinct inputs have distinct
   `nullifier`s, distinct `leaf_position`s, and distinct
   `(owner_pq_root, pq_signature.leaf_index)` pairs — already enforced
   outside the proof by `validate_structure` (`shielded_v3.rs:595`,
   `BTreeSet` checks); the verifier MUST run `validate_structure` before
   proof verification and the relation does not re-prove it.

### 2.4 The multi-asset question — stated honestly

§4.2 of the resilience doc says "64-bit multi-asset sum conservation". The
shipped bundle is **single-asset**: one `ShieldedV3Bundle.asset_id`, and
`verify_with_openings` rejects any opening whose `asset_id` differs. So on
the shipped types, "multi-asset" can only mean: conservation is proved
independently per asset, one bundle (and one proof) per asset. This spec
specifies the relation for the shipped single-asset bundle. A true
multi-asset bundle (per-note asset ids inside one bundle, one sum per asset)
requires a wire-format change to `ShieldedV3Bundle` and is listed as open
question Q1 — it is NOT silently assumed here.

## 3. Hash choice

**SHA-256, everywhere, for v1 of the relation.** Rationale:
- Every hash in the statement (commitment, leaf, node, nullifier HMAC) is
  already SHA-256 / HMAC-SHA256 in the shipped code. Choosing SHA-256 for
  the FRI Merkle commitments keeps ONE hash function in the whole system —
  one circuit gadget, one audit surface, and Tier-3 survival identical to
  the rest of the stack.
- SHA-3/SHAKE would diversify the assumption (a SHA-256 break would not
  take the proof system with it) but doubles the gadget surface (Keccak
  permutation in-circuit for the statement hashes is far more expensive
  than SHA-256 compression) and the shipped code has no SHA-3 anywhere.
  Diversification is a legitimate v2 discussion (open question Q2), not a
  reason to complicate v1.

## 4. AIR / trace design

### 4.1 Field

A STARK-friendly field is required for the arithmetic in constraint 7, but
the statement hashes are byte-oriented SHA-256. Design choice: **a 64-bit
Goldilocks-style field (p = 2^64 − 2^32 + 1) for the trace, with all hash
work done on byte/32-bit-limb columns, not field-native hashing.** Amounts
are carried as two 32-bit limbs; the 128-bit accumulation of constraint 7
is four limbs with explicit carry columns. Byte values are range-checked
to `[0,256)` by lookup/plookup-style argument or by decomposition columns —
the build plan (§9) leaves the concrete argument choice to the implementing
crate evaluation, but the spec REQUIRES that every witness byte entering a
SHA-256 gadget is range-checked; an unchecked byte column is the classic
way these circuits become unsound.

(Alternative considered and rejected for v1: a 31-bit field (e.g.
BabyBear) — more rows per 32-bit limb, no compensating benefit here since
the trace is dominated by SHA-256 gadgets either way.)

### 4.2 Trace layout (per bundle proof)

Fixed maximum shape, padded: 8 inputs, 8 outputs (the shipped maxima).
Circuits for smaller bundles pad unused input/output slots with a
designated INVALID/dummy opening that is constrained to contribute amount 0
and is excluded from membership/nullifier constraints by a selector column
(`is_real_input`, `is_real_output` ∈ {0,1}, booleanity-constrained). Padding
must never be able to alias a real note: dummy slots use commitment `0^32`,
which constraints 1–5 would reject for a real slot (commitments of valid
openings are never checked against `0^32` in the shipped code path because
`validate_structure` rejects zero commitments publicly).

Trace regions, in order:
1. **SHA-256 gadget region.** One gadget instance per hash in constraints
   1, 4 (20 node hashes per input), 5 (HMAC = 4 compression runs per input
   counting inner/outer over the 68-byte message), and 6. At the shipped
   maxima that is, per bundle: 16 commitment hashes + 8×20 node hashes +
   8 HMACs ≈ 208 SHA-256 compression-function evaluations. This region
   dominates the trace; §8 sizes it.
2. **Merkle fold region.** Selector bits of each `leaf_position` (20 bits,
   booleanity-constrained, recombining to the public `leaf_position`) and
   the left/right swap multiplexers per level.
3. **Conservation region.** Limb-wise addition of 8 input amounts +
   deposit, 8 output amounts + withdraw, carry propagation, equality of
   the two 128-bit totals, and the `<= i64::MAX` comparison for each total
   (constraint 7).
4. **Binding region.** Equality constraints tying witness columns to the
   public statement (§2.1) — every public byte appears in the Fiat-Shamir
   transcript (§6) AND is constrained equal to the corresponding witness
   column where a witness counterpart exists.

### 4.3 Range checks

- Each amount: two 32-bit limbs, each limb decomposed to bytes
  (range-checked), plus a dedicated check that the top bit of the high limb
  is 0 — that is exactly `amount <= i64::MAX`.
- Each total: the same top-bit check on the 128-bit accumulator's third
  limb pair enforces the shipped total cap.
- `leaf_position < 2^20`: its 20 selector bits ARE the decomposition;
  bits 20..31 of the public position are constrained to 0.

## 5. WOTS+ authorization binding

The WOTS+ / HashMerkle signature is **not** proved in-circuit. It is public
(`ShieldedV3AuthorizedInput.pq_signature`, a `HashMerkleSignature` over the
bundle `sighash`), small enough to verify directly (WOTS+-SHA256 in
`pq_hash.rs`: `w = 16`, `len = 67` chains), and `verify_public_authorization`
already does so. The binding that matters is therefore:

- The verifier MUST verify each input's HashMerkle signature against
  `sighash(bundle)` exactly as `verify_public_authorization` does, in the
  same verification pass as the STARK proof. A STARK proof accepted without
  the signature check proves conservation for a bundle nobody authorized.
- The STARK transcript (§6) MUST include the full `sighash` and each
  input's `owner_pq_root` and `pq_signature.leaf_index`, so a proof cannot
  be transplanted onto a re-signed or re-keyed bundle.
- Note on the PRF seed (constraint 5): the nullifier PRF seed is derived
  from the same master seed as the WOTS+ keys (`derive_nullifier_prf_seed`,
  domain-separated by `"Mastercoin:ShieldedV3:NullifierPrfKey:v1"`). The
  relation treats the seed as an opaque witness. Whoever holds the seed can
  compute the nullifier; the proof shows the nullifier is THE correct one
  for the committed note, which is the double-spend-relevant property.
  Proving seed↔owner binding in-circuit is open question Q3.

## 6. Fiat–Shamir transcript and domain separation

The Frozen-Heart lesson (Bulletproofs, 2022: transcripts that omitted
public values let provers forge) is applied as a hard rule: **every public
value in §2.1 is absorbed into the transcript before any challenge is
drawn, in a fixed order, under a domain string used nowhere else.**

- Transcript hash: SHA-256 (consistent with §3), in a sponge/challenge
  derivation specified by the implementing crate; the transcript LABEL is
  `"Mastercoin:ShieldedV3:StarkTranscript:v1"` — a new domain string,
  distinct from every `DOMAIN_*_V3` constant in `shielded_v3.rs` and every
  `DOMAIN_WOTS_*` / hash domain in `pq_hash.rs`. Reusing the bundle sighash
  domain or a WOTS domain for the transcript is forbidden.
- Absorption order: label || version || network || asset_id ||
  anchor_root || for each input (leaf_position || note_commitment ||
  nullifier || owner_pq_root || pq_signature.leaf_index) || for each
  output (commitment) || public_deposit_amount || public_withdraw_amount
  || public_binding_context || sighash.
- All FRI challenges (quotient, folding, query indices) derive from this
  transcript after the corresponding commitments are absorbed — the
  standard commit-then-challenge order, with no challenge derived from
  witness data that was not first committed.

## 7. What the proof does NOT cover

Stated so no reader over-claims settlement safety from a valid proof:

1. **Cross-bundle WOTS+ leaf reuse.** `(owner_pq_root, leaf_index)` reuse
   ACROSS bundles is a settlement-layer registry duty (§4.2 resilience doc;
   job 20261215-0829 builds that registry). A proof says nothing about it.
2. **Spent-nullifier non-membership over time.** The proof shows each
   nullifier is correctly derived; that it has not been spent before is
   checked against the settlement spent-set (`verify_public_authorization`'s
   `spent_nullifiers` argument), outside the proof.
3. **Anchor freshness / reorg semantics.** `anchor_root` is taken as given;
   which anchors are acceptable (depth, reorg rollback of the note tree and
   spent set) is settlement/consensus policy, not this relation.
4. **Seed↔owner binding** (see §5, Q3) and wallet-side `sign_next` state.
5. **L1 side of deposits/withdraws.** `public_deposit_amount` /
   `public_withdraw_amount` are proved consistent with the shielded sums;
   that the corresponding L1 value actually moved is settlement's job.
6. **Availability / liveness** of any prover. Proving is client-side;
   nothing in this relation requires a trusted or hosted prover (and a
   hosted prover would raise the separate issue-#287 guardrails).

## 8. Parameters and honest size/time estimates

**ALL numbers in this section are ESTIMATES, labelled as such, from the
trace shape in §4 — no prototype was built in this job.**

Target: ~100 bits of classical soundness, with the post-quantum target set
by FRI + SHA-256 collision resistance under Grover: hash-based proof
systems lose roughly half the hash's bits to Grover for collision-type
attacks, so parameters are chosen for ≥ 80-bit post-quantum security
margin rather than a nominal 128.

| Parameter | Value (ESTIMATE / choice) | Rationale |
|---|---|---|
| Field | Goldilocks p = 2^64 − 2^32 + 1 | §4.1 |
| Blowup (rate) | 1/8 (rate ρ = 1/8) | Standard FRI soundness/efficiency point |
| FRI queries | 80 | With ρ = 1/8, grinding + query error ≪ 2^-80 (ESTIMATE) |
| Hash for FRI commitments | SHA-256, domain-separated per layer | §3 |
| Trace rows | ~2^17 – 2^18 (ESTIMATE) | ~208 SHA-256 compressions at maxima + folds + conservation |
| Proof size | ~120–250 KB (ESTIMATE) | FRI proofs at these parameters; dominated by query openings |
| Prover time (desktop, std-only Rust) | ~10–60 s per max-size bundle (ESTIMATE) | SHA-256 gadget proving dominates; smaller bundles less |
| Verifier time | ~50–200 ms (ESTIMATE) | FRI verification + 8 WOTS+ verifications outside the proof |

**Std-only Rust cost, stated honestly:** the wire crate is std-only with
zero external crates, and SHA-256 there is hand-rolled. A production STARK
prover in pure std-only Rust with no FFT-optimized field arithmetic is a
large undertaking (field arithmetic, NTT, FRI, transcript, plus the SHA-256
AIR gadget) — realistically the prover/verifier should live in a NEW crate
that MAY take dependencies (see §9), keeping `mastercoin-wire` itself
std-only. Claiming this fits in the existing std-only crate unchanged
would be dishonest; this spec does not claim it.

## 9. Build plan (a follow-up job can be filed verbatim from this)

1. **Crate placement.** New workspace crate
   `rust/crates/mastercoin-stark-v3/` (name bikeshed-able, path not),
   depending on `mastercoin-wire` for the shipped types/domains. It must
   import the `DOMAIN_*_V3` constants' VALUES by test-assertion against
   `shielded_v3.rs` (they are private constants today — the build job
   includes making them `pub(crate)`/public or duplicating them under a
   KAT that fails if either side changes; silent duplication is forbidden).
2. **Module breakdown.**
   - `field.rs` — Goldilocks arithmetic + NTT.
   - `sha256_air.rs` — SHA-256 compression gadget (§4.2 region 1).
   - `relation.rs` — trace builder for §2.3 constraints 1–8 from a
     `ShieldedV3Bundle` + witness openings (test-only witness API; witness
     types never serialize).
   - `transcript.rs` — §6 transcript, label
     `"Mastercoin:ShieldedV3:StarkTranscript:v1"`.
   - `fri.rs` — FRI commit/prove/verify at §8 parameters.
   - `prove.rs` / `verify.rs` — top level: `verify` MUST also run
     `validate_structure`, the §5 signature checks, and take the spent-set
     as an argument, mirroring `verify_with_openings`' signature shape so
     settlement can swap one for the other.
3. **KAT / test strategy.**
   - Hash KATs: for random openings, in-circuit SHA-256 gadget output ==
     `NoteOpeningV3::commitment()`, `note_leaf_hash_v3`,
     `merkle_node_hash_v3`, `derive_nullifier_v3` outputs (cross-checked
     against the shipped functions, not re-implemented expectations).
   - Positive: the bundle built in `shielded_v3.rs`'s existing test
     (`pure_hash_shielded_v3_bundle_conservation_...`) proves and verifies.
   - Negative, one per shipped attack in that same test: inflated withdraw
     (101 > 100), wrong-asset output, fabricated nullifier (the
     `verify_public_authorization` gap — the proof MUST reject where the
     public verifier accepts), tampered sibling, amount = `i64::MAX + 1`
     limb attack, total-cap attack (equal totals above `i64::MAX`),
     transcript transplant (proof for bundle A presented for bundle B with
     a different sighash), dummy-slot aliasing (padded slot presented as
     real).
   - Frozen-Heart regression: mutate EACH public field of §2.1 in turn;
     verification must fail for every one.
4. **Estimated size.** Prover+verifier crate ~6,000–10,000 lines of Rust
   plus ~2,000 lines of tests (ESTIMATE). This is a multi-slice build job,
   not a one-shot; file it in slices per module with the KATs of step 3 as
   the acceptance gate for each slice.

## 10. Open questions for Antony (listed, NOT decided)

- **Q1. Multi-asset bundles.** §4.2 says "multi-asset"; the shipped wire
  type is single-asset (§2.4). Change the wire format, or is per-asset
  bundles + per-asset proofs the intended reading?
- **Q2. Hash diversification.** v1 is SHA-256-only (§3). Is a SHA-3 FRI
  commitment layer wanted in v2 as break-glass diversity?
- **Q3. Seed↔owner binding in-circuit.** Prove `prf_seed` derives from the
  same master seed as `owner_pq_root` (extra HMAC/HashMerkle constraints),
  or accept the opaque-witness treatment in §5?
- **Q4. Activation.** This spec is design-only. Any activation path
  (feature bit, network scope, interplay with the settlement layer of job
  20261215-0829) needs its own decision and its own job — nothing here
  authorizes it.
- **Q5. Dependency policy.** §8/§9 assume the new crate may take external
  dependencies (field/FRI libraries) instead of hand-rolling everything
  std-only. Confirm, or the build plan's size estimate roughly doubles.

---

*Deliverable of job 20261215-0830. Doc/spec only: no code was written, no
merge, no PR, no labels. One cross-link was added from
HASH-ONLY-CRYPTO-RESILIENCE.md §4.2 to this document.*
