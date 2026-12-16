# Shielded Phase 2-b: hash-only spend authorization (SLH-DSA / HashMerkle)

**Status: PLAN — not built.** No code was written, no activation height was
touched, no gate id was assigned. QA owner for any later implementation:
Muse. No QA verdict is offered in this document.

**Scope:** choose and stage the note-spend signature for the Phase 2
quantum-safe shielded pool — Shielded-CSV-style proof-carrying data (PCD)
on a hash-only proof system (STARK + SLH-DSA / WOTS+-Merkle) — so that only
small nullifiers go on chain. This plan inventories what exists on `main`,
compares the two candidate signature schemes, places spend authorization
inside the PCD design, maps overlap with the in-flight #271 follow-up work,
and proposes build slices. It does not implement SLH-DSA.

**Undecided inputs this plan does NOT settle** (Antony's calls): dependency
policy for any new prover crate (STARK-spec open question Q5), whether to
reuse zkCoins or allow outside libraries, and the `FEATURE_SHIELDED_CONSENSUS`
gate id (1-a proposed 25, but 25 is reserved for `FEATURE_VOTING`). Options
are laid out; nothing is decided here.

**Number discipline:** every figure below is either quoted from shipped code
or docs with a `file:line` citation, or labelled `ESTIMATE`. The 16–19 vB
per transfer at batch 100–1,000 figure is the job brief's computed model
estimate, repeated here, not measured in this job. The Phase 0 design doc
states for its "later phase" that "proof size and prover cost are not
measured yet" (`SHIELDED-CONSENSUS-POOL.md` §6, on branch
`origin/docs/shielded-consensus-pool-phase0`, draft PR #336).

---

## 1. Inventory: hash-only signature code on `main`

### 1.1 Shipped: WOTS+-SHA256 + HashMerkle (`mastercoin-wire::pq_hash`)

All in `rust/crates/mastercoin-wire/src/pq_hash.rs` (1,177 lines):

| Item | Location | Notes |
| --- | --- | --- |
| WOTS+ params `w=16, n=32, len=67` | `pq_hash.rs:29-37` | 64 message + 3 checksum base-16 digits |
| WOTS+ sig size 2,144 B | `pq_hash.rs:39` | `67 * 32`; `WotsPlusSignature` at `:283` |
| One-time latch `sign_once` | `pq_hash.rs:376-386` | Fail-closed `used` flag, zeroizes seed |
| WOTS+ verify / recover | `pq_hash.rs:407-435` | `wots_recover_pk_digest`, `verify` |
| HashMerkle height 1–10 | `pq_hash.rs:42-44` | Up to 1,024 leaves per root |
| `HashMerkleSignature` + codec | `pq_hash.rs:450-520` | `1 + 4 + 32 + 2144 + 32*h` bytes |
| `HashMerkleKeypair` | `pq_hash.rs:524-684` | `from_seed` `:558`, `sign_next` `:638`, `sign_at_leaf` `:652` |
| HashMerkle verify | `pq_hash.rs:694-721` | Pure SHA-256 |
| `hash_commit_256` | `pq_hash.rs:726-744` | Note commitment, `Mastercoin:NoteCommit:v3` |
| MCQR v1 codec + claim digest | `pq_hash.rs:834-972` | 38-byte Type 200 `AnyData` binding |

Signature sizes (quoted from `doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md:60`,
matching the `:460` codec): **2,309 B at height 4; 2,501 B at height 10**.
Normative spec: `HASH-ONLY-CRYPTO-RESILIENCE.md` §3.2 (`:51-60`) and §3.3
(`:62-92`), merged via PR-1 (PRs #274, #284).

### 1.2 Reserved, not implemented: SLH-DSA scheme id `0x02`

| Item | Location | Notes |
| --- | --- | --- |
| `SlhDsaSha2_128s = 0x02` | `pq_hash.rs:814-815`, `:824` | "Reserved: 32-byte NIST FIPS 205 public root" |
| MCQR table `0x02` row | `HASH-ONLY-CRYPTO-RESILIENCE.md:71` | Binding format reserves the slot |
| Indexer display label | `rust/crates/mastercoin-indexer/src/pq_recovery.rs:48` | `"slh-dsa-sha2-128s"` name only |
| Issuer CLI accepts `slh-dsa` | `rust/crates/mastercoin-issuer/src/main.rs:155` | Binding *registration* only |
| Tx CLI accepts `slh-dsa` | `rust/crates/mastercoin-tx/src/main.rs:1536` | Binding *registration* only |
| Design mentions | `pq_hash.rs:8`, `:912`; `ops.rs:351`; `builder.rs:813` | Comments, no logic |
| v3 pin names SLH-DSA-SHA2-128s | `HASH-ONLY-CRYPTO-RESILIENCE.md:156` | "Stateless SLH-DSA-SHA2-128s … or HashMerkle" |

Bindings with scheme `0x02` can be *registered* today, but claims against
them always fail: `pq_recovery.rs:274-291` returns
`unsupported_claim_signature_scheme:slh-dsa-sha2-128s` for anything that is
not `HashMerkleWotsSha256`, and only `HashMerkleSignature::from_bytes`
(`:293`) is ever parsed.

### 1.3 No SLH-DSA implementation exists in the tree

Searched `main` for `slh|sphincs` (case-insensitive) and for
`FORS|fors_|hypertree|HORST|horst|few-time`:

- `rust/`: only the six files in §1.2 (labels, CLI parsing, comments).
- `contrib/mastercoin/`: zero hits.
- `src/omnicore`, `src/test`: zero hits (only unrelated Bitcoin
  `hashMerkleRoot` false positives, e.g. `src/test/bloom_tests.cpp:186`).
- `doc/`: design mentions only (`HASH-ONLY-CRYPTO-RESILIENCE.md:16,17,32,56,71,156`;
  `PRIVACY-FOUNDATION.md:339` lists "ML-DSA / SLH-DSA" for a reserved v3 row).

There is no FORS, hypertree, or SPHINCS+ signing/verification logic anywhere
on `main`. Slice 1–3 (§5) build it from scratch under the dependency policy
Antony sets.

### 1.4 Shielded v3 wire layer (spend-auth consumer)

`rust/crates/mastercoin-wire/src/shielded_v3.rs` (PR #284):

| Item | Location | Notes |
| --- | --- | --- |
| Nullifier derivation | `shielded_v3.rs:243` | `derive_nullifier_v3`, HMAC-SHA256 |
| Bundle sighash | `shielded_v3.rs:695` | What each input signature signs |
| Public verifier (gap documented) | `shielded_v3.rs:737` | Checks sigs, NOT nullifier derivation |
| Openings verifier (private) | `shielded_v3.rs:759` | Checks everything, reveals openings |
| Input `pq_signature` field | `shielded_v3.rs:574` | Typed `HashMerkleSignature` today |
| Intra-bundle leaf-uniqueness | `shielded_v3.rs:675-678` | `(owner_pq_root, leaf_index)` set |
| Caps: depth 20, 676-B proofs, ≤8 in/≤8 out | `shielded_v3.rs:35,47,50,53` | Bounds the STARK relation too |

Cross-bundle leaf reuse is explicitly a settlement-layer duty, not a
bundle-local guarantee (`HASH-ONLY-CRYPTO-RESILIENCE.md:147-151`).

## 2. Comparison: SLH-DSA-SHA2-128s vs HashMerkle for note spend authorization

| Attribute | SLH-DSA-SHA2-128s (stateless) | HashMerkle, height ≤ 10 (stateful) |
| --- | --- | --- |
| Standard | NIST FIPS 205 (SPHINCS+) | Mastercoin XMSS-style profile (`pq_hash.rs`) |
| Signatures per root | Unlimited | Up to 1,024 (`2^10`, `pq_hash.rs:44`) |
| Signature size | 7,856 B (FIPS 205 parameter — re-confirm against the standard at build time; NOT verified in this offline job) | 2,181 + 32·h B: 2,309 at h=4, 2,501 at h=10 (shipped codec) |
| Public key / root | 32 B (matches the reserved MCQR slot) | 32 B root |
| Signer state | None — safe to copy, back up, re-derive | Monotonic leaf cursor; reuse breaks one-time security |
| Leaf-reuse failure mode | N/A (randomized few-time FORS leaves) | Two messages, one leaf → forged WOTS+ signatures on that leaf |
| Verify cost (native) | Milliseconds, thousands of hashes (ESTIMATE — no in-tree code to measure) | ~0.2 ms pure Rust (quoted from `HASH-ONLY-CRYPTO-RESILIENCE.md:60`) |
| Implementation status | Nothing in tree (§1.3) | Shipped, tested, indexed, CLI-wired |
| In-circuit verify cost | FORS forest + hypertree: thousands of hash evaluations, substantially above WOTS+ (magnitude ESTIMATE) | ~500 typical / ≤1,005 worst-case SHA-256 chain steps + ~35-block pk compression + h node hashes per verify (arithmetic from shipped `w=16, len=67`; average is an ESTIMATE) |
| Best fit in Phase 2 | Long-lived note keys, backup-tolerant wallets, no state sync | Near-term builds, small circuits, capped-use keys |

**Reading:** SLH-DSA removes the entire state-management risk class at the
price of ~3× larger signatures and a heavier circuit gadget. HashMerkle is
buildable today and cheaper to prove, but every deployment must answer the
leaf-state question below. The plan (§5) therefore stages HashMerkle-first
wire support with the `0x02` slot carried through every new type, so adding
SLH-DSA later is a new signature arm, not a re-design.

### 2.1 The known WOTS+ leaf-reuse finding

No file titled as a "#271 red-team report" exists on `main` or on the
in-flight #271 branches (checked `git ls-tree` for `*REDTEAM*`/`*AUDIT*` on
the STARK-spec and settlement branches — only pre-existing audit docs).
The leaf-reuse risk itself is recorded across the following locations, which
together are the finding this plan builds on:

1. **Stateless CLI paths.** `mastercoin-tx pq-sign-claim` takes `--leaf`
   from the operator (`rust/crates/mastercoin-tx/src/main.rs:59`) and signs
   via `sign_at_leaf` (`:1901`) with no counter file, no lock, and no reuse
   check in `build_pq_sign_claim_json` (`:1794-1902`). Same shape in
   `cmd_pq_sign` (`:1675`). Two invocations with the same `--leaf` and
   different messages silently produce the reuse condition.
2. **In-memory-only tracking.** `HashMerkleKeypair.next_leaf`
   (`pq_hash.rs:530`) advances in `sign_next` (`:638-647`), but a keypair
   re-derived from the same seed restarts at leaf 0 — crash, second process,
   or restored backup re-issues leaf 0. The `WotsPlusSecretKey` one-time
   latch (`:376-386`) is likewise per-process; deterministic re-derivation
   recreates a fresh key for an already-spent leaf.
3. **Documented caller duty.** `sign_at_leaf` (`pq_hash.rs:649-656`) exists
   "for stateless CLI callers that persist the monotonic leaf counter
   externally" and states "Callers MUST never sign two distinct messages at
   the same `leaf_index`" — the MUST has no enforcement on the signing side.
4. **Verifier-side tracking only.** Consumed `(pq_root, leaf_index)` pairs
   are tracked by verifiers: intra-bundle in `shielded_v3.rs:675-678`,
   in WoT overlays (`rust/crates/mastercoin-escrow/src/wot_pq.rs:717,818`),
   and cross-bundle by the draft settlement registry
   (`shielded_v3_settlement.rs:55,83-90` on
   `origin/muse/20261215-0829-271-v3-settlement`), which is itself
   "in-memory, with a deterministic snapshot serialization" (`:50-51`).
   Detection is not prevention: a reused leaf is caught at settlement, but
   the two signatures already exist and the leaf's one-time security is gone.
5. **Normative statement.** `HASH-ONLY-CRYPTO-RESILIENCE.md:147-151`
   (Wave 5 note): cross-bundle WOTS+ leaf reuse "is a settlement-layer
   tracking duty, not a bundle-local guarantee."

**Implication for Phase 2:** any HashMerkle spend key needs either (a) a
durable, crash-safe, single-writer leaf allocator in the wallet, or (b)
one-key-per-note issuance (each note key signs exactly once, so reuse is
structurally impossible), or (c) migration to stateless SLH-DSA. The slices
in §5 keep all three paths open and decide none of them here.

## 3. Where spend authorization lives in the PCD design

In the Phase 2 PCD design each transfer carries a recursive client-side
proof: the new proof attests that prior proofs were valid, that this spend
is authorized, and that value is conserved — while only small nullifiers
(plus the proof or proof reference, depending on the carrier) reach the
chain. Spend authorization therefore has two candidate placements:

- **(A) Beside the proof (STARK-spec placement).** The signature stays a
  public bundle field, verified natively next to the STARK proof — exactly
  `SHIELDED-V3-STARK.md` §5 ("WOTS+ authorization binding", spec lines
  222–244): "The WOTS+ / HashMerkle signature is **not** proved in-circuit.
  It is public … and `verify_public_authorization` already does so." Chain
  cost then includes the full 2.3–2.5 KB (HashMerkle) or ~7.9 KB (SLH-DSA)
  per input on the wire.
- **(B) Inside the recursive proof (PCD placement).** The signature becomes
  a private witness (or its verification becomes circuit constraints), so it
  never reaches the chain — only the nullifier and the proof do. This is the
  placement that earns the "only small nullifiers go on-chain" goal, and it
  is the structural difference between the #271 v3 track and Phase 2 (§4.2).

This plan recommends staging (A) first (it is specified, and its code path
is shipped) and building (B) as the Phase 2 step, because (B) is what makes
the signature size row in §2 nearly irrelevant on chain while moving its
cost into prover time.

### 3.1 What (B) implies for proof size (ESTIMATES, all labelled)

- The STARK-spec §8 working band (spec lines 290–320) is **~120–250 KB per
  proof (ESTIMATE)** at ~2¹⁷–2¹⁸ trace rows, dominated by FRI query
  openings, with ~10–60 s prover time (ESTIMATE) for a max-size 8-input
  bundle.
- FRI/STARK proof size scales roughly with the log of the trace (queries ×
  openings × hash size dominate), while prover time scales roughly linearly
  with constraints. Adding one in-circuit WOTS+ verification per spend
  (~500 typical / ≤1,005 worst-case SHA-256 chain steps from §2, versus the
  spec's ~208 compression evaluations per max bundle) grows the trace
  several-fold for a single-spend recursive step **(ESTIMATE)**.
- Net effect **(ESTIMATE):** proof size stays in the same order of
  magnitude as the §8 band (toward its top end — the openings dominate, not
  the rows), while prover time per spend grows roughly linearly with the
  added gadget constraints. Recursion itself (verifying the previous proof
  inside the new one) is expected to dwarf the signature gadget
  **(ESTIMATE — no prototype exists)**.
- Slice 6 replaces these scalings with counted constraints before any
  prover is built. Until then, public copy must keep the Phase 0 caveat:
  cheap private payments are unclaimed until built and audited.

## 4. Overlap with #271 PR-3: shared vs duplicated

No document on `main` formally defines "#271 PR-3" (the resilience doc names
only PR-1 in its status line and PR-2 wiring in §4.1; the QSB-ADOPTION and
BITVM-WATCHER "PR-3"s are different sequences). The in-flight #271
follow-up work this plan maps against is, concretely:

| Branch (local ref present) | Content | Draft PR |
| --- | --- | --- |
| `origin/muse/20261215-0830-271-v3-stark-spec` | `doc/mastercoin/SHIELDED-V3-STARK.md` (spec only) | #349 |
| `origin/muse/20261215-0829-271-v3-settlement` | `shielded_v3_settlement.rs` + 2-line doc link (442 new lines) | #340 |
| `origin/muse/20261215-0831-271-escrow-hashonly` | `HASH-ONLY-ESCROW-TRANSITION.md` (134 lines, spec only) | — |
| `origin/muse/20261215-0948-271-turnstile` | L1 reserve turnstile in `l1_bridge.rs` (+277/−13) | — |
| `origin/muse/20261215-0949-271-exposure-scanner` | `wallet_quantum.rs` (899 lines) + CLI | — |
| `origin/muse/20261215-0950-271-escrow-p2sh` | `funding_policy.rs` (175 lines) | — |

### 4.1 Share (build on, do not duplicate)

- `pq_hash` primitives: WOTS+, HashMerkle, `hash_commit_256`, MCQR codec (§1.1).
- `shielded_v3` types, domains, and bounds (§1.4) — the STARK relation (§2 of
  the STARK spec) is defined over these exact bytes.
- Settlement semantics: spent-nullifier set, used-leaf set, journal +
  `rollback_to` replay/reorg rules (`shielded_v3_settlement.rs:21-30,:131`).
- Transcript discipline: every public value absorbed before challenges
  (STARK spec §6, lines 245–267); the PCD transcript must follow the same
  Frozen-Heart rule.
- Escrow-transition principle (§2 of that doc): a replacement counts as
  hash-only only if it reduces to hash assumptions — applies unchanged to
  spend-auth choice here.

### 4.2 Diverge (genuinely new, not duplication)

- **Signature placement (A)→(B)** (§3): the STARK spec deliberately keeps
  signatures public (§5); Phase 2 moves verification in-circuit. Both can
  coexist (native check beside the proof AND in-circuit check inside it
  during transition), but the in-circuit gadget is new work.
- **Multi-scheme input auth:** `pq_signature` is typed `HashMerkleSignature`
  (`shielded_v3.rs:574`); carrying `0x02` needs a versioned enum arm plus a
  scheme dimension on the settlement registry key (today
  `(owner_pq_root, leaf_index)` at `shielded_v3_settlement.rs:83-90`).
- **Size bounds:** `MAX_PQ_CLAIM_SIG_HEX_LEN = 8,192` chars
  (`pq_recovery.rs:33`) fits height-10 HashMerkle (5,002 chars) but not a
  7,856-byte SLH-DSA signature (15,712 chars) — the bound must be raised
  with justification when `0x02` verifies.
- **PCD recursion statement** (previous-proof digest + new spend step): no
  counterpart exists in the #271 branches; the STARK relation proves one
  bundle, not a chain of proofs.

### 4.3 Do not duplicate

Do not re-specify conservation, nullifier derivation, Merkle membership, or
reorg semantics — cite the STARK spec (§2) and the settlement module. Do not
re-litigate Q1–Q5 (STARK spec lines 365+); Phase 2 inherits them and adds
only the placement question (§3) and the scheme question (§2).

## 5. Proposed slices (each one lane turn, each with acceptance tests)

Common rules for every slice: no activation change (any new gate stays at
`NEVER_ACTIVATED_BLOCK`); DCO sign-off; std-only unless Antony grants the
Q5 exception for that slice; no zkCoins code and no outside libraries unless
Antony decides otherwise — each slice below is written to be buildable
without them. The `shielded_v3` / `pq_hash` types live in `mastercoin-wire`,
not in the mirrored shielded modules, so the byte-parity mirror check does
not apply; if a slice touches a mirrored module it must keep both copies
identical.

**Slice 1 — FIPS 205 parameter lock + KAT fixtures (no crypto logic).**
Encode SLH-DSA-SHA2-128s parameters as `const`s in `mastercoin-wire`
(`slh_dsa.rs`: n, heights, FORS trees/leaves, WOTS dims per FIPS 205 §11)
with official known-answer vectors checked in as fixtures (verify-only
decode). *Acceptance:* parameter-const tests assert every value against a
cited FIPS 205 table/section; fixture-parse tests reject truncated/extended
vectors; `cargo test -p mastercoin-wire` green.

**Slice 2 — SLH-DSA-SHA2-128s verifier (std-only, SHA-256 reuse).**
FORS + hypertree + WOTS verification over the wire crate's `Sha256`;
no keygen/sign yet. *Acceptance:* all checked-in FIPS KAT verifies pass;
negative tests (bit-flip in sig/pk/message, wrong pk, truncated sig) all
fail closed; new code takes zero new dependencies (`cargo tree` assertion in
CI or a `cargo metadata` grep test); fuzz-parse target for the signature
decoder.

**Slice 3 — Keygen + deterministic sign + roundtrips.**
Deterministic `sign` (FIPS 205 randomized signing with fixed randomness
documented, or pure deterministic variant — state which in the slice PR),
`ZeroizingSeed`-based key handling mirroring `pq_hash` hygiene.
*Acceptance:* sign→verify roundtrips across heights/leaves; determinism
test (same inputs → same bytes); cross-check every produced signature with
the Slice 2 verifier configured independently of the signer; one-time-use
semantics N/A — assert instead that re-signing distinct messages under one
key verifies (the stateless property test).

**Slice 4 — MCQR `0x02` end-to-end plumbing.**
Raise `MAX_PQ_CLAIM_SIG_HEX_LEN` with a cited justification; extend
`omni_verifypqclaim` past the `pq_recovery.rs:274` rejection for scheme
`0x02`; add `pq-sign-claim`/`pq-verify-claim` SLH-DSA paths in
`mastercoin-tx` and issuer bind/verify in `mastercoin-issuer`.
*Acceptance:* offline bind→sign→verify roundtrip for `0x02`; regression
tests that HashMerkle (`0x01`) and QSB (`0x03`) bindings behave exactly as
before; oversized-input and wrong-scheme negatives; indexer snapshot tests
unchanged for old data.

**Slice 5 — Shielded v3 multi-scheme input auth (wire-only, no activation).**
Versioned `pq_signature` enum (`HashMerkle` | `SlhDsa`) with byte-exact
backward-compatible decoding of existing bundles; scheme-aware settlement
registry keys plus snapshot-version bump with migrate-or-fail-closed old
snapshots. *Acceptance:* bundles verify under each scheme alone and mixed;
intra-bundle and cross-bundle leaf-reuse tests still pass for HashMerkle
inputs; SLH-DSA inputs enforce no leaf registry entry (assert the absence);
`rollback_to` reorg test with mixed-scheme history; old snapshot bytes
rejected with a clear error, never misread.

**Slice 6 — In-circuit cost model (counts, not a prover).**
Pure functions returning SHA-256-compression counts for WOTS+ verify,
FORS verify, and Merkle-fold gadgets parameterized by (w, len, h);
no proving system code. *Acceptance:* counts match hand-derived bounds from
§2 (≤1,005 chain steps etc.) as unit tests; a doc patch replaces the §3.1
scalings with counted numbers (still labelled, now grounded); property test
that counts are monotone in security parameters.

**Slice 7 — PCD recursion step statement (wire types + doc).**
Define the recursive step (`prev_proof_digest`, new-spend public inputs,
placement-(B) witness layout) as wire types with domain-separated transcript
labels following STARK-spec §6 discipline; no prover/verifier.
*Acceptance:* serialization roundtrips; Frozen-Heart regression test in the
style of STARK-spec §9 (mutate each public field → transcript changes);
doc section showing how Slice 5 bundles embed in the step; explicit
non-goals carried over from STARK-spec §7.

Suggested order: 1 → 2 → 3 → 6 (grounds estimates early) → 4 → 5 → 7, with
4/5 held until draft PRs #340/#349 land or rebase cleanly, since they edit
adjacent code. If #271 PR-3 lands first with any of slices 4–5 covered,
drop the covered slice rather than duplicate it.

## 6. Open questions (listed, not decided)

- Q-S1. HashMerkle wallet state: durable single-writer leaf allocator vs
  one-key-per-note vs SLH-DSA migration (§2.1) — needed before any
  HashMerkle note key signs in production.
- Q-S2. Dependency policy (inherits STARK-spec Q5): std-only SLH-DSA plus a
  std-only STARK prover is a large build; any exception is Antony's call.
- Q-S3. zkCoins reuse vs fresh code for the PCD/STARK layer: Antony's
  undecided call — this plan assumes neither.
- Q-S4. Carrier for proofs + nullifiers on chain (witness vs OP_RETURN vs
  batch aggregator): out of scope for the signature slices; Phase 0 §5
  leaves the carrier open.
