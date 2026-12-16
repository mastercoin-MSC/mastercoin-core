# Shielded Phase 2-a: quantum-safe, cheap pool via proof-carrying data

**Status: DESIGN - not built, not activated.** Nothing in this document is
implemented, no activation is decided or changed, and any new gate stays at
`NEVER_ACTIVATED_BLOCK`. All sizes, costs, and effort figures below are
*estimates* and are labelled as such; the vB figures are computed model
estimates from the G1 carrier study, not measurements.

**Scope:** the Phase 2 pool for Mastercoin-native assets (MSC and user-issued
properties): Shielded-CSV-style proof-carrying data (PCD) over a hash-only
proof system (STARK + SLH-DSA / WOTS+-Merkle), so only small nullifiers go
on-chain. Shielding BTC itself is out of scope (bridge question, as in
Phase 0). This doc merges toward #271 PR-3 per the 16 Dec 2026 direction.

**Prior art (by name only):** Shielded CSV (ePrint 2025/068). This document
cites it as the PCD style it follows and does not reproduce its text.

**Builds on, not duplicating:**

- #271 PR-1 hash-only primitives on `main`:
  `rust/crates/mastercoin-wire/src/pq_hash.rs` (WOTS+-SHA256, HashMerkle,
  `hash_commit_256`) and `rust/crates/mastercoin-wire/src/shielded_v3.rs`
  (HMAC-SHA256 nullifiers, note Merkle tree), merged in PRs #274 and #284.
- Draft PR #349 (`muse/20261215-0830-271-v3-stark-spec`):
  `doc/mastercoin/SHIELDED-V3-STARK.md`, the STARK conservation relation
  spec. Its open questions Q1-Q5 are undecided and inherited here (§7).
- Draft PR #340 (`muse/20261215-0829-271-v3-settlement`): the shielded v3
  settlement layer (`shielded_v3_settlement.rs`), wire/reference only.
- Phase 0 design: `doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md` on
  `origin/docs/shielded-consensus-pool-phase0` (PR #336, open, not merged):
  consensus pool shape, turnstile, force-exit = unshield.
- G1 carrier gate: [SHIELDED-PHASE2-CARRIER.md](SHIELDED-PHASE2-CARRIER.md)
  (branch `muse/shielded-phase2-g1-carrier`, this doc's base): which carrier
  can carry nullifiers and at what estimated vB cost. §4 follows its
  recommendation.

## 1. PCD construction (Shielded-CSV style)

Idea: each shielded coin carries its own proof, and each new coin's proof
recursively checks the proofs of the coins it was made from. A verifier
therefore checks one small proof per coin being spent (plus on-chain
nullifier state) instead of replaying the coin's full history.

### 1.1 Coins and per-coin proofs

- A **coin** is a shielded v3 note: an opening
  (`asset_id`, `amount`, `owner_pq_root`, `blinding`) whose commitment sits
  in the pool's append-only note Merkle tree (§3). The owner holds the
  opening, the nullifier PRF seed, and the Merkle witness client-side (§4).
- Each coin carries a **per-coin proof** `P(coin)` over the hash-only proof
  system (STARK; authorization via SLH-DSA / WOTS+-Merkle outside or
  alongside the circuit as in §7). The proof is created at transfer time by
  the spender's client and handed to the recipient with the note plaintext
  (note delivery, §6.4).
- The pool's consensus state stays minimal: the note-commitment tree root(s)
  and the spent-nullifier set. Proofs are never consensus state; they are
  checked by whoever needs to trust the coin (recipient, batch submitter,
  settlement verifier) and then discarded.

### 1.2 What each per-coin proof asserts

For a transfer consuming input coins `in_1..in_m` and creating output coins
`out_1..out_n`, the proof(s) for the new coins assert, in zero knowledge:

1. **Coin validity (each input and each output).** Each note opening is
   well-formed: `asset_id != 0`, `amount <= i64::MAX`
   (`MAX_SHIELDED_V3_AMOUNT`), `owner_pq_root` and `blinding` non-zero, and
   the commitment recomputed from the opening equals the claimed commitment
   (the `NoteOpeningV3::commitment` / `hash_commit_256` preimage layout, §3).
2. **Input coins valid (membership + history).** Each input commitment is a
   member of the note tree under a known anchor root (Merkle path from
   `note_leaf_hash_v3` through 20 `merkle_node_hash_v3` folds), AND each
   input coin's own per-coin proof verifies (recursion, §1.3). Shielded
   inputs (fresh deposits, §5) have no predecessor proof; the proof instead
   asserts the deposit's L1 binding (amount/property match the public
   shield).
3. **Nullifiers correct.** Each input's nullifier equals
   `derive_nullifier_v3(prf_seed, commitment, leaf_position)` (§2): the
   deterministic HMAC-SHA256 binding of the owner's PRF seed, the note
   commitment, and the leaf position. This is the double-spend-relevant
   property: a fabricated nullifier passes the public verifier but must fail
   the proof (the gap the #349 relation exists to close).
4. **Value conservation.** `sum(inputs) + public_deposit ==
   sum(outputs) + public_withdraw`, in 128-bit accumulation with each total
   `<= i64::MAX`, exactly as `verify_with_openings` computes it; per-asset
   (§5, §7 on the single-asset wire type). No negative wrap, no cross-asset
   conversion.

WOTS+/HashMerkle spend authorization stays where #349 puts it: public
signatures over the bundle sighash, verified alongside the proof in the same
verification pass, with the sighash and `(owner_pq_root, leaf_index)` bound
into the proof transcript so proofs cannot be transplanted onto re-signed
bundles.

### 1.3 Recursion

- The new coin's proof verifies the input coins' proofs inside (or alongside,
  per the recursion scheme Antony picks) the current transfer's own
  constraints (§1.2). History therefore compresses: a coin `k` transfers deep
  carries one proof, not `k` proofs.
- Base case: a freshly shielded coin (§5) carries a proof over the shield
  alone (L1 deposit binding + output validity + nullifier preimage
  correctness for its future spend), with no predecessor proofs.
- The recursion step must also carry the spent-set discipline forward: what
  the proof shows is *correct derivation*; that a nullifier was *never spent
  before* is checked against the settlement spent-set at settle time (§7),
  not inside the proof. PCD removes history replay, not the spent set.
- Recursion scheme (native STARK recursion, incrementally-verifiable
  computation shape, or proof-aggregation at batch submission) is NOT chosen
  here; it is open question OQ-2. Whatever is chosen must stay hash-only
  (SHA-256/FRI, no pairing or discrete-log cycle) to keep the Tier-3 claim
  in §6.

## 2. Nullifier format and derivation

### 2.1 Reuse the shipped v3 nullifier

Phase 2 reuses `derive_nullifier_v3`
(`rust/crates/mastercoin-wire/src/shielded_v3.rs:243-247`) unchanged:

```text
nullifier = HMAC-SHA256(key = "Mastercoin:Nullifier:v3",
                        msg = nullifier_prf_seed_32
                           || note_commitment_32
                           || leaf_position_u32_be)
```

- `nullifier_prf_seed_32` comes from `derive_nullifier_prf_seed`
  (HMAC-SHA256 of the owner's HashMerkle master seed under domain
  `"Mastercoin:ShieldedV3:NullifierPrfKey:v1"`), so WOTS+ chain keys and
  nullifier PRF keys stay independent even though they share a master seed.
- Binding the commitment AND the leaf position means a note re-committed at
  a different position yields a different nullifier; binding the PRF seed
  means only the owner can compute (or pre-compute) the nullifier for their
  note.
- Shipped size: **32 bytes**. Shipped validation: commitment non-zero,
  `leaf_position < 2^20`. No change proposed.

### 2.2 32 bytes vs 64 bytes on-chain

G1 modelled both unit sizes; this doc follows its analysis and does not
re-decide the payload format (PR-3 scope):

- The v3 nullifier is natively 32 bytes, so a 64-byte on-chain unit is an
  *envelope* (room for a nullifier plus a second 32-byte field, or
  future-proofing), not the v3 wire value. What the second half would carry
  is undecided (open question OQ-1).
- If the 64-byte unit were one 512-bit PRF output truncated to 256 bits,
  preimage resistance would fall from 2^512 to 2^256 and collision
  resistance from 2^256 to 2^128; with at most 2^20 notes in the depth-20
  v3 tree, the accidental-collision probability is negligible (about 2^-89
  by the birthday bound - an estimate from the model, not a measurement),
  and targeted forgery still needs the PRF seed. The truncation (which half)
  would have to be specified.
- If the 64-byte unit packs two independent 32-byte values, "truncating" to
  32 bytes deletes a field rather than shortening one; the 32-byte column
  then assumes the on-chain unit carries the v3 nullifier alone.
- Cost scaling (G1 computed model estimates): halving the unit roughly
  halves per-nullifier vB on every carrier at batch scale, because all
  carriers are per-byte dominated there.

Default for Phase 2-a design purposes: **the on-chain unit is the 32-byte
v3 nullifier**, unless PR-3 adopts a 64-byte envelope for a stated reason.

## 3. Note commitments: hash, not Pedersen

Phase 2 commits to notes with `hash_commit_256`
(`rust/crates/mastercoin-wire/src/pq_hash.rs:726-733`):

```text
C = SHA256("Mastercoin:NoteCommit:v3" || asset_id_u32_be || amount_u64_be || blinding_32)
```

Two layout notes, stated so no builder mixes them:

- The shielded-v3 note opening (`NoteOpeningV3::commitment`,
  `shielded_v3.rs:210`) uses the same hash with a trailing-NUL domain
  (`"Mastercoin:NoteCommit:v3\0"`) and additionally binds `owner_pq_root_32`
  in the preimage. Phase 2 needs the owner-binding variant (the per-coin
  proof asserts owner binding, §1.2 item 2, and the #349 relation constrains
  it). PR-3 must pick one canonical preimage and pin it by KAT against the
  shipped function; silent duplication of the domain constant is forbidden
  (same rule as #349 §9).
- Either way the commitment is a plain SHA-256 hash: **computational binding
  reduces to collision / second-preimage resistance**, which Grover's
  algorithm only quadratically dents (256-bit hash keeps about 128-bit
  post-quantum preimage security). Hiding comes from the 256-bit blinding
  entropy (never all-zero, zeroized on drop in the shipped type).

Why not Pedersen (`C = v*H + r*G`): Pedersen binding is the discrete-log
relation between `G` and `H`. A mature Shor adversary that learns
`log_G(H)` can open any commitment to any value and forge in-pool supply
(HASH-ONLY-CRYPTO-RESILIENCE.md Tier 2 row; §6 below). Pedersen *hiding* is
unconditional and survives, but hiding without binding is useless for a
pool. The hash commitment keeps binding under Tier 3 at the cost of larger
proofs (SHA-256 in-circuit instead of a homomorphic sum) - that cost is the
Phase 2 prover/verifier budget, not a soundness hole.

## 4. What goes on-chain, what stays client-side

### 4.1 On-chain: nullifiers (and shield/unshield public amounts)

Consensus needs exactly what lets every node maintain the spent set and the
turnstile (§5):

- The **nullifiers** of every spent input (32 bytes each by the §2 default).
- For shield/unshield transactions, the **public amounts** (deposit /
  withdraw value, property id, and the L1 side of the move), in the clear -
  same visibility as any Mastercoin transfer.
- A small header/batch context (version, pool/batch framing; G1 models 8
  header bytes as an assumption - an estimate input, not a decided format).

Nothing else is consensus data. In particular, proofs, commitments of
*unspent* outputs, and Merkle paths are not re-verified by every node from
L1 data on every replay; they are verified at the point of trust (§1) and
at settlement (§7).

### 4.2 Carrier: follow G1

G1's verdict (computed model estimates, relay defaults; see
SHIELDED-PHASE2-CARRIER.md §2-§4 for the full tables and worked arithmetic):

- The ~16-19 vB-per-transfer figure (at batch 100-1,000) holds ONLY for a
  carrier priced at witness weight (1 WU/byte). The design carrier is a
  **new P2WSH witness-stack encoding class**: G1's model gives an estimated
  ~17.26 / ~16.71 vB per 64-byte nullifier at batch 100 / 1,000 (about half
  that per 32-byte nullifier). The carrier needs new parser code on every
  network (no Mastercoin parser reads witness data today) but no activation
  on signet (`WITNESS_V0_BLOCK = 0` there).
- **Fallback / small batches:** Class B (estimated ~124 vB per 64-byte
  nullifier, ~62-63 vB per 32-byte nullifier at batch scale) and Class C
  singletons (estimated ~280 vB per 64-byte nullifier). These are the only
  carriers a Mastercoin node can read on mainnet today.
- **Mainnet** would need the new parser code PLUS a Mastercoin activation of
  witness support (lifting `WITNESS_V0_BLOCK`/`WITNESS_V1_BLOCK` off
  `NEVER_ACTIVATED_BLOCK` through the normal activation path). This doc does
  not decide that activation. Until both exist, mainnet Phase 2 pays Class B
  economics (about 7x the Phase 2 budget at 64 bytes - an estimate).

Consequences adopted from G1 §5: nullifiers must be in blocks (not just
mempool) and readable under the activation heights every node enforces, or
nodes split on the spent set. The witness-DB gap (the Omni tx DB skips
`scriptWitness` on serialize, `src/omnicore/dbtransaction.cpp:48`) must be
closed by the build: the new parser defines what it stores for replays.

### 4.3 Client-side: coin data, proofs, note plaintexts

Held by the owner (and only the owner), never published:

- Note openings (`asset_id`, `amount`, `owner_pq_root`, `blinding`),
  nullifier PRF seeds, Merkle witnesses / auth paths, per-coin proofs, and
  note plaintexts for received coins.
- Note delivery (how the sender gets the opening + proof to the recipient)
  is out-of-band transport, not L1 data (§6.4 for its privacy limits).

### 4.4 Data-availability and backup consequences

- **Losing coin data loses the coin.** Without the opening the owner cannot
  prove membership or recompute the nullifier; without the PRF seed they
  cannot authorize the spend; without the predecessor proof they cannot
  build the recursion step. There is no federated `GET /transcript` to ask
  (unlike the current operator pool) and no admin recovery. Wallets MUST
  ship backup/export flows before mainnet, and MUST warn that deletion is
  destruction.
- Proofs need availability only to whoever verifies the batch they settle
  in (§1); they are not L1 DA. Nullifiers need full L1 DA: a nullifier any
  node misses is a consensus split, not a wallet glitch.
- Pruned nodes follow normal Bitcoin pruning semantics for nullifier data
  (replay from an archiver or genesis re-derives the spent set); the design
  adds no new always-online assumption beyond running a Mastercoin node.

## 5. Shield, unshield, turnstile, force-exit

### 5.1 Shield (public balance -> pool)

- A shield transaction debits the sender's L1 public balance (authenticated
  sender `vin[0]`, as for every Class C transaction) and creates one or more
  pool notes: the new commitments are appended to the note tree, and the
  per-property pool balance is credited (§5.3).
- The shield carries public amounts (property, value) in the clear; the
  note plaintexts (openings + base-case per-coin proofs) go to the recipient
  client-side. Self-shields and third-party shields are both allowed; the
  latter is just note delivery (§4.3) stapled to a deposit.

### 5.2 Unshield (pool -> public balance)

- An unshield spends pool notes (nullifiers on-chain via §4.2), proves the
  spend (per-coin proofs + authorization, §1.2), debits the per-property pool
  balance, and credits the destination's public L1 balance.
- An unshield reveals amount, property, and destination - same visibility as
  any public Mastercoin move. Fixed exit denominations (as the current bridge
  already does with `split_canonical_denominations` in `l1_bridge.rs`) are
  recommended for decorrelation; denominations are a wallet/policy choice,
  not consensus.

### 5.3 Per-property turnstile

For each `property_id`, consensus keeps `pool_balance`:

- SHIELD adds `amount`; UNSHIELD subtracts and is rejected past zero;
  in-pool transfers leave it unchanged. (Phase 0 §3; the Zcash ZIP 209
  pattern.)
- The pool can therefore never pay out more of a property than was shielded
  in. A soundness bug could move value inside the pool or drain it, but
  could not inflate public supply. Conservation is proved per bundle by the
  proof system (§1.2 item 4) and enforced over time by settlement (§7).

### 5.4 Force-exit = unshield (no operator)

Because shielded value lives in protocol state every node verifies, exit is
an ordinary Mastercoin transaction: anyone holding valid notes can unshield
without asking any operator, quorum, or relayer, with no timelock race and
no expiry. There is no custodian key, no admin freeze, and no federation
liveness assumption on the exit path. This is the quorum-death answer for
Mastercoin-native assets (contrast Phase 0 §1: in the current federation
pool, exit after the first in-pool transfer depends on the quorum, with the
quorum-death exit still open in #306).

## 6. Threat model under a quantum adversary

Reference: the four-tier survival model in
HASH-ONLY-CRYPTO-RESILIENCE.md §1 (Tier 0 today; Tier 1 slow ECC break,
hours/days per key; Tier 2 fast ECC break, seconds/minutes per key; Tier 3
post-algebraic, ECC + RSA + lattice failure). Summary of the tier table as
it applies to the shielded pool:

| Tier | Adversary | Pool-relevant breakage |
|---|---|---|
| 0 (today) | Classical | Weak randomness, nonce reuse, timing leaks only |
| 1 (slow ECC break) | Early CRQC / sub-exponential ECC advance | Exposed raw ECC pubkeys at rest (P2TR, reused addresses, static stealth keys) |
| 2 (fast ECC break) | Mature Shor CRQC | ALL ECDSA/Schnorr + Pedersen computational binding |
| 3 (post-algebraic) | CRQC + lattice cryptanalysis | Above plus ML-KEM / ML-DSA |

### 6.1 What breaks in the current secp256k1 pool

At Tier 2, the current pool's soundness fails, while its hiding does not:

- **Triptych (linkable ring proofs): BROKEN.** Discrete-log soundness; a
  Shor adversary forges membership/anonymity-set claims.
- **Bulletproofs (range proofs): BROKEN.** Discrete-log soundness; range
  enforcement (no negative / overflow values) no longer holds.
- **Pedersen commitments (`C = v*H + r*G`): BINDING BROKEN, HIDING SAFE.**
  Knowing `log_G(H)` lets the adversary open any commitment to any value
  and forge in-pool supply; hiding is information-theoretic (every value has
  some opening) so past amounts stay hidden.
- **ECDSA/Schnorr authorization (wallets, L1 moves): BROKEN** including
  in-flight mempool spends; at-rest hashed addresses (`HASH160`/`SHA-256`
  single-use) survive Tier 1 but fall in the mempool at Tier 2 once the
  pubkey is revealed.

Net effect at Tier 2: the federation pool can be minted out of thin air
inside the pool (capped at the L1 boundary by `tally.cpp` + managed-property
freeze) and L1 spends can be hijacked. This is the world Phase 2 is built for.

### 6.2 What Phase 2 relies on

Phase 2 pins soundness strictly to hash-only assumptions
(resilience doc §4.2):

- **SHA-256 / HMAC-SHA256** for commitments (§3), nullifiers (§2), Merkle
  trees, and transcripts. Grover gives at most a quadratic speedup, leaving
  256-bit preimage/MAC keys at about 128-bit post-quantum security.
- **SLH-DSA / WOTS+-Merkle** (`pq_hash.rs`) for spend authorization: pure
  hash-based signatures, zero lattice or ECC assumptions.
- **STARKs (FRI over SHA-256 commitments)** for conservation, membership,
  and nullifier-correctness proofs: transparent (no trusted setup), zero
  discrete-log assumptions.
- Explicitly NOT relied on: `secp256k1`, Ed25519/X25519 (except inside
  hybrid note-delivery envelopes, §6.4), RSA, ML-KEM/ML-DSA for soundness.

Under this pinning, Phase 2 pool soundness (no forged supply, no double
spend, no conservation break) holds through Tier 3. L1 legs of shields and
unshields still depend on Bitcoin script security and Mastercoin hygiene
rules (no P2TR parking, no address reuse) outside the pool's control.

### 6.3 What Phase 2 does NOT promise

- No protection for value already stolen at the L1 boundary by a Tier-2
  adversary (mempool hijack of an unshield's destination output is a Bitcoin
  problem, mitigated by QSB / `MCQR` pre-binding and hygiene, not by the
  pool).
- No trusted-setup ceremony exists to subvert (STARK transparency), but the
  implementing crates still need audit: an under-constrained circuit
  (unchecked byte columns, missing range checks, transcript omissions -
  the Frozen-Heart class) is a classical soundness bug, not a quantum one.
- Prover/verifier performance at pool scale is unmeasured; G1's vB model
  covers on-chain bytes, not proving time or memory.

### 6.4 Privacy limits (harvest-now-decrypt-later for note delivery)

- **On-chain metadata is public:** nullifiers, shield/unshield amounts,
  properties, and timing/correlation graph. PCD hides values and paths
  inside the pool, not the fact and size of entries and exits.
- **Note delivery is the HNDL surface.** Note plaintexts travel off-chain
  under the current hybrid envelopes (`ML-KEM-768 + X25519`, `pq_kem.rs`):
  safe at Tier 2 (ML-KEM survives Shor), degrading at Tier 3 without a PSK
  (resilience doc §4.1). Counterparties that configure a 256-bit out-of-band
  PSK (`derive_psk_hybrid_key`) keep about 128-bit quantum confidentiality
  through Tier 3; without it, a Tier-3 adversary that recorded today's
  deliveries decrypts them later. An adversary that breaks delivery learns
  amounts and recipient bindings for intercepted notes - it does NOT gain
  spending power (spend needs the recipient's PRF seed and WOTS+ keys,
  never transmitted).
- Long-term recommendation (not decided, OQ-7): default PSK or QSB-bound
  delivery for pool notes, so pool privacy does not rest on lattice
  longevity.

## 7. Relationship to the #271 v3 STARK spec (#349) and settlement (#340)

- **#349 (STARK relation) is the single-step statement; PCD is the
  recursion over it.** The #349 relation proves, in zero knowledge, exactly
  what `verify_with_openings` checks: opening/commitment correctness,
  membership, nullifier correctness, output validity, and 64-bit
  conservation for one bundle, with WOTS+ signatures verified publicly
  alongside. A per-coin PCD proof (§1) embeds that step and adds the
  recursion (input coins' proofs verify) so recipients and settlers check
  one proof per coin instead of one bundle proof per hop of history. If #349
  changes (multi-asset wire format, seed-owner binding, hash choice), the
  PCD step constraint changes with it.
- **#340 (settlement) is the time dimension PCD does not cover.**
  `shielded_v3_settlement.rs` owns the two cross-bundle duties the proof
  cannot show: spent-nullifier non-membership over time and cross-bundle
  WOTS+ `(owner_pq_root, leaf_index)` uniqueness, with a deterministic
  journal + `rollback_to` reorg semantics. In production the openings path
  (`verify_with_openings`) that #340's reference implementation uses is
  replaced by PCD proof verification at the same call boundary; the spent
  and used-leaf sets stay exactly where #340 puts them. #340 also draws the
  line this doc keeps: `verify_public_authorization` (no nullifier-derivation
  check) must never gate settlement alone.
- **#349 Q1-Q5 are inherited undecided:** multi-asset bundles (Q1),
  SHA-3/FRI diversification (Q2), in-circuit seed-owner binding (Q3),
  activation (Q4), dependency policy (Q5). OQ list below adds only Phase-2 /
  PCD-specific questions; it does not re-ask Q1-Q5 except where PCD needs
  an answer first (OQ-2, OQ-5).
- **Merge with #271 PR-3:** PR-3 is the build that turns this design plus
  #349 plus #340 into pool wire format, payload framing, and the
  32-vs-64-byte on-chain unit decision. This doc scopes PR-3; it is not PR-3.

## 8. Build options Antony has not decided (laid out, not decided)

Per the job rules, whether to reuse zkCoins code or allow outside libraries
is Antony's call. Options as they stand:

- **A. Pure std-only Rust, hand-rolled STARK.** Keeps the workspace's zero
  `crates.io` dependency rule; largest build (field arithmetic, NTT, FRI,
  SHA-256 AIR gadget from scratch - #349 §9 estimates roughly 6,000-10,000
  lines plus ~2,000 lines of tests, an estimate); slowest prover without
  optimized field code; smallest audit surface for supply-chain risk.
- **B. New crate allowed vetted outside dependencies** (field/FRI libraries;
  #349 Q5). Faster build, faster prover, inherits upstream audit status and
  supply-chain exposure. `mastercoin-wire` itself stays std-only; only the
  new prover/verifier crate takes dependencies.
- **C. Reuse zkCoins code** (whatever subset fits: gadgets, FRI, recursion).
  Least new code if the fit is good; requires a fit review (hash-only?
  recursion shape? licence? maintenance?) that has not been done. No zkCoins
  code is referenced or vendored by this doc.
- Hybrids (B for the prover, A for the consensus verifier; C gadgets inside
  a B crate) are possible and equally undecided.

This doc assumes nothing about which option is picked: §1-§7 constrain the
statement and the security properties, not the codebase.

## 9. Open questions for Antony (listed, NOT decided)

- **OQ-1. On-chain unit: 32-byte v3 nullifier or 64-byte envelope?** §2.2.
  If 64, what fills the second half? PR-3 scope; G1 models both.
- **OQ-2. PCD recursion scheme.** Native STARK recursion, IVC shape, or
  aggregation at batch submission - and its hash-only construction. Drives
  proof size and prover cost; unmeasured for every option.
- **OQ-3. Phase 2 payload format.** Header size, batch framing, encoding-class
  number and marker/tag for the witness carrier (G1 §6 items 1-2). Includes
  the feature-gate id re-check: Phase 1-a proposed 25, but 25 is reserved
  for `FEATURE_VOTING` (DAC-VOTING-DESIGN.md).
- **OQ-4. Witness parser scope.** P2WSH stack items only, or also P2TR
  script-path spends? Standardness at batch extremes? DB storage for
  witness-carried payloads (`dbtransaction.cpp:48` gap, G1 §5-§6).
- **OQ-5. Dependency policy for the prover/verifier build** (option A/B/C in
  §8; same question as #349 Q5, now gating PCD too).
- **OQ-6. Activation sequencing.** Any activation (witness support, pool
  types, network scope, `QSB_BLOCK` interplay) needs its own decision and
  job. Nothing here authorizes any activation.
- **OQ-7. Note-delivery default.** Opportunistic hybrid envelopes vs
  mandatory PSK / QSB-bound delivery for pool notes (§6.4)?
- **OQ-8. Shield/unshield policy.** Minimums, fixed denominations
  (recommended vs consensus), per-block verification caps (Phase 0 §4 needs
  a Phase-2 number from STARK verifier benchmarks, unmeasured), rate limits.

---

*Deliverable of job muse/shielded-phase2-a-design. Doc only: no code was
written, no activation changed, no merge, no PR opened by the author. QA
verdicts belong to Muse.*

