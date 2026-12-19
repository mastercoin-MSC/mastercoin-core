# Parser-level WOTS+ spent-leaf registry (design)

**DESIGN — not built, not activated, not audited.**

**Status:** Design only, written 17 Dec 2026 as a follow-on to #271
([HASH-ONLY-CRYPTO-RESILIENCE.md](../HASH-ONLY-CRYPTO-RESILIENCE.md)) at
maintainer direction. Nothing in this document is implemented unless a line
cites a file that exists on `main` today. Every new consensus surface
specified here is parked at `NEVER_ACTIVATED_BLOCK`; this document proposes,
it does not activate. Size and volume figures are computed estimates and are
labelled as such. QA owner for any later implementation: Muse.

**Scope:** WOTS+ authorizations verified by the Mastercoin layer parser
(`HashMerkle` / `WOTS+-SHA256`, `rust/crates/mastercoin-wire/src/pq_hash.rs`)
in Mastercoin-layer transactions — today that means the shielded v3 wire
format (`rust/crates/mastercoin-wire/src/shielded_v3.rs`), and tomorrow any
consensus transaction type that carries a `HashMerkleSignature`. L1 QSB
HORS material (`src/omnicore/qsb/`) is explicitly out of scope: Bitcoin
Script verifies it and the layer parser never sees it (§5.3, §6).

---

## 1. Problem and registry semantics

### 1.1 The failure this closes

A WOTS+ key signs exactly once. Signing two different messages under one
WOTS+ leaf publishes intermediate points on every hash chain
(`w = 16`, `len = 67` chains in `mastercoin-wire::pq_hash`), and an
attacker who holds both signatures can forge signatures on a growing set
of further messages (RFC 8391 §4.3; NIST SP 800-208 §1 makes the same
point for all stateful hash-based schemes). The `HashMerkleKeypair` in
`pq_hash.rs` tracks a monotonic `next_leaf` cursor in memory
(`sign_next`, `pq_hash.rs:638`), and `WotsPlusSecretKey::sign_once`
latches a single in-memory key object — but neither survives the three
ordinary wallet accidents:

1. **Lost state.** The wallet file holding `next_leaf` is deleted or
   corrupted; the seed (backed up, as seeds are) re-derives the tree at
   leaf 0.
2. **Stale restore.** A backup taken at leaf *k* is restored after the
   live wallet has signed past *k*.
3. **Duplicated state.** Two running copies of one wallet (cloned VM,
   restored snapshot, hot spare) each sign with the same next leaf.

Each accident silently reuses a leaf. Nothing about the reuse is visible
to the signer, and the damage — a forgeable leaf — is permanent. The
Wave 1 mitigation in #271 is wallet-side persisted state (reserve-ahead
counters so a crash wastes leaves instead of reusing them). That reduces
the accident rate; it cannot eliminate it, because the state being
protected and the state being lost are the same file.

On raw Bitcoin this is unfixable: Bitcoin Script has no memory. Inside
the Mastercoin layer, the parser *is* the ledger — every node already
replays every layer transaction in Bitcoin block order and derives all
balances from that replay (`src/omnicore/tally.cpp`). A ledger can
remember which leaves it has seen. The shielded v3 wire layer already
names this duty and assigns it to a settlement layer that does not yet
exist:

> "cross-bundle leaf reuse is prevented by wallet `sign_next` state and
> must be tracked at settlement by recording used
> `(owner_pq_root, leaf_index)` pairs."
> — `shielded_v3.rs:734-735` (see also
> [HASH-ONLY-CRYPTO-RESILIENCE.md](../HASH-ONLY-CRYPTO-RESILIENCE.md) §4.2)

This document specifies that settlement-layer tracking as consensus
state.

### 1.2 What is recorded

One registry entry per consumed WOTS+ leaf:

```text
key:   owner_pq_root (32 B) || leaf_index (u32, big-endian)     -- 36 B
value: block_height (u32, big-endian)                           --  4 B
```

Granularity is the exact `(owner_pq_root, leaf_index)` pair from
`shielded_v3.rs`, for three reasons:

- **It identifies the one-time key.** `owner_pq_root` is the 32-byte
  `HashMerkle` Merkle root; each leaf's WOTS+ public-key digest is
  computed under the tree's `pub_seed` and committed into that root
  (`compute_wots_pk_digest`, `pq_hash.rs:256`). Two different
  `pub_seed` values cannot produce the same root except by SHA-256
  collision, so `(root, leaf_index)` names one WOTS+ key exactly. The
  signature itself carries `height` and `leaf_index`
  (`HashMerkleSignature`, `pq_hash.rs:450-459`), so the parser needs no
  new wire data to form the key.
- **It tolerates non-sequential signing.** A per-root high-water counter
  ("leaves below *n* are spent") would be 36 fewer bytes per root but
  would invalidate legitimate out-of-order spends — two devices sharing
  a tree by disjoint leaf ranges, or a wallet that reserved leaves
  ahead and crashed. The exact-pair set accepts any unused leaf in any
  order, which is also what makes wallet resync after a restore
  well-defined (§5.4).
- **It is the nullifier shape.** An insert-only set of fixed-size keys
  with membership-implies-invalid is the mechanism §2 reuses.

The value is only the height at which the leaf was consumed. Height is
required for rollback (§3.1). The consuming txid is deliberately *not*
stored: it is derivable from the transaction list database
(`pDbTransactionList`) and storing it would add 32 B per entry to
permanent state for diagnostic convenience.

Only stateful-scheme authorizations are recorded. SLH-DSA roots
(MCQR scheme `0x02`, reserved in `pq_hash.rs:814-815`) are never
registered: SLH-DSA is stateless and leaf reuse is safe by construction
(§5.1). QSB commitments (scheme `0x03`) are never registered either —
they do not reach this parser (§5.3).

### 1.3 Where it lives

The registry is C++ consensus state in `src/omnicore/`, next to the
parser that must consult it — the Rust crates are the wire/reference
layer, but layer validity is decided in `src/omnicore/` today and this
design does not move that boundary (AGENTS.md rule 4 reserves Rust for
new *components*; a parse rule is not a component).

Storage follows the existing LevelDB pattern: a new `COmniDB` subclass
on the `dbbase.h` template (working name `COmniWotsLeafDB`, files
`dbwotsleaf.{h,cpp}`, database directory `wotsleafdb` beside
`txlistdb` and friends). LevelDB gives the three properties the
registry needs from storage: point lookup per authorization during
parse, ordered iteration for the consensus hash (§3.3), and its own
on-disk persistence across restarts. No new flat-file `FILETYPES`
entry in `persistence.h` is needed; like the other LevelDBs, the
registry is rebuilt or rewound through the mechanisms in §3.1 rather
than through the in-memory-state files.

Membership testing needs no in-memory copy: a LevelDB `Get` per
authorization is the same cost class as the `pDbSpInfo->getSP` lookups
the parser already performs. An implementation may add a non-consensus
negative cache (e.g. a Bloom filter that can only short-circuit
"definitely absent"), but consensus behaviour must be identical with
the cache disabled.

### 1.4 The parse rule

For every Mastercoin transaction processed at or after the activation
height (§7) that carries one or more `HashMerkleSignature`
authorizations, the parser applies these steps in Bitcoin block and
transaction order, exactly where the transaction's other validity
checks run:

1. **Verify first.** Each signature is verified against its claimed
   `owner_pq_root` exactly as today
   (`verify_hash_merkle_signature`). A transaction with any invalid
   signature is invalid and inserts nothing. This ordering is a
   security requirement, not a tidy-up: if unverified signatures could
   insert entries, anyone could burn a victim's leaves with garbage
   signatures and grief every root on the layer.
2. **Check membership.** Every `(owner_pq_root, leaf_index)` pair in
   the transaction must be absent from the registry, and the pairs
   within the transaction must be pairwise distinct. (Intra-bundle
   distinctness is already enforced at the wire layer,
   `shielded_v3.rs:17-18`; the parser check makes it consensus.)
   Any hit makes the whole transaction invalid — recorded as invalid
   with no balance, note, or registry change, like every other invalid
   Mastercoin transaction.
3. **Insert atomically on application.** If, and only if, the
   transaction is otherwise valid and applied, all of its pairs are
   inserted with the current block height, as part of the same state
   transition that moves the balances. All-or-none: a transaction that
   fails any later check (insufficient balance, bad proof, spent
   nullifier) inserts nothing, so a failed spend never consumes a
   leaf.
4. **Fail closed.** If the registry database cannot be read or fails
   its consistency check at startup, the node must not process gated
   transactions against a guessed-empty registry. It follows the
   existing "inconsistent state forces reparse" path
   (`nWaterlineBlock = -1`, `omnicore.cpp:1621-1626`) — rebuild from
   the chain, which is always possible because the registry is fully
   derived from confirmed transactions at or after activation.

Two consequences are worth stating plainly. First, *first in block
order wins*: if two conflicting spends of one leaf land in the same
block, the earlier transaction consumes the leaf and the later one is
invalid — the same rule the layer already applies to double-spends of
a balance. Second, the registry sees only *confirmed* transactions.
The layer has no mempool validity of its own, so two conflicting
unconfirmed spends are both "pending" until one confirms; wallets
must not chain unconfirmed leaf spends (§5.4).

---

## 2. Relation to the shielded nullifier registry

The job of this section is to reuse, not reinvent. There are two
nullifier sets on `main` today and one designed:

- **Wire layer (exists).** `ShieldedV3Bundle::verify_public_authorization`
  and `verify_with_openings` take `spent_nullifiers: &BTreeSet<[u8; 32]>`
  as a parameter (`shielded_v3.rs:737-763`). The crate defines the
  check; the set itself is somebody else's problem — by design.
- **Federation pool (exists, signet/prototype).** `pool_server.rs`
  holds `nullifiers: BTreeSet<[u8; 33]>` in operator memory
  (`pool_server.rs:197`), rebuilt from the federation transcript. Data
  availability depends on the operators
  ([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §1).
- **Consensus pool (designed, not built).**
  [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §2.2 moves
  that set into every node's consensus state: "every node verifies
  the proof against the pool's note list, rejects any nullifier
  already spent, records the nullifiers."

The leaf registry is specified as **the same mechanism class as the
consensus-pool nullifier registry**: an insert-only set of fixed-size
keys in a LevelDB `COmniDB`, checked during parse, inserted atomically
with transaction application, persisted by LevelDB itself, rewound on
reorg by block height (§3.1), fully re-derivable by reparse, and
committed by the consensus hash (§3.3). An implementation of either
registry should share the storage/rollback scaffolding with the other;
whichever lands first should be written so the second is a new key
type, not a new subsystem.

Where the leaf registry **differs**, and why:

| Aspect | Nullifier registry | WOTS+ leaf registry |
| --- | --- | --- |
| Key | 32 B PRF output (`derive_nullifier_v3`), unlinkable to the note | 36 B `(root, leaf_index)`, public already — both fields sit in the signature |
| What reuse would mean | The same note spent twice: value created from nothing inside the pool | The same one-time key used twice: the key degrades toward forgeable |
| Protected asset | Pool solvency (bounded by the per-property turnstile, SHIELDED-CONSENSUS-POOL §3) | Future spend authority of one root; no balance is directly at risk |
| Entries per object | Exactly 1 per note, ever | Up to 2^h per root (`h ≤ 10`, so ≤ 1,024) |
| Privacy sensitivity | The set must not link spends to notes; key design is cryptographic | None: the registry publishes nothing the confirmed transaction did not already publish |
| Who can create entries | Holder of the note's nullifier PRF seed | Holder of a valid signature under that leaf — hence verify-then-insert (§1.4 step 1) |

The last row is the one real mechanism difference. A nullifier is
self-authenticating: producing it requires the note secret. A leaf
key `(root, leaf_index)` is just two public numbers, so the right to
insert it must come from the verified signature in the same
transaction. Everything else — storage, rollback, persistence,
hashing — is shared.

---

## 3. Chain-state correctness

### 3.1 Reorg and rollback

Omni state does not roll back by per-transaction undo. On a block
disconnect, `COmniValidationInterface::BlockDisconnected` sets
`disconnectInitiated`, and the next `BeginProcessTx` calls
`RewindDBsState` (`validationinterface.cpp:159-213`), which either

- wipes all state and reparses from genesis (`clear_all_state()`), or
- restores the persisted in-memory state at its waterline block
  (`LoadMostRelevantInMemoryState`), deletes database records above
  `best_state_block + 1` in every LevelDB
  (`pDbStoList->deleteAboveBlock`, `pDbSpInfo->deleteSPAboveBlock`,
  `pDbFeeCache->RollBackCache`, `pDbNFT->RollBackAboveBlock`, …), then
  `SyncToTip` reparses forward along the new chain.

The registry plugs into exactly these two paths, which is the precise
sense in which its entries "unwind exactly like balances":

1. **`RollBackAboveBlock(block)` on `COmniWotsLeafDB`**, called from
   `RewindDBsState` alongside the existing calls: delete every entry
   whose stored height is `≥ block`. Because the key is ordered by
   `(root, leaf)`, not by height, this is a full-scan delete —
   the same shape as `COmniFeeHistory::RollBackHistory`
   (`dbfees.cpp:313`). Reorgs are rare and shallow in practice; an
   O(registry) scan on rewind is acceptable, and §9 records a
   height-indexed secondary key as a possible optimisation, not a
   requirement.
2. **`clear_all_state()` empties the registry** (delete all entries),
   matching `ClearFreezeState` and friends (`omnicore.cpp:342`).
   The forward reparse then re-derives every entry from the chain.
3. **Forward reparse re-inserts deterministically.** `SyncToTip`
   replays `ProcessTransaction` in block order; the parse rule of
   §1.4 re-fires identically, so the registry after a rewind-and-
   resync equals the registry of a node that only ever saw the new
   chain.

One behaviour must be explicit because it looks surprising: **a leaf
consumed in a disconnected block becomes unconsumed again**, and the
same leaf may validly authorize a (possibly different) transaction on
the replacement chain. That is correct. The disconnected spend never
happened as far as the layer is concerned — the same is already true
of balances and would be true of consensus-pool nullifiers. The
cryptographic caveat is real but bounded: if the disconnected
transaction was publicly broadcast, its signature exists outside the
chain, and if the replacement spend signs a *different* message with
the same leaf, both signatures together degrade that leaf (§6). The
registry cannot prevent off-chain signature leakage; what it
guarantees is that on the canonical chain, at most one spend per leaf
ever takes effect. Wallets that re-spend after a reorg should prefer
re-broadcasting the identical transaction or moving to a fresh leaf
(§5.4).

### 3.2 Replay determinism

The registry is a pure function of (a) the activation height and (b)
the ordered sequence of confirmed, valid, gated transactions. It has
no other inputs: no wall-clock, no local configuration, no mempool
state. Two nodes that parse the same chain therefore hold byte-equal
registries at every height, including across rewinds (§3.1) and full
reparses. This is the same determinism argument the tally map relies
on, and it is what makes the Stage 0 replay-oracle check (repo ground
rule for activation) applicable unchanged.

### 3.3 Consensus state hash

New consensus state that the state hash does not commit to is state
two nodes can disagree on silently. `GetConsensusHash()`
(`consensushash.cpp:174`) currently hashes sorted string encodings of
balances (Stage 1), DEx offers/accepts (Stages 2–3), MetaDEx trades
(Stage 4), crowdsales (Stage 5), properties (Stage 6), and — gated
behind `FEATURE_PEGGED` — pegged-property state (Stage 7,
`consensushash.cpp:296-331`).

The registry gets a **Stage 8**, following the Stage 7 precedent
exactly:

- Included **only** when `IsFeatureActivated(FEATURE_WOTS_LEAF_REGISTRY,
  GetHeight())` — so before activation the consensus hash is bit-for-
  bit unchanged and every existing checkpoint and oracle hash stays
  valid.
- Each entry contributes one line, `"<root_hex>|<leaf_index>"`,
  fed to the hasher in ascending `(root, leaf_index)` order — which
  is LevelDB's natural iteration order for the §1.2 key encoding, so
  no sort is needed.
- Height is *excluded* from the hash line deliberately: the consensus
  fact is *which leaves are spent at this tip*, and two nodes at the
  same tip always agree on the height an entry was inserted (it is
  determined by the chain), so including it would add bytes without
  adding discrimination. (If a future checkpoint format wants
  height-bound commitments, that is a hash-format change for its own
  design.)

Cost honesty: Stage 8 makes one `GetConsensusHash()` call
O(registry size). That matches the existing story — Stage 1 is already
O(all balances), the hash is computed at checkpoint blocks and on RPC
request (`omni_getconsensushash`, via `ShouldConsensusHashBlock`),
never per transaction — and §4 sizes the registry so the linear scan
stays in the same practical class as Stage 1 for plausible volumes.
An incremental/Merkleised commitment would be asymptotically nicer
and is explicitly *not* proposed here: it would be a second state-
commitment design inside a codebase that has one, and the gap it
closes (hash latency at checkpoint blocks) is not load-bearing at
the volumes in §4.2. That is the named gap; it is a performance
ceiling, not a correctness hole.

---

## 4. Growth bounds

### 4.1 Entry cost

- **Entries per spend:** 1 per `HashMerkleSignature` authorization.
  A shielded v3 bundle carries at most `MAX_SHIELDED_V3_INPUTS = 8`
  inputs (`shielded_v3.rs:50`), so at most 8 entries per bundle
  transaction; a single-signature authorization creates 1.
- **Bytes per entry (estimate):** 36 B key + 4 B value = 40 B payload.
  LevelDB adds per-record framing (sequence/type byte, varint lengths,
  block restart overhead) and random 32-byte roots do not compress, so
  budget **≈ 55–65 B per entry on disk**; the tables below use 60 B.
  This is a computed estimate from the key/value sizes, not a
  measurement; an implementation should measure it and update this
  section.

### 4.2 Projected size (estimates)

By total entries ever created (entries are never deleted except by
reorg rewind of not-yet-final blocks):

| Total WOTS+ spends | Registry size @ ~60 B/entry |
| ---: | ---: |
| 100,000 | ~6 MB |
| 1,000,000 | ~60 MB |
| 10,000,000 | ~600 MB |
| 100,000,000 | ~6 GB |

By sustained spend rate (1 authorization per spend):

| Spends/day | Entries/year | Growth/year |
| ---: | ---: | ---: |
| 100 | 36,500 | ~2 MB |
| 1,000 | 365,000 | ~22 MB |
| 10,000 | 3,650,000 | ~220 MB |
| 100,000 | 36,500,000 | ~2.2 GB |

For scale, 100,000 layer spends/day would itself require roughly
100,000 confirmed Bitcoin transactions/day carrying them — a
substantial fraction of total Bitcoin throughput, each paying Bitcoin
fees. The fee market, not the registry, is the binding constraint at
every plausible volume; the registry's growth is the honest tail cost
of whatever volume actually occurs.

### 4.3 Pruning: mostly impossible, and here is exactly why

**Entry-level pruning is impossible without weakening the
guarantee.** A `HashMerkle` root has no expiry: any unspent leaf
under it stays spendable forever, and any *spent* leaf must stay
recognised as spent forever. Deleting an entry makes that leaf
acceptable again, and an attacker who archived the leaf's first
signature (it was in a public Bitcoin transaction) now holds one
signature toward a forgery instead of zero. A pruned registry is a
forgery window with a timer. There is no checkpoint trick around
this: checkpointing (snapshot distribution, state backup — see
[state-backup.md](../state-backup.md)) changes *how a new node
obtains* the set, never *whether every validating node needs the
whole set*.

Two narrower compactions are safe in principle and are **not**
specified in v1, recorded here so the decision is visible:

1. **Root-exhaustion collapse.** When all 2^h leaves of a root are
   spent (`h` is in the signature, §1.2), the ≤ 1,024 per-leaf
   entries could collapse into one "root retired" marker that
   rejects every leaf under that root. Saving: up to ~60 KB per
   exhausted root. Blocker: rollback. `RollBackAboveBlock` would
   have to *un-collapse* a marker created in a disconnected block
   back into the exact pre-collapse entry set, which the marker
   alone does not record. Safe variants exist (retain per-entry
   heights under the marker; or rebuild-by-reparse on any rewind
   crossing a collapse) but each adds consensus-path complexity to
   save disk that §4.2 shows is not yet scarce. Revisit if measured
   sizes ever justify it.
2. **Voluntary root retirement.** A transaction type by which a
   root's owner retires the root early (prove control with any
   unspent leaf, mark all leaves spent) enables the same collapse
   before exhaustion. It needs its own type number and its own
   design; noted as future work in §9.

What is *not* on the table: state rent, expiry windows, or
probabilistic membership as the consensus check. Each reintroduces
exactly the silent-reuse failure the registry exists to close.

So the honest cost statement is: **the registry grows monotonically
at ~60 B per stateful-WOTS+ authorization, forever, on every full
node.** §5 is how that stays acceptable: stateful WOTS+ is the
opt-in high-frequency scheme, and the default for long-lived value
needs no registry at all.

---

## 5. Key-policy split and migration

### 5.1 The two schemes

| | Stateful `HashMerkle` (WOTS+-SHA256) | Stateless SLH-DSA-SHA2-128s |
| --- | --- | --- |
| Status on `main` | Implemented (`pq_hash.rs`); MCQR scheme `0x01` | Reserved only (MCQR scheme `0x02`, `pq_hash.rs:814-815`); no implementation yet |
| Signature size | 2,309 B @ h=4 … 2,501 B @ h=10 (HASH-ONLY §3.2) | 7,856 B (FIPS 205) |
| Signatures per root | ≤ 1,024, each leaf once | Practically unbounded; reuse-safe |
| State to protect | `next_leaf` — loss/duplication is the hazard of §1.1 | None beyond the seed |
| Registry needed | **Yes — this document** | No, by construction |

### 5.2 Recommended default split

- **Cold / long-lived / rarely-signed value → SLH-DSA by default**
  (once implemented): vault reserves, issuer authority roots, MCQR
  emergency-recovery bindings, any key whose wallet is expected to be
  restored from backup, cloned, or split across signers. The 3×
  signature size is irrelevant at a few signatures per year, and the
  complete absence of signing state removes the §1.1 hazard class
  instead of managing it. Until SLH-DSA ships in `pq_hash`, cold
  value that must be hash-only today has only `HashMerkle`; for that
  interim period the registry plus §5.4 resync is the mitigation,
  and roots intended to be cold should use small trees (small `h`)
  to bound both resync scans and worst-case entries per root.
- **Hot / high-frequency value → stateful `HashMerkle` under the
  registry:** shielded v3 note spends (up to 8 authorizations per
  bundle, where 2.5 KB vs 7.9 KB per input is a real per-transaction
  cost difference on a size-constrained carrier —
  [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §5),
  hot-wallet layer sends, and any single-device signer that signs
  often enough that the wallet process itself is continuously alive
  to hold the counter. The registry converts the remaining accident
  (stale restore, cloned wallet) from "silent key compromise" into
  "transaction rejected; resync and retry with a fresh leaf" — a
  liveness hiccup, not a loss.
- **One root, one job.** A root used under the registry must not also
  authorize anything the parser cannot see (WoT attestations,
  MCQR claims, other networks — §6). Wallets should derive separate
  roots per application domain and per network. `pq_hash` roots are
  application-agnostic today, so this is a wallet-policy rule until
  a future derivation change can enforce it structurally; the
  design records it as a requirement on wallet implementations,
  not on the parser, because the parser cannot observe the other
  uses.

### 5.3 What happens to the Wave 1 wallet-state approach

**Kept — demoted from sole protection to defence-in-depth, and still
required on every path the registry does not cover.** Specifically:

1. **Layer spends: registry primary, wallet state secondary.** The
   wallet must still persist `next_leaf` with reserve-ahead
   semantics, because the registry can only reject a reuse *after*
   the wallet has already signed twice — and the second signature,
   sitting in a public Bitcoin transaction that the layer marks
   invalid, still leaks WOTS+ chain points to anyone watching
   (§6). The registry stops the reused leaf from ever *taking
   effect* on the layer, including forged third spends, because the
   leaf is in the set. But "never sign twice" remains the wallet's
   first job; the registry is what makes failing at it survivable
   instead of catastrophic.
2. **L1 QSB HORS: wallet state still the *only* protection.** QSB
   spends are Bitcoin Script spends (`src/omnicore/qsb/`,
   `HORSKeyMaterial`); no layer parser is involved and no registry
   can exist there. Nothing in this design changes QSB key
   management, and QSB material must never share derivation state
   assumptions with layer roots.
3. **Off-chain and indexer-verified uses: unchanged.** WoT
   attestations (`mastercoin-escrow::wot_pq`, which already tracks
   consumed `(pq_root, leaf_index)` pairs locally) and MCQR
   emergency claims (`omni_verifypqclaim`, indexer-side) keep their
   own tracking. The consensus registry neither feeds nor replaces
   them (§5.2, "one root, one job" is what keeps this sound).

### 5.4 Wallet resync (new behaviour the registry enables)

The registry gives a restored wallet something it has never had: an
authoritative answer to "which of my leaves are already burned?"
Implementation work (wallet-side, non-consensus) should add a
read-only RPC — working name `omni_getwotsleaves "<root_hex>"`,
returning the sorted spent `leaf_index` list for a root (a range
scan on the §1.2 key prefix) — and wallets should, on restore or
first use of a root:

1. Fetch the spent-leaf list for the root from a full node.
2. Set local state to skip every registered leaf (not merely
   `max + 1`: leaves need not have been spent sequentially).
3. Never sign with a leaf unless local state *and*, when online,
   the registry both show it unspent; after a reorg, re-broadcast
   the identical transaction or advance to a fresh leaf rather
   than re-signing a different message with the unwound leaf
   (§3.1).
4. Treat a registry-rejected spend as a resync trigger, not an
   error to retry blindly.

A wallet that cannot reach a node must fall back to its persisted
reserve-ahead state alone — i.e. exactly today's Wave 1 behaviour.
The registry strictly improves on it whenever a node is reachable;
it never becomes a hard dependency for signing.

---

## 6. Residue statement — what this does not fix

Named precisely, so nobody over-claims this design later:

1. **Endpoint compromise.** The registry authenticates *leaves*, not
   *people*. Whoever holds the seed can sign; the first valid spend
   of a leaf in block order wins, and the registry will faithfully
   reject the legitimate owner's later spend of the same leaf. Key
   theft, malware signing, and coerced signing are untouched.
2. **The leak precedes the rejection.** If a wallet does sign two
   different messages with one leaf, both signatures are public the
   moment the second Bitcoin transaction is broadcast — even though
   the layer marks it invalid and no value moves. The registry
   guarantees no *layer* spend can exploit the degraded leaf (the
   leaf is spent in the set, so forged layer spends are rejected
   too). It cannot un-publish the chain points, so any *non-layer*
   verifier still trusting that leaf is exposed — another reason
   for §5.2's one-root-one-job rule.
3. **Pre-activation history.** The registry starts empty at the
   activation height (§7). Leaves reused before activation stay
   degraded; their first post-activation use registers normally and
   their second is rejected, but nothing retroactively restores
   them. There is no backfill: pre-activation authorizations were
   not gated consensus objects, and pretending to reconstruct them
   from wire-layer artifacts would import non-consensus data into
   consensus state.
4. **Non-layer uses of the same root.** QSB HORS spends (§5.3),
   WoT attestations, MCQR emergency claims, and spends on other
   networks (testnet/signet/regtest registries are independent,
   even though shielded v3 sighashes bind `network_id`) neither
   consult nor populate this registry. Cross-domain reuse of one
   root reintroduces §1.1 in full. Mitigation is wallet policy
   (§5.2); the parser cannot see these uses and this design does
   not pretend otherwise.
5. **Reorg-window leakage.** As in §3.1: a spend unwound by a reorg
   frees its leaf on-chain, but its signature may already be
   archived off-chain. Deep-reorg adversaries gain nothing beyond
   signatures of spends they could already observe in the mempool,
   but the registry's guarantee is exactly "one effective spend
   per leaf on the canonical chain" — not "one signature per leaf
   exists in the world."
6. **Availability and exhaustion griefing — bounded, not zero.**
   Nobody can burn another user's leaves (verify-then-insert,
   §1.4). An owner can exhaust their own root (≤ 1,024 leaves);
   recovery is rotating to a fresh root, which is a wallet/
   application concern (e.g. a new MCQR binding) outside this
   design. Registry growth griefing costs the griefer one
   confirmed, fee-paying Bitcoin transaction per ≤ 8 entries
   (~60 B each) — the Bitcoin fee market prices this far above
   the disk it consumes.
7. **Cryptography failure.** If SHA-256 falls, WOTS+, the nullifier
   PRF, the note commitments, and this registry's keys all fall
   together. That is the accepted Tier-3 bet of
   [HASH-ONLY-CRYPTO-RESILIENCE.md](../HASH-ONLY-CRYPTO-RESILIENCE.md)
   §1, restated here so the registry is not mistaken for an
   independent line of defence.

---

## 7. Activation

- **Feature gate:** `FEATURE_WOTS_LEAF_REGISTRY`, next free ID after
  the specified-but-unbuilt `FEATURE_SAVINGS = 23`,
  `FEATURE_RATELIMIT = 24` and `FEATURE_VOTING = 25` — i.e. **26,
  provisional**, to be entered in the §3.1 registry of
  [MASTERCOIN-SPEC.md](../MASTERCOIN-SPEC.md) when an implementation
  is specified. Height parameter `MSC_WOTS_LEAF_REGISTRY_BLOCK =
  NEVER_ACTIVATED_BLOCK` in `rules.cpp` on every network, per repo
  ground rule 1. No new transaction type is required by this design:
  it is a parse rule over authorizations that future gated types
  (shielded v3 consensus types, [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)
  §2) will carry. If a PQ-authorized plain send is ever specified,
  it falls under this rule automatically.
- **Pre-activation behaviour:** nothing. No checks, no inserts, empty
  database, consensus hash unchanged (§3.3). A node may create the
  empty `wotsleafdb` directory ahead of activation; it must not
  populate it from pre-activation transactions (§6.3).
- **Coupling:** activating this gate before any transaction type
  actually carries `HashMerkleSignature` authorizations to the
  parser would be harmless but vacuous. The natural order is:
  implement parked → Stage 0 replay-oracle verification → activate
  together with, or before, the first gated type that needs it, at
  a height set in a separate explicit maintainer change. The
  registry must never activate *after* such a type: there must be
  no window in which layer WOTS+ spends are valid but untracked.

## 8. Coordination with the #306 force-exit work

Coordination is at the level of shared assumptions only; this design
does not touch `design/306-force-exit-complete` (PR #383) and has no
dependency on it in either direction. The shared assumptions are:

1. **Uniqueness belongs in protocol state, not operator state.**
   PR #383's bound `(vault, nullifier)` double-claim exclusion and
   this registry's `(root, leaf_index)` exclusion are the same
   check-then-insert shape over consensus-visible sets (§2). If the
   consensus pool lands, all three sets should share one storage/
   rollback scaffolding.
2. **PQ-authorized exits inherit this registry.** If a future
   force-exit or vault-claim path is authorized by a `HashMerkle`
   signature inside a layer transaction, its leaves are ordinary
   entries here — no special case. If the exit path is a raw
   Bitcoin Script spend (as PR #383's CLTV vault path is), it is
   outside this registry for the same reason QSB is (§5.3), and its
   one-time material needs its own story in that design.

## 9. Implementation outline, tests, open decisions

**Outline (for the later implementation PR, not this one):**
`dbwotsleaf.{h,cpp}` (`COmniWotsLeafDB`: `IsLeafSpent`, `RecordLeaf`,
`RollBackAboveBlock`, iteration for Stage 8; a height-indexed
secondary key only if rewind scans ever measure as a problem,
§3.1); gate constant in
`rules.h`/`rules.cpp`; check-and-insert hooks in the gated
transactions' `logicMath`/interpretation path; `RewindDBsState` and
`clear_all_state()` hooks (§3.1); Stage 8 in `consensushash.cpp`
(§3.3); read-only `omni_getwotsleaves` RPC (§5.4); mirror the same
check in the Rust reference caller so `mastercoin-wire` tests can
exercise registry rejection end-to-end. Effort estimate: small —
the mechanism is deliberately a clone of shipped patterns; the
review surface is the parse-rule ordering (§1.4), not the storage.

**Minimum test set an implementation must ship:** (a) authorizes
once, second use of the leaf invalid, different leaf of same root
valid; (b) invalid signature inserts nothing (the griefing case,
§1.4 step 1); (c) transaction invalid for an unrelated reason
inserts nothing (step 3); (d) two uses in one block — first wins;
(e) reorg: spend in disconnected block frees the leaf, re-spend on
the new chain valid, registry equal to a fresh-reparse node; (f)
full reparse from genesis reproduces the registry and the Stage 8
consensus hash; (g) pre-activation chain: consensus hash identical
to today's oracle at every checkpoint; (h) a parser fuzz target
covering malformed `leaf_index`/height bytes at the gate boundary.

**Open decisions for the maintainer** (this document takes no
position that binds): (1) confirm feature ID 26 and the
`FEATURE_WOTS_LEAF_REGISTRY` naming; (2) whether `omni_getwotsleaves`
should be gated behind the same feature for activation symmetry or
shipped as a harmless read-only RPC earlier; (3) whether the
voluntary root-retirement type (§4.3) is worth specifying now or
only when measured registry size argues for it; (4) activation
pairing — with the shielded-consensus types, or with an earlier
PQ-authorized send if one is specified first (§7).

---

*DESIGN — not built, not activated, not audited.*



