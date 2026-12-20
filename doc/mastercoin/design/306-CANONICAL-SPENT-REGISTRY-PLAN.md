# #306 — Canonical spent-registry fix: design + implementation plan

**Status: PLAN ONLY. No code in this document's change. NOT BUILT / NOT TESTED.**
**Evidence base:** Fast Lane verification job 20261219-1745 (slices 1–4), re-verified
line-by-line for this plan against the two refs below. Where this plan and the job
brief disagree on a fact, the code at the pinned refs wins and the difference is
flagged inline.

| Ref | Commit | Role |
|---|---|---|
| `origin/main` | `084df34991` | merged, shipped state |
| `origin/muse/20261219-1405-306-production-wiring` ("PR #530 line") | `5fd27f9ef6` | unmerged production-wiring branch |

**Exposure statement (read first).** The defect below is **not a live exposure**.
On `origin/main` the force-exit module is a standalone library
(`rust/crates/mastercoin-shielded/src/exit_l1.rs:3` — "PR #416 shipped `force_exit`
as a standalone library") and `pool_server.rs` has **zero** force-exit contact:
no `force_exit` reference, no `is_note_spent`, no binding route (verified by grep
over the whole `rust/` tree at `084df34991`). On the PR #530 line the wiring exists
but is parked by default (`force_exit: None` at pool construction,
`pool_server.rs:270` @530; routes fall through to 404 unless an operator set is
configured, `:1502-1504` @530). Activation is parked. This is therefore a
**fix-before-wiring** defect, and it is also the **top #306 construction item**:
no #306 production wiring (PR #530 line or any successor) merges until the
canonical attack test in §5 passes. That ordering is the 1745 verdict line and
this plan is built on it.

**Binding constraint — DB-1 as ruled (Antony, 19 Dec 2026).** A transfer IS a
rotation: a note changes hands only when an L1 rotation confirms into a fresh
vault naming the recipient, with the #494 rebind applied; transfers are
provisional until that rotation confirms (batchable per epoch). Everything in §2
serves that flow. The in-layer-finality model (M2 transfer final in-pool, binding
reconciled later) is ruled out and is not planned for.

---

## 1. Problem statement

### 1.1 Three nullifier families, two registries, no bridge

There are **three** distinct "nullifier" derivations in play. Two of them guard
the two spend paths that must exclude each other; the third is a bystander this
plan explicitly fences off.

1. **Exit pair-nullifier (public).** `derive_nullifier` in
   `rust/crates/mastercoin-shielded/src/force_exit.rs:557` @main:
   `H(note_commitment[33] || vault_tx_hash || vout_be)` — a plain hash of the
   **public** note commitment and the **public** vault outpoint. Anyone can
   compute it. `ExitLedger` (`force_exit.rs:1505-1515` @main) keeps its own
   `spent_nullifiers: BTreeSet<[u8;32]>` and `spent_notes: BTreeSet<[u8;33]>`,
   written only by `mark_spent` (`:1540`) via `import_confirmed_exit` (`:1579`)
   or the module-private `record_mined_exit` (`:1604`).

2. **Pool key image (secret-derived).** The pool spend path in
   `pool_server.rs` checks `inp.nullifier` for `ShieldedTransferM2` inputs —
   a 33-byte Triptych key image (`DecoyInputM2.nullifier: [u8;33]`,
   `shielded_m2.rs:32` @main), computed as
   `compute_triptych_nullifier(note_sk) = note_sk.inv() * generator_u()`
   (`triptych.rs:45` @main) from the holder's **secret** note spend key. The
   pool keeps its own `self.nullifiers` / `self.pending_nullifiers` sets
   (`pool_server.rs:358-362, 389-393` @main).

   *Correction to the brief:* the brief names the HMAC derivation in
   `shielded_v3.rs` as "the shielded pool" derivation. At both pinned refs the
   pool server's spend path is M2/Triptych (`use crate::shielded_m2::...`,
   `pool_server.rs:26` @main); it never calls `derive_nullifier_v3`. The
   unlinkability conclusion is unchanged — a key image from a secret scalar is
   just as unlinkable to the public pair-hash as an HMAC keyed by a secret seed
   — but the fix must bridge the **key image**, not the HMAC value.

3. **V3 HMAC nullifier (bystander).** `derive_nullifier_v3` in
   `rust/crates/mastercoin-wire/src/shielded_v3.rs:293` @main:
   `HMAC-SHA256(key="Mastercoin:Nullifier:v3", msg=prf_seed || commitment[32] || leaf_pos)`,
   with the PRF seed itself secret-derived (`derive_nullifier_prf_seed`, `:259`).
   Note the commitment width also differs (32 bytes here, 33 bytes in both
   force-exit and M2). Nothing on either ref feeds v3 nullifiers into
   `pool_server.rs`. §2.7 states the constraint that keeps it that way until it
   registers with the canonical registry like everything else.

Neither spend path can compute the other's nullifier: the exit path cannot
derive a key image without `note_sk`, and the pool path deliberately cannot tell
which commitment a ring input spends. **That unlinkability is a privacy feature
of each path in isolation and a soundness hole once both paths can spend the
same note.** `ExitLedger` is not consulted by the pool spend path at all on main,
and on the PR #530 line it is consulted only at peg-in bind
(`pool_server.rs:451` @530 — the sole `is_note_spent` call outside `force_exit.rs`
itself and the binding-status response at `:2066` @530).

### 1.2 The exact double-spend sequence (RT-01, Direction A — CONFIRMED)

At the PR #530 head (the wiring that would make this reachable):

1. Holder pegs in: `apply_pegin_vault_inner` binds commitment `C` to vault `V`
   and mints the pool note (`pool_server.rs:475-489` @530).
2. Holder force-exits on L1: the vault spend confirms; an operator imports it
   via `import_confirmed_exit` (`pool_server.rs:497-529` @530), which marks `C`
   spent **in `ExitLedger` only** (`force_exit.rs:1549-1550` @main sets).
   `self.nullifiers` is untouched.
3. Holder spends the same note in-pool: `queue_transfer_m2`
   (`pool_server.rs:541-566` @530) and `apply_transfer_m2_inner` (`:568-617`
   @530) check only `self.nullifiers` / `self.pending_nullifiers` against the
   key image. The exited note's key image is not in either set. **The transfer
   verifies and commits.** The holder now has the L1 exit funds *and* the
   in-pool outputs.

Direction B (in-pool spend first, then exit) is the mirror: the pool spend
inserts the key image into `self.nullifiers` but never marks `C` in
`ExitLedger`, so `import_confirmed_exit` / `rotate` have no way to know the note
already moved in-pool. On main both directions are unreachable only because the
exit path is unwired (§Status); the structural defect is present in the merged
library the wiring builds on.

### 1.3 Findings this plan must also carry

All CONFIRMED by job 1745 and re-verified for this plan; ref tags say where.

- **RT-02 — rotation keyed by immutable commitment; transfers orphan the binding.**
  `BindingRegistry::rotate` looks the binding up by `note_commitment`, keeps the
  leaf index, and `plan_note_rotation` mints the new `ExitPackage` with
  `*note_commitment` unchanged (`force_exit.rs:879-895, 1184-1188, 1240-1247`
  @main). Meanwhile `apply_transfer_m2_inner` appends brand-new output
  commitments as `PoolNoteRecord`s with no registry/ledger contact
  (`pool_server.rs:613-620` @530; `:411-420` @main). A transferred note's new
  commitment has no L1 binding; the old commitment's binding is orphaned.
  Under DB-1 this resolves by construction (§2.4): there is no free-standing
  M2-final transfer of a bound note to reconcile.
- **RT-06.1 — plaintext secret preimage in the planner API.**
  `plan_note_rotation(..., new_preimage: [u8; EXIT_PREIMAGE_LEN], ...)`
  (`force_exit.rs:860-871` @main) takes the **recipient's secret** exit preimage
  and hashes it internally (`sha256(&new_preimage)`, `:871`). Any server-side
  caller necessarily receives the recipient's secret.
- **RT-06.2 — rotation authority is bare pubkey equality.**
  `rotate` checks `authorizing_holder_pubkey != &old_vault.holder_pubkey`
  (`force_exit.rs:1203-1205` @main) and verifies **no signature anywhere**. The
  holder pubkey is public (vault descriptor / on-chain script), so any future
  endpoint wrapping `rotate` without adding real verification is forgeable by
  anyone. Inside the pure library the caller is trusted code; the finding binds
  the moment any wiring exposes it.
- **RT-08.3 — unauthenticated binding oracle (PR #530 line only).**
  `GET /v2/force-exit/binding` dispatch (`pool_server.rs:1507-1555` @530) calls
  `process_force_exit_binding(target, state)` with **no headers and no
  `admin_secret`**, while sibling routes (`pegin-vault`, `import-exit`) pass
  `admin_secret` and 401. The handler (`:2017` @530) returns binding index,
  root, vault txid/vout, `note_exit_spent`, and Merkle siblings to any caller
  whenever force-exit is enabled: an unauthenticated commitment→vault oracle.
  **On main this route does not exist** — there is no main-side equivalent; it
  is introduced by the wiring branch and must not merge in this shape.
- **RT-03 premise — fresh vaults exist only at `rebind_count == 0`.**
  `VaultDescriptor::new` hard-codes `rebind_count: 0` (`force_exit.rs:397`
  @main) and `validate` pins `cltv_height == funding_height + CLTV_INITIAL_DELAY
  − CLTV_DECREMENT_STEP × rebind_count` (`:365-376` @main). A vault at any
  non-zero ladder position can only be represented by replaying the `rebind`
  chain from a `::new` vault — there is no way to construct or import a
  mid-ladder vault directly (e.g. from observed L1 state after restart/reorg).
- **RT-04 premise — no CLTV-maturity gate in `rotate`/`rebind`.**
  `rebind` enforces the ladder floor (`force_exit.rs:414-424` @main) but never
  compares chain height to `cltv_height`; `rotate` takes no height parameter at
  all (`:1162-1172` @main). Nothing refuses a rotation/rebind against a vault
  whose CLTV has already matured (exit path live) or is about to.

RT-03/RT-04 are premise-confirmed, not full exploit constructions; §6 sizes them
as their own job rather than folding speculative scope into the registry fix.

---

## 2. The design: one canonical spent registry

### 2.1 Decision: ONE registry, keyed by note lineage, owned by the pool

**Decision (this plan makes it):** replace the two independent spent sets with
**one** `SpentRegistry`, owned by `ShieldedPoolState` in `pool_server.rs`,
keyed by the **note commitment as lineage identity** — which is exactly what
DB-1 + #494 already make it: `plan_note_rotation` carries `*note_commitment`
unchanged across a rotation (`force_exit.rs:879-895` @main), so one commitment
names one note for its whole life, across every vault it ever sits in.

The rejected alternative — keep two registries and add a "binding" between
them — fails on its own terms: the two nullifier values are unlinkable
*by construction* (§1.1), so any inter-registry binding is either (a) a
translation table, which is a third registry that can itself disagree, or
(b) a check that one side *promises* to perform, which is the current bug with
extra steps. Disagreement must be **impossible**, not checked-for: there is
one set of spent facts, one writer discipline, one place every spend path
asks. `ExitLedger`'s two sets and the pool's two sets cease to be independent
sources of truth (§2.6).

A unified *nullifier derivation* is likewise rejected: forcing the M2 key image
and the exit pair-hash to be the same value would either leak `note_sk`-derived
material into a public derivation or strip the Triptych proof of its key image
(and would touch the mirrored `shielded_m2.rs`/`triptych.rs`, §4). The
registry unifies the **facts**, not the derivations.

### 2.2 What the registry stores

Per lineage (one `note_commitment: [u8;33]`):

- `generation: u32` — increments on each confirmed rotation (the #494
  `rebind_count` of the live vault is the L1-visible counterpart; the registry
  generation must equal it, checked at rotation-confirm, §2.4).
- `live_link_token: [u8;32]` — `H("Mastercoin:306:KeyImageLink:v1" ||
  key_image)` for the current holder's Triptych key image, **registered by
  the holder's wallet** at peg-in bind and re-registered by the recipient's
  wallet at each rotation (§2.3). Only the hash is stored, never the raw key
  image: the registry only ever needs equality tests.
- `state: Unspent | Reserved{epoch} | Spent{how, height}` where
  `how ∈ {PoolSpend, L1Exit}` — see §2.5 for when each transition fires and
  what a reorg does to it. (Rotation retires a *token*, §2.5; it never puts
  the lineage itself into `Spent`.)
- Retired link tokens of prior generations (so a stale-generation key image
  presented after rotation is refused as spent, never accepted as fresh).

Global indexes, all derived from the per-lineage records above and maintained
in the same mutation (never written independently): spent link tokens
(replaces pool `nullifiers`), reserved link tokens (replaces
`pending_nullifiers`), spent pair-nullifiers and spent commitments (replace
`ExitLedger`'s sets, kept so exit evidence verification and `is_note_spent`
keep their current shapes as registry queries).

**Privacy note, stated plainly.** Registering the link token at bind time lets
the pool operator match a later spend's key image to a lineage. The pool
already sees every commitment at peg-in (it mints the `PoolNoteRecord`) and
every key image at spend; DB-1 rotations are L1-public in any case. What the
token does *not* do is publish the link: it stays server-side, hashed, and the
binding endpoint that would leak commitment→vault mapping is authenticated
(§3.3). If a future milestone wants operator-blind spent-checking, it needs a
different proof system, not a different registry shape; §7 records it as an
open question rather than silently assuming it away.

### 2.3 The binding that makes translation possible: key-image registration

The one new cryptographic act in this design: **whoever can compute the key
image registers its link token while the pool can still verify they are
entitled to.**

- **At peg-in bind** (wiring point: `apply_pegin_vault_inner`,
  `pool_server.rs:430-491` @530; on main this function does not exist yet —
  the registry lands first, §6): the peg-in claim already carries the note
  commitment and proves note ownership to mint the pool note. The claim gains
  the link token for the minted note's key image. The pool refuses to bind a
  commitment whose lineage is `Spent` (today's `is_note_spent` dry-run at
  `:451` @530 becomes a registry query) and refuses a link token already
  registered to another lineage.
- **At each rotation** (§2.4): the recipient's wallet — the only party holding
  the recipient's `note_sk` — supplies the new generation's link token as part
  of the rotation intent, bound into the old holder's rotation signature
  (§3.1) so neither side can substitute it afterwards.

With registration in place, translation is a table lookup inside one lock:
an L1 exit burns lineage `C` → the registry marks `C` **and** its live link
token spent in the same mutation; a pool spend presents key image `K` → the
registry hashes it, finds the lineage (or doesn't — unbound notes, §2.8), and
marks both. Neither path ever consults a private set again.

### 2.4 How each flow reads and writes the registry

**Peg-in bind.** Read: lineage must not exist or must be `Unspent` with no live
binding (mirrors today's `bind` dry-run refusals, `pool_server.rs:447-453`
@530). Write: create lineage at `generation 0`, register link token, state
`Unspent`. WAL-first, following the existing `WAL_REC_PEGIN_VAULT` discipline
(`:455-471` @530): the registry mutation and the note mint are one record.

**Transfer-rotation (the DB-1 transfer).** Four phases, registry state in
brackets:

1. *Intent.* Sender submits the M2 transfer as today via `queue_transfer_m2`
   (`pool_server.rs:541` @530 / `:347` @main) **plus** a signed rotation intent
   (§3.1) naming recipient vault parameters and the recipient's next-generation
   link token. Registry: lineage → `Reserved{epoch}`; presented key image's
   token → reserved index. A second intent or an exit import against a
   `Reserved` lineage is refused/queued per §2.5, never silently accepted.
   The M2 outputs for bound lineages are **not** new pool notes yet — this is
   the RT-02 fix: no unbound commitments are minted for bound notes.
2. *L1 rotation.* The epoch's rotations are batched into L1 vault-rotation
   transaction(s): old vault spent cooperatively, new vault created as
   `old.rebind(recipient_holder, recipient_preimage_hash)` (`force_exit.rs:410`
   @main) and verified with `verify_rotation_outputs` (`:910` @main) before
   any co-signing. Registry unchanged (still `Reserved`).
3. *Confirm.* At confirmation depth `ROTATION_CONFIRM_DEPTH` (new constant,
   §7 Q2), `BindingRegistry::rotate`'s bookkeeping and the registry transition
   happen as **one** pool-side mutation: old link token retired, recipient
   token becomes `live_link_token`, `generation += 1` (asserted equal to the
   new vault's `rebind_count`), lineage → `Unspent` under the recipient, and
   only now do the provisional M2 outputs become spendable pool state. Until
   this moment the transfer is provisional exactly as DB-1 rules: the sender
   cannot re-spend (reserved), the recipient cannot yet spend (not live).
4. *Abort.* If the rotation never confirms (fee eviction, counterparty abort),
   the reservation expires at a stated epoch/height bound and the lineage
   returns to `Unspent` under the sender. Expiry must be a registry transition
   with a WAL record, not a timeout side-effect in the HTTP layer.

**Pool spend of an unbound note** (notes that entered the pool without a
vault binding — today's ordinary M2 flow): unchanged externally; internally
the presented key image's token is checked against the registry's spent/
reserved token indexes instead of `self.nullifiers` (`pool_server.rs:358-362,
389-393` @main are the two transfer check sites; the shielded-swap adaptor-lock
check at `:544-548` @main is a third spend-authorizing site and must consult
the registry too — a bound note locked into a swap is reserved exactly like a
queued transfer). §2.8 covers the boundary.

**Force-exit.** Holder broadcasts the exit tx (no pool contact — data-light
exit is preserved; `ExitPackage` at `force_exit.rs:567` @main is untouched in
shape). When the exit confirms, import (§2.6) resolves vault → lineage via
`BindingRegistry::bound_note_for_vault` exactly as today
(`force_exit.rs:1583-1586` @main), verifies the pair-nullifier and OP_RETURN
as today (`:1587-1596` @main), then marks lineage + live link token `Spent`
in one mutation. From that instant, `queue_transfer_m2` /
`apply_transfer_m2_inner` refuse the note's key image — RT-01 Direction A is
closed by construction, and Direction B is closed symmetrically because a
pool-final spend marks the lineage, which `import_confirmed_exit` and
`rotate` already refuse on (`force_exit.rs:1177-1181` @main).

### 2.5 When a note becomes spent; what a reorg does

- A **reservation** (provisional window) is *not* a spent mark. It blocks
  competing spends of the same lineage and nothing else. It unwinds cleanly
  (§2.4 abort) with no funds moved.
- A **spent mark** fires at exactly one moment per path: pool path — when the
  epoch flush commits the transfer (for bound notes: only as part of the
  rotation-confirm transition in §2.4 phase 3); exit path — when the
  confirmed-exit import commits at/after `EXIT_CONFIRM_DEPTH`; rotation —
  the *old generation's token* is retired (spent-equivalent) at phase 3, the
  lineage itself is not spent.
- **Reorg shallower than the confirm depth:** the import/confirm has not
  fired yet, so there is nothing to unwind — this is why both confirm depths
  exist. Evidence seen at depth < threshold is held as *pending evidence*,
  never as a spent mark.
- **Reorg deeper than the confirm depth** that un-confirms an exit or
  rotation already marked: the registry must support an explicit
  `unwind_to_height` that reverses marks whose `Spent{height}` (or rotation
  generation) sits above the new tip, restoring `Unspent`/`Reserved` and
  removing the derived index entries — replayable from the WAL, which already
  records exit imports before mutating (`pool_server.rs:519-528` @530).
  Unwind is an operator-visible incident (logged, surfaced in
  `/v2/force-exit/status`), not a silent correction, and a lineage unwound
  from `Spent` to `Unspent` must re-clear the full confirm depth before it
  can be spent again by either path. What must never happen is the inverse:
  marks surviving in one index after the other unwound — the single-record
  mutation discipline in §2.2 exists precisely so unwind is one record
  reversal, not a multi-set reconciliation.

### 2.6 Ownership and exact wiring points

Owner: `SpentRegistry` lives inside `ShieldedPoolState` (alongside
`ForceExitPoolState` on the wiring branch, `pool_server.rs:196` @530; as a new
field on main). `ExitLedger` is **demoted to a verification helper**: 
`import_confirmed_exit`'s evidence checks (`force_exit.rs:1579-1598` @main)
stay, but its `mark_spent` writes into the registry (or the function returns
the verified `(commitment, pair_nullifier, outpoint)` triple and the pool
writes) — the builder picks one; this plan requires only that after the
change, **no code path reads `ExitLedger.spent_*` or `pool.nullifiers` to
decide spendability**. Those names survive, if at all, as registry queries so
existing callers and tests keep compiling.

Wiring points (every one verified at the pinned refs):

| Path | Site | Ref |
|---|---|---|
| Pool queue check | `queue_transfer_m2` nullifier loop | `pool_server.rs:541-558` @530 / `:347-363` @main |
| Pool apply check + insert | `apply_transfer_m2_inner` | `pool_server.rs:568-620` @530 / `:374-422` @main |
| Swap-lock check | adaptor-lock nullifier loop | `pool_server.rs:544-548` @main |
| Epoch-flush re-check | `flush_epoch` staged apply (re-enters `apply_transfer_m2_inner`) | `pool_server.rs:466` @main (`:663` @530) |
| Peg-in bind | `apply_pegin_vault_inner` dry-run + bind | `pool_server.rs:430-491` @530 only |
| Exit import | `apply_exit_import_inner` → `ExitLedger::import_confirmed_exit` | `pool_server.rs:504-530` @530; `force_exit.rs:1579` @main |
| Rotation | `BindingRegistry::rotate` spent pre-check | `force_exit.rs:1162-1181` @main |
| WAL replay | transfer/exit-import record replay | `pool_server.rs:747, 783` @main / `:967, 1003` @530 |

### 2.7 The v3 fence

`derive_nullifier_v3` (`shielded_v3.rs:293` @main) and the v3 settlement types
stay untouched. The plan's rule, to be written as a code comment at the
registry and in the v3 module docs by the §6 Job 1 builder: **no note with a
vault binding may be spent through any path that does not register its
spend-nullifier's link token with `SpentRegistry` at bind time.** If v3
settlement ever shares notes with the bound pool, it registers
`H(link-domain || nf_v3)` the same way M2 registers its key image — that is a
future wiring job's prerequisite, not part of this fix.

### 2.8 Bound vs unbound notes

Only vault-bound lineages need cross-path exclusion; a pool with force-exit
parked (the only legal state until §6 completes) behaves exactly as today.
When force-exit is enabled, a key image with no registered lineage is an
ordinary unbound spend — permitted, and recorded in the spent-token index so
it can never later be bound-and-exited retroactively. A peg-in bind naming a
commitment whose token already sits in the spent index is refused. Mixing is
thus safe in both directions without forcing every pool note into a vault.

---

## 3. Rotation-authority repairs carried by the same wiring

Each repair below is sized to land **independently** of §2 (§6 Jobs 2–3): none
of them needs the registry to exist first, and the registry does not need them
to be sound — but no wiring that exposes `rotate` or the binding route merges
without all three.

### 3.1 RT-06.2 — signature-bound rotation

`BindingRegistry::rotate` gains a required signature parameter; the bare
equality at `force_exit.rs:1203-1205` @main becomes a verification. Message
(domain-separated, versioned):
`H("Mastercoin:306:Rotate:v1" || note_commitment || old_outpoint ||
new_outpoint || new_holder_pubkey || new_exit_preimage_hash ||
new_link_token || generation_be)` — binding the recipient's §2.3 link token
into the same signature is what prevents token substitution. Verify with the
crate's existing secp256k1 stack (`secp256k1.rs`, mirrored — verification
only, no new primitives, so the mirror is untouched, §4); the signer key must
equal `old_vault.holder_pubkey`. `MissingHolderSig` keeps its name and gains
its literal meaning back. Negative cases the builder must test: signature by
an operator key, signature over a different recipient/token, replay of a
prior generation's signature (the `generation` field exists for this),
correct key + wrong message.

### 3.2 RT-06.1 — no plaintext secret preimage in the planner API

Split `plan_note_rotation` (`force_exit.rs:860` @main) in two along the trust
boundary:

- **Wallet-side** `prepare_rotation_recipient(...) -> (new_preimage_hash,
  new_exit_package_shell)`: runs in the recipient's wallet, is the only code
  that ever sees `new_preimage`, and completes the `ExitPackage` locally once
  the pool returns the confirmed binding index. (Job 1745's fix shape, adopted.)
- **Registry-side** `plan_note_rotation(..., new_preimage_hash: [u8;32],
  rotation_sig, ...)` : takes only the hash — which is all `plan_rotation`
  needs today (`force_exit.rs:871` @main hashes and discards) — and returns
  the rotation + binding index **without** minting an `ExitPackage`
  server-side. The current server-side `ExitPackage::new(..., new_preimage,
  ...)` call (`:876-882` @main) is deleted, not wrapped.

Any other server-reachable API found taking a raw preimage during the split
gets the same treatment or an explicit "wallet-side only" doc barrier; the
builder greps `EXIT_PREIMAGE_LEN]` parameters to prove the sweep.

### 3.3 RT-08.3 — authenticated binding endpoint (wiring branch)

On the wiring branch, `GET /v2/force-exit/binding` moves behind the same
`admin_secret` bearer check its sibling force-exit routes already use
(`pool_server.rs:1529-1540` @530 pass `admin_secret`; `:1547-1552` @530
currently does not): dispatch passes `&headers, admin_secret` into
`process_force_exit_binding`, which 401s before touching state, matching
`process_pegin_vault` / `process_force_exit_import`. This is a wiring-branch
fix (§6 Job 3) because the route does not exist on main; the plan's rule for
*any* successor wiring is that commitment→vault answers are never served
unauthenticated — if a holder-facing variant is ever wanted, it must be
holder-signature-authenticated (prove knowledge of the note's spend key),
never open. That variant is out of scope here.

---

## 4. Migration and compatibility

- **What changes on main:** `force_exit.rs` (planner split, signature-bound
  `rotate`, `ExitLedger` demotion) and `pool_server.rs` (`SpentRegistry`,
  check-site swaps) — both in `rust/crates/mastercoin-shielded`. Behaviour
  with force-exit disabled/parked is byte-for-byte today's pool behaviour;
  the registry in an unbound pool is the spent-token index under a new owner.
  No consensus code (`src/`, `src/omnicore/`) is touched; AGENTS.md rule 1 is
  not engaged. No new crates, no new dependencies (std-only rule holds —
  hashing and secp256k1 verify already exist in-crate).
- **What stays byte-identical (shielded-mirror rule):** the twelve mirrored
  modules (AGENTS.md "Mirrored shielded modules") — in particular
  `shielded_m2.rs`, `triptych.rs`, `secp256k1.rs`, `sha256.rs`, `wal.rs` —
  are **not edited** by this design: key-image computation, proof shapes, and
  WAL record formats for existing record types do not change; new WAL record
  types are appended under new tags in `pool_server.rs` (not a mirrored
  file). `force_exit.rs` and `pool_server.rs` exist only under
  `rust/crates/mastercoin-shielded/` (verified: no same-named file under
  `contrib/mastercoin/poc-rs/src/`), so
  `contrib/mastercoin/tools/check_shielded_mirror.py` must pass unchanged;
  builders run it in every §6 job to prove it. If a builder finds the design
  *cannot* be implemented without touching a mirrored file, they stop and
  bring it back — mirrored edits would need byte-identical twins in both
  trees and a plan amendment, not initiative.
- **Wire/format compatibility:** `ExitPackage`, vault scripts, pair-nullifier
  derivation, and the `EXIT_MARKER` OP_RETURN format are unchanged, so exit
  packages minted under today's library remain spendable and importable.
  `plan_note_rotation`'s signature change is a breaking Rust API change
  inside one crate; all in-repo callers are tests
  (`tests/rotation_binding.rs`, `tests/qa_*.rs`, `tests/redteam_trio.rs`), which
  the §6 builders update in the same change — there are no external Rust
  consumers to keep compatible with.
- **State migration:** none required. The merged module is inert; no live
  pool carries bindings. First deployment starts with an empty registry.
- **What the activation gates (#482 / #483) inherit:** this plan is a
  **prerequisite** of both, not a substitute for either. Concretely, whichever
  gate flips force-exit from parked to enabled inherits three entry
  conditions from here: (1) §5's canonical attack test passing on the exact
  activation candidate, (2) §3.1–3.3 merged (no exposed `rotate` or binding
  route without them), (3) confirm-depth constants (§2.5) set by an explicit
  maintainer change — builders ship them at conservative placeholders and
  activation does not silently adopt the placeholders. Nothing in this plan
  moves any `NEVER_ACTIVATED_BLOCK`-style parked default.

---

## 5. Test plan

All tests are Rust integration/unit tests under
`rust/crates/mastercoin-shielded/tests/` (release mode per AGENTS.md:
`cargo test --release --manifest-path rust/Cargo.toml`). No test in this plan
requires a live `omnicored`; the regtest E2E harness is a §6 Job 6 extra, not
a gate for Jobs 1–4.

1. **THE canonical attack test (first, gating).** New file
   `tests/canonical_spent_registry.rs`. Sequence, using the same in-process
   pool + force-exit fixtures as `tests/rotation_binding.rs` and
   `tests/pool_and_wallet_e2e.rs`: bind a note at peg-in → import a confirmed
   L1 exit for its vault → submit (`submit_transfer_m2`) **and** queue
   (`queue_transfer_m2`) an M2 transfer spending the same note → **both must
   be refused** with a spent error, and pool state (notes, indexes, WAL) must
   be unchanged by the refusals. The mirror direction is in the same test:
   pool-spend/rotation-reserve first, then exit import → refused. This test
   is written **before** the registry (§6 Job 1) against a feature-flagged
   harness so its red state on today's wiring shape is on record.
2. **Exit after rotation.** Bind → rotate to recipient (phases 1–3) → old
   holder attempts exit against the superseded vault → refused; recipient
   exits against the new vault → accepted exactly once; second import →
   `DoubleClaim`. Extends `tests/rotation_binding.rs` fixtures.
3. **Double rotation / stale generation.** Two intents for one lineage in one
   epoch → second refused while `Reserved`; replay of generation-*n* rotation
   signature at generation *n+1* → refused (§3.1); stale-generation key image
   spend after rotation-confirm → refused as spent.
4. **Reorg-unwind of a spent mark.** Exit imported at depth ≥ threshold →
   `unwind_to_height` below the exit height → lineage `Unspent`, token index
   clear, pair-nullifier index clear (all three asserted — partial unwind is
   the failure this test exists to catch) → same note spendable again only
   after re-clearing depth; rotation generation unwind likewise restores the
   prior live token. WAL replay after unwind must reproduce the unwound
   state (extends the replay approach in `tests/wal_epoch_atomicity.rs`).
5. **Provisional-window rules.** During `Reserved`: sender re-spend refused,
   recipient spend refused (token not yet live), exit import refused/held;
   after abort-expiry: sender spend succeeds; after confirm: recipient spend
   succeeds, sender key image refused.
6. **Authority negatives (§3).** `rotate` with operator-key signature, wrong-
   recipient signature, missing signature → `MissingHolderSig`; registry-side
   planner API contains no raw-preimage parameter (compile-time: the type
   simply isn't accepted — asserted by API shape, plus the §3.2 grep sweep in
   review); binding route without/with-wrong bearer → 401 with no state read
   (wiring-branch test alongside the existing force-exit route tests).
7. **Regression floor.** Full existing suite green, explicitly including
   `tests/exit_l1.rs`, `tests/exit_wallet.rs`, `tests/rotation_binding.rs`,
   `tests/qa_findings_fix.rs`, `tests/qa_round2_fix.rs`,
   `tests/redteam_trio.rs`, `tests/pool_and_wallet_e2e.rs`, and
   `check_shielded_mirror.py` — named because they pin the exact APIs §6
   reshapes.

---

## 6. Implementation breakdown (seat-sized jobs, in order)

Ordering rule (from the 1745 verdict): **the registry fix gates the wiring.**
No job below requires merging the PR #530 line first; Jobs 1–2 and 4 land on
`main` against the library as merged, Job 3 is the only one that touches the
wiring branch, and Job 6 (re-wiring) starts only after Jobs 1–5 are on main.

| # | Job | Scope / files | Tier | Depends on |
|---|---|---|---|---|
| 1 | **Canonical registry + attack test (smallest first mergeable slice)** | `SpentRegistry` in `pool_server.rs` owning pool token indexes; check-sites at `pool_server.rs:347/374/544` @main swapped to registry queries; `tests/canonical_spent_registry.rs` with §5.1 written first (red → green). Force-exit still unwired: exit-direction exercised through `ExitLedger` import into the registry at library level. `force_exit.rs`: `import_confirmed_exit` returns the verified triple / writes via registry trait — builder picks, §2.6 rule binds. | Strong builder (crypto-adjacent state machine) | — |
| 2 | **Rotation authority** | §3.1 signature-bound `rotate` + §3.2 planner split in `force_exit.rs`; update `tests/rotation_binding.rs`, `tests/qa_*.rs`, `tests/redteam_trio.rs` callers; §5.6 authority negatives. | Strong builder | — (parallel with 1; file overlap in `force_exit.rs` only in `rotate`'s spent pre-check — coordinate or sequence 1→2 if same seat) |
| 3 | **Binding-endpoint auth (wiring branch)** | §3.3 only: `admin_secret` through dispatch + handler on the PR #530 line (or its rebased successor); 401 tests. Tiny, reviewable alone; branch stays unmerged regardless. | Standard builder | — |
| 4 | **DB-1 transfer-rotation states** | `Reserved`/confirm/abort transitions (§2.4), key-image registration at bind + rotation (§2.3), generation tracking, `unwind_to_height` (§2.5), new WAL record tags + replay; §5.2–5.5 tests. Largest job; split into 4a (registration + reserve/confirm) and 4b (unwind) if one seat can't hold it. | Strong builder | 1, 2 |
| 5 | **RT-03/RT-04 hygiene** | Mid-ladder vault construction/import (close the `rebind_count`-replay-only gap, `force_exit.rs:397` @main) with `validate` as the gate; CLTV-maturity parameter + refusal in `rebind`/`rotate` (`:410`, `:1162` @main); tests. Premise-level findings — builder first writes the failing case or reports why none exists. | Standard builder | 2 (same functions) |
| 6 | **Re-wire #306 production paths** | Rebase/rebuild the PR #530 line onto post-Job-4 main: `ForceExitPoolState` now wraps `SpentRegistry`; peg-in bind + exit import + routes (§3.3 shape); daemon e2e incl. `contrib/mastercoin/tools/regtest_rust_e2e.py` extension. Parked by default, as before. | Strong builder + independent QA (two-verdict rule: consensus-adjacent crypto — CONTRIBUTING.md) | 1–5 merged |

Job 1 is the smallest first mergeable slice on purpose: it makes the canonical
attack impossible *in the library* and proves it with §5.1, before any DB-1
transfer machinery exists. Everything after it is either hardening (2, 3, 5)
or building the ruled transfer flow on a sound registry (4, 6).

---

## 7. Open questions (for Antony / Muse) vs decisions made here

**Decisions this plan makes on its own** (builders do not re-litigate; QA may
still reject): one registry not two (§2.1); lineage = immutable commitment
(§2.1); unify facts not derivations (§2.1); hashed link tokens (§2.2);
`ExitLedger` demoted, pool owns (§2.6); v3 fenced off (§2.7); planner split
along the wallet/registry line (§3.2); endpoint behind `admin_secret` (§3.3);
Job 1 as first slice and the fix-gates-wiring order (§6).

**Open questions — genuinely the owner's / Muse's call:**

- **Q1. Operator-visible linkability.** §2.2's registration lets the pool
  operator match spends to lineages. Acceptable for the parked/signet phase,
  or must activation wait for an operator-blind construction? (Plan assumes:
  acceptable while parked; activation gates inherit the question, §4.)
- **Q2. Confirm depths.** Values for `EXIT_CONFIRM_DEPTH` /
  `ROTATION_CONFIRM_DEPTH`, and whether they differ by network (regtest vs
  signet vs a hypothetical mainnet). Builders ship placeholders; §4 makes
  setting them an explicit activation act.
- **Q3. Reservation expiry.** Epoch- or height-bounded (§2.4 phase 4), and
  who may trigger abort before expiry — sender, recipient, either, operators?
- **Q4. Batch-rotation griefing.** Job 1745 flagged (premise-level, RT-09)
  that the candidate cooperative rotation serializer signs SIGHASH_ALL with
  no CPFP anchor, so one batch participant can stall an epoch's rotations.
  Batched DB-1 rotations make this a liveness question for Job 6's design —
  per-note fallback rotations, anchors, or accept-and-requeue? Not answered
  here; Job 6 must not start without an answer.
- **Q5. Exit-evidence trust.** Job 1745 (RT-10, premise) noted the wiring
  branch's import path trusts caller-supplied exit evidence with no
  header/merkle verification. This plan keeps today's evidence checks
  (§2.4) and changes only where the *mark* lands; whether Job 6 must add
  SPV-style verification before unparking is Muse's call to record.
- **Q6. Holder-facing binding queries.** §3.3 locks the oracle to operators.
  If holders need self-service binding status, the holder-signature variant
  needs its own design note — in or out of #306 scope?

---

*Plan authored from job 20261219-1745's verified findings, independently
re-verified at `origin/main`@`084df34991` and the PR #530 line@`5fd27f9ef6`.
No code changed. This plan has not been QA-verdicted; per the lane rules it
gets a Muse verdict before any builder job is filed from it.*
