# Re-audit: PR #416 shielded force-exit at the fixed head

- **Lineage:** independent re-audit (deepseek-opencode / deepseek-v4-pro),
  job `20261219-0255-deepseek-416-reaudit-fixed-head`. Follow-up to my first
  audit (job `20261218-0950`, shipped as
  `doc/mastercoin/rereview/FORCE-EXIT-416-AUDIT.md`). Not the design author,
  not the build author, no access to the red team's private scratch.
- **Object:** PR #416 — branch `muse/20261217-306-force-exit-build`, fixed
  head `4343802092614c004660b7e976588de3763499e7`
  ("fix(shielded): bind rotation recipient, private registry, quorum
  checkpoints (#306)").
- **Method:** static read of `force_exit.rs` and every module it calls
  (`merkle.rs`, `wal.rs`, `sha256.rs`) at the pinned head, the full fix diff
  (`be30321997..4343802092`), the two new test files
  (`tests/redteam_trio.rs`, `tests/qa_findings_fix.rs`), and the design
  document `FORCE-EXIT.md` ss9–ss12 that the build claims to implement.
  Every attack from the 0950 report and the red-team trio was re-run on paper;
  none could be executed (no Rust toolchain, see Verification limits).
- **This report is an audit, not a verdict.** It feeds Muse's tier-(c)
  verdict on PR #416; every finding is intended to be re-derived from the
  cited lines before it counts.

## Verification limits

This environment has no Rust toolchain (`cargo` / `rustc` not found, no
rustup, no prebuilt test binaries). I could not execute any of the module's
7 unit tests, the 11 red-team tests, or the 8 QA regression tests. The command
I would have run:

```
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded -- --nocapture
```

Consequently **every attack case in this report was traced on paper, none
was executed.** Each fix-verification below cites the exact lines so the
verifier can confirm mechanically. Where I distinguish "executed vs traced"
in the attack table, "traced" is the only column that is populated.

## Scope and how the diff was derived

The fixed head is `4343802092`. The branch is now **125 commits behind
`origin/main`** (merge base `5e5490287c`, unchanged from the first audit) and
carries 5 commits:

```
1433e080f0 docs: complete shielded BTC pool force-exit design (#306)
743754a0ba docs: #306 round 2 — active-malice hardening + BitVM claim-track evaluation
be30321997 feat(shielded): implement #306 force-exit vault v2, rotation, binding proofs
79ecbb2cd0 fix(shielded): refuse double-claim — one note one vault, global nullifier set (#306)
4343802092 fix(shielded): bind rotation recipient, private registry, quorum checkpoints (#306)
```

The fix surface (what changed since my first audit of `be30321997`) is:

```
git diff --stat be30321997..4343802092
 rust/crates/mastercoin-shielded/src/force_exit.rs  | 279 +++--
 rust/crates/mastercoin-shielded/tests/redteam_trio.rs  | 375 ++++
 rust/crates/mastercoin-shielded/tests/qa_findings_fix.rs | 189 ++++
 doc/mastercoin/design/FORCE-EXIT.md               |  34 ++-
```

All line numbers below are the fixed head `4343802092`.

---

# Part 1 — Fix verification, one fix at a time

The job restates the findings as F1 / F2 / F2b, plus the fixes the author
landed. I map each to my 0950 numbering (F1..F7 in
`FORCE-EXIT-416-AUDIT.md`) and to the red team's trio, then verify at the
pinned head by reading the code path end to end.

## Fix F1 — `BindingRegistry` gains a `by_note` index (one note → one vault)

*Claim:* a note can no longer be bound to two vaults; a second `bind` of the
same note to any vault is refused.

*What changed:* `BindingRegistry` now carries `by_note: BTreeMap<[u8;33], u64>`
in addition to `by_vault`; `bind()` checks `by_note.contains_key(...)` and
returns `DoubleClaim` (`force_exit.rs:833-835`). This closes my 0950 finding
F2 ("one note → many vaults").

*Verification (traced end to end):*

1. `bind(N, A)` → `by_vault` misses A, `by_note` misses N → leaf pushed,
   `by_vault[(A)] = idx`, `by_note[N] = idx` (`force_exit.rs:816-842`).
2. `bind(N, B)` (A≠B) → `by_vault` misses B, but `by_note.contains_key(N)`
   is true → `Err(DoubleClaim)` (line 833-835). No second leaf, so no second
   proof can verify against the anchored root.
3. `bind(N, A)` again → `by_vault` catches it first (line 826-828) →
   `DoubleClaim`. Re-binding to the same vault is also refused (no duplicate
   leaf).

The red-team test `f1_note_double_binding_to_two_vaults_refused` asserts
exactly this (second vault refused, same-vault re-bind refused, and a proof
for vault A does not verify against vault B).

**Verdict: FIXED.** The `by_note` index is the correct mechanism and is
enforced on the only leaf-adding path.

## Fix F2 — `ExitLedger` keys spent nullifiers globally (one nullifier → one exit)

*Claim:* the same nullifier can no longer be spent once per vault; the spent
set is keyed by the nullifier alone.

*What changed:* `spent_pairs: BTreeSet<(tx_hash, vout, nullifier)>` was
replaced by `spent_nullifiers: BTreeSet<[u8;32]>` plus a diagnostic
`first_spent_by` map (`force_exit.rs:1044-1051`). `import_confirmed_exit`
checks `spent_nullifiers.contains(&nullifier)` and returns `DoubleClaim`
(`force_exit.rs:1076-1078`). This closes the red-team F2 (per-vault nullifier
reuse).

*Verification (traced):* `import_confirmed_exit(Some(A), nf, N)` inserts `nf`
into the global set. `import_confirmed_exit(Some(B), nf, N)` then fails the
pair check (next fix) *and*, independently, would fail the global spent check.
`is_exit_spent(_op, nf)` now ignores `_op` entirely and answers globally
(`force_exit.rs:1091-1093`). The harness pre-check
`mine_unilateral_exit` → `is_nullifier_spent` before touching the UTXO set
(`force_exit.rs:1169-1171`) means a rejected double claim never consumes the
second vault.

**Verdict: FIXED.**

## Fix F2b / Q1-F3 — deterministic nullifier derivation (`derive_nullifier`)

*The job's framing:* "F2b (decided, not implemented): deterministic nullifier
derivation inside `ExitPackage::new` was NOT changed — the reasoning on record
is that global ledger uniqueness makes reuse impossible. Challenge that
reasoning specifically."

*What actually landed:* the derivation **was** implemented, in the second fix
commit, as the blocking finding Q1/F3. `derive_nullifier(note_commitment,
vault_outpoint)` = `h(note_commitment ‖ tx_hash ‖ vout)`
(`force_exit.rs:414-420`), and it is re-verified at three points:

- `ExitPackage::new` — `nullifier != derive_nullifier(note, outpoint)` →
  `BindingMismatch` (`force_exit.rs:446-448`);
- `build_unilateral_exit` — same re-check (`force_exit.rs:486-488`);
- `import_confirmed_exit` — `nullifier != derive_nullifier(note, op)` →
  `BindingMismatch` (`force_exit.rs:1073-1075`).

So the "decided, not implemented" state described in the job is stale: the
tier-(c) Q1/F3 blocking finding overtook the F2b decision, and the derivation
landed.

*Challenging the F2b reasoning as instructed.* The on-record reasoning —
"global ledger uniqueness makes reuse impossible, so no derivation is
needed" — is **unsound on its own**, for three reasons:

1. **Uniqueness ≠ correctness.** A global spent-set prevents the *same*
   nullifier being spent twice, but before the derivation existed nothing
   forced a presented nullifier to be *the note's own* nullifier. A holder of
   vault B could exit B and publish *victim note N's* nullifier
   (`f(N,A)`-equivalent) in the OP_RETURN; the ledger would then record the
   victim's nullifier as spent against B and, once F2 made the set global,
   the victim's genuine exit would be refused as `DoubleClaim`. Uniqueness of
   the set does not prevent this burn; only the pair check does. That is
   exactly the Q1/F3 attack, and it is why the derivation was (correctly)
   added. The reasoning was therefore refuted, not merely unpersuasive.
2. **There is a path where the ledger's uniqueness is not consulted before
   value moves** — the cooperative path. `try_cooperative_spend`
   (`force_exit.rs:1157-1163`) removes the vault UTXO without consulting
   `spent_nullifiers` and without importing any nullifier. It is rotation /
   peg-out, not an exit, so it is not a unilateral double-claim; but it means
   the ledger is **not a complete record of note redemption** — a note whose
   backing is cooperatively redeemed (peg-out) leaves no nullifier trace, and
   the "global uniqueness" ledger alone does not account for it. Value
   movement is bounded by UTXO single-spend, not by the ledger.
3. **Even on the unilateral path the *write* lags the *move*.** In
   `mine_unilateral_exit`, the UTXO is removed (value moves) at line 1178,
   and the nullifier is only *imported* at line 1180. The read-before-move
   check (line 1169) is present, but the record-before-move ordering is not
   (see NEW finding N4).

*Verdict on the fix:* the derivation is present and correctly closes the
cross-vault burn. **FIXED** as a burn-prevention; however the chosen
derivation is `(note_commitment, vault_outpoint)`-scoped, not note-secret-
scoped, which has a design consequence I flag as a NEW finding (N2) below.

## Fix F4 — `verify_rotation_outputs` requires the intended recipient

*Claim:* rotation-output verification now refuses any output that is not the
named recipient (holder + preimage hash); no recipient-less overload remains.

*What changed:* the signature became
`verify_rotation_outputs(old, new_v, expected_holder, expected_preimage_hash)`
(`force_exit.rs:696-701`). It checks same denomination, then
`new_v.holder_pubkey == expected_holder && new_v.exit_preimage_hash ==
expected_preimage_hash` (lines 702-709), then operator set / funding height /
rebind count unchanged and CLTV decremented by exactly one step
(lines 712-719). This closes my 0950 F3 (blind co-signing theft).

*Verification (traced):* a malicious pair presenting a rotation into an
operator-controlled "holder" key is refused at line 705-709 unless that key
*is* the intended recipient. A rotation back to the old holder with the old
preimage hash, when the intended recipient differs, is refused (asserted by
`finding_f4_rotation_must_name_intended_recipient`). The function still
verifies the full output shape (operators/funding/rebind/CLTV), so a rotation
cannot silently change those either.

**Verdict: FIXED.**

## Fix F5 — `BindingRegistry` state is private; `bind()` is the only leaf path

*Claim:* direct leaf/index manipulation can no longer anchor a root under
which two proofs for one note both verify.

*What changed:* `leaves`, `by_vault`, `by_note`, `network_tag` are now private
fields (`force_exit.rs:754-765`); read-only accessors (`binding_index_for_note`,
`binding_index_for_vault`, `leaves()`, `leaf_count()`, `network_tag()`,
`audit()`) replace direct field access. `bind()` is the sole mutation path.

*Verification (traced):* there is no longer any public field or method that
inserts a leaf except `bind()`, and `bind()` enforces both `by_vault` and
`by_note` uniqueness. `audit()` (`force_exit.rs:799-815`) checks both maps
cover exactly the leaf set and are a permutation of `0..leaf_count`.

**Verdict: FIXED.**

## Fix F6 — `wallet_verify_binding` requires a quorum checkpoint at the current epoch

*Claim:* a bare MSC1 anchor is no longer accepted as evidence; the wallet
accepts only a `QuorumCheckpoint` (anchor + 2-of-3 distinct expected-operator
attestation) at its current epoch.

*What changed:* `wallet_verify_binding` now takes a `QuorumCheckpoint`
(`force_exit.rs:910-914`) and (a) decodes the payload, (b) requires the pool
tag to match `expected_pool_id` (lines 940-946), (c) requires
`epoch == expected_epoch` (lines 947-949), (d) requires ≥2 distinct signers
matching `expected_operators` (lines 950-957), then verifies the Merkle proof
(lines 958-966).

*Verification (traced):* a bare anchor (no signers, or signers that are not
operators, or a single duplicated signer) yields <2 distinct attesters and is
refused (`CheckpointNotAuthenticated`); a stale epoch is refused
(`StaleCheckpoint`); a wrong pool tag is refused (`BindingMismatch`).
`finding_f6_*` assert all three.

*Reservation (NEW finding N3 below):* "attestation" is modelled as *listing*
the operator pubkeys, not as signature verification. Operator keys are public,
so anyone can forge a `QuorumCheckpoint` by listing two operator pubkeys; the
"quorum-signed" half of design A7 is simulated, not enforced. The "never the
anchor alone" half is genuinely fixed.

**Verdict: FIXED for the anchor-alone bug; PARTIALLY FIXED for the
"quorum-signed" property (see N3).**

## Minors M1–M6 (from the same commit)

| # | Change | Location | Verdict |
|---|--------|----------|---------|
| M1 | Degenerate quorum (duplicate operators / holder-as-operator) refused at `VaultDescriptor::new` | `force_exit.rs:253-258` | FIXED |
| M2 | Zero-payout exit refused (`ZeroAmount`) | `force_exit.rs:502-505` | FIXED |
| M3 | Equivocation is per-pool (`ta == tb` required) | `force_exit.rs:985-998` | FIXED |
| M4 | Dead byte-scan operator-only audit removed (my 0950 F4 liveness bug) | `force_exit.rs:340-359` | FIXED |
| M5 | `ExitTx` carries `nSequence` (`EXIT_SEQUENCE`) | `force_exit.rs:456, 512` | FIXED |
| M6 | Design doc aligned to P2WSH ruling 8 | `FORCE-EXIT.md` | FIXED |

M4 is notable: my 0950 F4 (~40% false-reject liveness bug) is closed by
removing the byte scan entirely, leaving exact-equality as the sole (correct)
operator-only audit.

---

# Part 2 — Attack re-run (0950 + red-team trio)

All traced on paper (no toolchain). "Executed" column is empty throughout.

| Attack | Source | Result at fixed head | How |
|---|---|---|---|
| Operator-only sweep (0..99 signers) | 0950 Bar 1 / redteam sweep | REFUSED | `verify_spend` `OperatorOnly` → `OperatorOnlyPath` (`force_exit.rs:402`) |
| Cooperative spend w/o holder | 0950 Bar 1 / redteam sweep | REFUSED | `MissingHolderSig` (`force_exit.rs:381-382`) |
| Tampered vault script accepted | 0950 Bar 1 / redteam sweep | REFUSED | exact-equality in `wallet_verify_vault` (`force_exit.rs:346-352`) |
| Stale exit after rotation | 0950 Bar 3 / redteam supersession | REFUSED | `BackingSpent` (UTXO gone, `force_exit.rs:1173`) |
| Previous-holder material vs rotated vault | redteam supersession | REFUSED | `BadPreimage` / `ScriptMismatch` |
| One note → two vaults (two exits one note) | 0950 F2 | REFUSED | `by_note` → `DoubleClaim` (`force_exit.rs:833-835`) |
| Same nullifier against two vaults | redteam F2 | REFUSED | global `spent_nullifiers` + pair check (`force_exit.rs:1073-1078`) |
| Cross-vault nullifier burn (publish victim's nf) | tier-(c) Q1/F3 | REFUSED | `derive_nullifier` pair re-check (`force_exit.rs:486-488`) |
| Bare nullifier publication burns victim | 0950 Bar 2 / redteam | IGNORED | `import_confirmed_exit(None, …)` → `Ok(false)` (`force_exit.rs:1070-1072`) |
| Double assignment one vault → two notes | redteam | REFUSED | `by_vault` → `DoubleClaim` (`force_exit.rs:826-828`) |
| Blind co-signing rotation theft | 0950 F3 | REFUSED | recipient check (`force_exit.rs:705-709`) |
| Bare anchor accepted as evidence | tier-(c) Q6 | REFUSED | `CheckpointNotAuthenticated` (`force_exit.rs:955-957`) |
| Stale-epoch checkpoint accepted | tier-(c) Q6 | REFUSED | `StaleCheckpoint` (`force_exit.rs:947-949`) |
| Exit before CLTV / wrong preimage | 0950 Bar 5 / redteam | REFUSED | `CltvNotMature` / `BadPreimage` (`force_exit.rs:390-398`) |
| Resumed-pool re-credit of an exited note | 0950 F1 | CLOSED (with N2 caveat) | nullifier now bound to (note, vault) |

Every protection that the two fix commits claim to close is present at the
pinned head on the code path I traced. I found **no surviving case** from the
0950 report or the red-team trio.

---

# Part 3 — Audit of the fix diff itself for new defects

The job asks specifically about index consistency under reorg/rollback,
partial-failure states, memory growth, and ordering assumptions.

## Index consistency under reorg/rollback

`BindingRegistry` and `ExitLedger` are **in-memory, append-only, with no
rollback path.** There is no reorg model in `L1Harness` (a UTXO map + height,
no block tree), so a spend that is reorged out cannot un-insert its nullifier
or un-bind its note. The design names deep reorg as an out-of-scope tail
(`FORCE-EXIT.md` §7), so this is acceptable for the PoC, but it is a real gap
for any production port: a reorg that un-confirms an exit leaves the
nullifier "spent" forever, permanently blocking that note's exit (liveness,
not theft). See NEW finding N6.

## Partial-failure states ("binding written, index not")

`bind()` performs `leaves.push`, then `by_vault.insert`, then
`by_note.insert` with no fallible operation in between (`force_exit.rs:
836-840`). `Vec::push` and `BTreeMap::insert` do not return recoverable
errors, so there is no state in which a leaf exists but an index does not
(barring process abort, which is not a recoverable partial state). `audit()`
is present as a defensive check for future deserialization. **No defect found**
in the current single-threaded `&mut self` design; the risk is confined to a
future `Deserialize`/load path, which `audit()` exists to catch.

## Memory growth of the global nullifier set

`spent_nullifiers: BTreeSet<[u8;32]>` and `first_spent_by:
BTreeMap<[u8;32], ([u8;32], u32)>` grow monotonically, one entry per confirmed
exit, with no pruning or compaction horizon (`force_exit.rs:1044-1051`). The
diagnostic `first_spent_by` is a full second copy of the key plus a 36-byte
value, roughly doubling the per-exit footprint. For a long-lived pool this is
unbounded growth. The design already assumes the federation holds the
nullifier set (`FORCE-EXIT.md` §3), so the *existence* of the set is
expected; the *unbounded in-memory growth with a redundant duplicate* is a
production concern, not a PoC blocker. See NEW finding N5.

## Ordering assumptions the ledger now makes

`mine_unilateral_exit` orders its operations as:
`is_nullifier_spent` (line 1169) → build exit (1177) → `utxos.remove` (1178) →
`import_confirmed_exit` (1180). The value-move (`utxos.remove`) precedes the
ledger write. The read-before-move is correct, but the write-after-move means
a failure or crash between 1178 and 1180 leaves a spent vault whose nullifier
was never recorded — which, on resumption, could let the note be re-credited.
In the single-threaded harness this cannot fire (the pre-checks make the
import infallible, and `debug_assert!(imported)` documents it), but the
ordering is the wrong way round for a concurrent or crash-recoverable system.
See NEW finding N4.

---

# Part 4 — New findings (fresh sweep)

Ranked by severity. Each is marked CONFIRMED (a failure path I could trace in
the pinned code) or LEAD (a real gap whose exploit requires a not-yet-built
component, e.g. rotation or concurrency).

## N1 — CONFIRMED · MEDIUM — `BindingRegistry` is append-only; rotation (the design's primary supersession) cannot re-bind a note to a new vault

`BindingRegistry` has no `unbind`, `rebind`, or `rotate` operation. `bind()`
is the only leaf-adding path and it refuses any second assignment of a note
(`by_note`, `force_exit.rs:833-835`) or a vault (`by_vault`, `826-828`).
`plan_rotation` (`force_exit.rs:658-666`) produces only a new
`VaultDescriptor`; it has no note-commitment parameter, does not touch the
registry, and does not mint the recipient's exit package.

Consequence: under `FORCE-EXIT.md` §9.4, a holder change is final only when
the vault is **rotated** (spent into a fresh vault naming the recipient). That
rotation must move the note's binding from the old vault to the new vault. In
this code that move is impossible:

1. `bind(N, A)` succeeds; note N is bound to vault A.
2. Rotation A → B. To accept note N at vault B the wallet needs a binding
   proof for (N, B).
3. `bind(N, B)` → `by_note.contains_key(N)` → `DoubleClaim`. Refused. There
   is no other way to add the (N, B) leaf.

So a rotated note is stranded: it cannot be accepted against its new vault,
and (this generalizes my 0950 F5) the recipient also has no minted exit
package, no note, and no binding. Rotation — the design's core
circulation/supersession mechanism — is **not implementable with the current
registry**. This does not break the death-case for a note that is issued and
never transferred (the issuance path `plan_direct_pegin` wires
note↔vault↔nullifier↔exit-package correctly), but it undercuts §9.4 and the
"new holder's exit works" half of the supersession bar.

## N2 — LEAD · MEDIUM — the nullifier is `(note, vault)`-scoped, not note-scoped; it changes under rotation

`derive_nullifier(note_commitment, vault_outpoint)` binds the nullifier to the
*outpoint* (`force_exit.rs:414-420`). The design's nullifier is the note's own
linking tag (`FORCE-EXIT.md` §10.3: `J = sk⁻¹·U`, a function of the note
secret alone; §9.5 speaks of "the note's nullifier"). The two differ:

- A note-secret nullifier is constant for the life of the note, across any
  vault the note is ever backed by.
- This code's nullifier is `f(note, vault)` — it changes the moment the note
  rotates to a new vault.

Today this is latent (N1 means rotation cannot actually move a note, so each
note keeps one vault and one nullifier for life). But the moment rotation is
implemented as the design requires, the global `spent_nullifiers` set stops
meaning "this note is spent": the same note would present a different
nullifier after rotation, and a resumed pool importing `(vault, nullifier)`
pairs (`FORCE-EXIT.md` §9.5) could not detect a note re-credited across a
rotation. The double-claim exclusion then rests *entirely* on `by_note`
immutability, not on the nullifier mechanism. Resolve N1 and N2 together:
either make the nullifier note-secret-derived (the design's semantics), or
add an explicit, reviewed invariant that the nullifier is pair-scoped and
rotate the binding/ledger consistently.

## N3 — LEAD · LOW — quorum "attestation" is key-listing, not signature verification

`wallet_verify_binding` counts distinct signer pubkeys that match
`expected_operators` (`force_exit.rs:950-957`) but never verifies a signature
over the payload. `QuorumCheckpoint.signer_pubkeys` is an ordinary
`Vec<[u8;33]>`; operator keys are public, so any party can forge a checkpoint
by listing two operator keys. The fix's own comment concedes this
("Signature validity is modelled ... as possession of the attesting keys;
production replaces `signer_pubkeys` with real signature verification",
`force_exit.rs:903-909`). F6 therefore closes "bare anchor is evidence" but
does **not** yet deliver design A7's "quorum-*signed* checkpoint". Not a
regression (the whole module models signatures as key possession), but the
commit message overstates what it does, and it must be closed before any
production claim.

## N4 — LEAD · LOW — `mine_unilateral_exit` removes the UTXO before importing the nullifier

Ordering at `force_exit.rs:1177-1181`: `utxos.remove` (value moves) precedes
`ledger.import_confirmed_exit` (nullifier recorded). A failed import, a crash,
or a concurrent interleaving between the two leaves a spent vault whose
nullifier is unrecorded. Unreachable in the single-threaded harness
(pre-checks at 1169 and 486 make the import infallible; `debug_assert!` at
1181 documents it), but the correct order for a crash/concurrency-safe system
is import (or a check-and-set) before removal.

## N5 — LEAD · LOW — unbounded monotonic growth of the ledger, with a redundant duplicate

`spent_nullifiers` + `first_spent_by` grow one entry per exit forever, no
pruning/horizon, and `first_spent_by` duplicates the key plus a 36-byte value
(`force_exit.rs:1044-1051`). Expected-in-kind for a PoC, but a production port
needs a compaction/checkpoint strategy (see `FORCE-EXIT.md` §3's existing
nullifier-set assumption).

## N6 — LEAD · LOW — no reorg/rollback for the registry or ledger

Neither structure can undo a bind or a spent-nullifier. A reorg that
un-confirms an exit leaves the nullifier permanently "spent" (permanent
liveness block for that note). Consistent with the design's §7 out-of-scope
tail, but named here because the job asked specifically about index
consistency under reorg.

## N7 — INFO — `contains_subslice` is now dead code

M4 removed the byte-scan's only caller; `contains_subslice`
(`force_exit.rs:361-366`) is now unused. Cleanup only, no security impact.

## N8 — INFO — the "note commitment" is not a shielded commitment, and the nullifier is publicly derivable

`plan_direct_pegin` builds `note = 0x02 ‖ h(seed,"note",i)` and
`nullifier = f(note, outpoint)` — both deterministic, unblinded, and (the
nullifier) publicly derivable from the binding proof's public fields. No
Pedersen commitment, no value binding, no randomness. This is fine for the
script/UTXO/ledger layer the module actually exercises (and the module header
says as much), but it means none of the design's *shielded* properties
(privacy, value hiding, secret-derived linking tags) are modelled here. A
reviewer must not read this module as implementing anything stronger than
`FORCE-EXIT.md` ss11.3's claim boundary.

---

# Part 5 — Verdict per original finding

| Original finding | This re-audit |
|---|---|
| F1 (0950 F2: one note → many vaults) | **FIXED** (`by_note`) |
| F2 (red-team: per-vault nullifier reuse) | **FIXED** (global `spent_nullifiers`) |
| F2b (0950 F1: nullifier unbound) | **FIXED** (`derive_nullifier` + 3-point pair verification); reasoning was unsound and was overturned by Q1/F3 — see challenge above |
| 0950 F3 (blind co-signing rotation theft) | **FIXED** (F4 recipient check) |
| 0950 F4 (byte-scan false-reject liveness) | **FIXED** (M4 removal) |
| 0950 F5 (rotation mints no exit package) | **NOT FIXED** — generalized into N1 (registry cannot rotate at all) |
| 0950 F6 (Taproot vs P2WSH spec drift) | **FIXED** (M6 doc alignment) |
| 0950 F7 (branch behind main) | **NOT FIXED** — now 125 commits behind `origin/main` |
| QA Q6 (bare anchor / stale epoch) | **FIXED** (F6), with N3 reservation on signature modelling |

## Bottom line

The two fix commits close **every exploitable double-claim and sweep/supersession
hole** the first audit and the red team found. The double-claim exclusion now
works end to end for the issuance path: one note → one vault (`by_note`), one
(vault, note) → one nullifier (`derive_nullifier`), one nullifier → one exit
(global `spent_nullifiers`), all three verified at package construction, exit
building, and confirmed-exit import. The cross-vault nullifier burn (Q1/F3) is
closed, the holder-blinding rotation theft (0950 F3) is closed, and the raw
byte-scan liveness bug (0950 F4) is gone.

What remains is a **coherence gap, not a theft**: the registry and the
nullifier semantics are pinned to the *issuance* model, while the design's
§9.4 makes **rotation** the primary supersession mechanism. The append-only
registry (N1) and the pair-scoped nullifier (N2) mean rotation cannot move a
note, and if it ever does, the nullifier/ledger no longer tracks note
lifetime. N1/N2 are the finding to hand to Muse, and the two should be
resolved together (note-secret-scoped nullifier, or an explicit pair-scoped
invariant with a registry `rotate` operation) before any fix job that
implements the transfer/rotation path. N3 (signature modelling), N4
(ordering), N5/N6 (memory/reorg) are production-readiness leads, not PoC
blockers.

*Analysis only — no code changes made. This is an independent-review artefact
for Muse's tier-(c) verification; every finding is intended to be re-derived
from the cited lines before it counts.*
