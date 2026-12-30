# PR #1064 — second-lineage verdict (adversarial)

- **Verdict:** PASS
- **Head reviewed:** `2941a763250cba7d809bcc61a7f2fee82f300723` — the pinned head.
  The branch head has **not** moved; `HEAD` on the job branch is exactly the
  pinned commit. No other head was reviewed.
- **Lineage:** DeepSeek (deepseek-v4-pro) — second, independent lineage for
  the crypto-class two-verdict rule (#306 Gate 1 for #751). Muse's PASS of
  record is on the same pinned head.
- **Method:** read-only adversarial diff review of the three PR commits
  (`3c828a3345`, `5b16ddf2c0`, `2941a76325`) against
  `origin/main` (merge base `999b34e513`), plus a local build and run of the
  changed suites. No source, consensus, or crypto code was modified.

## What I ran

```
cargo test --release --manifest-path rust/Cargo.toml \
  -p mastercoin-shielded --test canonical_spent_registry_306
# -> 16 passed; 0 failed (1.61s)

cargo test --release --manifest-path rust/Cargo.toml \
  -p mastercoin-shielded --test vault_guaranteed_exit_e2e \
                          --test exit_import_nullifier_release
# -> vault_guaranteed_exit_e2e: 4 passed; 0 failed
# -> exit_import_nullifier_release: 2 passed; 0 failed
```

Total: 22 tests across the three changed/adjacent suites, all green.
Build is `cargo 1.100.1` / `rustc 1.100.1` on `win32`. Only pre-existing
warnings (unused `Read`/`Write` imports in `pool_server.rs`, dead
`find_common_ancestor` in `operator.rs`); none introduced by this PR.

## Scope of review

The core claim — ONE canonical spent registry owning the spent-fact for the
pool-spend path and the L1 force-exit path — is implemented in
`rust/crates/mastercoin-shielded/src/spent_registry.rs` and wired through
`pool_server.rs` / `force_exit.rs`. I hunted the six categories the task
names; each is summarized below with the concrete conclusion.

### 1. Bypass hunt — clean

The former `ShieldedPoolState.nullifiers` and `pending_nullifiers`
`BTreeSet`s are deleted; the only remaining `nullifiers` surface is the
read-only `nullifiers()` view over `SpentRegistry::canonical_nullifiers()`
(`pool_server.rs:263`). Every writer is `pub(crate)` on `SpentRegistry`
(`pin_canonical_nullifier`, `record_pool_spend`, `record_exit_spend`,
`reserve_pending`, `clear_pending`, `rebuild_pending`,
`retire_pinned_for_rotation`, `record_swap_lock`, `settle_swap_lock`,
`release_swap_lock`), and the only mutable escape hatch is
`ExitLedger::spent_registry_mut`, also `pub(crate)` (`force_exit.rs:1801`).
The stray `nullifiers.insert(tx.nullifier)` at `shielded.rs:774` is a
function-local set inside `verify_shielded_event_log` (legacy event-log
batch verification), not persisted pool state. No second writer or direct
set insert exists on any pool/exit path. Pin insertion always re-verifies
the DLEQ proof (`SpentRegistry::pin_canonical_nullifier` → `validate_pin` →
`verify_canonical_nullifier`, `spent_registry.rs:440-454`).

### 2. Pin / DLEQ soundness — sound

The DLEQ is a textbook Chaum-Pedersen for `note_pk = sk·G` and `U = sk·J`
(equivalently `J = sk⁻¹·U`), which is exactly `compute_triptych_nullifier`
(`triptych.rs:45`). `J` is therefore uniquely determined by `note_pk`, so a
holder cannot pin a decoy `J'` — for any fixed `note_pk = sk·G` there is a
single `J' = sk⁻¹·U`, and the verifier's second equation
`point_add(scalar_mul(s,J'), scalar_mul(e,U)) == r_j` fails for any other
`J'` (`spent_registry.rs:176-177`). Domain separation is present
(`DLEQ_DOMAIN = "Mastercoin:CanonicalNullifier:DLEQ:v1"`), `s.is_canonical()`
is enforced, and off-curve/infinity points are rejected. The value proof is
a Schnorr knowledge-of-blinding proof over the excess
`C - denom·H_BTC` (`spent_registry.rs:218-236`), so it binds the commitment
to exactly the vault denomination (the `(amount−denom)·H_BTC` residue is only
`r·G` when `amount == denom`, since `log_G(H_BTC)` is unknown). Same-note
re-pin with a different `J` is refused (`ConflictingPin`), and the
`note_by_nullifier` reverse index keeps the pin bijection structural.

The one note here is that the DLEQ proof is **not bound to `pool_id`**
(`dleq_challenge` hashes commitment/pk/J/U/r_g/r_j only,
`spent_registry.rs:101-119`). It is not exploitable on its own: the value
proof *is* pool-bound (`vault_value_proof_context` includes `pool_id`,
`network_tag`, vault outpoint, denomination, commitment, pk, J), and a vault
bind requires both. Cross-pool replay of the *DLEQ bytes* is therefore
harmless; see the cross-pool note below.

### 3. Swap-lock interaction — correct, and pre-existing

`check_exit` deliberately permits a confirmed L1 exit over an unsettled swap
lock (`spent_registry.rs:397-400`: the `swap_reservations` guard). I traced
the full state machine and could not turn the exception into a double-spend:

- lock → exit: `record_exit_spend` records the note L1-exited, keeps `J` in
  `canonical`, and removes `J` from `swap_reservations`
  (`spent_registry.rs:489-494`). The doomed-swap purge then finds the swap,
  and `release_swap_lock` returns `false` (already removed), so `J` stays
  spent — the note is single-spent.
- exit → claim/refund: the swap record is purged, so `claim`/`refund` fail
  with "unknown swap_id"; no shielded output is minted.
- The Maker can neither learn the adaptor secret `t` *and* exit, because
  learning `t` requires the taker's claim, whose `settle_swap_lock` marks the
  note pool-spent (`pool_spent_notes`), after which `check_exit` refuses
  `NoteSpent` (`spent_registry.rs:391-393`). So the "strand the counterparty"
  path is griefing only (both legs voided, no value extracted), and it is the
  same behavior the pre-PR pool already had ("the pool voids the lock, as
  before").
- lock → decoy exited (innocent Maker): the purge correctly releases only the
  *still-reserved* nullifiers; the actually-exited note's `J` remains
  `canonical`. No re-spend of an exited note is possible.

### 4. Reorg / supersession — fail-closed

`BindingRegistry::rotate` consults `is_spent_or_queued` before any mutation
(`force_exit.rs:1304-1312`), so a queued/spent/pending canonical nullifier
blocks rotation, and the pool rotation path retires the pinned nullifier
(`retire_pinned_for_rotation`) in the same staged step. A confirmed exit
cannot be dropped by a later rotation (test 5 asserts byte-identical registry
views after the refusal). The registry is forward-append only (no rollback),
so a reorged-out exit permanently keeps `J` spent — fail-closed toward
"never double-spend", at the cost of a possible liveness brick. That liveness
property is pre-existing (see note 5).

### 5. Test honesty — honest

All four attack tests assert the exact `SpentError` variant at the registry,
not merely "some error":

- (1) pool→exit asserts `check_exit == Err(SpentError::NoteSpent)` and that
  the refused import leaves `exit_nullifiers` untouched.
- (2) exit→pool asserts `check_pool_nullifier == Err(SpentError::CanonicalNullifierSpent)`.
- (3) double-exit asserts `check_exit == Err(SpentError::NoteSpent)` and
  standalone `import_confirmed_exit == Err(ForceExitError::DoubleClaim)`.
- (4) double-pool-spend asserts `check_pool_nullifier == Err(SpentError::CanonicalNullifierSpent)`.

They are mutation-sensitive in the right place: `attack_unpinned_double_spend_refused_by_nullifier_check_alone`
(test 13) deliberately spends an *unpinned* note so no L1-exit ring check can
fire first, isolating `is_spent_or_queued` as the sole refusal. Test (1) is
the direction that was open pre-PR (pool Triptych set and the pair-derived
exit set shared no writer or nullifier), so it would fail on pre-`main`. The
commit's "mutating `is_spent_or_queued` to false now fails 3 tests" is a mild
undercount (I count at least tests 2, 4, 11 and 13), but that does not affect
honesty — the exact-variant assertions are all present.

---

## Findings (severity-ranked)

No finding below names a live exploit path against the pinned head, so none
is a blocker. Each is labeled accordingly.

### MEDIUM — unpinned vault-bound notes retain the pre-fix pool-spend→exit double-spend (note, not a live exploit)

`SpentRegistry::record_pool_spend` marks a note `pool_spent_notes` **only if
it is pinned** (`note_for_pinned`, `spent_registry.rs:469-471`). An unpinned
note's pool spend therefore leaves `is_note_spent` false and leaves no pin
for `check_exit` to consult (`spent_registry.rs:397`), so a later L1 exit of
that note succeeds — the exact shape #306 Gate 1 was built to close.

Concrete sequence: (a) a vault-backed note admitted with `canonical_pin =
None`; (b) holder pool-spends it (`record_pool_spend` writes `J` to
`canonical` but no `pool_spent_notes` entry); (c) holder L1-exits it —
`check_exit` sees `is_note_spent == false`, no pin, fresh pair-derived
nullifier → allowed.

Why this is a note and not a blocker: the only path that can create an
unpinned vault-bound note today is WAL replay of a pre-Gate-1 vault-bind
record (`apply_vault_pegin_inner` with `canonical_pin: None`,
`pool_server.rs:1032-1036` / `1478`), reachable only from
operator-controlled, pre-existing state. `peg_in_vault_backed` — the sole
public bind path — always carries a pin (`pool_server.rs:978`), and there is
no HTTP route that binds a vault without a pin. Because
`FORCE_EXIT_ACTIVATION_BLOCK` is `NEVER_ACTIVATED`, no production vault binds
have occurred, so no exploitable unpinned vault note exists. It is a
migration invariant worth an explicit future guard (e.g., refuse
`canonical_pin == None` on any non-replay admission), not a defect at this
head.

### LOW — queued-transfer path skips output-commitment freshness (liveness wedge, not a double-spend)

`check_output_commitments` is enforced on immediate transfer
(`apply_transfer_m2_inner`, `pool_server.rs:537`), swap lock/claim/refund
(`:749`, `:750`, `:836`, `:910`), and the HTTP `POST /v2/transfer` handler
(`:2441`), but **not** on `queue_transfer_m2` (`:489-513`) nor
`process_epoch_submit`. A transfer queued with a duplicate output commitment
passes queue, then the staged `apply_transfer_m2_inner` inside `flush_epoch`
rejects it and `flush_epoch` returns `Err`, wedging the epoch for all queued
transfers. This requires minting a commitment that collides with an existing
note or a batch peer, i.e. knowing the target's `(amount, blinding)` — not
attacker-available in practice — so it is a fail-closed liveness DoS, not a
value-double-spend.

### LOW — non-atomic live mutation in `apply_vault_pegin_inner` (defensive smell)

The WAL record is appended and `note_tree`/`notes`/`exit_registry` are
mutated before `pin_canonical_nullifier` is called
(`pool_server.rs:1112-1128`). The call re-verifies the DLEQ proof but cannot
fail in practice (`validate_pin` already passed and nothing in between writes
pins). It is a latent atomicity smell, not an exploitable path.

### LOW (note) — DLEQ pin is not pool-bound; cross-pool double-binding is out of scope

The DLEQ proof omits `pool_id`. The value proof is pool-bound, so the pin
bytes cannot be replayed verbatim across pools, but a holder can *recompute*
both proofs and bind the same vault outpoint + note in a second pool. Each
pool's registry then independently considers the note unspent, so a
pool-spend in pool A and a pool-spend/exit in pool B are not seen by either
registry. This is an inherent single-pool boundary (`SpentRegistry` is
per-`ShieldedPoolState`, `pool_server.rs:222`), unchanged by the PR and
outside its stated scope (one registry for the pool + its L1 path). Recorded
for completeness; not a regression.

### LOW (note) — reorg coverage does not exercise the canonical nullifier

The reorg tests (`exit_import_nullifier_release.rs`) bind with `bind()`
(unpinned) and therefore exercise only the pair-derived exit-nullifier
spent-fact, not the pinned `J`. Test 5's comment defers reorg of the
confirming block to that standalone suite. The forward-append-only design
means "once spent, always spent" holds for `J` as well, but no test
demonstrates a reorged-out exit leaving a pinned note permanently
exit-only (the fail-closed liveness cost). Coverage gap, not a defect.

### Privacy (note) — pin reveals `J` and makes pinned-note pool spends linkable to the operator

The pin discloses `J` to the operator at binding, and the separate
`pool_spent_notes` set lets the operator resolve exactly *which* pinned note
was spent in-pool (the commitment ↔ `J` mapping is explicit via
`note_by_nullifier`). For non-vault notes nothing changes (never pinned,
full Triptych unlinkability). For vault-bound notes the incremental leak is
small: the operator already learns the note↔vault↔holder binding at peg-in,
so recognizing the note's later spend adds a spend-timing/confirmation
signal, not a new holder identity. The decoy-set property is preserved —
pool-spent pinned notes are deliberately **not** ring-banned
(`spent_registry.rs:255-266`, `pool_server.rs:386-393`), so sibling
transfers, epoch batches, and locked swaps keep the pool-spent note as a
valid decoy (tests 7-9, 16). This tradeoff is acknowledged in the module doc
(`spent_registry.rs:26-30`) and is the necessary cost of a canonical
nullifier shared by both paths. No action required; recorded per task item 6.
