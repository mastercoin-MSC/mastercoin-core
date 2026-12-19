# QA evidence pack — PR #530 (#306 production wiring slice 1)

- **Verdict:** **NEEDS-WORK.** The rotation-binding half is sound and
  genuinely attack-tested, and the daemon wiring is faithfully
  parked-by-default with clean fail-closed minting. One defect blocks:
  **a single unmintable vault deposit permanently wedges the L1 bridge
  scan** (§6.1) — wrong amount, expired funding window, or a
  crash-window pool refusal aborts every subsequent scan at the same
  block, halting all peg-ins until manual surgery. Anyone who learns a
  vault address can trigger it with a wrong-amount payment. Two
  smaller required fixes (DCO trailers, §6.4; pool dry-run parity,
  §6.2) and one test gap (daemon auth-negative tests, §5-A) complete
  the list in §8. Nothing in the PR breaks consensus: no `src/`
  change, activation still `i32::MAX`.
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did
  not author PR #530, its branch, or any file it changes. Nothing was
  posted on PR #530; this file is the verdict of record for this job.
- **Job:** `20261219-1648-muse-mastercoin-530-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1648-muse-mastercoin-530-qa-pack`
  (based on `origin/main` at `39a1c6d154`); this file is the only
  change. Docs only — PR #530 and its branch were not modified.
- **Evidence limit (stated plainly):** the sandbox cannot reach
  github.com and `gh` was not used, and no `refs/pull/*` PR object is
  fetched locally. The PR *body* text of #530 is therefore **not in
  the evidence available to this pack**. Claims were checked from the
  texts that are in the local refs: the rotation commit message
  (verbatim, §3-R), the feat/test commit subjects, the
  `FORCE-EXIT.md` paragraphs the PR itself adds, and the
  `exit_wiring.rs` module doc. If the GitHub PR body asserts anything
  beyond those texts, it is unverified here (§7). No Rust test was
  run here either: `cargo`/`rustc` are absent from this sandbox
  (`cargo --version` → not recognized). Run-green claims rest on code
  reading plus the rotation commit's own test claim, quoted in §3-R7.

---

## 1. Pinned head and identification

| Item | Value |
|---|---|
| PR | #530, `feat(shielded): #306 production wiring slice 1 - daemon peg-in/peg-out force-exit path` |
| Pinned head (exact) | `5fd27f9ef6a10264397b653163cef56243004113` (`origin/muse/20261219-1405-306-production-wiring`) |
| Head subject | `test(shielded): daemon-level e2e for #306 vault wiring + design note` (2026-12-19T14:22:04-05:00) |
| PR base | `53b113058359c8475429d6c1fd13649643166210` (merge of PR #460, 2026-12-19T12:51:16-05:00) |
| Commits in PR | 3: `04329e8de7` rotation binding; `5b6177863a` daemon wiring; `5fd27f9ef6` daemon e2e + design note |
| Diff (base → head) | 12 files, **+3848 / −6** (numstat in §2) |
| State on fetched `main` | `origin/main` = `39a1c6d154` (merge of PR #541) does **not** contain the PR; none of its three new files exist on `main` (`git ls-tree` empty for `exit_wiring.rs`, `tests/rotation_binding.rs`, `tests/force_exit_daemon_e2e.rs`) |

**Identification method.** With no fetched PR object, the branch was
identified by subject match against local origin refs: it is the only
ref whose commits implement daemon peg-in/peg-out force-exit wiring
(pool/bridge/wallet). The nearby look-alike,
`origin/muse/20261219-1510-signet-e2e-517-fix` (`c90c10837f`, signet
end-to-end test), contains no wiring commits (`5b6177863a`,
`5fd27f9ef6` absent from its history) and is a different change.
Residual uncertainty is limited to the PR-number mapping itself; the
pinned tree below is unambiguous.

**Mergeability vs current `main`.** `main` advanced two commits past
the base (`82a894171d` docs pack + merge `39a1c6d154`), touching only
`doc/mastercoin/rereview/516-QA-PACK.md` — disjoint from every PR
file. `git merge-tree --write-tree origin/main 5fd27f9ef6…` exits 0
(tree `e8f7d9a645…`): the PR merges cleanly onto current `main` with
no rebase needed for conflicts (run here, §7).

## 2. Change set by area (base `53b1130583` → head `5fd27f9ef6`)

| Area | Files | +/− |
|---|---|---|
| Rotation binding (commit `04329e8de7`) | `rust/crates/mastercoin-shielded/src/force_exit.rs`, `tests/rotation_binding.rs` (new), `doc/mastercoin/design/FORCE-EXIT.md` | 262/1, 440/0, 13/0 of doc |
| Daemon wiring core (commit `5b6177863a`) | `src/exit_wiring.rs` (new, 322), `src/lib.rs` (module decl), `src/pool_server.rs` (609/0), `src/wallet_daemon.rs` (740/0), `src/l1_bridge.rs` (143/2) | see left |
| Daemon binaries | `src/bin/mastercoin-shielded-bridge.rs` (60/1), `src/bin/mastercoin-shielded-pool.rs` (72/2), `src/bin/mastercoin-shielded-wallet.rs` (23/0) | parked-by-default flags |
| Daemon e2e (commit `5fd27f9ef6`) | `tests/force_exit_daemon_e2e.rs` (new, 1144), `FORCE-EXIT.md` (+19) | mock-node + gated regtest |

Totals: `exit_wiring.rs` +322/0, `force_exit.rs` +262/−1,
`wallet_daemon.rs` +740/0, `pool_server.rs` +609/0, `l1_bridge.rs`
+143/−2, bins +155/−3, tests +1584/0, doc +32/0, `lib.rs` +1/0.
Deletions are doc/comment lines only (verified in the `force_exit.rs`
and `l1_bridge.rs` diffs): no existing logic line is removed or
altered except the two additive condition extensions noted in §3-D1.

Scope facts that bound the review:

- **No consensus surface.** Zero `src/` files; the only C++-adjacent
  constant, `FORCE_EXIT_ACTIVATION_BLOCK`, is unchanged at
  `i32::MAX` (`force_exit.rs:130`, asserted at `:1798`). Denominators
  (`:132`) and `CLTV_DECREMENT_STEP = 1008` (`:134`) are pre-existing
  and unchanged by this diff.
- **No mirrored-module edits.** None of the twelve mirrored
  shielded modules (`AGENTS.md` list) is touched; there is no
  `contrib/mastercoin/poc-rs/` change, so mirror parity is not
  engaged by this PR.
- **New trust surface is daemon-local.** Pool HTTP routes, bridge
  scan branch, wallet HTTP routes, one sidecar file. All checked in
  §3–§6.

## 3. Claim-by-claim verification

Citations are to the pinned tree `5fd27f9ef6`. Verdicts: **True** /
**True with caveat** / **False** / **Unverifiable here**.

### R — rotation commit `04329e8de7` body

- **R1 premise:** *"The binding registry was append-only, so a note
  could not be re-bound (`bind` refused with `DoubleClaim`) and
  `plan_rotation` returned only the L1 rotation…"* — **True.** At
  base `53b1130583`, `force_exit.rs` has `bind` and no `rotate` /
  `superseded` (checked via `git show`); `plan_rotation` remains the
  pure L1 half at head (`force_exit.rs:802`).
- **R2:** *"`BindingRegistry::rotate` moves the live binding by
  replacing its leaf in place (same leaf index) inside one
  check-then-mutate operation."* — **True.** `rotate` at
  `force_exit.rs:1162`; every check (spent, bound-pair match,
  holder authority, `verify_rotation_outputs`, destination fresh)
  precedes the mutation block at `:1239-1244` (`leaves[idx] =
  new_leaf`, index swap, `superseded.push`). Leaf index returned
  unchanged and asserted in tests (`rotation_binding.rs:84-85`).
- **R3:** *"superseded pair retained as audit-only history, never
  live, never importable, superseded vault never bound again."* —
  **True.** `superseded_bindings()` accessor `:1014`;
  `is_superseded_vault` `:1018`; `bind` refuses superseded vaults
  with `DoubleClaim` `:1111-1113`; `audit()` rejects any superseded
  vault present in the live index (`:1085`ff); live indices are the
  only resolution paths (`by_note`/`by_vault`), and rotation removes
  the old vault from `by_vault` in the same operation (`:1240-1242`).
- **R4:** *"Rotation consults the `ExitLedger` per-note spent set:
  spent stays spent and cannot rotate; after rotation an exit
  against the old vault is refused while the new pair
  imports/exits exactly once."* — **True.** Spent check is first in
  `rotate` (per-note set plus both pair nullifiers, `DoubleClaim`);
  old-pair import refusal follows from R3 (no live pair) and is
  test-pinned (`rotation_binding.rs:173-181,205-215`). Exactly-once
  import/exit is `ExitLedger`/`L1Harness` behaviour from #416,
  re-asserted here (`:200-212`).
- **R5:** *"Rotation requires the old vault holder's authority
  (no operator-only re-binding) and a new vault naming the stated
  holder, exactly one verified re-binding step from the old."* —
  **True.** Authority equality against `old_vault.holder_pubkey`
  else `MissingHolderSig`; quorum validation guarantees holder ≠
  operator, so an operator key cannot satisfy it (`:1198`ff region
  in `rotate`); `verify_rotation_outputs(old, new,
  expected_new_holder, …)` and denomination equality follow.
  Authority is modelled as pubkey-identity possession, disclosed in
  the code doc (`force_exit.rs` module doc, rotation section) —
  true as a library statement; the daemon wiring in this PR does
  not expose `rotate` over HTTP at all (no pool/wallet route calls
  it), so no signature check is needed or claimed at daemon level.
- **R6:** *"`plan_note_rotation` mints the fresh exit package
  against the new vault before touching the registry (a failed
  rotation moves nothing)… `plan_rotation` stays as the pure L1
  half."* — **True.** `plan_note_rotation` (`:860`) calls
  `plan_rotation` (`:802`), then `ExitPackage::new` (verifies
  preimage hash + pair nullifier), then `registry.rotate`. Any
  `?` before `rotate` leaves the registry untouched; `rotate`
  itself checks before mutating (R2). Failure-atomicity is
  test-pinned by root-equality assertions
  (`rotation_binding.rs:246,286,361`).
- **R7:** *"Six tests in `rotation_binding.rs` cover… Full
  mastercoin-shielded suite green outside the seat sandbox (two
  pre-existing `wallet_daemon` socket-bind failures inside it,
  unrelated)."* — **True as to count** (six `#[test]` fns at
  `:63,152,222,259,298,371`; classification in §4). **Unverifiable
  here as to suite-green:** no `cargo` in this sandbox (§7). The
  socket-bind caveat is plausible for a sandboxed seat and is the
  author's own disclosure; this pack neither confirms nor disputes
  the `green outside sandbox` half.

### F/D — wiring commit subjects and added design text

- **F1/F2 (feat subject):** *"wire #306 force-exit into
  pool/bridge/wallet daemons (parked by default)."* — **True.**
  Pool: `force_exit: Option<ForceExitPoolState>` defaults `None`
  (`pool_server.rs:238,270`); `enable_force_exit` (`:277`) is the
  only setter, called from the pool binary only under
  `--force-exit-operators` (3 pubkeys, `set_once`; network tag
  without operators is a startup error). Parked routes fall through
  to the ordinary 404 (`:1504-1518,1563`), and `state_root` commits
  to bindings only when `leaf_count > 0` (`:329-338`), so a parked
  or configured-but-unused pool roots byte-identically (test-pinned
  `force_exit_daemon_e2e.rs:570-586`). Bridge:
  `btc_vault_intents` empty by default (`l1_bridge.rs:322` region,
  `:362` init); the only pre-existing lines changed widen
  `scan_btc`/`btc_deposit_addrs` with the vault key set
  (`:646-656`), a no-op when empty. Wallet: endpoints are additive
  (no existing handler changed); there is no wallet-side config
  gate — `prepare` accepts caller-supplied operator keys
  (`wallet_daemon.rs:789`), so "parked" on the wallet means
  "nothing is minted/bound until a configured pool+bridge act",
  not "routes refuse". The subject claim holds for the system;
  per-daemon reading is pool/bridge-gated, wallet-additive.
- **D1 (`FORCE-EXIT.md:125`ff):** *"…bridge matches the confirmed
  exact-denomination deposit and mints note + binding as one atomic
  pool step (a deposit whose binding cannot be produced mints
  nothing)…"* — **True with caveat (§6.1).** Pool side:
  `peg_in_with_vault` (`pool_server.rs:411`) validates descriptor +
  operator set + dry-run bindability (`:433-453`), writes WAL
  (`:455-468`), then binds before minting under one `&mut self`
  (`:474-486`); any refusal precedes both mutations. Bridge side
  checks exact amount (`l1_bridge.rs:798-803`) and funding window
  (`:814-823`) before POSTing, and propagates any pool refusal
  (`:847-853`). Caveat: refusal aborts the whole bridge scan
  permanently (the undisclosed wedge, §6.1) — "mints nothing" is
  true; "and carries on" is not claimed in the doc but is the
  production expectation the fix must restore.
- **D2:** *"…the wallet finalizes its exit package against the real
  funding outpoint…"* — **True.** `finalize_force_exit_pegin`
  (`wallet_daemon.rs:847`) parses the display txid via
  `outpoint_from_display_txid` (`:861`), re-derives the preimage by
  plan index (`:863`), and builds `ExitPackage::new` with
  `derive_nullifier(note, outpoint)` (`:868`). Caveat: no chain
  lookup verifies the outpoint exists or pays the denomination —
  the wallet daemon trusts its authenticated local caller's
  txid/commitment pairing (self-harm only, §6.5).
- **D3:** *"…unilateral exit runs from the wallet daemon through
  the #495 serializer with no operator contact."* — **True.**
  `unilateral_exit` (`wallet_daemon.rs:891`) takes only a stored
  package + the wallet's own `l1_rpc`; it builds via
  `exit_l1::build_and_serialize_exit` (`:914`, #495 code unchanged
  by this PR), probes `testmempoolaccept`, broadcasts, and checks
  the returned txid (`:926-939`). The regtest e2e stops pool and
  operator signers before exiting (`force_exit_daemon_e2e.rs:1002-1031`).
- **D5 (`FORCE-EXIT.md:125`ff):** *"an in-pool transfer does not
  move a binding… a transferred note is exit-uncovered for its new
  holder until rotation wiring lands — observable in the daemon
  APIs."* — **True, and honestly stated.** No transfer path touches
  `force_exit` state (pool `submit/queue_transfer_m2` unchanged);
  both e2e tests assert the recipient holds no package and no
  binding (`force_exit_daemon_e2e.rs:548-567`; regtest flow exits
  only Alice's retained note, `:982-1000`). This is a disclosed
  slice-1 limitation, not a hidden defect — but it means enabling
  this wiring in production ships exit-uncovered transferred notes
  until the rotation-wiring follow-up lands. Maintainers should
  treat that as an activation decision, not a code surprise.
- **D6 (`FORCE-EXIT.md:277`ff, rotation paragraph):** mirrors R2–R6
  — **True** on the same evidence.
- **`exit_wiring.rs` module doc (`:10-14`):** *"Activation stays
  parked… nothing here changes any consensus rule… with no config
  every daemon behaves exactly as before."* — **True** per F1/D1
  evidence (wallet additive-endpoints nuance noted in F1). The
  disclosed shape limits (`:16-30`: fresh-vault-only wire form,
  `plan_direct_pegin` synthetic-outpoint bypass) are accurate:
  `VaultBindingClaim` carries only `VaultDescriptor::new` inputs
  (`:73-80`) and the wired flow never calls `plan_direct_pegin`.
- **Policy disclosure (`exit_wiring.rs:45-51`):**
  `MAX_FUNDING_HEIGHT_LAG = CLTV_DECREMENT_STEP` (1008) is labelled
  a slice-1 policy value awaiting a maintainer ruling. **Accurate
  and properly flagged in-code**; recorded here so the ruling is
  tracked, not because the value is wrong.

## 4. Test-by-test classification (canonical attack/failure actually exercised)

Per the job rule: *a test that only feeds invalid inputs does not
count as an attack test.* **Attack test** below means a concrete
adversarial action is attempted against live state and refusal +
state-preservation is asserted. **Failure-mode test** means a
crash/consistency property. Everything else is happy-path or
input-validation and is labelled as such.

### `tests/rotation_binding.rs` (6 tests, all library-level)

| Test (line) | Canonical attack / failure exercised | Class |
|---|---|---|
| `rotation_moves_the_one_live_binding_and_mints_a_fresh_exit` (`:63`) | Happy-path rotation; embedded attacks: stale-pair binding proof refused under new root (`:124-127`), second live binding refused (`:132-135`), re-binding retired vault to another note refused (`:136-140`), binding live vault to another note refused (`:141-144`) | Happy + attack assertions |
| `exit_against_old_vault_refused_after_rotation_new_vault_works` (`:152`) | **Stale-exit replay:** confirmed-exit import against rotated-away vault refused, spends nothing (`:173-181`); L1 exit with stale package after rotation spend → `BackingSpent` (`:190-194`); replaying either package after the new exit → `DoubleClaim` (`:200-201`); double import → `DoubleClaim` (`:209-212`) | **Attack** |
| `rotate_a_spent_note_is_refused_and_moves_nothing` (`:222`) | **Rotate-a-spent-note (double-spend via re-binding):** refused `DoubleClaim`; root unchanged, binding unmoved, no superseded entry (`:233-252`) | **Attack** |
| `rotate_without_the_old_holders_authority_is_refused` (`:259`) | **Operator-only re-binding:** operator key, recipient-only key, and stranger key each refused `MissingHolderSig`; root unchanged (`:266-288`) | **Attack** |
| `rotate_to_a_vault_the_holder_does_not_control_is_refused` (`:298`) | **Vault substitution:** attacker-holder vault refused `ScriptMismatch` (`:310-323`); operator-as-recipient refused (`:326-336`). Tail cases (unknown note, wrong old vault, same outpoint) are invalid-input refusals, not attacks | **Attack** (+ validation tail) |
| `rotate_twice_in_sequence_only_the_latest_binding_is_live` (`:371`) | **Rollback/replay via rotation chain:** rotate-back onto either retired vault or the live vault refused (`:412-418`); exits against both superseded vaults refused at import and on L1 (`:422-439`) | **Attack** |

Verdict on this file: five of six tests are genuine attack tests
with state-preservation assertions (root equality / empty superseded
list), exactly the §A shape. This is the strongest part of the PR.

### `src/exit_wiring.rs` unit tests (4, inline)

| Test (line) | Exercises | Class |
|---|---|---|
| `claim_wal_round_trip` (`:278`) | Encode/decode equality; short-buffer decode → `None` | Validation |
| `claim_descriptor_validates_and_window_enforced` (`:285`) | Rogue-operator claim refused `DegenerateQuorum`; funding window ±1 block refused | Validation (boundary) |
| `derivation_is_deterministic_and_domain_separated` (`:304`) | Seed-derivation determinism + domain separation | Happy/property |
| `vault_address_is_p2wsh_for_network` (`:314`) | P2WSH encoding round-trip | Happy |

None is an attack test; none pretends to be. Fine as unit coverage.

### `tests/force_exit_daemon_e2e.rs` (2 tests)

`daemon_vault_pegin_transfer_and_parked_gates` (`:242`, mock L1 node):

| Assertion block (lines) | Canonical failure exercised | Class |
|---|---|---|
| Non-expressible 155,000 prepare refused, no plan (`:305-319`) | Remainder silently uncovered — refused before any address exists | Failure-mode (input validation with fund-safety consequence) |
| Atomicity probes (`:463-494`): rogue-operator claim and off-ladder denomination POSTed to `/v2/pegin-vault` with admin bearer → refused; `note_count` still 4 | **Vault substitution at the pool mint door / wrong-denomination mint:** attempted mint refused, zero state change | **Attack-shaped** (attacker must hold admin bearer — i.e. a compromised/misbehaving bridge — but refusal is real and asserted) |
| Wrong-amount 90k deposit aborts scan (`:496-508`) | **Underfunded vault deposit must not mint** — refused fail-closed. Note: the test *also encodes the §6.1 wedge* as expected behaviour (`expect_err` on the scan) | Failure-mode (fail-closed), outcome to change with F1 |
| Transfer-gap observability (`:545-567`) | Documents uncovered recipient (Bob: no package, no binding) | Happy-path documentation of D5 |
| Parked parity + 404 (`:569-611`) | Parked pool byte-identical root; force-exit routes 404 | Gate test |
| WAL replay with/without config (`:613-630`) | **Crash recovery:** bindings survive replay; replay without operator config fails closed | Failure-mode (crash consistency) |

`regtest_daemon_vault_exit_e2e` (`:677`, env-gated, skips without
`omnicored` unless `REQUIRE_EXIT_DAEMON_REGTEST=1`):

| Assertion block (lines) | Canonical failure exercised | Class |
|---|---|---|
| Full flow: fund → mint+bind → finalize → transfer → kill pool+operators → CLTV mine → wallet-RPC exit, exact 98,640+1,000+360=100,000 (`:816-1060`) | Liveness under operator-set death (the §9 property slice 1 exists for) | Happy-path e2e |
| Evidence scan + pool import (`:1062-1132`) | **Double import replay:** second identical import refused (`:1124-1131`) | **Attack assertion** (single) |

**Daemon-level attacks with no test** (code-checked, §5-A):
unauthenticated/wrong-bearer POST `/v2/pegin-vault` and
`/v2/force-exit/import-exit` → 401 (handlers exist at
`pool_server.rs:1847,1916`; no test sends a bad/missing token);
wallet force-exit routes without token → 401 (single gate at
`wallet_daemon.rs:2346`; untested for the new routes); bridge
funding-window expiry refusal (`l1_bridge.rs:814`); wallet exit
before CLTV maturity refused (serializer-side, #495); finalize
against an unfunded/wrong outpoint (no chain check exists to test —
§6.5); bridge crash-window replay (pool minted, bridge state not
saved → rescan) — currently wedges, §6.1.

## 5. SECURITY-CHECKLIST run (every item, for this change set)

Checklist: `SECURITY-CHECKLIST.md` (16 Dec 2026), §A/B/C. Verdicts
are for PR #530's diff at the pinned head; pre-existing behaviour
inherited unchanged is marked as such, not silently passed.

| Item | Verdict | Reason (one line; detail in §6) |
|---|---|---|
| A. Attack tests | **FAIL** (partial) | Rotation file is exemplary (§4), but daemon-surface attacks are missing: no auth-negative, funding-window, crash-replay, or pre-CLTV exit test; the one bridge fail-closed test encodes the §6.1 wedge as expected |
| B1. Address balances / absolute deadlines | **PASS** | No relative timelock introduced; vault CLTV is absolute-height ladder (pre-existing #416), funding lag is a block-count window, not OP_CSV on a coin |
| B2. Destination address types | **PASS** | Vault funding address enforced P2WSH-shaped (`exit_wiring.rs:203-205`); exit payout is an L1 BTC destination (witness kinds valid there), not an Omni token credit; Exodus/lock-address rules belong to untouched Omni paths. Minor: bridge intent address string is operator-supplied and not checked against the descriptor (§6.5) |
| B3. Reorgs/rollbacks fail closed | **FAIL** (inherited) | Bridge `rollback_to_height` (`l1_bridge.rs:584`) rolls back cursor/hashes only — pool notes/bindings minted from a reorged-out deposit are never un-minted, for vault deposits exactly as for pre-existing ordinary peg-ins. Not introduced by #530; not fixed by it either |
| B4. Replay / single use | **PASS** | `bind` DoubleClaim both directions (`force_exit.rs:1105,1111,1118`); import-once; bridge `mint_key` dedup with per-mint `save_state` (`l1_bridge.rs:729-735`). Crash-window replay fails closed (wedge, §6.1) rather than double-minting |
| B5. Nullifiers/seeds bound to note | **PASS** | Fresh package, finalize, and sidecar reload all derive `derive_nullifier(note, vault_outpoint)` (`force_exit.rs` plan_note_rotation; `wallet_daemon.rs:868,1059`); a fresh seed/preimage cannot re-spend the note under a new pair |
| B6. Anchors vs real registry roots | **PASS** | Binding proofs serve the live registry root (`pool_server.rs:2013`ff); wallet verification is quorum-checkpoint-bound (pre-existing F6, exercised `rotation_binding.rs:114-127`) |
| B7. Network binding | **FAIL** (minor) | Wallet vault addresses use the wallet network (`wallet_daemon.rs:803`, `wire_network` `:588`) and bridge intents are keyed by network-encoded address, but `ForceExitConfig.network_tag` is never compared to anything on the claim path — `VaultBindingClaim` carries no network field and `validate_against` ignores the tag (`exit_wiring.rs:102-110`); tag only domains the registry leaves (`pool_server.rs:205`). Practical confusion needs identical operator set + outpoint across networks; still, the tag is decorative today (§6.3) |
| B8. Untrusted counts capped before alloc | **PASS** | Fixed-length hex fields (`pool_server.rs:1796-1812`), `u32::try_from` on vout/funding (`:1823,1828`), WAL replay length-equality before slicing (`:1032`), sidecar cursor-bounded reads (`wallet_daemon.rs:1011`ff) |
| B9. Crash consistency | **FAIL** | Pool WAL-before-mutation is correct (`pool_server.rs:455-486`, trial-import `:512-529`; one latent dry-run gap §6.2), but the bridge loses the other half: any unmintable vault deposit aborts the scan forever — crash-window or adversarial dust wedges all peg-ins (§6.1) |
| B10. Bounds (0 / 0xffff / i64::MAX / property 0) | **PASS** | Denomination ladder enforced (`exit_wiring.rs:106-108`); window subtraction short-circuit-safe (`:116-117`); heights `try_from` (`l1_bridge.rs:816`). Nit: boundary test uses the constant under test (`exit_wiring.rs:300`), contrary to the literal-value preference — style only |
| B11. Exact script encodings | **PASS** | No new script pushes; P2WSH prefix+length asserted before address encode (`exit_wiring.rs:203-205`); exit serialization is pre-existing #495 code, untouched |
| B12. Mutation check | **PASS** | Deleting the holder-authority check, operator-set/denomination validation, funding window, parked gate, amount equality, or superseded refusal each fails a named test in §4. Exceptions already counted under B7 (tag unchecked — no test can fail) and A (401 paths untested) |
| C. No audit claims | **PASS** (available text) | No audit/red-team/findings language in the three commit messages, code docs, or `FORCE-EXIT.md` additions; rotation commit claims only test existence + run status (allowed). PR-body text unavailable locally — C on the GitHub body itself is unverifiable here (§7) |

## 6. Findings detail

### 6.1 [Blocker] One unmintable vault deposit permanently wedges the bridge

Trace at the pinned head:

1. `mint_vault_deposit` returns `Err` for wrong amount
   (`l1_bridge.rs:798-803`), out-of-window funding height
   (`:814-823`), invalid descriptor (`:824-826`), or any pool
   refusal (`:847-853`).
2. The caller propagates with `?` (`:733`), aborting
   `scan_and_mint_pegins_inner` before the per-block cursor advance
   (`:777-780`).
3. The bridge binary catches the error, logs `bridge scan error`,
   and retries on the next tick from the same cursor
   (`bin/mastercoin-shielded-bridge.rs:345-367`).

Result: the bad deposit is re-encountered first on every scan,
forever. No later block is ever scanned — **all** peg-ins halt (Omni,
ordinary BTC, and vault), not just the vault path. Manual recovery
means editing bridge state or retiring the intent, neither of which
the daemon surfaces.

Triggers, all realistic:

- **Adversarial dust:** anyone who learns a vault address (it is
  handed to the funder; funding tx is public on L1) pays a
  wrong amount to it. Cost is dust-level in effect (the payment
  itself is recoverable by the vault holder via finalize+exit, but
  the bridge stays wedged meanwhile).
- **Late funding:** the legitimate funder confirms >1008 blocks
  after the wallet's `funding_height` (window policy,
  `exit_wiring.rs:51,115-122`) → permanent refusal. Holder funds
  remain exitable directly (finalize needs no pool mint), but the
  bridge is dead.
- **Crash window:** pool returns 200 for `/v2/pegin-vault`, bridge
  crashes before `save_state()` (`l1_bridge.rs:735`). On restart the
  deterministic note rebuild (`btc-vault-pegin:{txid16}:{vout}`,
  `:831-836`) re-POSTs the identical claim; the pool refuses
  (note/vault already bound) → wedge, even though the mint actually
  succeeded. Contrast the pre-existing ordinary path, which would
  double-mint here (no dedup in `apply_pegin_inner`,
  `pool_server.rs:363-394`) — the vault path fails closed into a
  wedge instead of double-minting. Safer for funds, still a
  liveness failure: B9 wants uncertain outcomes to fail closed,
  not to fail dead with no recovery path.

The e2e wrong-amount test currently asserts this abort as expected
(`force_exit_daemon_e2e.rs:505-508`); the fix (F1, §8) must change
that assertion. Funds are never half-minted and never lost by this
defect — the holder's unilateral exit stays available throughout —
which is why this is NEEDS-WORK rather than a fund-loss rejection.

### 6.2 Pool dry-run misses one `bind` refusal (latent WAL-before-refusal)

`apply_pegin_vault_inner` claims to "mirror every refusal `bind`
can produce" before the WAL write (`pool_server.rs:441-442`), and
mirrors vault-bound, note-bound, count, and note-spent — but not
**superseded-vault** (`force_exit.rs:1111-1113`). Order in the pool
is WAL (`:455-468`) then `bind` (`:475-478`): a claim naming a
superseded vault would be WAL-recorded, refused by `bind`, and then
fail again on replay (`:1038`), bricking pool restart on a record
the pool itself wrote. **Unreachable today** — the pool never calls
`rotate`, so its superseded set is always empty — but it becomes
live the moment rotation wiring lands on the pool (the documented
next slice). One-line fix + test (F3, §8); do it while it is dead
code, not after.

### 6.3 `network_tag` is configured but never enforced (B7)

`ForceExitConfig.network_tag` domains binding leaves via
`BindingRegistry::new(config.network_tag)` (`pool_server.rs:205`)
and is echoed by the status endpoint, but no claim carries a
network and `validate_against` never compares the tag
(`exit_wiring.rs:102-110`). A claim minted for one network's pool
could be POSTed to another network's pool if operator keys and
outpoint coincide. Wallet key derivation also hardcodes
`Network::Regtest` for scalar validation (`exit_wiring.rs:230,244`)
— harmless (pubkey derivation is network-independent) but a smell.
Slice-1 proportionate fix is F5 (§8): bind the bridge intent
address to its descriptor at registration, which is where network
confusion actually bites (wrong-network address string =
never-matched intent = stranded-intent wedge, §6.1-shaped).

### 6.4 DCO sign-off missing on 2 of 3 commits

Only `04329e8de7` (rotation) carries `Signed-off-by`. The feat
(`5b6177863a`) and test (`5fd27f9ef6`) commits have empty bodies and
no DCO trailer. `AGENTS.md` requires `git commit -s`. Process-only
fix (F2, §8): amend trailers, verify tree hash unchanged
(`5fd27f9ef6…^{tree}` before/after).

### 6.5 Minor notes (not verdict-driving)

- **Finalize mutates before persisting** (`wallet_daemon.rs:880-883`):
  plan removal + package insert precede `save_force_exit_sidecar()?`.
  A save failure returns `Err` with in-memory state already moved;
  restart from the older sidecar recovers by re-finalizing. Contrast
  `prepare`, which rolls back on save failure (`:830-837`). Align
  finalize the same way when touched.
- **Sidecar `next_vault_index` trusted on load** (`:1019,1068`): a
  tampered sidecar could rewind the index and reuse a preimage.
  Self-harm only (holder tampers own file; 0600 + seed-tag check
  `:1016` bound the realistic risk). Cheap hardening: assert
  `next_index > max(plan.index, package indexes)` on load.
- **Bridge intent address unchecked** (`l1_bridge.rs:556`ff):
  `--btc-vault` address string is keyed verbatim; nothing checks it
  decodes on the bridge network or equals the descriptor's
  scriptPubKey address. Operator error → intent never matches →
  funded vault never mints (holder exit still works). F5 covers.
- **Pool bin operator keys unvalidated at startup**
  (`bin/mastercoin-shielded-pool.rs` parse): duplicates/degenerate/
  off-curve keys are accepted, then every mint refuses (and, pre-F1,
  wedges). Validate via a `VaultDescriptor::new` probe at startup.
- **`--l1-rpc-auth` without `:` silently ignored** (wallet bin):
  `split_once` failure just skips auth. Fail loud instead.
- **Unauthenticated read endpoints** (`/v2/force-exit/status`,
  `/v2/force-exit/binding`, `pool_server.rs:1985,2013`) expose
  operator pubkeys, counts, roots, proofs — all public values, same
  class as `/v2/notes`. No action.

## 7. CI state for the pinned head

**Not verified locally — gap stated plainly.** This sandbox cannot
reach github.com, `gh` was not used, `cargo` is absent, and no
check-run/conclusion records exist in the local refs. Whether
*any* check ran on `5fd27f9ef6…`, and its colour, **cannot be
confirmed from the evidence available to this pack**. The rotation
commit's "suite green outside the seat sandbox" (R7) is an author
claim about the seat environment, not CI evidence for the head.

What the local tree at the pinned head does establish:

- `rust-crates.yml` triggers on `pull_request` for `rust/**`
  (this PR's area) and runs `cargo test --manifest-path
  rust/Cargo.toml` (debug, ubuntu/windows/macos) plus a release
  build. That is the workflow that would exercise
  `rotation_binding.rs`, `exit_wiring.rs` unit tests, and
  `force_exit_daemon_e2e.rs` test 1. Test 2 self-skips without an
  `omnicored` binary (`:678-685`), so **green CI would not prove
  the regtest flow** — only compile + mock-node e2e + library tests.
- `shielded-ci.yml` triggers on all pull requests but runs the
  `contrib/mastercoin/poc-rs` suite + Python suites; it does not
  run the `rust/` workspace shielded tests.
- `linux-ci.yml` path-filters on `test/**`; this PR touches no
  `test/` python path, so no functional-test CI is expected from
  this diff. GUI/Guix/release workflows are not engaged.
- Local corroboration run here: `git merge-tree` against current
  `main` is conflict-free (§1); diff is whitespace-normal by
  construction (all-new files except noted). No build or test
  execution was possible here (no toolchain).

**What closes the gap:** CI conclusions for `5fd27f9ef6…` on the PR
(especially `Workspace (ubuntu-latest)`), plus — for the regtest
flow specifically — a run with `OMNICORED` set and
`REQUIRE_EXIT_DAEMON_REGTEST=1`, attached by whoever has GitHub /
node access. Per `AGENTS.md`, `rust/` merges need green CI + QA;
this pack supplies the QA half (with the §8 fixes), not the CI half.

## 8. Recommended verdict and required follow-ups

**NEEDS-WORK.** Do not merge `5fd27f9ef6…` as-is. The mechanism
(one-live-binding rotation, atomic mint+bind, parked defaults,
seed-derived holder secrets with public-only sidecar) is correctly
built and, at library level, well attack-tested. The blockers are
the bridge wedge, two small correctness/process fixes, and missing
daemon auth tests. Each follow-up below is one self-contained job:

- **F1 (blocker) — Bridge poison-deposit quarantine.**
  `rust/crates/mastercoin-shielded/src/l1_bridge.rs`: distinguish
  permanent vault-mint refusals (wrong amount, funding-window,
  invalid descriptor, pool 4xx incl. already-bound) from transient
  failures (connection, pool 5xx/unreachable). Permanent refusals:
  persist a failed-mint record (`btc-vault-failed:{txid}:{vout}` +
  reason, alongside `minted_txids`), log loudly, and continue the
  scan; transient failures still abort/retry. Already-bound on
  replay (crash window) counts as success-equivalent: record the
  mint key and continue. Surface quarantined count + last reason in
  scan output/status. Update the wrong-amount e2e block
  (`force_exit_daemon_e2e.rs:496-508`) to assert the scan *continues*
  and a later good deposit mints; add a crash-window replay test
  (pre-mint at pool, watcher state without the mint key → no wedge,
  exactly one binding). Acceptance: adversarial dust payment to a
  registered vault address no longer halts subsequent peg-ins;
  quarantined deposit visible to operators; holder exit unaffected.
- **F2 — DCO trailers.** Amend `5b6177863a` and `5fd27f9ef6` with
  `Signed-off-by` (rebase `git commit --amend -s`, no tree change;
  verify `^{tree}` hashes identical pre/post). Acceptance: all
  three PR commits signed-off; diff vs `5fd27f9ef6…` empty.
- **F3 — Pool dry-run parity.** `pool_server.rs`
  `apply_pegin_vault_inner`: add the `is_superseded_vault` check to
  the pre-WAL dry-run block (`:443-453`). Add a pool unit test:
  superseded-vault claim refused with no WAL growth and no note.
  Acceptance: WAL record ⇔ committed bind, including after future
  pool-side rotation lands.
- **F4 — Daemon auth-negative tests.** In
  `tests/force_exit_daemon_e2e.rs`: POST `/v2/pegin-vault` and
  `/v2/force-exit/import-exit` with missing and wrong bearer →
  401 + `note_count`/binding count unchanged; wallet
  `/wallet/force-exit/prepare` without token → 401. Test-only
  change. Acceptance: deleting either bearer check fails a test
  (B12 for the auth path).
- **F5 (small, same job as F1 if convenient) — Intent/network
  binding at registration.** `register_btc_vault_intent`
  (`l1_bridge.rs:556`ff): require the address to decode on the
  watcher's network and to equal `exit_wiring::vault_address` of
  the rebuilt descriptor; refuse mismatches at registration.
  Pool bin: probe `--force-exit-operators` with
  `VaultDescriptor::new` at startup (distinct, valid quorum).
  Acceptance: misregistered intent fails fast at startup/
  registration instead of stranding a funded deposit.

Explicitly **not** required for this PR (recorded so they are not
lost): B3 reorg un-minting (inherited architecture, needs its own
design job); `MAX_FUNDING_HEIGHT_LAG` maintainer ruling (already
flagged in-code, `exit_wiring.rs:49-51`); rotation wiring for
in-pool transfers (D5, already disclosed as the next slice);
finalize save-failure alignment and sidecar index hardening
(§6.5, fold into F1/F5 jobs if touching those files).

**Re-verification needed after F1–F5:** fresh head SHA (tree will
change), `cargo test --release --manifest-path rust/Cargo.toml`
including both new test files, regtest e2e with
`REQUIRE_EXIT_DAEMON_REGTEST=1`, and CI green on the new head —
then this verdict should be re-run against the new pinned head
before merge.
