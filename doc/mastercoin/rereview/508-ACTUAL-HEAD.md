# Re-review pack — PR #508 at its ACTUAL head

- **QA verdict:** owned by Muse QA — **not declared in this pack.** This pack
  records evidence and defects only; nothing was posted on GitHub.
- **Reviewer lane:** Muse job `20261219-2329-mcb-rereview-508-actual-verify`,
  docs only — PR #508 and its branch were not modified and no code was changed.
- **Subject:** PR #508, `fix(shielded): verify quorum checkpoint signatures
  (#475 N3)` — force-exit checkpoint attestation (`#306`, finding N3).
- **Build/test status on this seat: TESTED.** This seat has Rust
  (`cargo 1.100.1`, `rustc 1.100.1` under `~/.cargo/bin`). Targeted tests were
  run on a disposable worktree of the pinned head; per-test results are in §3.
  One mutation check was run and restored (§4). No audit or red-team result is
  claimed anywhere in this pack.

## 1. Re-pin (fresh, this session) and how the actual head differs

Heads were re-pinned from fresh `origin/pr/*` refs fetched in this session
(`git fetch origin '+refs/pull/508/head:refs/remotes/origin/pr/508'`), not
from any head quoted in the #628-era packs. `gh pr view 508` agrees with the
ref below.

| Item | Value |
|---|---|
| PR | #508, OPEN, `fix(shielded): verify quorum checkpoint signatures (#475 N3)` |
| PR branch | `muse/20261219-1131-checkpoint-attestation` |
| **Actual head (exact)** | `a6cf51b37e251fef7625559e10529d9bb5f42282` |
| Head commit | `fix(shielded): verify operator signatures on force-exit checkpoints (#306, N3)`, 2026-12-19, DCO `Signed-off-by` present |
| Parent / merge-base with `origin/main` | `e2d2bf6f9127e649c19d95aeb773365e59bdf0a8` (single commit on old main) |
| Current `origin/main` at review time | `084df34991e1f84fb86fc325f4e3667ef629813e` |
| Diff vs merge-base | 4 files, +354 / −38: `rust/crates/mastercoin-shielded/src/force_exit.rs`, new `tests/checkpoint_attestation.rs`, `tests/qa_findings_fix.rs`, `tests/redteam_trio.rs` |

**How the actual head differs from the lineage the earlier pack reviewed —
stated plainly.** For PR #508 it does not differ in commit identity: the
#628 pack (`508-REREVIEW.md`, PR #628 head `d9d720fef0`) pinned
`a6cf51b37e…`, and the fresh `origin/pr/508` ref resolves to the same
`a6cf51b37e…` with the same parent, diffstat, and test names. The #508 pack
is the one pack of the three that pinned its subject correctly.

Two lineage distinctions still matter and must not be confused with the
head above:

1. **The #628 #519/#520 packs reviewed a different, successor lineage**
   (`a46c96ddc6` / `40b49bb854`, the base of draft PR #591), not the actual
   PR heads (`2a5d828085…` / `54a730c67a…`). That mis-pin does **not** extend
   to #508, but it is why no #628-era head was trusted here and every head
   in this pack was re-derived from a fresh ref.
2. **A rebased copy of this change exists on current main and is not the
   PR head:** `4bdff165e6062a3f5119c93bf803d88a7e8a84ce`
   (`fix(shielded): verify operator signatures…`, parent
   `084df34991…`), tipped by `d727cbd0ec…` in draft PR #594
   (`fix(shielded): reject unsigned payloads in detect_equivocation`).
   PR #594's lineage fixes defect D-508-1 below; PR #508's head does not
   contain that fix. Evidence about `4bdff165e6`/`d727cbd0ec` is evidence
   about PR #594, not about PR #508.

Finally, the #628 pack's test evidence was static only (**NOT TESTED** —
no Rust toolchain on that seat). §3 below replaces it with executed
results at the same head.

## 2. Spot-checks at file:line on the actual head

All line numbers were read this session from the pinned head
(`a6cf51b37e…`) in a disposable worktree — not copied from #628.

- **Attestation replaces key-listing.**
  `rust/crates/mastercoin-shielded/src/force_exit.rs:1063-1066` —
  `CheckpointAttestation { pubkey: [u8;33], signature: Vec<u8> }`;
  `force_exit.rs:1077-1080` — `QuorumCheckpoint { payload, attestations }`
  replaces the bare `signer_pubkeys: Vec<[u8;33]>` list.
  `signer_pubkeys()` (`force_exit.rs:1085-1087`) survives only as a naming
  view over the attestations.
- **Signing context binds pool, epoch, and root.**
  `operator.rs:34-45` — `checkpoint_signing_context` builds
  `Mastercoin:Checkpoint:v2 || pool_id || epoch.to_be_bytes() || state_root`
  (capacity `24 + 32 + 4 + 32`). The force-exit path signs and verifies over
  exactly this context (`force_exit.rs:1100`, `force_exit.rs:1178`), via
  `prove_schnorr`/`verify_schnorr` (`force_exit.rs:89`).
- **Signature size is pinned at 65 bytes.**
  `shielded.rs:202-207` — `SchnorrProof::serialize` emits
  `r_point (33) || s (32)`; `shielded.rs:209-215` — `deserialize` reads the
  same layout and rejects trailing bytes (`Cursor::finish`).
- **Wallet acceptance requires 2 distinct verified operators.**
  `force_exit.rs:1152-1211` — `wallet_verify_binding` decodes the MSC1
  payload (`:1159-1160`), requires the pool tag to equal the expected
  pool's tag (`:1161-1165`), builds the signing context from the decoded
  pool/epoch/root (`:1178`), then counts only **distinct expected
  operators** whose proof verifies (`:1181-1197`, `verify_schnorr` at
  `:1194`). Fewer than 2 verified distinct operators returns
  `CheckpointNotAuthenticated` (`:1198-1200`). Only after authentication
  does it check the binding proof's Merkle path against the anchored root
  (`:1201-1209`).
- **Verification work is bounded by the operator set.**
  `force_exit.rs:1179-1184` — an `attempted: BTreeSet` admits at most one
  verification attempt per distinct expected pubkey; attestations naming
  non-operators or repeats are skipped before any Schnorr work, so an
  oversized attestation list cannot amplify verification cost.
- **Quarantine intact.** `force_exit.rs:94` —
  `FORCE_EXIT_ACTIVATION_BLOCK: i32 = i32::MAX` (`NEVER_ACTIVATED`);
  the force-exit CLTV ladder (`:97-99`) is untouched by this diff.
- **Test-only secret derivation.** `force_exit.rs:171-173` — pub
  `synthetic_secret(label)` derives a secret deterministically from a
  public label (`Scalar::from_be_bytes_mod_n(SHA256(label))`), documented
  as test material; `synthetic_pubkey` (`:180-182`) is its public-key
  counterpart. A caller search this session found no non-test caller:
  uses are the in-module tests (`:1571`, `:1574`, `:1577`, `:1650`,
  `:1867`) and the `tests/` harnesses only. See D-508-3.
- **Network value is inside the authenticated leaf.**
  `force_exit.rs:852-866` — `binding_leaf` hashes `network_tag` (`:864`)
  into the leaf that the Merkle check (`:1201-1209`) verifies against the
  signed anchored root, so a proof for another network tag does not verify
  against this root. `wallet_verify_binding` itself takes no separate
  expected-network parameter; the network binding rides on the leaf/root
  pair, unchanged by this diff.

### Defects confirmed on the actual head (not fixed — docs-only job)

- **D-508-1 (high).** `detect_equivocation(a: &[u8], b: &[u8])`
  (`force_exit.rs:1228-1241`) decodes two raw MSC1 payloads and reports
  equivocation whenever the pool tags match, the epochs match, and the
  roots differ — with **no signature, quorum, or expected-operator check
  at all**. The pool tag is publicly derivable, so anyone can fabricate a
  conflicting unsigned payload and manufacture equivocation evidence
  against honest operators. The PR authenticates the wallet path but
  leaves the equivocation path unauthenticated; bare payloads prove
  nothing. The fix exists only in draft PR #594 (`d727cbd0ec…` on the
  `4bdff165e6` rebase), not on this head.
- **D-508-2 (low).** The stale-epoch check returns `StaleCheckpoint`
  (`force_exit.rs:1166-1168`) **before** any authentication, so an
  unauthenticated caller can distinguish stale from current checkpoints
  (error oracle). Authenticating first would remove the distinction.
- **D-508-3 (low, caution).** Pub `synthetic_secret(label)`
  (`force_exit.rs:171-173`) derives operator-capable secrets from a public
  label. It is documented as test material and no non-test caller was
  found this session, but as a pub API any production misuse forges
  attestations trivially. QA should confirm no non-test caller appears.

## 3. Targeted tests — run on this seat at the actual head

Disposable worktree of `a6cf51b37e…`; `--release`,
`--manifest-path rust/Cargo.toml -p mastercoin-shielded`. Each suite was
run separately so one failure could not mask another.

| Suite | Command filter | Result |
|---|---|---|
| lib `force_exit` | `--lib force_exit` | **PASS — 8 passed, 0 failed** |
| `checkpoint_attestation` | `--test checkpoint_attestation` | **PASS — 3 passed, 0 failed** |
| `qa_findings_fix` | `--test qa_findings_fix` | **PASS — 8 passed, 0 failed** |
| `redteam_trio` | `--test redteam_trio` | **PASS — 12 passed, 0 failed** |

Per-test results (all PASS):

- lib `force_exit` (8): `attack_double_claim_and_bare_nullifier_refused`,
  `attack_operator_only_sweep_refused`, `e2e_exit_with_all_operators_absent`,
  `attack_stale_exit_after_rotation_refused`,
  `negative_missing_or_wrong_holder_material_fails_closed`,
  `pegins_denominations_templates_and_fees`,
  `attack_misissuance_and_equivocation_detected`,
  `attack_forged_checkpoint_listing_operator_keys_refused`.
- `checkpoint_attestation` (3):
  `n3_a_checkpoint_listing_operator_pubkeys_without_signatures_refused`,
  `n3_b_checkpoint_signed_below_quorum_threshold_refused`,
  `n3_c_correctly_signed_checkpoint_accepted`.
- `qa_findings_fix` (8): `minor_m1_degenerate_operator_keys_refused`,
  `blocking_q1_cross_vault_nullifier_burn_refused`,
  `minor_m3_equivocation_is_per_pool`, `minor_m2_zero_payout_exit_refused`,
  `finding_f4_rotation_must_name_intended_recipient`,
  `finding_f5_registry_offers_no_double_binding_path`,
  `finding_f6_stale_epoch_checkpoint_refused`,
  `finding_f6_bare_anchor_is_not_authenticated`.
- `redteam_trio` (12): `bare_nullifier_publication_burns_nothing`,
  `double_assignment_of_one_vault_to_two_notes_refused`,
  `exit_before_cltv_or_with_wrong_preimage_refused`,
  `f2_nullifier_reuse_across_vaults_refused`,
  `binding_wrong_pool_or_epoch_equivocation_detected`,
  `supersession_stale_exit_after_rotation_refused`,
  `supersession_previous_holder_material_cannot_exit_rotated_vault`,
  `sweep_cooperative_without_holder_refused`,
  `accept_note_requires_proof_for_the_accepted_vault_and_note`,
  `sweep_operator_only_spend_refused_at_any_quorum`,
  `f1_note_double_binding_to_two_vaults_refused`,
  `sweep_tampered_vault_script_refused_by_wallet`.

The canonical attack variant for this surface — fabricate a checkpoint
naming the public operator keys over a correct payload with no valid
signature and present it to `wallet_verify_binding` — is
`n3_a_checkpoint_listing_operator_pubkeys_without_signatures_refused`
(empty, zero, and garbage 65-byte signatures, plus the unsigned
checkpoint), and it **passes** (refused with
`CheckpointNotAuthenticated`).

Note on scope: an unfiltered `--lib` run also executes unrelated
`wallet_daemon` tests, two of which fail in this sandbox with
`bind 127.0.0.1:0: Operation not permitted` (socket bind is denied here).
Those failures are environmental, touch no force-exit code, and are not
counted above; the targeted `force_exit` filter is the suite of record
for this PR.

## 4. Mutation check — run on this seat

One mutation, applied to the disposable worktree only and restored
afterwards (worktree verified clean with `git diff` before re-running):

- **Mutation:** in `wallet_verify_binding` (`force_exit.rs:1194`), replace
  `if verify_schnorr(pk, &proof, &ctx)` with `if true`, so every
  well-formed attestation counts without signature verification.
- **Expected:** the forged-checkpoint tests fail.
- **Observed:** `cargo test --test checkpoint_attestation` —
  `n3_a_checkpoint_listing_operator_pubkeys_without_signatures_refused`
  **FAILED** (forged checkpoint accepted, `Ok(())` instead of
  `Err(CheckpointNotAuthenticated)`) and
  `n3_b_checkpoint_signed_below_quorum_threshold_refused` **FAILED**
  (transplanted-epoch case accepted); `n3_c_…` still passed.
  After restoring the file, the same suite passes 3/3 again.
- **Result: PASS (mutation detected).** Deleting the critical
  verification makes the named attack tests fail, as required.

## 5. Security checklist (12 items, on the actual head)

Reasons cite the actual head; "surface" means the code this PR touches.

| # | Item | Result | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses; absolute CLTV not CSV | N/A | No address balances in this diff; the force-exit CLTV ladder (`force_exit.rs:97-99`) is untouched and activation stays parked at `i32::MAX` (`:94`) |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus/lock/empty | N/A | No L1 script or output construction in this diff (4 shielded-crate files only) |
| 3 | Reorg/rollback of every credit | N/A | No journal, credit, or balance state changed by this diff |
| 4 | Replay of deposits/bundles/leaves | PASS for wallet path; FAIL for equivocation path | Signing context binds pool+epoch+root (`operator.rs:34-45`); transplanted-epoch signatures refused (`n3_b`). But `detect_equivocation` (`force_exit.rs:1228-1241`) accepts unsigned payloads, so equivocation evidence is fabricable by anyone (D-508-1) |
| 5 | Nullifiers/seeds bound to the note | N/A | No nullifier or seed handling in this diff; existing binding checks unchanged |
| 6 | Anchors checked against real roots | FAIL | `wallet_verify_binding` verifies signatures over the anchored root and the Merkle path against it (`force_exit.rs:1194`, `:1207`), but `detect_equivocation` authenticates no anchor at all (D-508-1) |
| 7 | Network bound and compared | PASS | `network_tag` is hashed into `binding_leaf` (`force_exit.rs:864`) and verified via the Merkle check against the signed root; the checkpoint context separately binds pool/epoch/root |
| 8 | Untrusted counts capped before allocating | PASS | At most one Schnorr verification per distinct expected pubkey over the 3-operator set (`force_exit.rs:1179-1184`); attestation count cannot amplify verification work |
| 9 | Crash consistency — reserve before broadcast | N/A | No broadcast, reserve, or release path in this diff |
| 10 | Bounds at `0xffff` / `i64::MAX` / zero | N/A | No amounts or counters introduced; quorum is the constant 2-of-3 (`force_exit.rs:1198`); `MAX_BINDING_COUNT = 65_535` (`:104`) unchanged |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimage sizes | N/A | No script encodings in this diff; `EXIT_PREIMAGE_LEN = 32` (`force_exit.rs:105`) unchanged. The one pinned size this PR relies on — the 65-byte Schnorr proof — is exact (`shielded.rs:202-215`) |
| 12 | Mutation check — deleting a critical increment fails a test | PASS (run) | §4: forcing `verify_schnorr` to `true` fails `n3_a_…` and `n3_b_…`; restored tree passes 3/3 |

No audit claim: neither the commit message nor the diff claims an audit
or red-team result; it names the tests that exist. This pack makes no
such claim either.

## 6. Bottom line for Muse QA (not a verdict)

The N3 wallet fix holds at the actual head `a6cf51b37e…`: real Schnorr
verification over a pool/epoch/root-bound context, distinct-operator
counting, bounded verification work, and transplant refusal — all
confirmed by the executed targeted tests (§3) and the mutation check
(§4) on this seat. The earlier #628 pack pinned this PR correctly, so
its static reading carries over; what this pack adds is executed
evidence at the same head.

PR #508 should not be treated as closing the checkpoint-authentication
surface while `detect_equivocation` accepts unsigned payloads
(D-508-1, checklist items 4 and 6). That fix lives in draft PR #594 on
the rebased `4bdff165e6` lineage, not on this head. D-508-2 (stale-before-
auth oracle) and D-508-3 (pub `synthetic_secret`) also remain open on
the head.
