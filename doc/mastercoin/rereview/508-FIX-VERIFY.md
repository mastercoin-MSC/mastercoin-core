# Fix-verify pack — 508 equivocation (fix PR #594)

- **QA verdict:** owned by Muse QA — **not declared in this pack.** This file
  is the verdict-ready evidence pack for the fix; it records what was run,
  what passed, and what remains open. Nothing was posted on PR #594.
- **Reviewer lane:** Muse verify job `20261219-2061-mcb-verify-508-519-520`
  (Mac seat). Docs only: PR #594 and its branch were not modified; the only
  change on this job's branch is the three `*-FIX-VERIFY.md` packs.
- **Subject under verify:** draft PR
  [#594](https://github.com/mastercoin-MSC/mastercoin-core/pull/594),
  "fix(shielded): #508 quorum checkpoint signatures rebased onto main;
  reject unsigned payloads in detect_equivocation", produced by fix job
  `20261219-1921-mcb-fix-508-equivocation`. This is the first real
  verification of the 508 line: the earlier second-lineage reviews
  (jobs 1740-1742) produced no output.

---

## 1. Pinned head and diff

| Item | Value |
|---|---|
| Fix PR | #594, draft, OPEN, base `main` |
| Fix branch | `muse/20261219-1921-508-equivocation-unsigned-fix` |
| Pinned head (exact) | `d727cbd0ecb9a1b946d8c40837cd236ad7a191db` (`origin/muse/20261219-1921-508-equivocation-unsigned-fix` at fetch time) |
| Commits | `4bdff165e6` verify operator signatures on force-exit checkpoints (#306, N3); `d727cbd0ec` reject unsigned payloads in detect_equivocation (refs #508, #306) |
| Diff vs `origin/main` (`084df34991`) | 6 files, +680 / −73: `force_exit.rs`, `l1_bridge.rs`, new `tests/checkpoint_attestation.rs`, new `tests/l1_anchor_authenticated_ingest.rs`, `tests/qa_findings_fix.rs`, `tests/redteam_trio.rs` |
| This verify branch | `muse/20261219-2061-verify-508-519-520` from `origin/main` `084df34991e1f84fb86fc325f4e3667ef629813e` |

**Scope note for QA.** The branch carries two commits, not one: alongside
the 508 equivocation fix it lands the #306/N3 checkpoint-signature work
(real Schnorr verification replacing key-listing in
`wallet_verify_binding`). That widening is visible in the PR title and
body, but a verdict on #594 is unavoidably also a verdict on that
signature scheme. Quarantine check: `FORCE_EXIT_ACTIVATION_BLOCK` remains
`i32::MAX` (`NEVER_ACTIVATED`) at the pinned head — verified by reading
`force_exit.rs:133` and by the absence of that constant from the diff —
so nothing in this PR activates the force-exit surface.

## 2. The defect and the fix, as verified in the tree

Before the fix, `detect_equivocation(a, b)` took two raw MSC1 payload
byte strings, decoded them, and reported equivocation whenever pool tag
and epoch matched and roots differed. The MSC1 pool tag is publicly
derivable, so anyone — with no operator key — could encode a conflicting
payload and manufacture "equivocation" evidence against honest
operators. The same key-listing weakness sat in `wallet_verify_binding`:
a checkpoint merely *naming* the (public) operator keys counted as
attested (finding N3).

At the pinned head:

- `QuorumCheckpoint` carries `CheckpointAttestation { pubkey, signature }`
  entries; `verify_checkpoint_quorum` (new, `force_exit.rs`) decodes the
  payload, binds it to the expected pool tag, and requires **2 distinct
  expected operators whose Schnorr signatures verify** over
  `checkpoint_signing_context` (pool ‖ epoch ‖ anchored root). One
  verification attempt per distinct expected pubkey bounds the work by
  the operator-set size.
- `detect_equivocation` now takes two `QuorumCheckpoint`s plus the
  expected pool/operator set and returns evidence only when **both**
  sides authenticate and epochs match with different roots. Unsigned,
  invalidly signed, below-quorum, non-operator, or other-pool inputs
  return `None`. The evidence struct now carries the full signed
  checkpoints, so a third party can re-verify both signature sets.
- `wallet_verify_binding` routes through `verify_checkpoint_quorum`
  before the stale-epoch and Merkle-proof checks (unchanged order
  otherwise).
- `RustL1AnchorVerifier` gains `ingest_quorum_checkpoint`, which verifies
  `operator::QuorumCheckpoint::verify_quorum` first and records nothing
  on failure. The pre-existing raw-byte path remains (see D-508-2).

## 3. Tests run on this seat (targeted only)

Rust 1.100.1 (`~/.cargo/bin`), workspace `rust/Cargo.toml`, at pinned
head `d727cbd0ec`. All commands run in the foreground on the fix branch
checkout; the branch was left unmodified (`git status` clean afterwards).

| Command | Result |
|---|---|
| `cargo test -p mastercoin-shielded --test checkpoint_attestation --test l1_anchor_authenticated_ingest` | **8 passed, 0 failed** (6 + 2) |
| `cargo test -p mastercoin-shielded --lib force_exit` | **8 passed, 0 failed** (34 filtered out) |
| `cargo test -p mastercoin-shielded --test qa_findings_fix --test redteam_trio` | **20 passed, 0 failed** (8 + 12) |

Attack cases thereby exercised, each showing a concrete refusal:
forged checkpoint listing operator keys with empty/garbage signatures
(`CheckpointNotAuthenticated`); zero attestations; one valid signature;
the same operator twice; two non-operator signatures; genuine quorum
signatures transplanted onto another epoch's payload; unsigned or
garbage-signed conflicting payload presented as equivocation (both
argument orders, and unsigned-vs-unsigned); unsigned/invalid checkpoint
ingest recording nothing in the L1 anchor verifier.

**Canonical variant (job-specified), run as a throwaway probe** (file
`tests/zz_probe_canonical.rs`, created for this probe, run, then
deleted; not part of PR #594 or of this pack's branch):

1. *One operator in both conflicting quorums:* checkpoints for the same
   pool/epoch with different roots, signed op1+op2 vs op1+op3.
   `detect_equivocation` returned evidence naming op1's pubkey on both
   sides. **Detected — PASS.**
2. *One operator alone on both sides* (below quorum): both checkpoints
   refused by `wallet_verify_binding`
   (`CheckpointNotAuthenticated`), but `detect_equivocation` returned
   `None` — see D-508-1. **Refused — PASS; flagged as evidence — no.**

Probe result: `2 passed; 0 failed`.

Full test suites were **not** run on this Mac, per job rules; GitHub
Actions on draft PR #594 is the tester of record for the full suite.
CI conclusions for the pinned head were not inspected from this seat.

## 4. Security checklist (item by item)

**Rule A — adversarial attack tests present, each refusing a concrete
attack.** **PASS.** New `checkpoint_attestation.rs` (6 tests) and
`l1_anchor_authenticated_ingest.rs` (2 tests), plus the in-module
`attack_forged_checkpoint_listing_operator_keys_refused`; every case in
§3 asserts the exact refusal (`Err(CheckpointNotAuthenticated)` or
`None`), not merely a panic or a log line.

| # | Omni pitfall (Rule B) | Result | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses; absolute CLTV | N/A | No balance or timelock semantics in this diff; force-exit CLTV paths untouched and their tests pass unchanged |
| 2 | Mainnet Omni ignores witness outputs (P2PKH/P2SH only) | N/A | No L1 output/script construction changed |
| 3 | Reorgs roll back with the journal | N/A | No journal change; `RustL1AnchorVerifier::rollback_above` untouched. Authenticated ingest records nothing on failure, so a refused checkpoint cannot poison a slot a reorg would then roll back inconsistently |
| 4 | No replay of deposits/bundles/leaves | PASS | Duplicate attestations from one operator are counted once (`attempted` set; same-operator-twice test refuses); a checkpoint cannot gain quorum by repetition |
| 5 | Nullifiers bound to the note | N/A | Nullifier derivation untouched; binding-proof acceptance still goes through `wallet_verify_binding` + Merkle proof |
| 6 | Anchors against real roots | PASS | The anchored root is only trusted after quorum signatures over that exact root verify, and the binding proof is then checked against it; a bare/self-encoded anchor is refused |
| 7 | Network bound | PASS | The signing context binds pool, epoch and root; cross-epoch transplant and wrong-pool cases refuse. (Binding is to the checkpoint context, not a network string; the note leaf's `network_tag` check is unchanged) |
| 8 | Untrusted counts capped before allocating | PASS (with note) | Signature verification attempts are capped at the 3 expected operators regardless of attestation count. Note: the `attestations` vector itself is caller-supplied in-memory data, not wire-parsed, so no allocation cap is needed at this layer; a future wire parser for checkpoints must cap the count before deserializing |
| 9 | Reserve before broadcast | N/A | No broadcast path |
| 10 | Bounds at 0, `i64::MAX`, `0xffff` | N/A | No amounts or length fields introduced; epoch stays `u32` end-to-end (payload decode unchanged) |
| 11 | Exact script push encodings | PASS | MSC1 payload encode/decode (`encode/decode_checkpoint_opreturn`) unchanged; the fix consumes the decoded fields only. Signature blobs are length-checked by `SchnorrProof::deserialize` (65-byte form) and garbage lengths refuse |
| 12 | Mutation check | PASS | The forged-key-listing test fails against the pre-fix acceptance rule (listing keys was sufficient), and the unsigned-equivocation assertions fail against the pre-fix `detect_equivocation`; both tests therefore detect removal/weakening of the new checks. No dedicated mutation run was performed |

**Quarantine.** No EVM/Arbitrum, no QSB mainnet activation, no #38/#294
work; #306 appears only as the checkpoint-attestation lineage whose
activation constant stays parked (§1). No outside crates added (Schnorr
and secp256k1 helpers are the crate's own modules). No audit claim is
made in the PR body or in this pack.

## 5. Remaining defects and open items for Muse QA

- **D-508-1 (observation, low).** A single operator signing two
  conflicting checkpoints *alone* (below the 2-of-3 quorum on each side)
  is refused everywhere but is not surfaced as equivocation evidence:
  `detect_equivocation` returns `None` because neither side
  authenticates. The job's canonical wording ("two conflicting signed
  statements from one operator must be detected and refused") is fully
  satisfied when that operator signs within quorums on both sides
  (probe 1) and satisfied on the refusal half when it signs alone
  (probe 2). Whether below-quorum double-signing should additionally be
  *recorded* as slashable evidence is a policy call for QA; nothing
  unauthenticated is ever accepted, so this is not an acceptance hole.
- **D-508-2 (residual surface, low).**
  `RustL1AnchorVerifier::ingest_opreturn_payload` remains public and
  still records raw, unauthenticated MSC1 bytes — including returning
  `L1 equivocation detected` for two conflicting raw payloads anyone
  can fabricate. The fix documents it as unauthenticated L1 observation
  and adds the authenticated `ingest_quorum_checkpoint` path, but no
  in-tree caller is forced onto the authenticated path. QA should
  confirm no production caller treats the raw path's records as quorum
  evidence; if one does, that caller, not this PR's new code, carries
  the residual risk.
- **D-508-3 (process).** Full-suite and CI status for head
  `d727cbd0ec` not confirmed from this seat (targeted runs only, §3).
  The tester of record is GitHub Actions on the draft PR.

## 6. Recommendation for Muse QA (not a verdict)

The evidence supports the fix's central claims: unsigned and
invalidly signed payloads no longer create equivocation evidence or
checkpoint acceptance, genuine quorum-signed conflicts are still
detected with re-verifiable evidence, and every targeted attack test
passes at the pinned head. D-508-1 and D-508-2 are the items a verdict
should explicitly accept or send back; neither was found to admit an
unauthenticated acceptance in the paths exercised here.
