# Re-review pack — PR #508 (second lineage, re-run of failed job 1742)

- **QA verdict:** owned by Muse QA — **not declared in this pack.** This pack
  records evidence and defects only; nothing was posted on PR #508.
- **Reviewer lane:** Muse job `20261219-2158-muse-mastercoin-520-519-508-rereview`,
  different lineage from the PR author. Docs only — PR #508 and its branch were
  not modified and no code was changed.
- **Subject:** PR #508, force-exit checkpoint attestation (`#306`, finding N3).

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR branch | `muse/20261219-1131-checkpoint-attestation` |
| Pinned head (exact) | `a6cf51b37e251fef7625559e10529d9bb5f42282` (`origin/muse/20261219-1131-checkpoint-attestation`) |
| PR base (merge-base with `origin/main`) | `e2d2bf6f9127e649c19d95aeb773365e59bdf0a8` |
| Commits | 1: `a6cf51b37e` fix(shielded): verify operator signatures on force-exit checkpoints (#306, N3), DCO `Signed-off-by` present |
| Diff vs base | 4 files, +354 / −38: `rust/crates/mastercoin-shielded/src/force_exit.rs`, new `tests/checkpoint_attestation.rs`, `tests/qa_findings_fix.rs`, `tests/redteam_trio.rs` |
| Current `origin/main` | `084df34991e1f84fb86fc325f4e3667ef629813e` (this PR predates it; the same change cherry-picked onto current main is `4bdff165e6` on the follow-up branch — not the head reviewed here) |

**What the diff does (read in full).** `QuorumCheckpoint.signer_pubkeys: Vec<[u8;33]>`
is replaced by `attestations: Vec<CheckpointAttestation { pubkey, signature }>`
(65-byte `SchnorrProof` over `operator::checkpoint_signing_context`, i.e.
`Mastercoin:Checkpoint:v2 || pool_id || epoch || root`, via
`shielded::prove_schnorr`/`verify_schnorr`). `wallet_verify_binding` now counts
only distinct expected operators whose signature verifies over the decoded
payload's pool/epoch/root; the verification loop tries at most one attestation
per distinct expected pubkey, so work is bounded by the 3-operator set.
`synthetic_pubkey` now derives a real secp256k1 point from a new pub
`synthetic_secret(label)`. `FORCE_EXIT_ACTIVATION_BLOCK` is unchanged at
`i32::MAX` (`NEVER_ACTIVATED`) — quarantine intact.

## 2. Tests — NOT TESTED on this seat

No `cargo`/`rustc` exists on this seat (checked `Get-Command cargo`, `~/.cargo/bin`,
`C:\Rust\bin` — all absent) and WSL cannot start in the sandbox, so **no targeted
test and no canonical attack variant was executed: NOT TESTED.** GitHub Actions
on PR #508 is the tester of record; the host runner skips host_build for
docs-only changes. Targeted commands for the tester of record:

```text
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test checkpoint_attestation --test qa_findings_fix --test redteam_trio --lib force_exit
```

Attack tests present in the diff (static reading only): `checkpoint_attestation.rs`
(a) listing operator pubkeys with empty/garbage signatures refused, (b) 1-of-3,
same-operator-twice, outsider and transplanted-epoch signatures refused,
(c) 2-of-3 and 3-of-3 accepted; in-module
`attack_forged_checkpoint_listing_operator_keys_refused`; migrated F6/`redteam_trio`
negatives. **Canonical attack variant for this surface** — fabricate a checkpoint
naming the public operator keys over a correct payload with no valid signature
and present it to `wallet_verify_binding` — is exactly case (a) and asserts
`Err(CheckpointNotAuthenticated)`. It was **NOT TESTED** here (not run).

## 3. Security checklist (Security Rules B, item by item)

**Rule A (adversarial attack tests): PASS (present, not run).** Concrete attacks
above name the abuse and assert refusal through the public API.

| # | Pitfall | Result | Reason |
|---|---|---|---|
| 1 | Balances are addresses; use absolute CLTV | N/A | No address balances or timelocks in this diff; force-exit CLTV ladder untouched |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only | N/A | No L1 script/output construction in this diff |
| 3 | Reorgs roll back with the journal | N/A | No journal/credit state changed |
| 4 | No replay of deposits/bundles/leaves | PASS | Signature context binds pool+epoch+root; transplanted-epoch signatures refused (test (b)). See D-508-1 for the separate equivocation path |
| 5 | Nullifiers/seeds bound to the note | N/A | No nullifier or seed handling in this diff |
| 6 | Anchors checked against real roots | FAIL | `wallet_verify_binding` verifies against the signed anchored root, but `detect_equivocation` (see D-508-1) accepts bare unsigned payloads as equivocation evidence — no anchor is authenticated there |
| 7 | Network bound and compared | PASS | Context binds pool/epoch/root; binding proof still checks `network_tag` as before (unchanged) |
| 8 | Untrusted counts capped before allocating | PASS | At most one Schnorr verification per distinct expected pubkey (3-operator set); attestation count cannot amplify verification work. Payload decode is the pre-existing `decode_checkpoint_opreturn` |
| 9 | Reserve before broadcast; never release on error | N/A | No broadcast or release path |
| 10 | Bounds at 0 / `i64::MAX` / `0xffff` | N/A | No amounts or counters introduced; quorum threshold is the constant 2-of-3 |
| 11 | Exact script push encodings | N/A | No script encodings in this diff |
| 12 | Mutation check | PASS (static) | Deleting the `verify_schnorr` call returns counting to key-listing and makes tests (a)/(b) pass a forged checkpoint, so they fail. No mutation run was executed on this seat |

**Rule C (no audit claims): PASS.** Neither the commit message nor the diff
claims an audit or red-team result; it names the tests that exist. This pack
makes no such claim.

## 4. Defects reported (not fixed — docs-only job)

- **D-508-1 (high, FAIL #6).** `detect_equivocation(a, b)` at the pinned head
  still takes two raw `&[u8]` MSC1 payloads, decodes them, and reports
  equivocation whenever pool tag and epoch match and roots differ — with **no
  signature, quorum, or expected-operator check at all**. The pool tag is
  publicly derivable, so anyone can fabricate a conflicting unsigned payload
  and manufacture equivocation evidence against honest operators. The PR fixes
  the wallet path (`wallet_verify_binding`) but leaves the equivocation path
  unauthenticated; bare payloads prove nothing. A fix must authenticate both
  checkpoints (expected pool + operator set, quorum of valid signatures)
  before comparing roots, and carry the signed checkpoints as re-verifiable
  evidence.
- **D-508-2 (low).** `wallet_verify_binding` returns `StaleCheckpoint` before
  authentication, so an unauthenticated caller can distinguish stale from
  current checkpoints (error oracle). Authenticating first and reporting
  `CheckpointNotAuthenticated` for stale-and-unauthenticated checkpoints
  removes the distinction.
- **D-508-3 (low, caution).** New pub `synthetic_secret(label)` derives
  operator-capable secrets deterministically from a public label. It is
  documented as test material and matches existing crate test conventions,
  but as a pub API any production misuse forges attestations trivially. QA
  should confirm no non-test caller uses it.

## 5. Recommendation for Muse QA (not a verdict)

The N3 wallet fix is sound as written — real Schnorr verification, distinct-
operator counting, bounded work, transplant refusal — but the PR should not be
treated as closing the checkpoint-authentication surface while
`detect_equivocation` accepts unsigned payloads (D-508-1). All test evidence
here is static: **NOT TESTED** on this seat (no Rust toolchain).
