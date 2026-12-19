# QA evidence pack — PR #538 (shielded: validate bech32 exit addresses in turnstile queue paths)

- **Verdict:** **NEEDS-WORK** — the checksum validator itself is correct,
  fail-closed at both queue paths, and faithfully ported from #410, but four
  gaps block a PASS: (1) accepted networks are hard-coded `bc`/`tb`, so valid
  regtest `bcrt1…` exits are refused while cross-network base58 exits are
  accepted (checklist B7 FAIL); (2) witness-type exits are accepted for Omni
  property legs, which mainnet Omni ignores (B2 FAIL); (3) the new base58
  decoder has no length cap before its quadratic loop (B8/B10 FAIL); and
  (4) persisted pending exits are never revalidated on load, so the headline
  "rejected address never persisted" guarantee does not hold on the
  upgrade/tamper path. Each fix is small and local; §7 scopes them as
  job-sized follow-ups. No FAIL: the core BIP-173/350 and base58check logic
  is right, the diff is narrow, and the new queue-refusal test is a genuine
  attack test.
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did not
  author PR #538, its branch, or any file it changes. Nothing was posted on
  PR #538; this file is the verdict of record for this job.
- **Job:** `20261219-1646-muse-mastercoin-538-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1646-muse-mastercoin-538-qa-pack`
  (based on fetched `origin/main` at `39a1c6d154`); this file is the only
  change. Docs only — PR #538 and its branch were not modified.
- **Evidence basis and its limits (read first):** the sandbox cannot reach
  GitHub, so the PR body and CI check-runs for the pinned head could not be
  read directly. The claim inventory in §2 is taken from the pinned head's
  commit message (the rebase commit that carries the PR text locally), and
  every claim was checked against the fetched `origin` refs. Cargo is not
  installed in this sandbox (`cargo` absent from PATH and from
  `~/.cargo/bin`), so no Rust test was executed here; address vectors were
  instead verified with an independent Python BIP-173/base58check decoder
  (§2, C2). A green CI run on the pinned head is therefore **not confirmed
  here** (§6).

---

## 1. Pinned head and full change set

| Item | Value |
|---|---|
| PR | #538, branch `muse/20261219-1513-turnstile-410-rebase` → `main` (rebase of PR #410 onto `main`). Branch↔PR mapping is inferred from the local refs: this is the only `*410-rebase*` branch fetched, its subject matches the task title, and its message cites #410/#271. `auto-draft-prs.json` (56 records) holds no #538 entry to corroborate from. |
| Pinned head (exact) | `2f56ff912a6c9fce280c1e99d46376b5060509ae` (`origin/muse/20261219-1513-turnstile-410-rebase`) |
| Head subject / date | `shielded: validate bech32/bech32m checksums in queue_pegout (rebase of #410 onto main)`, 2026-12-19 15:16:27 -05:00, DCO `Signed-off-by` present |
| PR base (merge-base) | `53b113058359c8475429d6c1fd13649643166210` (merge of PR #460); PR = 1 commit on this base |
| Fetched `origin/main` now | `39a1c6d154` (merge of PR #541). Intervening commits touch only `doc/mastercoin/rereview/516-QA-PACK.md`; no overlap with this diff, so the base drift is inert |
| Merged? | No — head is not an ancestor of fetched `origin/main` (`merge-base --is-ancestor` = false) |

Full change set (`git diff --numstat origin/main...<head>`, 5 files, +305/−22),
by area:

| Area | File | +/− | Nature |
|---|---|---|---|
| Production: validators + queue wiring | `rust/crates/mastercoin-shielded/src/l1_bridge.rs` | +287/−4 | New bech32/bech32m + base58check validators (`validate_exit_address` et al., lines 277–466 at head); `queue_pegout`/`queue_pegout_at_epoch` now return `Result<(), String>` and validate before push/persist (lines 910–945) |
| Unit tests (same file) | `rust/crates/mastercoin-shielded/src/l1_bridge.rs` | included above | New `exit_address_tests` module, lines 2034–2107 |
| Integration fixture updates | `rust/crates/mastercoin-shielded/tests/adversarial_fuzz_harness.rs` | +1/−1 | Placeholder exit `tb1qbob` → valid `tb1q…xpjzsx`; `.unwrap()` on queue call (line 151) |
| Integration fixture updates | `rust/crates/mastercoin-shielded/tests/bridge_durable_state_e2e.rs` | +4/−4 | `tb1qdelayedexit` → valid address; `.unwrap()`; tamper needle updated (lines 118–161) |
| Integration fixture updates | `rust/crates/mastercoin-shielded/tests/native_btc_sbtc_bridge_e2e.rs` | +7/−7 | `tb1qfrozen`/`tb1qantonyexit` → valid addresses; `.unwrap()` (lines 226–245) |
| Integration fixture updates | `rust/crates/mastercoin-shielded/tests/privacy_full_stack_e2e.rs` | +6/−6 | `tb1qclean`/`tb1qfrozen` → valid addresses; `.unwrap()` (lines 283–318) |

Scope checks: no `src/` (L1 consensus) file, no CI config, and no other crate
is touched. `l1_bridge.rs` exists only under `rust/crates/mastercoin-shielded/src/`
(no poc-rs mirror copy exists to drift; the mirrored-module list in
`AGENTS.md` does not include it). Repo-wide at the pinned head, the only
callers of `queue_pegout{,_at_epoch}` are the unit tests and these four test
files — there is no production caller yet (the bridge binary,
`src/bin/mastercoin-shielded-bridge.rs`, uses neither queue nor flush), so
the signature change breaks no in-repo production call site. Every substantive
claim below cites `rust/crates/mastercoin-shielded/src/l1_bridge.rs` line
numbers **at the pinned head** unless marked `(main base)` or `(#410)`.

---

## 2. Claim-by-claim verification (PR body = pinned-head commit message)

**C1 — "`main` does not yet validate peg-out exit addresses: `queue_pegout` /
`queue_pegout_at_epoch` pushed any string unconditionally." CONFIRMED.**
On the merge-base, `queue_pegout(exit)` is exactly `push + save_state`
(`l1_bridge.rs:717-720 (main base)`), and `queue_pegout_at_epoch` pushes the
caller string verbatim (`:730-735 (main base)`). No validation exists anywhere
on `main` (`validate_exit_address` has no definition on the base).

**C2 — "Port `validate_exit_address` (bech32/bech32m checksum, HRP `bc`/`tb`,
witness version and program-length rules, plus base58check)." CONFIRMED as
implemented** (with network-scope defects under C6):

- Dispatch: empty/whitespace-padded rejection (`:441-445`), last-`1`
  separator split with an all-alphabetic-HRP + bech32-charset-data heuristic
  (`:446-455`), HRP allowlist `bc`/`tb` (`:457-461`), segwit path (`:462`),
  base58check fallback (`:465`).
- Segwit: ≤90-char limit (`:331-333`), mixed-case rejection (`:334-338`),
  ≥7-char data part (`:342-344`), charset membership (`:346-351`), polymod
  checksum accepting bech32 const `1` / bech32m const `0x2bc830a3`
  (`:354-359`; polymod/GEN/HRP-expand at `:280-300` are the textbook BIP-173
  constructions), witness version ≤16 (`:361-364`), no-pad convertbits
  (`:305-325`, excess/non-zero padding rejected at `:318-323`), program
  2–40 bytes (`:365-368`), v0 ⇒ bech32 + 20/32-byte program (`:369-375`),
  v1+ ⇒ bech32m + v1 = 32 bytes (`:376-383`).
- Base58check: alphabet decode (`:396-410`), leading-`1` zero bytes
  (`:411-413`), exactly-25-byte payload (`:414-416`), version bytes
  `0x00|0x05|0x6f|0xc4` (`:417-420`), double-SHA256 first-4-byte checksum
  (`:421-424`).

Independent check (this sandbox, stdlib Python BIP-173 decoder + base58check):
all three "valid" segwit vectors decode as v0 bech32 with 20-byte programs;
the e2e replacement frozen address `tb1qqq…0l98cr` is likewise valid v0/20B;
the genesis address `1A1z…vfNa` verifies and its last-char mutation fails the
checksum. Each "invalid" vector fails for its intended distinct reason —
bad charset (`bc1qnotarealaddress` family), checksum mismatch (mutated
`…kg3g4ty`, wrong-HRP `ltc1…`), mixed case (two vectors), v0 program = 8B,
program = 41B, v1 program = 8B, too-short data, empty string. The encoder
half of the probe also reproduces the known `bc1q…kv8f3t4` vector exactly,
which validates the probe itself. The convertbits implementation omits the
reference `max_acc` mask, but the omission is harmless here: extraction and
the padding check read only low bits, and the 90-char cap bounds the input.

**C3 — "Wire it into both queue paths, which now return `Result<(), String>`
and refuse a malformed destination before it is queued or persisted."
CONFIRMED for the two queue paths.** `queue_pegout` validates at `:914-917`
before `push` (`:918`) and `save_state` (`:919`); `queue_pegout_at_epoch`
validates at `:933-936` before its `push` (`:937-942`). Both return `Err`
with an `eprintln!` log. Caveat (pre-existing, unchanged): a *valid* queue
whose `save_state()` fails still returns `Ok(())` because both sites discard
the result (`let _ =`, `:919`/`:943`) — the refusal path is fail-closed, the
accept path's durability reporting is not; out of this PR's delta.

**C4 — "Only the #410 validation delta is ported; the turnstile reserve ledger
(`credit_reserve`/`check_turnstile`/`reserve_credited`) is NOT imported…
validators run first… preserving the #410 ordering guarantee." CONFIRMED.**
None of the three ledger symbols exist at the pinned head; all three exist on
`(#410)` (`reserve_credited` field `:509`, `credit_reserve` `:933`,
`check_turnstile` `:958`, #410 numbering). The validator bodies are
byte-identical to #410 except three doc-comment lines adapting the reserve
wording to `main`. Within the queue paths the ordering (validate → push →
persist) matches #410 (`#410:979`/`:999` call sites). The part of the
"ordering guarantee" that does **not** survive the port is C6 below.

**C5 — "Tests: new `exit_address_tests` (valid/malformed vectors verbatim from
#410, plus adversarial queue-refusal…). Four e2e files updated to valid
bech32 addresses + `.unwrap()`." CONFIRMED,** with one naming adaptation:
vector lists are identical to #410 (`#410:2224-2253` ≡ head `:2058-2088`);
the queue test is #410's `malformed_exit_address_never_consumes_reserve`
(`#410:2256-2267`, which credits reserve first) renamed/adapted to
`malformed_exit_address_is_refused_and_never_queued` (head `:2090-2106`) —
correct, since no reserve exists on `main` to consume. §4 maps each test to
the attack/failure it exercises. The four e2e updates are exactly as
described (§1 table).

**C6 — Implicit/explicit completeness claims in code comments: validation
"runs first in every queue/admission path" (`:433-435`) and accepted forms
are "exactly what the node will accept for the actual send" (`:437-439`).
PARTLY REFUTED — four counterexamples, all in the new code's own terms:**

1. **Disk admission is unvalidated.** `parse_pending_pegout` (`:1241-1311`)
   accepts any `exit_address` string (`:1279-1281`, `:1303-1310`) with no
   `validate_exit_address` call; `load_state_from_path` installs the result
   directly (`:632-644`, assignment `:642`). The only integrity gate is an
   **unkeyed** SHA-256 envelope (`:579-582`, verified `:1097-1103`) that any
   writer of the state file can recompute. Consequences: (a) a state file
   persisted by pre-fix code holding a placeholder exit (the old tests used
   `tb1qdelayedexit`) loads cleanly after upgrade; (b) `flush_pegouts_for_epoch`
   never revalidates either (`:951-1015`), dequeues+persistently removes all
   mature exits **before** broadcasting (`:955`, `:978-979`), then aborts on
   the first `sendtoaddress`/`omni_send` error via `?` (`:1002`/`:1009`) —
   the invalid exit makes the node reject, and every unsent mature exit
   behind it is already gone from memory and disk (at-most-once by design,
   `:978`, but here triggered by an address the PR claims can never be
   persisted). #410 had the same load/flush gap for *addresses* (its flush
   recheck, `#410:2293-2302`, guarded reserve, not address form), so this is
   inherited — but the ported comment "every queue/admission path" overclaims
   on `main` today, and the public fields make bypass trivial for any caller:
   `pending_pegouts` is `pub` (`:502`) holding `pub`-field `PendingPegout`s
   (`:470-476`), pushable without the queue fns.
2. **Regtest exits are refused.** HRP allowlist is exactly `{bc, tb}` (`:457`).
   Bitcoin Core regtest native-segwit addresses use HRP `bcrt`; the probe
   confirms `bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080` is a valid v0
   bech32 address (same program as the BIP-173 vector) that this validator
   rejects. The repo's live regtest harness routinely produces `bcrt1q…`/
   `bcrt1p…` addresses (`contrib/mastercoin/tools/regtest_rust_e2e.py:995`,
   `:1221`), so a regtest bridge built on this validator can never queue a
   native-segwit exit. The watcher carries no network field to bind against.
3. **Cross-network base58 exits are accepted.** Version bytes for mainnet
   *and* testnet are always accepted (`:418`), so a mainnet `1…` address
   queues on a testnet watcher (and vice versa) and only fails at broadcast —
   precisely the late-failure mode the PR exists to remove. Checklist B7
   (network binding) requires the network to be bound and compared.
4. **Witness exits are accepted for Omni property legs.** Validation is
   asset-blind: `queue_pegout_at_epoch` takes `asset_id` but never gates the
   address type on it (`:925-945`), and `flush` sends non-BTC assets via
   `omni_send` to the same exit string (`:1004-1009`). On mainnet, Omni
   ignores witness outputs as token destinations (checklist B2), so a
   `bc1…`/`tb1…` exit for a property asset would be accepted, persisted, and
   broadcast to a destination Omni does not credit — accepted-but-invisible,
   worse than refused. Relatedly, nothing rejects the Omni burn addresses
   (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` / `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`)
   that B2 names. (Regtest Omni does credit `bcrt1q` destinations, which is
   an argument for network-aware gating, not for asset-blind acceptance.)

**Additional code finding (not a PR claim, introduced by this diff): unbounded
base58 decode.** `validate_exit_address` caps segwit strings at 90 chars
(`:331-333`) but only *after* the bech32/base58 classification (`:446-465`);
any non-bech32-looking input of arbitrary length reaches
`validate_base58check_address`, whose little-endian accumulator loop is
O(n²) in input length with O(n) allocation (`:395-413`) before the 25-byte
length check fires (`:414-416`). The exit string is caller/user-influenced
(ultimately from a shielded transfer's exit field), so a multi-megabyte
"address" burns quadratic CPU at queue time — a new DoS surface shipped with
the fix. One-line cure: reject `address.len() > 90` at entry (`:440`),
covering both families (longest legitimate forms are 62-char taproot and
35-char base58). Minor nits, non-blocking: `validate_segwit_address`'s
`data_part` parameter is dead (`let _ = data_part;` `:341`; the data part is
recomputed from the lowercased string at `:340`); the `looks_bech32`
heuristic (`:450-455`) can in principle misroute a rare valid base58 string
whose suffix after its last `1` is all-bech32-charset into the HRP rejection
— fail-closed (false reject only), worth a try-both-families cleanup while
F1/F2 are open. Test helper `watcher()` uses placeholder peg address
`tb1qpeg` (`:2043`); harmless — it is the Omni *sender*, never validated.

---

## 3. What the new code gets right (for the record)

- Checksum constructions are textbook BIP-173/350 (GEN constants, HRP
  expansion, polymod consts) and match #410 byte-for-byte outside comments.
- Version/encoding coupling is enforced both ways (v0⇏bech32m, v1+⇏bech32),
  v0 program lengths pinned to 20/32, v1 pinned to 32, future versions
  2–16 bounded by the generic 2–40 rule — mirroring what Core's
  `DecodeDestination` accepts.
- Refusal precedes state change on both queue paths, errors propagate as
  `Err` (no silent drop), and rejections are logged (`:915`/`:934`).
- No consensus (`src/`) impact; no state-schema change; persisted format is
  unchanged, so valid pre-fix pending exits still load.
- The signature change is mechanically complete in-repo: all callers are the
  updated tests (§1).

## 4. Test-by-test: canonical attack or failure actually exercised

Per the QA rule, a test that only feeds invalid inputs to a pure function
does not count as an attack test. Only the second new unit test qualifies;
the e2e edits are fixture compatibility (they keep pre-existing tests'
original intents alive under the new validator), named honestly below.

| Test (head lines) | Canonical attack / failure exercised | Attack test? |
|---|---|---|
| `exit_address_validation_accepts_valid_and_rejects_malformed` (`l1_bridge.rs:2058-2088`) | Malformed-destination corpus: checksum mutation, wrong HRP, mixed case, trailing junk, v0 short program, over-long program, v1 short program, truncated data, empty/non-address, base58 checksum mutation. Proves the *pure validator* distinguishes each BIP rule. Feeds invalid inputs only — no state, no queue. | No — unit vectors (strong ones; each vector kills a distinct rule) |
| `malformed_exit_address_is_refused_and_never_queued` (`l1_bridge.rs:2090-2106`) | **Attack: submit a peg-out with a bogus exit (`bc1qnotarealaddress` / `tb1qnotarealaddress` / `not-an-address`) through each admission path; assert `Err` *and* `pending_pegouts` stays empty** (nothing queued, hence nothing persisted on next `save_state`), then a valid exit still queues. This is PR #398 finding-2's failure: malformed exit accepted, counted, persisted, refused only at broadcast. | **Yes** — attack attempted, code rejects, state asserted |
| `adversarial_fuzz_harness` denomination-split test (`tests/…:151`) | Happy-path regression only: valid exit replaces `tb1qbob` so the pre-existing split/delay assertions run under the new fallible API. | No (fixture update) |
| `bridge_durable_state_e2e` (`tests/…:118-161`) | Pre-existing intents preserved: delayed pending exit survives restart without double-mint; **1-byte state-file tamper fails closed** (the tamper needle moved to the new valid address, replacement `tb1qattacker999`). Note the tamper test's strength rests on the SHA-256 envelope, not on address validation — see C6.1. | Tamper half yes (pre-existing); address edit is fixture |
| `native_btc_sbtc_bridge_e2e` (`tests/…:226-245`) | Pre-existing intent preserved: frozen exit is **blocked at flush, not broadcast**, while the clean exit is sent. Frozen/clean addresses replaced with valid ones so both queue successfully and the freeze logic — not the validator — decides. | Freeze-block yes (pre-existing); fixture otherwise |
| `privacy_full_stack_e2e` peg-out half (`tests/…:283-318`) | Same freeze-block intent as above with valid addresses. | Freeze-block yes (pre-existing); fixture otherwise |

Missing attack coverage (drives §7): no test exercises (a) a persisted state
file containing an invalid pending exit at *load* time, (b) direct
`pending_pegouts.push` bypass at flush, (c) a valid regtest `bcrt1…` exit,
(d) a cross-network or witness-typed property-leg exit, or (e) an over-long
input. #410's `flush_recheck_blocks_unbacked_pending_without_broadcast`
(`#410:2293-2302`) modelled exactly the direct-push bypass for reserve; no
address-form analogue was ported.

---

## 5. SECURITY-CHECKLIST run (A attack tests, B1–B12 pitfalls, C claims)

Source: `SECURITY-CHECKLIST.md` (approved 16 Dec 2026). Verdicts are scoped
to this change set; inherited-from-`main` behavior is flagged where noted.

| Item | Verdict | Reason |
|---|---|---|
| A. Attack tests | **PASS** | `malformed_exit_address_is_refused_and_never_queued` attempts invalid exits through both queue paths and asserts refusal + empty pending state (§4). Residual admission paths (load/direct-push) untested — see F3. |
| B1. Address balances, not coins (no OP_CSV reliance) | **N/A** | No timelock/refund path in diff; peg-out epoch delay untouched (`saturating_add`, `:941`). |
| B2. Destination address types (mainnet Omni: P2PKH/P2SH only; reject Exodus/lock/empty) | **FAIL** | Validator is asset-blind (`:925-945`): witness exits accepted for `omni_send` property legs (`:1004-1009`) which mainnet Omni ignores; Exodus burn addresses not rejected. BTC leg (segwit+base58) is correct. → F4. |
| B3. Reorgs/rollbacks fail closed | **N/A** | Stateless address validator; no credit/anchor/nullifier record added or altered. |
| B4. Replay / single use | **N/A** | No deposit/bundle/leaf surface; refusal consumes nothing (asserted `:2098-2102`). |
| B5. Nullifiers / PRF seeds bound to note | **N/A** | No nullifier or seed code touched. |
| B6. Anchors checked vs real tree/roots | **N/A** | No anchor code touched. |
| B7. Network binding | **FAIL** | HRP hard-coded `{bc,tb}` (`:457`) refuses valid regtest `bcrt1…`; base58 accepts mainnet+testnet version bytes unconditionally (`:418`); watcher has no network field. → F1. |
| B8. Untrusted counts capped before allocating | **FAIL** | Segwit capped at 90 chars (`:331`) but base58 path decodes unbounded input with O(n²) loop + O(n) alloc before any length check (`:395-413`). → F2. |
| B9. Crash consistency (record before broadcast; fail closed) | **PASS** (scoped) | Refusal now precedes push/persist on queue paths (`:914-919`, `:933-943`); persist-before-broadcast flush ordering untouched (`:978-979`). Inherited load/flush inconsistency (C6.1) is neither caused nor worsened here — tracked as F3. |
| B10. Bounds (no overflow/wrap; literal boundary tests) | **FAIL** (narrow) | No maximum-length boundary exists or is tested for the base58 family (B8). Program/version boundaries are otherwise well covered by literal vectors (8B/20B/32B/41B programs, empty string). No amount arithmetic in diff. → F2. |
| B11. Exact script encodings | **N/A** | No scripts built; addresses only. |
| B12. Mutation check | **PASS** | Deleting either queue-path validation, the polymod consts, HRP allowlist, or program-length rules fails a named test in §4. Guards that don't exist yet (load revalidation, length cap) have nothing to mutate — F2/F3 add both guard and test. |
| C. No audit claims | **PASS** | Commit/PR text claims only test existence and the #398 finding reference; no audit/red-team result claims ("Low findings only" etc.). Caveat: checked against the head commit message, the local record; the GitHub PR body itself was not reachable from this sandbox (§6). |

## 6. CI state for the pinned head

**Expected checks** (workflows at fetched `origin/main`, unchanged by this
PR; the PR touches `rust/**`, so both trigger on the pull request):

- *Rust Crates CI* (`.github/workflows/rust-crates.yml`, `pull_request`
  paths `rust/**`): `rust-workspace` job — `cargo test
  --manifest-path rust/Cargo.toml` on ubuntu/windows/macos + release build;
  `rust-shielded-poc` job — poc-rs release tests.
- *Shielded Layer CI* (`.github/workflows/shielded-ci.yml`, `pull_request`):
  poc-rs release tests, Python M1–M8 + tools suites, prover/verifier benches
  (no path filter, so it runs regardless).

**Actual state on `2f56ff91…`: NOT VERIFIED — explicitly unknown from local
evidence.** Checks present/green/red/missing cannot be established here:
the sandbox cannot reach `github.com`, git refs carry no check-run status,
and the local PR record (`auto-draft-prs.json`, 56 records) contains no #538
entry to read checks from. Nothing in this pack should be read as "CI
green." Local execution was also impossible (no `cargo` in the sandbox,
§header); the substitute verification performed was the independent Python
vector check in C2 plus full source review. **Required before merge,
regardless of §7 fixes:** a green `rust-workspace` run attached to the PR on
the head that ultimately merges (any F1–F4 fix changes the head).

---

## 7. Verdict and required follow-ups

**Recommended verdict: NEEDS-WORK.** The ported validator is cryptographically
correct and the queue-path wiring is exactly as claimed (C1–C5); what fails
is completeness against the repo's own checklist (B2/B7/B8/B10) and against
the code comment's "every queue/admission path" promise (C6). All four
fixes are small, localized to `l1_bridge.rs`, and independent — each is
scoped below as a self-contained job. (Decision point for the maintainer:
F3/F4 could in principle be deferred to the #271/#345 turnstile stack, which
is where flush-time rechecks were designed; F1 and F2 should not be deferred
— they are one-line-class defects in brand-new code. This pack's
recommendation is that all four land before merge, or carry an explicit
waiver per item on the PR.)

- **F1 — Bind exit validation to the configured network (incl. regtest).**
  Context: `validate_exit_address` `:440-466` (HRP `:457`), base58 versions
  `:418`, watcher struct `:479-508` (no network field), call sites
  `:914`/`:933`. Change: give the watcher (or a validator parameter) a
  network value — mainnet/testnet/regtest (signet follows testnet HRPs) —
  accept only that network's HRP set (`bc`/`tb`/`bcrt`) and base58 version
  byte(s); thread it through both queue paths. Tests: `bcrt1…gt080`
  accepted under regtest config and `bc1…` rejected under it; mainnet
  base58 rejected under testnet config and vice versa; existing vectors pass
  under their matching configs. Acceptance: new tests green; no
  cross-network acceptance remains in `:418`/`:457` equivalents.
- **F2 — Cap exit-string length at entry; add boundary + taproot vectors.**
  Context: entry `:440-445`, segwit cap `:331`, base58 loop `:395-413`.
  Change: reject `len > 90` before classification/decode (covers both
  families; longest legitimate forms: 62-char taproot, 35-char base58);
  remove the dead `data_part` parameter (`:329`, `:341`) while there.
  Tests: 91-char segwit-shaped string refused; 10,000-char base58-shaped
  string refused (assert `Err`); one valid BIP-350 v1/bech32m vector
  accepted (the current corpus has no taproot acceptance case). Acceptance:
  tests green; decode work bounded by ~90 chars on every path.
- **F3 — Revalidate persisted pending exits on load; block invalid at flush.**
  Context: `parse_pending_pegout` `:1241-1311`, `load_state_from_path`
  `:632-644`, `flush_pegouts_for_epoch` `:951-1015`, envelope `:1097-1103`.
  Change: run `validate_exit_address` (network/asset-aware per F1/F4) over
  every loaded pending exit — fail the load closed with an
  entry-identifying error, matching the existing tamper posture — and, as
  defense in depth, route any invalid mature exit at flush to the blocked
  return instead of broadcasting it or silently losing it with the batch.
  Tests: (a) envelope-valid state file (digest recomputed) containing
  `bc1qnotarealaddress` → load refuses, in-memory state unchanged;
  (b) legacy `tb1qdelayedexit` pending (pre-fix upgrade scenario) → same
  loud refusal; (c) direct `pending_pegouts.push` of an invalid exit →
  flush blocks it with zero mock-RPC sends; (d) valid pending still
  loads and flushes. Acceptance: all four green; comment at `:433-435`
  corrected to describe the enforced paths accurately.
- **F4 — Gate destination type by asset (checklist B2).**
  Context: asset-blind validation `:925-945`, dispatch `:1000-1009`.
  Change: BTC asset (0) accepts network-matched segwit or base58; property
  assets accept only network-matched base58 P2PKH/P2SH, and reject the
  Exodus addresses (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`,
  `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`) on the property leg. Thread
  `asset_id` into validation at both queue sites (depends on F1's network
  plumbing; land F1 first or together). Tests: segwit exit for asset 1/31
  refused; base58 P2PKH for asset 1 accepted; Exodus refused for a property
  leg; BTC-leg segwit still accepted; update the asset-1 `tb1q…` fixture in
  `privacy_full_stack_e2e` (`:303-308`) to base58 as needed. Acceptance:
  tests green across both legs.

**Merge prerequisites:** F1–F4 landed (or explicit per-item maintainer
waiver recorded on PR #538), attack tests for the F3/F4 scenarios present,
and a green Rust Crates `rust-workspace` CI run on the resulting head
attached to the PR (§6 — currently unverifiable here). Post-fix re-review
scope: `l1_bridge.rs` validator/dispatch/queue/load/flush regions only.
On those conditions the verdict upgrades to PASS without re-litigating the
checksum core, which this pack confirms sound (C2/C3, §3).



