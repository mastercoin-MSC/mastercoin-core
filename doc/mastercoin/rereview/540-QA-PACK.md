# QA evidence pack -- PR #540 (#306 holder exit wallet and L1 serialization)

- **Verdict: NEEDS-WORK** -- the honest-path construction is sound (exact
  vault pinning, exact accounting, payout floor, strict parsing, theft-to-
  foreign-destination refusal all present in code), but the pre-broadcast
  audit never verifies the ECDSA signature, network binding is absent, two
  audit guards are not mutation-covered, and the new tests have never been
  executed anywhere yet (author-disclosed). Four job-sized fixes in section 7
  close these gaps. No honest-path fund-theft or mis-accounting defect was
  found, so this is not a FAIL.
- **Single most important finding:** `audit_signed_exit` accepts a signed
  exit whose witness signature is garbage, as long as every other field
  pays the holder correctly -- `exit_l1`'s signed parser checks only the
  signature's shape (DER length + `SIGHASH_ALL` suffix), and the wallet
  never reads `ParsedExit.signature` at all. A forged-signature exit that
  could never relay passes the wallet's pre-broadcast audit clean. Detail
  in sections 2 (claim C4), 4 (A, B12), and 6.1; fix F1 in section 7.
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did not
  author PR #540, its branch, or any file it changes. Nothing was posted on
  PR #540; this file is the verdict of record for this job.
- **Job:** `20261219-1606-muse-mastercoin-540-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1606-540-qa-pack`; this file
  is the only change committed by this job. Docs only -- PR #540 and its
  branch were not modified.
- **Evidence base:** local origin refs fetched before this job ran
  (sandbox has no github.com access; no `gh` used). Pinned-head file
  contents were read at `037e5fc83a` via `git show` / temporary checkout,
  then the working tree was restored; all `file:line` citations below for
  PR files are lines at the pinned head, and for dependencies are lines on
  `origin/main` (`39a1c6d154`), whose copies of `force_exit.rs` / `exit_l1.rs`
  / `mastercoin-wire` are unchanged by the PR.

---

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR | #540, `muse/20261219-1532-306-exit-wallet-l1` -> `main`, opened by seat job `20261219-1532` |
| Pinned head (exact) | `037e5fc83a7738c22590537698e2ba813c078842` (`origin/muse/20261219-1532-306-exit-wallet-l1`) |
| Head subject | `feat: #306 holder exit wallet - deterministic unsigned L1 exit construction` |
| Head author / date | Antony Vo, 2026-12-19 15:42:26 -0500; DCO `Signed-off-by` present |
| PR base (merge-base with `origin/main`) | `53b113058359c8475429d6c1fd13649643166210` (`main` at fork: merge of PR #460) |
| Commits in PR | 1 (`037e5fc83a`) |
| True PR diff (base..head) | 3 files, **+1,047 / -0** (see by-area table below) |
| Diff vs current `origin/main` tip | misleading, do not use: `main` advanced 2 commits after the fork (`82a894171d` doc pack for PR #516 + merge `39a1c6d154` PR #541), so a tip-to-tip diff shows a spurious deletion of `doc/mastercoin/rereview/516-QA-PACK.md` (255 lines). That file is untouched by this PR; the base..head diff above is the review surface. Rebase onto current `main` is trivial (no overlapping files). |
| Merge state | Not merged. No merge commit for this branch exists in fetched refs; head is the branch tip. |

Files by area (base `53b1130583` .. head `037e5fc83a`):

| Area | File | Change |
|---|---|---|
| Production wallet (new module) | `rust/crates/mastercoin-shielded/src/exit_wallet.rs` | +618 lines, new file: `ExitPosition`, `VaultUtxoState`, `build_unsigned_exit`, `build_signed_exit`, `finalize_exit`, `audit_signed_exit`, strict raw parsers, payout floor |
| Crate wiring | `rust/crates/mastercoin-shielded/src/lib.rs` | +4 lines: doc bullet + `pub mod exit_wallet;` only |
| Tests (new) | `rust/crates/mastercoin-shielded/tests/exit_wallet.rs` | +425 lines, new file: 6 integration tests |

No `src/` file, no consensus parameter, no activation height, no CI/release
config, and no settlement/validation file (`ExitLedger`, rotation, binding
registry, `force_exit.rs`, `exit_l1.rs`) is touched. `git diff --stat
53b1130583..037e5fc83a` confirms exactly the 3 files above. Merge class per
`AGENTS.md`: `rust/`-only, so green CI + QA can merge it; but it is
signing/crypto code over the force-exit path, so the two-verdict rule
(two independent QA verdicts from different lineages) should be satisfied
before merge -- this pack is one lineage (see section 5).

---

## 2. Claim-by-claim verification (PR body vs code)

The PR body is the single commit message of `037e5fc83a` (quoted/paraphrased
as C1-C8). Each claim is checked against the pinned-head code.

### C1. "Adds `mastercoin-shielded::exit_wallet` ... over PR #416 / PR #495. No settlement/validation-path changes, no activation-parameter changes."

**Supported.** Diff is the 3 files in section 1 only. `lib.rs` change is a
doc bullet plus `pub mod exit_wallet;`. Activation constant untouched:
`FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` stands at
`rust/crates/mastercoin-shielded/src/force_exit.rs:91` on both base and head
(the PR does not modify that file at all). The wallet delegates accounting to
`force_exit::build_unilateral_exit` (`exit_wallet.rs:294`) and signing to
`exit_l1::serialize_exit_tx` (`exit_wallet.rs:553-559`) instead of
reimplementing them -- consistent with "over the merged modules".

### C2. "`build_unsigned_exit` refuses unless the observed UTXO is exactly the position's vault (outpoint, value == pegged denomination, P2WSH script, unspent), then produces deterministic unsigned L1 bytes + BIP143 sighash through `force_exit` accounting."

**Supported, with the oracle-trust caveat in section 6.4.**

- Entry gates, in order: `position.validate()` then
  `position.verify_vault_state(vault_state)` (`exit_wallet.rs:283-284`),
  before any transaction is built.
- `verify_vault_state` (`exit_wallet.rs:234-251`) refuses, in order:
  `state.spent` -> `VaultSpent` (:235-237); outpoint mismatch ->
  `VaultOutpointMismatch` (:238-240); `value_sats != pegged_amount_sats()`
  -> `VaultValueMismatch{expected, actual}` (:241-246), where the peg is
  the vault denomination via `package.vault.denomination_sats()`
  (`exit_wallet.rs:198-200`); script mismatch -> `VaultScriptMismatch`
  (:247-249) against `package.vault.script_pubkey()`, which for the only
  usable outer form is the P2WSH script `OP_0 <sha256(witness_script)>`
  (`force_exit.rs:202-205`). Non-P2WSH forms cannot reach this check:
  `VaultDescriptor::validate` calls `form.ensure_usable()`
  (`force_exit.rs:321`), refusing `TaprootNums`/`CovenantFuture`
  (`force_exit.rs:211-217`).
- Deterministic unsigned output: version 2, single input with
  `sequence: exit.sequence` written verbatim (:303-315, comment cites the
  M5 locktime-disable hazard), 3 outputs payout / zero-value MCEX
  OP_RETURN / anchor (:316-329), `lock_time: exit.locktime` (:331). Sighash
  is `bip143_p2wsh_sighash(&tx, 0, &vault.witness_script(), pegged)`
  (:333-339) -- correct BIP143 amount (spent UTXO value = denomination).
- Accounting is not reimplemented: `let exit = build_unilateral_exit(...)`
  (:294) followed by `validate_exit_tx(&exit, &package)` (:295). Inside
  `force_exit`, fee is `180 * rate` checked-multiplied
  (`force_exit.rs:600`), payout is denomination minus fee minus anchor
  with checked subtraction (:601-606), zero payout refused (:608-610),
  locktime pinned to `cltv_height` (:616), sequence pinned to
  `EXIT_SEQUENCE` (:617). The wallet then round-trip self-audits its own
  bytes through the strict parser and compares descriptor + both
  destination scripts (:353-359). No randomness or clock input exists in
  the build path, so determinism holds by construction (test T1 asserts it).

### C3. "Strict raw-byte parsers accept only canonical bytes that re-serialize to themselves and match the exit shape (v2, 1-in/3-out, EXIT_SEQUENCE, absolute height CLTV nLockTime, MCEX OP_RETURN, CPFP anchor); truncated/trailing/non-canonical bytes are refused, never repaired."

**Supported in code; one sub-case claimed in module docs is untested
(section 4, B12).**

- Canonical gate: `deserialize_canonical` (`exit_wallet.rs:407-414`)
  deserializes, then requires `tx.serialize() == raw` byte-for-byte, else
  `NonCanonicalSerialization`. Underneath, the wire codec itself refuses
  over-size input (`mastercoin-wire/src/tx.rs:91`, `:215-222`),
  non-canonical CompactSizes (`tx.rs:113-116`, cap at `:144-149`), counts
  exceeding the remaining byte length (`tx.rs:252-255`, `:276-279`), and
  trailing bytes (`tx.rs` deserialize tail check `pos != data.len()`).
  Witness-free serialization is legacy form (`tx.rs:181-184`). The module
  docs present the equality check as also catching a segwit marker around
  a witness-free transaction (`exit_wallet.rs:401-406`); in practice the
  wire codec's BIP141 all-empty-witness guard and length checks refuse
  most such forms first, and no test constructs the marker form at all, so
  which layer refuses it is unverified (F3 settles this empirically).
- Unsigned shape gate `parse_unsigned_exit_raw` (`exit_wallet.rs:422-473`):
  version 2 (:425-427); exactly 1 input / 3 outputs (:428-430); locktime
  non-zero and `< 500_000_000` height threshold (:431-433, constant at
  :83); empty scriptSig (:435-437); empty witness (:438-440);
  `sequence == EXIT_SEQUENCE` (:441-443); payout at/above the wallet floor
  to a standard spendable script (:445-447); OP_RETURN zero-value
  (:448-450) and canonical `MCEX || nullifier` via `parse_mcex_opreturn`
  (:451-452; exact 38-byte single-push form at `exit_l1.rs:226-236`);
  anchor exactly `CPFP_ANCHOR_SATS` to a standard script (:453-455).
- Signed parser `parse_signed_exit_raw` (`exit_wallet.rs:477-480`) adds the
  same canonical gate plus `exit_l1::parse_exit_transaction`
  (`exit_l1.rs:469+`): version/counts/sequence (:471-483), exactly 4
  witness items (:484-486), empty MINIMALIF selector (:493-495), 32-byte
  preimage (:496-498), dust+standard payout (:506-508), MCEX OP_RETURN
  (:512-513), standard anchor (:514-516). Note the signed parser's payout
  gate is the 546-sat dust bound, not the wallet floor; the floor for
  signed bytes is enforced one layer up by the wallet (see C4/C5).
  Standalone `parse_signed_exit_raw` therefore accepts below-floor and
  (timestamp-locktime) shapes that only `audit_signed_exit` rejects -- the
  doc comment at `exit_wallet.rs:475-476` states this layering honestly.
- "Never repaired": every refusal returns `Err` with a typed variant
  (`MalformedSerialization` / `NonCanonicalSerialization` / `NotAnExitTx`);
  no defaulting, clamping, or field guessing exists in either parser.
  `ParsedUnsignedExit::to_exit_tx` refuses outputs exceeding the peg and
  zero fee via checked arithmetic (`exit_wallet.rs:381-387`).

### C4. "`finalize_exit` re-pins reviewed unsigned bytes before signing and proves the signed tx stripped of witness is byte-identical; `audit_signed_exit` does the same pre-broadcast."

**Supported for field pinning; NOT supported for signature validity --
this is the pack's main finding (section 6.1, fix F1).**

- `finalize_exit` (`exit_wallet.rs:530-571`): re-validates the position
  (:535), re-parses `unsigned.raw` through the strict unsigned parser
  (:536), pins vault/locktime/nullifier/both destinations/anchor amount/
  floor/fee-headroom against the position via
  `verify_parsed_against_position` (:537-546; impl at :484-523), derives
  the descriptor from the *bytes* and requires it to equal
  `unsigned.exit` (:547-552), signs via `exit_l1::serialize_exit_tx`
  (:553-559) -- which itself re-validates the descriptor, checks both
  destination scripts are standard, checks the holder key against the
  vault holder pubkey (`exit_l1.rs:336-338`), and self-verifies the ECDSA
  signature before returning (`exit_l1.rs:371-376`) -- then strips the
  witness and requires byte-equality with the reviewed `unsigned.raw`
  (:561-569). Reviewed bytes == spent bytes holds on this path.
- `audit_signed_exit` (`exit_wallet.rs:591-618`): re-validates position,
  strict-parses signed bytes (:596), pins the same fields (:597-606),
  re-derives the descriptor and re-validates it against the package
  (:607-610), and additionally pins witness script and preimage to the
  vault/package (:611-616). A signed exit paying a foreign destination or
  below the floor is refused here even though it would relay -- that part
  of the claim is supported and tested (T4 greedy case, T6 foreign case).
- **Gap:** neither `audit_signed_exit` nor anything it calls verifies the
  ECDSA signature in the witness. `exit_l1::parse_exit_transaction`
  checks only `sig.len() >= 9 && sig.last() == SIGHASH_ALL`
  (`exit_l1.rs:502-504`). A repo-wide check at the pinned head confirms
  `exit_wallet.rs` contains zero occurrences of `signature`,
  `verify_ecdsa`, `.network`, or `Network` (case-sensitive grep of the
  head blob returned no hits): `ParsedExit.signature` (`exit_l1.rs:438`,
  populated at `:532`) is never read by the wallet. The module doc claim
  "including that the witness reveals this vault's script and this
  package's preimage" (`exit_wallet.rs:586-590`) is accurate; any reading
  of "audit" as including signature validity is not. Wallet-built
  signatures are valid (serializer self-verifies), so the exposure is
  exactly the audit use-case: a signed blob returned by a cold signer or
  another implementation is trusted pre-broadcast without proof it will
  execute. Impact is a stranded/delayed exit (the network/script rejects
  the bad signature at relay), not theft -- hence NEEDS-WORK, not FAIL.

### C5. "Fee floor: payout may never fall below MIN_PAYOUT_SATS = 5,460 (10x the 546-sat dust bound); over-floor builds refused with the exact max fee, never clamped. Zero fee rate refused rather than silently raised."

**Supported.** `MIN_PAYOUT_SATS = 10 * DUST_LIMIT_SATS` with
`DUST_LIMIT_SATS = 546` (`exit_wallet.rs:80`; `exit_l1.rs:65`) = 5,460.
`max_fee_sats(peg)` = peg - anchor - floor with checked subtraction,
`None` when the peg cannot fund anchor + floor (`exit_wallet.rs:154-158`).
In `build_unsigned_exit`, a peg that cannot fund anchor + floor is refused
as `PegTooSmallForFloor` (:289-290) -- unreachable for valid vaults today
(minimum denomination 10,000 > 1,000 + 5,460; `force_exit.rs:93`, `:98`),
so purely defensive. After delegating accounting, payout below the floor
is refused with `FeeEatsPayoutFloor{payout_sats, floor_sats,
max_fee_sats}` carrying the exact remaining budget (:296-302); nothing is
clamped and the fee is never silently raised. The floor is also enforced
on parse (:445), on position pinning (:513-515), hence on both finalize
and audit paths -- a below-floor but above-dust signed exit built through
the bare serializer is refused by `audit_signed_exit` (tested, T4).
Zero rate: refused as `ZeroFeeRate` at `exit_wallet.rs:285-287`, *before*
delegating to `force_exit`, whose own `fee_rate.max(1)` clamp
(`force_exit.rs:600`) is therefore unreachable with rate 0 via the
wallet. Claim wording ("rather than silently raised") matches the code.

### C6. "Tests: 6 tests cover deterministic round-trips, exact equality, malformed refusals, fee-floor boundary at 100,000 and 10,000, stale/mismatched vault states, tamper refusals."

**Supported as a description of test bodies; attack-test classification is
in section 3.** The file contains exactly 6 `#[test]` functions
(`tests/exit_wallet.rs:97, 166, 201, 256, 323, 377`). Static arithmetic in
the fee test checks out by hand: floor 5,460; `max_fee_sats(100_000)` =
93,540; rate 519 -> fee 93,420 -> payout 5,580 (accepted), rate 520 ->
fee 93,600 -> payout 5,400 (refused with `max_fee_sats: 93_540`); peg
10,000 -> max fee 3,540; rate 19 accepted (payout 5,580), rate 20 refused
(payout 5,400). Boundary assertions use literals (5,460 / 93,540 / 3,540),
not the constants under test -- good practice per checklist B10. Whether
any of it *passes* is unverified (C7).

### C7. "This sandbox has no Rust toolchain, so the new tests were static-reviewed ... NOT executed here; the host build is the first execution."

**Supported and endorsed.** This QA sandbox likewise has no cargo
(`Get-Command cargo` finds nothing; only Python 3.12 is present), so this
pack executed no Rust test either -- every behavioral statement above is
read from code, and section 5 records execution state as unverified. The
disclosure is exactly the honest form checklist C requires: it claims no
green run. Consequence: until a host/CI run of the pinned head (post-fix
head) is observed, merge readiness rests on static review only. Fix F4
makes that run an explicit gate.

### C8. "`check_shielded_mirror.py` passes (12 modules in parity; `exit_wallet` is crate-only like `force_exit`/`exit_l1`)."

**Supported -- independently re-run in this job.**
`python contrib/mastercoin/tools/check_shielded_mirror.py` printed
`OK: 12 mirrored shielded modules in byte-for-byte parity` with exit 0 on
this checkout with the PR files present. `exit_wallet.rs` exists only
under `rust/crates/mastercoin-shielded/src/` (no same-named file under
`contrib/mastercoin/poc-rs/src/`, matching `exit_l1.rs`/`force_exit.rs`),
so the mirror script's unregistered-shared-file check correctly ignores
it. No mirrored module file is modified by this PR.

---

## 3. Tests: canonical attack or failure each test actually exercises

Classification rule (task + checklist A): an *attack test* attempts a
concrete adversarial act with well-formed, otherwise-valid inputs and
shows the code refusing it. A test that only feeds malformed/invalid
inputs is a robustness (fail-closed parsing) test -- valuable, but it does
not by itself count as an attack test.

| # | Test (`tests/exit_wallet.rs`) | What it actually exercises | Attack test? |
|---|---|---|---|
| T1 | `unsigned_build_is_deterministic_and_round_trips` (:97-163) | Happy path: identical inputs -> identical `UnsignedExit` (full struct equality); exact accounting `payout+anchor+fee==peg` with `fee==180*rate`; destinations byte-equal holder payout/anchor scripts (deliberately different keys, :39-50); MCEX nullifier; `lock_time==cltv_height`, `< LOCKTIME_HEIGHT_THRESHOLD`, `sequence==EXIT_SEQUENCE`, version 2, empty witness, exact outpoint; raw round-trip byte-identical; sighash equals independently recomputed BIP143 (:154-162) | **No** -- correctness/determinism proof. Mutation value: builder paying a wrong destination or wrong amount fails equality. |
| T2 | `signed_wallet_path_is_deterministic_and_audits` (:166-197) | Happy path: RFC6979-deterministic signed bytes/txid; audit-clean; parsed==audited; signed-minus-witness == unsigned raw; standalone `finalize_exit` reproduces `build_signed_exit` bytes | **No** -- correctness proof for the honest sign/audit loop. |
| T3 | `malformed_serializations_are_refused_never_repaired` (:201-252) | Truncation at 0/3/10/half/len-1 -> `MalformedSerialization`; trailing byte -> `MalformedSerialization`; non-canonical CompactSize (`fd 01 00`) -> `is_err` (variant unasserted); flipped middle byte -> `is_err` (variant unasserted); signed bytes into unsigned parser -> `NotAnExitTx`; unsigned into signed parser -> `is_err`; signed truncation/trailing refused | **No** (robustness) -- feeds invalid inputs only, per the classification rule. The signed<->unsigned cross-feed is a confusion check, still not a well-formed adversarial tx. Weakness: two asserts accept any error variant, so a wrong-layer acceptance change that still errors elsewhere would pass unnoticed. |
| T4 | `fee_cannot_eat_payout_below_floor` (:256-319) | Fee-market pressure attack: both sides of the floor boundary with literal values at peg 100,000 (rate 519 ok / 520 refused with exact `max_fee_sats`) and peg 10,000 (19 ok / 20 refused); absurd rate 10,000 refused (`is_err` only); zero rate -> `ZeroFeeRate`; **serializer-bypass attack**: a validly signed, above-dust, below-floor exit (payout 5,400) built via `exit_l1` directly is refused by `audit_signed_exit` | **Yes** -- a relayable, validly signed tx that burns the peg in fees is attempted and refused by wallet policy. Canonical wallet-policy attack. |
| T5 | `builder_refuses_stale_or_mismatched_vault_state` (:323-373) | Stale-package attacks against the builder: spent vault -> `VaultSpent`; moved vout -> `VaultOutpointMismatch`; underfunded value (99,999) -> `VaultValueMismatch{100_000, 99_999}`; rewired script -> `VaultScriptMismatch`; immature CLTV -> `CltvNotMature`; storage-corrupted preimage (byte flip, struct-literal position bypassing `new`) -> `BadPreimage` | **Yes** -- each case is a concrete stale/rotated/spent-package attempt with an exact refusal variant asserted. |
| T6 | `finalize_and_audit_refuse_tampering` (:377-425) | Theft/tamper attacks: wrong holder secret -> `BadHolderKey`; descriptor/raw swap across fee rates -> `PositionMismatch` in finalize; finalize against a position naming a different payout address -> `PositionMismatch`; **validly signed exit to a foreign payout address refused by audit** | **Yes** -- foreign-destination signed exit is the canonical theft attempt; key substitution and byte substitution also attempted with exact variants. |

Coverage gaps (feed fixes F1/F3):

- **No signature-forgery attack test** -- and none can pass today, because
  audit does not verify signatures (C4). A signed exit with a corrupted
  DER signature (correct length, `SIGHASH_ALL` suffix, correct payments)
  is the missing canonical attack.
- **No network-mismatch test** -- payout/anchor `Address.network` values
  are never compared (B7), and no test attempts a mixed-network position.
- **No segwit-marker canonical test** -- the witness-free-with-marker form
  described at `exit_wallet.rs:401-406` is never constructed; T3's
  non-canonical case is rejected by the wire codec before the wallet's
  re-serialization check is reached (see B12).
- **Audit pins without an isolated attack:** wrong-nullifier OP_RETURN,
  wrong locktime, wrong witness script/preimage in an otherwise
  position-correct signed tx are never attempted; existing negative tests
  (T4 greedy, T6 foreign) fail earlier at floor/destination checks, so
  deleting the later pins (`exit_wallet.rs:498-503`, `:611-616`) would
  leave every test green (B12).

---

## 4. SECURITY-CHECKLIST results

Checklist: `SECURITY-CHECKLIST.md` (Muse Code jobs), sections A (attack
tests), B1-B12 (Omni pitfalls), C (no audit claims). Verdict per item with
reason; file:line evidence at the pinned head unless noted.

### A. Attack tests -- FAIL (strong partial coverage, one canonical attack missing)

Three of six tests are genuine attack tests (T4 fee-burn via serializer
bypass, T5 stale-vault/package corruption, T6 foreign-destination theft +
key/byte substitution), each asserting exact refusal variants -- well above
the usual happy-path-only bar. T3 is invalid-input robustness, correctly
*not* counted here. The FAIL is for the missing canonical attack on this
surface: a forged/corrupted signature in an otherwise holder-correct
signed exit is never attempted, and `audit_signed_exit` would accept it
(C4). A touches funds-adjacent signing code, so A requires that attack to
be attempted and refused (fix F1) before this counts as reviewed.

### B. Omni-pitfalls checklist

| Item | Verdict | Reason (evidence) |
|---|---|---|
| B1 Address balances, not coins (absolute CLTV, no CSV) | **PASS** | Exit lock is absolute-height CLTV only: `nLockTime = cltv_height` (`exit_wallet.rs:331`, from `force_exit.rs:616`), vault witness script uses `OP_CHECKLOCKTIMEVERIFY` `0xb1` (`force_exit.rs:412`), sequence is `EXIT_SEQUENCE` verbatim (`exit_wallet.rs:313`, `:441-443`), height-threshold gate at `:431-433`. No CSV/relative timelock anywhere in the new code (grep: only doc negations). |
| B2 Destination address types (Omni mainnet witness rule) | **N/A** | The checklist rule governs Omni *token* destinations. This wallet pays L1 BTC to the holder's own address; SegWit BTC destinations are legitimate here. Wallet-side gate present: both destinations must be standard spendable scripts (`exit_wallet.rs:222-227`, `exit_l1.rs:200-210`), parsed destinations re-checked (:445, :453). Exodus/lock-address exclusion is an Omni-token concern with no analogue for a holder-chosen BTC payout; destination pinning to the position (T6) is the theft control. |
| B3 Reorgs and rollbacks | **N/A** | Module is stateless pure functions: no journal, credit, anchor root, or nullifier registry is created or rolled back. Residual trust (caller-supplied `spent` observation) is documented at `exit_wallet.rs:160-162`; see section 6.4. Nothing persists, so nothing can fail to roll back. |
| B4 Replay and single use | **PASS** | Nullifier bound to the (note, vault) pair and re-derived on validate/build/audit (`exit_wallet.rs:219-221`; `force_exit.rs:591-593`); OP_RETURN nullifier pinned (:501-503); vault outpoint uniquely pinned (:238-240, :495-497) and spent observations refused (:235-237); Bitcoin UTXO single-spend applies downstream. Re-broadcast of the identical deterministic tx is idempotent, not a replay double-spend. |
| B5 Nullifiers and seeds bound to note | **PASS** | No seeds in scope. Nullifier binding: `derive_nullifier(note_commitment, vault_outpoint)` re-checked at `exit_wallet.rs:219-221`, builder re-verifies the pair (`force_exit.rs:591-593`), audit pins parsed nullifier + MCEX payload to the package (:501-503, :451-452). A fresh/wrong nullifier cannot spend the same note through this wallet. |
| B6 Anchors vs real tree/registry | **N/A** | No shielded Merkle anchor is read or accepted here. The only "anchor" is the 1,000-sat CPFP output, pinned exactly in value and holder destination on every path (`exit_wallet.rs:326-328`, `:453-455`, `:510-512`). |
| B7 Network binding | **FAIL** | `mastercoin-wire::Address` carries `network` (`address.rs:74-77`; Mainnet/Testnet/Regtest at `:9-13`), but `exit_wallet.rs` never reads it (zero `.network`/`Network` hits at head): `validate` checks only script bytes (:222-227), which are network-invariant, and `VaultUtxoState` has no network field at all (:164-169). A position with a Mainnet payout address and a Regtest anchor address validates and builds. Script bytes being identical across networks limits loss to chain confusion (funds still reach the same key hash), but the checklist requires the network to be bound and compared -- it is not compared anywhere. Fix F2. |
| B8 Untrusted counts capped before allocating | **PASS** | Parsers delegate to the wire codec, which caps total size (`tx.rs:91`, `:215-222`), caps CompactSizes (`tx.rs:144-149`), and refuses input/output/witness counts exceeding the remaining bytes *before* `Vec::with_capacity` (`tx.rs:252-255`, `:276-279`, witness stack guard in deserialize). Wallet's own allocation is fixed-size (`with_capacity(EXIT_MARKER.len()+32)`, `exit_wallet.rs:456`). No wallet code allocates from an untrusted count. Residual: shape checks (1-in/3-out) run after full deserialize, bounded by the 32 MB wire cap -- wasteful for giant inputs, not unbounded. |
| B9 Crash consistency | **N/A** | No reserve/record state, no broadcast, no persistence in this module; `finalize_exit`/`audit_signed_exit` are pure checks over caller-held bytes. There is no "release on error" path to get wrong. |
| B10 Bounds (no overflow/wrap; literal boundary tests) | **PASS** | Checked arithmetic throughout: `max_fee_sats` (:154-158), fee derivation `checked_sub` (:381-384), pinning `checked_add` (:516-518), delegated `180*rate` checked-mul + payout checked-sub (`force_exit.rs:600-606`). Zero fee rate refused (:285-287); zero fee refused downstream (:385-387, :519-521). Boundary tests use literals (5,460 / 93,540 / 3,540) at two denominations (T4). Minor weakness inside an overall PASS: absurd-rate (10,000) refusal asserts only `is_err`, not `FeeEatsPayoutFloor` vs `Overflow` variant. |
| B11 Exact script encodings | **PASS** | OP_RETURN is the canonical single direct push `0x6a 0x24 \|\| MCEX \|\| nullifier` (38 bytes), built at `exit_l1.rs:214-220` and required exactly by `parse_mcex_opreturn` (`exit_l1.rs:226-236`); witness selector must be the empty push (MINIMALIF) (`exit_l1.rs:493-495`); audit pins the full witness script bytes (`exit_wallet.rs:611-613`). No loose push encodings accepted. |
| B12 Mutation check | **FAIL** | Core pins are mutation-covered (deleting the floor check breaks T4; deleting vault value/outpoint/script checks breaks T5; deleting destination pinning breaks T6 foreign case; deleting stripped-bytes proof breaks the T6 swap case). But at least three guards can be deleted with all 6 tests still green: (1) the canonical re-serialization equality (`exit_wallet.rs:410-412`) -- T3's non-canonical/truncated/trailing cases are already rejected by the wire codec, no test asserts the `NonCanonicalSerialization` variant, and the segwit-marker witness-free form cited in the module docs is never constructed, so deleting the check changes no tested outcome (F3 must either find a distinguishing input or record its absence); (2) audit witness pins (`:611-616`) -- no test feeds a wrong-script/preimage signed tx that reaches them; (3) audit nullifier/locktime pins in isolation (`:498-503`) -- no test feeds those mutations with correct destinations. Deleting each guard must fail a test; today it does not. Fix F3. |
| C. No audit claims in PR description | **PASS** | PR body claims no audit/red-team result and no severity summary. It states which tests exist and, commendably, discloses they were not executed (C7). No overclaim found. |

Score: PASS 6 (B1, B4, B5, B8, B10, B11), FAIL 3 (A, B7, B12), N/A 4
(B2, B3, B6, B9), C PASS. The three FAILs map to fixes F1 (A, signature
forgery), F2 (B7), F3 (B12).

---

## 5. CI state for the pinned head

**Recorded plainly: CI state for `037e5fc83a` is UNVERIFIED in this pack.**
The sandbox cannot reach github.com, `gh` is not used, and local refs carry
no check-run data (no CI status objects are fetched with branch refs). What
can be established locally:

| Question | Local evidence | Status |
|---|---|---|
| Is the branch pushed at the pinned head? | `origin/muse/20261219-1532-306-exit-wallet-l1` resolves to `037e5fc83a7738c22590537698e2ba813c078842` in fetched refs | Confirmed pushed (ref exists); pushed-by/when not in refs |
| Which workflows *would* run on this PR? | `rust-crates.yml`: `pull_request` with paths `rust/**` -> `cargo test --manifest-path rust/Cargo.toml` on ubuntu/windows/macos + release build. This PR touches `rust/**`, so Rust Crates CI is the covering gate and includes `mastercoin-shielded/tests/exit_wallet.rs`. `shielded-ci.yml` runs on all PRs but tests only `contrib/mastercoin/poc-rs` + Python suites -- it does **not** compile or test this crate-only module, so a green Shielded CI proves nothing about PR #540. (`linux-ci.yml` C++ suite is likewise unaffected: no `src/` change.) | Workflows identified from local `.github/workflows/` |
| Did those checks run, and green/red/missing? | No check-run data in local refs; author commit states tests were NOT executed in the authoring sandbox and "the host build is the first execution" (C7). Whether any host/CI execution has happened since cannot be determined from refs (no artifacts, no later commits on the branch). | **Unverified -- treat as missing until observed** |
| Local corroboration run in this job | `python contrib/mastercoin/tools/check_shielded_mirror.py` -> `OK: 12 mirrored shielded modules in byte-for-byte parity` (exit 0). No cargo in sandbox (`Get-Command cargo` empty), so no Rust compile/test was possible here. | Mirror PASS observed; Rust execution not observed |
| Base freshness | Merge-base `53b1130583` is 2 commits behind `origin/main` tip `39a1c6d154` (PR #516 doc pack only; no overlapping files). | Rebase trivial; CI should run on the rebased head (F4) |

Merge-gate consequence: do not merge on this pack alone. The required
evidence is (a) a host/CI execution of the post-fix head showing the
`exit_wallet` tests actually passing (first guaranteed execution, per the
author's own note), and (b) a second independent QA verdict from a
different lineage per the two-verdict rule for cryptographic/signing
changes (`CONTRIBUTING.md`; this pack is one lineage). Either the host
runner's build or Rust Crates CI on the PR head satisfies (a) if its
output is recorded on the PR.

---

## 6. Additional findings (beyond checklist FAILs)

### 6.1 Signature-blind audit (main finding; fix F1)

Evidence chain: `audit_signed_exit` (`exit_wallet.rs:591-618`) pins fields,
descriptor accounting, witness script, and preimage -- but the witness
signature item (`ParsedExit.signature`, `exit_l1.rs:438`) is never read by
the wallet (zero `signature` hits in `exit_wallet.rs` at head), and the
underlying signed parser verifies only signature *shape*
(`exit_l1.rs:502-504`: at least 9 bytes, trailing `SIGHASH_ALL` byte).
Contrast the signing path, which does this correctly: `serialize_exit_tx`
self-verifies with `verify_ecdsa_der` before returning
(`exit_l1.rs:371-376`). So wallet-*built* exits are sound; wallet-*audited*
foreign exits (cold-signer return blob, another implementation's output,
a stored signed tx re-checked before broadcast) are not proven executable.
Failure mode: holder broadcasts an unrelayable exit from cold storage,
loses CLTV window time, must re-sign -- availability/UX harm, not theft
(the vault script itself still enforces a valid holder signature on-chain).
Severity is nevertheless blocking for a module whose stated job includes
"pre-broadcast audit" (`exit_wallet.rs:586-590`): after F1, that phrase
will be fully true.

### 6.2 Network never compared (fix F2)

Covered as B7 FAIL. Additional precision: because `Address::script_pubkey()`
is network-invariant (`address.rs:412+`), the built transaction bytes are
identical for a mainnet-labelled and a regtest-labelled address with the
same key hash. The defect is therefore consistency/UX (mixed-network
position accepted silently; testnet payout silently usable for a mainnet
vault observation), not byte corruption. F2 binds payout == anchor ==
observed-vault network; absolute chain selection remains the caller's
configured network, which the wallet cannot know -- that residual is
stated in F2 so the fix job does not overclaim.

### 6.3 Mutation gaps in canonical + audit pins (fix F3)

Covered as B12 FAIL. Two precision notes for the fix job: (a) T3's
`fd 01 00` CompactSize case is rejected inside `read_compact_size`
(`tx.rs:113-116`) before `deserialize_canonical`'s equality check, so it
cannot mutation-cover that check. The candidate distinguishing input is
the segwit-marker witness-free serialization (version + `00 01` + legacy
body, cited at `exit_wallet.rs:405-406`), but the wire codec may refuse it
first (BIP141 all-empty-witness guard; locktime bytes misread as a witness
stack length) -- the fix job must construct it, observe which layer and
which error variant refuse it, and assert that specific variant; if the
wire layer always wins, record that finding, keep the equality check as
documented defense-in-depth, and close B12(1) as redundant-but-harmless
rather than claiming mutation coverage that does not exist; (b) witness/nullifier/locktime audit mutations must be built as
*validly re-serialized signed transactions* (e.g. by editing a
`Transaction` witness/output and serializing) so they reach the audit pins
instead of failing shape parsing first.

### 6.4 Residual trust assumptions (documented, non-blocking)

- `VaultUtxoState` is a caller-supplied observation (`spent: bool`, value,
  script; `exit_wallet.rs:160-169`). The wallet verifies internal
  consistency with the position but cannot verify the observation itself
  (no chain view, no confirmation-depth input). A lying/stale oracle that
  claims `spent=false` for a spent vault yields an unsigned build that
  simply will not relay -- fail-safe direction, correctly documented as
  "node / indexer view". Callers must supply a confirmed, reorg-aware view.
- `finalize_exit` signs from the re-parsed `raw` bytes and ignores the
  presented `UnsignedExit.tx` / `.sighash` fields except for the descriptor
  equality check (`exit_wallet.rs:547-552`, `:565-569`). This is safe --
  tampered display fields cannot alter the signed bytes -- but a UI that
  displays `unsigned.sighash` without recomputing could mislead an
  air-gapped review. Non-blocking note: document `sighash` as derived
  display data, or have finalize recompute and compare it. Folded into F1
  as an optional one-line hardening, not a standalone gate.
- Fee uses the fixed 180 vB estimate inherited from `force_exit`
  (`force_exit.rs:599-600`) regardless of payout script type (P2WPKH 22-byte
  vs P2WSH/P2TR 34-byte scripts differ by ~12 bytes). True signed vsize is
  reported by the serializer (`SerializedExit.vsize`) and the CPFP anchor
  is the documented remedy (`exit_wallet.rs:47-49`). Inherited, documented,
  non-blocking.

### 6.5 Non-findings (checked, no defect)

- No consensus/activation change (C1); `FORCE_EXIT_ACTIVATION_BLOCK` stays
  `i32::MAX` (`force_exit.rs:91`).
- Struct-literal `ExitPosition` construction bypassing `ExitPosition::new`
  is harmless: every public entry point re-calls `validate()`
  (`exit_wallet.rs:283`, `:535`, `:595`), and T5 proves the bypass case.
- `PegTooSmallForFloor` unreachable for valid denominations (C5) -- dead
  defensiveness, not a bug.
- Signed-parser floor asymmetry (dust in `exit_l1`, wallet floor in audit)
  is layered deliberately and documented (C3); wallet-built path enforces
  the floor before signing.

---

## 7. Verdict and required follow-up fixes

**Recommended verdict: NEEDS-WORK.** Merge after F1-F4 land on a rebased
head with the host/CI execution recorded and a second-lineage verdict
obtained. Each fix below is a self-contained job: it names the exact files,
the code change, the new/changed tests, and the acceptance evidence, so a
fresh seat can execute it without this pack's context.

### F1 (blocking). Make `audit_signed_exit` verify the witness signature

- **Files:** `rust/crates/mastercoin-shielded/src/exit_wallet.rs`,
  `rust/crates/mastercoin-shielded/tests/exit_wallet.rs`.
- **Change:** in `audit_signed_exit` (currently `exit_wallet.rs:591-618`),
  after the existing pins, recompute the BIP143 sighash for the parsed
  signed transaction (deserialize `raw` once -- `parse_signed_exit_raw`
  already has it; simplest correct route: `Transaction::deserialize(raw)`,
  then `bip143_p2wsh_sighash(&tx, 0, &parsed.witness_script,
  pegged_amount)` with the position peg) and verify
  `parsed.signature` (strip the trailing `SIGHASH_ALL` byte before
  `verify_ecdsa_der`, mirroring `exit_l1.rs:370-376` which verifies before
  appending the suffix) against `package.vault.holder_pubkey()`. Any
  non-true result refuses the audit (new or reused
  `PositionMismatch("witness signature")` / `L1(SignatureInvalid)` --
  pick one, document it). Optional same-job hardening: in `finalize_exit`,
  recompute the sighash from `unsigned.raw` and compare to
  `unsigned.sighash` (section 6.4).
- **Tests:** add forgery attacks to `tests/exit_wallet.rs`: (a) valid
  signed exit with one DER signature byte flipped (length and suffix
  preserved) -> audit refuses; (b) signed exit produced with a different
  holder secret is already refused at build -- instead simulate a foreign
  signer by building with the correct secret then swapping the witness
  signature from a different peg/destination tx -> audit refuses. Prove
  (a) fails on unpatched code (accepts) and passes after the fix.
- **Acceptance:** new forgery test(s) red-before/green-after; all 6
  existing tests still green; `cargo test --release --manifest-path
  rust/Cargo.toml mastercoin-shielded` (or crate-scoped equivalent)
  recorded on the PR.

### F2 (blocking). Bind Address/Vault network values and compare them

- **Files:** `rust/crates/mastercoin-shielded/src/exit_wallet.rs`,
  `rust/crates/mastercoin-shielded/tests/exit_wallet.rs`
  (dependency `mastercoin-wire` unchanged: `Address.network` already exists).
- **Change:** add a `network: Network` field to `VaultUtxoState`
  (`exit_wallet.rs:164-169`); in `ExitPosition::validate` require
  `payout_address.network == anchor_address.network` (new typed error
  variant, e.g. `NetworkMismatch`, rather than reusing a script error);
  in `verify_vault_state` require `state.network` equals that common
  network. Update the `live_state` test helper and any constructors.
  Module docs must state the residual honestly: script bytes are
  network-invariant, so this binds internal consistency; choosing the
  wallet's actual chain network remains caller configuration.
- **Tests:** mixed-network position (Mainnet payout + Regtest anchor)
  refused at `new`/`validate`; vault state on a different network than
  both addresses refused at build; matched-network happy path unchanged.
- **Acceptance:** new tests red-before/green-after; existing 6 green;
  mirror check still passes (crate-only change).

### F3 (blocking). Mutation-cover the canonical gate and the isolated audit pins

- **Files:** `rust/crates/mastercoin-shielded/tests/exit_wallet.rs` only
  (no production change expected; if a new test exposes a production bug,
  fix it in `exit_wallet.rs` within the same job and say so).
- **Add tests:** (a) segwit-marker witness-free form of a valid unsigned
  exit (insert `00 01` after the 4-byte version) -> `parse_unsigned_exit_raw`
  refuses; assert the specific variant of whichever layer refuses
  (wallet `NonCanonicalSerialization` / `NotAnExitTx` or wire-mapped
  `MalformedSerialization`), not bare `is_err`; tighten T3's
  non-canonical and flipped-byte asserts the same way. (b) Signed tx with
  wrong witness preimage (valid serialization, correct destinations) ->
  audit refuses `PositionMismatch("witness preimage")`. (c) Signed tx
  with wrong witness script -> refuses at the witness-script pin. (d)
  Signed tx with substituted OP_RETURN nullifier -> refuses at the
  nullifier pin. (e) Signed tx with wrong locktime -> refuses at the
  locktime pin. Build (b)-(e) by editing a decoded `Transaction` and
  re-serializing so each mutation reaches its pin in isolation.
- **Acceptance:** for each new test, deleting its target guard
  (`exit_wallet.rs:498-503`, `:611-616`) makes exactly that test fail --
  demonstrate by mutation run or by explicit reasoning recorded in the PR;
  full suite green with guards restored. For (a): either a test that
  fails when the equality check (`exit_wallet.rs:410-412`) is deleted, or
  a recorded demonstration that the wire codec refuses the marker form
  regardless (then keep the check, note the redundancy in a comment, and
  do not claim mutation coverage for it).

### F4 (merge gate, no code). Rebase, first execution, second verdict

- **Job:** on the fix head (F1-F3 applied, rebased onto current `main`):
  run `cargo test --release --manifest-path rust/Cargo.toml` scoped at
  minimum to `mastercoin-shielded` (the `exit_wallet` suite included),
  plus `python3 contrib/mastercoin/tools/check_shielded_mirror.py`;
  post the commands and counts on PR #540. Confirm Rust Crates CI green on
  all three OS jobs for the exact head SHA (Shielded CI alone does not
  cover this crate -- section 5). Obtain the second independent QA verdict
  from a lineage different from the author and from this pack before merge.
- **Acceptance:** head SHA + test counts + CI run identifiers recorded on
  the PR; second verdict posted. Until then the PR blocker on its face is:
  "NEEDS-WORK per 540-QA-PACK (F1-F4); blocked on fix job + host/CI
  execution + second verdict" -- satisfying the repo rule that an open PR
  carries its blocker on its face.

Non-blocking notes for the fix author (do not gate merge): tighten the
absurd-rate assert in T4 to its specific variant when next touching that
test (B10 minor); document `UnsignedExit.sighash` as display-derived data
(section 6.4) if F1's optional hardening is declined.
