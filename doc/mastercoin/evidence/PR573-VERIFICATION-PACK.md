# PR #573 verification pack — inherited-code audit 3: activations and consensus parameters

- **Report verified:** `doc/mastercoin/rereview/INHERITED-ACTIVATIONS-AUDIT-20261219.md`
- **PR branch / pinned head:** `deepseek/20261219-1728-inherited-activations` @
  `73b8e42dd7848d311415db7b14f4b78ffa0f2e34` (this pack is stacked on that exact head;
  HEAD was verified with `git rev-parse HEAD` before any reading)
- **Code checked against:** `origin/main` @ `4eb25ceb36cfa81f9d6d4153c16f924d63aebf8c`
- **Verifier:** Muse (independent of the DeepSeek report author)
- **Date:** 2026-12-19
- **Work class:** analysis only. No `src/` changes, no fix, PR #573's branch untouched.

## Plain verdict for the maintainer

**One confirmed consensus-divergence defect (Finding 1).** A shallow reorg that orphans an
activation or deactivation transaction, contains no freeze transaction, and has a persisted
state watermark at or below the common ancestor, takes the incremental rollback path in
`RewindDBsState` and never resets the in-memory consensus parameters that the orphaned
transaction mutated. The node then judges later blocks by a feature schedule the surviving
chain never adopted (or no longer has), until it is restarted with a full reparse/wipe. Real
severity: **consensus divergence, live today in regtest activation harnesses** (which run
with `-omniactivationallowsender=any`); narrower on testnet/signet (only the
`NEVER_ACTIVATED_BLOCK`-default features can still be activated, and only nodes run with a
custom activation-sender override accept activations there at all — see Finding 4);
**latent on mainnet** until the next near-tip activation/deactivation, because all historical
activation heights are also hard-coded in `CMainConsensusParams`. It is not remotely
triggerable without an authorized activation/deactivation near the tip plus a reorg that
orphans it, so it is not an emergency patch — but it should be fixed before the authority
mechanism is used again on any network, and any fix must also handle Observation O1 below
or it will be incomplete.

Everything else in the report is hardening, cosmetic, or by-design. One headline is wrong
(Finding 4's "live placeholder keys" on test/signet/regtest), and one negative claim is
wrong in part (Finding 7's "parse functions do not consult feature gates"). Details,
with file:line evidence on current `main`, follow.

## How this was verified (and the main-vs-PR-base question)

The PR adds exactly one file (`git diff --stat HEAD~1 HEAD`: the audit report, 394 lines).
Its base is `704abf771a`; `origin/main` has since advanced to `4eb25ceb36`. I checked
`git diff 704abf771a origin/main -- src/omnicore/`: the only changes are two test files
(`overflow_guards_tests.cpp`, `parsing_c_tests.cpp`). **No cited non-test source file
differs between the PR base and current `main`**, so every line citation below was read in
the working tree and holds for both. Marks are from reading the cited code in context plus
two scripted enumerations (the `logicMath_*` gate sweep for Finding 7 and a repo-wide
search for the steward address strings for Finding 4). **No build, unit suite, or regtest
run was performed** — this sandbox is Windows with no WSL and no built `omnicored`, and
the job is report-only. Where a claim needs execution to settle, it is marked
UNVERIFIABLE below with the exact missing evidence.

## Finding-by-finding table

| # | Mark | Real severity | One-line basis (full evidence below) |
|---|------|---------------|--------------------------------------|
| 1 | **CONFIRMED** | Consensus divergence; regtest-live, mainnet-latent | Else branch of `RewindDBsState` never calls `ResetConsensusParams()`; freeze-only predicate misses activation/deactivation txs |
| 2 | CONFIRMED as duplicated literal; hazard **overstated**, one sub-claim WRONG | Cosmetic/perf hardening, not consensus | `395000` literal exists, but the second loop re-gates via `IsAllowedOutputType`; deactivation of Class C is *not* "guarded" beyond authorization |
| 3 | **CONFIRMED** boundary; one sub-claim WRONG | Low (duplicate alert display) | Block `waterline+1` is processed by both `SyncToTip` and `ProcessActivations`; `AddAlert` has no dedup. "Self-heals only if expired" is wrong |
| 4 | Headline **WRONG** for test/signet/regtest; conditional mainnet hazard CONFIRMED; key-holder UNVERIFIABLE | Rollout/process hardening only | Steward strings are mainnet-base58; on other networks `EncodeDestination` can never produce them, so they are unreachable there. Mainnet rotation is `NEVER_ACTIVATED_BLOCK` today |
| 5 | **CONFIRMED**, by-design | Observation | Unknown feature IDs return `true` and pend; shutdown is conditional on `minClientVersion` (and `-overrideforcedshutdown`) |
| 6 | Conclusion CONFIRMED; reasoning partly WRONG | No live defect | Repeated `CheckLiveActivations` cannot duplicate because completion *removes* the pending entry — not because `AddPendingActivation` dedups |
| 7 | **WRONG in part** | No missing execution gate found; parse-time gates do exist | All 35 `logicMath_*` carry `IsTransactionTypeAllowed`, but `interpret_CreatePropertyManaged` and freeze/unfreeze parsing *do* consult feature heights |
| Params section | CONFIRMED with a miscount | n/a | 19 settable params, not 18 (18 inherited + `PEGGED_FEATURE_BLOCK`) |
| Authority section | CONFIRMED with one omission | n/a | Class C sender is first-vin *except* the single-QSB-input rule |

## Finding 1 — CONFIRMED

Evidence chain, all on current `main`:

1. `ActivateFeature`/`DeactivateFeature` mutate only the in-memory singleton:
   activation switch `src/omnicore/rules.cpp:657-718`, deactivation switch
   `src/omnicore/rules.cpp:752-813` (19 params each, see params miscount below).
2. The only non-test caller of `ResetConsensusParams()` (`src/omnicore/rules.cpp:509-515`)
   is `clear_all_state()` at `src/omnicore/omnicore.cpp:1408` (verified by searching all
   call sites under `src/omnicore`).
3. `RewindDBsState` (`src/omnicore/validationinterface.cpp:159-212`) wipes only when
   `reorgContainsFreeze || LoadMostRelevantInMemoryState() < 0 || best_state_block >
   nHeight` (:169-174). The `else` branch (:175-200) deletes DB records and calls
   `SyncToTip(best_state_block)` (:211) with no parameter reset.
4. `CheckForFreezeTxs` (`src/omnicore/dbtxlist.cpp:479-491`) matches only the four freeze
   types (:485-486) — not `OMNICORE_MESSAGE_TYPE_ACTIVATION` (65534) or
   `OMNICORE_MESSAGE_TYPE_DEACTIVATION` (65533) (`src/omnicore/omnicore.h:94-96`).
5. `BlockDisconnected` (`src/omnicore/validationinterface.cpp:530-586`) records
   `txsToDelete` and uncaches coins; it does not touch consensus params, pending
   activations, or alerts.
6. Consensus params are not persisted: `PersistInMemoryState`
   (`src/omnicore/persistence.cpp:628-645`) writes balances/offers/accepts/globals/
   crowdsales/mdexorders/pegstate only; globals are just `exodus_prev`/SPIDs
   (`src/omnicore/persistence.cpp:351-367`). State persists every 100 blocks
   (10000 in IBD) (`src/omnicore/persistence.cpp:616-623`,
   `src/omnicore/omnicore.h:28-30`), so the report's "watermark at or below the common
   ancestor" precondition is the common case for a shallow reorg, not an edge case.
7. `IsFeatureActivated` reads the mutated singleton (`src/omnicore/rules.cpp:857-925`),
   so the stale height governs every later judgement, including
   `GetRestrictions()`-based `IsTransactionTypeAllowed` (`src/omnicore/rules.cpp:36-96`).

Two refinements to the report's severity story. First, the report's symmetric
"orphaned deactivation stays disabled" case holds when the original activation is
hard-coded or pre-watermark; if the activating tx is itself after the watermark and
survives the reorg, `SyncToTip` re-runs it and the stale `NEVER_ACTIVATED_BLOCK` is
overwritten. Second, "live on testnet" needs the Finding 4 caveat: on testnet/signet/
regtest no hard-coded sender string can ever match an `EncodeDestination` sender, so
activations there are only accepted by nodes running `-omniactivationallowsender`
(exactly how `test/functional/omni_deactivation.py:14` runs). That is precisely the
regtest-harness configuration, so "live on regtest harnesses" is the accurate claim.

The report's suggested fix direction (treat activation/deactivation like freeze in the
predicate, or reset + replay like `ProcessActivations`) is sound in outline, but note
Observation O1: `ProcessActivations` as written cannot replay deactivations, so reusing
it unchanged would fix only the activation half. No fix is applied here (report-only job).

## Finding 2 — CONFIRMED literal; hazard overstated; "deactivation is guarded" WRONG

- The literal is real: `src/omnicore/omnicore.cpp:745` (`if (nBlock < 395000)`), and
  mainnet `NULLDATA_BLOCK = 395000` is `src/omnicore/rules.cpp:248`. Replacing it with
  `ConsensusParams().NULLDATA_BLOCK` is a fine tidy-up.
- But no reachable mis-classification follows today. The second loop re-gates every
  output with `IsAllowedOutputType(outType, nBlock)` (`src/omnicore/omnicore.cpp:773-775`),
  and `NULL_DATA` requires `params.NULLDATA_BLOCK <= nBlock`
  (`src/omnicore/rules.cpp:594-596`). If Class C were deactivated, the fast search would
  merely set `examineClosely` wastefully; `hasOpReturn` would still stay false. The
  report's "or vice-versa" direction (missing real Class C txs) is unreachable on
  mainnet because any future re-activation height is necessarily greater than the
  current tip, which is greater than 395000 — and re-activation while live is refused
  (`src/omnicore/rules.cpp:649-652`). Non-mainnet bypass at
  `src/omnicore/omnicore.cpp:760-762` is as the report says.
- The report's parenthetical "(Class C is already live at 395000, so re-activation is
  refused and deactivation is guarded)" is WRONG about deactivation:
  `logicMath_Deactivation` (`src/omnicore/tx.cpp:3524-3564`) + `DeactivateFeature`
  (`src/omnicore/rules.cpp:742-822`) happily deactivate `FEATURE_CLASS_C` for an
  authorized sender whenever it is live (:754). That is authorization-guarded, not
  prevented. The conclusion (latent) still stands, for the re-gating reason above.

Real severity: cosmetic/perf hardening. The verifier would not block a release on it
and would not describe it as a latent *consensus* hazard without the re-gating caveat.

## Finding 3 — CONFIRMED boundary; "self-heals only if expired" WRONG

Startup order confirms the double-process: `omniValidationInterface->Init(tip,
nWaterlineBlock)` at `src/omnicore/omnicore.cpp:1668` calls `SyncToTip(loadedBlock)`,
which starts at `loadedBlock + 1` (`src/omnicore/validationinterface.cpp:221`); then
`nWaterlineBlock += 1` (:1674) feeds `LoadValidTxs(nWaterlineBlock, …)` (:1686-1692),
whose filter is `key.block > blockHeight → skip`, i.e. it *includes* `waterline+1`
(`src/omnicore/dbtxlist.cpp:472`), and `ProcessActivations` (`src/omnicore/omnicore.cpp:1431-1503`)
replays them. `AddPendingActivation` dedups by feature ID
(`src/omnicore/activation.cpp:88-101`); `AddAlert` just `push_back`s
(`src/omnicore/notifications.cpp:58-74`, push at :72), and consumers read the vector via
`GetOmniCoreAlerts()` (e.g. `src/omnicore/rpc.cpp:2907`), so an alert in block
`waterline+1` is displayed twice after that restart. Two corrections: (a) alerts are
in-memory only (`currentOmniAlerts`, `src/omnicore/notifications.cpp:21`), rebuilt each
start — the duplicate recurs only while that block is exactly `waterline+1` and disappears
at the first restart whose persisted watermark has passed it, expired or not; the report's
"self-heals … only if the alert expired" is wrong. (b) The report did not assess the
freeze types in the same replay set; I checked one: a second `logicMath_EnableFreezing`
is rejected "already enabled" (`src/omnicore/tx.cpp:3103-3106`), which is benign logging,
but the other three freeze types' idempotence under this double-replay is **UNVERIFIABLE**
from my reading alone (missing evidence: a warm-restart regtest run with each freeze type
in block `waterline+1`). Severity low/cosmetic is otherwise right.

## Finding 4 — headline WRONG on test/signet/regtest; conditional mainnet hazard CONFIRMED

What is true: the three steward strings are non-empty placeholders
(`src/omnicore/activation.cpp:30-35`); `IsAuthorityRotated` is
`blockHeight >= AUTHORITY_ROTATION_BLOCK` (:45-48, duplicated inline at
`src/omnicore/notifications.cpp:92`); rotation is `0` on test/signet/regtest
(`src/omnicore/rules.cpp:342,397,453`) and `NEVER_ACTIVATED_BLOCK` (`INT_MAX`,
`src/omnicore/rules.h:15`) on mainnet (`src/omnicore/rules.cpp:285`); post-rotation the
stewards are the sole hard-coded entries (`src/omnicore/activation.cpp:200-205,260-266`;
alerts `src/omnicore/notifications.cpp:92-97`).

Why "live placeholder authority" is wrong off-mainnet: the sender compared against those
strings is `EncodeDestination(source)` (`src/omnicore/omnicore.cpp:914,982`), which encodes
with the *active chain's* base58 prefixes (`src/key_io.cpp:350-353` → `DestinationEncoder(Params())`).
Mainnet uses pubkey/script prefixes 0/5 (`src/chainparams.cpp:133-134`); testnet, signet and
regtest use 111/196 (`src/chainparams.cpp:242-243,372-373,476-477`). The steward (and legacy)
strings are mainnet `1…`/`3…` encodings, so `whitelisted.count(sender)` can never match on
those networks — for *any* key holder. The unit tests pass because they call
`CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, …)` with the literal string
(`src/omnicore/test/activation_tests.cpp:66-67`), bypassing sender encoding entirely; they
do not prove the live-chain path. The comments at `src/omnicore/activation.cpp:207-208` and
`src/omnicore/rules.cpp:340-342` already concede tests use `-omniactivationallowsender`.

The conditional mainnet hazard does hold: *if* a future release sets a mainnet rotation
height while those strings remain placeholders, mainnet encoding matches and they become the
sole authorized senders (`src/omnicore/activation.cpp:200-205`). Whether anyone holds the
corresponding private keys/redeem scripts is **UNVERIFIABLE** — a repo-wide search finds the
three address strings only as the constants at `src/omnicore/activation.cpp:31-35`; no key
material or provenance is in the tree. Missing evidence: who generated the placeholders and
whether spend capability exists. Real severity today: release-process guardrail, not a live
defect on any network under default flags. (Fail-closed empty placeholders would indeed be
safer, as the report suggests; not applied here.)

## Finding 5 — CONFIRMED, by-design (with the unstated conditions made explicit)

`ActivateFeature` sets `supported = (OMNICORE_VERSION >= minClientVersion)`
(`src/omnicore/rules.cpp:656`), unknown IDs fall to `default: supported = false` (:715-717),
then `AddPendingActivation` (:721) and `return true` (:731) regardless; unknown IDs also pass
the earlier checks because `IsFeatureActivated` returns false by default (:920-921) and
`IsFeatureRetired` is false (:622-625). So `logicMath_Activation` returns 0/valid
(`src/omnicore/tx.cpp:3567-3599`). At the activation block, `CheckLiveActivations` shuts down
**only if** `OMNICORE_VERSION < minClientVersion` (`src/omnicore/activation.cpp:114-119`), and
`MayAbortNode` is itself suppressible with `-overrideforcedshutdown`
(`src/omnicore/utilsbitcoin.cpp:56-63`). The report's summary-table shorthand "schedule a
client shutdown" overstates the unconditional case: an unknown feature with
`minClientVersion <= OMNICORE_VERSION` completes silently with no param set. Body text is
accurate. Asymmetry the report omits: unknown *deactivation* is rejected
(`default: return false`, `src/omnicore/rules.cpp:810-811`). Severity "observation/by-design"
is correct; this is inherited forward-compatibility behaviour.

## Finding 6 — conclusion CONFIRMED; dedup reasoning WRONG; Qt note now traced

PR #513 provenance checks out (`d444d879d9`, files `rpc.cpp` + `activation_tests.cpp`), as does
the RPC code (`SyncWithValidationInterfaceQueue()` :2977, `CheckLiveActivations(GetHeight())`
:2980, comment :2970-2976 in `src/omnicore/rpc.cpp`) and the regression test
(`src/omnicore/test/activation_tests.cpp:146-186`, incl. size-stays-1 at :178-181). The
conclusion — repeated `CheckLiveActivations` cannot duplicate a completed entry — is right,
but the cited mechanism is not: it holds because `PendingActivationCompleted` *removes* the
entry from pending (`src/omnicore/activation.cpp:76-81` → `DeletePendingActivation` :60-69)
while iterating a copy (:108), so a later call never sees it. `AddPendingActivation`'s
delete-prior behaviour (:90) guards pending, not completed; completed entries are never
deduped (see the comment at :57-59). The residual Qt note, which the report flagged but
admitted not tracing, is confirmed: `src/qt/overviewpage.cpp:662,670` reads
`GetPendingActivations()`/`GetCompletedActivations()` with no queue sync (and no `cs_tally`),
so the GUI can show the pre-sync view transiently. Cosmetic, as the report says. No live
sibling of #431 found by this verifier either — with the scope caveat under "Unverified".

## Finding 7 — WRONG in part: execution gates all present, parse-time gates exist

My scripted sweep of `src/omnicore/tx.cpp` found **35** `logicMath_*` definitions (1625–4080,
including the six pegged at 3648–4080), and every one contains an `IsTransactionTypeAllowed`
gate, matching the report's gate line list (1627…3604 + 3652…4084). So the bottom line — no
transaction type lacks its execution gate — is CONFIRMED. The supporting claims need correction:

- "Every `logicMath_*` *begins with*" the gate is inaccurate: several check `pindex`/ecosystem
  first (e.g. `logicMath_CreatePropertyVariable` gate at `src/omnicore/tx.cpp:2516`), and the
  pegged functions check `IsFeatureActivated(FEATURE_PEGGED)` one line *before* the type gate
  (:3651-3652 etc.). Ordering nit, no behavioural consequence found.
- "Parse functions … do not consult `IsFeatureActivated` or `IsTransactionTypeAllowed`" is
  WRONG. `interpret_CreatePropertyManaged` consults `IsFeatureActivated(FEATURE_PEGGED, block)`
  at parse time (`src/omnicore/tx.cpp:792`) to decide whether trailing peg bytes are parsed or
  ignored (§comment :788-791) — a genuine parse-time feature gate, with the execution check at
  `src/omnicore/tx.cpp:2691-2695` redundant given the same `block`. `interpret_FreezeTokens`/
  `interpret_UnfreezeTokens` consult `ConsensusParams().WITNESS_V0_BLOCK`/`WITNESS_V1_BLOCK`
  at parse time (:1152,1163,1169 and :1219,1230,1236). Neither creates a harmful split — both
  are re-checked downstream (`IsAllowedOutputType`, logicMath gates) — but "no parse-time gate
  exists" cannot be signed as written.
- Version `0xFFFF` for alert/activation/deactivation is confirmed (`src/omnicore/rules.cpp:41-43`,
  `src/omnicore/createpayload.cpp:821-859`), and the pegged double-gate is as described.

Accuracy grade: the safety-relevant half (no missing execution gate) holds; the descriptive
half (parse is gate-free) does not.

## Consensus-parameters and authority sections — CONFIRMED with corrections

- **Miscount:** the switches set **19** params (18 inherited + NEW `PEGGED_FEATURE_BLOCK`,
  `src/omnicore/rules.cpp:712-714`); the report says "(18)" while listing 19. Same for
  deactivation (:807-809).
- The "cannot set" inventory is correct for everything listed (script-type gates, notice/wait
  constants, other restriction heights, `AUTHORITY_ROTATION_BLOCK` — none appear in either
  switch). `GENESIS_BLOCK`/`LAST_EXODUS_BLOCK`/exodus economics are likewise unsettable but
  went unmentioned.
- Retired features: `IsFeatureRetired` is exactly BETTING+FEES (`src/omnicore/rules.cpp:622-625`),
  enforced mainnet-only (:636-639). Signet, like test/regtest, also retains them — the report
  names only test/regtest.
- Silent mainnet fallback is real (`src/omnicore/rules.cpp:482-483`) but unreachable via the
  normal path, since `ConsensusParams()`/`MutableConsensusParams()` feed it
  `Params().NetworkIDString()` (:491,501), one of main/test/signet/regtest; only direct
  string callers (tests, e.g. `src/omnicore/test/params_tests.cpp:26-39`) can hit it.
  Per-network defaults span `src/omnicore/rules.cpp:231-454` as stated. Checked en passant:
  signet's constructor omits an explicit `PEGGED_FEATURE_BLOCK` assignment, but the member is
  default-initialized to `INT_MAX` (`src/omnicore/rules.h:194-196`), so it stays inert — no defect.
- Authority multisigs: activation 4-of-5 + 3-of-3 (`src/omnicore/activation.cpp:169-199`),
  deactivation 3-of-5 (:246-260), alert set = four individuals + the deactivation multisig
  (`src/omnicore/notifications.cpp:99-105`), forced-upgrade requires
  `GetClientExpiryShutdownSender(block)` on mainnet (`src/omnicore/tx.cpp:3625-3633` — note the
  `|| isNonMainNet()` and `OMNICORE_VERSION < alert_expiry` conditions) — all CONFIRMED.
  One omission: the Class C sender is first-vin *except* the single-QSB-input Config A rule
  (`src/omnicore/omnicore.cpp:936-961`); irrelevant to P2SH whitelist matching but part of the
  current sender rule.

## Observations the audit missed (separate from the marks above)

These surfaced during verification reading. They are verifier observations, not DeepSeek
findings, and none was live-run here; O1 in particular should get its own issue/repro before
any fix to Finding 1 is designed.

- **O1 — Deactivations are never replayed on a warm startup (potentially consensus, code-evidence strong).**
  The warm-start replay set omits `OMNICORE_MESSAGE_TYPE_DEACTIVATION`
  (`src/omnicore/omnicore.cpp:1686-1692`), and `ProcessActivations` has branches only for alert,
  activation and freeze types (:1456-1485). Since params are not persisted and `SyncToTip` only
  rescans `waterline+1…tip`, a deactivation confirmed at or below the watermark is silently
  undone by a warm restart: params come back as hard-coded/activation-replay values. Cold
  reparse is unaffected. `test/functional/omni_deactivation.py` never restarts the node, so
  nothing covers this. This also means the report's Finding 1 fix sketch ("reuse
  `ProcessActivations`") is insufficient as written.
- **O2 — Warm startup rescans forward *before* replaying pre-watermark activations (narrow).**
  `Init`/`SyncToTip` runs at `src/omnicore/omnicore.cpp:1668`, `ProcessActivations` only at
  :1698, and only `CheckLiveActivations(waterline+1)` (:1492). Blocks in `waterline+1…tip` are
  therefore judged with default params w.r.t. any pre-watermark activation. On mainnet the
  hard-coded heights mask this for historical activations; the window bites only when an
  activation's live height and a dependent tx both land in the <100-block stretch since the
  last persisted state — but that is exactly the future-activation scenario the mechanism
  exists for. Needs a regtest restart probe to size.
- **O3 — Finding 1's stale state is wider than params.** The same `else` branch leaves orphaned
  pending/completed activations and alerts in memory: `ClearActivations()`/`ClearAlerts()` are
  called only from `clear_all_state()` (`src/omnicore/omnicore.cpp:1409-1410`; sole non-test
  call sites). An orphaned unknown-feature activation can therefore still trip the
  `CheckLiveActivations` shutdown, and an orphaned deactivation's synthetic alert
  (`src/omnicore/rules.cpp:817-819`) persists, even if params alone were reset.

## What remains unverified

1. **No execution of any kind:** no build, `test_omnicore`, functional suite, or regtest reorg/
   restart reproduction was run in this environment (Windows sandbox, no WSL, tree never
   configured). Findings 1 and 3 and Observations O1–O3 are code-proof verdicts; a verdict-ready
   *fix* should be accompanied by (a) a regtest test that activates a feature, orphans it with a
   1–2 block reorg/`invalidateblock`, and asserts `IsFeatureActivated` via a dependent tx's
   validity, and (b) a warm-restart deactivation test for O1.
2. **Placeholder key provenance** (Finding 4): no evidence in-tree about who, if anyone, can
   spend from the steward placeholder addresses.
3. **Freeze-type double-replay idempotence** beyond `EnableFreezing` (Finding 3 footnote).
4. **Qt/other non-RPC readers** of activation state beyond the one call site traced in Finding 6,
   and thread-safety of the unlocked vector copies — noted, not audited.
5. The report's own "not reached" list (OmniJ, `omnicore-rpctest`, `rust/`/`contrib/` feature-flag
   inventory) remains unreached by this verifier as well; nothing here should be read as covering it.

## Verdict line

Sign-able as: **Finding 1 CONFIRMED (consensus divergence; regtest-live, mainnet-latent — fix
before next authority use, and fix O1 with it). Findings 3 and 5 CONFIRMED at low/observation
severity. Finding 2 CONFIRMED only as a cosmetic literal. Finding 4's live-on-testnets headline
WRONG; its mainnet rollout caution CONFIRMED as a conditional process hazard with key-holder
UNVERIFIABLE. Finding 6's conclusion CONFIRMED, its dedup reasoning WRONG. Finding 7's
no-missing-execution-gate bottom line CONFIRMED, its "parse consults no gates" claim WRONG.
Parameter count is 19, not 18.** The DeepSeek report is a sound lead sheet with one real
consensus defect at its head; it should not be quoted for Findings 4 or 7 without the
corrections above.
