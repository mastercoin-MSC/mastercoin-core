# Inherited-code audit, slice 3 — activations and consensus parameters

- **Job:** `20261219-1728-deepseek-inherited-activations`
- **Target:** inherited OmniLayer-era activation / consensus-parameter logic on `main`
- **Branch:** `deepseek/20261219-1728-inherited-activations`
- **Model:** deepseek-v4-pro
- **Date:** 2026-12-19
- **Work class:** analysis (no `src/` changes made)

This report audits the *inherited* Omni activation and consensus-parameter logic as
it stands on `main`. Where a passage is new (the December 2026 rotation/pegged wave)
rather than inherited, it is labelled **NEW** and excluded from the verdict line, but
included where it interacts with inherited code so the interaction is recorded.

---

## Summary

| # | Finding | Severity | Location (this tree) |
|---|---------|----------|----------------------|
| 1 | Shallow reorg that orphans an activation/deactivation tx leaves stale `MutableConsensusParams()` state (no reset on the non-freeze rollback path) | Live on regtest/testnet; latent on mainnet | `src/omnicore/validationinterface.cpp:159-212`, `src/omnicore/dbtxlist.cpp:479-491`, `src/omnicore/rules.cpp:627-822` |
| 2 | `GetEncodingClass` fast-search hardcodes mainnet `395000` instead of `ConsensusParams().NULLDATA_BLOCK` | Latent / hardening | `src/omnicore/omnicore.cpp:745` |
| 3 | Warm-start waterline double-processes block `waterline+1` (duplicate alerts, redundant activation replay) | Latent / low | `src/omnicore/omnicore.cpp:1668`, `:1672-1698`, `src/omnicore/notifications.cpp:58-74` |
| 4 | Rotation shipped with live placeholder steward keys on test/signet/regtest (`AUTHORITY_ROTATION_BLOCK = 0`) | Latent / hardening (NEW mechanism, inherited-risk interaction) | `src/omnicore/activation.cpp:31-35`, `src/omnicore/rules.cpp:342,397,453` |
| 5 | Unknown feature IDs are accepted as valid activations (return `true`) and schedule a client shutdown via the pending path | Observation / by-design | `src/omnicore/rules.cpp:627-732` |

Sibling-of-#431 notes are in Finding 6 (no additional live defect found; the
`CheckLiveActivations` completion path is sound, and the parse-vs-execution gate
question is answered "no split found" in Finding 7).

---

## Finding 1 — Reorg across an activation boundary does not reset consensus parameters

**Severity: live defect on regtest/testnet; latent/hardening on mainnet.**
**Inherited.** This is the `RewindDBsState` / `ActivateFeature` / `DeactivateFeature`
code inherited from Omni, unmodified by the December wave.

### Mechanism

`ActivateFeature` and `DeactivateFeature` mutate the *in-memory* singleton returned
by `MutableConsensusParams()` (e.g. `NULLDATA_BLOCK`, `MSC_METADEX_BLOCK`,
`FEES_FEATURE_BLOCK`, …), never the persisted state:

- `src/omnicore/rules.cpp:658-714` (activation switch — 18 settable params)
- `src/omnicore/rules.cpp:753-809` (deactivation switch — resets to `NEVER_ACTIVATED_BLOCK`)

Those mutations are only undone by `ResetConsensusParams()`, which is only called
from `clear_all_state()`:

- `src/omnicore/rules.cpp:509-515`
- `src/omnicore/omnicore.cpp:1396-1427` (call site at `:1408`)

On a reorg, `RewindDBsState` decides whether to wipe-and-rescan or roll back
incrementally:

- `src/omnicore/validationinterface.cpp:159-212`

The wipe path (`clear_all_state`) is taken only when:

```cpp
bool reorgContainsFreeze = pDbTransactionList->CheckForFreezeTxs(nHeight);   // :163
...
if (reorgContainsFreeze
 || (best_state_block = LoadMostRelevantInMemoryState()) < 0
 || best_state_block > nHeight) {
    clear_all_state();                        // resets consensus params
    ...
} else {
    // incremental rollback: does NOT reset consensus params
    ...
    SyncToTip(best_state_block);              // :211  re-scan forward
}
```

`CheckForFreezeTxs` only inspects the four freeze types, **not** activation or
deactivation transactions:

- `src/omnicore/dbtxlist.cpp:479-491`

So a shallow reorg (persisted watermark at or below the common ancestor, no freeze
tx involved) takes the `else` branch, disconnects blocks via `BlockDisconnected`
(which records `txsToDelete` and uncaches coins but does **not** touch consensus
params — `src/omnicore/validationinterface.cpp:530-586`), deletes DB records above
the watermark, and re-scans forward. The in-memory consensus params retain whatever
`ActivateFeature`/`DeactivateFeature` wrote for blocks that are now orphaned.

### Triggering scenario

Regtest (`MIN_ACTIVATION_BLOCKS=5`, `MAX_ACTIVATION_BLOCKS=10`):

1. An authorized activation tx is confirmed at height `H`, scheduling feature `F`
   to go live at `H+5`. `ActivateFeature` sets `MutableConsensusParams().<F> = H+5`.
2. Before `H+5`, a 1–2 block reorg orphans the block containing the activation tx
   (e.g. `omnicore-cli invalidateblock H`). No freeze tx is involved and the
   persisted watermark is `<= H-1`, so `RewindDBsState` takes the `else` branch.
3. `SyncToTip` re-scans. The activation tx is gone, so `ActivateFeature` is not
   re-run — but the param for `F` is still `H+5`.
4. At `H+5` the node believes `F` is live (`IsFeatureActivated(F, H+5)` is true)
   while the surviving chain never activated it → consensus divergence.

The symmetric case is orphaning a `DeactivateFeature` tx: the param stays
`NEVER_ACTIVATED_BLOCK`, so the node keeps the feature disabled while the rest of
the network has it live again.

### Why mainnet is only latent

On mainnet every activation/deactivation transaction is historical and its height is
also hard-coded in `CMainConsensusParams::CMainConsensusParams()`
(`src/omnicore/rules.cpp:231-286`), so a reorg would have to cross a *new* activation
tx near the tip — which requires the authority keys and the notice window, and has not
happened since the inherited heights. The risk is concrete on regtest/testnet where
activations are routine and shallow reorgs are exercised.

### Suggested fix direction (for maintainers, not applied here)

Include activation/deactivation txs in the "must rescan" predicate (i.e. treat them
like freeze txs in `CheckForFreezeTxs`), or have the `else` branch call
`ResetConsensusParams()` and replay activations from the watermark forward
deterministically. The latter is what `ProcessActivations` already does at startup
(`src/omnicore/omnicore.cpp:1431-1503`), so reusing that path is the natural fix.

---

## Finding 2 — `GetEncodingClass` hardcodes mainnet `395000` instead of `NULLDATA_BLOCK`

**Severity: latent / hardening. Inherited.**

`GetEncodingClass` has a fast-search that skips the expensive marker scan:

- `src/omnicore/omnicore.cpp:727-757`

```cpp
if (nBlock < 395000) { // class C not enabled yet, no need to search for marker bytes
    continue;
}
```

`395000` is exactly mainnet `NULLDATA_BLOCK` (`src/omnicore/rules.cpp:248`), but the
consensus value is readable from `ConsensusParams().NULLDATA_BLOCK`. The fast-path is
bypassed on non-mainnet (`if (isNonMainNet()) examineClosely = true;` at
`src/omnicore/omnicore.cpp:760`), so today the magic number only ever disagrees with
the consensus param if `NULLDATA_BLOCK` is changed at runtime on mainnet by
`ActivateFeature(FEATURE_CLASS_C, …)` / `DeactivateFeature(FEATURE_CLASS_C)`.

That cannot currently happen on mainnet (Class C is already live at 395000, so
re-activation is refused and deactivation is guarded), which keeps this latent. The
hazard is that the hard-coded constant and the consensus param drift apart, and the
fast-search then looks for the `omni` marker at blocks where Class C is actually
disabled (or vice-versa). It duplicates a consensus parameter as a literal — exactly
the "stale / wrong-network value" class this slice was asked to flag.

**Suggested:** `if (nBlock < ConsensusParams().NULLDATA_BLOCK)`.

---

## Finding 3 — Warm-start waterline double-processes block `waterline+1`

**Severity: latent / low. Inherited.**

Startup reconstruction (`src/omnicore/omnicore.cpp:1617-1703`):

1. `nWaterlineBlock = LoadMostRelevantInMemoryState()` — the last persisted block
   height (persistence does **not** persist consensus params; see
   `src/omnicore/persistence.cpp:628-645`).
2. `omniValidationInterface->Init(tip, nWaterlineBlock)` →
   `SyncToTip(loadedBlock)` scans from `waterline+1` (`:1668`,
   `src/omnicore/validationinterface.cpp:214-240`).
3. `nWaterlineBlock += 1` (`:1673-1674`), then
   `pDbTransactionList->LoadValidTxs(nWaterlineBlock, {…ACTIVATION, ALERT…})`
   (`:1686`) loads valid txs with `key.block <= waterline+1`
   (`src/omnicore/dbtxlist.cpp:466-477`), and `ProcessActivations` replays them
   (`:1698`).

So the block at exactly `waterline+1` is interpreted twice: once by `SyncToTip` and
once by `ProcessActivations`. Consequences:

- Activation txs: idempotent in practice — `ActivateFeature` re-sets the same future
  height and `AddPendingActivation` dedups (`src/omnicore/activation.cpp:88-101`).
- Alert txs: **not** idempotent. `AddAlert` does not dedup
  (`src/omnicore/notifications.cpp:58-74`), so an alert mined in block `waterline+1`
  appears twice in `currentOmniAlerts` and in `omni_getalerts` after a warm restart.
  It self-heals on the next restart only if the alert expired in between.

This is inherited behaviour and benign in effect, but the `+= 1` boundary is the
off-by-one worth recording. **Suggested:** load activations up to the *pre-increment*
waterline (`LoadValidTxs(nWaterlineBlock, …)` before `nWaterlineBlock += 1`), or make
`AddAlert` idempotent per `(sender, type, expiry, message)`.

---

## Finding 4 — Rotation ships with live placeholder steward keys on test/signet/regtest

**Severity: latent / hardening. NEW mechanism interacting with inherited paths.**

The steward sender set is a December-2026 addition (`NEW`) but it reuses the inherited
authority paths, so the interaction is in scope:

- `src/omnicore/activation.cpp:31-35` — `STEWARD_ACTIVATION_SENDER`,
  `STEWARD_DEACTIVATION_SENDER`, `STEWARD_ALERT_SENDER` are all non-empty and
  comment-marked `PLACEHOLDER — replace … before release`.
- `src/omnicore/activation.cpp:45-48` — `IsAuthorityRotated(blockHeight)` returns
  `blockHeight >= ConsensusParams().AUTHORITY_ROTATION_BLOCK`.

On testnet/signet/regtest, `AUTHORITY_ROTATION_BLOCK = 0`
(`src/omnicore/rules.cpp:342,397,453`), so `IsAuthorityRotated` is always true and the
*placeholder* steward addresses are the **only** hard-coded authorized senders for
activations/deactivations/alerts (`src/omnicore/activation.cpp:200-205,260-266`; alerts
in `src/omnicore/notifications.cpp:92-97`). Functional tests work around this with
`-omniactivationallowsender`, as documented.

Two latent concerns:

1. On test/signet/regtest the placeholder keys are *live authority*, so anyone holding
   them can drive activations there without the `-omniactivationallowsender` flag.
2. If a future release sets `AUTHORITY_ROTATION_BLOCK` on mainnet while the `STEWARD_*`
   strings are still placeholders, mainnet authority would silently pass to the
   placeholder keys.

Both are process/rollout hazards rather than a consensus-parse defect, but the
rotation code would be safer if the placeholder set were empty (fail-closed) until the
real steward addresses are provided.

---

## Finding 5 — Unknown feature IDs are accepted as valid activations

**Severity: observation / by-design. Inherited.**

`ActivateFeature` sets `supported = false` for an unrecognized `featureId` but still
falls through to `AddPendingActivation(...)` and `return true`
(`src/omnicore/rules.cpp:655-731`). The transaction is therefore recorded as valid
(`logicMath_Activation` returns 0, `src/omnicore/tx.cpp:3567-3599`), and at the
activation block `CheckLiveActivations` shuts the client down if
`OMNICORE_VERSION < minClientVersion` (`src/omnicore/activation.cpp:114-119`).

This is the inherited forward-compatibility design ("unknown future feature ⇒ old
clients halt"), so it is not a defect; it is recorded here so the behaviour is
explicit: an unknown feature ID from an authorized sender is **not** rejected, it
schedules a client shutdown.

---

## Finding 6 — Sibling of #431: no further defect found in the completion path

Issue #431 (pending activations not cleared) was fixed in-flight by PR #513, which
added `SyncWithValidationInterfaceQueue()` + `CheckLiveActivations(GetHeight())` to
`omni_getactivations` (`src/omnicore/rpc.cpp:2967-2980`). I audited the surrounding
logic for siblings and found none that are live:

- `CheckLiveActivations` iterates a *copy* of `GetPendingActivations()` and mutates
  the globals through `PendingActivationCompleted`
  (`src/omnicore/activation.cpp:106-122`, `:76-81`). Because `AddPendingActivation`
  deletes any prior entry for the same `featureId` (`:88-101`), repeated calls at the
  same height cannot duplicate a completed entry. The #513 unit test
  `pending_activation_completes_at_activation_block`
  (`src/omnicore/test/activation_tests.cpp:146-186`) covers this.
- The vectors are mutated under `cs_tally` (callers hold it: `BlockConnected`,
  `interpretPacket`, `omni_getactivations`), and `CheckLiveActivations` itself does not
  lock, so it relies on the caller holding `cs_tally` — the #513 RPC comment documents
  this ("Must not hold cs_tally here: BlockConnected takes it").

One residual note: `omni_getactivations` is the only RPC that syncs the validation
queue; the Qt UI and any future reader of `GetPendingActivations()`/
`GetCompletedActivations()` still see the pre-sync view. Cosmetic only.

---

## Finding 7 — Parse-time vs execution-time feature gates: no split found

Scope item 4 asked whether any transaction type's gate is checked at parse time but
not execution (or vice-versa). Result: **no split found.**

- Parse functions (`interpret_*` in `src/omnicore/tx.cpp:290-1405`) only extract
  fields and check payload length; they do not consult `IsFeatureActivated` or
  `IsTransactionTypeAllowed`.
- Every `logicMath_*` (execution) begins with `IsTransactionTypeAllowed(...)` and,
  where relevant, `IsFeatureActivated(...)`; I enumerated all 35 `logicMath_*`
  functions in `src/omnicore/tx.cpp` and confirmed each has the gate (lines
  1627,1678,1810,1883,1963,2060,2180,2211,2292,2353,2404,2438,2516,2595,2666,2797,2905,2986,
  3070,3129,3175,3239,3304,3367,3430,3446,3526,3569,3604 and the pegged set
  3652,3729,3817,3877,3973,4084).
- Activation/deactivation/alert use transaction version `0xFFFF`, matching the
  restriction entries at `src/omnicore/rules.cpp:41-43`, so `IsTransactionTypeAllowed`
  matches them (confirmed against `CreatePayload_ActivateFeature` /
  `CreatePayload_DeactivateFeature`, `src/omnicore/createpayload.cpp:821-859`).

The pegged types (NEW) are double-gated at execution (`IsTransactionTypeAllowed` via
`PEGGED_FEATURE_BLOCK` in the restriction list, plus `IsFeatureActivated(FEATURE_PEGGED)`
in each `logicMath`), which is redundant-but-safe, not a parse/execution split.

---

## Consensus parameters — defaults and read sites (scope item 2)

Per-network defaults are in `src/omnicore/rules.cpp:231-454`; the dispatch is
`ConsensusParams(network)` with a silent mainnet fallback
(`src/omnicore/rules.cpp:468-494`). Observations:

- **Parameters a feature-activation can set** (18): `NULLDATA_BLOCK`,
  `MSC_METADEX_BLOCK`, `MSC_BET_BLOCK`, `GRANTEFFECTS_FEATURE_BLOCK`,
  `DEXMATH_FEATURE_BLOCK`, `MSC_SEND_ALL_BLOCK`, `SPCROWDCROSSOVER_FEATURE_BLOCK`,
  `TRADEALLPAIRS_FEATURE_BLOCK`, `FEES_FEATURE_BLOCK`, `MSC_STOV1_BLOCK`,
  `FREEZENOTICE_FEATURE_BLOCK`, `FREEDEX_FEATURE_BLOCK`, `MSC_NONFUNGIBLE_BLOCK`,
  `NONFUNGIBLETOKEN_ISSUER_DATA`, `MSC_DELEGATED_ISSUANCE_BLOCK`,
  `MSC_SEND_TO_MANY_BLOCK`, `MSC_NFT_BLOCK`, `AMOUNTBOUNDS_FEATURE_BLOCK`, and (NEW)
  `PEGGED_FEATURE_BLOCK` (`src/omnicore/rules.cpp:658-714`).
- **Parameters an activation cannot set:** the script-type gates (`PUBKEYHASH_BLOCK`,
  `SCRIPTHASH_BLOCK`, `MULTISIG_BLOCK`, `WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK`,
  `QSB_BLOCK`, `QSB_ID_V2_BLOCK`), the Exodus/notice/wait-period constants
  (`MIN_ACTIVATION_BLOCKS`, `MAX_ACTIVATION_BLOCKS`, `OMNI_FREEZE_WAIT_PERIOD`), the
  transaction-restriction heights not covered above (`MSC_ALERT_BLOCK`, `MSC_SEND_BLOCK`,
  `MSC_DEX_BLOCK`, `MSC_SP_BLOCK`, `MSC_MANUALSP_BLOCK`, `MSC_STO_BLOCK`,
  `MSC_ANYDATA_BLOCK`), and `AUTHORITY_ROTATION_BLOCK`. All are fixed per-network.
- **Retired features:** `IsFeatureRetired` returns true only for `FEATURE_BETTING` and
  `FEATURE_FEES`, and is enforced only on mainnet
  (`src/omnicore/rules.cpp:622-639`); test/regtest retain activation support for
  historical replay, which matches the comment.
- **Read sites using `ConsensusParams()`** all resolve the *current* network
  (`Params().NetworkIDString()`), and no wrong-network read was found. The one stale
  value found is the hard-coded `395000` in Finding 2. The silent mainnet fallback in
  `ConsensusParams(const std::string&)` (`src/omnicore/rules.cpp:482-483`) is a
  hardening nit: an unrecognized network string silently yields mainnet params.

---

## Authority multisig handling (scope item 3)

- **Legacy activation** (pre-rotation) authorizes two mainnet P2SH multisigs — a
  4-of-5 (`3Fc5gWzEQh1YGeqVXH6E4GDEGgbZJREJQ3`) and a 3-of-3
  (`33jx18123xJS59hnHwCgsr6zvYPfiCussh`) — `src/omnicore/activation.cpp:169-199`.
- **Legacy deactivation** authorizes one 3-of-5 P2SH
  (`34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD`) — `src/omnicore/activation.cpp:246-260`.
- The sender for these transactions is the redeeming input's P2SH script-hash address
  (Class C first-vin, `src/omnicore/omnicore.cpp:929-986`; Class A/B largest-input,
  `src/omnicore/omnicore.cpp:891-927`), which is how a `3…` P2SH matches the
  whitelist. This is consistent; I verified the whitelist entries are P2SH (script-hash)
  addresses, not the underlying member public keys.
- The forced-upgrade alert path (`ALERT_CLIENT_VERSION_EXPIRY`) additionally requires
  the sender to equal `GetClientExpiryShutdownSender(block)` on mainnet
  (`src/omnicore/tx.cpp:3625-3633`), i.e. the deactivation-grade multisig — regular
  alert senders can warn but cannot force shutdown. This matches the inherited intent.
- The legacy alert whitelist (`src/omnicore/notifications.cpp:99-105`) includes the
  four individual developer pubkey-hash addresses *and* the deactivation multisig; the
  activation whitelist does **not** include the individual developers (P2SH only). No
  defect, just an inherited asymmetry worth keeping in mind if the sender sets are ever
  re-baselined.

---

## Paths examined / not reached

**Examined (read in full or in relevant part):**

- `src/omnicore/activation.cpp`, `activation.h`
- `src/omnicore/rules.cpp`, `rules.h`
- `src/omnicore/tx.cpp` (dispatch, `interpret_*`, all `logicMath_*`, activation/
  deactivation/alert logic)
- `src/omnicore/omnicore.cpp` (sender identification, `GetEncodingClass`,
  `clear_all_state`, `ProcessActivations`, startup waterline, `ProcessTransaction`)
- `src/omnicore/validationinterface.cpp` (reorg/`RewindDBsState`, connect/disconnect)
- `src/omnicore/dbtxlist.cpp` (`recordTX`, `LoadValidTxs`, `CheckForFreezeTxs`)
- `src/omnicore/notifications.cpp` (alerts, `CheckAlertAuthorization`)
- `src/omnicore/persistence.cpp` (persist/restore — confirms consensus params are not
  persisted)
- `src/omnicore/createpayload.cpp` (activation/deactivation/alert payload builders)
- `src/omnicore/test/activation_tests.cpp`, `params_tests.cpp`, `rules_txs_tests.cpp`,
  `alert_tests.cpp` (existing unit coverage + #513 regression)
- Git history of the in-flight #513 fix (merge `d444d879d9`, commit `9dc5f713e6`) to
  delimit "the defect itself" from siblings.

**Not reached (stated plainly):**

- No full build / `make check` / functional-suite run was performed in this environment
  (analysis-only slice; the lane rules permit docs only and the toolchain was not
  exercised).
- Qt/UI consumers of `GetPendingActivations()`/`GetCompletedActivations()` beyond the
  RPC path were not traced.
- The OmniJ suite and `test/pull-tester/omnicore-rpc-tests.sh` reproduction from #431
  were not run.
- `rust/`, `contrib/`, and the pegged/rotation feature-flag inventory were not audited
  (out of scope for this inherited-L1 slice; the rotation mechanism itself is NEW and
  was only examined where it intersects inherited authority code).

---

## Verdict line

One **live** inherited defect (Finding 1: shallow reorg orphans an activation/
deactivation tx without resetting consensus parameters) plus four latent/hardening
findings (2–5). No live sibling of #431 was found; the completion path and the
parse/execution gate split are clean. Findings 1, 2 and 3 are inherited Omni code;
Finding 4 is the new rotation mechanism interacting with inherited authority paths;
Finding 5 is inherited-by-design and recorded for completeness.
