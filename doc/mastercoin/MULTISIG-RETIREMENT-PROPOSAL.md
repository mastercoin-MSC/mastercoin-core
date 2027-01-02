# Proposal: Retiring Legacy Activation, Deactivation & Alert Multisigs on Mainnet

**Status:** Proposal only — **NOT implemented, NOT merged into `src/`, zero consensus changes, zero activation heights set.**  
**Baseline verified against:** `origin/main` at `fcd4be1bc4b0` (2 January 2027).  
**Scope:** Documentation / governance specification only. Nothing in this document modifies Omni Core `v0.12.0.1` parsing, validation, or state behavior on any historical or current block.

---

## 1. Summary

This proposal recommends **retiring** the legacy Omni Foundation protocol-administration keys on Bitcoin mainnet at a future, coordinated block height `H_retire` — **and dropping the successor-committee rotation design** (`STEWARD_ACTIVATION_SENDER`, `STEWARD_DEACTIVATION_SENDER`, `STEWARD_ALERT_SENDER` in [authority-rotation.md](authority-rotation.md)) on mainnet at the same time.

Instead of replacing one multisig committee with another, protocol upgrades on mainnet move strictly to **Bitcoin Core-style height-gated activation in code**, shipped transparently and identically in both `OmniLayer/omnicore` and `mastercoin-MSC/mastercoin-core`:

- **Below `H_retire`:** 100% of historical blocks, activations, deactivations, and alerts replay identically under the legacy sender sets. Zero history is reinterpreted.
- **At or above `H_retire`:** Omni message types `65533` (deactivation), `65534` (activation), and `65535` (alert / client-version-expiry shutdown) become **consensus no-ops on mainnet**. No legacy key, no legacy multisig, and no successor steward key can activate features, deactivate features, or force node shutdowns on mainnet.
- **No takeover, no keyholder liability:** Retiring the multisigs removes ongoing keyholder liability from the original 2013–2015 signatories and eliminates any perception of a "key takeover" or privileged governance committee.

This proposal supersedes the mainnet successor-multisig path described in [authority-rotation.md](authority-rotation.md) (which remains parked at `AUTHORITY_ROTATION_BLOCK = NEVER_ACTIVATED_BLOCK` on mainnet). It aligns with [GOVERNANCE.md](../../GOVERNANCE.md): users choose whichever implementation is safest, best maintained, and faithful to consensus.

---

## 2. Current Implementation on `origin/main` (Verified Line References)

Both `OmniLayer/omnicore` and `mastercoin-core` currently authorize protocol-administration messages by sender-address string equality at parse/execution time (Bitcoin P2SH scripts enforce the underlying M-of-N signatures).

### 2.1 Message Types & Dispatch

| Message | Constant | Type ID | Parse / Dispatch | Execution Handler |
| --- | --- | ---: | --- | --- |
| Feature deactivation | `OMNICORE_MESSAGE_TYPE_DEACTIVATION` | `65533` | [omnicore.h:94](../../src/omnicore/omnicore.h), [tx.cpp:247-248](../../src/omnicore/tx.cpp) | `logicMath_Deactivation()` ([tx.cpp:3524-3564](../../src/omnicore/tx.cpp)) |
| Feature activation | `OMNICORE_MESSAGE_TYPE_ACTIVATION` | `65534` | [omnicore.h:95](../../src/omnicore/omnicore.h), [tx.cpp:256-257](../../src/omnicore/tx.cpp) | `logicMath_Activation()` ([tx.cpp:3567-3599](../../src/omnicore/tx.cpp)) |
| Alert / client expiry | `OMNICORE_MESSAGE_TYPE_ALERT` | `65535` | [omnicore.h:96](../../src/omnicore/omnicore.h), [tx.cpp:259-260](../../src/omnicore/tx.cpp) | `logicMath_Alert()` ([tx.cpp:3602-3645](../../src/omnicore/tx.cpp)) |

All three message types are currently allowed from `MSC_ALERT_BLOCK` (`0`) in `CConsensusParams::GetRestrictions()` ([rules.cpp:41-43](../../src/omnicore/rules.cpp), [rules.cpp:257](../../src/omnicore/rules.cpp)). Startup/reorg replay reloads all three types from `txlistdb` and passes them through `ProcessActivations()` ([omnicore.cpp:1465-1489](../../src/omnicore/omnicore.cpp), [omnicore.cpp:1767-1780](../../src/omnicore/omnicore.cpp)).

### 2.2 Legacy Mainnet Sender Sets (Active Below Rotation / Retirement)

Source: [activation.cpp:153-232](../../src/omnicore/activation.cpp), [activation.cpp:242-311](../../src/omnicore/activation.cpp), [notifications.cpp:88-105](../../src/omnicore/notifications.cpp). Note that upstream `OmniLayer/omnicore` carries the exact same legacy mainnet addresses (`3Fc5gWzEQh1YGeqVXH6E4GDEGgbZJREJQ3`, `33jx18123xJS59hnHwCgsr6zvYPfiCussh`, `34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD`, and the four individual alert keys) with no rotation parameter.

| Purpose | Address | Threshold | Recorded Signatories | Source |
| --- | --- | --- | --- | --- |
| Activation (Type `65534`) | `3Fc5gWzEQh1YGeqVXH6E4GDEGgbZJREJQ3` | 4-of-5 | Zathras (`1883ZMsRJfzKNozUBJBTCxQ7EaiNioNDWz`), dexX7 (`1HHv91gRxqBzQ3gydMob3LU8hqXcWoLfvd`), J.R. Willett (`1oyvGmABkeFRUECn2t8DEZPes6F7Gsc9T`), Craig Sellars (`17xr7sbehYY4YSZX9yuJe6gK9rrdRrZx26`), Adam Chamely (`16oDZYCspsczfgKXVj3xyvsxH21NpEj94F`) | [activation.cpp:170-183](../../src/omnicore/activation.cpp) |
| Activation (Type `65534`) | `33jx18123xJS59hnHwCgsr6zvYPfiCussh` | 3-of-3 | dexX7 (`1HHv91gRxqBzQ3gydMob3LU8hqXcWoLfvd`), Craig Sellars (`17xr7sbehYY4YSZX9yuJe6gK9rrdRrZx26`), Adam Chamely (`16oDZYCspsczfgKXVj3xyvsxH21NpEj94F`) | [activation.cpp:185-199](../../src/omnicore/activation.cpp) |
| Deactivation (Type `65533`) & forced client expiry (Type `65535`) | `34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD` (`LEGACY_DEACTIVATION_SENDER`) | 3-of-5 | Zathras, dexX7, J.R. Willett, Craig Sellars, Adam Chamely | [activation.cpp:28](../../src/omnicore/activation.cpp), [activation.cpp:247-260](../../src/omnicore/activation.cpp), [activation.cpp:304-308](../../src/omnicore/activation.cpp) |
| Alerts (Type `65535`, non-shutdown) | 4 individual keys + `34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD` | 1-of-1 (or 3-of-5) | Craig, Adam, Zathras, dexX7, plus legacy deactivation multisig | [notifications.cpp:99-105](../../src/omnicore/notifications.cpp) |

`GetClientExpiryShutdownSender(blockHeight)` ([activation.cpp:304-311](../../src/omnicore/activation.cpp)) restricts `ALERT_CLIENT_VERSION_EXPIRY` forced shutdowns (`MayAbortNode()` at [tx.cpp:3625-3633](../../src/omnicore/tx.cpp)) to `LEGACY_DEACTIVATION_SENDER` below rotation, and `STEWARD_DEACTIVATION_SENDER` at or above rotation.

### 2.3 Existing Placeholder Steward Constants (Proposed to Be Dropped on Mainnet)

In `mastercoin-core` (not present in upstream `OmniLayer/omnicore`), [activation.cpp:31-35](../../src/omnicore/activation.cpp) declares three `PLACEHOLDER` constants gated behind `AUTHORITY_ROTATION_BLOCK` ([rules.h:208](../../src/omnicore/rules.h)):

- `STEWARD_ACTIVATION_SENDER` (`"34jt4z7cCTNVGMRnFCWzubfJxLRojXyTS8"`) — [activation.cpp:31](../../src/omnicore/activation.cpp), used at [activation.cpp:200-205](../../src/omnicore/activation.cpp)
- `STEWARD_DEACTIVATION_SENDER` (`"3Gm8u5kUPSXNBmZitQXdYPFBL6fJh6HVGQ"`) — [activation.cpp:33](../../src/omnicore/activation.cpp), used at [activation.cpp:261-266](../../src/omnicore/activation.cpp), [activation.cpp:309-310](../../src/omnicore/activation.cpp), and [notifications.cpp:96](../../src/omnicore/notifications.cpp)
- `STEWARD_ALERT_SENDER` (`"1F7nap69vAtqcdnR5mj5pydz8gjcB1LogS"`) — [activation.cpp:35](../../src/omnicore/activation.cpp), used at [notifications.cpp:97](../../src/omnicore/notifications.cpp)

`IsAuthorityRotated(int blockHeight)` ([activation.cpp:45-48](../../src/omnicore/activation.cpp)) checks `blockHeight >= ConsensusParams().AUTHORITY_ROTATION_BLOCK`. On mainnet, `AUTHORITY_ROTATION_BLOCK` is set to `NEVER_ACTIVATED_BLOCK` (`std::numeric_limits<int>::max()`, [rules.h:15](../../src/omnicore/rules.h), [rules.cpp:286](../../src/omnicore/rules.cpp)), so none of those placeholder addresses have any effect on mainnet. On testnet, signet, and regtest, it defaults to `0` ([rules.cpp:344](../../src/omnicore/rules.cpp), [rules.cpp:400](../../src/omnicore/rules.cpp), [rules.cpp:457](../../src/omnicore/rules.cpp)).

---

## 3. Proposed Technical Mechanics

This section specifies the exact consensus behavior for a **future**, separately reviewed dual PR against both `OmniLayer/omnicore` and `mastercoin-core`. **None of these changes are made by this proposal document.**

### 3.1 New Height Gate: `H_retire` (Parked at `NEVER_ACTIVATED_BLOCK`)

Define a single mainnet retirement height parameter `H_retire` (e.g., `LEGACY_GOVERNANCE_RETIREMENT_BLOCK`, initialized to `NEVER_ACTIVATED_BLOCK` in `CMainConsensusParams` until a joint cutover height is agreed and published with operator lead time).

| Block Height | Types `65533` / `65534` / `65535` Behavior on Mainnet |
| --- | --- |
| `blockHeight < H_retire` | **Unchanged.** Legacy 4-of-5 (`3Fc5gWzEQh1YGeqVXH6E4GDEGgbZJREJQ3`), legacy 3-of-3 (`33jx18123xJS59hnHwCgsr6zvYPfiCussh`), legacy 3-of-5 (`34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD`), and the 4 legacy alert keys behave exactly as in Omni Core `v0.12.0.1`. Full historical replay from Exodus block `249498` produces bit-for-bit identical state and consensus hashes. |
| `blockHeight >= H_retire` | **Consensus no-op.** Authorized sender sets are **empty** on mainnet: no legacy multisig, no legacy individual alert key, and **no `STEWARD_ACTIVATION_SENDER`, `STEWARD_DEACTIVATION_SENDER`, or `STEWARD_ALERT_SENDER` successor committee**. Transactions of types `65533`, `65534`, and `65535` confirm normally as Bitcoin transactions and trigger no activation, no deactivation, no alert storage/deletion, and no `MayAbortNode()` shutdown. |

### 3.2 Exact Changes Required in the Future Implementation PR

When (and only when) both repositories coordinate a release PR:

1. **Authorization gates return empty on mainnet at `blockHeight >= H_retire`:**
   - `CheckActivationAuthorization(sender, blockHeight)` ([activation.cpp:165-232](../../src/omnicore/activation.cpp)): for `blockHeight >= H_retire` on mainnet, insert **no** default senders — neither legacy nor `STEWARD_ACTIVATION_SENDER`.
   - `CheckDeactivationAuthorization(sender, blockHeight)` ([activation.cpp:242-293](../../src/omnicore/activation.cpp)): for `blockHeight >= H_retire` on mainnet, insert **no** default senders — neither `LEGACY_DEACTIVATION_SENDER` nor `STEWARD_DEACTIVATION_SENDER`.
   - `CheckAlertAuthorization(sender, blockHeight)` ([notifications.cpp:88-105](../../src/omnicore/notifications.cpp)): for `blockHeight >= H_retire` on mainnet, insert **no** default senders — neither the 4 individual keys, nor `34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD`, nor `STEWARD_DEACTIVATION_SENDER`, nor `STEWARD_ALERT_SENDER`.
   - `GetClientExpiryShutdownSender(blockHeight)` ([activation.cpp:304-311](../../src/omnicore/activation.cpp)): for `blockHeight >= H_retire` on mainnet, return `""` (empty string), and guard [tx.cpp:3625-3633](../../src/omnicore/tx.cpp) so an empty return value can never match `sender` or invoke `MayAbortNode()` on mainnet.
2. **Short-circuit replay and packet handling cleanly:**
   - In `logicMath_Deactivation()` ([tx.cpp:3524-3564](../../src/omnicore/tx.cpp)), `logicMath_Activation()` ([tx.cpp:3567-3599](../../src/omnicore/tx.cpp)), `logicMath_Alert()` ([tx.cpp:3602-3645](../../src/omnicore/tx.cpp)), and the `ProcessActivations()` startup replay loop ([omnicore.cpp:1465-1489](../../src/omnicore/omnicore.cpp)), verify that blocks `>= H_retire` do not mutate feature state, alert state, or node liveness unless an operator has explicitly configured local-only override flags.
   - Note on **local-only operator overrides**: `-omniactivationallowsender`, `-omniactivationignoresender` ([activation.cpp:211-226](../../src/omnicore/activation.cpp), [activation.cpp:272-287](../../src/omnicore/activation.cpp)), and `-omnialertallowsender`, `-omnialertignoresender` ([notifications.cpp:111-126](../../src/omnicore/notifications.cpp)) are node-local testing/emergency flags, never mainnet consensus defaults. Retaining them only for local testing (with the existing modified-authorization warning) or deprecating them on mainnet should be explicitly checked during review of the dual PR. Non-mainnet networks (regtest/signet/testnet) may continue using explicit test overrides or height parameters so functional tests stay runnable.
3. **Remove the mainnet successor-committee path:**
   - Drop `STEWARD_ACTIVATION_SENDER`, `STEWARD_DEACTIVATION_SENDER`, and `STEWARD_ALERT_SENDER` from mainnet authorization paths entirely. Whether those constants are removed outright or retained solely as test-network fixtures is settled in the implementation PR alongside `src/omnicore/test/activation_tests.cpp` and `alert_tests`.
4. **Add boundary regression tests & full replay check:**
   - Unit tests pinning `H_retire - 1` (legacy sets still authorized), `H_retire` (legacy sets AND any former steward/placeholder addresses rejected; `GetClientExpiryShutdownSender(H_retire)` returns `""`; no `MayAbortNode` shutdown), and `H_retire + 1`.
   - Functional test verifying historical reparse below `H_retire` preserves every past activation/deactivation unchanged, while post-`H_retire` Types `65533`–`65535` are ignored as consensus no-ops.
   - Full mainnet replay from Exodus block `249498` confirming identical consensus hashes through tip (matching existing verified checkpoints at `562708` and `982029`).

---

## 4. Compatibility with `OmniLayer/omnicore`

This design is intentionally **symmetric** between `OmniLayer/omnicore` and `mastercoin-core`:

- Neither repository gains special keys, privileged sender addresses, or unilateral runtime override powers.
- Both repositories can ship the exact same `H_retire` constant and the exact same no-op semantics at `blockHeight >= H_retire`.
- Future protocol changes in either repository must be written openly, reviewed publicly, verified by replay and tests, and activated only by an explicit block height in released source code that node operators voluntarily choose to run — the same governance model Bitcoin Core uses.
- Legacy historical activations (e.g., `FEATURE_CLASS_C`, `FEATURE_METADEX`, `FEATURE_GRANTEFFECTS`, `FEATURE_DEXMATH`, `FEATURE_SENDALL`, `FEATURE_SPCROWDCROSSOVER`, `FEATURE_TRADEALLPAIRS`) remain frozen at their historical block heights for all blocks `< H_retire`.

---

## 5. Proposed First Height-Gated Exercise (Separate PR)

After `H_retire` is agreed and shipped (or scheduled cleanly with `H_sto >= H_retire`), the proposed **first** height-gated consensus change is intentionally minimal and non-controversial:

- **`FEATURE_STO_FEE_REMOVAL` (Feature ID `28`, draft PR [`#1100`](https://github.com/mastercoin-MSC/mastercoin-core/pull/1100))** — removes the legacy per-recipient MSC/TMSC fee charged on Send-To-Owners (STO) transactions.
  - Current status: **open draft, unmerged, unactivated** (`STO_FEE_REMOVAL_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK`; currently needs rebase onto `main` before review).
  - Why first: it removes an old protocol toll rather than introducing new risk, new cryptographic assumptions, or new token mechanics. It exercises the full height-gated workflow (review → coordinated dual release → operator upgrade → height activation) with minimal surface area.

Optional follow-on **pure maintenance bundle** (each item separately reviewed and replay-verified, never bundled blindly with `H_retire`):
- SegWit / Taproot attribution activation (`WITNESS_V0_BLOCK` / `WITNESS_V1_BLOCK`, currently `NEVER_ACTIVATED_BLOCK` at [rules.cpp:250-251](../../src/omnicore/rules.cpp)), and
- Live DEx `assert()` crash fixes identified by Attack Card `#7` (e.g., `calculateDExPurchase` overpayment overflow in `src/omnicore/dex.cpp` / `uint256_extensions.h`).

---

## 6. Explicitly Out of Scope (Strictly Parked)

The following remain **strictly parked at `NEVER_ACTIVATED_BLOCK` on mainnet** and are **not** bundled with multisig retirement or `FEATURE_STO_FEE_REMOVAL`:

- Shielded private transfers (`FEATURE_PRIVATE_TRANSFER = 26`, [rules.h:61](../../src/omnicore/rules.h)) — gated on completion of constant-size `P3A4` recursion, independent external cryptographer audit (`#751`), and Signet pilot.
- Protocol-level pegged currencies (`FEATURE_PEGGED = 22`, Types `57–62`, [rules.h:59](../../src/omnicore/rules.h)) — gated on fixing the Attack Card `#4` oracle quorum/median/circuit-breaker findings and external review.
- Quantum-Safe Bitcoin consensus recognition (`QSB_BLOCK`, `QSB_ID_V2_BLOCK`, [rules.cpp:254-255](../../src/omnicore/rules.cpp)) — gated on security audit and separate activation decision.

---

## 7. Notice & Non-Action Statement

This document is a **proposal only**. It makes:
- **Zero edits** under `src/` or any consensus, activation, wallet, or test code.
- **Zero changes** to `AUTHORITY_ROTATION_BLOCK`, `NEVER_ACTIVATED_BLOCK`, or any other mainnet height.
- **Zero authorization** for any signer, maintainer, or agent to broadcast Types `65533`–`65535` or schedule a mainnet height.

Any actual retirement height `H_retire` or feature height `H_sto` requires explicit public review, dual-codebase agreement, full replay verification, and released code adopted voluntarily by node operators.
