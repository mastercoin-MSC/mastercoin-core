# Retiring legacy feature activation

**Status:** proposal for review by the Omni Core and Mastercoin Core maintainers. Not implemented. No height is set.
**Baseline:** Mastercoin Core `2174c8f5fdbd`; file:line references are to that commit unless noted. Compared with OmniLayer/omnicore `master`.
**Related:** #1206, [OmniLayer/omnicore#1348](https://github.com/OmniLayer/omnicore/issues/1348).

The original activation system let the maintainers warn integrators, confirm that they had upgraded, and track nodes. This proposal keeps that coordination and removes the keys.

## 1. Current behavior

There are three message types: deactivation 65533, activation 65534 and alert 65535 (`src/omnicore/omnicore.h:94-96`). All are permitted from block 0 (`src/omnicore/rules.cpp:41-43`, `257`). Dispatch: `src/omnicore/tx.cpp:247-260` (decoding), `1532-1539` (execution).

| Message | Payload fields after the 4-byte version and type | Handler |
| --- | --- | --- |
| Deactivation 65533 | feature ID (2 bytes) (`tx.cpp:1340-1353`) | `tx.cpp:3524-3564` |
| Activation 65534 | feature ID (2), activation block (4), minimum client version (4) (`tx.cpp:1356-1375`) | `tx.cpp:3567-3599` |
| Alert 65535 | alert type (2), expiry (4), text (`tx.cpp:1378-1404`) | `tx.cpp:3602-3645` |

**Sender checks.** Omni compares the sender address to a fixed list; Bitcoin script enforces the multisig threshold. Below `AUTHORITY_ROTATION_BLOCK`:

- Activation: 4-of-5 `3Fc5gWzE…` (Zathras, dexx, J.R. Willett, Craig Sellars, Adam Chamely), or 3-of-3 `33jx1812…` (dexx, Craig Sellars, Adam Chamely) (`src/omnicore/activation.cpp:165-232`).
- Deactivation: a separate 3-of-5 `34kwkVRS…` of the same five people (`activation.cpp:242-293`).
- Alerts: that 3-of-5 address, plus individual addresses of Craig Sellars, Adam Chamely, Zathras and dexx (`src/omnicore/notifications.cpp:88-132`).
- `-omniactivationallowsender` / `-omniactivationignoresender` and `-omnialertallowsender` / `-omnialertignoresender` modify these lists, including on mainnet. Allowing `any` authorizes every sender (`activation.cpp:211-231`, `272-292`; `notifications.cpp:111-131`).
- Mastercoin Core has placeholder steward senders that take over at `AUTHORITY_ROTATION_BLOCK`. It is unset on mainnet and 0 on testnet, signet and regtest (`rules.cpp:286`, `344`, `400`, `457`). Omni Core has no such parameter.
- Unauthorized messages return `PKT_ERROR -51` and are recorded as invalid Omni transactions (`tx.cpp:3542-3545`, `3585-3588`, `3620-3623`; `src/omnicore/omnicore.cpp:1937-1947`). The Bitcoin block itself remains valid.

**Activation timing and client version.** On mainnet the requested block must be 2,048 to 12,288 blocks after the message (about 2 to 12 weeks) (`rules.cpp:240-241`, `646-651`). Regtest uses 5 to 10 (`rules.cpp:415-416`). An already active feature is refused, and Mastercoin Core also refuses to activate betting (3) or fees (9) on mainnet (`rules.cpp:626-656`). Upstream Omni Core does not have that last restriction.

When the message is processed, a supported feature's parameter is set to the future block immediately, and a pending entry replaces any earlier pending entry for that feature (`rules.cpp:658-728`, `src/omnicore/activation.cpp:88-101`). An unsupported feature, or one requiring a newer client, raises a warning instead (`rules.cpp:730-737`). The feature is active when the transaction's block is at or after the parameter, and the parameter is not `NEVER_ACTIVATED_BLOCK` (`rules.cpp:937`).

At the start of each block, `CheckLiveActivations` moves entries whose block has arrived to the completed list (`activation.cpp:106-122`, `src/omnicore/validationinterface.cpp:337`). If the client version is below the entry's minimum, the node aborts unless `-overrideforcedshutdown` is set (`src/omnicore/utilsbitcoin.cpp:56-63`). Startup restoration and `omni_getactivations` run the same check (`omnicore.cpp:1506`, `src/omnicore/rpc.cpp:3113`).

**Deactivation.** A live feature is disabled immediately by setting its parameter to `NEVER_ACTIVATED_BLOCK`, and the node raises a local warning that lasts 1,024 blocks (`rules.cpp:749-832`). Disabling MetaDEx or all-pairs trading also closes the corresponding open trades (`tx.cpp:3555-3561`).

**Alerts.** Alert types expire by block (1), block time (2) or client version (3) (`src/omnicore/notifications.h:10-12`, `notifications.cpp:157-201`). Type 65535 clears the alerts previously sent by that sender (`tx.cpp:3635-3640`). A client-version alert above the running version shuts down a mainnet node only if it comes from the 3-of-5 deactivation address; on non-mainnet networks any authorized alert sender can do so (`tx.cpp:3625-3633`, `activation.cpp:304-311`). Every otherwise authorized alert also shows a warning (`tx.cpp:3642`).

**Replay.** Startup loads previously valid messages of all three types from the database and reprocesses them (`omnicore.cpp:1764-1780`, `1441-1512`). The alert branch there checks authorization directly (`omnicore.cpp:1465-1476`). A reorg containing an activation or deactivation forces a full rescan (`validationinterface.cpp:167-187`).

## 2. Retirement rule

Add one consensus parameter per network, `H_retire` (`ACTIVATION_RETIREMENT_BLOCK`), initially `NEVER_ACTIVATED_BLOCK`. Both codebases use the same mainnet value. The deciding height is the block that confirms the message.

- **Below `H_retire`:** no change. Keep the legacy sender lists so historical blocks replay as before.
- **At and above `H_retire`:** ignore every 65533, 65534 and 65535 message, from any sender. This includes both activation multisigs, the deactivation multisig, individual alert senders, Mastercoin Core's steward placeholders, and senders added by command-line overrides.

Ignoring means: change no feature, balance, trade or alert state; show no alert; never shut down the node. The handlers return the existing `PKT_ERROR -51`, so the message is recorded as an invalid Omni transaction, exactly like an unauthorized message today. That also keeps it out of the valid-message list loaded at startup. Startup restoration and reorg replay must still apply the same gate, including the separate alert branch in `omnicore.cpp`. Malformed payloads keep failing as they do now.

**Why ignore rather than reject the block.** Omni Core cannot make Bitcoin miners reject a transaction; it only decides how to interpret one. Rejecting Bitcoin blocks would split Omni nodes from Bitcoin and would not change what an un-upgraded Omni node does. No choice here prevents a split if an old node follows such a message: an un-upgraded node applies a validly authorized message whatever upgraded nodes do. Ignoring limits the split to the case where a legacy-authorized message actually appears, and keeps Bitcoin blocks valid. It also reuses the existing unauthorized-sender path.

**Existing features.** Everything stays as derived from history. Features active at `H_retire - 1` remain active. Inactive and previously deactivated features remain inactive, with their original history. Retirement itself resets nothing.

**Earlier pending activations.** There are none as of this proposal. If one is nevertheless confirmed before `H_retire` and scheduled for a block at or after it, honor it: its feature parameter was already set before retirement, and both old and new nodes then behave the same. Its existing minimum-version check still applies. Maintainers should ask the keyholders not to send any legacy messages after the retirement announcement, and monitor confirmed blocks for them. If one appears, review it jointly before the height. If a pending legacy activation conflicts with a planned code-defined change, both teams must resolve the planned height before releasing.

**Reorgs and RPCs.** A message confirmed below the boundary and later reconfirmed at or above it is evaluated by its new block. The creation RPCs `omni_sendactivation`, `omni_senddeactivation` and `omni_sendalert` (`src/omnicore/rpctx.cpp:2271`, `2337`, `2391`) refuse to create these messages when the next block is at or above `H_retire`. Consensus depends only on the confirming block.

**Alerts.** Retire on-chain alerts completely, including clear-alert messages, since any remaining alert key would still be a privileged sender. Alerts received before `H_retire` remain and expire under the existing rules; a message at or after `H_retire` cannot clear them. Alerts that the node generates itself (sender `omnicore`) remain. Future notices and security advisories are published as signed advisories in both repositories and sent to integrators. A new release may add its own local warning about an upcoming height. After retirement, no external message can force a node to shut down.

**Networks and overrides.** The implementation lands inert on every network. After `H_retire`, command-line allow and ignore options have no effect on these three message types on any network, so they cannot restore key authority. Before `H_retire` they work as today. Regtest gets a regtest-only option to set `H_retire` for tests; mainnet, testnet and signet must not accept such an option. For signet, both codebases set an earlier shared retirement height as a rehearsal, with the same implementation. Testnet and signet retirement heights are agreed separately from mainnet. Until each network reaches its own `H_retire`, that network's current behavior, including Mastercoin Core's test-network steward senders, is unchanged.

The issuer's ability to freeze managed tokens is separate and is not changed.

## 3. Activating future features by height

Each new feature has a feature ID agreed by both implementations, and a per-network compiled entry containing:

- the feature ID and name;
- the enable height, initially `NEVER_ACTIVATED_BLOCK`;
- an optional disable height, initially `NEVER_ACTIVATED_BLOCK`.

A feature scheduled this way is active at block `h` when enable is not `NEVER_ACTIVATED_BLOCK`, `H_retire <= enable <= h`, and, if a disable height is set, `h < disable`. Historical features keep their existing evaluation rules. To disable or re-enable a historical feature after retirement, add a later transition to that feature; do not edit its earlier height. If a feature needs more transitions, use an ordered list. Scheduled heights are set in a separate change from the code that implements the feature, and take effect only through released code. There is no mainnet runtime override. Rescans and reorgs must preserve the compiled heights.

The first candidate is removing the Send-To-Owners fee (#1100), in a separate change, at a height no earlier than `H_retire`. This spec activates nothing.

**Minimum notice.** Proposed: at least **60 days, and at least 8,640 blocks** (60 days at 10-minute blocks), counted from when **both** codebases have published tagged stable releases containing the height and both have announced it. The same minimum applies to `H_retire`. Both conditions must hold when the block arrives; because block arrival varies, choose the height with margin above 8,640 blocks. A release candidate does not start the clock. These times are a release process, not a consensus rule: nodes only check the compiled height.

**Process.**

1. Publish the proposal in both repositories: feature, rule change, and what integrators must do.
2. Agree on the height and test vectors, and run the checks in section 4.
3. Publish tagged releases of both codebases and link them from the same joint announcement.
4. Both maintainer groups use one integrator list: exchanges, wallets, explorers, indexers, custodians and other known node operators. Send each a direct notice with the height, estimated date, minimum versions and action required. Record each as upgraded, upgrade planned, or no response. Publish only aggregate counts unless the integrator agrees otherwise.
5. Track node versions weekly through public peer user agents, and record the integrator confirmations. User agents are self-reported and miss private nodes, so integrator confirmations still matter.
6. Review at 30 days, 14 days and 7 days before the height. If a significant integrator has not upgraded, or either release is missing, follow the delay procedure in section 5. After the height, compare consensus hashes between public nodes of both implementations.

## 4. Cross-implementation lockstep

Omni Core and Mastercoin Core must implement the same rule: same types, same inclusive boundary (`height >= H_retire`), same recorded result, same treatment of earlier messages and alerts, and same future feature IDs and heights. dexx is asked to review the Omni Core side.

**Existing difference.** Mastercoin Core already refuses mainnet activation of features 3 and 9, and Omni Core does not (section 1). This proposal leaves that as is below `H_retire`. Both teams should record it before signing off, and it does not affect the shared vectors unless one of those messages occurs.

**Shared test vector.** Commit a byte-identical JSON file to both repositories. Each entry gives the message type and payload, sender role, confirming height, and expected result: recorded validity, resulting feature state, alert state and shutdown. Include every message type at `H_retire - 1`, `H_retire` and `H_retire + 1`, every sender class, unauthorized senders, overrides, alert clearing, and a future height-defined feature. Use unit tests to feed the exact legacy addresses, which regtest cannot spend from. Have CI check the file's SHA-256 against the agreed value.

**Replay gate.** Before either implementation merges, run both implementations in GitHub Actions on the same regtest block data, with the same regtest retirement height:

1. With no retired messages after the boundary, and no new feature, both upgraded implementations and both pre-change implementations must match at every block.
2. With retired messages before, at and after the boundary, the two upgraded implementations must match each other at every block. All four must match below `H_retire`. Pre-change nodes should diverge after the boundary; the test asserts that this divergence is detected.
3. Compare `omni_getcurrentconsensushash` (`src/omnicore/rpc.cpp:3284-3300`) at every block from before retirement through several blocks after it. That hash covers balances, offers, trades, crowdsales and properties, but not the activation and alert lists directly (`src/omnicore/consensushash.cpp:292-418`). Also compare `omni_getactivations`, the alerts in `omni_getinfo`, and the status of each test transaction, and run transactions that use the affected features.
4. Repeat after restart and full reparse.

Post the exact commits, the vector checksum and the results on both implementation PRs. This regtest result proves only the tested regtest cases. Before the release that sets `H_retire`, also run a full mainnet replay on both release candidates and compare with the pre-change result through the current tip.

## 5. Risks and failure modes

**One codebase ships late.** Merge neither implementation until both pass the replay gate. If both have merged an inert implementation and one cannot release on time, do not set a live height. If the height is already in released code, both teams ship releases that move it to the same later height, well before the original height, and track adoption of those releases. A delay is not free: nodes on the earlier new release still enforce the original height. If the height passes with only one codebase shipped, the two remain identical as long as no legacy message appears and no new height-defined feature activates. Ask keyholders to send nothing, tell integrators to pause affected deposits and withdrawals, and have the late codebase ship as soon as possible. Do not activate new features until both have shipped.

**Un-upgraded nodes after `H_retire`.** If no legacy message is sent, un-upgraded nodes keep the same feature state through `H_retire`. If a previously authorized sender sends an activation or deactivation, un-upgraded nodes apply it and upgraded nodes do not, splitting the Omni layer. A forced-upgrade alert can also shut down un-upgraded nodes. Every new code-defined feature can likewise split nodes that do not support it, and after retirement there is no on-chain mechanism to stop those old nodes. Mitigation is the notice and tracking in section 3, plus monitoring for messages of types 65533–65535. If a split happens, publish an advisory, ask keyholders to stop, ask integrators to halt affected activity, and publish the block at which the states diverged. Do not reverse retirement on upgraded nodes.

**Emergencies without keys.** There is no immediate on-chain deactivation after `H_retire`. This gives up a real capability (`rules.cpp:744-747`). For a fund-affecting bug, both teams coordinate privately, agree on an identical disable height, and publish patched tagged releases and a signed advisory together. Both maintainer groups may shorten the notice for that fix, stating why in the advisory. Until the height, ask integrators to pause the affected feature locally. Never restore key-based activation as an emergency measure.

**Choosing `H_retire`.** Mainnet value: **TBD**. Omni Core and Mastercoin Core maintainers choose one Bitcoin block height that:

- satisfies the minimum notice in section 3 for both tagged stable releases;
- follows a successful signet rehearsal on both codebases;
- avoids, where practical, clustering near other Bitcoin or integrator upgrades;
- has confirmation from every significant known integrator, or a recorded joint decision on any that are missing.

If no agreement is reached, the height stays unset.

## 6. Governance changes

This draft only proposes these edits. If the proposal is accepted, make them together with the implementation.

### `GOVERNANCE.md`

Lines 36-40 currently say:

> New consensus behaviour is developed only on feature branches and ships parked behind activation gates (`NEVER_ACTIVATED_BLOCK` on mainnet until a deliberate, separately approved activation).

Keep this, and clarify line 35-36, "`main` stays consensus-compatible with Omni Core v0.12.0.1 mainnet rules", as applying except for jointly released height-gated changes that Omni Core also ships.

Lines 60-62:

> 5. **Protocol authority changes** (activation / deactivation / alert keys, see below) — height-gated rotation only, per the dedicated section. Never a direct substitution.

Replace with: protocol authority changes are limited to height-gated retirement jointly shipped by Omni Core and Mastercoin Core. No key substitution.

Lines 101-113:

> 1. introduces the successor multisig(s) — thresholded, with seats earned by demonstrated stewardship of the protocol, not by appointment alone;
> 2. sets a future rotation height on mainnet (test networks may rotate immediately);
> 3. ships in a release and takes effect only as nodes upgrade and the height passes.
>
> Until all three steps complete, the historical authority remains exactly as it is. A rotation document, when one is proposed, records the successor addresses, the height, and the rationale in this repository before the release that carries it.

Replace the section "Rotation is height-gated — and why" (lines 93-113), keeping the explanation that historical blocks must not be reinterpreted. The replacement points to this document: no successor keys, one agreed `H_retire`, tagged releases of both codebases, and the legacy authority remains until that height. Mark the power descriptions in lines 76-83 as historical from `H_retire`. Maintainer succession (lines 116-128) is unchanged.

### `doc/mastercoin/authority-rotation.md`

Lines 1-7 describe:

> the height-gated rotation that transfers those authorities from the legacy Omni Foundation sender sets to the fork steward's own sender sets.

Line 47-48:

> A maintained fork needs an authority that is actually held by people who are actually present.

Line 83-85:

> Nodes that do not upgrade keep honoring the legacy sets and will reject the steward's activations after the rotation height, so the rotation height and its release must be coordinated and announced like any other consensus change.

Mark the document as superseded by this one, retaining the description of legacy authorities as historical reference. Retire these sections: "Why rotate" (lines 40-53), including the statement that multisig seats are offered to stewards; "The mechanism: height-gated rotation" (lines 55-85); and "Release checklist" (lines 87-108), which begins by requiring real successor addresses. Keep the statement that the Exodus address confers no authority (lines 36-38).

Also update the rotation entries in `doc/mastercoin/MASTERCOIN-SPEC.md`, `doc/mastercoin/FEATURE-GATES.md`, `doc/mastercoin/REVIVAL-ROADMAP.md`, `doc/mastercoin/README.md` and `README.md`. In the implementation, leave `AUTHORITY_ROTATION_BLOCK` unset on mainnet permanently, or remove the steward path while preserving existing test-network history below retirement.

## 7. Test plan for the implementation PR

1. **Unit tests:** run the shared vector against the authorization checks and handlers on mainnet parameters, with the default unset height (everything unchanged) and with a finite height.
2. **Regtest setup:** connect upgraded Omni Core and Mastercoin Core nodes and pre-change nodes, as in `test/functional/omni_deactivation.py`. Start them with `-omniactivationallowsender=any` and `-omnialertallowsender=any`, and set `H_retire` on upgraded nodes with the regtest-only option.
3. **Before retirement:** activate a feature, deactivate another, and create and clear alerts. Send an activation at `H_retire - 1` whose activation block is after `H_retire`. Leave one alert active across the boundary.
4. **At and after retirement:** at `H_retire`, `H_retire + 1` and later blocks, send every message type, including a MetaDEx deactivation with open trades, alert clearing, and alerts with a high minimum client version. Run the shutdown-alert cases on separate node groups so they do not interrupt the shared replay. Check that nothing changes, trades stay open, and upgraded nodes stay running. Check that the earlier pending activation takes effect on schedule and the earlier alert expires normally.
5. **No overrides after retirement:** repeat with separate upgraded nodes using default options, and use unit tests for the exact mainnet addresses and overrides.
6. **New feature:** set a test feature's compiled height a few blocks after `H_retire` and an optional disable height later. Check the blocks on both sides of each transition.
7. **Restart and reorg:** restart both implementations and run a full reparse. Reorg from above `H_retire` to below it, remove a pre-retirement activation, and mine the same pending message above `H_retire` on the replacement branch. Check that the result depends on the replacement branch and that compiled feature heights remain.
8. **Replay gate:** record the per-block comparisons from section 4, including the expected divergence of pre-change nodes.
9. **RPCs:** the three creation RPCs fail when the next block is at or above `H_retire`. The regtest-only height option is rejected on other networks.
