# Activation runbook — NFTs + delegated issuance (mainnet)

Decision (Antony Vo, repo steward, 2026-12-11): activate Non-Fungible
Tokens (transaction types 5 and 201) and Delegated Issuance (types 73/74)
on the mastercoin-MSC fork. Send To Many (type 7, feature 19) is
explicitly excluded and is not touched by this runbook.

Status: regtest drill completed on branch
`muse/20261211-1548-activation-drill` (job
20261211-1548-muse-mastercoin-activation-drill). The mainnet transactions
in §4 are broadcast later, by Antony, from the re-issued authority
multisig. Nothing in the drill touched mainnet or real keys.

Drill evidence (linux-ci VM guest, 2026-12-12, base `e95926ce4e`):
stock build — `omni_delegation.py`, `omni_nonfungibletokens.py` and
`omni_deactivation.py` all Passed. Drill build (gated regtest variant,
§8) — `omni_activation_drill.py` Passed: before activation a type-73
delegate transaction for a main-ecosystem property was invalid and NFT
issuance/sends were refused (`NFTs not activated`); activation
transactions for features 17, 16 and 20 moved from pending to completed
activations; after activation delegation (add / grant-by-delegate /
remove) and the NFT flow (type-5 issuance, grant, type-5 send, type-201
data) were valid; deactivating feature 17 made delegate transactions
invalid again. Guest logs: `~/activation1548/logs/` (`stock-tests.log`,
`drill-test.log`, `status.txt` = ALL_DONE) on the linux-ci VM.

## 1. What is being activated

All file/line references are to the drill base `e95926ce4e` (`maintained`).

| Feature | ID | Consensus entry flipped | Gates |
|---|---|---|---|
| `FEATURE_NONFUNGIBLE` | 16 | `MSC_NONFUNGIBLE_BLOCK` | tx type 5 (`MSC_TYPE_SEND_NONFUNGIBLE`) and type 201 (`MSC_TYPE_NONFUNGIBLE_DATA`) via the restriction table, `src/omnicore/rules.cpp` `GetRestrictions()` |
| `FEATURE_NFTS` | 20 | `MSC_NFT_BLOCK` | RPC-layer gate checked directly with `IsFeatureActivated(FEATURE_NFTS, …)`: issuing a type-5 (non-fungible) property (`src/omnicore/rpctx.cpp`, `omni_sendissuancemanaged`), `omni_sendnonfungible`, `omni_setnonfungibledata`, and the NFT data-retrieval RPCs in `src/omnicore/rpc.cpp` all refuse with `NFTs not activated` until this feature is live |
| `FEATURE_DELEGATEDISSUANCE` | 17 | `MSC_DELEGATED_ISSUANCE_BLOCK` | tx type 73 (`MSC_TYPE_ADD_DELEGATE`) and type 74 (`MSC_TYPE_REMOVE_DELEGATE`) via the restriction table |
| `FEATURE_NONFUNGIBLE_ISSUER` | 18 | `NONFUNGIBLETOKEN_ISSUER_DATA` | Optional companion: restricts type-201 issuer-data updates to the issuer. Not required for NFTs to work; activate later if wanted |

Feature IDs are defined in `src/omnicore/rules.h`. On mainnet all three
required entries are `NEVER_ACTIVATED_BLOCK` (`INT_MAX`,
`src/omnicore/rules.cpp`, `CMainConsensusParams`): `MSC_NONFUNGIBLE_BLOCK`,
`MSC_DELEGATED_ISSUANCE_BLOCK`, `MSC_NFT_BLOCK`. The feature-20 gate is
easy to miss — activating only feature 16 leaves NFT *transfers* allowed
but NFT *issuance* still refused at the RPC layer, so 16 and 20 are a
pair. (Testnet note: testnet params set `MSC_NFT_BLOCK` to
`NEVER_ACTIVATED_BLOCK` too, while 16/17 are live at block 0 there.)

One consensus subtlety for verification: `IsTransactionTypeAllowed`
(`src/omnicore/rules.cpp`) bypasses the restriction table for
test-ecosystem properties. The gates above therefore bind main-ecosystem
properties — which is what mainnet usage is — and the drill proves the
gate with a main-ecosystem property for exactly this reason.

## 2. How an activation takes effect

* An activation is an Omni transaction of type **65534**
  (`OMNICORE_MESSAGE_TYPE_ACTIVATION`, `src/omnicore/omnicore.h`; the
  payload version field is 65535, and 65535 is also the *alert* message
  type — do not confuse them). Deactivation is type 65533.
* Payload (`CreatePayload_ActivateFeature`,
  `src/omnicore/createpayload.cpp`), all big-endian, 12 bytes:
  `version:uint16=65535 || type:uint16=65534 || featureId:uint16 ||
  activationBlock:uint32 || minClientVersion:uint32`.
* The sender must be authorized: `CheckActivationAuthorization`
  (`src/omnicore/activation.cpp`). On mainnet the code currently honors
  only the two legacy Omni Foundation multisigs (4-of-5
  `3Fc5gWzEQh1YGeqVXH6E4GDEGgbZJREJQ3`, 3-of-3
  `33jx18123xJS59hnHwCgsr6zvYPfiCussh`), plus anything added with
  `-omniactivationallowsender`. An activation from any other sender is
  silently ignored by every node.
* `ActivateFeature` (`src/omnicore/rules.cpp`) refuses the activation if
  the activation block is outside the notice window
  `[txBlock + MIN_ACTIVATION_BLOCKS, txBlock + MAX_ACTIVATION_BLOCKS]`
  — on mainnet **2048 to 12288 blocks** (~2 to ~12 weeks) — or if the
  feature is already live. Otherwise it records a pending activation and
  flips the consensus entry in-memory at the activation block;
  `omni_getactivations` then lists it under `completedactivations`.
* If `minClientVersion` exceeds a client's `OMNICORE_VERSION`, that
  client warns and shuts down at the activation block. The feature code
  itself is present in the v0.12.0.1 line (`OMNICORE_VERSION` =
  120000001), so the runbook uses `minClientVersion = 0` (no forced
  shutdown) — see §4.

## 3. Preconditions (all must hold before broadcasting)

1. **Authority rotation has landed.** The re-issued authority multisig
   address must be added to the whitelist in
   `CheckActivationAuthorization` (and the deactivation multisig to
   `CheckDeactivationAuthorization`) in `src/omnicore/activation.cpp`,
   shipped in a release, and that release must be the one the network
   actually runs. Until then only the legacy multisigs above can
   activate anything. The new activation multisig replaces
   `3Fc5gWzEQh1YGeqVXH6E4GDEGgbZJREJQ3` / `33jx18123xJS59hnHwCgsr6zvYPfiCussh`;
   the new deactivation multisig replaces
   `34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD`.
2. Node operators (exchanges, explorers, indexers) are on the
   rotation release or any v0.12.0.1-line build (the feature code is
   already in it; only the gate entries are closed).
3. The activation block is chosen per §5 and announced publicly with
   the feature IDs, so operators can watch `omni_getactivations`.
4. The multisig holds a small BTC UTXO for fees, and the signing
   ceremony for the three transactions in §4 is rehearsed on regtest
   with the same tooling (the drill used `omni_sendactivation` with
   `-omniactivationallowsender=any`; on mainnet the sender check is the
   multisig whitelist, no flag).
5. A pre-activation `omni_getconsensushash` is recorded for the
   post-activation continuity check in §6.

## 4. The activation transactions (unsigned templates)

One transaction per feature, all from the (rotated) activation multisig
address, each via:

```
omni_sendactivation "<activation-multisig-address>" <featureId> <activationBlock> 0
```

Raw payloads (the 12-byte `CreatePayload_ActivateFeature` output, for
assembly with any Class C / OP_RETURN tooling, e.g.
`omni_createrawtx_opreturn`), shown for activation block **925000**
(`0x000E1D48`) and `minClientVersion = 0` — substitute the chosen block
(big-endian uint32, bytes 7–10) before signing:

| Feature | Payload hex |
|---|---|
| 16 Non-Fungible Tokens | `fffffffe0010000e1d4800000000` |
| 20 NFT transactions (issuance gate) | `fffffffe0014000e1d4800000000` |
| 17 Delegated Issuance | `fffffffe0011000e1d4800000000` |

Broadcast order does not matter; the three transactions may be broadcast
back-to-back and may share one activation block. Do not broadcast any
transaction for feature 19 (Send To Many).

## 5. Choosing the activation block

* Read the current height `H` at broadcast time. The activation block
  must satisfy `H_mined + 2048 <= block <= H_mined + 12288`, where
  `H_mined` is the height of the block that mines each activation
  transaction. Broadcast promptly after choosing, and re-check the
  window if a transaction sits unmined.
* Recommended: pick a round block about **4–6 weeks out** (4 weeks ≈
  block +4032, 6 weeks ≈ +6048), comfortably inside the window, and use
  the **same block for all three features** so the network flips once.
* Announce the block, the feature IDs (16, 20, 17) and the payload
  hashes as soon as the transactions confirm.

## 6. Post-activation verification

1. Before the activation block: `omni_getactivations` shows all three
   under `pendingactivations` with the chosen block.
2. At/after the activation block: all three appear under
   `completedactivations`; `omni_getconsensushash` continues to match
   across independent nodes (compare against the §3.5 recording and a
   second node/explorer).
3. Delegated issuance smoke test: a volunteer issuer runs
   `omni_sendissuancemanaged`, then `omni_sendadddelegate`; check
   `omni_gettransaction` reports `valid: true` and `omni_getproperty`
   shows the delegate; a grant by the delegate is `valid: true`;
   `omni_sendremovedelegate` restores `delegate: ""`.
4. NFT smoke test: `omni_sendissuancemanaged` with type 5 no longer
   returns `NFTs not activated`; grant a range, `omni_sendnonfungible`
   a sub-range, and confirm `omni_getnonfungibletokens` /
   `omni_getnonfungibletokenranges` reflect the move; set holder data
   with a type-201 transaction and read it back with
   `omni_getnonfungibletokendata`.
5. Explorer check: the activation transactions and the smoke-test
   transactions show as valid Omni transactions on the public explorer,
   and the explorer's activation list shows features 16, 20 and 17
   completed at the announced block.
6. Negative check: a type-7 (Send To Many) transaction must still be
   invalid — feature 19 was not part of this activation.

## 7. Deactivation / rollback

* Deactivation is type 65533, payload
  `version:uint16=65535 || type:uint16=65533 || featureId:uint16`
  (6 bytes; e.g. feature 17: `fffffffd0011`), sent via
  `omni_senddeactivation "<deactivation-multisig-address>" <featureId>`
  from the (rotated) deactivation authority
  (`CheckDeactivationAuthorization`). It takes effect **immediately**
  in the block that mines it — there is no notice window.
* Effect: new transactions of the gated types become invalid again.
  State already created (NFT ranges and their data, a recorded delegate)
  is *not* rolled back or deleted; it is frozen — NFT sends and delegate
  grants stop validating until re-activation.
* Re-activation is a fresh §4 activation transaction and must again
  satisfy the 2048–12288 notice window.
* Deactivation is an emergency brake (e.g. a consensus bug in the newly
  live code paths), not an undo: transactions already processed remain
  processed on every node.

## 8. Drill notes (regtest, 2026-12-11/12)

* Stock regtest pre-activates features 16, 17 and 20 at block 0
  (`CRegTestConsensusParams`), so a stock-regtest activation transaction
  for them is refused as already live (`ActivateFeature`: "refused as
  the feature is already live"). The drill therefore used a drill-only
  regtest variant on this branch — the three entries start at
  `NEVER_ACTIVATED_BLOCK`, mirroring mainnet — in
  `src/omnicore/rules.cpp`. That variant must never be merged to
  `maintained`: stock functional tests rely on the pre-activated
  regtest parameters.
* Drill test: `test/functional/omni_activation_drill.py` proves both
  sides of each gate (invalid/refused before, valid after, invalid
  again after deactivating feature 17), using a main-ecosystem property
  so the test-ecosystem bypass in `IsTransactionTypeAllowed` cannot
  mask the gate.
* Regtest notice window is 5–10 blocks (`MIN_ACTIVATION_BLOCKS = 5`,
  `MAX_ACTIVATION_BLOCKS = 10`), which is why the drill activates at
  `height + 8`.
