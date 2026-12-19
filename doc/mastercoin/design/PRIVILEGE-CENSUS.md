# Privilege Census — every privileged operation (holder-harm inventory row 1)

**Status:** read-only source audit, 19 Dec 2026. No source changes were made
for this census and no finding is fixed here. QA owner: Muse — this document
does not declare itself QA-passed. Merge authority: lead maintainer only.
Companion: `HOLDER-HARM.md` row 1 (Theft — someone takes the backing bitcoin),
whose claim this census makes mechanically checkable.

**Bottom line:** the row-1 claim ("there is nothing pooled to take: no admin
keys, no operator-held funds, no freeze, seize, or clawback function, no
upgrade switch") is **contradicted on both audited surfaces** — see the (c)
findings immediately below and the per-conjunct verdict in §6. Draft PR #416
(force-exit) does not remediate any live (c) surface and adds new ones; its
holder-mandatory vault construction is real in its script model but the module
is unwired.

## Surfaces, scope, and how to read this document

- **MAIN:** `origin/main` @ `ba4258bc23258e1c7a882ded966c46ccba868f83`
- **PR416:** draft PR #416 head `origin/muse/20261217-306-force-exit-build`
  @ `c8ffc66d40a6e24107f383996c47becc4fd0feec` ("feat(shielded): implement
  shielded BTC pool force-exit (issue #306)", base `main`, draft). This census
  covers what will ship if #416 merges, not only what has shipped; surfaces are
  reported separately wherever they differ (§5).

**Scope:** `rust/crates/mastercoin-shielded`; the other `rust/crates/*` that
touch funds or keys (`mastercoin-wire`, `mastercoin-tx`, `mastercoin-swap`,
`mastercoin-escrow`, `mastercoin-sponsor`, `mastercoin-indexer`,
`mastercoin-proxy`, `mastercoin-issuer`, `mastercoin-mcp`,
`mastercoin-desktop`, `mastercoin-mobile-ffi`); and `src/omnicore` (C++),
including `src/omnicore/qsb`. Release workflows were censused as supply-chain
surface. File:line citations are at MAIN unless marked `@PR416`; where lanes
verified both refs identical, the citation holds for both.

**Classes:**

- **(a) holder-authorized only** — cannot act without the holder's own proof
  (Bitcoin input spend, note spending key / proof, pre-signed branch).
- **(b) operator-reachable, cannot move, mint, freeze, or devalue holder
  funds** — the power it *does* have is named (liveness, ordering, censorship,
  delay, privacy/metadata, fees-by-terms, DoS, local-view distortion).
- **(c) genuinely privileged** — can move, mint, burn, freeze, seize, or
  devalue holder funds, spend pooled funds, or change the rules under existing
  holders, without each affected holder's proof.

Three kinds of authority are distinguished throughout, because they answer
different "who must I trust" questions: **on-chain / protocol authority**
(a special address or role that consensus itself honours), **pool / bridge
authority** (a service that other people's value flows through), and
**local-process authority** (whoever controls a daemon process, RPC endpoint,
token file, or wallet file controls that installation's funds). A (c) in the
third kind does not let a remote stranger steal; it means the software, as
wired, gives a token/process holder custodian-equivalent power, which is
exactly what "non-custodial: no admin keys" denies. Two further qualifiers
are always stated where they apply: **coded vs activated** (consensus code
parked at `NEVER_ACTIVATED_BLOCK` on mainnet is one activation away from
live), and **wired vs modelled / reference-only** (library code with no
production caller today). Duplicate sightings of one power at several layers
(Rust payload builder, indexer mirror, C++ consensus) are counted **once**,
under the layer that actually moves value (§2). Every lane finding, including
those grouped in §1–§4, is preserved verbatim in Appendix A so a reviewer can
check that nothing was dropped in grouping.

---

## 1. (c) Genuinely privileged operations — FINDINGS

Thirty surviving (c) items: twenty-four on both surfaces (C1–C24), two
MAIN-only reference-implementation items (C25–C26), and four PR416-only items
(C27–C30, two of them modelled-and-unwired). Each item names who can invoke
it, on whose funds, and under what conditions. Nothing here is fixed by this
document.

#### C1. POST /v2/pegin apply_pegin_inner/process_pegin

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-shielded/src/pool_server.rs:306,1423`
- **Who can invoke it:** pool admin Bearer holder (bridge process, l1_bridge.rs:291 pool_admin_token_hex, bridge bin:138)
- **Whose funds / rules:** all shielded pool holders devalued
- **Minimal reproduction of the power:** admin/token holder submits commitment+note_pk+envelope for own note_sk/blinding; reopened body checks bearer+33B+on-curve only (:313) then WAL+append (:329-335), no L1/deposit/range/asset proof; then holder-proved M2 spend/exit against unbacked note drains pooled backing. Critic confirms.

#### C2. flush_epoch/process_epoch_flush force

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-shielded/src/pool_server.rs:433,1651`
- **Who can invoke it:** pool admin Bearer
- **Whose funds / rules:** shielded swap claimants/holders
- **Minimal reproduction of the power:** admin repeatedly POST /v2/epoch/flush force:true; reopened flush clones possibly-empty pending and increments epoch, force bypasses min_batch :1658, no non-empty guard; epoch runs past swap refund_epoch (:615,680), claim window voided, anyone triggers precommitted refund. Test tor_operators_and_epoch_policy_e2e.rs:226 asserts 0-pending force advances epoch.

#### C3. sign_checkpoint/verify_quorum/QuorumCoordinator::collect_checkpoint

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-shielded/src/operator.rs:59,121,297,387`
- **Who can invoke it:** operator Bearer holder; coordinator holding ALL operator bearer_token_hex (OperatorEndpoint:355)
- **Whose funds / rules:** consumers of checkpoints/pegouts relying on state_root
- **Minimal reproduction of the power:** bearer/coordinator supplies arbitrary (pool_id,epoch,state_root); reopened sign_checkpoint signs ctx unconditionally after bearer/len, verify_quorum:59-85 only counts valid Schnorrs from configured pubkeys, no state/WAL/tx verification anywhere; manufactured quorum attests false root.

#### C4. pub ShieldedPoolState fields/state Arc<Mutex> + replay_from_wal unkeyed sha256 WAL

- **Surface:** MAIN+PR416 (local-process)
- **Location:** `rust/crates/mastercoin-shielded/src/pool_server.rs:192,716,820 + wal.rs:100`
- **Who can invoke it:** local pool process/embedder/WAL-file writer
- **Whose funds / rules:** all pool holders
- **Minimal reproduction of the power:** reopened pub notes/nullifiers/epoch/latest_checkpoint/swaps :193-206 and wal digest=sha256(payload) unkeyed; direct mutation or forged WAL pegin replays as mint (apply_pegin_inner), epoch records need contiguous+recomputed root, attestations decoded never quorum-verified :770-795; restart pool on forged history. Local, not remote.

#### C5. register_pegin_intent/register_btc_deposit_address

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-shielded/src/l1_bridge.rs:511,524`
- **Who can invoke it:** local bridge operator (pub fn, CLI --btc-deposit/--omni-intent)
- **Whose funds / rules:** future L1 depositors
- **Minimal reproduction of the power:** reopened bodies are bare BTreeMap insert/overwrite with no sender-ownership signature; operator maps victim L1 sender/deposit address to own HybridShieldedAddress, next confirmed deposit mints shielded claim to operator.

#### C6. OmniRpcClient::omni_send/send_to_address_btc, peg_address plain String

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-shielded/src/l1_bridge.rs:201,219,292`
- **Who can invoke it:** holder of omnicored RPC+auth for wallet holding peg reserve
- **Whose funds / rules:** all shielded holders backed by peg reserve
- **Minimal reproduction of the power:** reopened omni_send/sendtoaddress check only string safety/amount<=21M; RPC holder broadcasts arbitrary Omni/BTC from peg_address to self, draining reserve. No multisig/threshold in l1_bridge (2-of-3 at :11 is doc comment on external wallet).

#### C7. queue_pegout/queue_pegout_at_epoch

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-shielded/src/l1_bridge.rs:717,723`
- **Who can invoke it:** local/in-process bridge caller
- **Whose funds / rules:** peg reserve / all shielded holders
- **Minimal reproduction of the power:** reopened push+save_state only, no burn/nullifier proof parameter despite verified comment; operator queues PendingPegout{self,arbitrary amount}, flush_pegouts pays from reserve.

#### C8. frozen_exit_addresses in flush_pegouts_for_epoch

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-shielded/src/l1_bridge.rs:305,743`
- **Who can invoke it:** bridge operator (pub BTreeSet, no issuer auth check in scope)
- **Whose funds / rules:** named pegout holder
- **Minimal reproduction of the power:** reopened flush diverts mature exits to blocked vec, NOT requeued, save_state dequeues before broadcast; operator lists victim exit_address, exit indefinitely frozen/lost if caller drops blocked, funds remain in reserve. Exit-address freeze, not note freeze.

#### C9. save_state/load/parse_and_verify_bridge_state unkeyed SHA256

- **Surface:** MAIN+PR416 (local)
- **Location:** `rust/crates/mastercoin-shielded/src/l1_bridge.rs:377,441,832`
- **Who can invoke it:** state-file writer/local process
- **Whose funds / rules:** depositors/pegout holders/reserve
- **Minimal reproduction of the power:** reopened digest=sha256(payload); file holder edits minted_txids (double-mint), pending_pegouts (inject/redirect/delete), cursor/block_hashes, recomputes digest, load trusts it. 0600 only mitigates other local users.

#### C10. wallet Bearer sole auth: POST /wallet/send

- **Surface:** MAIN+PR416 (local-custodial)
- **Location:** `rust/crates/mastercoin-shielded/src/wallet_daemon.rs:1886,2115,2418,2440`
- **Who can invoke it:** cover, /export-seed, /restore
- **Whose funds / rules:** 32B wallet token holder / local process (+desktop proxy + MCP, see below)
- **Minimal reproduction of the power:** wallet holder's shielded funds|REPRO: reopened ct_eq bearer :1902 sole auth, confirm:true self-asserted; token holder sends any note via stored note_sk (:1045-1136), exports plaintext recovery_code+seed_hex :2430-2437, or restore overwrites all keys/clears notes/persistent MCW1. No per-tx holder signature. Underlying pool transfer is (a), API is custodial (c-local). Non-loopback bind/plain HTTP aggravates.

#### C11. desktop /api/v1/shielded/send

- **Surface:** MAIN+PR416 (local)
- **Location:** `rust/crates/mastercoin-desktop/src/lib.rs:450,477,492,1830,1954,2121,2151`
- **Who can invoke it:** export-seed
- **Whose funds / rules:** restore and /api/v1/qsb/create
- **Minimal reproduction of the power:** fund|spend|backup|any local loopback caller passing Host/Origin checks (no desktop bearer/session)|shielded wallet + QSB/daemon wallet BTC|REPRO: reopened dispatch :460-500 proxies with server-side Bearer :2239; send has no confirm/passphrase, export/restore confirm booleans only, QSB fund confirm+>=0.0003 no cap, spend no confirm, backupwallet to caller path. Local caller drains/exports/replaces wallet.

#### C12. MCP getnewaddress/createqsbaddress, qsb_fund_address, shielded_send_private

- **Surface:** MAIN+PR416 (local/agent)
- **Location:** `rust/crates/mastercoin-mcp/src/lib.rs:794,843,852,1266 + approval_audit.rs:120,164`
- **Who can invoke it:** MCP agent (stdio, self-configured actor strings, confirm=true agent supplies)
- **Whose funds / rules:** daemon wallet BTC (0.00035..0.1/fund), shielded funds (no cap)
- **Minimal reproduction of the power:** reopened dry-run gates :935,1365 agent-supplied; gates are network/allow_mainnet fence (launch flag) + shape-validated self-asserted principal + audit record, no human holder proof. Agent generates wallet keys unlimited, funds QSB, sends shielded to chosen recipient.

#### C13. QSB RPCs create/fund/register/createqsbspend (ENABLE_WALLET)

- **Surface:** MAIN+PR416 (local)
- **Location:** `src/omnicore/qsb/qsb_rpc.cpp:185,329,645,833,958,1178`
- **Who can invoke it:** any omnicored RPC caller + unlocked wallet
- **Whose funds / rules:** daemon/QSB wallet BTC
- **Minimal reproduction of the power:** critic-new, reopened createqsbspend :329 auto-signs helpers to arbitrary destination with allow_reuse/allow_unsolved_template prod-reachable (default false), fund moves wallet BTC; proof = RPC access+EnsureWalletIsUnlocked only, no per-tx passphrase. exportqsbgrind is (b) zero-secret :955-966. Closes lanes' QSB unresolved gap.

#### C14. HORS preimage custody/GenerateHORSKeyMaterial(seed_entropy)

- **Surface:** MAIN+PR416 (local,conditional)
- **Location:** `src/omnicore/qsb/qsb_wallet.cpp:317-323,162 + qsb_pregen_pool.cpp:186-254`
- **Who can invoke it:** wallet.dat reader / embedder setting seed_entropy!=0
- **Whose funds / rules:** QSB holders
- **Minimal reproduction of the power:** reopened preimages plain-assign if wallet unencrypted :323, integrity tag unkeyed, seed_entropy!=0 uses DeriveTestBytes SHA256(uint64) brute-forceable, =0 (prod default pool.h:56) uses GetStrongRandBytes; no RPC setter found. Unencrypted wallet read = QSB spend; test-KDF compiled in.

#### C15. Grant/ChangeIssuer/Enable+DisableFreezing/Freeze/Unfreeze/Add+RemoveDelegate

- **Surface:** MAIN+PR416 (on-chain, managed properties only)
- **Location:** `src/omnicore/tx.cpp:2789 Tx55,2978 Tx70,3063 Tx71,3122 Tx72,3168 Tx185,3232 Tx186,3296 Tx73,3359 Tx74`
- **Who can invoke it:** managed-property issuer OR delegate as BTC sender (RPC rpctx.cpp:1364,1928 RequireTokenIssuer/Delegate; Rust wire payload.rs:29-45 and indexer state.rs:955ff are construction/mirror, count once)
- **Whose funds / rules:** existing holders of that managed property
- **Minimal reproduction of the power:** reopened C++ Grant :2820 manual+not-peg, authorized iff delegate-if-set else issuer :2830-2846, mints arbitrary to receiver :2880 cap MAX_INT_8_BYTES diluting holders; Freeze :3198-3226 same auth+freezing-enabled, blocks victim spends (balance stays, not seized); Enable arms freeze (wait if FREEZENOTICE), ChangeIssuer transfers all powers, AddDelegate installs grant/freeze delegate without holder/delegate consent. No affected-holder proof. BOUND: OMNI property1 manual=false (dbspinfo.cpp:157-171,29) so NOT grant/freeze-able.

#### C16. Activation/Deactivation

- **Surface:** MAIN+PR416 (on-chain)
- **Location:** `src/omnicore/tx.cpp:3524 Tx65533,3567 Tx65534 + activation.cpp:165,242,28-35 + rules.cpp:240,285,627,742`
- **Who can invoke it:** hardcoded multisig senders: legacy activation 3Fc5gW 4-of-5 / 33jx18 3-of-3, deactivation 34kwkVR 3-of-5; steward placeholders 34jt4z/3Gm8u5 post-rotation
- **Whose funds / rules:** all holders/traders under consensus
- **Minimal reproduction of the power:** reopened Check*Authorization in tx.cpp :3537,3580; activation schedules any FEATURE_* (2048-12288 blk notice, min-version shutdown), retired BETTING/FEES refused mainnet; deactivation immediate, METADEX/TRADEALLPAIRS force-cancels all resting orders METADEX_RESERVE->BALANCE mdex.cpp:684 without trader proof. Mainnet AUTHORITY_ROTATION_BLOCK=NEVER so legacy live; test/signet/regtest rotation=0 so PLACEHOLDER steward addresses live there; future binary setting height transfers power. This is the upgrade switch.

#### C17. CloseCrowdsale/crowdsale expiry

- **Surface:** MAIN+PR416 (on-chain)
- **Location:** `src/omnicore/tx.cpp:2587 Tx53 + sp.cpp:417`
- **Who can invoke it:** issuer (my_crowds keyed by sender) / protocol at deadline
- **Whose funds / rules:** participants/holders
- **Minimal reproduction of the power:** reopened issuer closes early, mints missed issuer bonus update_tally_map(sp.issuer,missedTokens) :2642; expiry auto-mints same :444-456. Terms fixed at Tx51, no fresh holder proof.

#### C18. Dev OMNI vesting calculate_and_update_devmsc

- **Surface:** MAIN+PR416 (on-chain, automatic)
- **Location:** `src/omnicore/omnicore.cpp:99,112,577`
- **Who can invoke it:** protocol every block (miner nTime), beneficiary hardcoded 1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P
- **Whose funds / rules:** all OMNI holders diluted
- **Minimal reproduction of the power:** reopened update_tally_map(exodus,OMNI,exodus_delta) :602 up to all_reward=5631623576222, -disabledevmsc regtest-only :580. No holder proof/vote.

#### C19. IssueAgainstBond/PriceAttestation/OracleSetUpdate

- **Surface:** MAIN+PR416 (on-chain, FEATURE_PEGGED=NEVER mainnet, live if activated/test)
- **Location:** `src/omnicore/tx.cpp:3725 Tx58,3969 Tx61,4080 Tx62 + peg.cpp:346`
- **Who can invoke it:** peg issuer-or-delegate; issuer-chosen oracle set
- **Whose funds / rules:** peg holders + bond depositors (pooled BOND_RESERVE)
- **Minimal reproduction of the power:** reopened Tx58 auth issuer||delegate :3736 mints to sender against pooled bond subject to backing checks; Tx61 sender in sp.oracles, threshold-median drives issuance/redemption/breaker—colluding threshold devalues; Tx62 issuer-or-delegate :4092 replaces set/threshold after withdraw-delay timelock peg.cpp:347. No holder proof per action. NOTE indexer mirror diverges: instant+issuer-only (see FINAL-B divergence).

#### C20. GaslessRelay hot sponsor_key, unauth HTTP prepare/finalize

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-sponsor/src/relay.rs:499,server.rs:73,policy.rs:14,53 + ratchet.rs:79`
- **Who can invoke it:** any caller reaching listen addr (default 127.0.0.1:8090); process holder
- **Whose funds / rules:** pooled sponsor BTC (operator's own pool; users protected by vin0 check)
- **Minimal reproduction of the power:** grep Authorization in sponsor server.rs =0 (verified); auto-signs vin[1] for policy-passing requests up to 5000sat/tx, 500k/epoch, broadcast on finalize; process/root-WIF compromise drains all ratchet-derived pool. Sponsor cannot redirect user's Omni send (finalize unchanged-skeleton+vin0 verify, FINAL-A).

#### C21. escrow draft 3of5 hardcoded aux 031b84c5..078f/03462779..5b0b

- **Surface:** MAIN+PR416 (conditional)
- **Location:** `rust/crates/mastercoin-sponsor/src/server.rs:916-953`
- **Who can invoke it:** unknown aux key holders + any 1 participant
- **Whose funds / rules:** anyone funding draft address
- **Minimal reproduction of the power:** reopened aux constants, caller cannot supply, only occurrence in repo; critic ruled out small scalars 1..20 only. IF funded as-is, aux+1 reaches 3-of-5 and can seize; without aux keys dispute path 2<3 deadlocks. Draft tx is unsigned sample—conditional on funding.

#### C22. escrow finalize/build_settlement_leg arbitrary recipient

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-escrow/src/flow.rs:588-720,517 + multisig.rs:258-345`
- **Who can invoke it:** any quorum (agent+buyer or agent+seller 2-of-3; 3-of-5 trio)
- **Whose funds / rules:** non-signing counterparty's escrowed funds
- **Minimal reproduction of the power:** redeemScript constrains signers not destination; finalize accepts arbitrary SettlementLeg recipient/amount, agent_fee leg from terms. Inherent arbitration: arbiter+one side pays anyone, other side no consent. Single agent alone cannot (FINAL-A).

#### C23. DLC oracle attestation/quorum, extract_equivocated_oracle_key

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-escrow/src/dlc.rs:471,598,663,894`
- **Who can invoke it:** oracle(s) t-of-n (threshold>=1, warning advisory only)
- **Whose funds / rules:** both DLC parties' 2-of-2 collateral
- **Minimal reproduction of the power:** reopened sign/verify; oracle chooses which pre-agreed CET executes (false outcome devalues loser, cannot redirect to self—recipients fixed), equivocation on same nonce leaks oracle_sk to anyone who can forge outcomes. Pre-consent at setup, no party proof at attestation.

#### C24. MoneroAdapterLeg build_refund sweep_all + claim open_wallet fallback

- **Surface:** MAIN+PR416
- **Location:** `rust/crates/mastercoin-swap/src/monero_leg.rs:729-795 + live.rs:327`
- **Who can invoke it:** controller of monero-wallet-rpc/active wallet
- **Whose funds / rules:** entire open RPC wallet (may exceed swap lock)
- **Minimal reproduction of the power:** reopened build_refund :786-793 sweep_all(refund_dest) zero checks; claim verifies derived key first (so claim leg (a)) but generate_from_keys failure falls back open_wallet(filename) :758-775 then sweep_all—wrong pre-existing wallet swept. Refund has no timelock/secret/amount check in code.

#### C25. deposit-only settle_bundle check_bundle_against_registry

- **Surface:** MAIN only (reference-only, no prod caller)
- **Location:** `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:165`
- **Who can invoke it:** anyone proposing bundle + settler who settles
- **Whose funds / rules:** that registry universe's holders
- **Minimal reproduction of the power:** inputs-empty bundle needs no sig, conservation vs self-asserted public_deposit_amount, registry only enforces L1DepositId single-use/Some-iff>0, never verifies L1 tx exists/pays/amount. Critic confirms local-API (c), refutes live-network reading: grep MAIN settle callers = wire tests + lib export only.

#### C26. rollback_to/from_bytes snapshot

- **Surface:** MAIN only (local, reference-only)
- **Location:** `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:236,279,311`
- **Who can invoke it:** &mut registry holder / snapshot supplier
- **Whose funds / rules:** same registry holders
- **Minimal reproduction of the power:** reopened rollback truncates journal, clears/rebuilds spent_nullifiers/used_leaves/used_l1_deposits/anchors resurrecting spent state (WOTS reuse collapse warned :37-42); snapshot magic-only unauthenticated. No production caller.

#### C27. scan cursor regression (tests/bridge_min_conf_rescan.rs deleted)

- **Surface:** PR416 only
- **Location:** `rust/crates/mastercoin-shielded/src/l1_bridge.rs:604 vs MAIN:601-612`
- **Who can invoke it:** depositor harmed; operator setting min_conf>1 triggers
- **Whose funds / rules:** depositor's BTC/Omni locked at peg_address
- **Minimal reproduction of the power:** verified diff removes scan_to=tip+1-required_confs + #375 comment; PR416 loops scan_from..=tip, inner skips confs<min, per-block last_scanned_height+save_state passes skipped blocks forever—no note minted, manual rollback only. Freeze/lock, not operator theft directly.

#### C28. verify_with_openings/verify_public_authorization after prf_seed_hash+L1DepositId+settlement deletion (1167 lines, lib.rs)

- **Surface:** PR416 only
- **Location:** `rust/crates/mastercoin-wire/src/shielded_v3.rs:112,580,737,759`
- **Who can invoke it:** note holder/any settler at a consumer relying on these verifiers
- **Whose funds / rules:** all v3 holders devalued
- **Minimal reproduction of the power:** reopened PR416 verify derives nullifier from free spender prf_seed :790 with no bound prf_seed_hash comparison (MAIN :123,270,861) and no L1DepositId/registry (grep MAIN hits vs PR416 ZERO verified); same note re-spent with fresh seed->fresh nullifier, same public_deposit replayed. verify_public_authorization explicitly not a settlement gate (fabricated nullifier passes). No replacement in PR416 scope (whole-repo name grep 0).

#### C29. verify_spend bool/count + Exposure/plan_rotation intra-epoch

- **Surface:** PR416 only (modelled, unwired)
- **Location:** `rust/crates/mastercoin-shielded/src/force_exit.rs:471,737,763`
- **Who can invoke it:** previous holder + 2 operators (or prev holder alone post-CLTV)
- **Whose funds / rules:** transferee's vault backing
- **Minimal reproduction of the power:** reopened verify_spend trusts holder_signs:bool+operator_signers:usize; until rotation spends old UTXO+6 confs (:99) old key is script holder, prev+2ops cooperative or prev alone with old preimage steals backing; current holder proof not required. QUALIFIER: real P2WSH CHECKSIG would be L1-enforced if funded; module has no prod caller (lib.rs:31+3 tests), live bridge remains peg_address custody.

#### C30. QuorumCheckpoint Vec/wallet_verify_binding/accept_note

- **Surface:** PR416 only (modelled, unwired)
- **Location:** `rust/crates/mastercoin-shielded/src/force_exit.rs:1046,1076,1149`
- **Who can invoke it:** anyone constructing checkpoint; 2 real operators likewise
- **Whose funds / rules:** wallet accepting note
- **Minimal reproduction of the power:** reopened signer_pubkeys bare Vec, verify counts >=2 matching public expected pubkeys, comment :1049 production replaces, no signature verification; forged checkpoint+self-built root+caller vault_unspent bool (no funded-amount check) makes wallet accept unbacked/mis-issued note. Unwired as above.

## 2. Claims checked and not sustained as (c)

Three lane claims were reopened by the adversarial pass and are **not**
counted as consensus (c). They are recorded so the correction is auditable.

- **FINAL-C-REFUTED** (`rust/crates/mastercoin-wire/src/payload.rs:82 Type11 SavingsCompromised`): DEAD on consensus|—|Verified git grep Savings src/omnicore = omnicore.h:60-61 enum + tx.cpp:52-53 names only, no logicMath/interpretPacket case (case list :1435-1545 reopened), falls through rejected; indexer not-yet-indexed. Rust payload definition alone moves nothing. Revive only if C++ handler lands.

- **FINAL-C-REFUTED-AS-STATED** (`rust/crates/mastercoin-indexer/src/state.rs:1774 BondWithdraw issuer`): consensus is (a), mirror diverges|—|Reopened C++ tx.cpp:3873 keyed (property,sender), GetPegBondTranche(sender)>=amount, execute pays min(request,excess,own tranche)—holder own-tranche (a). Indexer requires issuer==sender and withdraws pooled reserve = (c)-in-mirror/divergence (FINAL-B), not a consensus issuer drain.

- **FINAL-C-DEDUPED** (`rust wire payload.rs:29-52, indexer state.rs:955ff, issuer ops.rs/main.rs:82 WIF, tx main.rs:702`): Rust issuer/feature/peg construction+mirrors|—|encode()/indexer-apply/Rust builders move nothing on-chain; (c) counted ONCE under C++ issuer/activation/peg above. Rust layers = (b) construction/mirror + argv WIF exposure. Likewise lanes' Revoke Tx56 is (a) sender-own burn both C++ :2969 and indexer :1053, never (c).

## 3. (b) Operator-reachable powers that cannot move holder funds

The inventory's honesty depends on these being on the record. None of the
powers below can spend, mint, freeze-at-consensus, or redirect a verified
output; what each *can* do — delay, censor, order, observe, degrade, or
distort a local view — is stated.

### pool/bridge/operator liveness+censorship+ordering+privacy (MAIN+PR416)

- **Anchors:** `pool_server.rs:210,347,880,939,1053-1243,1468; operator.rs:88,271; l1_bridge.rs:324,534,562,743`
- pool is sole orderer: can delay/withhold flush, censor/refuse, drop pending on restart (no cancel endpoint, queue memory-only), config min_batch/interval/batch_only/allowed_assets/ring/quorum at restart only (removing asset = freeze-by-reconfiguration, state_root :244 does not commit assets/ring/policy), shuffle staged batch; operator withholding signature fails quorum/flush; bridge can delay/omit pegins/pegouts, reorder/split (sum preserved), pace. CANNOT spend/decrypt/redirect verified outputs. Pool sees all metadata incl plaintext exits/IP/timing; unauth GET /v2/status|notes|checkpoint|swap/<id> and /health expose commitments/envelopes/nullifiers/locks/pubkeys. Timing caps/pads timing.rs:239 shed 503/degrade privacy. MSC1 wal.rs:37 codec + wire script.rs:274 checkpoint tx carry no sender auth—consumers trusting any anchor misled.

### wallet view/read/argv powers (MAIN+PR416)

- **Anchors:** `wallet_daemon.rs:298,1910,2032,2093,2218; wallet_store.rs:104; subaddress.rs:676; bins shielded-{wallet,pool,operator,bridge}.rs`
- Auditor/Subaddress view keys decrypt all incoming (asset,amount,blinding,memo), derive subaddresses, cannot spend; token reads balances/fingerprint; malicious pool withholds sync notes/nullifiers (blindness/reset, cannot fabricate credit—commitment check :805); pegin-payload construction alone harmless (mint only via c pegin); MCW1 passphrase file local only; seed/token/WIF/admin+operator tokens via argv ps-visible; operator ephemeral --sk-hex absence breaks quorum liveness on restart; CORS * preflight. build_bench_* shielded.rs:802 pub but inert vs real pool; replay_pool_transcript shielded.rs:712 in-memory audit only.

### indexer/proxy lie/censor/privacy/DoS + DIVERGENCES (MAIN+PR416)

- **Anchors:** `indexer server.rs:28,337,458,640, main.rs:49,136, state.rs snapshot:2238, voting.rs:296, pq_recovery verdict; proxy allowlist.rs:9 (43 MAIN/42 PR416), server.rs:300-467, config.rs:129, zmq.rs:9`
- No mutating indexer/proxy RPC (dispatch opened); optional auth, plain HTTP, health unauth. Operator chooses upstream/snapshot (unkeyed checksum+tip check) and can lie—no in-scope wallet verifies state_hash. Proxy issues keys, rate-limits, sees key/method/IP/tx pre-broadcast, cannot sign/edit tx, broadcast fee floor unused (no skimming). DIVERGENCES (reopened): indexer Freeze issuer-only :1153 vs C++ issuer-or-delegate, OracleSet instant :1915 vs C++ timelocked delegate-eligible, BondWithdraw issuer vs own-tranche, ActivateFeature no-op—indexer state_hash untrustworthy as consensus for peg/freeze. Voting tally signal only, excluded from state_hash.

### force-exit/settlement operator (b)s (MAIN+PR416)

- **Anchors:** `force_exit.rs:479,675,876,958,1313,1371,91 @PR416; settlement registry:165 @MAIN`
- PR416: operators refuse admission/rotation/coop pegout forcing CLTV wait (funding+26208,-1008/rebind,floor+2016), withhold binding data; BindingRegistry holder censors/squats first-binding/equivocates roots (one-note-one-vault enforced within instance, cannot move BTC); ExitLedger holder imports fabricated correct-pair evidence (public nullifier, no inclusion proof) marking note spent locally—cannot spend UTXO; seed_material knower derives all preimages/privacy (still needs holder key); PresignedTemplate share-deletion unverifiable; FORCE_EXIT_ACTIVATION_BLOCK=i32::MAX, Taproot/Covenant fail-closed, L1Harness in-memory prod-compiled no real funds. MAIN: settler censors by withholding anchors/refusing.

### Rust funds (b)s (MAIN+PR416)

- **Anchors:** `sponsor policy.rs:27,pool.rs:89,ratchet.rs:79; escrow dispute.rs:497,180, wot*.rs, receipt_merkle.rs:690, reputation.rs:396; swap daemon.rs:260,1274, journal.rs:109, shielded_leg.rs:58; wire vote.rs:63; tx main.rs:32`
- sponsor whitelist/quota/budget/lease censorship+metadata+griefing locks (root WIF derives ratchets, --include-wif prints); escrow dispute pubkey-only local freeze (no sig, no non-test caller), arbiter split receipt (needs multisig to spend), WoT/mirror censor/withhold (sigs verified, no forge), witness false checkpoint (evidence only), operator bond advisory not slashed; swap maker unauth presign of any sighash after DLEQ (cannot spend until funded+completed, maker censors/quotes), journal plaintext secrets 0600 (read=holder-equivalent, restart-loss locks), pool-leg epoch censorship; MCVT signalling only; WIF/seed argv exposure in tx/dlc/wot CLIs building any payload offline.

### C++ gov (b)s (MAIN+PR416)

- **Anchors:** `C++ activation.cpp:106,211,304, notifications.cpp:88, rules.cpp:121,191,951, seedblocks.cpp:13, persistence.cpp:648, rpc.cpp:842,864,3441, pending.cpp:31, tx.cpp:3428,3444-issuer,2546; qsb_lumerin_transport.cpp:61`
- alerts broadcast/delete (4 legacy singles+multisig; steward post-rotation), deactivation-grade client-expiry/activation min-version forces node shutdown; -omni*allowsender=any/-ignor* (mainnet-usable, do-not-trust alert), -startclean/datadir MP_persist edits (self-referential !hash), checkpoints (29, shutdown on mismatch), seedblocks skip<=490000 trusted list, VerifyTxExistence reparse—all local-view/liveness only; mscrpc debug dumps+sleep DoS, omni_setautocommit, createpayload/rawtx unsigned only, data RPC privacy, pending/mempool display, test-eco tx-allowed bypass, IssuerData NFT metadata, AnyData spam, miner ordering/timestamp (crowdsale/devmsc rate), QSB remote grinder withhold/wrong indices (sees public bundle, default Mock). omni_senddexaccept override self-harm fee/window only.

### ops surfaces (b)s (MAIN+PR416)

- **Anchors:** `mcp lib.rs:481,http/main flags; desktop lib.rs:92,489,938,supervisor.rs:13; mobile lib.rs handles; issuer report.rs:33; backend RPC clients`
- MCP 27 read tools via server-side creds (never returned, scrub), stdio/loopback only; desktop loopback+anti-CSRF but no auth (reads/contacts/audit-key privacy), WoT seed local trust, supervisor spawns siblings/PATH + argv token; mobile handle is bearer capability in host process (no enclave—compromised host drains, classified (a) as own-app API); issuer report enumerates holder balances via proxy key; all clients plain HTTP if routed off-loopback.

### release tagging (MAIN+PR416 (supply-chain))

- **Anchors:** `.github/workflows/release.yml:1-25,404-415 + RELEASE-READINESS.md:41`
- Reopened: v* tag/workflow_dispatch, contents:write, actions unpinned by SHA, SHA256SUMS only, gh release --draft; grep gpg/sign = none (verified). Tag-pusher/runner compromise ships malicious binaries (needs users to run); Guix attest/verify exists manual, SECURITY GPG is contact only. No auto-update code found. Classified (b) supply-chain, not protocol (c). PR416 deletes RELEASE-READINESS.md (doc only). Fees overall: shielded pool none (balance equality); sponsor pays own BTC fees; escrow agent_fee/DLC/swap quotes by terms; Omni STO per-owner + MetaDEx 0.05% only if FEATURE_FEES (mainnet NEVER/retired, test from 0) to pro-rata fee cache, no treasury/operator discretion.

## 4. (a) Holder-authorized-only surfaces (summary)

Grouped by surface with anchor citations; the per-operation enumeration is
in Appendix A. "Holder-authorized" assumes the hand-rolled proof systems are
sound — see §8.

### shielded holder-only (MAIN+PR416)

- **Anchors:** `shielded_m2.rs:595, shielded_v2.rs:574, shielded.rs:636, pool_server.rs:341,501,593,663, swap_lock.rs:682,1029, triptych/bulletproofs/surjection/merkle/pq_kem/secp256k1/zeroize, subaddress.rs:1033, wallet_daemon.rs:501`
- Every pool spend needs note_sk Triptych+BP64+surjection+balance Schnorr (assuming soundness); adaptor lock precommits claim/refund, claim needs adaptor secret, refund anyone-triggered but precommitted-only (except admin epoch c); 2-party DEX needs both secrets; crypto generators hash-derived no trusted setup; wallet seed derives spend/PQ keys locally, pool receives none.

### MAIN settle needs openings+bound prf_seed (prf_seed_hash)+WOTS+registry single-use. PR416 vault Script: coop needs holder CHECKSIG+2-of-3 (holder not operator), unilateral CLTV+holder+preimage works with all operators dead, OperatorOnly always Err, rotation bound to expected holder/preimage with same ops/denom (operator rotation requires fresh vault), one-note-one-exit nullifier. (MAIN: shielded_v3.rs:841+settlement:479; PR416: force_exit.rs:396,493,580,801,518)

- **Anchors:** `v3/force-exit holder-only`
- 

### Rust holder-only (MAIN+PR416)

- **Anchors:** `l1_bridge.rs:562 scan_and_mint (inner guards), wire payload sender txs, tx crypto/sighash, pq_hash.rs:376 (sign_at_leaf reuse = self-harm (b) footgun), sponsor relay vin0, escrow multisig.rs:24, swap_leg/taproot/utxo/omni legs, issuer create/send-own, proxy/indexer sendrawtransaction, mobile create/unlock/send-own`
- Scan-mint amount/dest from confirmed L1 tx+confs+intent+dedup; Omni sender txs move vin0 own funds; sponsor cannot alter user tx (unchanged skeleton); escrow M-of-N distinct sigs, single agent cannot seize; swap claim t/refund CSV-gated refund_sk; raw-tx broadcast needs caller sigs. SLH-DSA reserved only, PQ is WOTS+ HashMerkle.

### Omni holder-only (MAIN+PR416)

- **Anchors:** `C++ omnicore.cpp:891,931 sender; tx.cpp Tx0,3,4,5,7,20,22,25-28,50,51-participation,54-create,56,201-holder,57,59,60, peg.cpp:331, dbfees.cpp:159, rpctx send*, walletutils`
- Sender=BTC input spender grounds all; sends/STO/NFT/DEx/MetaDEx (counterparty pre-consent via resting order/offer)/creates move own funds only; Revoke own burn; BondDeposit/Redeem/BondWithdraw own tranche; peg settlement/fee distribution automatic pro-rata debiting no holder beyond pre-authorized reserves/fees in signed trades; Exodus purchase historic/test moneyman; RPC wallet signs own, Omni never exports privkeys.

## 5. MAIN vs PR #416 — where the surfaces differ

privilege-relevant only: +force_exit.rs 1750 lines (lib.rs:31) unwired modelled vaults/checkpoints/registries + FORCE-EXIT.md + 3 tests; -shielded_v3_settlement.rs 1167 + 2 tests + BATCHED-SETTLEMENT/FAST-SYNC docs, shielded_v3 prf_seed_hash/L1DepositId removed (new double-spend/replay c); l1_bridge 11-line scan-cursor regression + bridge_min_conf_rescan.rs deleted (new lock c); indexer removes 7MiB budgets/paging (DoS, future-height [] vs -8); issuer CLI removes disable-freezing command (lib fn remains); MCP removes omni_get_active_markets/orderbook; proxy allowlist 43->42 (omni_getcrowdsale); desktop removes set_nonblocking fix; wot_mirror nonblocking/test, bdk_ordering test, C++ crowdsale/nft tests + omni_crowdsale.py deletions; docs/workflows/depends changes no privilege. ALL other (c)/(b)/(a) surfaces identical lines both refs, incl entire C++ omnicore non-test, shielded pool/wallet/operator, sponsor/escrow/swap (verified empty lane diffs). Release-Readiness doc deleted PR416 but release.yml signing gap both.


## 6. Verdict on holder-harm inventory row 1

Row 1 asserts, as one mechanism: nothing pooled to take, no admin keys, no
operator-held funds, no freeze / seize / clawback function, and no upgrade
switch that could introduce one. The census verdict, per surface:

- MAIN: CONTRADICTED

- claim nothing pooled/no admin keys/no operator funds/no freeze-seize-clawback/no upgrade switch fails: pooled value in >=8 places (shielded notes+peg reserve, sponsor pool, escrow UTXOs, DLC collateral, swap locks/XMR wallet, Omni SELLOFFER/ACCEPT/METADEX/BOND/REDEEM+fee cache); admin keys (pool admin bearer unbacked mint, bridge RPC drain, issuer/delegate grant, activation multisigs upgrade switch Tx65534/deactivation, DevMS C Exodus mint, sponsor hot key); freeze exists (managed Tx185, bridge frozen exits, pool freeze-by-delay/reconfig); seize-equivalents limited (escrow quorum redirect, Monero sweep, custodial wallet/MCP/desktop/QSB local drains) though no literal clawback/seize consensus fn and OMNI(1) exempt. PR416: CONTRADICTED (strictly worse)

- all MAIN exceptions persist (peg pool not replaced) PLUS shielded_v3 repeat-spend/deposit-replay from deleted bindings/registry, bridge scan-cursor fund lock, indexer DoS-guard removals, and new modelled-but-unwired force-exit checkpoint/rotation powers; force-exit holder-mandatory vault design does not remediate live surfaces because unwired. Neither surface is SUPPORTED or merely WITH-EXCEPTIONS on any row-1 conjunct except literal seize/clawback naming.

For precision, the bounded truths inside that verdict: there is **no literal
seize/clawback/confiscate consensus function** anywhere in scope (a freeze
leaves the balance in the tally; no code debits a non-sender except against
reserves/fees the holder pre-authorized by signing a trade); **OMNI itself
(property 1) is not grant- or freeze-able**; and the shielded *spend proofs*
admit no operator override. Those truths do not rescue the row-1 sentence as
written, which claims pooled value, admin keys, freeze, and an upgrade switch
do not exist at all.

## 7. Method — what was looked for, and how

Systematic enumeration, not sampling. Six lanes ran in parallel over
disjoint scopes (shielded core; shielded bridge + force-exit; Rust fund
crates — wire/tx/swap/escrow/sponsor; Rust operations crates —
indexer/proxy/issuer/MCP/desktop/mobile; C++ transaction logic; C++
governance/activation/RPC). Every lane ran every pattern family below on
**both** refs with `git grep` against the ref (no checkout), then opened the
body of every security-relevant hit and walked its callers and guards before
classifying. An adversarial pass then reopened every distinct (c) mechanism
trying to refute it (its corrections are §2 and the indexer/consensus
divergences in §3), swept independently for hardcoded keys/addresses,
environment and flag backdoors, `unsafe`, verification stubs, RNG, and
update mechanisms, and censused one surface all lanes had left open (QSB
RPCs, C13–C14). A synthesis pass deduplicated across lanes and reopened
every disagreement. The parent auditor independently re-verified, against
the refs, the anchor mechanics behind C1 (pool peg-in checks curve points
only), C15–C16 (C++ issuer guards and activation senders, including that
token revoke burns only the sender's own balance), C27 (the 11-line bridge
scan diff), and C28 (`prf_seed_hash` present 20× in MAIN `shielded_v3.rs`,
0× in PR416).

**Search-pattern list (part of the deliverable).** deduplicated families searched both refs (admin/owner/operator/issuer/authority; freeze/seize/clawback/blacklist/allowlist; pause/halt/kill/disable; mint/grant/revoke/burn/issue; upgrade/migrate/activate/feature/hardfork; secret/seed/key/custod; multisig/quorum/threshold/checkpoint; force/override/bypass/hardcoded; fee/treasury/reserve/vault/pool/escrow/sponsor; TODO/stub/unimplemented) + critic hardcoded-addr/env::var/unsafe/verify-fn/RNG/update/skip-verify sweeps|counts are per-lane scoped (overlap, do not sum): shielded-core 191/0/16/37/0/464/126/15-16/484/0 both; bridge-forceexit MAIN/PR 52-111/7/1/42-49/1-11/91-41/7-62/4-112/19-316/0-1; rust-funds 558-519/141/103/634-628/37-36/1629-1552/440-439/278-277/2796-2732/6; rust-ops 587-583/178-175/56-45/681-677/30/380-378/152/65-64/594-584/5; cpp-tx 212/72/37/232/109/12/61/13/237/15 both; cpp-gov 183/128/66/232/356/24/124/79/405/17 both|all security-relevant hits body-opened by lanes/critic; TODO hits are XXXX-escapes/test-unreachable/leak notes, none skips a check

**Verified absences.** Negative results matter as much as hits; the
following were searched for and verified absent (method in Appendix A):

- no seize/clawback/confiscate/blacklist transfer of others' balances anywhere|0 grep hits C++ lanes; Freeze leaves tally balance (omnicore.cpp:317), Revoke sender-only, no non-sender debit except pre-consented reserves/fees; Savings Type11 dead (above); shielded pool has no freeze/seize/blacklist/pause/delete/unspend HTTP endpoint (route tables opened), no fee/treasury deduction (balance equality), no issuer/admin key in proof verification, no HTTP rule-upgrade

- no global pause/halt/kill-switch tx/flag; no OMNI(1) grant/freeze; enum-only Tx2,10-12,15,31,40,52 no handlers; no force_exit operator-only/seize/blacklist/pause (OperatorOnly=>Err); no multisig enforced for peg reserve in l1_bridge; no PR416 settlement replacement (grep 0 verified); no verify stub Ok(true) except documented modelled force_exit/verify_public_authorization; RNG OS-CSPRNG no time-seeded keygen; unsafe only zeroize/FFI; no SKIP_VERIFY env, cfg(test) keys gated, no regtest mint backdoor (network params+steward rotation0+test Exodus only); no auto-update; no trusted remote snapshot import; no SLH-DSA impl; no other hardcoded consensus-privileged addresses beyond activation/alert/Exodus/sponsor-aux found

**What this census is not.** It is a read-only enumeration of *reachable
authority in source*, not a proof that any (c) has been exercised, not a
cryptographic soundness proof, and not a dynamic test run. Synthetic
material only; no live keys or wallets were touched. Mainnet activation
state is reported for every consensus item, but a power coded behind
`NEVER_ACTIVATED_BLOCK` is still enumerated, because the activation switch
that could enable it is itself item C16.

## 8. Unresolved — what could not be determined from the repository

- Hand-rolled crypto soundness not re-proven (Triptych/Bulletproofs/surjection/secp256k1/ML-KEM/WOTS+/QSB HORS+EC-puzzle, MCW1 KDF/encryption); (a) assumes verify_* sound—a break reclassifies spends/exits; QSB spend-builder/verifier bodies beyond RPC skimmed

- No dynamic/executed-binary testing (read-only source+tests); in-scope pool exits have no pegout endpoint—real L1 drain via admin mint/checkpoint depends on bridge pegout consumer wiring (evidenced queue/flush, but end-to-end live deployment config unseen)

- PR416 force_exit live exploitability depends on unwritten wiring: ExitTx payout address/serialization/sighash absent (front-run redirect unresolved, double-claim resolved), real sig verification replaces bool/count/pubkey models, BindingRegistry/ExitLedger operator/persistence/auth/global-instance unknown, no prod caller found

- Steward placeholder (34jt4z/3Gm8u5/1F7nap) and sponsor aux (031b84c5/03462779) private-key provenance undeterminable from source; aux ruled out only scalars 1..20; contrib UI funding of draft escrow address not inspected

- External omnicored peg_address wallet (claimed 2-of-3 at l1_bridge.rs:11: actual keys/threshold/rotation not in repo); GitHub tag/branch-protection settings not in repo (supply-chain assumes maintainer-only)

- Peg_in amount-bound beyond on-curve was checked by shielded lane/critic as none, but bridge lane flagged adjacent-pool amount/envelope as its own gap—resolved here by reopened apply_pegin_inner (no bound in pool; value lies in envelope/note known to minter)

- Possible differently-named PR416 settlement/STARK replacement outside assigned files (whole-repo name grep for settlement names=0, not a full semantic census); C++ parity now largely cross-verified here except full rules/peg/dbfees/misc-RPC/matching-fairness audits, QSB Config-A sender selection at omnicore.cpp:936-961, wallet/RPC auth beyond opened guards

- DLC CET pre-signing ceremony/refund pre-sign enforcement and swap MakerLiveBackend BTC-funding/XMR-first ordering not fully traced; shielded pool solvency from swap-leg view depends on pool/bridge (c)s above; ProxyRpcClient upstream API-key holder power bounded to broadcast/read paths opened

- Desktop app.js confirm dialogs not line-audited (server accepts booleans regardless); MCP approval_audit no-log behaviour beyond approval_audit.rs:220 not opened; indexer MetaDEx/DEx/crowdsale/NFT matching fairness (ordering/price priority) not fully audited; mastercoin-tx builder change/fee-sponsor internals only call-site level in ops lane (funds lane opened builder skeleton checks)

---

## Appendix A. Lane evidence (verbatim)

Every lane classification as submitted (`CLASS|surface|file:line|symbol|
who|effect|holder proof|justification`, plus `PATTERN` hit counts and
`NEGATIVE` verified absences), followed by the adversarial pass. Lane (c)
items that §2 refutes or deduplicates appear here in their original form;
§1–§2 govern. Line numbers are at the ref the lane states.

### Lane: shielded-core (63 items)

- PATTERN|admin|owner|operator|issuer|authority|privileged|superuser|hits=191 both refs|assigned shielded-core files+bins only

- PATTERN|freeze|frozen|seize|clawback|confiscat|blacklist|blocklist|denylist|allowlist|whitelist|hits=0 both refs|assigned scope

- PATTERN|pause|halt|emergency|kill.?switch|disable|deactivat|hits=16 both refs|all hits inspected: timing disabled() or batch_only only

- PATTERN|mint|grant|revoke|burn|issue|reissue|destroy|hits=37 both refs|pegin/swap-output wording and subaddress issuance; no issuer grant/revoke fns

- PATTERN|upgrade|migrat|activat|feature.?flag|consensus.?change|hard.?fork|hits=0 both refs|assigned scope

- PATTERN|secret|private.?key|spending.?key|seed|mnemonic|keystore|signing.?key|hot.?key|custod|hits=464 both refs|key bodies in operator/wallet/subaddress/pq/secp/zeroize opened

- PATTERN|multisig|quorum|threshold|federation|watchtower|checkpoint|finality|hits=126 both refs|operator/pool/wal checkpoint bodies opened

- PATTERN|force|override|bypass|skip.?verif|unchecked|assume.?valid|trusted|hardcoded|const.*address|const.*key|hits=15@MAIN,16@PR416|extra PR hit is lib.rs pub mod force_exit declaration only

- PATTERN|fee|seigniorage|treasury|reserve|vault|pool|escrow|sponsor|hits=484 both refs|fee-specific re-grep found no fee field/deduction; hits are pool/reserve-nullifier wording

- PATTERN|TODO|FIXME|XXX|stub|unimplemented|todo!|unreachable|hits=0 both refs|assigned scope

- NEGATIVE|no explicit freeze/seize/clawback/blacklist/allowlist/pause/kill-switch endpoint or state flag|verified 0-hit pattern plus full pool/operator/wallet route dispatch inspection; censorship is only process liveness/refusal, batch_only, asset/ring config, or direct local state/WAL manipulation below

- NEGATIVE|no pool fee/treasury/seigniorage deduction|verify_transfer_m2/v2/v1 enforce sum(inputs)=sum(outputs)+sum(public exits) via balance Schnorr and wallet change=in_amount-amount; no fee parameter in transfer structs or pool apply paths

- NEGATIVE|no on-chain special issuer/admin address recognized inside shielded proof verification|allowed_asset_ids are caller/pool config checked via surjection/asset tags; no issuer key/signature accepted in verify_transfer_m2 shielded_m2.rs:595, verify_transfer_v2 shielded_v2.rs:574, verify_shielded_transfer shielded.rs:636

- NEGATIVE|no upgrade/migration/activation switch mutating live pool rules via HTTP|route tables in pool_server.rs:1053-1243, operator.rs:271-351, wallet_daemon.rs:1910-2557 contain no such endpoint; rules only change by process restart/reconfiguration

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:1423|POST /v2/pegin process_pegin->ShieldedPoolState::peg_in/apply_pegin_inner:306|pool admin Bearer holder (normally bridge process)|MINTS a new spendable pool note: appends arbitrary commitment+note_pk+envelope to notes/Merkle tree/state_root|no holder/L1/deposit/range/asset proof in pool; admin bearer + on-curve points only|apply_pegin_inner validates only AffinePoint on-curve at :313-317 then WAL+append at :329-335; admin who knows own note_sk/blinding can create unbacked value and later satisfy M2 spend/exit proofs, inflating/devaluing pooled backing

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:192|pub fields of ShieldedPoolState + ShieldedPoolServer.state:820|local pool process/library embedder with state mutex|can directly insert/remove notes/nullifiers, set epoch/latest_checkpoint/swaps/pending, bypassing all HTTP guards|no proof at Rust API boundary|pool_id/allowed_assets/notes/nullifiers/epoch/latest_checkpoint/pending_epoch_txs/swaps are pub :193-206 and server state is pub Arc<Mutex> :820-821; this is local-process, not remote/on-chain, authority

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:1651|POST /v2/epoch/flush process_epoch_flush + flush_epoch:433|pool admin Bearer holder|advances epoch by 1 even for empty batch and force:true bypasses min_batch_size; repeated flushes can run epoch past swap refund_epoch, voiding claim window and enabling precommitted refund|no per-holder proof; admin bearer only|flush_epoch has no non-empty check :437-467, force bypass :1654-1665; tor_operators_and_epoch_policy_e2e.rs:226-235 explicitly asserts force with 0 pending advances epoch to 2; claim/refund guards compare self.epoch to refund_epoch :615-619,:680-685

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:1643|POST /v2/epoch/flush (non-force) + auto-flush loop:939|pool admin / pool process timer|finalizes only already-verified queued M2 txs in OS-RNG Fisher-Yates shuffled staged batch, collects checkpoint, WAL-commits atomically; CAN delay/withhold/censor finality and choose startup min_batch/flush_interval|queued txs already holder-proved; flush itself admin-gated|staged apply re-verifies each tx :465-467, quorum collected before live mutation :469-496, shuffle :442-450; withholding is liveness freeze-by-delay, not output redirection

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:347|queue_transfer_m2 / POST /v2/epoch/submit:1190|anyone submitting a valid holder tx; pool process queues it|reserves input nullifiers in pending_nullifiers until flush; NO cancel/withdraw endpoint; pending txs are not WAL-written until flush so pool restart silently drops queue|yes Triptych+BPs+surjection+balance via verify_transfer_m2 :365|queue verifies then only inserts pending sets/memory Vec :367-371; route table has no cancel; operator can indefinitely delay or drop-by-restart (censorship/liveness), cannot redirect outputs

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:341|submit_transfer_m2/apply_transfer_m2_inner + POST /v2/transfer:1178 process_transfer:1463|anyone/RPC caller presenting tx|spends input notes (inserts nullifiers), creates output notes, deducts public exits in balance equation|yes: note_sk-derived Triptych nullifier/proof per input, Bulletproof64, asset surjection, balance Schnorr|apply checks ring size+unspent :380-393 then verify_transfer_m2 :396 before WAL/nullifier/note mutation :398-419; HTTP path re-verifies outside lock and TOCTOU rechecks :1516-1545; batch_only config can 403 this route :1468-1474 (liveness only)

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/shielded_m2.rs:595|verify_transfer_m2 (prove_transfer_m2:443)|holder prover -> any verifier/pool|authorizes M2 spend/transfer/exit; Linear proofs rejected, single Triptych nullifier J=sk^-1*U enforced|yes: DecoyInputWitnessM2.note_sk+blinding at prove :490-592; verify Triptych :646-657, surjection :681, BP64 :684, exits allowed/amounts :690-695, balance Schnorr :698-701|operator/admin/checkpoint keys are not inputs and cannot forge a spend without note_sk/blinding (assuming proof soundness)

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/shielded_v2.rs:574|verify_transfer_v2 (prove_transfer_v2:444) library-only in this lane|holder prover -> library caller (not wired to pool HTTP which is M2-only)|multi-input spend to outputs and/or public ShieldedExitV2 exits|yes Triptych (Linear retired) :626-642, BP64 :671, allowed asset tags/exits :652-686, balance Schnorr :690-693|no admin/operator override parameter; pool_id mismatch rejected :583

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/shielded.rs:636|verify_shielded_transfer v1 (prove_ring_spend:508)|holder prover -> library caller (not wired to pool HTTP)|single-input spend to outputs and/or exit_amount/exit_address|yes legacy ring spend knowing note_sk+delta :562-567 verified :667, 40-bit range :683, balance Schnorr incl exit :689-694|no operator key accepted; superseded by Triptych in v2/M2 per comments :528

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/shielded.rs:712|replay_pool_transcript|local caller supplying transcript bytes|in-memory audit replay: pegin events add notes on caller-asserted pub_amt, transfers fully verified, supply check pegged_out<=pegged_in :769-774|transfers yes :750; pegins no external deposit proof (transcript is the trusted input)|does not mutate ShieldedPoolState/WAL/L1; privilege only if an out-of-scope consumer treats an attacker transcript as authoritative

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/shielded.rs:802|build_bench_transfer + build_bench_transfer_v2:969 and shielded_v2.rs:785 (pub, NOT cfg(test))|any local library caller|synthesizes a self-consistent ring+valid transfer for benchmark ring it creates itself|generates fresh note_sk/blindings it knows :804-808|compiled into production lib but only returns (ring,tx); pool verifies against actual pool notes by ring indices, so unusable against real pool unless admin first pegins the synthetic notes via the (c) pegin path

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:501|lock_adaptor_swap/apply_swap_lock_inner + POST /v2/swap/lock:1214|anyone presenting ShieldedAdaptorLockM2 (maker)|immediately burns/reserves all input nullifiers and locks value into exactly the precommitted claim/refund branches|yes: verify_shielded_adaptor_lock full ZK for both branches, identical nullifier sets, no L1 exits, refund_epoch>current epoch|guards :537-560; swap_lock.rs:682-748 verifies refund via verify_transfer_m2, claim via ZK core+adaptor presig, deterministic swap_id; pool cannot alter branch outputs after lock

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:593|claim_adaptor_swap + POST /v2/swap/claim:1221|anyone presenting completed_sig|mints only claim_tx_unsigned outputs locked at lock time and reveals adaptor secret t by extraction|yes holder-preauthorized: extract_adaptor_balance_secret requires completed Schnorr valid for claim digest and t*G==T_secp :622-628 / swap_lock.rs:185-206, and epoch<refund_epoch :615|caller needs adaptor secret completion (knowledge of t) via complete_adaptor_balance_sig swap_lock.rs:161-180; no admin auth and no redirection

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:663|refund_adaptor_swap + POST /v2/swap/refund:1228|anyone, no auth/proof presented at call time|mints only refund_tx outputs precommitted+fully verified at lock time, permanently voids claim|holder proof prepaid in lock (refund_tx balance/Triptych/BP/surjection verified swap_lock.rs:727); call-time guard is only status Locked and epoch>=refund_epoch :677-685|anyone is merely a settlement trigger EXCEPT epoch is admin-advanceable per epoch/flush (c) finding, so pool admin can manufacture the timeout condition

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:510|apply_swap_lock_inner eviction at MAX_POOL_SWAP_RECORDS=1024|anyone with a new valid lock|when full, evicts one settled Refunded (else Claimed) record in BTree order after all checks/WAL, altering state_root history/lookup|new lock holder proofs yes|active Locked records never evictable (returns capacity error :530-532); effect is loss of settled swap record/GET /v2/swap visibility, not live funds

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/swap_lock.rs:1174|dex_party_round1_prepare:1029/round2_sign:1174/assemble_2party_atomic_dex_m2:1298|each DEX party locally|assembles ordinary 2-input M2 transfer spending both parties notes atomically|yes both parties: each Round2 needs own DexPartySecretStateM2 (note_sk, delta, dr_share, MuSig nonces) :1258-1287 plus DexCounterpartyPayoutVerified binding counterparty nullifier+outputs hash :1204-1218; assembler re-runs verify_transfer_m2 :1350|assembler/pool cannot forge either Triptych share or aggregate balance share

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/operator.rs:297|POST /sign/checkpoint process_operator_auth_request -> OperatorSigner::sign_checkpoint:121|operator daemon Bearer holder (in practice pool/coordinator)|operator secp256k1 key Schnorr-signs ANY supplied (pool_id,epoch,state_root)|no holder proof; no state/WAL/batch verification by signer; only ct bearer :313-318 + 32-byte formats :336-344 then unconditional sign :344|a compromised/coerced bearer holder or malicious coordinator can obtain a genuine operator attestation to a false state_root; signer sees only pool_id/epoch/root+timing/IP, not notes/txs

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/operator.rs:387|QuorumCoordinator::collect_checkpoint + OperatorEndpoint:355|pool/coordinator process holding EVERY operator bearer_token_hex in plaintext String fields|collects M blind signatures (see above) and emits QuorumCheckpoint; verify_quorum:59 only counts valid Schnorrs from configured pubkeys|no independent state verification anywhere in the quorum path|coordinator builds arbitrary body :396-420 then verify_quorum :428; pool's own flush computes an honest staged root :469, but the coordinator API/role itself can manufacture quorum attestation to any root, so checkpoint trust = trust pool+token custody, not operator verification

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/operator.rs:88|OperatorSigner keys + mastercoin-shielded-operator.rs:53-65 bin|federation operator process only|holds ONE secp256k1 signing sk in SecretScalar (zeroized, from --sk-hex CLI or fresh OS-random ephemeral) + 32B bearer in SecretBytes; sole exposed capability is checkpoint-domain Schnorr|n/a|no note_sk, wallet seed, pool admin token, L1 key, or envelope decryption key in OperatorSigner :88-93; cannot spend/forge/inflate notes directly; WITHHOLDING signature is liveness (quorum fail-closed at collect :428-435 and flush abort pool_server.rs:470-473)

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/operator.rs:271|GET /health (unauthenticated, before bearer/permit pacing)|anyone who can reach bind addr|reveals operator_id + 33B pubkey; liveness probe|no|no secret/funds effect; metadata/fingerprinting only; all other operator routes 401/404 after bearer :313-322

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:1053|GET /v2/status unauthenticated|anyone|reveals pool_id, epoch, note/nullifier counts, ring size, pending count, epoch policy, timing pads, allowed_assets, live state_root|no|read-only metadata/privacy + pool fingerprinting; also openly documents operator-set policy to holders

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:1080|GET /v2/notes[?since=] unauthenticated|anyone (designed for wallet full-scan)|reveals ALL commitments, note_pks, encrypted envelope bytes and full spent nullifier set with global indices|no (decryption needs recipient PQ/view keys)|privacy/metadata + bandwidth DoS surface only in-scope; pool process itself holds same data plus submission IP/timing/order and plaintext exits from txs, so pool operator is the principal metadata observer

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:1140|GET /v2/checkpoint unauthenticated|anyone|reveals latest pool_id/epoch/state_root/MSC1 opreturn/operator attestations, 404 if none|no|read-only; consumers must themselves verify_quorum (pool serving it does not); empty-attestation checkpoint possible when pool run without coordinator (flush_epoch None branch :475-480)

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:1235|GET /v2/swap/<id> unauthenticated process_swap_get:1375|anyone knowing swap_id|reveals full serialized lock (claim+refund txs/outputs/envelopes), T_secp, presig R/s_hat, epochs, status/completed sig|no|privacy/metadata and adaptor-secret extraction input once claim completes (by design); cannot settle or redirect from this data alone

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:210|ShieldedPoolState::new + pool bin startup mastercoin-shielded-pool.rs:265-322,483-506|pool operator process/CLI|sets pool_id (default sha256 signet tag :273), allowed_assets (default 0,1,31), decoy ring size, WAL path, operator set/quorum (default majority :425), epoch/timing/batch policy|restart/replay only, no holder consent|state_root commits pool_id+note tree+nullifiers+swaps only :244-282, NOT allowed_assets/ring/policy, so restart with an asset removed rejects its future spends/exits (freeze-by-reconfiguration) and ring change invalidates old-size proofs; holders have no in-protocol vote in scope

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:716|replay_from_wal + wal.rs:100-128 unkeyed sha256(payload) checksum|whoever holds/writes the WAL file (pool operator/host)|reconstructs authoritative pool state; forged WAL pegin records replay as mints (same on-curve-only check) and epoch records accepted if contiguous epoch+recomputed root match, with attestations decoded but NEVER quorum-verified|transfers/swaps replay-reverified :746-768; pegins no, checkpoint sigs unchecked :770-795|WAL integrity is crash/torn-tail only (truncate trailing partial frame wal.rs:238-250), not authenticity; WAL holder can rewind/omit/forge history then restart pool on it (local-process c), detectable only by external checkpoint comparison out of scope

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:880|pool key custody: admin_secret SecretBytes<32> only (+ coordinator tokens above)|pool process|CAN censor/delay/DoS (conn caps shed 503, timing pads), refuse service, drop pending on restart, observe all tx metadata/exits; CANNOT decrypt envelopes or spend notes|no spend/view/PQ secret keys held anywhere in ShieldedPoolState/Server structs :192-207,:819-825 (envelopes stored opaque)|forge/inflate requires admin pegin (c), WAL/state tampering (c), or holder note_sk; honest-binary HTTP surface otherwise verifies every spend

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:501|ShieldedWallet::from_seed:539/generate:532 key custody|local wallet holder/process|root seed (SecretBytes) deterministically derives spend_sk SecretScalar (hash Mastercoin:WalletSpend:v2), Hybrid X25519+ML-KEM-768 keypair, subaddress spend/view/PRF keys; per-note note_sk=spend_sk+stealth tweak and total_blinding held SecretScalar in OwnedNote:342-352|seed itself is the holder proof/root of all spend authority|pool/operator receive none of this: sync is unauth GET /v2/notes :857-912 and sends submit only serialized M2 tx; scan verifies Pedersen commitment + note_pk derivation before crediting :805-824 (subaddress equivalent subaddress.rs:1200-1215)

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/wallet_store.rs:104|encrypt_wallet_bytes/decrypt:159/save:255/load:311 MCW1|local holder with passphrase+file|at-rest custody of (seed,pool_addr): iterated SHA3 KDF default 100k rounds :24, SHAKE256 XOR + ct MAC verified before decrypt :185-192, atomic 0600 rename :276-307; recovery code encode/decode:349/377 is seed-equivalent|passphrase holder = full holder|no pool/operator/remote path to file in scope; custom KDF/encryption soundness not assessed; passphrase or recovery-code disclosure = total spend authority

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:298|AuditorViewKey + GET /wallet/audit-key:2032; subaddress.rs:676 SubaddressViewKey|wallet token holder exports; auditor thereafter|view keys CAN decrypt every incoming note (asset, amount, total_blinding, memo), derive all subaddresses and link receipts; CANNOT spend (no spend_sk; scan spend path needs spend_sk+m_i+tweak subaddress.rs:1206)|privacy-only privilege (b)|AuditorViewKey clones full PQ secret keypair (x25519_sk+mlkem768_dk exposed :312-317, exported by wallet :710-715) and HTTP returns those plus subaddress view_sk+PRF key hex :2036-2067; blinding knowledge alone yields no Triptych/nullifier

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:1886|wallet daemon Bearer model dispatch_wallet_http_inner (all /wallet/*)|whoever holds the 32B wallet token / local wallet process|token is SOLE auth (ct_eq :1902-1908) for spend/export/restore endpoints below; daemon is a custodial agent holding live seed-derived keys in memory|token != holder cryptographic proof|local-process custody class: token compromise (or non-loopback --bind, TcpListener::bind arbitrary addr :1693, plaintext HTTP) equals full wallet compromise; no per-transaction holder signature/confirmation in API

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:2115|POST /wallet/send -> send_private_recipient:954 (and POST /wallet/cover:2192 self-spend)|wallet token holder|selects any unspent note, proves M2 with stored note_sk/blinding :1045-1119, submits to pool, marks note spent :1136; arbitrary recipient/asset/amount/memo/batched from request|daemon internally uses holder keys; caller shows only bearer|underlying pool transfer is (a), API authority is custodial (c-local); cover traffic likewise consumes/reissues own note :976-999

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:2418|POST /wallet/export-seed|wallet token holder + confirm_reveal_secret:true (self-asserted in same request)|returns plaintext recovery_code AND seed_hex (=spend everything) :2430-2437|bearer only|response flagged zeroize-after-send :1878-1881 but travels plaintext HTTP to caller; POST /wallet/backup:2382 similarly lets token holder export MCW1 under a caller-chosen passphrase (confirm:true+min 8 :2383-2402)

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:2440|POST /wallet/restore -> restore_from_seed:609|wallet token holder + confirm_overwrite:true|replaces ALL live keys with supplied seed (mcw_base64+passphrase / recovery_code / seed_hex), clears owned notes/sync :624-626, optionally overwrites persistent MCW1 file :2522-2541|bearer only; supplied seed need not be the current holder's|can strand/destroy access to prior funds if old seed unbacked; local-custody destruction/seizure-equivalent, not reachable by pool/operator

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:1910|GET /wallet/address,:1927 POST /wallet/subaddress,:1992 GET /wallet/subaddresses,:2070 GET /wallet/balance,:2357 GET /wallet/status|wallet token holder|address issuance (records issued index) and read-only balances/pool_addr/seed_fingerprint/owned counts|bearer|privacy/linkability metadata for token holder; no spend authority in these handlers; fingerprint is domain-separated hash prefix wallet_store.rs:324-330

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:2093|POST /wallet/sync -> sync_from_pool_with_count:851|wallet token holder; data from configured pool|updates local owned/spent view from pool-supplied notes+nullifiers; pool claiming total<synced triggers local clear+full resync :871-877|pool data authenticated only by note decryption/commitment checks :805-824 and contiguity checks :883-905|malicious pool can withhold notes/nullifiers (balance blindness, spent-flag staleness) or force local view reset, but cannot fabricate a credit (commitment+note_pk verification) or spend; no checkpoint/state_root verification in wallet sync path in scope

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:2218|POST /wallet/pegin-payload + build_hybrid_pegin_note:3163|wallet token holder / any library caller|builds (commitment,note_pk,envelope) for caller-chosen recipient/asset/amount WITHOUT submitting or proving any deposit|none needed to construct payload|harmless alone (anyone can encrypt a note); becomes a mint only when pool admin/bridge accepts it via POST /v2/pegin (c) — tests pool_and_wallet_e2e.rs:81-111 use exactly this admin-pegin flow for genesis/decoy notes

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:1841|OPTIONS preflight unauthenticated with Access-Control-Allow-Origin:* :1842-1856|any web origin/browser reaching bind|CORS preflight only, no data/action; all real endpoints still bearer-checked :1893-1908|no|wildcard CORS headers also on responses mean token confidentiality is the only browser boundary; included for endpoint completeness

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/bin/mastercoin-shielded-wallet.rs:277|wallet bin wiring (daemon + subaddress/subaddress-verify CLI)|local CLI operator|requires --token-hex; seed sources in priority: encrypted --wallet-file+passphrase/env MASTERCOIN_SHIELDED_PASSPHRASE :291-310, --recovery-code, --seed-hex, else fresh OS-random ephemeral generate :368; new wallet-file persisted MCW1 :338|local files/argv/env|secrets via argv (--seed-hex/--passphrase/--token-hex) are process-list visible on the host; subaddress CLI requires seed or wallet-file+passphrase :158-180, verify CLI is pure address parsing

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/bin/mastercoin-shielded-pool.rs:250|pool bin wiring|pool CLI operator|requires --admin-token-hex 32B; --operator specs embed each operator pubkey+Bearer in argv, duplicate id/pubkey rejected :392-433, .onion without --socks5 refused :434-446; existing --wal replayed else fresh state :455-481|local argv/files|no holder keys; argv exposure of admin+all operator tokens is the key-custody weakness feeding the (c) pegin/checkpoint findings

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/bin/mastercoin-shielded-operator.rs:38|operator bin wiring|operator CLI|requires --operator-id+--token-hex; --sk-hex optional else random_scalar_from_urandom ephemeral :53-65 (new pubkey each restart -> quorum liveness break until pool reconfigured)|local argv|bind defaults 127.0.0.1:18701 but any --bind accepted, plaintext HTTP; secret never persisted by the bin

- CLASS(c)|both|rust/crates/mastercoin-shielded/src/bin/mastercoin-shielded-bridge.rs:128|bridge bin wiring only (logic in l1_bridge.rs, other lane)|bridge process operator|watch requires --pool-admin-token (or env MASTERCOIN_POOL_ADMIN_TOKEN :137-142) i.e. the (c) pegin mint credential, plus Omni RPC auth, --peg-address, --btc-deposit/--omni-intent L1->shielded recipient mappings :262-279, then loops scan_and_mint_pegins :286|bridge is trusted to call pegin only for real L1 deposits; pool cannot distinguish|status subcommand is read-only get_block_count :111-127; deposit-mapping misconfiguration in argv redirects pegins at the bridge layer (details other lane); test seed [0x55;32] at :325 is inside #[cfg(test)] :317 only

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/timing.rs:239|timing.rs ConcurrencyCap/ResponsePacer/WorkerTracker + Pool/Operator/WalletTimingPolicy:609-760|each server process/CLI pad/tick flags|availability+privacy shaping only: 32 concurrent/16 per-peer caps shed 503, response pads can be set 0 (disabled()) via CLI degrading timing privacy, HTTP read deadlines 250ms/2s|no|no funds/rules effect; operator-set pads are the only disable hits from the pause pattern

- CLASS(b)|both|rust/crates/mastercoin-shielded/src/wal.rs:37|encode/decode_checkpoint_opreturn 48B MSC1 (+legacy 40B accepted :53-73)|anyone|pure codec binding pool_tag(8)+epoch+state_root; carries NO signature/quorum itself|none|authenticity must come from L1 tx + QuorumCheckpoint verification by consumers (other lanes); legacy form has no pool binding

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/triptych.rs:45|compute_triptych_nullifier/prove_triptych:280/verify:458, bulletproofs.rs:153/407, surjection.rs:84/132, merkle.rs:85 append-only tree, pq_kem.rs:655/704/722 ML-KEM+X25519, secp256k1.rs:1015/1020/1034 Pedersen/asset generators/compute_nullifier, zeroize.rs:61/113 secret wrappers|holder prover/recipient only|pure cryptographic primitives: deterministic hash-to-curve asset/Pedersen generators (no trusted-setup/admin key), nullifier requires note_sk (or sk^-1 for Triptych J), decaps requires recipient dk|yes as applicable|no privileged caller, backdoor key, or bypass flag found in these modules; generators are domain-separated hashes secp256k1.rs:851-876; correctness/soundness assumed, not re-proven here

- CLASS(a)|both|rust/crates/mastercoin-shielded/src/subaddress.rs:1033|SubaddressWallet (from_seed:1107) note_sk derivation in scan_pool_note:1187|local holder|spend_sk derived from seed, stored only inside SubaddressWallet (not in exported view key); scan derives spendable note_sk=spend_sk+m_i+stealth_tweak :1206 and verifies mul_g(note_sk)==note_pk :1211|yes seed/spend_sk|root derivation fallbacks map zero scalar to ONE :1051-1063 (negligible-probability seed edge, deterministic not privileged); network HRPs msc/tmsc/rmsc :141-145 are address domains only, regtest has no special spend path

- NEGATIVE|no test/regtest-only spend/mint backdoor compiled into production paths|all #[cfg(test)] blocks are unit tests (e.g. wallet_daemon.rs:3239, bridge bin:317); build_bench_* are pub but in-memory (see finding); ShieldedNetwork::Regtest changes only address HRP/checksum domain subaddress.rs:60-145

- NEGATIVE|pool/operator cannot selectively delete a committed note or unspend a nullifier via any HTTP endpoint|full pool route table :1053-1243 has append/spend/queue/swap/flush only, no delete/remove/rollback; selective exclusion requires (b) refusing future submissions or (c-local) state/WAL tampering/restart reconfiguration

- SURFACE|both|rust/crates/mastercoin-shielded/src/lib.rs:28-31|only in-scope MAIN->PR416 difference is PR adding pub mod force_exit at :31 (MAIN :28-42); git diff over every other assigned src/bin file is empty, so all findings cite identical lines @MAIN=@PR416 except lib.rs|force_exit.rs body itself is outside this lane's assigned file list


Lane notes: Scope method: git grep all 10 mandated pattern families on both refs over the 23 assigned files (hits above), then opened bodies for every state transition (pool_server apply_* / flush / replay, operator sign/quorum, shielded/shielded_v2/shielded_m2 verify+prove, swap_lock verify/adaptor/DEX, wallet scan/send/store, subaddress view/scan, wal) and every HTTP route in pool_server/operator/wallet_daemon, plus tor_operators_and_epoch_policy_e2e.rs and pool_and_wallet_e2e.rs. Direct answers: (1) Pool holds only admin bearer (+ all operator bearers in coordinator); operators hold one checkpoint Schnorr sk each — neither can spend/forge/decrypt notes, but admin pegin can mint unbacked notes and operators blind-sign any root for the bearer/coordinator; pool builds/shuffles epochs, sole orderer, sees all metadata incl plaintext exits/IP/timing, can censor/delay/withhold flush and drop pending on restart. (2) Every spend transition requires holder Triptych (note_sk) + Bulletproof64 + surjection + balance Schnorr; swap claim needs adaptor-secret completion, refund is anyone-triggered but precommitted and gateable only by admin-advanceable epoch; no delete/pause/freeze endpoint. (3) Wallet seed/spend/PQ keys stay local (MCW1 passphrase file); pool never receives them — but the wallet daemon bearer token alone authorizes send/export-seed/restore, so token holder is custodian-equivalent. (4) No fees at all in scope; min_batch/flush_interval/batch_only/assets/ring/quorum are pool-startup settings changeable only by restart, uncommitted in state_root, force:true overrides min_batch (test-asserted with 0 pending).

- UNRESOLVED: Cryptographic soundness of the hand-rolled Triptych/Bulletproofs/surjection/secp256k1/ML-KEM implementations was not re-proven; (a) classifications assume the invoked verify_* checks are sound — a proof-system break would reclassify spends/exits

- UNRESOLVED: Whether the (c) admin-pegin mint and (c) blind quorum checkpoint can drain real L1 value depends on out-of-scope consumers: l1_bridge.rs pegout/checkpoint handling and the C++ L1 side (other lanes); in-scope pool code records exits only inside verified tx bytes/WAL with no pegout queue endpoint

- UNRESOLVED: PR416 force_exit.rs (new module, outside assigned file list) may add a holder exit path and new checkpoint trust assumptions on the PR surface; only its lib.rs registration was inspected here

- UNRESOLVED: No dynamic testing was run (read-only audit); classifications rest on source + the two named e2e test files, not executed binaries


### Lane: shielded-bridge-forceexit (43 items)

- PATTERN|admin|owner|operator|issuer|authority|privileged|superuser|hits=52 MAIN /111 PR416|scope l1_bridge.rs+shielded_v3.rs(+settlement@MAIN,force_exit@PR416) git grep -i both refs

- PATTERN|freeze|frozen|seize|clawback|confiscat|blacklist|blocklist|denylist|allowlist|whitelist|hits=7/7|all hits are frozen_exit_addresses in l1_bridge.rs; no seize/clawback/blacklist symbols in scope

- PATTERN|pause|halt|emergency|kill-switch|disable|deactivat|hits=1/1|no pause/halt path in scope files; single hit not a funds switch (checked grep)

- PATTERN|mint|grant|revoke|burn|issue|reissue|destroy|hits=42/49|hits walked: scan_and_mint_pegins, settle_bundle/record_bundle, plan_direct_pegin/assert_pegin_mints_exit_alongside

- PATTERN|upgrade|migrat|activat|feature-flag|consensus-change|hard-fork|hits=1/11|PR416 hits are FORCE_EXIT_ACTIVATION_BLOCK/Taproot/Covenant parked gates in force_exit.rs

- PATTERN|secret|private-key|spending-key|seed|mnemonic|keystore|signing-key|hot-key|custod|hits=91/41|MAIN high count driven by prf_seed_hash/ZeroizingSeed in shielded_v3+settlement (removed PR416); PR416 force_exit preimage/seed_material walked

- PATTERN|multisig|quorum|threshold|federation|watchtower|checkpoint|finality|hits=7/62|MAIN: 2-of-3 mentioned only in l1_bridge doc comment; PR416: VaultDescriptor 2-of-3 + QuorumCheckpoint walked

- PATTERN|force|override|bypass|skip-verif|unchecked|assume-valid|trusted|hardcoded|hits=4/112|PR416 bulk is force_exit module naming; modelled-signature shortcuts flagged individually below

- PATTERN|fee|seigniorage|treasury|reserve|vault|pool|escrow|sponsor|hits=19/316|vault/fee bodies walked in force_exit.rs; no treasury/seigniorage in scope

- PATTERN|TODO|FIXME|XXX|stub|unimplemented|unreachable|hits=0/1|no TODO/FIXME skipping a security check in scope on either ref (git grep returned none; 1 PR416 hit is unrelated unreachable wording)

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:291 @MAIN=@PR416|pool_admin_token_hex bearer for POST /v2/pegin (used :655/:697 MAIN, :646/:688 PR416)|WHO bridge operator process / anyone holding token (bin mastercoin-shielded-bridge.rs:138 env MASTERCOIN_POOL_ADMIN_TOKEN)|EFFECT mints shielded note into pool; pool_server.rs:1423 process_pegin checks ONLY bearer token+field sizes then st.peg_in() - no L1 deposit proof at pool, so token holder can mint UNBACKED notes bypassing scan_and_mint_pegins guards|HOLDER PROOF no (bearer token is operator credential)|guard checked: process_pegin body opened @MAIN (unchanged in diff)

- CLASS(a)|SURFACE(both)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:562 scan_and_mint_pegins_inner|WHO bridge operator process triggers, funds from L1 sender|EFFECT mints note to pre-registered shielded dest only if Omni tx valid, reference==peg_address, property in allowed_assets, amount>0, confs>=min_confirmations, sender in pegin_intents (BTC: deposit addr in btc_deposit_intents, non-coinbase parse); minted_txids dedup+save_state per mint prevents double-mint|HOLDER PROOF yes - the confirmed L1 send to peg_address/deposit address IS the lock proof; amount taken from L1 tx not operator-chosen|justification: full inner body opened both refs

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:562,324|scan_and_mint liveness|WHO bridge operator|EFFECT CAN censor/delay peg-ins by not running, omitting asset from allowed_assets, raising min_confirmations, timing scan_pad; CANNOT change mint amount/dest inside this fn|HOLDER PROOF n/a|justification: params are operator config in L1BridgeWatcher::new:324

- CLASS(c)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:604 @PR416 (MAIN scan_to tip+1-required_confs removed, diff @@ -601)|scan cursor regression|WHO any depositor when operator sets min_conf>1|EFFECT PR416 loops scan_from..=tip and sets last_scanned_height=height+save_state every block while inner checks skip tx_confs<min_confirmations, so deposits in under-confirmed tip blocks are skipped and NEVER rescanned - BTC/Omni locked at peg_address, no note minted (freeze/lock of holder funds); MAIN explicitly prevented cursor passing unconfirmed blocks (#375 comment deleted) and PR416 deletes tests/bridge_min_conf_rescan.rs|HOLDER PROOF no remedy in code (manual rollback_to_height only)|guard checked: PR416 body 590-720 vs MAIN 601-612 diff

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:511 register_pegin_intent / :524 register_btc_deposit_address|WHO local operator process (pub fn, no signature)|EFFECT maps L1 sender/deposit address -> arbitrary HybridShieldedAddress; operator can register/overwrite (BTreeMap insert) to redirect future peg-in mints to itself - moves newly locked funds' shielded claim|HOLDER PROOF no - no proof the dest belongs to L1 sender is checked in scope (bin parses CLI --btc-deposit/--omni-intent pairs only)|justification: bodies are bare insert()

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:201 OmniRpcClient::omni_send / :219 send_to_address_btc|WHO whoever holds omnicored RPC endpoint+auth (MASTERCOIN_RPC_AUTH, bridge bin build_rpc_client) - the L1 wallet holding peg_address funds|EFFECT broadcasts arbitrary Omni SimpleSend from peg_address or sendtoaddress BTC to any address/amount (only string-safety + amount<=21M BTC checks) - can DRAIN pooled peg reserve|HOLDER PROOF no at this layer|justification: bodies opened; NO multisig/threshold in l1_bridge - peg_address is a plain String (:292), 2-of-3 reserve at :11 is a doc comment about external omnicored wallet config, not enforced in scope

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:717 queue_pegout / :723 queue_pegout_at_epoch (PR416 :708ff)|WHO local operator process / any in-process caller|EFFECT queues arbitrary PendingPegout{asset,amount,exit_address} with NO shielded burn/nullifier proof parameter despite 'verified' doc comment; flush then pays it from reserve - operator can queue pegout to self and drain|HOLDER PROOF no in scope (verification is caller's unenforced obligation)|justification: bodies are push+save_state only

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:305 frozen_exit_addresses + :743 flush_pegouts_for_epoch @MAIN (:734 @PR416)|WHO bridge operator (pub BTreeSet field, set in-process; described as issuer freeze list :10,:304 but no issuer signature/auth check in scope)|EFFECT FREEZE: mature pegouts to listed exit_address are diverted to blocked vec, NOT requeued, state saved dequeued BEFORE broadcast (:775) - if caller drops blocked, exit is lost while funds stay in reserve; at minimum indefinite freeze of that holder's pegout|HOLDER PROOF no|justification: flush body opened; freeze is exit-address based, bridge reserve itself not frozen

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:743 flush_pegouts_for_epoch @MAIN|WHO bridge operator|EFFECT CAN delay (pegout_delay_epochs/release_after_epoch gate, pegout_pace timing), reorder (Fisher-Yates shuffle), split amounts (canonical_split_enabled, sum preserved via split_canonical_denominations:248), or censor by never flushing; CANNOT change exit_address/amount total inside flush|HOLDER PROOF n/a|justification: flush body opened

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:377 save_state/:441 load_state_from_path/:832 parse_and_verify_bridge_state @MAIN|WHO local process / anyone with state-file write|EFFECT state envelope is UNKEYED SHA256(payload) - file holder can edit minted_txids (re-enable double-mint), pending_pegouts (inject/delete/redirect exits), last_scanned_height/block_hashes (reorg confusion) and recompute digest; load trusts it fail-closed only vs corruption|HOLDER PROOF no|justification: save/load bodies opened; 0600 perms mitigate other local users only

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-shielded/src/l1_bridge.rs:534 rollback_to_height + :1736 RustL1AnchorVerifier::ingest_opreturn_payload/:1757 rollback_above @MAIN|WHO local operator / anyone feeding payloads|EFFECT rewinds scan cursor/anchor view (minted_txids NOT cleared by rollback_to_height so no double-mint from this alone); anchor ingest accepts any well-formed MSC1 payload, detects equivocation only vs prior stored root - can poison LOCAL checkpoint view/DoS acceptance, cannot move funds|HOLDER PROOF no|justification: bodies opened

- CLASS(a)|SURFACE(main)|rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:479 verify_for_settlement + :495 settle_bundle (via shielded_v3.rs:841 verify_with_openings @MAIN)|WHO holder via settler|EFFECT settles spend only with note openings, WOTS+ HashMerkle sig per input, nullifier == HMAC(prf_seed,commitment,pos) AND prf_seed_hash_v3(seed)==prf_seed_hash committed in note (shielded_v3.rs:123,270,861-ish MAIN), value conservation, registry anchor/nullifier/leaf/L1-id checks (:165)|HOLDER PROOF yes - opening+bound PRF seed+WOTS key|justification: verify/settle/record bodies opened; fabricated nullifier test in settlement tests confirms public-auth alone rejected

- CLASS(c)|SURFACE(main)|rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:165 check_bundle_against_registry + shielded_v3.rs:841 @MAIN|deposit-only settlement|WHO anyone proposing bundle + registry operator who settles|EFFECT mint without L1 lock proof IN THIS MODULE: inputs-empty bundle needs no signature, conservation is vs self-asserted public_deposit_amount; registry only enforces L1DepositId single-use + Some-iff-deposit>0 (shielded_v3.rs:286,643,696 MAIN) - it never verifies the L1 tx exists/pays peg/amount; external L1 verification is assumed, absent in scope|HOLDER PROOF no (output opening to self suffices)|justification: check+verify bodies opened; scope header :25 says wire/reference only

- CLASS(c)|SURFACE(main)|rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:236 rollback_to / :311 from_bytes / :279 to_bytes|WHO operator process holding &mut SettlementRegistryV3 or supplying snapshot bytes|EFFECT unauthenticated local rollback truncates journal and RESURRECTS spent nullifiers, used WOTS leaves, L1 deposit ids and drops anchors (doc :37-42 warns WOTS reuse collapses security); snapshot is unauthenticated journal (magic only) so fabricated snapshot = fabricated spent/anchor state; can undo settlements/devalue in that registry's universe|HOLDER PROOF no|justification: bodies opened; NO production caller on MAIN - git grep shows settle_bundle/SettlementRegistryV3 used only in wire tests + lib export

- CLASS(b)|SURFACE(main)|rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:165|registry anchor/network gate|WHO settlement operator|EFFECT CAN censor any bundle by withholding anchors (spend requires anchor in accepted_anchors that only prior settlements produce), choosing registry network, or refusing to settle - liveness/censorship only, cannot forge holder spend (verify_for_settlement still needs openings)|HOLDER PROOF n/a|justification: check body opened

- CLASS(c)|SURFACE(pr416)|rust/crates/mastercoin-wire/src/shielded_v3.rs:112 NoteOpeningV3 + :759 verify_with_openings @PR416 (prf_seed_hash field/fn REMOVED vs MAIN :123/:270, diff -136 lines net)|WHO holder (or anyone obtaining opening+WOTS signing ability)|EFFECT DOUBLE-SPEND/devalue: nullifier now derived from spender-supplied free prf_seed with nothing binding seed to note, so same note can be spent repeatedly each with a FRESH seed->fresh nullifier passing verify_with_openings+spent-set check; MAIN binding check deleted outright|HOLDER PROOF yes but insufficient - proof no longer unique per note|justification: PR416 verify body 759ff opened, lacks prf_seed_hash comparison present @MAIN

- CLASS(c)|SURFACE(pr416)|rust/crates/mastercoin-wire/src/shielded_v3.rs:580 ShieldedV3Bundle @PR416 (L1DepositId struct/field/sighash coverage REMOVED vs MAIN :286/:643) + settlement module deleted (wire lib.rs -pub mod shielded_v3_settlement)|WHO anyone/settler|EFFECT deposit REPLAY mint: non-zero public_deposit_amount no longer must name a single-use L1 output and no registry in PR416 tracks used deposits/nullifiers/leaves/anchors (git grep PR416 for settle_bundle/SettlementRegistryV3/L1DepositId/prf_seed_hash = 0 hits); same deposit bundle can settle repeatedly at any consumer relying on verify_with_openings/verify_public_authorization:737 (latter explicitly NOT a settlement gate, fabricated nullifier passes)|HOLDER PROOF no for deposit leg|justification: diff + zero-hit grep + PR416 verify bodies opened; powers do not MOVE - they disappear with no replacement in scope

- CLASS(a)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:396 witness_script/:479 verify_spend Cooperative|VaultDescriptor P2WSH vault|WHO current holder + any 2 of 3 operators named in descriptor|EFFECT cooperative spend (rotation/pegout/split) requires holder CHECKSIGVERIFY AND 2-of-3 CHECKMULTISIG; operator set = 3 distinct keys, holder must not be an operator (validate_quorum:273, validate:325), denomination fixed to [10k,100k,1M,10M] sats (:93)|HOLDER PROOF yes - holder sig mandatory (modelled as holder_signs bool in verify_spend, real CHECKSIG in script)|justification: script builder + verify_spend opened

- CLASS(a)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:580 build_unilateral_exit + :493 UnilateralExit|WHO holder alone + miner|EFFECT after CLTV (funding+26208 initial, -1008/rebind, floor funding+2016 :94-96) holder spends vault to holder-chosen payout minus self-set fee (180vB*rate) minus 1000-sat CPFP anchor, publishing MCEX||nullifier; needs holder sig + 32B exit preimage (sha256==vault hash); works with ALL operators dead (L1Harness test e2e :147X)|HOLDER PROOF yes - holder key + preimage secret in ExitPackage:527|justification: bodies opened; operators cannot block except miner/fee censorship (b)

- CLASS(b)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:479 + doc/mastercoin/design/FORCE-EXIT.md:1207 ss11.3|operator refusal power over vaults|WHO 2-of-3 operators (or all)|EFFECT CAN refuse admission/rotation/cooperative pegout and force wait to CLTV (capital lockup, mass-exit fee exposure R-A1/R-A2 doc:1162-63), withhold binding-tree data blocking TRANSFERS (R-A4); CANNOT move/seize/sweep vault - SpendAttempt::OperatorOnly always Err(OperatorOnlyPath):506, cooperative without holder Err(MissingHolderSig)|HOLDER PROOF n/a|justification: verify_spend + wallet_verify_vault exact-script equality :437 opened

- CLASS(c)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:737 Exposure/:763 plan_rotation + FORCE-EXIT.md:1164 R-A3|WHO PREVIOUS holder + 2 operators, inside rotation epoch|EFFECT intra-epoch collusion spend: until rotation tx actually spends old UTXO and reaches ROTATION_CONFIRMATIONS=6 (:99), old holder key is still the script holder - prev holder+operator pair can cooperatively spend, or prev holder alone after old CLTV with old preimage, STEALING transferee backing; mitigated only by rotation confirming (old UTXO void => BackingSpent) and decremented CLTV for new holder|HOLDER PROOF prev holder proof (stale) - current holder proof NOT required|justification: rotation/exposure bodies + redteam supersession tests; disclosed not closed

- CLASS(a)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:801 verify_rotation_outputs/:371 rebind|WHO sender co-signer must call|EFFECT rotation recipient is BOUND: caller must name expected_holder+expected_preimage_hash, new vault must keep same denomination/operators/funding_height, exactly +1 rebind and -1008 CLTV; no overload without recipient (F4)|HOLDER PROOF sender holder sig on cooperative spend still required to execute|justification: body opened; Q1: operator KEY ROTATION is impossible in-place - operator_pubkeys must stay identical, rotation authorizes holder change only; changing operators needs fresh vault (pegout+revault at CLTV floor :380)

- CLASS(b)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:958 BindingRegistry::bind/:876 struct (private leaves/by_vault/by_note/bindings)|WHO process holding &mut BindingRegistry (pool/operator service - no production caller exists PR416)|EFFECT CAN censor by refusing to bind, or squat first-binding of note/vault to wrong pair (second bind then DoubleClaim), and equivocate roots to different wallets; CANNOT double-bind within one registry (one note-one vault + one vault-one note enforced, audit():935), cannot move vault BTC|HOLDER PROOF no to write registry|justification: bind/audit bodies opened; binding_leaf commits note+vault+denom+network :848

- CLASS(c)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:1046 QuorumCheckpoint/:1076 wallet_verify_binding/:1149 accept_note|WHO anyone constructing checkpoint (as coded)|EFFECT checkpoint quorum is MODELLED not verified: signer_pubkeys is a bare Vec, wallet_verify_binding only counts >=2 entries that MATCH expected operator pubkeys (public data) - no signature verification (comment :1049 'production replaces'); forged checkpoint + self-built registry root can make wallet accept mis-issued/unbacked note (accept_note also trusts caller-supplied vault_unspent bool and does not check on-chain funded amount); minority of 1 can only withhold (needs 2 distinct), 2 real operators could attest false root likewise|HOLDER PROOF no|justification: bodies opened; stale epoch refused StaleCheckpoint, wrong pool refused - those guards are real

- CLASS(b)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:1313 ExitLedger::import_confirmed_exit/:518 derive_nullifier|WHO process holding &mut ExitLedger|EFFECT CAN freeze/burn a note in its local ledger WITHOUT L1 spend: nullifier = H(note,vault outpoint) is publicly computable (qa_round2_fix.rs:47 states this), ConfirmedExitEvidence is a plain struct/from_l1_observation format check only - import verifies pair-derived nullifier+MCEX payload+registry bound note but NO tx/inclusion proof, so correct-pair fabricated evidence marks note+nullifier spent (first writer wins, real exit later DoubleClaim in ledger/harness); CANNOT spend the L1 vault UTXO itself - holder path-2 on-chain still works|HOLDER PROOF no (production 'constructs only from scanned blocks' :1228 is convention)|justification: import/mark_spent bodies opened; bare None evidence burns nothing Ok(false)

- CLASS(a)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:518 derive_nullifier/:537 ExitPackage::new/:1280 mark_spent/:1438 mine_unilateral_exit|WHO holder/L1|EFFECT one-note-one-exit: pair-bound nullifier re-derived at package/build/import/mine, global spent_notes AND spent_nullifiers checked before UTXO consumed - double-claim, cross-vault nullifier reuse and second-vault exit for same note refused (redteam_trio F1/F2, qa_round2 B tests)|HOLDER PROOF exit itself needs holder+preimage (above); nullifier alone is public|justification: bodies+test indexes opened

- CLASS(b)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:675 plan_direct_pegin/:686|WHO caller supplying seed_material+holder/operator pubkeys|EFFECT direct-to-vault plan: depositor wallet builds vault scripts, no operator-custodied intermediate; non-expressible remainder returned uncovered NEVER minted (:668, decompose:640); BUT whoever knows 32B seed_material deterministically derives ALL exit preimages, note commitments and (synthetic) funding tx hashes - operator-generated seed leaks preimages+privacy, still cannot exit without holder key; assert_pegin_mints_exit_alongside:720 refuses vault without package|HOLDER PROOF funding is depositor's own L1 spend (outside module)|justification: body opened; outpoints are h(seed,fundingtx) placeholders not real txids as coded

- CLASS(b)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:1382 validate_template/PresignedTemplate:1371|WHO operators using template paths|EFFECT requires SIGHASH_ALL|ANYONECANPAY + holder anchor + <=3 ephemeral keys; ephemeral-share DELETION is recorded UNVERIFIABLE assumption (>=1-of-3 honest deletion R-A6) - 3 colluding operators retaining shares could use template-only paths, but holder-mandatory path 2 needs no template; validate does not check destinations|HOLDER PROOF template use still needs holder countersig per doc ss9.3|justification: body+doc opened

- CLASS(b)|SURFACE(pr416)|rust/crates/mastercoin-shielded/src/force_exit.rs:91 FORCE_EXIT_ACTIVATION_BLOCK=i32::MAX/:185 VaultOuterForm/:1403 L1Harness|WHO n/a|EFFECT activation parked NEVER: TaprootNums=>TaprootNotAuthorised, CovenantFuture=>CovenantNotActivated fail-closed, P2WSH default; L1Harness is a pub (non-cfg-test) in-memory UTXO/miner model with kill_all_operators/fund_vault - compiled into production lib but moves no real funds|HOLDER PROOF n/a|justification: bodies opened; whole force_exit has NO production caller PR416 - git grep force_exit outside module = lib.rs:31 pub mod + 3 test files only, so vault powers above are library-model not live bridge behaviour (live bridge remains peg_address custody)

- NEGATIVE|no operator-only vault spend, seize, clawback, blacklist-of-notes, pause/halt, mint/burn admin fn in force_exit.rs|verified by full 1750-line read in chunks + pattern greps both refs: only SpendAttempt::OperatorOnly=>Err and frozen_exit_addresses (l1_bridge pegout) exist; vault BTC seizure requires holder key on both script paths

- NEGATIVE|no multisig/threshold enforcement for PR416/MAIN pooled peg reserve in l1_bridge.rs|verified: grep multisig/quorum in l1_bridge hits doc comment only; custody = omnicored wallet RPC + pool admin bearer token (above) on BOTH surfaces - force_exit 2-of-3 applies only to new segregated vaults, unwired

- NEGATIVE|no replacement settlement registry in PR416 scope|verified: git grep PR416 whole-repo settle_bundle|SettlementRegistryV3|L1DepositId|prf_seed_hash = 0 hits; shielded_v3_settlement.rs (1167 lines) + its 2 test files deleted, BATCHED-SETTLEMENT/FAST-SYNC docs deleted

- CLASS(b)|SURFACE(main)|doc/power summary for settlement removal question|MAIN settlement powers = settler accepts/rejects/rollbacks/snapshots registry (operator process, reference-only, test-only callers); holder funds protection = seed-bound nullifier + single-use L1 id + cross-bundle leaf/nullifier/anchor sets; PR416 removes ALL of it and the seed/L1 bindings in shielded_v3, replaced in scope by NOTHING (force_exit BindingRegistry/ExitLedger cover vault-note binding/exit-spent only, different note system [33B commitments], unwired) - net PR416 surface: strictly weaker shielded_v3 settlement invariants + new unwired vault exit model|evidence: diff stat + bodies above


Lane notes: Scope read fully via git show without checkout: l1_bridge.rs both refs (diff = only scan cursor 11 lines), force_exit.rs all 1750 lines @PR416 in 4 chunks, shielded_v3.rs diff, shielded_v3_settlement.rs @MAIN key bodies (1-350,479-700), FORCE-EXIT.md ss9.3/11/12 + headings, bridge bin, PR416 test indexes (qa_findings_fix/qa_round2_fix/redteam_trio fn names + round2_a body). Key distinctions: (1) LOCAL PROCESS authority dominates MAIN bridge (admin token+RPC auth+state file = mint/drain); no on-chain privileged address in scope. (2) PR416 force-exit vaults are genuinely holder-mandatory in Script model but library-only/unwired and signature checks are modelled (bool/counts/pubkey lists) - real CHECKSIG would be enforced by L1 if scripts funded. (3) Timelocks PR416: initial funding+26208 (~6mo), -1008/rebind, floor +2016. Front-running an exit tx itself: build_unilateral_exit has no payout-address field in ExitTx as coded (payout_sats only) so redirect resistance depends on future L1 serialization/sighash layer not in module - recorded in unresolved.

- UNRESOLVED: ExitTx @PR416 force_exit.rs:560ff carries payout_sats but no payout address/script and no L1 serialization/sighash in module - cannot verify from scope whether a mempool observer/miner could redirect a broadcast exit (module doc :50 defers serialization); front-run-to-different-address therefore unresolved, double-claim front-run IS resolved (UTXO+ledger)

- UNRESOLVED: Real signature verification for vault spends and QuorumCheckpoint is modelled (holder_signs bool, operator_signers count, signer_pubkeys list @PR416 force_exit.rs:471,1046) - production secp256k1 verifier wiring not in scope/PR416 callers, so live-deployment classification of checkpoint forgery depends on unwritten code

- UNRESOLVED: Who operates BindingRegistry/ExitLedger in production, their persistence/auth, and whether one global instance exists (per-note uniqueness across equivocated registry views) - no caller in PR416 repo (grep), unresolved

- UNRESOLVED: External omnicored wallet config for peg_address (is it really 2-of-3 multisig as l1_bridge.rs:11 claims, who holds keys, rotation) - not in repo scope; in-scope code enforces no threshold

- UNRESOLVED: ShieldedPoolState::peg_in amount/envelope validation (pool_server.rs, adjacent lane) not opened beyond process_pegin bearer gate - whether unbacked admin-token mint is amount-bounded there is unresolved in this lane, mint capability itself is evidenced

- UNRESOLVED: Whether any out-of-scope PR416 consumer (STARK relation/settlement chain) re-implements removed settlement duties - whole-repo name grep found none, but a differently-named implementation outside assigned files was not censused


### Lane: rust-funds-crates (50 items)

- PATTERN|admin|owner|operator|issuer|authority|privileged|superuser|hits=558(main)/519(pr416)|scope 5 crates both refs git grep -i -E

- PATTERN|freeze|frozen|seize|clawback|confiscat|blacklist|blocklist|denylist|allowlist|whitelist|hits=141/141|both refs

- PATTERN|pause|halt|emergency|kill.?switch|disable|deactivat|hits=103/103|both refs

- PATTERN|mint|grant|revoke|burn|issue|reissue|destroy|hits=634/628|both refs

- PATTERN|upgrade|migrat|activat|feature.?flag|consensus.?change|hard.?fork|hits=37/36|both refs

- PATTERN|secret|private.?key|spending.?key|seed|mnemonic|keystore|signing.?key|hot.?key|custod|hits=1629/1552|both refs

- PATTERN|multisig|quorum|threshold|federation|watchtower|checkpoint|finality|hits=440/439|both refs

- PATTERN|force|override|bypass|skip.?verif|unchecked|assume.?valid|trusted|hardcoded|const.*address|const.*key|hits=278/277|both refs

- PATTERN|fee|seigniorage|treasury|reserve|vault|pool|escrow|sponsor|hits=2796/2732|both refs

- PATTERN|TODO|FIXME|XXX|stub|unimplemented|todo!|unreachable|hits=6/6|inspected: only wot_store XXXX-escape strings + sponsor unreachable-proxy test comment, no skipped security check

- PATTERN|oracle|guardian|delegate|exodus|checkpoint (scope-added)|hits=many|peg Types57-62 payload.rs tx_type, DLC oracle quorum, MSC1 checkpoint, Exodus consts inspected

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-wire/src/payload.rs:29-45,339-353,479-505 @MAIN|OmniPayload IssuanceFixed/Variable/Managed(50/51/54) Grant(55) Revoke(56) ChangeIssuer(70) Enable/DisableFreezing(71/72) Add/RemoveDelegate(73/74) Freeze/UnfreezeTokens(185/186)|WHO issuer/delegate address key supplied as vin[0] sender via mastercoin-tx builder (builder.rs BuildClassCRequest sender index0 establishes issuer)|EFFECT mint(grant)/burn(revoke issuer-held)/freeze-unfreeze named holder address/transfer issuership/delegate freeze+grant power|HOLDER PROOF no affected-holder proof, only issuer signature|wire encode() does no authority check (opened encode/decode); efficacy depends on C++ consensus sender==issuer guard outside lane

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-wire/src/payload.rs:50-52,365-380 @MAIN + mastercoin-tx/src/main.rs:702 build-activate-feature|DeactivateFeature(65533) ActivateFeature(65534) OmniCoreAlert(65535)|WHO anyone with a funded UTXO key in Rust builder; on-chain authorized sender not checked in Rust|EFFECT activate/deactivate consensus feature at block, force min client version, broadcast alert|HOLDER PROOF no|Rust cmd_build_activate_feature builds/signs with any --utxo WIF, no allowlist checked in body; consensus sender guard (historically dev/Exodus) is outside lane-unresolved

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-wire/src/payload.rs:82,171-190 @MAIN|SavingsCompromised Type11 subactions ClawbackSend(1) CompromisedSweep(2) EarlyFinalize(3)|WHO pre-designated guardian address (SavingsMark Type10 opt-in by holder)|EFFECT claw back pending reversible send, sweep entire savings address to guardian-chosen flow, early-finalize|HOLDER PROOF no current holder proof, guardian signature only (holder pre-authorization at mark time)|payload variants opened; consensus guardian-binding check outside lane

- CLASS(a)|SURFACE(both)|rust/crates/mastercoin-wire/src/payload.rs:58-68,134-220 @MAIN|SimpleSend/Reversible, SendToOwners, SendAll, SendNonFungible, SendToMany, SavingsMark, RateLimitMark/Remove(12/14), DEx Sell/Accept, MetaDEx Trade/Cancel*|WHO holder/seller as vin[0]|EFFECT moves/locks only sender own balance/reserves, self rate-limit|HOLDER PROOF yes ECDSA/Schnorr spend of vin[0] via sighash.rs SIGHASH_ALL|builder requires sender_inputs[0] and signs only inputs whose secret_key caller supplied (builder.rs build_op_return_tx opened)

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-wire/src/payload.rs:35-40 + peg.rs:60-160 @MAIN|Peg Types BondDeposit57 IssueAgainstBond58 RedeemRequest59 BondWithdraw60 PriceAttestation61 OracleSetUpdate62 + PegConfig PhaseB t-of-n oracles|WHO issuer (oracle-set update, bond ops) and listed oracle addresses (price attestations)|EFFECT mint pegged against bond, redeem/withdraw bond after delay, oracle price can devalue/halt issuance-redemption for all holders, issuer can replace oracle set/threshold|HOLDER PROOF no for oracle/issuer actions|PegConfig::validate only structural (threshold 1..n<=15, buffer>=10000bps PhaseB); sender authorization is consensus-side outside lane

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-wire/src/vote.rs:63-139,384 @MAIN|MCVT ProposalCreate/ProposalVote in AnyData(200), offchain_ballot_digest|WHO any proposer (min-proposer-bps is payload field only), voters by address key|EFFECT governance signalling/tally inputs, include-reserves flag changes voting weight; cannot move funds in this crate|HOLDER PROOF on-chain vote yes vin[0] sig; offchain digest itself is unsigned hash - caller must sign|opened validate_static: bounds/flags only, tally/enforcement outside lane

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-wire/src/script.rs:274-293 + mastercoin-tx/src/builder.rs:714-761 @MAIN|msc1_checkpoint_script/build_checkpoint_tx MSC1 epoch+state_root OP_RETURN|WHO anyone paying BTC fee|EFFECT publishes L2 state-root anchor; parse_msc1_checkpoint_script checks marker only, NO sender/authority check|HOLDER PROOF n/a|can mislead/censor L2 consumers that trust any MSC1 anchor; cannot move L1 funds in this code

- CLASS(a)|SURFACE(main)|rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:479-505 + shielded_v3.rs:841-900 @MAIN|settle_bundle/verify_for_settlement->verify_with_openings|WHO note holder presenting openings|EFFECT shielded transfer/deposit/withdraw with value conservation|HOLDER PROOF yes WOTS+ HashMerkle sig per input + note opening/blinding + nullifier PRF seed checked vs prf_seed_hash committed in note (shielded_v3.rs verify_with_openings body opened) + registry spent/leaf/anchor/L1-deposit single-use|main-only: file deleted on pr416

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-wire/src/shielded_v3.rs:813 @MAIN / :737 @PR416|ShieldedV3Bundle::verify_public_authorization|WHO any verifier/caller|EFFECT verifies Merkle+WOTS+sig only, explicitly NOT nullifier derivation; fabricated nullifier passes|HOLDER PROOF partial WOTS+ only|doc comment in body warns never settle on this alone; on main settle_bundle wraps openings path, on pr416 no settlement wrapper remains in lane

- CLASS(c)|SURFACE(pr416)|rust/crates/mastercoin-wire/src/shielded_v3.rs:580,759-800 @PR416 (vs @MAIN prf_seed_hash+L1DepositId+settlement)|verify_with_openings without prf_seed_hash binding, no L1DepositId, no shielded_v3_settlement module (lib.rs pub mod removed, 1167-line file deleted)|WHO note holder (has own opening+PQ seed) or anyone settling deposit-only bundles|EFFECT same note re-spent repeatedly under fresh PRF seeds->fresh nullifiers (per-bundle conservation only) = cross-bundle mint/devalue all holders; public_deposit can replay/double-settle same L1 funding|HOLDER PROOF yes own proof but NO bound seed/single-use deposit proof|opened pr416 verify_with_openings: checks opening commitment+derive_nullifier_v3(prf_seed) with unbound seed; git grep pr416 in lane: 0 hits SettlementRegistryV3/prf_seed_hash/L1DepositId

- CLASS(c)|SURFACE(main)|rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:37,191-270 @MAIN|SettlementRegistryV3::rollback_to / from_bytes(to_bytes snapshot)|WHO local settlement operator/process holding registry/snapshot bytes|EFFECT truncates journal and resurrects spent nullifiers, used WOTS leaves, L1 deposit ids, anchors; hand-crafted snapshot accepted if internally consistent (no signature/authority check in from_bytes)|HOLDER PROOF no|documented as reorg handling; unauthenticated local API - whoever controls registry state controls double-spend sets. Also operator can censor by refusing settle (liveness)

- CLASS(a)|SURFACE(both)|rust/crates/mastercoin-wire/src/pq_hash.rs:376-383,638-694,811-960 @MAIN|WOTS+ HashMerkleKeypair sign_once/sign_next/sign_at_leaf, ZeroizingSeed from_file/from_hex, MCQR McqrBinding+mcqr_claim_digest|WHO holder with 32B master seed (file/hex/argv)|EFFECT PQ spend/recovery authorization bound to vin[0] via AnyData; sign_once latches used, sign_next monotonic in-memory only|HOLDER PROOF yes seed|sign_at_leaf has NO reuse latch (stateless CLI caller must persist counter; reuse of leaf on 2 msgs destroys WOTS security - self-harm/operator footgun, class b for that API); McqrScheme::SlhDsaSha2_128s=0x02 is reserved identifier only

- NEGATIVE|no SLH-DSA signing/verification implementation in wire/tx|git grep -i slh-dsa: only pq_hash.rs:814 reserved enum + tx scheme string parsing; actual PQ signing is WOTS+-SHA256 HashMerkle (pq_hash.rs:524-694 opened)

- CLASS(a)|SURFACE(both)|rust/crates/mastercoin-tx/src/crypto.rs:423-526,608,731,1106 + sighash.rs:157-340 @MAIN|SecretKey from_bytes/from_wif/to_wif, sign_ecdsa_der, BIP340 taproot, blind_schnorr_sign, ecdsa_adaptor_sign/decrypt/extract, sighash sign_p2pkh/p2sh-p2wpkh/p2wpkh/p2tr|WHO local caller supplying key bytes/WIF|EFFECT signs only with supplied key; SecretKey Debug redacted, Drop zeroizes its copy (but #[derive(Clone)] copies proliferate e.g. UtxoInput clones in builder)|HOLDER PROOF yes possession of scalar|no key generation from entropy, no remote signing, no keystore persistence in tx crate (grep seed/mnemonic: only PQ seed file/hex flags in main.rs:1546-1899)

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-tx/src/main.rs:32,41-63,73-97,409-468 @MAIN|mastercoin-tx CLI --wif inline and --utxo txid:vout:sats:kind[:wif], pq --seed-hex on argv|WHO local operator/process (anyone reading ps argv/shell history)|EFFECT key-material exposure + builds ANY OmniPayload incl. issuer/feature types (build-add/remove-delegate, build-activate-feature, build-swap MetaDEx main.rs:601)|HOLDER PROOF yes WIF = full spend authority|offline only: prints raw_tx_hex, never broadcasts; fee_inputs change goes to caller-chosen change_address (builder build_op_return_tx opened - mis-set change sweeps BTC remainder to that address)

- CLASS(a)|SURFACE(both)|rust/crates/mastercoin-sponsor/src/relay.rs:1226-1418,1872-2080,2275-2350 @MAIN|GaslessRelay::prepare*/finalize, verify_unchanged_skeleton, verify_user_vin0_signature_with_prevouts|WHO user signs vin[0] SIGHASH_ALL locally; sponsor co-signs vin[1] only|EFFECT sponsor cannot modify/redirect user Omni send: finalize rejects any output/outpoint/sequence change vs draft, requires vin[1] unsigned on submit, verifies vin[0] sig+sender pubkey, bounds sender input to dust anchor so user BTC cannot be swept to sponsor change|HOLDER PROOF yes user vin[0] signature - sponsor never receives user key (UtxoInput secret_key:None in prepare bodies)|prepare builds SimpleSend/SendToMany/MetaDEx payloads only for whitelisted properties

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-sponsor/src/policy.rs:27-96,157-224,267-737 + relay.rs:1247-1418 @MAIN|SponsorPolicy allowed_properties whitelist, fee_rate, max_sponsor_cost, SenderQuotaTracker, EpochBudgetTracker WAL, lease TTL (pool.rs:89-185)|WHO sponsor operator (policy) / any RPC caller (consumption)|EFFECT censorship/delay: refuse non-whitelisted property, quota/budget exhaustion, fee-quote fail-closed cancellation, lease expiry; learns sender/recipient/amount metadata; griefing callers can lock pool UTXOs until lease TTL and burn epoch budget (DoS named)|HOLDER PROOF n/a user funds not movable|signed SponsorCancellationReceipt (receipt.rs:202 sign with sponsor/receipt key) is off-chain only

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-sponsor/src/relay.rs:499-529,755-830,1872+ + main.rs:38 serve --sponsor-wif/--sponsor-wif-file + server.rs:73 spawn_sponsor_server @MAIN|GaslessRelay.pub sponsor_key: SecretKey hot key + SponsorPool, unauthenticated HTTP POST /api/v1/sponsor/prepare|finalize (no Authorization check found in server.rs handle_connection)|WHO sponsor operator process; any caller able to reach listen addr (default 127.0.0.1:8090, operator-configurable)|EFFECT auto-signs vin[1] spending pooled sponsor BTC for any policy-passing request up to per-tx/epoch caps (5000sat/tx, 500k sat/epoch defaults policy.rs:14,53-60); finalize with proxy broadcasts immediately; add_sponsor_utxo/add_ratcheted are local-API only|HOLDER PROOF no per-tx sponsor-holder proof beyond service policy; user vin[0] proof protects user side only|pool operator authority over its own pooled funds; compromise of process/WIF file = full pool drain (ratchet keys derived from root, ratchet.rs:79-175)

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-sponsor/src/ratchet.rs:79-175 + main.rs derive-ratchet --include-wif @MAIN|derive_sponsor_ratchet_key/address, derive_sponsor_receipt_key HMAC-SHA256 hardened from root WIF|WHO holder of root sponsor key only|EFFECT derives all one-time change keys+receipt signer; root compromise compromises every step (forward keys derivable), spent-step DL reveal does not (HMAC one-way, doc verified in body); derive-ratchet --include-wif prints private WIFs to stdout|HOLDER PROOF yes root scalar via to_wif decode in derive_hardened_master_seed|step0 rejected, P2TR rejected under StrictAtRest

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-sponsor/src/server.rs:916-953,1089-1107 @MAIN|handle_escrow_draft POST /api/v1/escrow/draft topology=3of5 hardcodes aux agents 031b84c5..078f and 03462779..5b0b not supplied by caller|WHO unauthenticated HTTP caller gets escrow_address+redeem_script+unsigned sample draft (sample_outpoint 0x42.. fake)|EFFECT if funded as-is: 3-of-5 quorum includes 2 keys of unknown provenance (repo grep: only here) - aux holders + any 1 participant reach quorum and can seize; without aux keys dispute path (1 party+agent=2<3) is deadlocked/locked funds|HOLDER PROOF multisig only, aux proof belongs to unknown party|2of3 path uses caller pubkeys only; draft tx itself is unsigned/sample so effect requires user funding that address

- CLASS(a)|SURFACE(both)|rust/crates/mastercoin-escrow/src/multisig.rs:24-138,233-345 + flow.rs:179,488-588,667-720 @MAIN|EscrowTopology Standard2Of3/Panel3Of5, sign_p2sh_multisig_input, assemble_p2sh_multisig_script_sig, build_funding/release/refund, finalize_escrow_spend|WHO buyer/seller/agent(s) each own SecretKey|EFFECT escrow spend needs M distinct verified SIGHASH_ALL sigs (assemble rejects dup/non-member/bad sig, threshold checked); single agent CANNOT release/seize alone; happy path buyer+seller without agent; pre-signed refund needs quorum sigs obtained up front + nLockTime|HOLDER PROOF yes M-of-N participant signatures|keys distinctness+compressed validation in sorted_pubkeys

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-escrow/src/flow.rs:588-720 + multisig.rs:258-345 @MAIN|plan_split_legs/build_settlement_leg(leg.recipient arbitrary)/finalize_escrow_spend|WHO any quorum pair/trio e.g. agent+seller (2of3) or agent+buyer|EFFECT quorum can sign a spend to ANY recipient/amount split - redeemScript constrains signer set not destination; plan_split_legs restricts to buyer/seller/agent addresses but build_settlement_leg+finalize accept arbitrary SettlementLeg recipient|HOLDER PROOF no consent of the non-signing counterparty|inherent 2-of-3 arbitration power: arbiter+one side devalues other side; agent_fee leg pays agent_fee_address from terms (flow.rs:517-552)

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-escrow/src/dispute.rs:497-610 @MAIN|HeldEscrowCoordinator::open_dispute/append_dispute_evidence/authorize_*/record_warranty_reversal|WHO any local caller supplying a participant PUBKEY (is_participant = pubkey equality, NO signature verified - opened bodies)|EFFECT wallet-level freeze only: blocks local authorize_happy_path_release/capture (HoldFrozenByDispute), append-only evidence hashes; cannot move on-chain funds (multisig still gates)|HOLDER PROOF no signature proof for freeze|no non-test caller in lane (git grep: only dispute.rs tests + receipt_merkle test); griefing/DoS if exposed by a wallet service

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-escrow/src/dispute.rs:180-248,610-679 @MAIN|compute_dispute_payout_split + resolve_dispute(arbiter_sk) SignedDisputeReceipt|WHO agent/arbiter topology member key only (agents().contains check, seller key rejected in tests)|EFFECT determines Uphold/RefundFull/RefundPartial split legs (u128 prorated fee) and signs receipt binding arbitrary caller-supplied journal_checkpoint_root (root not verified vs witness in this fn); receipt/legs do not themselves spend - still need multisig finalize|HOLDER PROOF arbiter sk yes, affected party no|replay-conflict guards in body

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-escrow/src/dlc.rs:471-530,598-760,894-1100 @MAIN|OracleAttestation::sign/verify, OracleQuorum t-of-n combine_attestations, build_*_cet/build_single_party_refund_tx, extract_equivocated_oracle_key|WHO oracle(s) with oracle_sk+nonce_sk_r; CET parties pre-sign adaptor sigs (sign/finalize_dlc_input_adaptor)|EFFECT oracle(s) choose which pre-agreed CET becomes executable = decide winner/split of both parties collateral (false attestation devalues loser; withholding = grief until refund_locktime); cannot redirect to own address (CET recipients fixed, funding/exodus checks validate_dlc_recipient); equivocation (2 outcomes same nonce) leaks oracle_sk to ANYONE who can then forge outcomes|HOLDER PROOF no party proof at attestation time (pre-consent at contract setup)|threshold>=1 allowed, has_single_oracle_warning only advisory (dlc.rs:663); 2-of-2 funding needs both parties (DlcFundingScript)

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-escrow/src/wot.rs:917-960,1099-1180,1328-1450 + wot_mirror.rs:1-120,266-390 + wot_store.rs:50-98,567-795 @MAIN|WotGraph trusted seeds/evaluate, WotMirrorServer/Client feed, ingest_* verify-then-insert|WHO local wallet owner (seeds), artifact signers, mirror operator|EFFECT reputation only: seed Revoke -> local REVOKED verdict; mirror can censor/withhold/delay artifacts & learn fetch timing (no per-pubkey query by design), CANNOT forge cards/vouches/revocations/reviews (signature verified before push_verified/ingest)|HOLDER PROOF yes artifact signer ECDSA/PQ for creation|never moves funds; influence is indirect via counterparty/agent selection; emergency-revocation quota reserve in mirror

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-escrow/src/wot_pq.rs:66-80,344-380,548-720,1097-1140,1783-1800 @MAIN|PostAlgebraicMode HybridDual/HashOnlyEmergency PqIdentityBinding/attestations|WHO identity holder PQ seed + optionally ECDSA key; verifier chooses mode locally|EFFECT key rotation/revocation under hash-only mode rejects ECDSA-bootstrapped initial bindings and fails closed without pre-registered PQ root; mode is local verifier policy not a global switch|HOLDER PROOF yes PQ HashMerkle signature in emergency mode|no fund movement in this module

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-escrow/src/receipt_merkle.rs:690-880,976-1030 @MAIN|OrderedTrustManifest rotate_key/revoke_generation (unauthenticated local struct mutation), SignedWitnessCheckpoint sign_v1/v2/verify, SignedSettlementReceipt|WHO witness key holder (signing), local manifest owner (rotate/revoke)|EFFECT witness can sign false journal Merkle root/checkpoint; verifiers trusting manifest accept it; rotate/revoke require only &mut manifest (local trust config)|HOLDER PROOF checkpoint yes witness ECDSA verified vs manifest|receipts are evidence only, do not spend escrow UTXOs

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-escrow/src/reputation.rs:396-500 + privacy.rs:145-275 @MAIN|evaluate_operator_bond (MSC#1 available-only, disclosure: NOT consensus-slashed, unbonded may operate), AgentCard/TradeReceipt multi-sign, PrivateEscrowSession::derive_2of3 derive_ephemeral_escrow_seckey d'=(d+t)|WHO operator/agent self, trade participants|EFFECT bond is reputational display only - no locking/slashing/seizure code; ephemeral seckey derivation requires base_sk + public trade_nonce (nonce known to all parties does not alone yield d')|HOLDER PROOF yes base sk for ephemeral signing|bond capacity is advisory (recommended_max_trade only)

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-escrow/src/bin/mastercoin-dlc.rs:245-291,454-466,501-566 + bin/mastercoin-wot.rs:79-121 @MAIN|CLI load_wif --wif/--wif-file (4096B cap), write_secret_file nonce, DLC keygen prints secret_hex+wif to stdout, oracle-extract-equivocation prints extracted_secret_hex|WHO local operator|EFFECT full oracle/party/WoT identity authority for whoever holds files/stdout|HOLDER PROOF yes WIF file/inline argv exposure as tx CLI|compressed+network WIF validated; secret files via write_secret_file (opened header, mode not verified in lane read)

- CLASS(a)|SURFACE(both)|rust/crates/mastercoin-swap/src/swap_leg.rs:93-220 + taproot_leg.rs:1-140 + utxo_leg.rs:417-530 + omni_leg.rs:206-295 @MAIN|SwapLeg claim_with_secret/extract_secret_from_claim/build_refund, Taproot/Utxo/Omni legs key-path adaptor claim + BIP68 CSV tapscript refund (1..65535 blocks)|WHO taker with adaptor secret t (claim), maker/refund_sk holder after CSV (refund)|EFFECT claim verifies t*G==adaptor point then completes pre-signed sig to fixed claim_dest; refund verifies refund_sk matches descriptor refund_xonly, enforced on-chain by CSV sequence|HOLDER PROOF yes t preimage-equivalent scalar / refund_sk|no coordinator custody in trait layer; settle_atomic extracts t from legA claim then claims legB (swap_leg.rs:188-205 opened)

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-swap/src/daemon.rs:260-314,691-730,996-1070 @MAIN|MakerConfig/MakerSwapServer POST /swap/propose bip340_adaptor_presign(tweaked internal_sk, claim_sighash supplied by taker)|WHO unauthenticated HTTP taker (no auth in handle_maker_http), maker daemon holds internal_sk hot scalar (Zeroize on Drop)|EFFECT maker auto-presigns ANY 32B claim_sighash after DLEQ+swap_id binding - handler does not reconstruct claim tx or check dest/amount vs quote (taker-side execute_full_negotiation re-derives per daemon.rs:2738 doc); presig alone cannot spend until maker funds P2TR lock and taker completes with t taker generated; DoS bounded MAX_ACTIVE_SWAPS=256/MAX_CONCURRENT_CONNS=16, eviction only claimed or >=2h unfunded|HOLDER PROOF DLEQ proof of t knowledge, no identity|derive_2of2_monero_lock_spend_pk: neither maker (s_maker) nor taker (t) alone sweeps XMR (daemon.rs:88-120)

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-swap/src/daemon.rs:1274-1400,1482-1550 + live.rs:327-470,550-660 @MAIN|POST /swap/settle (+settle_shielded) live backend auto sweep_monero_lock_with_secret / execute_csv_refund / resume_swap_from_journal(force_refund)|WHO maker operator process with refund_sk, xmr_view_sk_le, claim dest configured; settle caller supplies completed BIP340 sig|EFFECT daemon verifies BIP340 sig + cross-curve t_ed before extracting t and auto-sweeping XMR to maker's configured dest; optional on-chain witness check only if claim_txid supplied & btc_rpc present; force_refund resume broadcasts CSV refund (still CSV-gated on-chain)|HOLDER PROOF yes completed adaptor sig|maker can censor/delay settlement, withhold sweep, choose quote/fees (MakerConfig amounts fixed by operator); journal persist_record copies internal/refund/view/spend-share secrets (daemon.rs:575-595)

- CLASS(c)|SURFACE(both)|rust/crates/mastercoin-swap/src/monero_leg.rs:729-795 + live.rs:327-410 @MAIN|MoneroAdapterLeg::claim_with_secret fallback open_wallet + sweep_all, build_refund = rpc.sweep_all(refund_dest) with NO timelock/secret/amount check|WHO whoever controls monero-wallet-rpc endpoint/active wallet (basic auth optional monero_leg.rs:234-245)|EFFECT build_refund immediately sweeps ENTIRE currently-open RPC wallet to refund_dest; claim: derived spend key verified vs lock first, BUT if generate_from_keys fails it open_wallet(filename) fallback then sweep_all - a pre-existing different wallet under that filename would be swept to claim_dest|HOLDER PROOF claim yes t-derived key check before RPC; refund NONE in code (Monero leg relies on wallet separation/unlock state outside this fn)|live sweep_monero_lock_with_secret has same generate/open fallback pattern

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-swap/src/journal.rs:109-160,515-660 + bin/mastercoin-swap.rs:104-125,270-303 @MAIN|SwapJournal SwapJournalSecrets plaintext hex in JSON (adaptor t, btc internal/refund sk, xmr view/spend share), 0700 dir/0600 atomic fsync save, scrub_secrets; maker-serve generates internal/refund/view keys from OS randomness IN MEMORY each start|WHO local filesystem/process owner|EFFECT journal read = holder-equivalent spend/refund/sweep authority over in-flight swaps; without --journal-dir live persistence restart loses ephemeral maker keys -> CSV refund/internal claim impossible (funds locked until counterparty path); no encryption at rest|HOLDER PROOF file possession|secrets zeroized on Drop and zeroed after terminal phase in resume/persist paths opened; shielded seeds via file/env/hex flags (load_seed_from_flags)

- CLASS(b)|SURFACE(both)|rust/crates/mastercoin-swap/src/shielded_leg.rs:58-260 @MAIN|ShieldedPoolLeg fetch_trusted_pool_id/verify_lock/claim/refund vs external ShieldedPoolServer|WHO pool operator (server outside lane), taker with ShieldedWallet view keys|EFFECT in-lane leg fail-closes without taker_wallet, verifies pool_id vs expected, decrypts blinded (asset,amount), disjoint claim epoch<refund_epoch enforced BY POOL SERVER (epoch values taken from server snapshot); pool can censor/delay epochs, withhold snapshots, DoS|HOLDER PROOF yes adaptor secret + wallet proofs for claim|pool custody/solvency of pooled shielded funds cannot be assessed from this leg - see unresolved

- NEGATIVE|no freeze/seize/blacklist/pause/kill-switch of holder funds in swap, escrow (on-chain), sponsor crates|freeze hits are: Omni issuer payloads (wire), dispute.rs local DisputeFrozen, sponsor whitelist=own-service eligibility, frozen balance REPORTING from upstream (server.rs balance route); no admin/owner address const, no pause flag in the 5 crates src (grep patterns above, bodies opened)

- NEGATIVE|no hardcoded privileged address/key authorized by consensus in lane except Exodus HASH160 consts used as EXCLUSION (builder.rs:28-45, dlc.rs:38-85 reject Exodus recipient) and sponsor server.rs:950-953 hardcoded escrow aux pubkeys (finding above)|grep const.*address/key + hardcoded patterns; test keys only inside #[cfg(test)] mods

- NEGATIVE|no regtest/test-only privileged path compiled into production|no [features] in the 5 Cargo.tomls; Network::Regtest is a normal network enum selected by operator flags (sponsor main default Regtest, tx/swap bins parse --network); test_key helpers are #[cfg(test)] only - note sponsor serve defaults to Regtest+127.0.0.1 unless flags set


Lane notes: Surfaces identical except wire shielded_v3/settlement deletion + wot_mirror nonblocking/test removal + bdk_ordering test removal (git diff --stat: 7 files, +16/-1962). All other lane files byte-identical refs per ls-tree+diff, so both-surface findings need no duplicate lines. Local PROCESS authority (WIF files, journal, daemon hot keys) vs ON-CHAIN authority (issuer/guardian/oracle/feature payloads) vs POOL operator authority (sponsor pool auto-sign, shielded pool epochs) distinguished per finding. Read-only: no files edited, no checkout.

- UNRESOLVED: On-chain C++ consensus guards (sender==issuer/delegate/guardian/oracle, feature-activation authorized sender, peg coverage enforcement) are outside this lane - Rust wire/builder performs no authority check, so class(c) payload findings are conditional on consensus accepting the authorized sender as documented in builder/payload comments

- UNRESOLVED: ShieldedPoolServer + mastercoin-shielded wallet/pool custody (referenced by swap shielded_leg/daemon) and mastercoin-issuer ProxyRpcClient (sponsor upstream broadcast/balance) are outside lane - pool operator power over pooled shielded funds and proxy API-key holder power not censused here

- UNRESOLVED: Provenance/private-key knowledge of sponsor server.rs:950-953 hardcoded 3-of-5 aux pubkeys not found elsewhere in repo (git grep both hex strings) - cannot confirm whether private keys are publicly known test keys

- UNRESOLVED: Whether contrib UI (app.js, outside the 5 crates) funds the sample escrow_address returned by /api/v1/escrow/draft or treats it as display-only was not inspected (server includes it via include_str! but UI flow is outside lane files)

- UNRESOLVED: DLC full CET pre-signing ceremony (which party holds adaptor sigs before funding broadcast, refund pre-sign enforcement) only partially read via dlc.rs builders + bin handlers - a party refusing to pre-sign refund before funding is a workflow risk not fully traced

- UNRESOLVED: mastercoin-swap daemon live BTC funding step (who funds P2TR lock and checks XMR-first ordering in MakerLiveBackend flows beyond settle/propose handlers read) not fully traced - presign finding is bounded to handlers actually opened (daemon.rs:950-1100,1274-1400)


### Lane: rust-ops-crates (63 items)

- PATTERN|admin|owner|operator|issuer|authority|privileged|superuser|hits=587@MAIN,583@PR416|in-scope git grep both refs

- PATTERN|freeze|frozen|seize|clawback|confiscat|blacklist|blocklist|denylist|allowlist|whitelist|hits=178@MAIN,175@PR416|both refs

- PATTERN|pause|halt|emergency|kill.?switch|disable|deactivat|hits=56@MAIN,45@PR416|both refs

- PATTERN|mint|grant|revoke|burn|issue|reissue|destroy|hits=681@MAIN,677@PR416|both refs

- PATTERN|upgrade|migrat|activat|feature.?flag|consensus.?change|hard.?fork|hits=30@MAIN,30@PR416|both refs

- PATTERN|secret|private.?key|spending.?key|seed|mnemonic|keystore|signing.?key|hot.?key|custod|hits=380@MAIN,378@PR416|both refs

- PATTERN|multisig|quorum|threshold|federation|watchtower|checkpoint|finality|hits=152@MAIN,152@PR416|both refs

- PATTERN|force|override|bypass|skip.?verif|unchecked|assume.?valid|trusted|hardcoded|hits=65@MAIN,64@PR416|both refs

- PATTERN|fee|seigniorage|treasury|reserve|vault|pool|escrow|sponsor|hits=594@MAIN,584@PR416|both refs

- PATTERN|TODO|FIXME|XXX|stub|unimplemented|todo!|unreachable|hits=5@MAIN,5@PR416|only XXXX-escape strings + voting.rs:627 test unreachable!(); no security-check skip found

- NEGATIVE|seize/confiscate/blacklist/blocklist/denylist transfer path|exact git grep both refs: only indexer state.rs:2843 SavingsClawbackSend display label, rejected 'not yet indexed' in apply_tx_inner fallthrough; no balance-seizure code in scope

- NEGATIVE|global pause/halt/kill-switch|exact grep: no pause/halt/kill-switch symbol in src; only PQ 'emergency' recovery wording

- NEGATIVE|indexer/proxy admin write RPC (setbalance/reorg/inject)|server.rs dispatch_jsonrpc:458 + dispatch_omni_method:640 opened; omni_* served read-only from &OmniState, no mutating RPC

- CLASS(b)|both|rust/crates/mastercoin-indexer/src/server.rs:640@MAIN|dispatch_omni_method omni_getinfo/getstatehash/getbalance/getallbalances*/getproperty/listproperties/getorderbook/getnonfungible*/getpegstatus/gettransaction/getpayload/listblock(s)transactions/getaddresstxhistory/getactivemarkets/getactivations/list+getproposals/getpqrecovery/verifypqclaim|anyone reaching listen addr (+optional Basic auth)|read balances/history/orderbook/peg/votes; cannot move on-chain funds; CAN lie/censor/delay + learn queried addresses (privacy)|HOLDER PROOF: no|takes &OmniState, read lock at server.rs:472-482; operator chooses upstream bitcoind+snapshot so answers are only as trustworthy as operator

- CLASS(b)|both|rust/crates/mastercoin-indexer/src/server.rs:337@MAIN|GET /healthz|anyone, no auth even when RPC auth set|leaks tip/state_hash/counts, liveness only|HOLDER PROOF: no|explicit auth bypass comment+code server.rs:337-355

- CLASS(b)|both|rust/crates/mastercoin-indexer/src/server.rs:43,357@MAIN|ServerConfig expected_auth / handle_connection|indexer operator process|auth OPTIONAL (None if --serve-user/--serve-pass unset); main.rs:260 --listen default 127.0.0.1:8338 but any SocketAddr accepted, plain HTTP no TLS|HOLDER PROOF: no, optional shared Basic password CT-compared server.rs:359|misconfigured public bind = unauthenticated reads + broadcast below; creds sniffable off-loopback

- CLASS(a)|both|rust/crates/mastercoin-indexer/src/server.rs:28,484@MAIN|FORWARD_ALLOWLIST incl sendrawtransaction/testmempoolaccept (+getblock*/getrawtransaction/estimatesmartfee/getmempoolinfo) forwarded to upstream bitcoind|anyone passing optional auth|broadcasts caller-signed tx (indexer NOT purely read-only when upstream set); cannot forge spend|HOLDER PROOF: yes, tx's own Bitcoin signatures verified by bitcoind|canonical re-serialization server.rs:491-497 prevents method smuggling; operator can censor/delay (b)

- CLASS(b)|both|rust/crates/mastercoin-indexer/src/main.rs:136,356@MAIN|--load-snapshot OmniState::from_snapshot_bytes (state.rs:2238)|indexer operator (local file)|serves snapshot balances without replaying chain; only SHA256 checksum + invariants + tip_hash==live hash check main.rs:152-160|HOLDER PROOF: no|crafted snapshot with correct tip_hash+checksum fabricates served balances (deception/censorship, no on-chain movement); no signer/checkpoint signature

- CLASS(b)|both|rust/crates/mastercoin-indexer/src/main.rs:49,259@MAIN|cmd_sync/cmd_serve + ReorgSafeIndexer poller|indexer operator|follows single trusted bitcoind RPC (rpc.rs:166-207 getblockcount/hash/block); reorg rollback whole-state snapshots; --verify-omnicored main.rs:206 optional operator cross-check|HOLDER PROOF: no|wallets in scope do not verify: grep found state_hash only exposed (server.rs:657 omni_getstatehash), no consumer in desktop/mcp/issuer compares it; malicious/eclipsed upstream => false view

- CLASS(b)|main|rust/crates/mastercoin-indexer/src/state.rs:24,337,375@MAIN|MAX_LIST_BLOCK_TXS_RESPONSE_BYTES/MAX_HOLDER_LIST_RESPONSE_BYTES=7MiB + property_holders paging + server.rs json_array_within_budget|RPC caller|DoS bound: oversized listblockstransactions/getallbalancesforid fail closed -8 never truncates|HOLDER PROOF: no|MAIN only; budget asserts < proxy 8MiB cap state.rs:42

- CLASS(b)|pr416|rust/crates/mastercoin-indexer/src/server.rs:735,1146@PR416 (diff vs MAIN server.rs:737,1175)|getallbalancesforid + listblockstransactions + listblocktransactions|RPC caller|PR416 REMOVES byte budgets/paging: unbounded holder/txid replies (memory/bandwidth DoS vs indexer+proxy); future-height listblocktransactions returns [] instead of MAIN -8 out-of-range (server.rs:1158@MAIN) so nonexistent block looks empty|HOLDER PROOF: no|verified via git diff; still cannot move funds

- CLASS(c)|both|rust/crates/mastercoin-indexer/src/state.rs:955@MAIN (mirror of consensus) + issuer ops.rs:173|OmniPayload::Grant via mint_grant Type55|issuer OR delegate address (WIF in IssuerFunding.issuer_inputs[0])|MINTS arbitrary managed-property supply to self/recipient, dilutes holders|HOLDER PROOF: no (affected holders); issuer/delegate BTC signature only, checked prop.issuer/delegate==tx.sender state.rs:974|ON-CHAIN issuer privilege; pegged properties excluded state.rs:964 must use IssueAgainstBond

- CLASS(c)|both|rust/crates/mastercoin-indexer/src/state.rs:1144@MAIN + issuer ops.rs:224,238|FreezeTokens/UnfreezeTokens Type185/186 via freeze_address/unfreeze_address|managed-property issuer only, freezing_enabled required|freezes ALL of target address balance for property (sends/trades/redeem rejected is_frozen state.rs:786,855,1245,1510)|HOLDER PROOF: no (target); issuer signature checked state.rs:1153|genuine freeze; no amount granularity in effect (flag per (addr,pid) state.rs:1159)

- CLASS(c)|both|rust/crates/mastercoin-indexer/src/state.rs:1076,1090@MAIN + issuer ops.rs:151|EnableFreezing Type71 / DisableFreezing Type72|managed issuer|Enable arms freeze power under existing holders; Disable clears ALL frozen flags state.rs:1105|HOLDER PROOF: no|MAIN issuer CLI main.rs:28,529 exposes disable-freezing; PR416 main.rs removes CLI command+import (ops.rs:162 disable_freezing library fn remains both) so PR416 CLI users cannot disarm via tool

- CLASS(c)|both|rust/crates/mastercoin-indexer/src/state.rs:1058@MAIN + issuer ops.rs:252|ChangeIssuer Type70|current issuer -> reference-output address|transfers ALL issuer powers (mint/freeze/delegate) to new address|HOLDER PROOF: no (holders); current issuer sig state.rs:1070|prohibited on pegged state.rs:1060

- CLASS(c)|both|rust/crates/mastercoin-indexer/src/state.rs:1107,1125@MAIN + issuer ops.rs:268,284|AddDelegate/RemoveDelegate Type73/74|managed issuer|delegate gains Grant+IssueAgainstBond mint rights (state.rs:974,1709) but NOT freeze/revoke/change-issuer|HOLDER PROOF: no|prohibited on pegged state.rs:1110 (note: IssueAgainstBond still allows pre-existing delegate check)

- CLASS(a)|both|rust/crates/mastercoin-indexer/src/state.rs:1035@MAIN + issuer ops.rs:199|Revoke Type56 burn_revoke|managed issuer|burns ONLY issuer's own balance (debit tx.sender state.rs:1053), reduces total supply|HOLDER PROOF: yes issuer spend of own tokens|no holder balance reachable; supply-shrink only

- CLASS(a)|both|rust/crates/mastercoin-indexer/src/state.rs:773,810,850@MAIN|SimpleSend/SendAll/SendToMany, MetaDEx/DEx, crowdsale close (1476), NFT SetNonFungibleData owner check (1559)|holder = tx.sender (Bitcoin input owner)|moves only sender balances, frozen sender rejected; crowdsale IssuanceFixed/Managed creates property with issuer=creator (state.rs:909,947)|HOLDER PROOF: yes BTC tx signatures at L1 (indexer trusts parsed sender from confirmed block)|within indexer mirror no third-party debit path seen; issuer_percentage crowdsale mint follows holder's voluntary participation send state.rs:796

- CLASS(c)|both|rust/crates/mastercoin-indexer/src/state.rs:1774@MAIN + issuer ops.rs:466|BondWithdraw Type60 withdraw_bond (Request/Execute/Cancel)|pegged-property issuer|withdraws pooled BOND_RESERVE backing all holders after withdraw_delay timelock, blocked by pending redemptions + post-withdraw coverage check_peg_coverage:2854|HOLDER PROOF: no|can devalue backing down to coverage floor; guards state.rs:1788,1828,1845 opened

- CLASS(c)|both|rust/crates/mastercoin-indexer/src/state.rs:1700,1670@MAIN + issuer ops.rs:428,413|IssueAgainstBond Type58 / BondDeposit Type57|issuer or delegate / issuer only|mints pegged units capped by check_peg_coverage (PhaseA ratio / PhaseB oracle lower-median x buffer, state.rs:2854-2885)|HOLDER PROOF: no (holders)|mint bounded by reserve+oracle price, still privileged issuance

- CLASS(c)|both|rust/crates/mastercoin-indexer/src/state.rs:1895@MAIN + issuer ops.rs:520|OracleSetUpdate Type62|pegged issuer|INSTANTLY replaces oracle set+threshold and prunes attestations (no timelock in indexer code despite ops.rs:519 doc 'timelocked') => can install own oracles then inflate price/coverage|HOLDER PROOF: no|direct assignment peg.config.oracles=..., PhaseB only

- CLASS(c)|both|rust/crates/mastercoin-indexer/src/state.rs:1870@MAIN + issuer ops.rs:493|PriceAttestation Type61|addresses in peg.config.oracles|quorum (oracle_threshold) of attestations sets lower-median price governing mint/withdraw capacity state.rs:2868-2880|HOLDER PROOF: no; oracle BTC sig (sender in set)|threshold oracles colluding can devalue/overissue; single oracle bounded by quorum+lower-median

- CLASS(a)|both|rust/crates/mastercoin-indexer/src/state.rs:1730@MAIN + issuer ops.rs:447|RedeemRequest Type59|pegged holder|locks (reserve) own tokens for redemption / amount=0 cancels+refunds own|HOLDER PROOF: yes sender sig, debit own balance state.rs:1755|note issuer BondWithdraw blocked while these pending

- CLASS(a)|both|rust/crates/mastercoin-indexer/src/pq_recovery.rs:183,312@MAIN + server.rs:1550|omni_verifypqclaim verify_emergency_claim|holder with pre-cutoff MCQR HashMerkle key|verifies pure-hash WOTS/Merkle sig vs latest binding at/below cutoff (post-cutoff hijack rotations ignored :160) and returns snapshot balances; non-HashMerkle schemes rejected :274|HOLDER PROOF: yes PQ secret signature over mcqr_claim_digest|read-only verdict, indexer does not itself move funds; operator can lie about verdict (b)

- CLASS(b)|both|rust/crates/mastercoin-indexer/src/voting.rs:296,463@MAIN + server.rs:1423|Tier1 MCVT proposals/votes omni_list/getproposals|any confirmed tx sender creates proposal/votes; snapshot balance-weighted quorum/threshold tally (128-bit :511)|governance SIGNAL only: query-index excluded from state_hash (voting.rs:7), tally does not move funds or change rules in this code|HOLDER PROOF: votes are sender txs, frozen at snapshot excluded :448|indexer operator can misreport tally (b); no execution path in scope

- CLASS(b)|both|rust/crates/mastercoin-indexer/src/state.rs:1920-ish ActivateFeature arm@MAIN (apply_tx_inner tail)|ActivateFeature/DeactivateFeature/OmniCoreAlert/AnyData accepted Ok(()) no-op in indexer|tx sender (historically Exodus-gated in C++, not enforced here)|indexer does NOT flip any feature/consensus behaviour on these; omni_getactivations server.rs:1394 is a read|HOLDER PROOF: n/a|activation effect if any lives in C++ core (out of scope, see unresolved)

- CLASS(b)|both|rust/crates/mastercoin-proxy/src/allowlist.rs:9,63@MAIN|READ_ALLOWLIST 43 exact methods + BROADCAST_ALLOWLIST=[sendrawtransaction]; PR416 42 (omni_getcrowdsale removed, allowlist.rs diff)|API-key holder, class-gated config.rs:50 KeyEntry.allows|read-only chain/Omni queries; explicitly excludes wallet methods incl omni_getwalletbalances/gettransaction (header :3)|HOLDER PROOF: no for reads (public chain data)|proxy operator issues/revokes keys + per-key rate limits (config.rs:15) = censorship/DoS/privacy (sees key_id, method, IP, timing; server.rs:499 logs method+key_id+status), cannot forge spends

- CLASS(a)|both|rust/crates/mastercoin-proxy/src/server.rs:423,460@MAIN + broadcast.rs:15|POST sendrawtransaction|Broadcast-class API key|local sanity (deserialize, >=1 in/out, size cap) then forwards canonical body ONCE zero retries to backend with operator backend_rpc_auth upstream.rs:42|HOLDER PROOF: yes signatures in raw tx (proxy does not sign/hold keys)|proxy can censor/delay/reorder submission timing and see tx before broadcast (front-running info) (b), code path does not modify tx bytes

- CLASS(b)|both|rust/crates/mastercoin-proxy/src/config.rs:129,161@MAIN + main.rs:23|ProxyConfig.validate|proxy operator process|no native TLS: non-loopback bind requires --behind-tls-proxy assertion only (no proof TLS exists); refuses empty keys / test:test backend creds; API keys stored SHA256 hash config.rs:18, CT compare auth.rs:10,34; backend creds plaintext in memory from file/env|HOLDER PROOF: no|compromised operator/backend creds = full backend RPC access *bypassing allowlist* at backend directly (process trust)

- CLASS(b)|both|rust/crates/mastercoin-proxy/src/server.rs:300,334,365,387,403@MAIN|GET /healthz /readyz unauth; POST pipeline: auth->parse(single, no batch)->classify -32601->class 403->per-key/IP ratelimit 429 ratelimit.rs->concurrency 64->forward capped response|anyone for health, key holders for RPC|availability/ordering powers only; responses passed through unmodified (status+body resp, server.rs:467) but client has no in-scope verification so malicious operator process/backend can lie|HOLDER PROOF: no|fee: only BroadcastConfig min_fee_rate floor field config.rs:91 unused in validate_broadcast_tx beyond size/parse (no fee skimming possible, no tx edit)

- CLASS(b)|both|rust/crates/mastercoin-proxy/src/zmq.rs:9,68@MAIN|ZMQ republisher rawblock/rawtx only|subscribers on loopback (non-loopback needs allow_private_non_loopback config.rs:114)|can drop/delay notifications (rate cap + slow-consumer drop) liveness only|HOLDER PROOF: no|read-only fanout, no injection API

- CLASS(c)|both|rust/crates/mastercoin-issuer/src/main.rs:52,68@MAIN + ops.rs:61|CLI funding: --utxo txid:vout:sats:kind[:WIF] (issuer_inputs[0]=issuer identity), --fee-utxo same with optional sponsor WIF, parse_utxo SecretKey::from_wif main.rs:82|whoever holds issuer/fee WIF strings (CLI argv: shell history + ps-visible)|signs offline via mastercoin-tx; broadcast only if --broadcast + --proxy + --api-key + built.signed (finish_tx main.rs:101)|HOLDER PROOF: yes WIF signatures, but key material handled as plaintext argv (exposure)|all (c) issuer ops above are exercised ONLY through this WIF; dry-run default air-gapped; fee sponsor pays BTC fees/dust only, cannot redirect Omni payload without issuer input sig (builder out of scope)

- CLASS(a)|both|rust/crates/mastercoin-issuer/src/ops.rs:115,374,301,327,356@MAIN + main.rs usage:25|issue_managed/pegged property, batch_send_to_many (own funds), anchor_shielded_checkpoint (MSC1 state-root, anyone funding inputs), bind_pq_recovery Type200 (forced StrictAtRest ops.rs:351)|creator/sender WIF holder|creates property (becomes privileged issuer), pays own recipients, anchors checkpoint data, binds own address PQ root|HOLDER PROOF: yes sender sig|checkpoint poster not authenticated as pool operator in this builder—acceptance is shielded-layer concern (out of scope)

- CLASS(b)|both|rust/crates/mastercoin-issuer/src/report.rs:33+rpc_client.rs:32@MAIN|report/fetch_compliance_report (omni_getproperty+getallbalancesforid via proxy X-API-Key, optional auditor_view_key_id label string only)|proxy API-key holder|enumerates all holder balances for property (privacy/compliance disclosure), cannot move|HOLDER PROOF: no|auditor_view_key_id is just an id echoed report.rs:17, not a decryption key in this crate

- CLASS(b)|main|rust/crates/mastercoin-mcp/src/lib.rs:481,705@MAIN|MCP tools/list 27 tools: mastercoin_status, omni_get_peg_status/activemarkets/orderbook/nfts/list+getproposals, commerce_get_balance/verify_operator_bond/sponsor_status/wot_summary/verify_passport/evaluate, estimate_security_and_cost, qsb_audit_bundle/resume_checkpoint, shielded_get_wallet/sync_pool|local MCP agent (stdio, loopback daemons only cfg.validate lib.rs:236)|reads incl shielded address+balance via server-side token (privacy), WoT local graph eval; PR416 removes omni_get_active_markets+omni_get_orderbook (lib.rs diff) availability only|HOLDER PROOF: no; credentials held in McpConfig memory lib.rs:168 (rpc_pass, proxy_api_key, shielded_token_hex) never returned, FORBIDDEN_SECRET_SUBSTRINGS scrub lib.rs:46|operator who launches MCP grants agent these reads; timing pad on shielded relays lib.rs:1236-1265

- CLASS(c)|both|rust/crates/mastercoin-mcp/src/lib.rs:794,816,843@MAIN|signet_get_faucet_address=getnewaddress, signet_get_balance=getbalance+listunspent+omni_getinfo, qsb_create_address=createqsbaddress, qsb_pool_status, qsb_export_grind_bundle=exportqsbgrind (zero-secret audited lib.rs:993)|MCP agent -> DIRECT omnicored wallet RPC rpc_call lib.rs:782 (NOT proxy allowlist; wallet + Basic creds from cfg)|agent can make daemon wallet GENERATE new keys/addresses unlimited + expose full UTXO set (privacy), no confirm, no pre-key mainnet fence (only fund/send have it)|HOLDER PROOF: no (agent self-invokes)|keys stay in daemon wallet; spending still needs fund/spend paths; loopback-only rpc_addr

- CLASS(c)|both|rust/crates/mastercoin-mcp/src/lib.rs:852@MAIN + approval_audit.rs:164|qsb_fund_address -> fundqsbaddress|MCP agent|MOVES daemon-wallet BTC 0.00035..0.1 cap to QSB address|HOLDER PROOF: no human proof in protocol: gates are (network,allow_mainnet) fence + actor principal SHAPE validation (approval_audit.rs:120 self-configured strings, not authenticated) + audit record + confirm=true boolean agent itself supplies after dry-run lib.rs:939|local-process/agent authority; mainnet needs operator --allow-mainnet at launch (default signet/false lib.rs:195)

- CLASS(c)|both|rust/crates/mastercoin-mcp/src/lib.rs:1266@MAIN|shielded_send_private -> POST /wallet/send with cfg shielded_token_hex|MCP agent|MOVES shielded funds to agent-supplied recipient keys/asset/amount|HOLDER PROOF: same as above: pre-key fence + secret-key scrub refusal lib.rs:1285 + dry-run unless agent passes confirm=true lib.rs:1372, amount>0, no amount cap seen|daemon holds spend keys (out of scope); MCP is an auto-sign relay once confirm supplied

- CLASS(b)|both|rust/crates/mastercoin-mcp/src/http.rs call via lib.rs:782 (rpc_call) + main.rs flags|MCP transport|operator process|stdio only (no network listener in lib.rs/main.rs grep), refuses non-loopback daemon/sponsor/socks5 addrs, wot mirrors capped/validated lib.rs:256|HOLDER PROOF: n/a|no remote-control server; whoever can spawn stdio process = operator

- CLASS(b)|both|rust/crates/mastercoin-desktop/src/lib.rs:92,344,386@MAIN|Desktop HTTP surface: GET /,/styles.css,/app.js,/api/v1/health,contacts(GET/POST/delete),estimate,qsb/wizard-audit,status,commerce wot/summary+mirrors,status/quote/operator-bond/balance reads via sponsor proxy, POST /api/v1/l1/rpc 10-method read allowlist handle_l1_rpc:1579 (server-side proxy_api_key)|any local process/browser reaching loopback|loopback-only validate lib.rs:102 (listen+backends+socks5+qsb), anti-CSRF Host/Origin/Sec-Fetch-Site/Content-Type lib.rs:344-383, 64KiB cap, BUT no session/bearer auth on desktop API itself—any local user/process passing header checks is trusted|HOLDER PROOF: no|reads + contact-book mutation + sponsor escrow-draft forward lib.rs:561 (draft only as named; sponsor internals out of scope)

- CLASS(c)|both|rust/crates/mastercoin-desktop/src/lib.rs:477@MAIN|POST /api/v1/shielded/send (+sync:474, cover:485, subaddress:464) -> proxy_shielded with server-side Bearer token lib.rs:2239|local API caller (see above, no desktop auth)|SEND moves shielded funds (defaults batched:true lib.rs:789), cover spends fees/notes for decoys, subaddress derives receiving addresses|HOLDER PROOF: NO confirm/passphrase/signature check in send route (only normalize_shielded_send_body_for_network); token is operator-supplied at launch, browser never sees it lib.rs:12|local-process custodied by shielded daemon; strongest desktop finding

- CLASS(c)|both|rust/crates/mastercoin-desktop/src/lib.rs:492,2121,2151@MAIN|POST /api/v1/shielded/backup, /export-seed, /restore|local API caller|backup: needs confirm=true+passphrase 8..512 (handle:2090) returns encrypted MCW; export-seed: confirm_reveal_secret=true self-asserted (2121) returns RAW SEED from daemon; restore: confirm_overwrite=true + exactly one of mcw_base64(+passphrase)/recovery_code/seed_hex (2151) OVERWRITES daemon wallet|HOLDER PROOF: boolean flags only, no passphrase for export/restore-by-seed|seed disclosure = full future spend by recipient; restore = wallet replacement/DoS

- CLASS(b)|both|rust/crates/mastercoin-desktop/src/lib.rs:489@MAIN|GET /api/v1/shielded/audit-key|local API caller, NO confirm gate (contrast mobile)|proxies daemon auditor view key => privacy loss (view/decrypt, cf mobile export fields x25519_sk/mlkem768_dk lib.rs mobile:571), not spend|HOLDER PROOF: no|also GET shielded/status/address/subaddresses/balance lib.rs:460-472 unauthenticated-local reads

- CLASS(c)|both|rust/crates/mastercoin-desktop/src/lib.rs:450,1830,1837,1954,2047@MAIN|POST /api/v1/qsb/create|fund|spend|backup + export-grind:1881 via qsb_rpc_call:1796 (Basic creds server-side, wallet path)|local API caller|create: daemon generates QSB keys no gate; fund: confirm=true + amount>=0.0003 no upper cap seen (1837) -> fundqsbaddress moves wallet BTC; spend: NO confirm gate, validates HORS index sets -> createqsbspend moves QSB funds; backup: confirm=true+absolute no-.. path (2047,2029) -> backupwallet writes wallet file to caller-chosen path|HOLDER PROOF: booleans/indices only at desktop layer; spending keys in bitcoind QSB wallet|export-grind bundle zero-secret audited before return (lib.rs:1935 audit_qsb_wizard_bundle) (b for that route)

- CLASS(a)|both|rust/crates/mastercoin-desktop/src/lib.rs:642@MAIN|POST /api/v1/commerce/private-escrow PrivateEscrowSession::derive_2of3(buyer,seller,agent pubkeys,trade_nonce)|local caller supplies 3 pubkeys|derives ephemeral 2-of-3 P2SH escrow address+blinded receipt; holds NO private keys, moves nothing until parties fund/sign|HOLDER PROOF: eventual spend needs 2 of 3 parties' sigs (multisig)|agent is 1 of 3: agent+either party can release by design; desktop itself custodians nothing

- CLASS(b)|both|rust/crates/mastercoin-desktop/src/lib.rs:938,1001,1042,1087,1479@MAIN|WoT seed/evaluate/export-passport/ingest/mirror-sync|local caller|seed adds/removes trusted pubkeys in local graph (:982) affecting local trust decisions; ingest verifies DER sigs before mutation (:1137-1301); mirror-sync fetches configured mirrors (censorship: seed-only partition counts :1442)|HOLDER PROOF: ingest yes (issuer sigs), seed no|local rules/privacy only, no funds

- CLASS(b)|both|rust/crates/mastercoin-desktop/src/supervisor.rs:13,116@MAIN|ManagedDaemons::start --managed|desktop operator process|auto-generates 256-bit shielded Bearer token generate_random_hex_32:13, spawns sibling binaries (PATH/sibling search find_sibling_binary:78); token passed as CLI argv --token-hex (ps-visible) supervisor.rs:~150 while wallet passphrase correctly via env MASTERCOIN_SHIELDED_PASSPHRASE; .onion pool requires socks5 validate_pool_target:27|HOLDER PROOF: n/a|process-supervision + token-exposure + binary-planting (sibling/PATH) are local-operator risks; children killed on Drop

- CLASS(b)|main|rust/crates/mastercoin-desktop/src/lib.rs:227@MAIN|spawn_desktop_server set_nonblocking(false)|local caller|MAIN fixes split-arrival request handling; PR416 removes fix+test (diff) => slow/piecemeal clients may be rejected (availability)|HOLDER PROOF: n/a|no privilege change

- CLASS(a)|both|rust/crates/mastercoin-mobile-ffi/src/lib.rs:291,348,423@MAIN|wallet_create/unlock/lock/status/subaddress|host app process (C-ABI caller)|create: OS-random 32B seed fill_os_random:312, returns recovery_code+encrypted MCW1 (passphrase>=8) ONCE to caller; seed kept SecretBytes in session map :325 (max 16 handles, random 52-bit handle :49); unlock: exactly one of MCW+passphrase/recovery_code/seed_hex :352; lock removes session :423|HOLDER PROOF: passphrase/recovery/seed is the proof; handle thereafter is bearer capability|key custody = app process memory; no enclave/biometric gate in FFI

- CLASS(a)|both|rust/crates/mastercoin-mobile-ffi/src/lib.rs:519,550,505@MAIN|wallet_send_shielded / send_cover / sync|any in-process caller holding session handle|send_private(_batched default true) moves shielded notes; cover sends decoy traffic; sync pulls pool notes|HOLDER PROOF: unlocked seed via handle only—NO confirm flag, passphrase, or amount cap in send_shielded_impl (contrast backup/audit below)|class (a) as holder's own app API, but compromised host code drains without per-tx auth factor

- CLASS(a)|both|rust/crates/mastercoin-mobile-ffi/src/lib.rs:464,490,562@MAIN|wallet_backup_mcw (confirm+passphrase), wallet_export_recovery (confirm_reveal_secret -> full recovery code, warns 'anyone can spend' :501), wallet_export_audit_key (confirm -> spend_pk + x25519_sk + mlkem768_dk view secrets :571)|handle holder|encrypted backup safe to export; recovery export = full spend secret disclosure by design; audit key = privacy disclosure not spend|HOLDER PROOF: self-asserted booleans (in-process caller is trust root)|no remote surface: FFI only, MAX_FFI_INPUT 256KiB, panic-guarded ffi_guard:118

- CLASS(a)|both|rust/crates/mastercoin-mobile-ffi/src/lib.rs:731,816,579,666@MAIN|build_l1_simple_send (optional privkey_hex 64hex per-call, copies zeroized :774-780, signs offline, returns raw_tx_hex, NO broadcast), audit_qsb_bundle (blocks contains_preimages/secret keys :833), validate_address, estimate_send (fee clamps)|host app|signs only supplied UTXO/key; unsigned if no key|HOLDER PROOF: yes supplied privkey|privkey transits FFI JSON string (caller memory hygiene); fee_rate clamped 1..5000 :769 sponsor-estimate only, no fee diversion

- CLASS(b)|both|rust/crates/mastercoin-indexer/src/rpc.rs:41,243 + proxy upstream.rs:42 + mcp http.rs via lib.rs:782@MAIN|all backend RPC clients|operators|plain HTTP Basic/X-API-Key over operator-chosen sockets (loopback enforced only in mcp/desktop validate; indexer upstream & issuer --proxy & proxy backend_addr operator-chosen with no TLS in code)|HOLDER PROOF: n/a|credential/privacy exposure if operator routes off-loopback; keys at rest: proxy hashes only, indexer expected_auth base64 in memory server.rs:64, issuer api_key CLI string rpc_client.rs:12


Lane notes: Surfaces identical except 6 diff files (indexer server/state budgets+paging, issuer disable-freezing CLI, MCP orderbook tools, proxy omni_getcrowdsale 43->42, desktop nonblocking fix) — all MAIN-only additions; PR416 is functionally older there, no new privilege added by PR416, two removed DoS/safety guards noted. Indexer state.rs is a consensus MIRROR: (c) issuer/oracle findings describe on-chain sender checks it enforces identically on both refs; ultimate authority is the confirmed Bitcoin tx sender. Distinguish: (1) on-chain issuer/delegate/oracle addresses = genuine (c); (2) local process (indexer/proxy/desktop/MCP operator, mobile host app) = custody/lie/censor powers over their own users, cannot forge holder signatures; (3) no pooled-fund custodian in scope except peg BOND_RESERVE governed on-chain and shielded pool via external daemon.

- UNRESOLVED: C++ omnicore consensus parity for indexer-mirrored rules (Grant/Freeze/peg/activations Exodus gating) — out of assigned scope, not inspected

- UNRESOLVED: shielded-wallet daemon (/wallet/*), sponsor (/api/v1/*), bitcoind QSB wallet RPCs (fundqsbaddress/createqsbspend/backupwallet) internals — desktop/MCP/mobile trust them; their key custody, epoch-batch/pool operator powers, and sponsor escrow signing not in assigned crates

- UNRESOLVED: mastercoin-tx builder internals (signing, change/fee-sponsor handling, 3x dust) relied on by issuer/mobile — only call sites inspected

- UNRESOLVED: desktop ui/app.js client-side confirm dialogs — server routes inspected, UI enforcement not line-audited (server accepts confirm booleans regardless of UI)

- UNRESOLVED: MCP record_approval_decision behaviour when no --approval-audit-log configured (fail-closed only on write error path seen at call sites) — body beyond line 220 of approval_audit.rs not opened

- UNRESOLVED: indexer state.rs MetaDEx/DEx/crowdsale/NFT matching fairness (ordering/price priority) — sender-only debits verified, full matching-engine audit not done


### Lane: cpp-omnicore-tx (63 items)

- PATTERN|admin|owner|operator|issuer|authority|privileged|superuser|hits=212 both refs|scope files listed in task, git grep -i on origin/main and PR416 identical counts

- PATTERN|freeze|frozen|seize|clawback|confiscat|blacklist|blocklist|denylist|allowlist|whitelist|hits=72 both refs|all hits are freeze/whitelist-sender, zero seize/clawback/blacklist in tx/sp/dex/mdex/tally/sto/omnicore.cpp

- PATTERN|pause|halt|emergency|kill-switch|disable|deactivat|hits=37 both refs|disable-freezing + deactivation + disabledevmsc only

- PATTERN|mint|grant|revoke|burn|issue|reissue|destroy|hits=232 both refs|grant/revoke/create/crowdsale/peg-issue paths opened below

- PATTERN|upgrade|migrat|activat|feature-flag|consensus-change|hard-fork|hits=109 both refs|activation/deactivation + IsFeatureActivated gates

- PATTERN|secret|private-key|spending-key|seed|mnemonic|keystore|signing-key|hot-key|custod|hits=12 both refs|only Class-B obfuscation seed (=sender address) and seedblocks, no keys

- PATTERN|multisig|quorum|threshold|federation|watchtower|checkpoint|finality|hits=61 both refs|Class-B bare multisig encoding + hardcoded authority multisigs + peg oracle threshold + fee thresholds

- PATTERN|force|override|bypass|skip-verif|unchecked|assume-valid|trusted|hardcoded|hits=13 both refs|fForceErase iterator flag, view forceOverride, alert force-upgrade comment; no verification skip

- PATTERN|fee|seigniorage|treasury|reserve|vault|pool|escrow|sponsor|hits=237 both refs|tally reserves, STO/MetaDEx fees to fee cache, peg bond pool; no treasury/vault address

- PATTERN|TODO|FIXME|XXX|stub|unimplemented|hits=15 both refs|inspected: nAmended typing, UI price display, Exodus sum-all-values; none skips a security check

- PATTERN|scope diff|hits=0|git diff origin/main origin/muse/20261217-306-force-exit-build over all lane files is empty, therefore every finding below is SURFACE=both at identical lines

- CLASS(a)|both|src/omnicore/omnicore.cpp:891 (Class A/B largest-input) and :931 (Class C first-vin)|parseTransaction sender derivation, foundation of all tx auth|WHO: BTC UTXO spender|EFFECT: sender string used for every balance/issuer check in tx.cpp|HOLDER PROOF: yes, valid BTC spend (sig/script) of the input(s) selected at :920-923 / :981-982; co-spent A/B inputs resolve to largest-sum address only

- CLASS(a)|both|src/omnicore/tx.cpp:1625|Tx0 MSC_TYPE_SIMPLE_SEND logicMath_SimpleSend|WHO: holder (sender)|EFFECT: sender BALANCE -> receiver BALANCE at :1666-1667|HOLDER PROOF: yes BTC-input spend as sender; balance check :1652-1661, frozen senders rejected earlier at :1427

- CLASS(a)|both|src/omnicore/tx.cpp:1676|Tx3 SEND_TO_OWNERS logicMath_SendToOwners + sto.cpp:35 STO_GetReceivers|WHO: holder (sender)|EFFECT: distributes sender's own nValue pro-rata to other holders :1785-1786, charges sender TRANSFER_FEE_PER_OWNER (v0 burned :1770, v1 to fee cache :1773)|HOLDER PROOF: yes sender spend; receivers need no proof to be credited but only sender funds move

- CLASS(a)|both|src/omnicore/tx.cpp:1808|Tx4 SEND_ALL logicMath_SendAll|WHO: holder|EFFECT: moves every ecosystem BALANCE of sender to receiver :1864-1865, frozen properties skipped :1848-1851|HOLDER PROOF: yes sender spend

- CLASS(a)|both|src/omnicore/tx.cpp:1881|Tx5 SEND_NONFUNGIBLE logicMath_SendNonFungible|WHO: NFT range owner|EFFECT: moves NFT range sender->receiver :1951-1953|HOLDER PROOF: yes sender spend plus range-owner check rangeStartOwner==sender :1935-1941

- CLASS(a)|both|src/omnicore/tx.cpp:1961|Tx7 SEND_TO_MANY logicMath_SendToMany|WHO: holder|EFFECT: sender -> many receivers :2050-2051|HOLDER PROOF: yes sender spend + balance :1988; note tx.h:81-82 mainnet unreachable while MSC_SEND_TO_MANY_BLOCK not activated, live testnet/regtest

- CLASS(a)|both|src/omnicore/tx.cpp:2058 + src/omnicore/dex.cpp:190|Tx20 TRADE_OFFER logicMath_TradeOffer/DEx_offerCreate|WHO: holder/seller|EFFECT: own BALANCE -> SELLOFFER_RESERVE dex.cpp:250-251; update/cancel via DEx_offerDestroy returns reserve to self dex.cpp:269-280|HOLDER PROOF: yes seller spend; keyed by addressSeller==sender in tx.cpp:2115-2159

- CLASS(a)|both|src/omnicore/tx.cpp:2178 + src/omnicore/dex.cpp:324|Tx22 ACCEPT_OFFER_BTC DEx_acceptCreate|WHO: any buyer|EFFECT: moves seller SELLOFFER_RESERVE -> ACCEPT_RESERVE dex.cpp:366-367 (locks seller tokens until payment window expiry eraseExpiredAccepts dex.cpp:613)|HOLDER PROOF: buyer BTC spend + tx fee >= offer min_fee dex.cpp:349; seller proof is prior offer creation (griefing lock possible within offered terms)

- CLASS(a)|both|src/omnicore/dex.cpp:497 + omnicore.cpp:1343|DEx BTC payment (no Omni type, Class A) DEx_payment/HandleDExPayments|WHO: buyer paying BTC to seller address|EFFECT: seller ACCEPT_RESERVE -> buyer BALANCE proportional to BTC paid dex.cpp:587-588|HOLDER PROOF: yes buyer BTC spend; seller pre-consented via offer+accept reserves, accept must exist dex.cpp:529-531

- CLASS(a)|both|src/omnicore/tx.cpp:2209 + src/omnicore/mdex.cpp:484 + mdex.cpp:133|Tx25 METADEX_TRADE MetaDEx_ADD/x_Trade|WHO: holder placing order|EFFECT: matches resting orders moving both parties balances mdex.cpp:282-287, remainder BALANCE->METADEX_RESERVE :507-508; 0.05% fee on non-OMNI pairs to fee cache if FEATURE_FEES :265-275|HOLDER PROOF: yes sender spend; counterparty pre-consented by resting order at its price (price asserts :253-258)

- CLASS(a)|both|src/omnicore/mdex.cpp:519|Tx26 METADEX_CANCEL_PRICE MetaDEx_CANCEL_AT_PRICE|WHO: order owner only (p_mdex->getAddr()!=sender_addr skipped :548)|EFFECT: own METADEX_RESERVE -> BALANCE :557-558|HOLDER PROOF: yes sender spend matching order address

- CLASS(a)|both|src/omnicore/mdex.cpp:573|Tx27 METADEX_CANCEL_PAIR|WHO: order owner only :597|EFFECT: own reserve -> balance :606-607|HOLDER PROOF: yes

- CLASS(a)|both|src/omnicore/mdex.cpp:625|Tx28 METADEX_CANCEL_ECOSYSTEM|WHO: order owner only :654|EFFECT: own reserves -> balance :663-664|HOLDER PROOF: yes

- CLASS(a)|both|src/omnicore/tx.cpp:2425|Tx50 CREATE_PROPERTY_FIXED logicMath_CreatePropertyFixed|WHO: anyone (becomes issuer)|EFFECT: creates NEW fixed property, issuer=sender :2466, mints nValue to creator only :2482|HOLDER PROOF: yes creator BTC spend; no pre-existing holders of the new property to devalue

- CLASS(a)|both|src/omnicore/tx.cpp:2490 + :1546|Tx51 CREATE_PROPERTY_VARIABLE (crowdsale) + logicHelper_CrowdsaleParticipation|WHO: creator=issuer; later any holder sending desired property to issuer|EFFECT: participation mints sale tokens to buyer :1602 and issuer-percentage bonus to issuer :1605 per issuer-set terms (percentage/early_bird stored :2572-2579)|HOLDER PROOF: yes each buyer spend triggers own purchase; issuer bonus is disclosed sale terms, not a debit of holders

- CLASS(c)|both|src/omnicore/tx.cpp:2587|Tx53 CLOSE_CROWDSALE logicMath_CloseCrowdsale|WHO: crowdsale issuer (my_crowds keyed by sender :2615, property match :2622)|EFFECT: ends sale early for all future participants and mints missed issuer bonus to issuer :2642-2643|HOLDER PROOF: no - participants/holders give no proof; issuer spend alone, guard is sender-owns-active-crowdsale

- CLASS(a)|both|src/omnicore/tx.cpp:2653|Tx54 CREATE_PROPERTY_MANUAL (managed) logicMath_CreatePropertyManaged|WHO: anyone (becomes issuer)|EFFECT: creates managed property manual=true :2757 issuer=sender :2742, zero initial supply; peg_flag variant gated FEATURE_PEGGED :2691-2695 stores ratio/oracles :2761-2774|HOLDER PROOF: yes creator spend at creation, but this is the root that enables later class-(c) Grant/Freeze over future holders

- CLASS(c)|both|src/omnicore/tx.cpp:2789|Tx55 GRANT_PROPERTY_TOKENS logicMath_GrantTokens|WHO: property issuer OR delegate (delegate if set else issuer :2830-2846), managed only :2820, forbidden on pegged :2825|EFFECT: mints arbitrary nValue to receiver :2880 diluting/devaluing all existing holders, cap only MAX_INT_8_BYTES total :2848-2857|HOLDER PROOF: no affected-holder proof; only issuer/delegate BTC spend

- CLASS(a)|both|src/omnicore/tx.cpp:2897|Tx56 REVOKE_PROPERTY_TOKENS logicMath_RevokeTokens|WHO: any holder of a managed property (NO issuer check for non-peg)|EFFECT: burns sender's OWN balance only :2943 balance check, :2969 debit sender|HOLDER PROOF: yes sender spend; pegged variant restricted to issuer burning own balance :2938-2941 - issuer cannot revoke other holders tokens here

- CLASS(c)|both|src/omnicore/tx.cpp:2978|Tx70 CHANGE_ISSUER_ADDRESS logicMath_ChangeIssuer|WHO: current issuer only sender==sp.getIssuer(block) :3009-3012|EFFECT: transfers all issuer powers (grant/freeze/delegate) to receiver :3041-3044 under existing holders; live-peg transfer blocked :3014-3022|HOLDER PROOF: no holder proof, issuer spend only

- CLASS(c)|both|src/omnicore/tx.cpp:3063|Tx71 ENABLE_FREEZING logicMath_EnableFreezing|WHO: issuer only :3098, managed :3088, not pegged :3093|EFFECT: arms freeze power over every holder :3116, live immediately or after OMNI_FREEZE_WAIT_PERIOD if FEATURE_FREEZENOTICE :3108-3114|HOLDER PROOF: no

- CLASS(c)|both|src/omnicore/tx.cpp:3122 + omnicore.cpp:368|Tx72 DISABLE_FREEZING|WHO: issuer only :3152|EFFECT: disarms freezing and unfreezes ALL frozen addresses omnicore.cpp:379-387|HOLDER PROOF: no (beneficial but issuer-controlled rule change)

- CLASS(c)|both|src/omnicore/tx.cpp:3168|Tx185 FREEZE_PROPERTY_TOKENS logicMath_FreezeTokens|WHO: issuer or delegate :3198-3214, freezing must be enabled :3216|EFFECT: freezeAddress(receiver) :3226 blocks that holder spending that property in interpretPacket :1427-1430 for every tx type; balance stays in tally (reported frozen omnicore.cpp:317-325) - freeze not seizure|HOLDER PROOF: no, frozen holder gives no proof and cannot self-unfreeze

- CLASS(c)|both|src/omnicore/tx.cpp:3232|Tx186 UNFREEZE_PROPERTY_TOKENS|WHO: issuer or delegate :3262-3278|EFFECT: unfreezeAddress(receiver) :3290 restores spendability|HOLDER PROOF: no

- CLASS(c)|both|src/omnicore/tx.cpp:3296|Tx73 ADD_DELEGATE|WHO: issuer only :3336, managed :3322, live-peg blocked :3327-3333|EFFECT: installs delegate who replaces issuer for Grant/Freeze/Unfreeze auth (see tx.cpp:2832,3200,3264)|HOLDER PROOF: no; receiver/delegate consent not checked (empty check only :3341)

- CLASS(c)|both|src/omnicore/tx.cpp:3359|Tx74 REMOVE_DELEGATE|WHO: issuer OR delegate :3399, receiver must equal current delegate :3410|EFFECT: clears delegate :3417-3419 restoring issuer-only grant/freeze auth|HOLDER PROOF: no holder proof (delegate self-removal is delegate-spend only)

- CLASS(b)|both|src/omnicore/tx.cpp:3428|Tx200 ANYDATA logicMath_AnyData|WHO: anyone|EFFECT: none on funds/rules (returns 0 after type-allowed check) - data embedding/spam only|HOLDER PROOF: sender BTC spend pays fees only

- CLASS(a)|both|src/omnicore/tx.cpp:3444 (holder branch :3489)|Tx201 NONFUNGIBLE_DATA HolderData|WHO: NFT range owner (rangeStartOwner==sender :3491-3497)|EFFECT: sets holder metadata on own range :3517|HOLDER PROOF: yes

- CLASS(b)|both|src/omnicore/tx.cpp:3444 (issuer branch :3499)|Tx201 NONFUNGIBLE_DATA IssuerData|WHO: property issuer sp.getIssuer==sender :3503 (rejection only enforced after FEATURE_NONFUNGIBLE_ISSUER :3509-3511)|EFFECT: metadata/privacy only on others NFT ranges, cannot move NFTs or balances :3517|HOLDER PROOF: no holder proof - explicitly metadata-only class (b)

- CLASS(c)|both|src/omnicore/tx.cpp:3524|Tx65533 DEACTIVATION logicMath_Deactivation|WHO: hardcoded authority sender CheckDeactivationAuthorization :3537 (legacy 3-of-5 multisig 34kwkVR... activation.cpp:28,260; steward placeholder after rotation activation.cpp:33,265)|EFFECT: DeactivateFeature consensus change :3548; FEATURE_METADEX/TRADEALLPAIRS force-cancels all resting orders returning reserves mdex.cpp:684-727 via :3556-3561|HOLDER PROOF: no

- CLASS(c)|both|src/omnicore/tx.cpp:3567|Tx65534 ACTIVATION logicMath_Activation|WHO: hardcoded authority sender CheckActivationAuthorization :3580 (legacy 4-of-5 3Fc5gW... and 3-of-3 33jx18... activation.cpp:183,199; steward placeholder 34jt4z... activation.cpp:31,204)|EFFECT: ActivateFeature at chosen block/min-version :3591 changes consensus/economic rules under all holders (e.g. enables FEATURE_FEES 0.05% trade fee, FEATURE_PEGGED; rules.cpp:682,712); outdated clients auto-shutdown activation.cpp:114-118|HOLDER PROOF: no; note AUTHORITY_ROTATION_BLOCK=NEVER on mainnet rules.cpp:285 so legacy Omni Foundation senders remain the mainnet authority, steward set live on testnet/signet/regtest (rotation=0)

- CLASS(b)|both|src/omnicore/tx.cpp:3602|Tx65535 ALERT logicMath_Alert|WHO: hardcoded alert senders CheckAlertAuthorization :3615 (legacy 4 individuals + multisig notifications.cpp:100-104; steward set notifications.cpp:96-97)|EFFECT: warnings/UI only AddAlert :3638, CANNOT move/mint/freeze funds; named (b) liveness power: client-version-expiry alert from deactivation-grade sender only (GetClientExpiryShutdownSender activation.cpp:304-311) forces node shutdown MayAbortNode :3625-3632|HOLDER PROOF: no

- CLASS(a)|both|src/omnicore/tx.cpp:3648|Tx57 BOND_DEPOSIT (peg, FEATURE_PEGGED gate :3651, mainnet NEVER_ACTIVATED rules.cpp:282)|WHO: any bond holder|EFFECT: own bond BALANCE -> BOND_RESERVE pooled tranche :3715-3717 backing pegged supply|HOLDER PROOF: yes sender spend + own balance :3699; pooled funds thereafter governed by settlement/withdraw rules

- CLASS(c)|both|src/omnicore/tx.cpp:3725|Tx58 ISSUE_AGAINST_BOND (peg)|WHO: peg issuer OR delegate :3736-3740|EFFECT: mints pegged tokens to issuer/delegate sender :3805 against pooled bond deposited by anyone, subject to backing checks :3780-3800|HOLDER PROOF: no bond-depositor or holder proof per issuance; gated off mainnet today

- CLASS(a)|both|src/omnicore/tx.cpp:3813|Tx59 REDEEM_REQUEST (peg)|WHO: peg holder|EFFECT: own BALANCE -> REDEEM_RESERVE queued :3866-3868, amount 0 cancels own queue pre-final-block :3832-3848|HOLDER PROOF: yes

- CLASS(a)|both|src/omnicore/tx.cpp:3873|Tx60 BOND_WITHDRAW (peg)|WHO: bond depositor (own tranche)|EFFECT: request timelocked :3895, execute pays only min(request, excess over required bond, own tranche) :3944-3958, blocked while redemptions queued :3904-3907|HOLDER PROOF: yes depositor spend; cannot withdraw others tranches or required backing

- CLASS(c)|both|src/omnicore/tx.cpp:3969|Tx61 PRICE_ATTESTATION (peg Phase B)|WHO: issuer-chosen oracle set members only sender in sp.oracles :3983-3985|EFFECT: threshold-median price/backed_supply :4005-4025 drives issuance valuation, redemption payout and breaker :4027-4046 - colluding threshold can devalue holders/underback issuance|HOLDER PROOF: no; oracle spend only, gated off mainnet

- CLASS(c)|both|src/omnicore/tx.cpp:4080 + peg.cpp:346|Tx62 ORACLE_SET_UPDATE (peg)|WHO: issuer or delegate :4092-4096|EFFECT: replaces oracle set+threshold after withdraw-delay timelock :4098-4102 activated peg.cpp:347-355|HOLDER PROOF: no

- CLASS(a)|both|src/omnicore/peg.cpp:331|Peg epoch settlement ProcessPegEpochSettlement (protocol-automatic, called per block)|WHO: no operator, every node|EFFECT: burns redeemers REDEEM_RESERVE :473 and pays bond pro-rata by debiting all depositors tranches :487-523|HOLDER PROOF: ex-ante only - depositors/redeemers pre-authorized via Tx57/Tx59 spends, no per-epoch proof and payout depends on oracle price (see Tx61 (c))

- CLASS(a)|both|src/omnicore/omnicore.cpp:689|Exodus fundraiser TXExodusFundraiser via HandleExodusPurchase :1372|WHO: anyone paying BTC to ExodusCrowdsaleAddress|EFFECT: mints OMNI+TOMNI to sender :703-704 within GENESIS..LAST_EXODUS_BLOCK :694 (mainnet historic/closed; testnet LAST_EXODUS_BLOCK=max with moneyman address moneyqMan7... omnicore.cpp:106,1924-1926 test/regtest only)|HOLDER PROOF: yes BTC payment spend

- CLASS(c)|both|src/omnicore/omnicore.cpp:577|Dev OMNI vesting calculate_and_update_devmsc|WHO: protocol-automatic every block (miner timestamp nTime drives amount :554-559), beneficiary hardcoded Exodus address 1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P :99-102|EFFECT: mints exodus_delta OMNI to exodus_address :602-604 up to all_reward=5631623576222 :112 diluting OMNI holders|HOLDER PROOF: no; -disabledevmsc escape is regtest-only :580-582

- CLASS(a)|both|src/omnicore/dbfees.cpp:159|Fee cache distribution DistributeCache (fees from STO v1 tx.cpp:1773 + MetaDEx mdex.cpp:275)|WHO: protocol-automatic on threshold EvalCache :151-154|EFFECT: credits pooled collected fees pro-rata to OMNI/TOMNI holders :172-187 via STO_GetReceivers(FEEDISTRIBUTION)|HOLDER PROOF: no fresh proof but only distributes already-collected fees, debits no holder; FEATURE_FEES off on mainnet (rules.cpp:277 NEVER) unless Tx65534 activates it

- CLASS(c)|both|src/omnicore/sp.cpp:417|Crowdsale expiry eraseExpiredCrowdsale (protocol-automatic)|WHO: every node at deadline|EFFECT: closes expired sale and mints missed issuer bonus to sp.issuer :444-456|HOLDER PROOF: no fresh proof; terms fixed at Tx51 creation

- CLASS(b)|both|src/omnicore/activation.cpp:211 + notifications.cpp:111|Local node operator CLI overrides -omniactivationallowsender/-omnialertallowsender (incl. =any :228-229)|WHO: local process operator only|EFFECT: changes only own node trust set (client shows do-not-trust alert omnicore.cpp:1495-1498), CANNOT move on-chain funds; divergence/DoS of own node only|HOLDER PROOF: n/a local files

- CLASS(b)|both|src/omnicore/omnicore.cpp:1396|Local operator state wipe clear_all_state + LevelDB stores (dbspinfo/dbtxlist/dbaddress)|WHO: local process operator|EFFECT: clears own tally/offers/freeze/peg DBs :1402-1424 forcing reparse; dbaddress.cpp:32 etc are index writes only - corrupting local files corrupts only own view, no consensus or holder-fund effect|HOLDER PROOF: n/a

- CLASS(b)|both|src/omnicore/tx.cpp:2546 + omnicore.cpp:554|Miner powers in scope|WHO: block miner|EFFECT: ordering/censorship/delay of Omni txs and blockTime influence on crowdsale deadline/early-bird and DevMSC vesting rate; CANNOT forge sender (inputs still need holder BTC spends)|HOLDER PROOF: n/a - liveness/fairness only, class (b)

- CLASS(b)|both|src/omnicore/createtx.cpp:110 + createpayload.cpp:92|Tx construction in scope (TxBuilder/build, CreatePayload_*, encoding.cpp Class B/C)|WHO: local operator/RPC caller of own node|EFFECT: builds UNSIGNED payloads/outputs only, holds no private keys/seeds (seed param createtx.cpp:169 is sender-address obfuscation seed parsing.cpp:111-118); signing happens in Bitcoin wallet outside this lane|HOLDER PROOF: construction alone moves nothing

- NEGATIVE|seize/clawback/confiscate/blacklist transfer of others funds|verified: zero grep hits for seize|clawback|confiscat|blacklist|blocklist|denylist in lane; Revoke burns sender-only (tx.cpp:2969), Freeze leaves balance in tally (omnicore.cpp:321-322), no function debits a non-sender BALANCE except pre-consented DEx/MetaDEx/peg reserves and fee deductions inside sender-initiated trades

- NEGATIVE|issuer freeze/grant over OMNI (property 1) itself|verified: implied OMNI Entry dbspinfo.cpp:157-171 never sets manual (default false dbspinfo.cpp:29) and Grant/Freeze/Enable require sp.manual (tx.cpp:2820,3088,3193), so Exodus issuer cannot grant/freeze OMNI; freeze/grant privilege exists only for Tx54 managed properties

- NEGATIVE|pause/halt/kill-switch over transfers|verified: no pause tx type in enum omnicore.h:53-97 or interpretPacket switch tx.cpp:1435-1542; closest are Tx65533 deactivation (feature-level, returns MetaDEx reserves) and frozen-address rejection tx.cpp:1427

- NEGATIVE|enum-only tx types 2 RestrictedSend,10/11 Savings,12 RateLimited,15 Dispensary,31 Notification,40 Bet,52 Promote|verified: present only in omnicore.h:55-74 and strTransactionType tx.cpp:47-84, no interpret_* or logicMath_* case, so interpretPacket falls through to PKT_ERROR-100 tx.cpp:1542 - no fund effect

- NEGATIVE|custodial/hot keys, multisig custody of pooled BTC, allowlist-gated transfers in lane|verified: tally reserves are ledger-internal buckets tally.h:8-17 moved only by update_tally_map omnicore.cpp:487 under the guards above; no CKey/signing code in createtx/createpayload/encoding/parsing; whitelist hits are only activation/alert sender sets


Lane notes: Both refs identical in lane (empty diff), lines cited @MAIN=@PR416. Sender for every Omni tx is derived from spent BTC inputs, so class (a) proof means that BTC spend. Managed-property issuer/delegate (Tx54 root) holds the central class-(c) powers: Grant mint-dilution, Freeze/Unfreeze, ChangeIssuer, Add/RemoveDelegate, Enable/DisableFreezing. Protocol-level (c): hardcoded activation/deactivation multisig senders and automatic Dev OMNI mint to Exodus. Peg types 57-62 compiled but FEATURE_PEGGED=NEVER on mainnet. Adjacent files activation.cpp/notifications.cpp/rules.cpp/peg.cpp/dbfees.cpp opened only where lane code delegates; their full census is other lanes.

- UNRESOLVED: Full census of adjacent delegates rules.cpp (ActivateFeature/DeactivateFeature bodies, IsTransactionTypeAllowed tables), activation.cpp/notifications.cpp beyond auth senders, peg.cpp beyond settlement, dbfees.cpp thresholds - opened targeted sections only, complete audit belongs to their lanes

- UNRESOLVED: QSB sender proof system referenced at omnicore.cpp:936-961 (Config A SIGHASH_SINGLE) - only sender-selection lines inspected in this lane

- UNRESOLVED: Wallet/RPC signing and RPC-caller authorization for locally constructed txs - outside lane files (createtx builds unsigned txs only)


### Lane: cpp-omnicore-gov (40 items)

- PATTERN|admin|owner|operator|issuer|authority|privileged|superuser|hits=183 both refs|scope files listed in task, identical counts main=pr416

- PATTERN|freeze|frozen|seize|clawback|confiscat|blacklist|blocklist|denylist|allowlist|whitelist|hits=128 both|freeze hits are issuer-freeze tx/RPC + FREEZENOTICE; seize/clawback/blacklist sub-terms 0 in scope (verified separately)

- PATTERN|pause|halt|emergency|kill-switch|disable|deactivat|hits=66 both|deactivation/alert shutdown paths inspected

- PATTERN|mint|grant|revoke|burn|issue|reissue|destroy|hits=232 both|mostly RPC names/help for grant/revoke/issuance in rpctx/rpcpayload; consensus grant logic outside this lane

- PATTERN|upgrade|migrat|activat|feature-flag|consensus-change|hard-fork|hits=356 both|activation.cpp/rules.cpp bodies opened

- PATTERN|secret|private-key|spending-key|seed|mnemonic|keystore|signing-key|hot-key|custod|hits=24 both|seed=seedblocks/obfuscation seed; no Omni-held private keys found in scope

- PATTERN|multisig|quorum|threshold|federation|watchtower|checkpoint|finality|hits=124 both|legacy multisig comments + checkpoints inspected

- PATTERN|force|override|bypass|skip-verif|unchecked|assume-valid|trusted|hardcoded|hits=79 both|override only omni_senddexaccept safety checks rpctx.cpp:775

- PATTERN|fee|seigniorage|treasury|reserve|vault|pool|escrow|sponsor|hits=405 both|dbfees.cpp + mdex fee strip inspected; no treasury/vault address in scope

- PATTERN|TODO|FIXME|XXX|stub|unimplemented|unreachable|hits=17 both|none skips a security check; persistence.cpp:683 FIXME is memory-leak note on metadex.clear

- NEGATIVE|no diff main vs pr416 in this lane|git diff origin/main origin/muse/20261217-306-force-exit-build over all scope files empty; overall src/omnicore diff only test/crowdsale_participation_tests.cpp + test/nftdb_tests.cpp deletions; all findings SURFACE=both unless noted

- NEGATIVE|no ACTIVATION_ADDRESSES/ALERT_ADDRESSES constants|git grep found none; authorization is sender-string sets built inside CheckActivation/Deactivation/AlertAuthorization (activation.cpp:165,242 notifications.cpp:88)

- NEGATIVE|no seize/clawback/confiscate/blacklist/blocklist/denylist in gov scope|git grep -i returned only false-positive 'blockList' seedblocks.cpp:5518; freeze is per-property issuer mechanism, not a gov-address blacklist

- NEGATIVE|no trusted snapshot/fast-sync state import|persistence.cpp:766 LoadMostRelevantInMemoryState only loads local MP_persist files tied to SP watermark block hash; no network/remote snapshot source in scope

- CLASS(c)|both|src/omnicore/activation.cpp:165 @both|CheckActivationAuthorization + tx.cpp:3567 logicMath_Activation (type 65534)|ON-CHAIN legacy multisig senders 3Fc5gWz... (4-of-5) / 33jx181... (3-of-3) pre-rotation, STEWARD_ACTIVATION_SENDER 34jt4z7c... post-rotation|changes consensus rules for existing holders by scheduling any FEATURE_* (rules.h:23-59: CLASS_C,METADEX,BETTING,GRANTEFFECTS,DEXMATH,SENDALL,SPCROWDCROSSOVER,TRADEALLPAIRS,FEES,STOV1,FREEZENOTICE,FREEDEX,NONFUNGIBLE,DELEGATEDISSUANCE,NFT-ISSUER,SEND_TO_MANY,NFTS,AMOUNTBOUNDS,PEGGED)|HOLDER PROOF no - only activation multisig BTC signatures|guard CheckActivationAuthorization(sender,block) in logicMath_Activation; sender is BTC first-input address so multisig signatures are the proof

- CLASS(c)|both|src/omnicore/rules.cpp:627 @both|ActivateFeature|same authorized activation sender|mutates MutableConsensusParams activation blocks e.g. FEES 0.05% trade tax, FREEZENOTICE freeze waiting period, DEXMATH/GRANTEFFECTS balance-affecting math; notice window MIN 2048/MAX 12288 blocks mainnet rules.cpp:240|HOLDER PROOF no|retired-feature guard rules.cpp:622-412 region: FEATURE_BETTING+FEATURE_FEES refused on mainnet even for legacy keys, allowed test/regtest

- CLASS(b)|both|src/omnicore/activation.cpp:106-118 @both|CheckLiveActivations|activation sender indirectly via minClientVersion field|CAN force local node shutdown (MayAbortNode) at activation block if OMNICORE_VERSION<minClientVersion - liveness/forced-upgrade only, cannot move funds|HOLDER PROOF no|guard is version compare only; operator can upgrade or use -omniactivationignoresender locally

- CLASS(c)|both|src/omnicore/activation.cpp:242 + rules.cpp:742 + tx.cpp:3524 @both|CheckDeactivationAuthorization/DeactivateFeature/logicMath_Deactivation type 65533|ON-CHAIN legacy 34kwkVRS... 3-of-5 multisig pre-rotation, STEWARD_DEACTIVATION_SENDER 3Gm8u5kU... post-rotation|immediately disables any live feature with NO notice period; FEATURE_METADEX/TRADEALLPAIRS deactivation calls MetaDEx_SHUTDOWN/SHUTDOWN_ALLPAIR (tx.cpp:3557,mdex.cpp:684/709) cancelling all open trades and moving METADEX_RESERVE->BALANCE without each trader proof|HOLDER PROOF no - deactivation multisig only|comment rules.cpp DeactivateFeature: reserved for emergency exploit use

- CLASS(c)|both|src/omnicore/rules.cpp:285 + activation.cpp:28-35 @both|AUTHORITY_ROTATION_BLOCK + STEWARD_*_SENDER placeholders|source-code release (whoever ships binary) sets rotation height; steward key holders thereafter|mainnet rotation=NEVER_ACTIVATED_BLOCK so steward senders inert on mainnet, but testnet/signet/regtest rotation=0 (rules.cpp:342,397,453) so PLACEHOLDER steward addresses are live authorities there; a future binary setting a mainnet height transfers activation/deactivation/alert power to steward multisig|HOLDER PROOF no|addresses labelled PLACEHOLDER replace-before-release in activation.h/activation.cpp:30-35 yet are concrete mainnet-format addresses

- CLASS(b)|both|src/omnicore/notifications.cpp:88-105 @both|CheckAlertAuthorization|ON-CHAIN 4 individual legacy single-key addresses (Craig/Adam/Zathras/dexx) + 34kwkVRS multisig pre-rotation; STEWARD_DEACTIVATION+STEWARD_ALERT_SENDER 1F7nap69... post-rotation|CAN broadcast UI/log/RPC-visible alert text and delete own alerts (type 65535, tx.cpp:3633+) - metadata/social only, cannot move/freeze funds|HOLDER PROOF no - alert sender BTC signature|alerts expire by block/time/client-version notifications.cpp:157 CheckExpiredAlerts

- CLASS(b)|both|src/omnicore/tx.cpp:3626-3631 + activation.cpp:304 @both|logicMath_Alert ALERT_CLIENT_VERSION_EXPIRY/GetClientExpiryShutdownSender|only deactivation-grade sender (legacy 34kwkVRS or steward deactivation) on mainnet; ANY authorized alert sender on non-mainnet|CAN force node shutdown MayAbortNode if OMNICORE_VERSION<alert_expiry - liveness/forced-upgrade DoS, cannot move funds|HOLDER PROOF no|regular alert single-keys explicitly cannot force mainnet upgrade per tx.cpp comment

- CLASS(b)|both|src/omnicore/rpctx.cpp:2210,2262,2310 @both|omni_sendactivation/omni_senddeactivation/omni_sendalert (hidden RPCs rpctx.cpp:2478-2480)|RPC caller with fromaddress in local unlocked wallet|creates activation/deactivation/alert tx but on-chain effect ignored unless fromaddress is authorized sender above|HOLDER PROOF yes - wallet BTC signing key via WalletTxBuilder|RPC layer imposes no extra authorization check beyond wallet ownership of fromaddress

- CLASS(b)|both|src/omnicore/rules.cpp:121-186,965 + validationinterface.cpp:374 @both|CMainConsensusParams::GetCheckpoints/VerifyCheckpoint|source authors hardcoded 29 mainnet checkpoints 250000-562708 (block+consensus hash)|CAN shut node down on mismatch (MayAbortNode, restart with -startclean advised) - liveness only; cannot forge balances as GetConsensusHash consensushash.cpp:174 is computed locally over tally/offers/accepts/metadex/crowdsales/issuers|HOLDER PROOF n/a local verification|checkpoints only checked every 10000 blocks rules.cpp:965; test/signet/regtest GetCheckpoints empty

- CLASS(b)|both|src/omnicore/rules.cpp:191-226,1000 + omnicore.cpp:1621 @both|GetTransactions/VerifyTransactionExistence|hardcoded historical tx hashes blocks 306906-420551|mismatch only forces local clear_all_state+full reparse at init - liveness/DoS, no fund effect|HOLDER PROOF n/a|checked against local pDbTransactionList

- CLASS(b)|both|src/omnicore/seedblocks.cpp:13,5516 @both|SkipBlock/GetBlockList MAX_SEED_BLOCK=490000|source authors hardcoded list of mainnet blocks containing Omni txs|initial scan skips parsing all other mainnet blocks <=490000 - trusted completeness of list affects local state correctness/sync speed, cannot move on-chain funds; wrong list would be caught only if a checkpoint covers it|HOLDER PROOF n/a|non-mainnet never skips; >490000 never skips; exposed read-only via omni_getseedblocks rpc.cpp:764

- CLASS(b)|both|src/omnicore/persistence.cpp:648,766 + omnicore.cpp:1562 @both|RestoreInMemoryState/LoadMostRelevantInMemoryState + -startclean/-reindex|operator process / anyone with datadir write access|CAN wipe/reparse local Omni DBs (-startclean deletes MP_persist, fReindex wipes LevelDBs) or forge local balances by editing MP_persist .dat files - file hash at persistence.cpp:718 is '!hash' stored in same unsigned file, so local-view integrity only, no on-chain effect|HOLDER PROOF no - local file access is the authority|watermark ties files to a block hash but hash is self-referential not signed

- CLASS(b)|both|src/omnicore/activation.cpp:211,272 + notifications.cpp:111 @both|-omniactivationallowsender/-omniactivationignoresender/-omnialertallowsender/-omnialertignoresender incl '=any'|operator process (node launch flags)|CAN make THIS node accept activations/deactivations/alerts from anyone or ignore legitimate ones - local consensus divergence/self-fork + liveness, cannot affect other nodes or move others funds on-chain|HOLDER PROOF no|omnicore.cpp:1495 adds never-expiring 'should not be trusted' alert when activation flags set; comments say testing only, not regtest-gated - usable on mainnet binary

- CLASS(a)|both|src/omnicore/rpctx.cpp:2444-2485 + wallettxbuilder.cpp:486-510 @both|omni_send/sendall/sendtomany/sendtrade/dexsell/dexaccept/dexpay/cancel*/funded_send* etc (transaction-creation table)|RPC caller = operator-local, fromaddress must be in local wallet|moves only wallet holder's own Omni/BTC funds; signed via CWallet::SignTransaction with wallet private keys - Omni code never extracts/exports privkeys in scope|HOLDER PROOF yes - BTC private key in local wallet (unlocked); no per-call password in Omni layer so RPC access+unlocked wallet suffices|RequireBalance rpcrequirements.cpp:20 + WalletTxBuilder signing checked

- CLASS(c)|both|src/omnicore/rpctx.cpp:1364,1928 + rpcrequirements.cpp:67,84,161 @both|omni_sendgrant/sendrevoke/sendfreeze/sendunfreeze/sendenablefreezing/sendchangeissuer/sendadddelegate/sendissuancemanaged RPCs|property issuer/delegate address holder via RPC+wallet|issuer CAN mint (grant), burn own (revoke), freeze/unfreeze OTHER holders of its managed property, transfer issuer role, add delegate who inherits grant/freeze - devalues/freezes holder funds without holder proof (consensus effect in tx/sp lane, exposed here)|HOLDER PROOF no (victim); issuer proof yes - RequireTokenIssuer/RequireSenderDelegateBeforeIssuer + wallet key|freeze additionally gated on-chain by FREEZENOTICE wait 4096 blocks rules.cpp:243 once activated

- CLASS(b)|both|src/omnicore/rpcpayload.cpp:1134-1169 + rpcrawtx.cpp:300-308 @both|omni_createpayload_* (33) + omni_createrawtx_*/omni_decodetransaction|any RPC caller, no wallet needed except createrawtx_multisig pubkey lookup|CAN only build unsigned payloads/rawtx hex or decode - cannot broadcast/sign/move funds; payloads include freeze/grant/oracle payload builders but still need issuer/oracle key to submit|HOLDER PROOF n/a - no signing occurs|verified bodies return hex only e.g. rpcrawtx.cpp omni_createrawtx_opreturn

- CLASS(b)|both|src/omnicore/rpc.cpp:3441-3485 @both|omni_get*/list* data-retrieval RPCs incl omni_getactivations/getcurrentconsensushash/getfeecache|any RPC caller|CAN read all balances/trades/alerts/activations - privacy/metadata disclosure to RPC access holder, cannot move funds|HOLDER PROOF no|omni_getwalletbalances/getwalletaddressbalances/listtransactions ENABLE_WALLET-only rpc.cpp:3480

- CLASS(b)|both|src/omnicore/rpc.cpp:864,3487 @both|mscrpc hidden debug RPC|any RPC caller, compiled in production (not regtest-gated)|CAN dump all balances/DBs to node console (privacy) and DoS: cases 9/10/11 lock cs_tally/cs_main/cs_wallet and UninterruptibleSleep(extra2 ms) - liveness only, no fund move|HOLDER PROOF no|category hidden but registered unconditionally

- CLASS(b)|both|src/omnicore/rpc.cpp:842 + omnicore.cpp:1552 @both|omni_setautocommit / -autocommit flag (ENABLE_WALLET)|RPC caller/operator process|CAN toggle whether subsequent omni_send* RPCs broadcast+commit or return raw hex - affects liveness of operator's own txs only|HOLDER PROOF no beyond RPC access|sets global autoCommit bool

- CLASS(b)|both|src/omnicore/rpctx.cpp:739,766-775 @both|omni_senddexaccept override=true|RPC caller spending own wallet funds|CAN bypass local sane-fee (>0.01 BTC) and payment-window (<10 blocks) wallet safety checks for own accept - self-harm/cost only, consensus still validates|HOLDER PROOF yes wallet key|comment: client maximum tx fee always respected regardless

- CLASS(a)|both|src/omnicore/mdex.cpp:265-275 + dbfees.cpp:98,159 + rules.cpp:277,622 @both|MetaDEx 0.05% fee strip/AddFee/DistributeCache|consensus-automatic, no operator address|when FEATURE_FEES active: non-Omni-pair traders pay 1/2000 to fee cache, distributed pro-rata to OMNI (or TOMN test-eco) holders via STO_GetReceivers at threshold total/100000 (rules.h:66) - no treasury/operator discretion or exempt address except Omni-involving pairs are fee-exempt mdex.cpp:267; mainnet INERT: FEES_FEATURE_BLOCK=NEVER and FEATURE_FEES retired/unactivatable on mainnet, active from 0 on testnet/signet|HOLDER PROOF trader yes (signed trade); recipients passive|fee overflow triggers MayAbortNode dbfees.cpp:111 (liveness guard)

- CLASS(b)|both|src/omnicore/pending.cpp:31,92 + mempool.cpp:45 @both|PendingAdd/PendingCheck/mempool address index|local node mempool view / miner ordering|CAN reduce locally-reported available balance (PENDING tally) and drop pending entries not in own mempool - local display/censorship-delay only, consensus balances unchanged until mined|HOLDER PROOF n/a|PendingDelete credits PENDING back pending.cpp:64

- CLASS(b)|both|src/omnicore/rules.cpp:951 @both|IsTransactionTypeAllowed test-ecosystem bypass|any sender using test-ecosystem property IDs|test-ecosystem txs allowed without activation-height restriction - rule asymmetry confined to test ecosystem properties, does not unlock main-ecosystem holder funds|HOLDER PROOF yes own BTC key still required on-chain|guard is isTestEcosystemProperty check before activationBlock compare

- CLASS(b)|both|src/omnicore/log.cpp:27 + consensushash.cpp:28 + persistence.cpp:606 @both|debug flags -omnishowblockconsensushash/-omniskipstoringstate/msc_debug_*|operator process|CAN increase logging (privacy in logs incl balances via consensus-hash debug), skip state storing until height - local liveness/privacy only|HOLDER PROOF no|no secret/key material logged in scope files checked (grep secret/privkey/password 0 in log/misc/rpc/rpctx)

- CLASS(a)|both|src/omnicore/walletutils.cpp:48,137 + walletfetchtxs.cpp:40 @both|WalletUtils IsMine/getKeyForDestination/FetchWalletOmniTransactions|local wallet process|reads wallet keys only via interfaces::Wallet (key IDs, IsMine) to select/sign own txs; fetch is read-only tx history|HOLDER PROOF yes wallet keys stay in Bitcoin wallet|no DumpPrivKey/seed/mnemonic handling in walletutils/wallettxbuilder/walletfetchtxs grep

- CLASS(b)|both|src/omnicore/version.h:15,39 + activation.cpp:114 @both|OMNICORE_VERSION/minClientVersion|release builders set version constants|version compare is the forced-upgrade lever for alerts/activations above - no fund effect by itself|HOLDER PROOF n/a|OMNICORE_VERSION 0.12.0.1 at both refs


Lane notes: Both surfaces identical in this lane (empty scope diff; PR416 only deletes 2 test files outside lane). Headline genuinely-privileged (c) on-chain authorities: legacy Omni Foundation activation multisigs (4-of-5/3-of-3) can change consensus/economic rules under holders with 2048-12288 block notice; deactivation 3-of-5 multisig can instantly disable features and force-cancel all MetaDEx trades; per-property issuers/delegates via omni_sendgrant/sendfreeze RPCs can mint/freeze others (consensus logic in other lanes). Steward rotation is inert on mainnet (AUTHORITY_ROTATION_BLOCK=INT_MAX) but live from block 0 on testnet/signet/regtest with PLACEHOLDER addresses. Alert single-keys and checkpoint/seed/persistence/RPC-debug powers are liveness/privacy/DoS only (b). Local operator flags (-omniactivationallowsender=any, -startclean, datadir edits) affect only the local node's view.

- UNRESOLVED: Consensus-side effects of issuer grant/revoke/freeze/delegate and peg oracle txs named in RPC tables are in tx.cpp/sp.cpp/peg.cpp other lanes - this lane verified only RPC guards (RequireTokenIssuer etc) and rules.cpp activation gating, not full logicMath_* bodies for those types

- UNRESOLVED: Whether PLACEHOLDER steward addresses correspond to real controlled multisigs or are burn/no-key addresses cannot be determined from source alone

- UNRESOLVED: misc.cpp getaddressindex-style RPCs (Bitcoin-Core-derived address index in misc.cpp/mempool.cpp) only skimmed head/functions; no fund-moving path seen but full RPC registration for those lives outside src/omnicore/rpc.cpp tables inspected

- UNRESOLVED: QSB wallet RPCs (qsb/qsb_rpc.cpp) are outside assigned file list and not censused here


### Adversarial pass (28 items)

- CRITIC-CONFIRMS|CLASS(c)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:306,1423 @MAIN=@PR416 reopened|apply_pegin_inner/process_pegin|pool admin bearer|mints arbitrary note, only on-curve check :313 then append :333|HOLDER PROOF no|no missed L1/range/asset guard in body; unbacked mint stands

- CRITIC-CONFIRMS|CLASS(c)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:433,1651 reopened|flush_epoch/process_epoch_flush|pool admin|empty/force flush advances epoch past refund_epoch|no|flush_epoch clones pending (may be empty) and increments, force bypasses min_batch at :1658; no non-empty guard

- CRITIC-CONFIRMS|CLASS(c)|both|rust/crates/mastercoin-shielded/src/operator.rs:59,121,297 reopened|verify_quorum/sign_checkpoint/process_operator_auth|bearer holder/coordinator|blind-signs any (pool,epoch,root); verify_quorum only counts Schnorrs :59-85|no state proof|signer body signs ctx unconditionally after bearer+len checks; coordinator holding all bearers confirms manufactured quorum

- CRITIC-CONFIRMS|CLASS(c-local)|both|rust/crates/mastercoin-shielded/src/pool_server.rs:192,716 + wal.rs unkeyed checksum (lane lines, WAL logic spot-checked via pegin replay path)|pub ShieldedPoolState fields + replay_from_wal|local process/WAL writer|direct state/WAL forge incl pegin mints, checkpoint sigs unchecked on replay|no|correctly local-process not remote; lanes did not overstate reachability

- CRITIC-CONFIRMS|CLASS(c-local)|both|rust/crates/mastercoin-shielded/src/wallet_daemon.rs:1902,2115,2418,2440 reopened ct_eq+export|wallet bearer/send/export-seed/restore|token holder|sole-auth custodial spend + plaintext seed_hex export :2430 + overwrite restore|bearer only, confirm:true self-asserted|no per-tx holder sig guard missed; desktop lib.rs:477 send and :492 export/restore and MCP lib.rs:1266 shielded_send confirm-boolean gates confirm same pattern (reopened desktop dispatch :460-500, MCP dry-run :935,1365)

- CRITIC-CONFIRMS|CLASS(c)|both|rust/crates/mastercoin-shielded/src/l1_bridge.rs:201,291,305,377,511,717,743 reopened :511-530,711-760|admin token/omni_send/register_*/queue_pegout/frozen exits/state SHA256|bridge/RPC/state-file holder|unbacked mint, reserve drain via omni_send/sendtoaddress, bare-insert intent redirect, push-only queue_pegout, frozen divert-to-blocked not requeued, unkeyed state edit|no|bodies are bare insert/push as lanes said; peg_address plain String :292, no threshold in scope

- CRITIC-CONFIRMS|CLASS(c)|pr416|rust/crates/mastercoin-shielded/src/l1_bridge.rs:604 @PR416 vs :601-612 @MAIN reopened both|scan cursor|depositor harmed when min_conf>1|PR416 for height in scan_from..=tip with per-tx conf skip and per-block cursor save, MAIN scan_to=tip+1-required_confs with #375 comment|no remedy|regression real, deposits locked unminted; bridge_min_conf_rescan.rs deleted per diffstat

- CRITIC-CONFIRMS|CLASS(c)|pr416|rust/crates/mastercoin-wire/src/shielded_v3.rs:737,759 @PR416 reopened 737-830|verify_public_authorization/verify_with_openings|holder/any settler|derive_nullifier_v3(free prf_seed) with no prf_seed_hash binding, no L1DepositId, settlement module deleted (lib.rs diff)|own proof yes but non-unique|repeat-spend + deposit-replay stand; git grep PR416 SettlementRegistryV3/prf_seed_hash/L1DepositId=0 in lanes consistent with diff -1167 lines

- CRITIC-CONFIRMS|CLASS(c-local,reference-only)|main|rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:165,236,311 reopened rollback :236-275|check_bundle/rollback_to/from_bytes|registry operator|deposit leg trusts self-asserted amount+single-use id only, rollback truncates journal resurrecting nullifiers/leaves/L1-ids, unauth snapshot|no|severity qualifier lanes already gave: no production caller (tests only) — confirms as local-API (c), refutes any reading as live network privilege

- CRITIC-CONFIRMS|CLASS(c-modelled)|pr416|rust/crates/mastercoin-shielded/src/force_exit.rs:471,737,1046,1076 reopened :460-530,1040-1160|SpendAttempt bool/count, Exposure rotation, QuorumCheckpoint Vec/wallet_verify_binding|prev holder+2 ops; anyone forging checkpoint|verify_spend trusts holder_signs:bool+operator_signers:usize, wallet_verify only counts >=2 pubkeys matching expected (public), no sig verify (comment :1049)|no|confirms as coded; downgrade qualifier: whole module unwired (lib.rs:31 + tests only per lane grep) so not live bridge behaviour — lanes stated this, keep explicit

- CRITIC-CONFIRMS|CLASS(c)|both|src/omnicore/tx.cpp:2789,2978,3063,3122,3168,3232,3296,3359,3524,3567,3725,3969,4080 reopened grant :2820-2850 freeze :3195-3230 activation auth :3537,3580|Grant/ChangeIssuer/Enable+DisableFreezing/Freeze/Unfreeze/Add+RemoveDelegate/Activation/Deactivation/IssueAgainstBond/PriceAttestation/OracleSetUpdate|issuer-or-delegate / hardcoded multisigs / oracles|mint-dilute, freeze others, transfer issuership, consensus change, MetaDEx force-cancel|affected-holder proof no|C++ guards are sender==issuer/delegate (getDelegate else getIssuer) exactly as lanes said; this independently grounds rust-funds wire payloads and rust-ops indexer mirrors (see refute on double-counting)

- CRITIC-CONFIRMS|CLASS(c)|both|src/omnicore/tx.cpp:2587 + sp.cpp:417 + omnicore.cpp:99,577 reopened devmsc :577-605|CloseCrowdsale/crowdsale expiry/Dev OMNI vesting|issuer / protocol to hardcoded 1EXoDusj... :99|early close+bonus mint; automatic exodus_delta mint update_tally_map :602 up to all_reward=5631623576222 :112, -disabledevmsc regtest-only :580|no|stands; OMNI itself not grant/freeze-able (manual=false) per cpp lane NEGATIVE — critic confirms that bound, do not generalize issuer (c) to property 1

- CRITIC-CONFIRMS|CLASS(c)|both|src/omnicore/activation.cpp:28-35,165,242 + rules.cpp:240,285,627,742 (lane lines + reopened auth calls in tx.cpp)|legacy 3Fc5gW 4-of-5/33jx18 3-of-3/34kwkVR 3-of-5, steward placeholders 34jt4z/3Gm8u5/1F7nap|multisig holders; binary shipper sets rotation|mainnet rotation=NEVER so legacy live, test/signet/regtest rotation=0 so PLACEHOLDER stewards live there|no|hardcoded-address sweep found no other consensus-privileged addresses in rust/src beyond Exodus exclusion consts; placeholder key control undeterminable from source (lane unresolved stands)

- CRITIC-CONFIRMS|CLASS(c)|both|rust/crates/mastercoin-sponsor/src/relay.rs:499,server.rs:73 + escrow flow.rs:588/multisig.rs:258 + dlc.rs:471 + swap monero_leg.rs:729 reopened :720-800|hot sponsor key unauth HTTP, escrow quorum arbitrary recipient, DLC oracle CET choice, Monero sweep_all|process/callers/quorum/oracles/RPC-wallet holder|sponsor auto-signs pooled BTC (no Authorization in sponsor server.rs grep=0 hits), 2-of-3 can pay anyone, oracle picks CET/equivocation leaks sk, build_refund sweep_all with zero checks :786-793 and claim open_wallet fallback :758-775|victim proof no|all stand; Monero claim does verify derived key first so lane (a)-for-claim/(c)-for-refund split is accurate

- CRITIC-CONFIRMS|CLASS(c)|both|rust/crates/mastercoin-mcp/src/lib.rs:794,852,1266 + desktop lib.rs:450,477,492 reopened desktop :460-500|MCP fundqsb/shielded_send, desktop shielded+QSB routes|MCP agent / any local caller (no desktop bearer)|moves daemon BTC/QSB/shielded on confirm:true agent/local-supplied boolean|no human proof|stands as local-process/agent authority; QSB daemon side now censused in CRITIC-NEW QSB below

- CRITIC-REFUTES|downgrade wire/indexer duplicates|both|rust/crates/mastercoin-wire/src/payload.rs:29-52 encode + mastercoin-indexer/src/state.rs:955ff mirror|OmniPayload issuer/feature/peg variants|Rust builder/indexer alone|encode()/indexer-apply move nothing on-chain; (c) efficacy is entirely C++ sender guards confirmed above|—|count once as on-chain issuer/activation (c); Rust layers are (b) construction/mirror + argv-WIF exposure (issuer main.rs:82, tx main.rs --wif) — lanes flagged conditionality, census must not triple-count

- CRITIC-REFUTES|CLASS(c)->no-consensus-effect|both|rust/crates/mastercoin-wire/src/payload.rs:82 Type11 SavingsCompromised vs src/omnicore/omnicore.h:60-61 + tx.cpp interpretPacket :1435-1545 reopened case list|Savings ClawbackSend/Sweep/EarlyFinalize|guardian per Rust payload|C++ has enum+name only, NO logicMath/interpret case (grep Savings in src/omnicore = h:60,61 + tx.cpp:52-53 names) so tx falls through rejected|—|rust-funds (c) refuted on current consensus; also indexer rejects as not-yet-indexed per rust-ops NEGATIVE; reclassify dead payload definition, revive only if C++ handler lands

- CRITIC-REFUTES|partial|both|rust/crates/mastercoin-indexer/src/state.rs:1774 BondWithdraw issuer-only reopened :1774-1870 vs src/omnicore/tx.cpp:3873 logicMath_BondWithdraw reopened :3873-3900|Tx60|indexer: issuer; C++: sender keyed (property,sender) with GetPegBondTranche(property,sender)>=amount|consensus pays only own tranche excess (a), indexer mirror lets issuer withdraw pooled bond_reserve to self (c-in-mirror)|C++ holder proof yes|rust-ops (c) refuted for consensus, confirmed as indexer/consensus DIVERGENCE (mirror over-permits issuer, under-permits depositors) — new cross-lane finding, same class as next

- CRITIC-NEW|CLASS(b-divergence)|both|rust/crates/mastercoin-indexer/src/state.rs:1895 OracleSetUpdate reopened :1890-1930 vs src/omnicore/tx.cpp:4080 + peg.cpp:346 reopened|Tx62|issuer (indexer) vs issuer-or-delegate (C++ :4092)|indexer assigns oracles instantly + prunes; C++ stores pending_* effective block+withdraw_delay, peg.cpp:347 activates later|no either way|rust-ops instant claim correct for indexer, cpp timelock correct for consensus — mirror diverges both on timing and delegate eligibility; likewise indexer Freeze issuer-only :1153 reopened vs C++ issuer-or-delegate :3198 (mirror under-permits) and indexer ActivateFeature no-op; indexer state_hash cannot be trusted as consensus for peg/freeze

- CRITIC-CONFIRMS-with-bound|CLASS(c-conditional)|both|rust/crates/mastercoin-sponsor/src/server.rs:950-953 reopened :916-960|3of5 aux pubkeys 031b84c5../03462779..|unknown aux holders|hardcoded, caller cannot supply, only here in repo|multisig|critic computed secp256k1 1..20*G compressed: neither aux is a small scalar (G=0279be66.. checked), so not trivial test keys 1-20; provenance still unknown, deadlock-vs-seize dichotomy stands only IF user funds draft address (sample unsigned tx) — keep conditional as lane stated

- CRITIC-NEW|CLASS(c-local)|both|src/omnicore/qsb/qsb_rpc.cpp:185,329,645,833,958,1178 reopened :329-420,1173-1195 (all lanes left QSB unresolved)|createqsbaddress/fundqsbaddress/registerqsbfunding/exportqsbgrind/createqsbspend/qsbpoolstatus ENABLE_WALLET|any omnicored RPC caller + unlocked wallet (EnsureWalletIsUnlocked in createqsbspend)|create: daemon generates HORS material; fund: moves wallet BTC; createqsbspend: spends QSB UTXO to arbitrary destination auto-signing helpers, params allow_reuse + allow_unsolved_template (testing-only flags reachable in prod RPC, defaults false); register binds outpoint|holder proof = RPC access+unlocked wallet only, no per-tx passphrase in QSB layer|exportqsbgrind is (b): zero-secret by construction :955-966,1041-1042 contains_preimages=false :1169; this closes desktop/MCP QSB trust gap — keys live encrypted-or-plain in wallet.dat next item

- CRITIC-NEW|CLASS(b/c-local)|both|src/omnicore/qsb/qsb_wallet.cpp:281-409, qsb_pregen_pool.cpp:186-254 reopened, qsb_wallet.cpp:317-323|HORS preimage custody + GenerateHORSKeyMaterial(seed_entropy)|wallet process|preimages AES-encrypted only if wallet encrypted else secret_payload=plain assign :323; integrity tag unkeyed hash :162; seed_entropy!=0 => deterministic DeriveTestBytes SHA256(uint64 seed) preimages :246-247 (64-bit brute-forceable space), =0 => GetStrongRandBytes :249|file/passphrase|prod path seed_entropy default 0 (pool.h:56) so CSPRNG ok, but test-KDF is compiled in and reachable by any caller setting config seed — grep shows no RPC setter, library/embedder only; unencrypted wallet.dat read = QSB spend

- CRITIC-NEW|CLASS(b)|both|src/omnicore/qsb/qsb_lumerin_transport.cpp:61-165 + qsb_morpheus_client (grep)|Lumerin/Morpheus grind transport|remote grind service + API key holder|base_url validated https-or-loopback-http :89-112, api_key cleansed :156, default backend is MockPost/MockGet :143-150|no funds|remote grinder sees grind bundle (public per export above) + timing, can withhold/return wrong indices (liveness/failed spend), cannot steal preimages it never receives; mock default means prod wiring depends on embedder-supplied transport not censused in qsb_rpc

- CRITIC-NEW|supply-chain CLASS(b-bordering-c)|both|.github/workflows/release.yml:1-25,404-415 reopened head+tail + doc/mastercoin/RELEASE-READINESS.md:41-42 + SECURITY.md|Release Builds on v* tag / workflow_dispatch, permissions contents:write :21|anyone who can push v* tag or dispatch (repo maintainers) + GitHub runners/actions (checkout@v7/cache@v6/upload@v7 unpinned by SHA)|builds all binaries, sha256sums only (grep gpg/sign/attest in release.yml = draft lines only), gh release create --draft :411; NO GPG-signed SHA256SUMS, no provenance attestation (readiness doc lists signed sums as open)|n/a|classify (b) supply-chain not protocol (c): tag-pusher/runner compromise ships holder-stealing binaries but needs users to run them; Guix guix-attest/verify path exists (contrib/guix) + guix-verify.yml manual contents:read, SECURITY.md GPG key 5E2BCEFB.. is contact encryption only not release signing; no auto-update/self-update code found (grep auto-update/download in rust/src = only checkpoints docs + CheckWalletUpdate tally fn omnicore.cpp:633)

- CRITIC-NEW|NEGATIVE verify-stubs/RNG/unsafe|both|git grep fn verify both refs (40+ fns listed) + return-true scan + unsafe census + RNG census|all verify_* in shielded/wire/escrow|swept|no unconditional Ok(true) stub found; exceptions are modelled-by-design force_exit verify_spend/wallet_verify_binding and verify_public_authorization documented not-a-gate (both already (c) above)|—|RNG: fill_os_random /dev/urandom + BCrypt (secp256k1.rs:1041-1092), random_scalar retries, QSB GetStrongRandBytes, mobile fill_os_random — no time-seeded keygen found; unsafe ~42 hits all write_volatile zeroize or mobile-FFI CStr/from_raw (mobile lib.rs:99,931,943 host-trusted) — none touches balance logic

- CRITIC-NEW|NEGATIVE env/flag backdoors + cfg(test)|both|env::var census rust/src + flag census|MASTERCOIN_* env, -omniactivationallowsender=any activation.cpp:211,272, -startclean, QSB seed_entropy|local operator|env vars carry only credentials/paths/network/pads (desktop main.rs:63-112, mcp main.rs:232-310 incl self-asserted MASTERCOIN_ACTOR_ID/ROLES feeding MCP approval shape-check — confirms MCP (c) gate is operator-self-configured), no SKIP_VERIFY/insecure env (grep skip-verif/assume-valid/bypass prod = test comments + pending.cpp tally comment); -omni*allowsender=any + -startclean are mainnet-usable but local-view only (b) as gov lane said, with do-not-trust alert; #[cfg(test)] keys ([0x55;32] bridge bin:317, test_sk helpers) gated out, build_bench_* pub-but-inert per shielded lane; regtest/signet differences are network params + steward rotation=0 + moneyman testnet Exodus (omnicore.cpp:106) — no regtest mint backdoor in prod paths

- CRITIC-NEW|POOLED-VALUE census refutes nothing-pooled|both|shielded pool notes (pool_server.rs:192) backed by bridge peg_address reserve (l1_bridge.rs:292), sponsor SponsorPool (pool.rs:33) + epoch budget, escrow 2-of-3/3-of-5 UTXOs (multisig.rs), DLC 2-of-2 collateral, swap locks P2TR+Monero lock wallet+shielded adaptor locks, Omni ledger reserves tally.h:10-15 SELLOFFER/ACCEPT/METADEX/BOND/REDEEM + fee cache dbfees.cpp:159, PR416 force-exit vault UTXOs (unwired)|each operator/quorum/issuer per findings above|value pools in at least 8 distinct places on MAIN, PR416 adds vault model without removing peg pool; steal/devalue paths differ per pool (admin mint inflates shielded, RPC drains peg, quorum redirects escrow, oracle decides DLC, sweep_all drains XMR wallet, deactivation force-returns MetaDEx, issuer/oracles govern bond)|mixed|any holder-harm claim of nothing pooled to steal is false on both surfaces

- PATTERN|critic sweeps: hardcoded addr/keys, env::var, unsafe, verify fns, RNG, update, skip-verify, QSB ls, workflows|hits in tool output exec-189..202|both refs rust/crates+src/omnicore+.github; PR416 diff 72 files +4193/-10819 confirms lanes surface map (force_exit +1750, settlement -1167, l1_bridge 11 lines)


Adversarial-pass notes: Method: read all 6 prior handoffs fully, then independently reopened bodies for pegin/flush/operator, wallet bearer/export, l1_bridge intents/queue/freeze+scan both refs, PR416 shielded_v3 verify, force_exit verify/checkpoint, settlement rollback, C++ grant/freeze/activation/devmsc/oracle/bondwithdraw, indexer oracle/freeze/bondwithdraw, Monero sweep, sponsor aux (plus secp small-scalar computation 1..20), desktop dispatch, MCP gates, QSB rpc/wallet/pregen (previously uncensused), release/guix workflows, and swept hardcoded/env/unsafe/RNG/stub/update patterns. Grouped (c)s sharing one guard (issuer family, wallet-bearer family, bridge family) confirmed via their shared body rather than re-listing each tx type; every distinct (c) mechanism in the task list is covered by a CONFIRMS/REFUTES line. Main corrections: Savings Type11 dead on consensus, BondWithdraw/OracleSetUpdate/Freeze indexer-vs-C++ divergences, wire/indexer double-counting, QSB daemon census, unsigned releases.

- UNRESOLVED: Steward placeholder + sponsor aux pubkey private-key provenance cannot be determined from source (aux ruled out only for scalars 1..20)

- UNRESOLVED: External omnicored peg_address wallet config (claimed 2-of-3) and production BindingRegistry/ExitLedger/force-exit L1 serialization remain out of repo — live exploitability of modelled force-exit (c)s depends on unwritten wiring

- UNRESOLVED: Hand-rolled crypto soundness (Triptych/Bulletproofs/ML-KEM/WOTS/QSB HORS+EC-puzzle) not re-proven; QSB spend-builder/local-verifier/stack-model bodies beyond RPC surface skimmed via grep only

- UNRESOLVED: GitHub repo settings (who can push v* tags, branch protection, required reviews) not in repo — supply-chain (b) assumes maintainer-only tag rights


## Appendix B. Reproduction of the search

All searches were read-only against the two refs, e.g.:

```
git grep -n -i -E '<pattern-family>' origin/main -- rust/crates/mastercoin-shielded src/omnicore
git grep -n -i -E '<pattern-family>' origin/muse/20261217-306-force-exit-build -- rust/crates/mastercoin-shielded src/omnicore
git show <ref>:<path> | sed -n '<a>,<b>p'   # body read for every classified hit
git diff origin/main origin/muse/20261217-306-force-exit-build -- <paths>
```

No tests were executed (read-only audit; inventories such as
`feature_gate_inventory.py --check` guard FEATURE-GATES.md, which this
document does not modify). Verification during authoring consisted of the
independent body re-reads described in §7.
