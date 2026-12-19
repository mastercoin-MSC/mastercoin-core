# DB-1 Options Research: Who Does a Circulated Note Exit To?

**Status:** analysis-only research brief (docs only), written 19 Dec 2026
against `main` at `53b113058359c8475429d6c1fd13649643166210`. No code,
consensus, or crypto change is proposed or made here. Line references to
draft branches name the branch explicitly; everything else is on `main`
at that commit.

**Question (job's DB-1):** when a shielded note has changed hands inside
the layer, whose exit is it?

- **Option 1 (current built behavior, standing Scenario A ruling):** the
  note exits to the holder named in its vault binding — the binding
  written at deposit, re-bindable on vault rotation (PR #494), but NOT
  re-bound by an in-layer transfer.
- **Option 2 (reverse the ruling):** the exit follows the note — an
  in-layer transfer re-binds the exit to the current holder, so whoever
  holds the note exits to themselves.

No recommendation is made here. Where the record contradicts the job's
premise or leaves a mechanism undefined, that is stated in §5 rather
than filled in.

---

## 0. What binds an exit in the live tree

The record uses "binding" for two different layers; conflating them
makes the options look closer than they are.

1. **On-chain spend authority — the vault script's `holder_pubkey`.**
   `VaultDescriptor` holds `holder_pubkey`, operators, CLTV height,
   preimage hash, funding height and `rebind_count`
   (`rust/crates/mastercoin-shielded/src/force_exit.rs:253-267`). The
   canonical P2WSH witness script is exactly two paths: cooperative
   (`<holder> CHECKSIGVERIFY 2 <op1><op2><op3> 3 CHECKMULTISIG`) and
   unilateral exit (`<cltv> CLTV DROP SHA256 <preimage_hash>
   EQUALVERIFY <holder> CHECKSIG`) (`force_exit.rs:395-421`). The script
   is validated at construction (`force_exit.rs:313-362`); `rebind`
   changes the holder key / preimage hash and decrements CLTV
   (`force_exit.rs:363-394`); `plan_rotation` turns that into a rotation
   (`force_exit.rs:763-771`); `verify_rotation_outputs` requires the
   stated recipient, same denomination/operators/funding height, one
   ladder step (`force_exit.rs:792-834`).
2. **Off-chain accounting binding — `BindingRegistry`.**
   `bind` records one leaf per `(note commitment, vault outpoint,
   denomination)` and refuses a second binding for either the note or
   the vault (`force_exit.rs:844-858,958-985`). It is used for anchored
   acceptance proofs (`force_exit.rs:1071-1176`) and for
   registry-sourced confirmed-exit import (`force_exit.rs:1293-1337`).
   It does **not** authorize an L1 spend; the vault script does.
3. **The exit package / transaction.** `ExitPackage` carries the vault
   outpoint, `VaultDescriptor`, preimage, pair-derived nullifier and
   note commitment (`force_exit.rs:526-555`). `build_unilateral_exit`
   builds the descriptor (`force_exit.rs:580-624`) and
   `serialize_exit_tx` signs only if the supplied holder secret matches
   `pkg.vault.holder_pubkey()` (`rust/crates/mastercoin-shielded/src/exit_l1.rs:317-403`,
   specifically `:334-338`, and self-verifies against the same key at
   `:373`). The payout script is supplied by the holder at exit time;
   `verify_spend` requires the holder signature and preimage
   (`force_exit.rs:493-505`). An operator-only spend is refused
   (`force_exit.rs:506`; test `force_exit.rs:1511-1538`).
4. **In-layer transfer is not an exit re-bind on `main`.** The wallet
   daemon's M2 transfer path never touches `BindingRegistry`,
   `ExitLedger`, or `accept_note` (PR #514 report
   `doc/mastercoin/design/306-SIGNET-LIVE-TEST.md:133-140`, gap G5).
   Production wiring slice 1 (PR #530, open draft, stacked on PR #494)
   observes the same gap live: after an Alice→Bob in-layer transfer,
   Bob's `/wallet/force-exit/packages` is empty and Bob's commitment has
   no binding; the previous holder's stale package can still spend the
   vault on L1 (`rust/crates/mastercoin-shielded/tests/force_exit_daemon_e2e.rs:545-567`
   on `origin/muse/20261219-1405-306-production-wiring`; PR #530 body
   gap 1).

**Status of PR #494 (rotation binding).** PR #494 is open draft, not
merged: `git merge-base --is-ancestor origin/muse/20261219-0520-306-rotation-binding HEAD`
exits 1, and `main`'s `force_exit.rs` has no `rotate` or
`plan_note_rotation`. It adds `BindingRegistry::rotate` and
`plan_note_rotation` on its branch (head `8d87f3f1fb`), and PR #530 /
PR #517 / PR #514 stack that commit. PR #416 (force-exit module) and
PR #495 (L1 serializer + evidence) are merged into `main` (merges
`2a709dd0b9` and `13030b9106`; both ancestors of HEAD).

---

## 1. Option 1 — the note exits to the vault-bound holder

### 1.1 Mechanism

Today's exit is a property of the **vault's holder key**, not of note
possession:

- At deposit, `plan_direct_pegin` constructs vault descriptors naming
  the depositor's `holder_pubkey` and mints each vault's exit package
  alongside it (`force_exit.rs:672-717`; hard gate
  `force_exit.rs:719-730`). The vault script's holder key is fixed at
  funding; only `rebind`/rotation produces a descriptor naming a new
  holder (`force_exit.rs:363-394`; on-chain old→new vault spend is the
  cooperative IF path, `force_exit.rs:399-420`).
- The unilateral path is holder-only after CLTV plus a 32-byte preimage
  (`force_exit.rs:479-505`); the serializer refuses any other holder
  secret with `BadHolderKey` (`exit_l1.rs:334-338`) and signs with the
  vault's holder key (`exit_l1.rs:373`). The exit can pay any standard
  payout script the holder names (`exit_l1.rs:317-365`).
- On rotation, `plan_rotation` computes the rebound descriptor; L1
  rotation spends the old vault into the new vault naming the recipient
  (`force_exit.rs:763-834`). PR #494 adds the registry half: `rotate`
  moves the same note's live binding in place at its leaf index, refuses
  a note already spent in the supplied `ExitLedger`, requires the old
  vault holder's key, and retains the old `(note, vault, denomination)`
  pair only in `superseded_bindings` audit history
  (`origin/muse/20261219-0520-306-rotation-binding:rust/crates/mastercoin-shielded/src/force_exit.rs:1162-1246`,
  checks at `:1177`, `:1203`; doc paragraph in
  `FORCE-EXIT.md:258-268` on that branch). `plan_note_rotation` mints
  the fresh exit package against the new vault before moving the
  binding (`force_exit.rs:860-899` on that branch).
- **Not re-bound by an in-layer transfer.** There is no production
  transfer→rotation call (PR #514 gap G5; PR #530 gap 1 and test lines
  `545-567`). Under Option 1 a pure in-layer transfer changes the note
  bookkeeping without changing `VaultDescriptor.holder_pubkey`, the
  `BindingRegistry` leaf, or the exit package.

**What would have to change for the other option:** see §2.1.

### 1.2 Guarantee — is "the exit is a property of every note" true?

No, not for a note that changed hands in-layer without rotation. It is
true for a note that never moved, and for a note whose vault was
actually rotated and rebound.

| Note history | Option 1 result |
|---|---|
| Never moved | **Holds.** Depositor/holder named at funding has the pre-positioned exit (subject to key/package retention and CLTV); `e2e_exit_with_all_operators_absent` (`force_exit.rs:1477-1509`), regtest death drill, and PR #495's regtest e2e exercise it. |
| Transferred once in-layer, no rotation | **Fails for the recipient.** The vault still names the previous holder. The recipient has no binding and no exit package (PR #530 test lines `545-567`), and the production serializer refuses the recipient with `BadHolderKey` (PR #517's DB-1 probe 1, `exit_l1_signet_e2e.rs:523-541` on `origin/muse/20261219-306-signet-e2e`). The previous holder retains the vault key/package and can exit (R-A3). The design record states this explicitly: SCENARIO-A-DRAWBACKS §2.2 point 3 (`SCENARIO-A-DRAWBACKS.md:321-330` on `origin/muse/20261218-0040-306-scenario-a-drawbacks`) says the vault-named holder's exit is untouched, while the recipient's position is ROTATION-PENDING and depends on vault operators/sender; PR #472 challenge and the verdict pack confirm the "exit is a standing property of every note" claim is false under the standing ruling (`EXIT-AS-PROPERTY-CHALLENGE.md:61-78,291-307`; `463-VERDICT-PACK.md:340-371,755-766`). |
| Transferred once in-layer, then rotated with PR #494 | **Holds for the rotated holder after the rotation spend confirms.** Rotation spends the old vault (UTXO consumption), new vault names the recipient, `rotate` moves the binding and mints the new package; old-vault exit is then refused at import (`BindingMismatch`) and at mining (`BackingSpent`), and the new vault exits once (`tests/rotation_binding.rs:62-217`; PR #494 evidence pack cases 1–5, `306-ROTATION-BINDING-EVIDENCE.md:100-125`). Before confirmation the recipient has nothing and R-A3 exposure remains. |
| Transferred many times in-layer, no rotation | **Fails for the latest and all intermediate recipients.** Same mechanism: only the vault-named holder can exit until a rotation confirms; every unrotated recipient lacks an exit. |
| Transferred many times with rotation each time | **Holds for the current vault-named holder, with limits.** Each rotation decrements the CLTV ladder and increments `rebind_count`; `rebind` fails with `CltvScheduleExhausted` at the floor (`force_exit.rs:363-394`; test `force_exit.rs:1736-1746`) — about 24 re-bindings by the shipped parameters (`force_exit.rs:26-32`), after which a fresh vault/peg-out is required. PR #517 ran 23 rotations to reach near-floor CLTV (`exit_l1_signet_e2e.rs:24-32,322-326`). A rotation also requires the current vault holder's signature plus 2-of-3 operators while live (`force_exit.rs:399-420,479-507`; PR #494 `rotate` requires old holder key at branch `force_exit.rs:1203`). |

**Precise statement:** under Option 1 the exit is a property of the
**current vault binding** (the holder key the vault script names), not
of note ownership. For notes that never moved it coincides with the
note holder; for in-layer-transferred notes it does not until a
cooperative rotation and #494 rebind complete.

### 1.3 Attack surface

**Theft and coercion.**

- **Thief obtains the note (commitment/materials) but not the vault
  holder key:** cannot exit. The serializer checks the supplied secret
  against `pkg.vault.holder_pubkey()` and returns `BadHolderKey`
  (`exit_l1.rs:334-338`); the script requires the holder signature and
  preimage (`force_exit.rs:493-505`). A note is not a bearer exit
  instrument under Option 1.
- **Thief obtains the holder key/seed (or is the previous holder):**
  can exit after CLTV. The path requires only holder key + preimage +
  miner (`force_exit.rs:493-505`; `exit_l1.rs:317-403`). A previous
  holder who transferred a note in-layer retains the vault key and
  stale package until a rotation spend confirms; that is the disclosed
  R-A3 previous-holder-collusion exposure (`FORCE-EXIT.md:560-614`,
  residue R-A3 at `:1164`; `EXIT-AS-PROPERTY.md:237-254` on
  `origin/muse/20261218-1841-exit-as-property`). PR #530 records the
  concrete live form: after in-layer transfer the previous holder's
  stale package can still spend the vault on L1 (PR #530 body gap 1;
  test `force_exit_daemon_e2e.rs:545-567`).
- **Operators alone:** no operator-only path exists
  (`force_exit.rs:395-421,506`; test `:1511-1538`). Operators can
  refuse admission, rotation and cooperative peg-out (residue R-A1,
  `FORCE-EXIT.md:1162`); that is liveness, not theft, and path 2 at
  CLTV remains for the vault-named holder. Senders must verify rotation
  outputs before co-signing; `verify_rotation_outputs` refuses a wrong
  recipient/preimage or changed denomination/operators/funding/ladder
  (`force_exit.rs:792-834`; blind co-signing is a conformance failure,
  `FORCE-EXIT.md:579-597`). PR #494's `rotate` refuses an operator,
  recipient-alone, or stranger as authorizer (`rotation_binding.rs:258-289`).
- **Coercion / forced or intercepted transfer:** the exit module has no
  API that forces an in-layer note transfer, and rotation is
  holder-authorized (`rotate` checks the old holder key,
  branch `force_exit.rs:1203`). A leaked exit package alone does not
  let a non-holder spend: path 2 is signed by the holder at exit time
  and the package's preimage is a second factor (`FORCE-EXIT.md:198-211,349-353`;
  `force_exit.rs:493-505`). A coercer who obtains the holder key/seed
  can spend/exit; that is ordinary key compromise, outside the stated
  holder-key assumption (`FORCE-EXIT.md:396-413`).

**Griefing — can a sender strand a recipient's exit?**

Yes, under Option 1 a sender can leave a recipient exit-uncovered by
doing an in-layer transfer without rotation. The recipient's only path
to a new vault naming them is a rotation, which needs the previous
holder's signature and (in the current v2 script) 2-of-3 operators
(`force_exit.rs:399-420,479-507`; PR #494 branch `force_exit.rs:1203`).
If the sender refuses, or the operators are dead/refusing, the
recipient cannot rotate and has no unilateral path (PR #530 test
`force_exit_daemon_e2e.rs:545-567`; PR #514 gap G5;
SCENARIO-A-DRAWBACKS §2.2 point 3). Additional disclosed stranding
modes: the ~24-rebinding CLTV floor forces a fresh vault
(`force_exit.rs:363-394,1736-1746`); lost exit package/seed leaves an
uncovered note (`FORCE-EXIT.md:349-353`); partial/multi-vault exits
leave the remainder needing a live quorum (`FORCE-EXIT.md:367-369`).
Data withholding degrades transfers/proofs, not a vault-named holder's
path-2 exit, provided the holder mirrored its binding data
(`FORCE-EXIT.md:686-694,1165`).

**Nullifier and double-exit protection.**

- Nullifier is pair-derived: `derive_nullifier(note_commitment,
  vault_outpoint)` (`force_exit.rs:512-524`); the exit publishes
  `MCEX || nullifier` in the same transaction that spends the vault
  (`force_exit.rs:563-578,580-624`).
- `ExitLedger` keeps global `spent_notes` and `spent_nullifiers`;
  import sources the note only from the registry's bound pair, requires
  the literal `MCEX||nullifier` OP_RETURN, ignores a bare nullifier
  publication (`None` → `Ok(false)`, burning nothing), and refuses a
  second exit of the same note under any vault as `DoubleClaim`
  (`force_exit.rs:1178-1365`, especially `:1276-1337`).
- `BindingRegistry::bind` enforces one note↔one vault at issuance
  (`force_exit.rs:958-985`). On PR #494's branch `rotate` replaces the
  live leaf in place, refuses a spent note, refuses superseded-vault
  re-binding, and old-vault exits fail at import/mining
  (`rotation_binding.rs:62-253,366-440`). Per-note uniqueness survives
  rotation because the ledger keys on the note commitment, not only the
  pair nullifier (`force_exit.rs:1178-1193`).
- Residual caveats in the record: PR #494's spent check trusts the
  `ExitLedger` instance passed by the caller (evidence pack D4,
  `306-ROTATION-BINDING-EVIDENCE.md:463-473`); and the exit-refusal
  wording needs care — old-vault refusal at L1 is `BackingSpent` only
  once the rotation spend is confirmed; registry refusal at import is
  immediate (`D3`, `:450-461`). Under a pure in-layer transfer the
  recipient's new note is not the registry-bound note at all (PR #530
  gap 1), so the per-note ledger cannot make the recipient's note
  exitable; it only prevents a second confirmed exit of the bound note.

### 1.4 Cost

- **Implementation size:** already built on `main` for the exit module
  (PR #416 merged: `force_exit.rs`, tests; PR #495 merged: `exit_l1.rs`
  serializer + confirmed-exit evidence producer; PR #509 merged the
  supersession drill script/test). PR #494 (rotation binding) is open
  draft (3 files, +715/-1 per PR/evidence pack: `force_exit.rs`,
  `FORCE-EXIT.md`, `tests/rotation_binding.rs`); PR #530 (production
  wiring slice 1) is open draft and stacks #494. Keeping Option 1 needs
  no new exit mechanism; remaining work is the known production-wiring
  gaps (PR #517 G1–G8; PR #530 gaps 1–7, notably no cooperative
  serializer, no transfer→rotation wiring, no exit-wallet binary).
- **New consensus surface:** none. The module's own header states
  "Consensus surface: none" (`force_exit.rs:42-46`);
  `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` (`force_exit.rs:89-91`,
  asserted `:1537`); `git grep -n -E "force_exit|ForceExit|VaultDescriptor|MCEX" -- src/`
  returns no matches. PR #530 explicitly keeps activation parked and
  changes no core consensus surface (PR #530 body).
- **New failure modes (disclosed, not newly introduced by blessing
  Option 1):** in-layer-transferred note with no rotation = recipient
  exit-uncovered / previous holder can still spend (R-A3); rotation
  depends on sender + live quorum; CLTV ladder floor; lost
  key/preimage/package; leaked package can force exit timing only if
  combined with holder key, and packages are secrets
  (`FORCE-EXIT.md:345-369,1161-1169`); mass-exit fee exposure and
  same-block exit-vs-spend race (`FORCE-EXIT.md:353-359`). Serializer
  residuals recorded in the PR #495 challenge: fee uses hard-coded 180
  vB vs ~242–243 vB actual (`ADVERSARIAL-CHALLENGE-PR494-PR495.md:50-58`
  on `origin/deepseek/20261219-1206-494-495-challenge`), and
  `import_scanned_exit` trusts a caller-supplied `ScannedExit.evidence`
  without re-scanning the block (`:69-74`; acknowledged in PR #495
  body/evidence).
- **Existing work:** PR #416, PR #495, PR #494, PR #517, PR #530, PR
  #509 and the death drill all carry over unchanged. Nothing in the
  built stack is invalidated by blessing Option 1. The cost is that the
  guarantee gap for pure in-layer transfers remains as a disclosed
  product boundary unless every transfer is coupled to rotation (which
  is Option 2's transfer=rotation reading, §2.1).

### 1.5 Evidence from the runs

PR #517 is the completed end-to-end signet run; PR #514 and PR #486's
public-signet legs were blocked. Details are in §3. In PR #517 the
circulated note was rotated 23 times A↔B with a #494 registry rebind
after each, the final vault named B, and **B exited**. The unrotated
recipient B was refused `BadHolderKey`. Both observations match Option
1's prediction; the unrotated refusal contradicts Option 2's literal
in-layer-transfer prediction (§3.4).

---

## 2. Option 2 — the exit follows the note

### 2.1 Mechanism — what exists, and precisely what would have to change

**There is no pure in-layer re-bind in the live tree or on stock
Script.** The design record is explicit:

- A vault's script names a holder **key**; knowledge of a key cannot be
  revoked by a message, timelock, or ladder, and script cannot observe
  an off-chain handover. The only event that voids a previous holder's
  capability is a confirmed spend of that UTXO; otherwise every
  unrotated handover carries R-A3 (`EXIT-AS-PROPERTY.md:237-254` on
  `origin/muse/20261218-1841-exit-as-property`; `FORCE-EXIT.md:560-614`;
  §5.1 limit 2 at `EXIT-AS-PROPERTY.md:766-770`).
- "Either every holder change rotates the vault, or every unrotated
  holder change carries the R-A3 exposure, disclosed. There is no third
  option without a covenant that lets the script enforce 'vault →
  same-form vault naming a holder-supplied key' (BIP-345-class, not
  active)" (`EXIT-AS-PROPERTY.md:246-251`). The named changing
  primitives are inactive on mainnet: BIP-118 `ANYPREVOUT`, BIP-119
  `CTV`, BIP-345 `OP_VAULT` (`FORCE-EXIT.md:462-470`; `EXIT-AS-PROPERTY.md:493-501`).
- The simplified construction in PR #463 therefore defines a transfer
  as **the rotation itself**: "a note changes hands when, and only
  when, a rotation confirms on L1" (`EXIT-AS-PROPERTY.md:467-491`).
  That is an L1 transaction (batchable) per holder change, and before
  confirmation the recipient holds nothing.

The routes the record actually contains for Option 2:

**Route A — transfer=rotation (reuse the v2 vault script and PR #494).**
Every in-layer transfer is implemented as a cooperative vault rotation
(old vault spent into a fresh vault naming the recipient), plus PR #494
`rotate`/`plan_note_rotation` and a fresh exit package for the
recipient. What must change over the built Option 1 stack:

1. **Production cooperative spend serializer** — none exists today
   (`exit_l1` serializes only the unilateral ELSE branch; PR #517 G4,
   PR #514 report G3, PR #530 gap 1(a)). The PR #517 signet harness
   wrote a test-local rotation builder; promotion into `exit_l1` is
   named as needed ("candidate for promotion", PR #517 G4).
2. **Operator spend-signing protocol** — operators currently sign
   checkpoints only; no operator process holds vault keys (PR #517 G3,
   PR #530 gap 1(b)).
3. **Pool/wallet transfer endpoints driving rotation and rebind** —
   the in-layer transfer currently mints a new recipient note commitment
   without touching the vault or registry (PR #530 gap 1; test lines
   `545-567`). PR #530 gap 1(c) names driving #494's
   `plan_note_rotation` as the missing piece. Note that PR #494's
   `rotate` moves the *same* note commitment to a new vault
   (`rotation_binding.rs:62-145`), while PR #530 says the in-layer
   transfer mints a *new* note for the recipient; Option 2 must either
   preserve note identity across transfer or add a note-lineage mapping
   to the binding/ledger — neither exists.
4. **Transfer-finality rule change** — if the transfer is final only at
   rotation confirmation, a provisional/rotation-pending state remains
   (old holder can still exit, recipient has no exit); the wallet must
   display it and the recipient must not accept before confirmation
   (`EXIT-AS-PROPERTY.md:467-491`; `FORCE-EXIT.md:579-614`). This is
   the opposite of Scenario A's "final in-layer transfers without an
   L1 transaction per transfer" (PR #463's Decision Box DB-1,
   `EXIT-AS-PROPERTY.md:646-679`), and PR #472/verdict confirm that
   reversing the ruling is what changes the guarantee/beneficiary set
   (`EXIT-AS-PROPERTY-CHALLENGE.md:61-78,285-307`;
   `463-VERDICT-PACK.md:348-371,567-580,755-766`).
5. **Descriptor wire form / ladder exhaustion** — PR #494's rotation
   uses `rebind` (same funding height, CLTV decremented; floor after
   ~24 re-bindings), not a fresh vault with reset funding height; the
   PR #526 challenge flags this at
   `ADVERSARIAL-CHALLENGE-PR494-PR495.md:116-120`, and PR #530 gap 2
   notes a rotated descriptor (`rebind_count > 0`) cannot be
   reconstructed without replaying re-binds.

**Route B — exits minted at transfer against pooled/co-mingled backing
(FORCE-EXIT Candidate 2).** Every transfer finalisation issues the
recipient a fresh pre-signed unilateral exit against pooled backing
(`FORCE-EXIT.md:163-194`). The design record rejects this as stated:
it fails part-d A1 (superseded package remains claimable when a tranche
is recycled), A2 (quorum sweeps pooled backing before dying), A3
(fixed-fee packages unbroadcastable after fee drift), A5 (bare nullifier
burn), requires a quorum signing ceremony per transfer, leaves offline
recipients uncovered, and adds a per-transfer secret-storage burden
(`FORCE-EXIT.md:169-194,196-203`). Any Option 2 built this way requires
new fixes for those attacks and abandons the §9.3 segregated-vault
money model.

**Route C — bearer/transferable note secret.** A vault script path that
accepts a secret transferred with the note has no record in this tree;
it also leaves the previous holder knowing the secret (key knowledge
cannot be revoked), so the previous holder can still exit and race the
recipient. That is R-A3 again, not a solution (see the limit at
`EXIT-AS-PROPERTY.md:237-254,766-770`). No such mechanism is built or
specified; it is noted only because "whoever holds the note exits"
would otherwise be read as bearer authorization.

**Bottom line on mechanism:** Option 2 as literally stated — an
in-layer transfer re-binds the exit to the current holder — has no
stock-Script implementation in the record. On stock Script the only
route that makes the current holder the vault holder is Route A
(rotation-on-transfer), which makes the transfer depend on L1
confirmation and, in the built v2 script, on the old holder plus 2-of-3
live operators. Route B is the candidate rejected by FORCE-EXIT
§4.2–§4.3. Route C is not specified and carries the unrevocable-key
problem.

### 2.2 Guarantee — is "the exit is a property of every note" true?

Only under Route A (transfer=rotation), and only after the rotation
confirms; it is false before confirmation and false for the literal
pure-in-layer-transfer reading.

| Note history | Option 2 result |
|---|---|
| Never moved | **Holds**, same as Option 1: a note that never moved has one holder and one vault, so exit follows the note holder by construction (`EXIT-AS-PROPERTY.md:467-491`). PR #463's DB-1 "exit construction identical under either decision" is true of the mechanism (`463-VERDICT-PACK.md:353-371`). |
| Transferred once in-layer, literal no-L1 re-bind | **Not implementable on stock Script as stated** (§2.1). If implemented as Route A, the transfer is not final until rotation confirms; before confirmation the recipient has no exit and the previous holder can still exit; after confirmation the recipient has the only live exit (old UTXO spent, old package `BackingSpent`/`BindingMismatch`; `rotation_binding.rs:151-217`; PR #517 probe 2). |
| Transferred once with Route A rotation | **Holds after confirmation.** New vault names recipient; `rotate` moves the note's binding; fresh package; old-vault exit refused; new vault exits once (PR #494 tests/evidence; PR #517 probe 2 and final exit). The transfer itself is an L1 transaction, and the recipient must verify rotation outputs before the sender signs (`verify_rotation_outputs`, `force_exit.rs:792-834`). |
| Transferred many times, literal in-layer | **Fails / undefined** for the same reason as one transfer: no stock-Script mechanism; every unrotated recipient would lack an exit. |
| Transferred many times with Route A rotation | **Holds for the confirmed current holder, with the same floor/cost limits as Option 1**: each rotation is an L1 spend (`rebind` decrements CLTV, ~24 before `CltvScheduleExhausted`, `force_exit.rs:363-394,1736-1746`); PR #517 ran 23 rotations and the final holder B exited. Each transfer costs an L1 transaction (batched where possible), and intra-epoch/unconfirmed exposure remains R-A3 (`FORCE-EXIT.md:599-614`). |
| Route B (pre-signed at transfer) | **Conditional at best for the death case and false under malice:** only notes whose last transfer included a refresh and whose backing UTXO has not moved; fails A1/A2/A3/A5 (`FORCE-EXIT.md:169-194`). Offline recipients are uncovered ("accept now, package later" recreates uncovered notes, `:182-183`). |

### 2.3 Attack surface

**Theft and coercion.**

- **Thief obtains the note:** under Option 1's mechanism a note alone is
  not spendable (`BadHolderKey`, `exit_l1.rs:334-338`). Under Option 2
  the answer depends on the implementation and the record does not
  define it:
  - Under **Route A (rotation=transfer)**, exit authority is still the
    recipient's vault holder key in the new script; stealing the note
    bookkeeping alone without the holder key/preimage still fails
    `BadHolderKey` / `MissingHolderSig`. A thief who steals the key/seed
    or preimage exits, as under Option 1. A previous holder retains the
    old package/key until the rotation confirms; before confirmation
    they can still exit (R-A3); after confirmation the old vault UTXO
    is spent and stale material is void (`rotation_binding.rs:151-217`;
    PR #517 probe 2).
  - Under a **bearer reading** ("whoever holds the note exits to
    themselves"), note theft is exit theft: any thief with the note
    secret can exit; the previous holder also keeps the secret, so the
    system has an unavoidable theft/race problem (`EXIT-AS-PROPERTY.md:237-254,766-770`).
    No bearer mechanism is built or specified in the record.
  - Under **Route B**, a leaked package can force exit timing
    (part-d A8; `FORCE-EXIT.md:351-353,696-730`); quorum sweep and
    stale-package double-claim re-open (`FORCE-EXIT.md:169-194`).
- **Coercion / forced or intercepted transfer:** in the built exit
  module no API forces a note transfer, and rotation needs the old
  holder's signature plus 2-of-3 operators (`force_exit.rs:479-507`);
  PR #494's registry `rotate` requires the old vault holder key and
  refuses operator/recipient/stranger attempts
  (`rotation_binding.rs:258-289`; branch `force_exit.rs:1203`). Under
  Route A, a transfer is a holder-signed rotation; an operator pair
  cannot force it, but can refuse it (R-A1). Under Route B, every
  transfer needs a live quorum signing ceremony and package delivery;
  the quorum can withhold/intercept and the recipient's package can be
  a secret to steal (`FORCE-EXIT.md:163-194,696-730`). If Option 2 is
  implemented by making the pool/registry re-bind on an in-layer
  transfer, that new rebind must be holder-authorized or anyone who can
  mutate the registry could redirect the exit; PR #494's head closes
  that for its `rotate` path, but the in-layer-transfer wiring does not
  exist (`ADVERSARIAL-CHALLENGE-PR494-PR495.md:109-114`; PR #530 gap 1).
- **Griefing — can a sender strand a recipient's exit?** Under Route A:
  yes, until rotation confirms; a sender can refuse to sign the
  rotation, and operators can refuse it (R-A1). If transfer finality is
  defined as rotation, the recipient holds nothing until then and
  cannot be stranded after confirmation without an operator/sender
  refusal before it; if the recipient accepts an unrotated note
  provisionally, the R-A3 exposure and the no-exit state persist until
  rotation (`EXIT-AS-PROPERTY.md:467-491`; `FORCE-EXIT.md:579-614`).
  After operators are dead, no new transfer can be re-bound at all,
  because rotation needs the cooperative path (or a fresh vault). Under
  Route B, a sender/quorum can withhold the package ("no package, no
  settlement"), an offline recipient is uncovered, and fixed-fee
  packages can be stranded by fee drift (`FORCE-EXIT.md:163-194`).
  Under Route C, the sender keeps the secret and can grief/exit later.
- **Nullifier and double-exit protection:** under Route A the built
  machinery carries over unchanged: pair-derived nullifier
  (`force_exit.rs:512-524`), `MCEX` pair rule, global `ExitLedger`
  `spent_notes` + `spent_nullifiers`, registry-sourced import, bare
  nullifier ignored (`force_exit.rs:1178-1365`), in-place `rotate`,
  spent-note refusal, superseded history, old-vault refusal, and
  per-note uniqueness across rotation (PR #494 branch; tests
  `rotation_binding.rs:151-253,366-440`). It still does not stop a
  previous holder from exiting before a rotation confirms (that is the
  theft/R-A3 race; the first confirmed L1 spend wins and the rotation
  then cannot spend the already-spent vault). If the in-layer transfer
  mints a new note commitment, the existing registry has one binding
  per note and one per vault (`force_exit.rs:958-985`) and PR #494's
  `rotate` preserves the note commitment; a new note-to-vault mapping
  or lineage rule would be new surface not in the tree. Under Route B,
  the record says the exit mechanism itself reopens double-claim: A1
  superseded package claimable on tranche recycling, A5 bare nullifier
  burn by a non-holder (`FORCE-EXIT.md:169-194`); §9.5's fixes are for
  the segregated-vault construction, not Candidate 2 as stated. Under
  Route C, UTXO single-spend prevents two confirmed spends, but both
  old and new holder know the secret; whoever confirms first wins, and
  the ledger only records after confirmation — so double-exit protection
  does not cure the theft/race.

### 2.4 Cost

- **Implementation size:** no in-layer transfer→rebind implementation
  exists. Route A requires at minimum: a production cooperative/rotation
  serializer (PR #517 G4; PR #514 G3), an operator spend-signing
  protocol (PR #517 G3; PR #530 gap 1(b)), pool/wallet rotation endpoints
  driving #494's `plan_note_rotation` (PR #530 gap 1(c)), handling the
  new-note-commitment vs same-note-binding mismatch (PR #530 gap 1;
  PR #494 `rotate` preserves note identity), descriptor wire/replay for
  rotated descriptors (PR #530 gap 2), and a transfer-finality rule that
  waits for rotation confirmation (PR #463 §2.4). If the `rebind` ladder
  is retained, the ~24-rebinding floor remains (`force_exit.rs:363-394`);
  a fresh-vault design is additional work. Route B is a different
  backing/exit design (pooled or swept backing with pre-signed
  per-transfer packages) and requires new fixes for A1/A2/A3/A5 plus the
  operator signing/package ceremony; Route C is unspecified. The design
  record's only overall implementation estimate is ~8–14 weeks of lane
  time for the full §5 construction (spec + signet implementation,
  excluding independent review), explicitly labelled an estimate
  (`FORCE-EXIT.md:339-343`); this job does not estimate Option 2 beyond
  naming the missing components and the PR #517/#530 gaps.
- **New consensus surface:** Route A reuses the existing P2WSH vault
  script and adds no Mastercoin consensus rule beyond the already
  parked/off-chain registry and checkpoint work (PR #530 keeps
  `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX`; no `src/` change). It does,
  however, change the **transfer model** by requiring an L1 transaction
  (or batch) per holder change and abandoning Scenario A's final
  in-layer transfer without L1 (`EXIT-AS-PROPERTY.md:467-491,646-679`;
  `FORCE-EXIT.md:599-614`). The literal pure-in-layer rebind has no
  stock-Script mechanism; it would require either an inactive Bitcoin
  covenant/introspection primitive (BIP-118/119/345, not active;
  `FORCE-EXIT.md:462-470`; `EXIT-AS-PROPERTY.md:246-251,493-501`) or a
  new live-party/quorum or bearer-authorization design (Route B/C),
  which would be new protocol surface (and any future consensus
  activation would stay parked at `NEVER_ACTIVATED_BLOCK`). Route B as
  stated replaces the segregated vault model and would need new
  consensus/state rules for pooled exits if ever built.
- **New failure modes:** transfer becomes dependent on L1 confirmation,
  fee/censorship, sender co-signature and (in v2) 2-of-3 live operators;
  before confirmation the recipient has no exit and the previous holder
  retains the stale capability (R-A3); operators can refuse every
  transfer/rotation (R-A1); after operator death no in-layer transfer
  can be re-bound; ladder exhaustion (~24) forces fresh vault/peg-out;
  if transferred notes mint new commitments, binding/lineage and
  double-claim accounting must be extended; under Route B add sweep,
  stale-package, bare-nullifier, fee-drift, offline-recipient and
  package-leak failure modes (`FORCE-EXIT.md:163-194,345-369`); under
  Route C add perpetual previous-holder secret/race theft. Privacy is
  also worse on per-transfer L1 rotation (links sender/recipient vaults
  on L1 unless batched; `EXIT-AS-PROPERTY.md:563-573`; claim boundary
  `FORCE-EXIT.md:1200-1216`).
- **Existing work — carries over or invalidated:**
  - PR #416 vault script / force-exit module: **carries over** for
    Route A (the v2 script, rotation/rebind and unilateral path are
    reusable); **invalidated/rewritten** for Route B (pooled/pre-signed
    backing) or a bearer/Covenant Route C.
  - PR #495 serializer + evidence producer: **carries over** (serializer
    signs the holder path; evidence/import is beneficiary-agnostic).
  - PR #494 rotation binding: **carries over as the registry half of
    Route A** (in-place rotate, spent check, holder authority,
    fresh package), with extensions noted above (new note commitment /
    lineage; descriptor wire; production wiring). Its current tests
    cover rotation of the same note to a new vault, not an in-layer
    transfer that mints a new note (`rotation_binding.rs:1-17,62-145`).
  - PR #530 production wiring slice 1: **partially carries over**; its
    gap 1 (transfers don't move bindings) is exactly the work Option 2
    must add, and its live observation (Bob has no package; Alice exits
    her remaining vault) is Option 1 behavior that Option 2 would have
    to change (test `force_exit_daemon_e2e.rs:545-567,963-1060`).
  - PR #517 signet end-to-end: **carries over as proof of the rotation
    path** (23 rotations + #494 rebind + B exit); **does not prove pure
    in-layer transfer** (gap G5) and its DB-1 probe 1 asserts the
    opposite of Option 2's literal in-layer prediction (B refused
    `BadHolderKey` without rotation). A Route A implementation would
    change that probe to require rotation before acceptance; the
    rotation half (probe 2 / final exit) remains valid evidence.
  - PR #509 supersession drill script / PR #495 regtest e2e: carry over
    (rotation + stale refusal + current exit; exit serializer/evidence).
  - Scenario A Decision Box DB-1 (final in-layer transfers without L1):
    **invalidated by Route A's transfer=rotation**; PR #463 itself
    prices this as the cost of reversing/deciding DB-1
    (`EXIT-AS-PROPERTY.md:646-707`), and PR #472/verdict confirm the
    standing-ruling coverage gap (`463-VERDICT-PACK.md:567-580,755-766`).
    The ordering-registry work is not needed for exit under either
    option (PR #438 §2.2; SCENARIO-A-DRAWBACKS §2.2), but Route A
    removes the need for final in-layer transfer ordering and adds an
    L1 tx per transfer instead.

### 2.5 Evidence from the runs

The completed run (PR #517, custom signet) rotated the vault 23 times
with #494 rebind and the final holder **B** exited; the unrotated
recipient B was refused `BadHolderKey`. That matches Option 1 and is
not a test of a pure in-layer transfer re-bind. Under Route A the
outcome after rotation is the same (B exits); the decisive difference
is what happens to a note handed over without a rotation — current code
refuses B; Option 2 would have to either forbid that state (transfer
not final until rotation) or implement a mechanism not present on stock
Script. Full run details and the public-signet record are in §3.

---

## 3. Evidence from the runs, and which holder actually exited

### 3.1 The completed signet end-to-end run: PR #517

**PR #517** (`test(shielded): signet end-to-end for the #306 production
exit path`, open draft, branch `muse/20261219-306-signet-e2e`, head
`c90c10837f`) reports **PASS** on a **custom signet**
(`-signetchallenge=51`, OP_TRUE, own coinbases, fresh datadir; PR #517
body; test header
`rust/crates/mastercoin-shielded/tests/exit_l1_signet_e2e.rs:1-40` on
that branch). Its run report in the PR body:

- Deposit: vault V0 for original holder **A**, txid
  `4bc137ce...88129fdc`, height 102.
- Circulation: **23 real cooperative rotations A↔B**, each confirmed
  and followed by the PR #494 registry rebind (`plan_note_rotation`),
  CLTV decremented by 1,008 each time; heights 103–125; the final
  rotation's vault names **B** (odd number of rotations from A; PR #517
  body; test lines `549-629`).
- Operators killed: key file deleted and secrets scrubbed, ~height 130
  (PR #517 body; test lines `655-667`).
- Exit: **holder B alone** broadcast txid
  `78e487b6a4c69f235407898c83f39a5dd433b0248a2e17fa92ab74e5674efa35`,
  confirmed at height 3,128; payout 98,640 sats to B's
  `tb1qa4wg2v9rqv6ut3yksn9la7v7hnhtr9k53gw9vd`, plus 1,000-sat anchor and
  360-sat fee (100,000 in = 98,640 + 1,000 + 360). Mempool-standard
  (`testmempoolaccept allowed=true`), evidence produced at 6
  confirmations, imported once, double import `DoubleClaim` (PR #517
  body; test lines `669-740`).

**The DB-1 probes in that harness (observed, not engineered around):**

1. **Without rotation, recipient B holding the note materials was
   refused** by the production serializer with `BadHolderKey` — the
   vault still names original holder **A** (`exit_l1_signet_e2e.rs:523-541`).
2. **After rotation, original holder A was refused `BadHolderKey`
   against the rotated vault, while current holder B exited**
   (`exit_l1_signet_e2e.rs:630-653,682-697`; PR #517 body "DB-1
   evidence").

**Which option's prediction does that match?**

- **Option 1: matches both probes.** The vault script's holder key
  determines the exit: without rotation A is named, so B is refused;
  after rotation B is named, so A is refused and B exits.
- **Option 2:** the final outcome (B exits after rotation) is also
  consistent with Route A's transfer=rotation world, so it is **not
  distinguishing** by itself. The distinguishing probe is probe 1: B
  holds the note but is refused without rotation. That **contradicts
  the literal Option 2 prediction** that whoever holds the note exits
  to themselves; it matches Option 1. Note also PR #517's own G5: pool
  transfers and vault bindings are not wired together; circulation in
  this run is the #306 rotation mechanism, not a pool transfer + rebind
  (PR #517 body G5).

### 3.2 Public-signet run of 19 Dec 2026: record says blocked

The job premise says "the public-signet run of 19 Dec 2026 exercised
deposit -> circulation -> operators-dead -> exit." The evidence found
does not support a completed public-signet exercise:

- **PR #514** (job 20261219-1140, branch
  `muse/20261219-1140-306-signet-live-test`, open draft) built a
  default-signet harness and report
  `doc/mastercoin/design/306-SIGNET-LIVE-TEST.md`, but the run report
  says **"BLOCKED at faucet funding"**, with no signet tx broadcast
  (§1 lines 32; §5 lines 212-245: node synced, all default-signet
  faucets captcha/SMS-gated or down, "no signet txids exist yet"). Its
  G5 states there is no transfer→rebind link in production
  (`306-SIGNET-LIVE-TEST.md:133-140`).
- **PR #486** (covenant variant prototypes) reports its public-signet
  leg as blocked too: node syncing, default faucet 522, zero coins, "no
  signet tx broadcast" (PR #486 body).
- **PR #517's** completed run is explicitly **custom signet, not
  public**: test header says `-signetchallenge=51` and "Never touches
  any replay/mainnet/public-signet datadir"
  (`exit_l1_signet_e2e.rs:15-22`); PR #517 body G7 says "Custom signet,
  not public; faucet = own coinbases"; G6 explains a public exit at
  production parameters takes ~6 months (~182 days), which is why the
  run shortens via 23 rotations plus custom-signet mining.

**Conclusion for §5 of the job:** the only completed end-to-end run
(PR #517) was on custom signet and **the circulated note exited to
holder B, the final vault-named holder after 23 rotations and #494
rebinds**. The public-signet runs of 19 Dec 2026 did not reach
deposit→circulation→operators-dead→exit as of the records above; any
statement that a public-signet run exercised it is unsupported by the
record and is flagged in §5. (If the job intended PR #517 by
"public-signet run", that label is inaccurate per PR #517 itself; the
holder outcome — B — is as stated.)

### 3.3 Supporting run evidence (not public signet)

- **PR #530 regtest daemon e2e** (open draft, stacked on #494):
  deposit → bridge mint+bind → wallet finalize → in-layer transfer
  Alice→Bob → kill pool/operators → mine CLTV → unilateral exit via
  wallet RPC → evidence import. Observed: after Alice transfers the
  100,000-sat note to Bob, Bob's `/wallet/force-exit/packages` is
  empty and Bob's commitment has no binding (`force_exit_daemon_e2e.rs:545-567`);
  the unilateral exit executed is for **Alice's remaining vault**
  (`remaining_commitment`) to Alice's payout address, not Bob's
  transferred note (`force_exit_daemon_e2e.rs:963-1060`; PR #530 body
  gap 1). This is live regtest evidence of Option 1's in-layer-transfer
  gap, not a signet run.
- **PR #495 regtest e2e** (merged) exercised deposit → holder-only exit
  after operators dead at exact accounting, evidence import once,
  double import `DoubleClaim`, reorg refusal (PR #495 body). It does not
  involve a transfer.
- **PR #509 supersession drill script** (merged; head `91ea0d15c6`)
  rotates the 100k vault to holder B, kills operators, refuses stale
  A exit / previous-holder material, and pays current holder B; its
  report on `main` says **NOT RUN LIVE in the authoring session**
  (`doc/mastercoin/evidence/306-SUPERSESSION-DRILL.md:1-22,71-78,95-120`),
  so it is a harness/offline-parity artifact, not run evidence; the
  live rotation behavior it scripts is independently exercised by
  PR #517's custom-signet run.

---

## 4. Side-by-side comparison

One row per option (the job's required table):

| Option | Guarantee ("exit is a property of every note"?) | Attack surface (theft / coercion / griefing / double-exit) | Cost (implementation, consensus surface, failure modes, work carryover) | Evidence from the runs |
|---|---|---|---|---|
| **Option 1 — exit to the vault-bound holder** | **True for never-moved notes and for notes after a confirmed rotation + #494 rebind; FALSE for a note transferred in-layer without rotation.** The exit is a property of the current vault `holder_pubkey`, not of note ownership (`force_exit.rs:399-421,493-505,763-834`; PR #530 gap 1; PR #517 probe 1; SCENARIO-A-DRAWBACKS §2.2 point 3; PR #472/verdict C9–C11). | Note theft alone does not exit (`BadHolderKey`, `exit_l1.rs:334-338`); key/seed or previous-holder compromise does; previous holder retains stale exit until rotation confirms (R-A3, `FORCE-EXIT.md:560-614,1164`); no operator-only path (`:506,1511-1538`); sender can strand recipient by transferring without rotation; operator/sender refusal blocks rotation (R-A1); pair rule + per-note `ExitLedger` + registry in-place `rotate` stop double exits and bare nullifier burns (`force_exit.rs:1178-1365`; PR #494 tests). | Built: PR #416 merged, PR #495 merged; PR #494 open draft; PR #530 draft. **No new Mastercoin consensus surface** (`force_exit.rs:42-46,89-91`; `src/` grep empty). Failure modes: transferred-note exit-uncovered / R-A3, rotation dependence on sender + live operators, ~24-rebind floor (`force_exit.rs:363-394`), lost key/package; known serializer residuals (fee 180 vs ~243 vB; evidence-import trust, PR #526 challenge). **All existing work carries over; nothing invalidated.** | PR #517 custom-signet PASS: 23 rotations A↔B + #494 rebind, final holder **B exited**; unrotated B refused `BadHolderKey`. PR #530 regtest: Bob no package/binding after in-layer transfer; Alice exits her remaining vault. PR #514/#486 public-signet runs blocked at faucet. |
| **Option 2 — exit follows the note** | **True only under Route A (transfer=rotation) after rotation confirms; false before confirmation and false for the literal pure-in-layer-transfer reading.** The record proves vault cannot follow off-chain handover on stock Script; key knowledge cannot be revoked; only rotation (UTXO spend) or an inactive covenant (`EXIT-AS-PROPERTY.md:237-254,467-501,766-774`; `FORCE-EXIT.md:560-614,462-470`). Route B (exits minted at transfer) fails death/multi-transfer conditions and A1/A2/A3/A5 (`FORCE-EXIT.md:163-194`); Route C bearer unspecified and unsafe. | Under Route A, note bookkeeping theft alone still needs holder key; previous holder retains exit until rotation confirms; sender/operator refusal can strand transfer before confirmation; after rotation old vault void and same per-note/pair ledger protects double-exit (`rotation_binding.rs:151-253,366-440`). New rebinding on in-layer transfer must be holder-authorized or is an interception/redirect surface (`ADVERSARIAL-CHALLENGE-PR494-PR495.md:109-114`); new note commitment vs same-note binding mismatch (`PR #530` gap 1). Route B: leaked package forces timing, sweep/stale-package/bare-nullifier attacks return (`FORCE-EXIT.md:169-194,351-353`). Route C: note theft = exit theft; old holder keeps secret and races. | No implementation of pure in-layer rebind. Route A needs production cooperative/rotation serializer (PR #517 G4), operator spend-signing (G3; #530 gap 1b), pool/wallet rotation endpoints (#530 gap 1c), note-lineage/descriptor handling (#530 gap 1–2), transfer finality = L1 confirmation (PR #463 §2.4), and abandons Scenario A in-layer finality; L1 tx per transfer. No new Mastercoin consensus for Route A (script reused), but L1 dependency; literal pure-in-layer needs inactive Bitcoin covenant or new protocol. Route B is a new pooled design. **Carries over:** #416 script, #495 serializer (Route A), #494 registry half (extended), #517 rotation evidence, #530 slice 1 partially; **invalidated:** Scenario A final-in-layer-without-L1 model (Route A), #416 vault model (Route B/bearer), #517 probe-1 assertion would change. | PR #517 final B exit after rotation is consistent with Route A too (not discriminating). Probe 1 (unrotated B refused) contradicts literal Option 2. No run implements in-layer transfer→rebind; PR #514/#486 public-signet blocked. PR #530 regtest shows current in-layer transfer leaves recipient unbound and exits sender's remaining vault. |

**Evidence posture (not a recommendation):** on implementation and run
evidence, the record clearly favors Option 1: it is the built, merged,
and signet-tested behavior, and every existing artifact carries over.
On the narrow guarantee criterion ("the recipient of an in-layer
transfer has an exit"), the record clearly favors Option 2's goal, but
it also clearly says no stock-Script mechanism implements a pure
in-layer re-bind: the only stock-Script route found is
transfer=rotation (Route A), which changes transfer finality and costs
an L1 transaction per holder change, and no run has exercised an
in-layer transfer→rebind path.

---

## 5. Where the record is ambiguous or contradicts the premise

1. **The name "DB-1" is overloaded.** PR #463's Decision Box DB-1
   (`EXIT-AS-PROPERTY.md:646-679`) is about **in-layer final shielded
   transfers** (Scenario A ruling, part 1), not directly "which holder
   exits". It is relevant because it forces vault holder and note
   holder to decouple and asserts "the exit construction in §2 is
   identical under either decision"; PR #472 and the verdict pack
   confirm that is true of the mechanism but **broken as a coverage
   claim** — the beneficiary differs (`463-VERDICT-PACK.md:348-371,755-766`;
   `EXIT-AS-PROPERTY-CHALLENGE.md:61-78,285-307`). The job's DB-1 is
   the beneficiary question; this brief uses the job's definition and
   cites the PR #463 material for the decoupling/impossibility facts.
2. **"Public-signet run of 19 Dec 2026 exercised ... exit" is not
   supported by the record found.** The completed run is PR #517 on
   **custom** signet; PR #514 (default signet) and PR #486's
   public-signet leg are explicitly blocked at faucet funding, with no
   signet tx broadcast (§3.2). If the job meant PR #517, the holder
   outcome is B; the "public" label is inaccurate per PR #517's own
   header and G7.
3. **"In-layer transfer re-binds the exit to the current holder" has no
   built mechanism.** PR #514 G5 and PR #530 gap 1 say the transfer path
   never touches the registry/exit; PR #494's `rotate` is a rotation
   half only (`plan_note_rotation` takes a rotated vault; no in-layer
   transfer caller). The record's only stock-Script mechanism that makes
   the current holder the vault holder is rotation-on-transfer
   (Route A); the literal pure-in-layer re-bind is explicitly not
   available without an inactive covenant (`EXIT-AS-PROPERTY.md:237-254,493-501`).
4. **Note identity across an in-layer transfer is not reconciled with
   PR #494.** PR #494 moves the same note commitment to a new vault
   (`rotation_binding.rs:62-145`); PR #530 says an in-pool transfer
   mints a new note for the recipient (`force_exit_daemon_e2e.rs:545-567`,
   PR #530 gap 1). A Route A Option 2 must say whether the note
   commitment is preserved or a lineage/re-bind mapping is added; the
   record does not decide it.
5. **PR #494 is not merged.** On `main` the registry is append-only and
   `plan_rotation` does not move bindings or mint a new package
   (`force_exit.rs:763-771,958-985`; PR #494 body; challenge
   `ADVERSARIAL-CHALLENGE-PR494-PR495.md:87-89`). The "re-bindable on
   vault rotation (PR #494)" part of Option 1 is therefore draft-branch
   behavior; PR #517/#514/#530 stack that commit. PR #494's own
   evidence pack also records D3 (L1 old-vault refusal depends on the
   rotation spend being confirmed), D4 (spent-note check depends on the
   caller-supplied ledger), and not-covered items (live L1 and
   cryptographic signature identity) (`306-ROTATION-BINDING-EVIDENCE.md:411-518`).
6. **No production caller / wallet surface for either option's happy
   path yet.** PR #517 G1–G5, PR #514 G1–G5, PR #530 gaps 1–7: no
   production deposit creates force-exit vaults, `plan_direct_pegin`
   binds synthetic outpoints (re-minted in tests), no cooperative
   serializer, no exit-wallet binary, no transfer→rebind link; PR #530
   slice 1 wires deposit/finalize/exit behind a parked config gate but
   its own test asserts the transfer gap. This limits what any run can
   prove about either option.
7. **Not every claim about "every note" is scoped in older records.**
   HOLDER-HARM row 2 (`origin/muse/20261219-0340-holder-harm-inventory:doc/mastercoin/design/HOLDER-HARM.md:44-84`)
   states "each note carries a pre-positioned exit", while
   SCENARIO-A-DRAWBACKS §2.2 point 3 and PR #472 scope the untouched
   exit to the vault-named holder and call the recipient ROTATION-PENDING;
   the verdict pack confirms the gap. This brief follows the scoped
   statements and the code.

---

## 6. Evidence index

### 6.1 Code and design on `main` (commit `53b1130583`)

| Evidence | Location | What it establishes |
|---|---|---|
| Vault script paths, holder key binding, rebind, rotation validation | `rust/crates/mastercoin-shielded/src/force_exit.rs:253-267,313-421,479-507,763-834` | Exit authority is the vault's `holder_pubkey`; unilateral path is holder+preimage after CLTV; no operator-only path; rotation changes holder only by new vault script. |
| Exit package, nullifier, exit tx, CPFP | `force_exit.rs:512-555,558-640` | Pair-derived nullifier; `MCEX` marker; holder-authored exit; payout/fee/anchor. |
| Peg-in mints exit package alongside vault | `force_exit.rs:672-730` | Deposit-time exit positioning. |
| Binding registry (main: append-only `bind`) | `force_exit.rs:844-985` | One note ↔ one vault; no `rotate` on main. |
| Acceptance proofs / checkpoint | `force_exit.rs:1071-1176` | Binding used for acceptance; exit path itself data-light. |
| Global ExitLedger / per-note double-claim | `force_exit.rs:1178-1365` | `spent_notes` + `spent_nullifiers`; registry-sourced import; bare nullifier ignored; `DoubleClaim`. |
| Serializer holder-key gate / evidence scan/import | `rust/crates/mastercoin-shielded/src/exit_l1.rs:317-403,903-961` | `BadHolderKey` on wrong holder; only current vault key signs; block/evidence import. |
| Module status/hardening, consensus surface none, activation parked | `force_exit.rs:1-81,89-91,1511-1747` | No consensus surface; no operator-only; stale exit refused; double-claim / ladder exhaustion tests. |
| Design: force-exit construction, rotation, R-A3, claim boundary | `doc/mastercoin/design/FORCE-EXIT.md:163-267,307-369,396-413,462-470,489-614,652-737,1159-1216` | Rotation = revocation on stock Script; previous-holder exposure; Candidate 2 failures; claim boundary. |
| Supersession drill script (rotation → B exit) and report status | `test/functional/omni_forceexit_drill.py:499-659`; `doc/mastercoin/evidence/306-SUPERSESSION-DRILL.md:1-22,71-120` | Script asserts rotation to B / stale A refused / current B pays; report says NOT RUN LIVE in authoring session (offline parity only). |

### 6.2 Draft branches and reports (not on `main` at the base commit)

| Evidence | Branch / path | What it establishes |
|---|---|---|
| PR #494 rotation binding | `origin/muse/20261219-0520-306-rotation-binding` (`8d87f3f1fb`): `rust/.../force_exit.rs:82-118,850-860,1162-1248` (`rotate`, `plan_note_rotation`; spent check `:1177`; old-holder check `:1203`); `tests/rotation_binding.rs:62-440`; `doc/mastercoin/design/FORCE-EXIT.md:258-268` | Moves same note's live binding in place on a rotated vault; old holder authority; old pair audit-only; old-vault exit refused after rotation spend; per-note uniqueness across rotation. Open draft, not merged. |
| PR #494 evidence pack | `origin/muse/20261219-1136-rotation-evidence:doc/mastercoin/evidence/306-ROTATION-BINDING-EVIDENCE.md:100-125,411-518` | Independent re-run: cases 1–5 PASS; D1–D5 qualifications incl. caller-ledger D4 and L1 precondition D3; no live L1 run. |
| PR #526 challenge of #494/#495 | `origin/deepseek/20261219-1206-494-495-challenge:doc/mastercoin/ADVERSARIAL-CHALLENGE-PR494-PR495.md:50-83,87-124` | #495 residuals (fee 180 vs ~243 vB, evidence import); #494 attack surfaces incl. holder auth and old-binding removal. |
| PR #517 signet e2e (custom signet PASS) | `origin/muse/20261219-306-signet-e2e`: test `rust/.../tests/exit_l1_signet_e2e.rs:15-40,523-541,549-629,630-697,700-740`; driver `test/functional/omni_forceexit_signet.py:5-33`; PR body | Completed run: 23 rotations A↔B + #494 rebind; final holder **B** exits; B without rotation refused `BadHolderKey`; custom signet, not public; G1–G8 gaps incl. G4 no coop serializer, G5 no transfer→rebind. |
| PR #514 default-signet live test (blocked) | `origin/muse/20261219-1140-306-signet-live-test:doc/mastercoin/design/306-SIGNET-LIVE-TEST.md:1-32,133-140,212-245`; PR #514 body | Default-signet run BLOCKED at faucet funding; no signet txids; G5 no transfer→rebind link. |
| PR #530 production wiring slice 1 | `origin/muse/20261219-1405-306-production-wiring`: `tests/force_exit_daemon_e2e.rs:545-567,963-1060`; PR body | Stacked on #494; regtest e2e: after in-layer transfer Bob has empty packages/no binding; Alice exits her remaining vault; gap 1 transfers don't move bindings; no consensus surface. |
| PR #463 exit-as-property design | `origin/muse/20261218-1841-exit-as-property:doc/mastercoin/design/EXIT-AS-PROPERTY.md:237-254,461-501,563-573,646-707,760-774` | E8 rotation load-bearing; vault cannot follow off-chain handover; DB-1 Scenario A ruling and cost; no third option without covenant; registry-free exit scoped to vault-named holder. |
| PR #472 adversarial challenge | `origin/deepseek/463-exit-challenge-20261219:doc/mastercoin/rereview/EXIT-AS-PROPERTY-CHALLENGE.md:55-78,285-307,377-390,450-486` | "Exit is a standing property of every note" BROKEN for transferred notes under standing ruling; DB-1 exit-identical is mechanism-true / coverage-false; beneficiary is vault-named previous holder. |
| PR #497 verdict pack on #463 vs #472 | `origin/muse/20261219-0756-463-verdict-pack:doc/mastercoin/rereview/463-VERDICT-PACK.md:340-371,567-580,755-766` | Confirms C9–C11/C20: transferred holder has no exit; 14→4 count/DB-1 depends on ruling reversal; same mechanism, different beneficiary. |
| SCENARIO-A-DRAWBACKS (PR #438) | `origin/muse/20261218-0040-306-scenario-a-drawbacks:doc/mastercoin/design/SCENARIO-A-DRAWBACKS.md:88,143-155,280-330` | D2 holder-only exit registry-free but scoped to vault-named holder; recipient ROTATION-PENDING needs operators/sender; predecessor exit after anchor = intra-epoch R-A3. |
| HOLDER-HARM inventory (PR #480) | `origin/muse/20261219-0340-holder-harm-inventory:doc/mastercoin/design/HOLDER-HARM.md:22-84,126-161` | Theft/trapping/sweeping claims are scoped in places to vault-named holder; useful context, not a source of exit-beneficiary rule. |

### 6.3 GitHub PR / issue record (public HTTPS; no `gh` used)

| PR / issue | Status read 19 Dec 2026 | Relevant content |
|---|---|---|
| PR #416 `feat(shielded): implement shielded BTC pool force-exit` | closed/merged 2026-12-19T10:27:46Z, merge `2a709dd0b9` | Force-exit module + FORCE-EXIT.md; merged on `main`. |
| PR #495 `feat(shielded): L1 exit serializer + confirmed-exit evidence producer` | closed/merged 2026-12-19T16:54:34Z, merge `13030b9106` | `exit_l1.rs` serializer/evidence; QA verdict of record PASS (comment) with residuals named. |
| PR #494 `feat(shielded): rotation binding ...` | open draft, head `8d87f3f1fb`, base `main` | `rotate`/`plan_note_rotation`; 6 tests; not merged. |
| PR #463 `docs(306): exit as a property ...` | open draft, head `muse/20261218-1841-exit-as-property` | Decision Box DB-1; E1–E14 census; rotation load-bearing; DB-1 "exit identical" claim. |
| PR #472 `deepseek: adversarial challenge of ... PR #463` | open draft, head `deepseek/463-exit-challenge-20261219` | Broken guarantee for transferred notes; coverage vs mechanism; DB-1 misrouting. |
| PR #497 `Verdict pack: PR #463 ... vs #472` | open draft | C9–C11/C20 confirmed; beneficiary distinction. |
| PR #438 `Scenario A drawback-resolution pass` | open draft | D2/§2.2 holder-only exit scoped to vault-named holder; recipient rotation-pending; R-A3. |
| PR #509 `test(shielded): live supersession drill evidence` | closed/merged 2026-12-19T17:21:26Z, merge `ae319445f6` | Drill script; report says NOT RUN LIVE in authoring session (offline parity). |
| PR #517 `test(shielded): signet end-to-end ...` | open draft, head `c90c10837f` | Custom-signet PASS; 23 rotations; B exits; B unrotated refused; G1–G8; DB-1 evidence. |
| PR #514 `test(shielded): signet live test ...` | open draft, head `fd493256db` | Default-signet run BLOCKED at faucet funding; no signet tx. |
| PR #530 `feat(shielded): #306 production wiring slice 1` | open draft, head `5fd27f9ef6` | Stacked on #494; regtest daemon e2e; transfer gap 1; no consensus surface. |
| PR #486 `docs: covenant-variant prototypes ...` | open draft | Public-signet leg blocked (faucet/sync); no signet tx broadcast. |
| PR #480 `docs: holder-harm inventory` | open draft | HOLDER-HARM.md. |
| PR #526 `DeepSeek adversarial challenge: PR #494 rotation binding (+ #495 retro-check)` | open draft, head `11a735c711` | #494/#495 challenge report; residuals listed. |
| Issue #306 `design: shielded pool quorum-death exit` | open; 11 comments | Maintainer direction, force-exit requirement, candidate family, BitVM exclusion/correction; no DB-1 beneficiary ruling text found in issue comments (DB-1 material is in PR #463/#472/verdict docs). |

### 6.4 Commands run and output summaries

Run in the checkout on 19 Dec 2026 (PowerShell; `cargo` unavailable):

| Command | Output summary |
|---|---|
| `git rev-parse HEAD` | `53b113058359c8475429d6c1fd13649643166210` (base). |
| `git merge-base --is-ancestor 2a709dd0b9 HEAD` | exit 0 — PR #416 merge is on the base. |
| `git merge-base --is-ancestor 13030b9106 HEAD` | exit 0 — PR #495 merge is on the base. |
| `git merge-base --is-ancestor origin/muse/20261219-0520-306-rotation-binding HEAD` | exit 1 — PR #494 is not on the base. |
| `git grep -n -E "force_exit\|ForceExit\|VaultDescriptor\|MCEX" -- src/` | no matches (exit 1) — no force-exit code under `src/`. |
| `git grep -n -E "pub fn rotate\|plan_note_rotation" -- rust/crates/mastercoin-shielded/src/force_exit.rs` | no matches (exit 1) on `main`; present on PR #494 branch (`:1162`, `:860`). |
| `git grep -n -E "BadHolderKey\|pub fn serialize_exit_tx" -- rust/crates/mastercoin-shielded/src/exit_l1.rs` | matches at `:94`, `:317`, `:335-337` (holder-key check). |
| `git diff --check` | exit 0 (no whitespace errors on tracked diff at check time). |
| `cargo --version` | not recognized — no Rust toolchain in this environment; crate tests were not executed by this job. Evidence is from source inspection, git/PR records, and the cited run reports. |
| Public GitHub HTTPS reads (`api.github.com/repos/mastercoin-MSC/mastercoin-core/pulls/{416,463,472,486,494,495,514,517,530}`, comments on #495/#517/#514/#463/#494, issue #306 and its comments) | PR states/titles/bodies/comments as recorded in §6.3; no `gh`, no credentials, no writes. |

*End of brief.*
