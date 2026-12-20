# Public Supply Check — the strongest third-party-verifiable supply invariant

**Status:** implemented (read-only tool + scenario harness), not activated
on any live pool, not audited. Companions: [#306 force-exit design](FORCE-EXIT.md)
(§9.3 vault construction, §9.6 anchored binding proofs, §11 residue), the
shielded pool on `main` (`SHIELDED-CONSENSUS-POOL.md` §1). Job
20261218-1811 (holder-harm inventory row 3, dilution), on top of draft
PR #416 head `4343802092614c004660b7e976588de3763499e7`.

The question: what evidence, computable by anyone from public data
alone, shows that shielded BTC notes cannot exist beyond backing?

## 1. Computability, honestly (the headline table)

"Public data alone" means the Bitcoin chain plus published epoch anchors
(the 48-byte `MSC1` OP_RETURN payloads: `pool_tag(8) || epoch_u32_be ||
state_root(32)`, `wal.rs`). The federation WAL/transcript, the note
list, and the nullifier set are operator-held state (§3 of FORCE-EXIT.md);
they are not public data and the check must not pretend otherwise.

| Quantity | Verdict | Why (data shapes, not impressions) |
|---|---|---|
| Total BTC locked in vaults | **Computable only given the anchored binding set; not enumerable from chain alone** | A vault is a P2WSH output `OP_0 <SHA256(witnessScript)>` whose value is one of `DENOMINATIONS_SATS = [10_000, 100_000, 1_000_000, 10_000_000]` (`force_exit.rs`). The witness script is hash-hidden until the vault is spent (maintainer ruling 8), so no chain scan can distinguish a live vault from any other P2WSH payment of the same value. Given the published bindings (vault outpoints committed under the anchored root, §4), each outpoint's existence and value are chain facts any node can verify, and the sum is exact. An unpublished lock only over-collateralises; it cannot dilute. |
| Total notes outstanding (or a bound) | **Not computable for the pool; computable for the anchored vaulted set** | M2 output commitments are Pedersen commitments over blinded asset tags (`C_out = v·A_out + r_v·G`, `A_out = H_asset + r_a·G`, `shielded_m2.rs`): amount *and* asset are hidden, with 64-bit Bulletproofs proving range and surjection proofs proving asset membership without revealing either. The note list and nullifier set exist only as federation state committed by one 32-byte `state_root` (SHA256 over pool id, note-tree root, and the sorted nullifier set, `pool_server.rs::state_root`). A hash root reveals neither counts nor sums, and the depth-32 binding tree is zero-hash padded (`BindingRegistry::root`), so even the anchored leaf count is hidden until the leaves are published. For the *published* binding set the obligation is exact: Σ denominations of live bindings. For anything never anchored, there is not even a public bound — see residual R1. |
| Per-note backing at exit time | **Computable, from chain alone** | A confirmed unilateral exit spends the bound vault, reveals the canonical v2 witness script and the exit preimage, and publishes `MCEX ‖ nullifier` (`build_unilateral_exit`, `EXIT_MARKER`). Anyone can check: the spent output's value equals the bound denomination; the revealed script is exactly the canonical holder-mandatory vault script (`wallet_verify_vault`); the exit locktime is at or after the script CLTV; `SHA256(preimage)` matches the script hashlock; payout + CPFP anchor + fee equals the denomination (no value leaks or is invented); the nullifier equals `derive_nullifier(note_commitment, vault_outpoint)` and appears in no other exit. Bitcoin consensus has already enforced the signatures and the timelock by confirming the transaction; the supply check adds the two things consensus cannot know — that this vault was the anchored backing for this note, and that the amounts conserve. |
| Issuance-side accounting (every live note traces to a lock) | **Not computable from chain + anchors alone; computable with binding publication, for vaulted notes only** | `BindingRegistry` state is private (`force_exit.rs`, finding F5); only its Merkle root reaches the chain via `anchor_binding_root`. Without the leaves, a third party holds a root it cannot open. When the leaves `(note_commitment, vault_outpoint, denomination)` are published per epoch (§5 format), anyone can recompute the root, verify it equals the anchored root, enforce one binding per vault and per note (`BindingRegistry::bind`, `DoubleClaim`), and verify each vault outpoint on chain at the bound denomination. Unvaulted pooled notes — `ShieldedPoolState::peg_in` takes a bare Pedersen commitment with no L1 lock reference at all — have **no** third-party issuance check, in this design or any publication format: there is nothing on chain to trace them to. That is a scope boundary, stated plainly: this check covers vaulted (force-exit) notes. |

Summary in one sentence: **the naive invariant "total notes outstanding
≤ total BTC locked" is not publicly computable for this pool, by
design** — the amounts and even the note count are exactly what the
pool hides — so §3 specifies the strongest invariant that survives
contact with the data shapes: per-epoch anchored-binding accounting
plus per-exit backing proofs.

## 2. Why no stronger check is taken (privacy constraint)

Two stronger-looking checks were rejected because they buy computability
with linkage, and the job rule is that the weaker check wins:

- *Enumerating vaults by chain scan* would require a public marker on
  vault outputs (a tag byte, a fixed address form, OP_RETURN labels).
  That makes note count, denomination histogram, and funding times
  trivially public for every observer forever, beyond even the
  segregated-vault existence cost FORCE-EXIT.md §5 already discloses.
  The binding-set publication in §5 discloses the same outpoints, but
  only for epochs the pool chooses to anchor and only to verifiers of
  that pool — no new chain-visible marker is created.
- *Publishing note values or transfer amounts* (a Zcash-style public
  turnstile over the shielded pool) would make the naive invariant
  computable and would destroy the pool's reason to exist: M2 hides
  amounts and assets with Pedersen commitments, Bulletproofs, and
  surjection proofs. Not taken.

Publishing binding leaves does link each published note commitment to
its vault outpoint. That linkage is inherent to making issuance
checkable at all (FORCE-EXIT.md §9.6 already requires the holder's
wallet to verify exactly this binding against the anchored root); the
commitment itself remains value- and owner-hiding, the vault script
remains hash-hidden while unspent, and no holder key, amount beyond the
already-public denomination, or transfer graph edge is disclosed.

## 3. The invariant

Definitions. A **binding** is `(note_commitment, vault_outpoint,
denomination)` committed as `binding_leaf = SHA256(0x02 ‖ note ‖ tx_hash
‖ vout_be ‖ denomination_be ‖ network_tag)` in the epoch's
`BindingRegistry`. The registry is append-only across epochs: rotated
and exited vaults keep their leaves; *liveness* is a chain question
(vault unspent and not exited), never a tree question. An **exit** is a
confirmed L1 transaction spending a bound vault and publishing its
`MCEX` nullifier. The public view is evaluated against the final chain
state supplied with it; per-epoch liveness figures use that same final
UTXO set (epoch-time UTXO snapshots are a deployment refinement, not
needed for soundness of the totals).

### 3.1 Per-epoch checks (all must hold)

- **E1 Anchor authenticity.** The checkpoint payload decodes as a
  48-byte pool-bound `MSC1` record, its pool tag equals
  `checkpoint_pool_tag(pool_id)`, its epoch matches, and at least 2
  distinct expected-operator pubkeys attest to it. An anchor without a
  quorum-signed checkpoint is never evidence (FORCE-EXIT.md §9.6/A7).
  The tool models attestation as the published signer set, as
  `force_exit::QuorumCheckpoint` does; production verification of the
  Schnorr attestations themselves is `operator.rs::verify_quorum`'s
  job and happens before publication.
- **E2 Root agreement.** Recomputing the cumulative binding root from
  the published leaves (in publication order, the registry's own
  `bind`/`root`) equals the anchored `state_root`. The published set
  therefore *is* the anchored set: leaves cannot be hidden or swapped
  without breaking the root, short of a SHA256 collision. Any two
  published checkpoints for one (pool, epoch) with different roots are
  reported as equivocation (`detect_equivocation`) — detection by
  anyone, publishable as evidence.
- **E3 One note, one vault.** Rebuilding the registry refuses any
  second binding of a vault and any second binding of a note
  (`ForceExitError::DoubleClaim`, findings F1/F2). Both directions are
  checked on the published set itself, not trusted from the operators.
- **E4 Every binding is locked.** Each binding's denomination is a
  member of `DENOMINATIONS_SATS` and its vault outpoint exists in the
  chain UTXO view with value exactly equal to the denomination. A note
  bound above its lock — the dilution case — fails here by name
  ("under-backed binding").
- **E5 Locked equals bound.** Σ denominations of live bindings (vault
  unspent, not exited) equals Σ values of their vault UTXOs. Given E4
  this is equality per vault; the totals are printed per epoch so a
  failure is visible in sats, not just in kind.
- **E6 No vanished backing.** Every spent bound vault is explained by
  a confirmed exit (§3.2) or paired with a distinct successor binding
  of equal denomination, anchored in a strictly later epoch, whose
  vault exists on chain and is itself live or exited (rotation cover,
  §9.4). A spent vault never covers itself, and each successor covers
  at most one spent vault. A lock that disappears with neither is a
  global failure.

### 3.2 Per-exit checks (all must hold, per confirmed exit)

- **X1 Bound and paired.** The spent outpoint has an anchored binding;
  the exit's note equals the bound note; the published nullifier equals
  `derive_nullifier(note_commitment, vault_outpoint)` — the
  (vault, nullifier) pair verified as a pair (FORCE-EXIT.md §5 item 3).
- **X2 Canonical script.** The revealed witness script parses as
  exactly the v2 vault script (holder-mandatory cooperative branch,
  holder-only CLTV + preimage-hashlock exit branch, no other paths —
  hence no operator-only path) and passes `wallet_verify_vault`
  against the revealed scriptPubKey; its operator keys are the pool's.
- **X3 Exit path matured and opened.** Exit `locktime` ≥ script CLTV,
  and `SHA256(preimage)` equals the script hashlock. (Signature
  validity is consensus-enforced; the check re-verifies the parts
  consensus cannot see.)
- **X4 Value conservation.** payout + anchor + fee = denomination,
  payout > 0, and the chain view marks the vault spent with value
  equal to the denomination. No exit can pay out more than its lock.
- **X5 Single claim.** No two exits share a nullifier; no vault is
  exited twice; the UTXO model itself makes a second spend of the
  vault impossible, and bare nullifier publications (no vault spend)
  never count as exits.

### 3.3 What PASS means

Every anchored live note is backed one-for-one by a distinct, unspent,
correctly-denominated vault on chain, and every exit that has settled
was paid exactly out of its own note's lock. Notes cannot be *shown*
to exist beyond backing within the anchored set: an unbacked or
over-denominated binding fails E4/E5, a double-bound vault fails E3,
a forged or hidden leaf set fails E2, and an exit beyond its lock
fails X4.

## 4. Residual trust — named, not hidden

- **R1 Completeness of the anchored set (the real residual).** E2
  proves the published set equals the anchored set; it cannot prove
  the anchored set equals the set of notes operators have *served*. A
  colluding 2-of-3 could anchor an honest-looking registry while
  handing an unbacked note to a wallet that skips verification. The
  mitigations are the ones FORCE-EXIT.md §9.6 already mandates:
  quorum-signed checkpoints (E1), and wallet-side T4 conformance —
  `accept_note` refuses any note without a verified vault, an anchored
  binding proof, and an unspent backing, so a verifying holder cannot
  be given the unbacked note without detecting it. What remains is
  trust that the quorum checkpoint attests to the registry the
  operators actually run, plus wallet conformance. A third party
  cannot remove this; this spec does not claim otherwise.
- **R2 Unspent vault scripts are holder-verified, not public.** While
  a vault is unspent its script is hash-hidden (ruling 8), so E4
  verifies the lock's existence and value, not its script. A binding
  could point at a same-value non-vault P2WSH output; the fraud is
  caught by the holder's wallet at acceptance (`wallet_verify_vault`)
  and by everyone at exit (X2), but not by the epoch check alone.
  Removing this means publishing witness scripts for live vaults —
  rejected in §2.
- **R3 The shielded interior is not summed.** Transfers inside the
  pool conserve value under Triptych/Bulletproof/surjection proofs
  verified by the federation (`verify_transfer_m2`); no public
  recomputation of the note tree or nullifier set is possible from
  the 32-byte root. The supply guarantee therefore attaches at the
  vault boundary (issuance into bindings, exit out of vaults), which
  is where BTC enters and leaves. A soundness break in the interior
  proof systems could create unbacked *in-pool* claims, but any claim
  that reaches L1 must still pass §3.2 against a real vault — it
  cannot mint BTC at exit. Holders of purely in-pool balances carry
  the interior-proof assumption, as they do today.
- **R4 Off-anchor epochs.** An epoch with no published checkpoint
  fails closed in the tool (E1), but the chain cannot force operators
  to anchor. Missing anchors are visible as gaps; liveness of
  anchoring is an operational/monitoring property, not a proof.

## 5. The tool

`mastercoin-supply-check` (library: `supply_check.rs`; bin:
`src/bin/mastercoin-supply-check.rs`) in the `mastercoin-shielded`
crate. Zero new dependencies, read-only, holds no keys, contacts no
operator. Exit codes: 0 PASS, 1 FAIL, 2 unparsable view.

Input is the **public view v1** text format — public data only, one
record per line (`#` comments):

```
pool <64hex pool_id>
operators <66hex> <66hex> <66hex>
checkpoint <epoch> <96hex MSC1 payload> <66hex signer>...
binding <epoch> <66hex note_commitment> <64hex vault_tx> <vout> <denomination_sats>
utxo <64hex tx> <vout> <value_sats> <unspent|spent>
exit <64hex vault_tx> <vout> <64hex nullifier> <66hex note> <payout> <anchor> <fee> <locktime> <64hex preimage> <witness_script_hex> <script_pubkey_hex>
```

Every field is something a third party can obtain without any
privilege: `utxo`/`exit` records are extracts of confirmed chain
transactions (an exit's witness script and preimage become public when
the exit confirms); `checkpoint` payloads are the on-chain `MSC1`
records plus their published quorum signer sets; `binding` records
are the epoch publication defined in §1. Producing the view from a
node is the caller's job; the tool verifies the view's internal and
cross-consistency exactly as specified in §3 and prints per-epoch and
per-exit PASS/FAIL with quantities in sats.

```
mastercoin-supply-check <public-view-file> [--network-tag <u8>]
mastercoin-supply-check -                      # read the view from stdin
```

## 6. Proof (regtest-style scenario, synthetic keys only)

Scenario (`supply_check::harness`, generator:
`cargo run --example supply_scenario -- positive|negative`): peg in
210,000 sats direct-to-vault (100k + 100k + 10k vaults, epoch 1
anchored), transfer by rotating the first 100k vault from holder A to
holder B (epoch 2 anchored), kill all operators, then holder B exits
the rotated vault unilaterally after its CLTV via
`force_exit::L1Harness` — the in-crate regtest-style UTXO harness. The
bitcoind functional harness of PR #439 (`omni_forceexit_drill.py`) is
not on this base (divergent branch, needs a built `omnicored`), so the
scenario runs on `L1Harness`, as the force-exit unit tests already do;
porting the same public-view emission to the #439 drill is follow-up,
not a blocker for the invariant.

Positive run (`SUPPLY CHECK: PASS`, exit 0):

```
epoch 1: bindings=3 live=2 bound_live=110000 locked_live=110000 PASS
epoch 2: bindings=4 live=2 bound_live=110000 locked_live=110000 PASS
exit a93b4d2960fb699a5757d3fe6a4c9c9e95ee53d6b621afb8f89c81daa7915ab4:0 denomination=100000 payout=98640 PASS
summary: locked_live=110000 bound_live=110000 exited_backed=100000
SUPPLY CHECK: PASS
```

(Epoch live counts use the final chain view: of the three peg-in
vaults one was rotated and then exited, leaving the 100k + 10k vaults
live; the exited 100k is accounted under `exited_backed`. The exit
payout is 100,000 − 360 fee at 2 sat/vB − 1,000 CPFP anchor.)

Negative run — the epoch-2 anchored set additionally binds a
1,000,000-sat note to a real on-chain output holding only 10,000 sats
(a colluding quorum anchors an under-backed note; the root still
verifies, so only the chain-value checks can catch it). The tool must
and does FAIL (exit 1):

```
epoch 1: bindings=3 live=2 bound_live=110000 locked_live=110000 PASS
epoch 2: bindings=5 live=3 bound_live=1110000 locked_live=120000 FAIL
  FAIL epoch 2: under-backed binding: note bound at 1000000 sats but vault eb843cbf53da8a4e68f459e6d8271c71441ca70e5625c42d7a4625d3baefb254:1 holds 10000 sats
  FAIL epoch 2: live bound 1110000 sats != live locked 120000 sats
exit a93b4d2960fb699a5757d3fe6a4c9c9e95ee53d6b621afb8f89c81daa7915ab4:0 denomination=100000 payout=98640 PASS
summary: locked_live=120000 bound_live=1110000 exited_backed=100000
SUPPLY CHECK: FAIL
```

A second negative shape is covered in tests: one vault bound to two
notes (double assignment, re-anchored) fails E3 by name. Both
scenarios, the library checks, and the real binary are exercised by
`rust/crates/mastercoin-shielded/tests/supply_check_e2e.rs`;
reproduce with:

```
cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded --test supply_check_e2e
cargo run --manifest-path rust/Cargo.toml --example supply_scenario -- positive > pass.view
cargo run --manifest-path rust/Cargo.toml --bin mastercoin-supply-check -- pass.view
cargo run --manifest-path rust/Cargo.toml --example supply_scenario -- negative > fail.view
cargo run --manifest-path rust/Cargo.toml --bin mastercoin-supply-check -- fail.view   # exit 1
```

## 7. Scope statement

This check covers vaulted shielded BTC notes under the FORCE-EXIT.md
§9.3 construction as implemented on PR #416. It does not cover, and
must not be cited as covering: unvaulted federation-pool balances
(no L1 lock exists to check against), Mastercoin-native shielded
assets (the #336 consensus pool gets its guarantee from the consensus
turnstile instead, `SHIELDED-CONSENSUS-POOL.md` §3), the interior
transfer proof systems (R3), or anchoring liveness (R4). Within its
scope, the claim is exactly §3.3 plus the residuals of §4 — no
stronger wording is supported.
