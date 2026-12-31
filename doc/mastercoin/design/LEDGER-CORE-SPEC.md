# LEDGER-CORE-SPEC — frictionless transfer ledger (FROZEN, Slice A v2)

> **TL;DR — Spec at a Glance**
>
> | Field | Summary |
> |---|---|
> | **Purpose** | Freezes the minimal account-model transfer ledger contract (`ONE LedgerState`, `ONE apply_transition` boundary, atomic WAL, and pre-committed unilateral L1 force-exit) as the acceptance specification for `mastercoin-ledger-core`. |
> | **Status** | Frozen Slice A v2 spec with Slice B implemented in Rust (`mastercoin-ledger-core`, passing attack suite); not wired into the production daemon and not activated on mainnet. |
> | **Activation / Gate** | `NEVER_ACTIVATED_BLOCK` (`i32::MAX` in `mastercoin-ledger-core`; zero L1 consensus changes in Slice A/B; private batch hook reserves `FEATURE_PRIVATE_BATCH = 27`). |
> | **Wire / Surface** | `"MCL1"` network-bound signed transitions, `"MCL1STATE1"` / `"MCL1STATE2"` canonical state commitments, spec-allocated WAL tags, and hash-by-default epoch anchors. |
> | **Code Entrypoints** | [`rust/crates/mastercoin-ledger-core/src/state.rs`](../../../rust/crates/mastercoin-ledger-core/src/state.rs), [`rust/crates/mastercoin-ledger-core/src/wal.rs`](../../../rust/crates/mastercoin-ledger-core/src/wal.rs), [`rust/crates/mastercoin-ledger-core/src/commitment.rs`](../../../rust/crates/mastercoin-ledger-core/src/commitment.rs), [`rust/crates/mastercoin-ledger-core/tests/attack_suite.rs`](../../../rust/crates/mastercoin-ledger-core/tests/attack_suite.rs) |
> | **Read Next** | [LEDGER-SLICE-B-NOTES.md](LEDGER-SLICE-B-NOTES.md), [../STARK-PRIVATE-TRANSFER-SPEC.md](../STARK-PRIVATE-TRANSFER-SPEC.md) |

**Status:** Frozen spec, Slice A (20 Dec 2026, Muse dispatch; Antony ruling
22:24 ET rescoping the rebuild: a frictionless transfer ledger now, the
shielded pool deferred to a later admission gate of its own). This document
freezes the contract that the Slice A attack suite encodes and that Slice B
must implement. Any scope change after this freeze requires a spec amendment
commit stating why; silent narrowing fails the job.

**Slice A v2 amendment (same day, before any Slice B work or persisted
WAL exists):** Gemini's 22:50 audit of PR #743 (`[743-F1..F5]`) found the
v1 files uncommitted on GitHub and four contract defects in them. This
amendment fixes those defects in place and states the reasons here so the
freeze is not silently narrowed: (F3) `PegInCredited` now carries the exit
pre-commitment inline so every transition appends at most one WAL record,
and pre-commitment mismatch/conflict refusals are named; (F2) uncooperative
L1 force-exits enter through a verifier-attested `ImportL1Exit` transition
instead of a holder `"MCL1"` signature that an L1 exit never carries; (F4)
signed messages bind `LedgerNetwork` and Exit/PegOut use distinct tags;
(F5) `UnwindEpoch`, L1 deposit/exit finality, WAL decode precedence,
`TransitionReceipt.kind`, and the `NEVER_ACTIVATED_BLOCK` constant are
pinned, and the previously untested frozen error variants gain tests.

**Not built, not activated, not audited.** Nothing is wired into the daemon in
this slice, and activation is parked at `NEVER_ACTIVATED_BLOCK`.

**Lineage.** The prior pool-core spec (`POOL-CORE-SPEC.md`, Slice A of the
shielded line, untracked in this seat's 20261220-2015 work clone) does **not**
carry over. Its note/nullifier/ring machinery is out of scope here. Read as
reference only, the thinking that does carry over is: ONE transition boundary
committed atomically with its WAL, binary canonical keys everywhere, reorg
unwind by replaying the transition log rather than by permanent tombstones,
and epoch publication with hash-by-default data availability. PR #740
(self-authored pool Slice B) failed that pool contract; this slice exists so
the same failure mode — spec, code, and tests written in one pass, suite never
compiling, scope silently narrowed — cannot recur: the spec freezes first,
the attack suite is written against a typed-`NotImplemented` skeleton, and the
verbatim red list is Slice B's acceptance contract.

---

## 1. Scope — minimal, and only this

An account-model in-layer ledger on Mastercoin, in the new Rust crate
`mastercoin-ledger-core` (`std`-only, zero external dependencies):

- **Balances, not notes.** Each account is a Bitcoin key (the 1-key holder
  vault of Decision 2A / PR #463 at the boundary). No note, nullifier, or
  ring machinery exists in this line.
- A **transfer** is a signed message from the holder's key:
  `(from, to, asset, amount, account-nonce)`. Validity is signature + nonce
  is exactly next + balance arithmetic, all checked in ONE place
  (`LedgerState::apply_transition`).
- **Peg-in** credits a balance only against a verified L1 deposit (the peg
  turnstile). **Peg-out** is an exit that burns the balance and releases
  reserve.
- **Guaranteed exit:** at deposit, the holder's unilateral force-exit is
  pre-committed (the proven #416 construction). A holder can exit their full
  current balance to L1 alone, at any time, without any operator or
  counterparty. Exit is a transition in the same `apply_transition`, reading
  the same single state — there is no second registry. This is the #306
  guarantee in account form.
- **Epoch settlement:** transfers are provisional in-layer; each active epoch
  settles behind ONE L1 anchor (~170 vB class). Data availability is
  hash-by-default (R4 ruling, §8). Ordering publication is batched per epoch.
- **Privacy scope, honestly:** in-layer privacy is Bitcoin-level
  (pseudonymous; amounts visible). No shielded machinery in this line. The
  Monero swap edges carry strong privacy.

Out of scope for this line (frozen out, not deferred-by-omission): shielded
notes/nullifiers/rings, key rotation (exits are rotate-free, §6), daemon
wiring, RPCs, and any consensus change.

## 2. Non-negotiable invariants (stated as testable assertions)

Every invariant below names the attack-suite test(s) that encode it. The test
names are frozen with this spec (see `rust/crates/mastercoin-ledger-core/tests/attack_suite.rs`).

- **I1 — ONE state, ONE transition boundary.** `LedgerState::apply_transition`
  is the only mutation path. `LedgerState`'s fields are private; the crate's
  public API exposes no setter, no `DerefMut`, and no interior-mutability
  handle through which a balance, nonce, reserve, or spent-deposit entry can
  change. Encoded by `no_public_mutation_bypasses_apply_transition`.
- **I2 — Replay is impossible.** A signed transfer is valid at most once: the
  nonce must be exactly `nonce_of(from) + 1`-next (the stored expected nonce,
  §4), and a successful transition advances it. The same signed bytes
  submitted twice are refused the second time; nonce gaps are refused; nonce
  reuse across an epoch boundary is refused (nonces never reset at anchors).
  Encoded by `attack_replay_same_transfer_twice_refused`,
  `attack_nonce_gap_refused`,
  `attack_nonce_reuse_across_epochs_refused`.
- **I3 — No value from arithmetic.** Amounts are `u64` smallest units; every
  addition is checked. Zero amounts are refused; a transfer exceeding the
  sender's balance is refused; any operation whose credit side would
  overflow `u64` (balance or reserve) is refused — wrap can never mint.
  Encoded by `attack_overspend_refused`, `attack_zero_amount_refused`,
  `attack_amount_overflow_mint_refused`.
- **I4 — Conservation, always.** For every asset,
  `sum(balances) == reserve` after every transition, and a failed transition
  changes nothing (balances, nonces, reserve, deposit-spent set, and WAL-able
  committed state are byte-identical before and after). Encoded by
  `attack_conservation_random_sequences` (property test against an
  independent shadow model) and `attack_failed_transition_changes_nothing`.
- **I5 — Exit spends exactly once, against current balance.** An exit (or
  peg-out) for more than the current balance is refused; an exit after the
  balance was transferred away is refused; a second exit for balance already
  exited — by either the in-layer exit path or a racing L1 force-exit
  import (`ImportL1Exit`, §4/§6) — is refused in **both** race directions;
  an exit during a pending (unanchored) epoch settles against the current
  provisional balance and is then final in-layer. Encoded by
  `attack_exit_more_than_balance_refused`,
  `attack_exit_after_transfer_away_refused`,
  `attack_double_exit_inlayer_l1_race_refused`,
  `attack_double_exit_l1_import_first_race_refused`,
  `attack_l1_exit_import_unconfirmed_refused`,
  `attack_exit_during_pending_epoch_settles_once`,
  `attack_exit_without_precommitment_refused`,
  `attack_exit_destination_mismatch_refused`.
- **I6 — No credit without a confirmed, unspent, correctly-bound deposit.**
  Peg-in credit requires the `DepositVerifier` to attest a confirmed L1
  deposit naming exactly the credited `(account, asset, amount)` at L1
  finality (`>= MIN_L1_CONFIRMATIONS`, §3); each `DepositId` credits at
  most once for all time, atomically with any exit pre-commitment it
  carries in a single WAL record. Encoded by
  `attack_pegin_without_confirmed_deposit_refused`,
  `attack_pegin_same_deposit_twice_refused`,
  `attack_pegin_wrong_account_refused`,
  `attack_pegin_below_finality_refused`,
  `attack_pegin_precommitment_single_wal_append_atomic`,
  `attack_pegin_precommitment_mismatch_and_conflict_refused`.
- **I7 — Anchors commit only produced state.** An epoch anchor is accepted
  only if its state commitment equals the commitment of the state the
  transition log actually produced, and epochs anchor in order. Encoded by
  `attack_anchor_wrong_state_commitment_refused`.
- **I8 — Withheld payloads escalate; claims are never gated.** If an epoch's
  payloads are unavailable, the availability status reports escalation —
  but no individual balance claim, transfer, or exit is ever refused for
  that reason. Encoded by `attack_withheld_payload_escalates_exit_not_gated`.
- **I9 — Reorg unwinds exactly.** Removing the most recent anchor
  (reorg) un-closes its epoch only while no post-anchor transition has
  landed (§4); balances, nonces, and reserve stay exactly as the
  pre-anchor transition log produced them: no burn, no duplication, no
  permanent tombstone prevents further provisional activity or
  re-anchoring. Unwind never rolls back transitions. Encoded by
  `attack_reorg_unwind_restores_pre_anchor_state` (both the admissible
  half and the `UnwindPostAnchorActivity` refusal).
- **I10 — WAL tags are forever.** The single `WalRecord` enum's tags (§7) are
  allocated here and never reused; no two record kinds share a tag; no record
  ever replays as a different kind; an unknown tag on replay fails closed.
  Encoded by `attack_wal_tags_unique_never_cross_decode`.
- **I11 — Torn WAL refuses to start.** Replay of a WAL whose tail is
  truncated or whose final record fails its checksum returns a typed error
  and yields no state; partial state is never served. Encoded by
  `attack_wal_torn_tail_refuses_to_start`.
- **I12 — Signatures bind everything.** A transfer/exit signature covers the
  full canonical message (§3) including the `LedgerNetwork`, the
  transition-specific tag, asset, amount, nonce, and (for exits) the L1
  destination; any bit-flip invalidates it, a signature minted for
  another network does not replay here, and an Exit signature never
  verifies as a PegOut (distinct tags `0x02`/`0x03`). Encoded by
  `attack_bad_signature_refused` (bit-flipped signature and
  signature-transplanted-to-a-larger-amount cases),
  `attack_cross_network_signature_replay_refused`, and
  `attack_exit_signature_not_valid_for_pegout`. The remaining frozen
  refusal variants are encoded by `attack_wal_sink_failure_rolls_back_transfer`,
  `attack_zero_amount_pegin_exit_pegout_refused`, and the white-box
  `nonce_exhaustion_fails_closed` unit test in `state.rs` (exhaustion is
  unreachable through the public API in test time).

## 3. Core types and canonical encodings (frozen)

Binary canonical keys only; no string-form keys anywhere in state or WAL.

| Type | Encoding |
|---|---|
| `AccountId` | `[u8; 33]` — compressed secp256k1 public key of the holder vault |
| `AssetId` | `u32` — Omni property id |
| `Amount` | `u64` — smallest units; checked arithmetic only |
| `Nonce` | `u64` — per-account (one sequence per signer, across all assets) |
| `EpochId` | `u64` — strictly increasing, starts at 0, never resets |
| `DepositId` | `[u8; 36]` — L1 txid (32 bytes, internal byte order) ‖ vout (u32 LE) |
| `ExitId` | `[u8; 36]` — L1 exit txid ‖ vout, same encoding; deduplicates `ImportL1Exit` |
| `Signature` | `[u8; 64]` — compact signature over the canonical message |
| `L1Destination` | `[u8; 32]` — hash of the exit output script |
| `LedgerNetwork` | `u8` — `0x00` Mainnet, `0x01` Testnet, `0x02` Signet, `0x03` Regtest |

**Canonical signed messages** (domain-separated and network-bound; the
signature covers exactly these bytes; `network` is the `LedgerState`'s
`LedgerNetwork` tag byte):

- Transfer: `"MCL1" ‖ network ‖ 0x01 ‖ from(33) ‖ to(33) ‖ asset(u32 BE) ‖ amount(u64 BE) ‖ nonce(u64 BE)`.
- Exit: `"MCL1" ‖ network ‖ 0x02 ‖ from(33) ‖ asset(u32 BE) ‖ amount(u64 BE) ‖ nonce(u64 BE) ‖ l1_destination(32)`.
- PegOut: `"MCL1" ‖ network ‖ 0x03 ‖ from(33) ‖ asset(u32 BE) ‖ amount(u64 BE) ‖ nonce(u64 BE) ‖ l1_destination(32)`.

Exit and PegOut deliberately use **distinct tags** (`0x02` vs `0x03`):
neither signature verifies in the other's transition. A signature made
for a different network than the state's fails as `BadSignature` (the
state always verifies against its own network's bytes). `LedgerState::new()`
is mainnet; `LedgerState::with_network(network)` and the pure read
`network()` expose the binding. This crate defines its own
`LedgerNetwork` (zero dependencies; Signet is distinct here rather than
folded into Testnet as in `mastercoin-wire`, because folding would let
signet signatures replay on testnet).

`Transfer` = `(from, to, asset, amount, nonce)`; `SignedTransfer` =
`Transfer + Signature`. `ExitRequest` = `(from, asset, amount, nonce,
l1_destination)`; `SignedExit` = `ExitRequest + Signature` (signed with
`signing_bytes` for `Exit`, `pegout_signing_bytes` for `PegOut`).
`DepositProof` and `L1ExitProof` additionally carry `l1_height: u64` and
`l1_confirmations: u32`.

**L1 finality (frozen).** `MIN_L1_CONFIRMATIONS = 6`. A deposit or L1
exit with `l1_confirmations < MIN_L1_CONFIRMATIONS` is never admissible
(`DepositUnconfirmed` / `L1ExitUnconfirmed`), whatever the verifier
returns — the core enforces the floor itself. Credits and import burns
are final once admitted: this crate has no deposit-debit or
exit-unimport transition, and `UnwindEpoch` does not unwind them (§4).
A reorg deeper than the finality floor is therefore a halt-and-escalate
condition above this crate, not an in-layer rollback.

**Nonce discipline (frozen).** Each account stores `next_nonce`, starting at
0 for a never-seen account. A signed transfer or exit is admissible only if
`nonce == next_nonce`; on success `next_nonce` increments by exactly 1
(checked; a transfer/exit at `next_nonce == u64::MAX` fails closed with
`NonceExhausted` rather than wrapping — see §9). Anchors and unwinds
never reset a nonce; unwind changes no balance or nonce at all (I9, §4).
`ImportL1Exit` neither requires nor advances any nonce (§6).

## 4. The transition boundary (frozen operation set)

```text
LedgerState::apply_transition(
    &mut self,
    transition: &Transition,
    sig: &dyn SignatureVerifier,
    deposits: &dyn DepositVerifier,
    l1_exits: &dyn L1ExitVerifier,
    wal: &mut dyn WalSink,
) -> Result<TransitionReceipt, LedgerError>
```

Every successful transition appends **at most one** `WalRecord` to `wal`
as part of the same call, before the receipt is returned; a transition
whose WAL append fails returns `WalSinkFailed` and changes nothing —
no balance, nonce, reserve, spent-deposit, imported-exit, or
pre-commitment update survives it (I4). There is no other public
mutation path (I1).

`Transition` variants (frozen set; adding one is a spec amendment):

1. **`PegInCredit { proof: DepositProof, exit_precommitment: Option<ExitPrecommitment> }`**
   — credits `proof.amount` of `proof.asset` to `proof.account`, increases
   reserve by the same, marks `proof.deposit_id` spent-credited forever, and
   (when present) registers the holder's exit pre-commitment (§6), all in
   the single `PegInCredited` WAL record, which carries the
   pre-commitment inline (§7). Admissible only when `DepositVerifier`
   attests the deposit is confirmed on L1 at finality (§3) naming
   exactly this `(account, asset, amount)` (I6), the amount is non-zero
   and non-overflowing, and any carried pre-commitment names the same
   `(account, asset)` as the proof (`ExitPrecommitmentMismatch`) and
   does not conflict with a stored one (`ExitPrecommitmentConflict`;
   identical re-registration is idempotent and admissible).
2. **`Transfer(SignedTransfer)`** — moves `amount` from `from` to `to` for
   `asset`. Admissible only on valid signature (verified against this
   state's network bytes), exact-next nonce, non-zero amount, sufficient
   balance, and non-overflowing credit (I2, I3, I12).
3. **`Exit(SignedExit)`** — the unilateral force-exit executed in-layer:
   burns `amount` from `from`, decrements reserve, and records the L1
   release obligation to `l1_destination`. Requires a registered
   pre-commitment for `(from, asset)` (`ExitNoPrecommitment`) whose
   destination matches (`ExitDestinationMismatch`), a valid Exit-tagged
   signature, exact-next nonce, and sufficient *current* balance (I5).
4. **`PegOut(SignedExit)`** — the cooperative reserve release; identical
   balance/reserve accounting, nonce, and sufficiency checks to `Exit`,
   verified against the distinct PegOut signing bytes (§3), but it does
   not require a pre-commitment (it is the path for holders who never
   registered one), and it is recorded distinctly so the reserve-release
   path is auditable (I4, I5).
5. **`ImportL1Exit { proof: L1ExitProof }`** — burns a balance already
   released by the holder's pre-committed #416 unilateral exit observed
   on Bitcoin L1 (§6). Checks, in order: `L1ExitVerifier` attestation
   and the finality floor (`L1ExitUnconfirmed`); `exit_id` not yet
   imported (`L1ExitAlreadyImported`); a registered pre-commitment for
   `(account, asset)` (`ExitNoPrecommitment`) whose destination matches
   (`ExitDestinationMismatch`); non-zero amount (`ZeroAmount`) and
   sufficient current balance (`InsufficientBalance`).
   It requires and advances **no** holder nonce and **no** `"MCL1"`
   signature. On success it burns `amount`, decrements reserve, marks
   `exit_id` imported forever, and appends one `L1ExitImported` record.
6. **`EpochAnchor { epoch, state_commitment: [u8; 32], payload_commitment: [u8; 32], anchor_txid: [u8; 32] }`**
   — settles the current epoch behind its L1 anchor (§8). Admissible only if
   `epoch == current_epoch` and `state_commitment` equals the commitment of
   the current produced state (I7). On success the epoch is closed and
   `current_epoch` advances by 1; balances and nonces are unchanged.
7. **`UnwindEpoch { epoch }`** — the reorg counterpart of (6): the anchor
   for `epoch` was removed by an L1 reorg. Frozen semantics (I9):
   admissible only if `epoch` is the most recently anchored epoch (else
   `UnwindUnknownEpoch`) **and** no balance-moving transition
   (PegInCredit/Transfer/Exit/PegOut/ImportL1Exit) has landed in
   `current_epoch` since that anchor (else `UnwindPostAnchorActivity`).
   On success it removes the anchor record and sets
   `current_epoch = epoch`; balances, nonces, and reserve are unchanged
   (an anchor changed none of them), the epoch's transitions remain
   provisional in the reopened epoch, further provisional activity is
   admissible, and the epoch may re-anchor — possibly at a new
   commitment if further transitions landed. Unwind **never** rolls
   back transitions: exits settled in a pending epoch are final
   in-layer (I5), so a rollback variant would be able to resurrect
   exited balances. Deposit credits and L1-exit import burns are
   likewise never unwound (L1 finality, §3).

`TransitionReceipt { epoch, kind }` records the applied variant
(`TransitionKind`) and the `EpochId` it landed in. Failed transitions
return a typed `LedgerError` (§9) and change nothing.

**Read API (frozen, pure — cannot mutate):** `balance_of(account, asset) ->
u64` (0 for unseen), `nonce_of(account) -> u64`, `reserve(asset) -> u64`,
`total_balances(asset) -> u64`, `current_epoch() -> u64`,
`network() -> LedgerNetwork`, `deposit_already_credited(deposit_id) -> bool`,
`l1_exit_already_imported(exit_id) -> bool`,
`exit_precommitment(account, asset) -> Option<&ExitPrecommitment>`,
`state_commitment() -> Result<[u8; 32], LedgerError>`,
`payload_status(epoch, oracle: &dyn PayloadAvailability) -> PayloadStatus`,
the constructors `LedgerState::new()` (mainnet) /
`LedgerState::with_network(network)`, and the replay pair
`LedgerState::replay(wal_bytes)` (mainnet) /
`LedgerState::replay_for_network(wal_bytes, network)`.

The state commitment is a collision-resistant hash (instantiation chosen by
Slice B from the workspace's existing `std`-only hash code) over the
canonical serialization of `(network, epoch, sorted (account, asset, balance,
next_nonce) entries, reserve per asset, spent-deposit set root,
imported-L1-exit set root, exit-precommitment set root)`. Its exact
byte layout is frozen by Slice B's first implementation commit and pinned by
test vectors there; this spec freezes *what it must bind*, and I7 freezes the
behaviour: an anchor naming any other value is refused.

## 5. Verifier traits (frozen)

External evidence enters only through traits, so the core stays `std`-only
and testable with deterministic fakes:

- `SignatureVerifier::verify(&self, account: &AccountId, message: &[u8], signature: &Signature) -> bool`
- `DepositVerifier::verify_deposit(&self, proof: &DepositProof) -> Result<(), LedgerError>`
  — `Ok` only for a confirmed L1 deposit binding exactly
  `(deposit_id, account, asset, amount)` at the claimed height. The core
  separately enforces the `MIN_L1_CONFIRMATIONS` floor (§3).
- `L1ExitVerifier::verify_l1_exit(&self, proof: &L1ExitProof) -> Result<(), LedgerError>`
  — `Ok` only for a confirmed L1 force-exit binding exactly
  `(exit_id, account, asset, amount, l1_destination)`. This is the sole
  evidence path for `ImportL1Exit`; the L1 transaction carries a Bitcoin
  witness signature, never an in-layer `"MCL1"` one.
- `PayloadAvailability::payload_available(&self, epoch: EpochId, payload_commitment: &[u8; 32]) -> bool`
- `WalSink::append(&mut self, record: &WalRecord) -> Result<(), LedgerError>`

## 6. Exit pre-commitment (frozen format)

At peg-in, the holder may (and wallets must, by policy outside this crate)
register an `ExitPrecommitment`:

```text
ExitPrecommitment {
    account: AccountId,
    asset: AssetId,
    l1_destination: L1Destination,
    exit_template_hash: [u8; 32],  // hash of the pre-committed #416 unilateral-exit template
}
```

The pre-commitment is stored in the single `LedgerState` — there is no second
registry. Registration happens only inside `PegInCredit`, persisted in
that transition's single `PegInCredited` WAL record (§7), and only when
it names the deposit's own `(account, asset)`
(`ExitPrecommitmentMismatch`). An `Exit` or `ImportL1Exit` transition is
admissible only against a stored pre-commitment for `(account, asset)`
with a matching `l1_destination`. Exits are **rotate-free**: this line
has no key-rotation operation, and a pre-commitment never changes once
registered — re-registration for the same `(account, asset)` with a
different `l1_destination` or `exit_template_hash` is refused with
`ExitPrecommitmentConflict`, while byte-identical re-registration is
idempotent and admissible.

The pre-committed L1 template lets the holder force the release on L1 alone
even if no in-layer party cooperates. Such an L1 force-exit carries a
Bitcoin BIP-143/BIP-341 witness signature, **not** an in-layer `"MCL1"`
signature at any nonce, so no watcher could ever submit it as
`Exit(SignedExit)`. It is therefore imported through the distinct,
verifier-attested `ImportL1Exit { proof: L1ExitProof }` transition
(§4 variant 5): any watcher who observes the final L1 exit can burn the
in-layer balance against the same single state, without the holder's
cooperation and without consuming the holder's nonce. Whichever path
lands first burns the balance exactly once (I5): an import that arrives
after the balance was already transferred or exited is refused with
`InsufficientBalance` and does **not** mark the `exit_id` imported —
callers must treat that refusal as a halt-and-escalate condition,
because L1 has already paid out against value the in-layer state no
longer holds. A second import of an already-imported `exit_id` is
refused with `L1ExitAlreadyImported` (checked before sufficiency, so a
duplicate is reported as a duplicate even after its burn).

## 7. WAL (frozen record set and tags)

One `WalRecord` enum, and every `apply_transition` appends **at most
one** record: there is no multi-record transition, so a failed append
can never persist half a transition (the v1 split of `PegInCredit`
across `0x01` + a separate pre-commitment record is abolished; the
pre-commitment rides inside `0x01`). Framing per record:
`length(u32 BE, covering tag+payload) ‖ tag(u8) ‖ payload ‖ checksum(u32 BE, FNV-1a-32 over tag+payload)`.
The payload's first byte repeats the tag as a domain byte, so the
payload-identical `ExitApplied`/`PegOutApplied` records never
cross-decode under a re-tagged header. Tags are allocated here and
**never reused**; `0x00` is reserved-invalid; unknown tags fail replay
closed (I10). A truncated tail or a final-record checksum mismatch
fails replay with no state served (I11).

**Frozen decode precedence:** (1) framing — too few bytes for the
header, the stated length, or the checksum is `WalTruncated`; (2) tag
allocation — a tag outside the emitted set below (including `0x00` and
the reserved `0x07`) is `WalUnknownTag(tag)`, checked **before** the
checksum, so an unknown tag is reported as such even though mutating
the tag also stales the checksum; (3) checksum — mismatch is
`WalChecksumMismatch` (this is where a record re-tagged to another
*allocated* tag without recomputing the checksum fails); (4) payload
domain byte and exact payload length for the tag — mismatch fails
closed (`WalChecksumMismatch` / `WalTruncated`). The FNV-1a checksum
detects corruption; it is **not** authentication, and an attacker who
can rewrite the whole WAL file and recompute checksums is outside this
crate's threat model (the WAL lives in trusted local storage; epoch
anchors are the cross-check against rewritten history).

| Tag | Record | Payload binds |
|---|---|---|
| `0x01` | `PegInCredited` | deposit_id, account, asset, amount, `exit_precommitment` (flag + body when present) |
| `0x02` | `TransferApplied` | from, to, asset, amount, nonce |
| `0x03` | `ExitApplied` | from, asset, amount, nonce, l1_destination |
| `0x04` | `PegOutApplied` | from, asset, amount, nonce, l1_destination |
| `0x05` | `EpochAnchored` | epoch, state_commitment, payload_commitment, anchor_txid |
| `0x06` | `EpochUnwound` | epoch |
| `0x07` | *(reserved, never emitted, never reused — the v1 standalone pre-commitment record superseded by `0x01` inline before any WAL was persisted; replay reports `WalUnknownTag(0x07)`)* | — |
| `0x08` | `L1ExitImported` | exit_id, account, asset, amount, l1_destination, l1_height |

> **Compatibility note — #872 pre-deployment reset.** PR #872
> redefined the `PrivateUnshieldSettled` WAL record (tag `0x0a`, which
> now carries the 64-byte nullifier pair), extended the WOTS pin
> snapshot with a 32-byte checksum trailer (`mastercoin-wire`), and
> bound the tree height into `HashMerkle` leaf-key derivation, so
> roots derived from an existing seed change. State written before
> #872 is refused on restore. This is an accepted pre-deployment reset
> with no migration: discard and regenerate any test state or pinned
> roots from before #872. After deployment, persisted-format changes
> need a new tag or version.

## 8. Epoch anchor and data availability (R4, hash-by-default)

Each active epoch settles behind ONE L1 anchor committing
`(epoch, state_commitment, payload_commitment)`. **Slice C pinning
(29 Dec 2026; size amended 30 Dec 2026 per red-team B-5): the
carrier measures in the pinned set {195, 196} vB (196 = pinned
maximum), merged-root form — no floating size outside the pair,
which is exactly the 70–72-byte DER witness variance.** The
OP_RETURN payload is fixed-width `"MCLA" || epoch(u64 BE) ||
merged_root(32)` (44 bytes) with `merged_root = SHA256("MCLA" ||
state_commitment || payload_commitment)`; the carrier template
is 1× P2WPKH input + OP_RETURN + P2WPKH change + a funded
P2WPKH CPFP output (330 sats; a zero-value BIP-433 P2A output is
dust-rejected on the Core 24.1 daemon)
(`mastercoin_ledger_core::daemon::{anchor_carrier_vbytes,
ANCHOR_CARRIER_PINNED_VBYTES, ANCHOR_CARRIER_VBYTES_ALLOWED}`,
recomputed from BIP-141 weight arithmetic and pinned by test). The anchor commits hashes
only; the epoch's ordered transition payloads are published off-chain,
batched per epoch, under `payload_commitment`. If payloads are observed
withheld, `payload_status` reports `WithheldEscalated` — the escalation path
(operator challenge / forced publication) is an operations concern above
this crate. The guarantee frozen here is the negative one (I8): withholding
never gates an individual claim, because every holder's exit reads only the
single in-layer state and their own pre-commitment, never the epoch payload.

## 9. Error taxonomy (frozen)

`LedgerError` variants; tests assert exact variants, so renaming or merging
one is a spec amendment:

`NotImplemented` (skeleton only — must not survive Slice B),
`BadSignature`, `NonceReplay { expected, got }`, `NonceGap { expected, got }`,
`NonceExhausted`, `ZeroAmount`, `InsufficientBalance`, `AmountOverflow`,
`DepositUnconfirmed`, `DepositAlreadyCredited`, `DepositAccountMismatch`,
`ExitNoPrecommitment`, `ExitDestinationMismatch`,
`ExitPrecommitmentMismatch`, `ExitPrecommitmentConflict`,
`L1ExitUnconfirmed`, `L1ExitAlreadyImported`, `AnchorStateMismatch`,
`AnchorEpochOutOfOrder { expected, got }`, `UnwindUnknownEpoch`,
`UnwindPostAnchorActivity`,
`WalUnknownTag(u8)`, `WalTruncated`, `WalChecksumMismatch`,
`WalSinkFailed`, `ConservationViolated` (internal invariant trip; returning
it means the implementation is broken, and it must be unreachable in tests).
Precedence where the suite pins it: unknown WAL tag before checksum (§7);
`L1ExitAlreadyImported` before `InsufficientBalance` on duplicate imports (§6).

## 10. Activation

Inert by construction: this crate is not wired into the daemon in this
slice, and any future activation sits at `NEVER_ACTIVATED_BLOCK` until a
maintainer sets a height in a separate, explicit change. The constant
ships in code as `mastercoin_ledger_core::NEVER_ACTIVATED_BLOCK: i32 = i32::MAX`,
mirroring `mastercore::NEVER_ACTIVATED_BLOCK` in `src/omnicore/rules.h`.

**Slice C amendment (29 Dec 2026, daemon wiring; see
`LEDGER-SLICE-C-NOTES.md`):** the crate is now wired for daemon use
through `src/daemon.rs` + `mastercoin-consensus-ffi` `mcl_*` reads,
still inert on mainnet/testnet: `LedgerActivation::for_network`
returns `NEVER_ACTIVATED_BLOCK` there and height 0 on signet/regtest,
and every daemon-submitted transition passes the gate. Ledger state
derives only from *confirmed* epoch anchors; competing anchors
resolve first-valid by `(block_height, tx_index)` (FP-4), and a
pre-confirmation RBF/reorg of a carrier never touches ledger state
(a confirmed-anchor reorg pairs with the frozen `UnwindEpoch`).
Anyone-can-relay uses `SIGHASH_ALL|ANYONECANPAY` envelopes whose
holder prevout binding is authorized by a holder signature over
`"MCL1RELAY1" || signing_bytes || signature || holder_prevout ||
sighash_type` (30 Dec 2026, B-4; the signed-payload content
digest alone is unkeyed and authenticates nothing). Sponsor
Mode 2 attribution (`mastercoin-sponsor::mode2`) feeds the epoch
`payload_commitment` through the two-branch single encoding
`SHA256("MCL1PAY1" || network(1) || epoch(8 BE) ||
transitions_root || sponsor_commitment)` (unsponsored branch:
zero sponsor commitment), honouring FP-1/FP-2/FP-3 with a
dual-key `SponsorAttributionV1`; dedications appear on-ledger
only, as a hash. WAL handling at the daemon layer is crash-safe
(sequential fsync'd appends plus an fsync'd `<wal>.ckpt`
committed-length checkpoint; recovery truncates only an
incomplete torn tail past the checkpoint and fails closed —
truncating nothing — on any corrupted committed frame, 30 Dec
2026, B-1) — the frozen core `replay*` semantics (I11) are
unchanged.

## 11. Slice A acceptance contract

Slice A delivers: this frozen spec (as amended in v2, see Status); the
`mastercoin-ledger-core` skeleton (spec'd API only — types, traits,
errors — with transition/replay/codec bodies returning typed
`NotImplemented`; pure field-read accessors and the frozen signing-byte
encodings contain no security logic); and the attack suite named in §2
plus the white-box `nonce_exhaustion_fails_closed` unit test in
`state.rs`. Every attack test must **fail against the skeleton on its
security assertion** (each test pairs a liveness assertion — a valid
operation must succeed — with its attack assertion, so neither a stub
that refuses everything nor one that accepts everything can pass). The
verbatim red list from running the suite is carried in the Slice A PR
body and is Slice B's acceptance contract: Slice B is done exactly when
the same suite goes green with no test weakened, renamed, or removed.
