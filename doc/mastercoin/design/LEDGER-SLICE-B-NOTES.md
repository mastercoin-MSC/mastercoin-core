# LEDGER Slice B — implementation notes for the PR body / QA

Implemented `mastercoin-ledger-core` against the frozen Slice A attack
suite (spec not amended, suite not edited). Stacks on Slice A v2 (#745).

## Commits
1. `feat(ledger): pin state-commitment byte layout with test vectors` —
   `src/commitment.rs` only: canonical preimage (`MCL1STATE1`, network,
   epoch, sorted non-zero balances w/ next_nonce, sorted non-zero nonces,
   sorted non-zero reserves, SHA-256 set roots for deposits/imports/
   pre-commitments; SHA-256 vendored from `mastercoin-wire::hash`), 4
   vectors computed independently via Python `hashlib`.
2. `feat(ledger): implement ledger-core transitions, WAL codec, replay`.

## Spec/suite conflict flagged for QA (not silently amended)
Spec I3 says credit-side overflow of "balance or reserve" is refused,
but `attack_amount_overflow_mint_refused` funds bob `MAX-5` then alice
`100` of the same asset through the must-succeed `fund()` helper, and
asserts `total_balances == reserve` afterwards. A checked reserve add
makes the second fund fail, contradicting the suite. Resolution taken:
the balance credit is the `AmountOverflow` gate (covers the test's
first half); reserve saturates like the skeleton's saturating
`total_balances` read. Spec and suite both left untouched; QA to rule
whether I3's prose or the test setup should be amended in a follow-up.

## Per-attack closure table
Implementation locations: S=`src/state.rs`, W=`src/wal.rs`, C=`src/commitment.rs`.
Result column means "refused with the frozen variant + paired liveness
passes by construction (see host test run)".

| Test | Where | Mechanism |
|---|---|---|
| happy_path_pegin_transfer_anchor_exit | S apply_transition | full live path, receipt kind/epoch |
| attack_replay_same_transfer_twice_refused | S check_nonce | got<expected -> NonceReplay |
| attack_nonce_gap_refused | S check_nonce | got>expected -> NonceGap |
| attack_nonce_reuse_across_epochs_refused | S | anchors never touch next_nonce |
| attack_bad_signature_refused | S Transfer | verify vs own-network signing bytes first |
| attack_overspend_refused | S Transfer | balance < amount -> InsufficientBalance |
| attack_zero_amount_refused | S Transfer | ZeroAmount before any mutation |
| attack_amount_overflow_mint_refused | S PegIn/Transfer | checked balance + checked credit; reserve saturates (above) |
| attack_failed_transition_changes_nothing | S all arms | validate+precompute, single WAL append, then infallible inserts |
| attack_conservation_random_sequences | S all arms | checked arithmetic mirrors shadow admission |
| attack_exit_more_than_balance_refused | S apply_burn | current-balance sufficiency |
| attack_exit_after_transfer_away_refused | S apply_burn | single state, no second registry |
| attack_double_exit_inlayer_l1_race_refused | S apply_burn/Import | replay refused; import finds 0, exit_id not marked |
| attack_double_exit_l1_import_first_race_refused | S Import | verifier+finality, AlreadyImported before sufficiency, no nonce |
| attack_l1_exit_import_unconfirmed_refused | S Import | verifier error / MIN_L1_CONFIRMATIONS floor in core |
| attack_exit_during_pending_epoch_settles_once | S apply_burn | provisional balance burns once; anchor still admissible |
| attack_pegin_without_confirmed_deposit_refused | S PegIn | DepositVerifier error propagated |
| attack_pegin_same_deposit_twice_refused | S PegIn | credited_deposits set -> DepositAlreadyCredited |
| attack_pegin_wrong_account_refused | S PegIn | verifier DepositAccountMismatch; deposit not burned |
| attack_anchor_wrong_state_commitment_refused | S Anchor+C | epoch order, then commitment equality |
| attack_withheld_payload_escalates_exit_not_gated | S payload_status/Exit | oracle only in status read, never in apply |
| attack_reorg_unwind_restores_pre_anchor_state | S Unwind | most-recent anchor only, post-anchor activity refused, no rollback |
| attack_wal_tags_unique_never_cross_decode | W decode | unknown tag before checksum; checksum; domain byte; exact length; 0x07 unknown |
| attack_wal_torn_tail_refuses_to_start | W decode+S replay | framing truncation / checksum; replay yields no state on error |
| attack_pegin_precommitment_single_wal_append_atomic | S PegIn/W 0x01 | one record carries pre-commitment inline; append-then-mutate |
| attack_pegin_precommitment_mismatch_and_conflict_refused | S PegIn | Mismatch vs proof; Conflict vs stored; identical idempotent |
| attack_cross_network_signature_replay_refused | S | verify always against self.network bytes |
| attack_exit_signature_not_valid_for_pegout | S apply_burn | 0x02 vs 0x03 signing bytes |
| attack_wal_sink_failure_rolls_back_transfer | S append_wal | sink error -> WalSinkFailed, zero mutation |
| attack_exit_without_precommitment_refused | S apply_burn | ExitNoPrecommitment; PegOut needs none |
| attack_exit_destination_mismatch_refused | S apply_burn | dest vs stored pre-commitment |
| attack_zero_amount_pegin_exit_pegout_refused | S PegIn/apply_burn | ZeroAmount |
| attack_pegin_below_finality_refused | S PegIn | core enforces MIN_L1_CONFIRMATIONS |
| no_public_mutation_bypasses_apply_transition | surface audit below | I1 |
| nonce_exhaustion_fails_closed (unit) | S check_nonce | checked_add(1) -> NonceExhausted |

Added beyond the frozen suite: `commitment::tests` (vectors + SHA-256
KAT) and `state::tests::replay_roundtrip_across_anchor`.

## Public surface audit (I1)
Why nothing below can mutate an existing `LedgerState` outside
`apply_transition`:
- `LedgerState` fields all private; no `DerefMut`, no interior
  mutability, no `Clone`.
- Only `&mut self` public method: `apply_transition`. Private &mut
  helpers (`apply_burn`, `apply_record`) are reachable only from
  `apply_transition` / `replay*`.
- Constructors `new`, `with_network`, `Default`: build fresh empty state.
- `replay`, `replay_for_network`: associated functions building a *new*
  state by decoding + revalidating a WAL; they take no existing state.
- Pure reads (`&self`): `balance_of`, `nonce_of`, `reserve`,
  `total_balances`, `current_epoch`, `deposit_already_credited`,
  `l1_exit_already_imported`, `exit_precommitment` (returns shared
  `&ExitPrecommitment`), `state_commitment`, `payload_status`, `network`.
- Types/structs/enums/constants in `types.rs`, `wal.rs`, `error.rs`,
  `NEVER_ACTIVATED_BLOCK` (= i32::MAX, untouched): data only. Struct
  fields are pub so callers can construct *inputs*; outputs
  (`TransitionReceipt`) are inert values.
- Traits (`SignatureVerifier`, `DepositVerifier`, `L1ExitVerifier`,
  `PayloadAvailability`, `WalSink`): evidence/sink interfaces; a sink
  can only accept/refuse an append, and refusal aborts the transition.
- `WalRecord::{tag,all_tags,encode,decode}`: pure codec over bytes.
- `Transfer::signing_bytes`, `ExitRequest::{signing_bytes,
  pegout_signing_bytes}`, `LedgerNetwork::{tag_byte,from_tag_byte}`,
  `Transition::kind`: pure encodings/reads.
- New in Slice B: `pub(crate) mod commitment` — not public at all.
  `LedgerError::NotImplemented` removed (spec §9: must not survive B).

## Inertness
`NEVER_ACTIVATED_BLOCK` untouched; no daemon/RPC wiring; account model
only — no notes/nullifiers/rings/shielded code; zero new dependencies.
