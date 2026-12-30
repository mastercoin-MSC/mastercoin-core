//! Attack suite for the frictionless transfer ledger (Slice A v2).
//!
//! Spec: doc/mastercoin/design/LEDGER-CORE-SPEC.md (FROZEN as amended by
//! the v2 [743-F1..F5] fixes). Every test
//! here is named per attack, pairs a liveness assertion (a valid
//! operation MUST succeed) with its attack assertion (the malicious
//! operation MUST be refused with the frozen error variant, changing
//! nothing), and therefore fails against the Slice A skeleton — which
//! refuses everything with `NotImplemented` — on its assertions, never
//! on a compile error or a stub panic (the skeleton never panics).
//! The verbatim red list from this suite is Slice B's acceptance
//! contract: Slice B is done exactly when this suite goes green with no
//! test weakened, renamed, or removed.
//!
//! This file is an external test crate: it can only reach the public
//! API, which is itself part of the I1 boundary evidence.

use mastercoin_ledger_core::wal::WalRecord;
use mastercoin_ledger_core::{
    AccountId, DepositId, DepositProof, DepositVerifier, EpochId, ExitId, ExitPrecommitment,
    ExitRequest, L1ExitProof, L1ExitVerifier, LedgerError, LedgerNetwork, LedgerState,
    PayloadAvailability, PayloadStatus, Signature, SignatureVerifier, SignedExit, SignedTransfer,
    Transfer, Transition, TransitionKind, TransitionReceipt, WalSink, MIN_L1_CONFIRMATIONS,
};
use std::collections::{BTreeMap, BTreeSet};

const ASSET: u32 = 31;
const ASSET_B: u32 = 7;
/// The harness state is mainnet; signatures for any other network must
/// fail there as `BadSignature` ([743-F4]).
const NET: LedgerNetwork = LedgerNetwork::Mainnet;

fn deposit_proof(deposit_id: DepositId, account: AccountId, asset: u32, amount: u64) -> DepositProof {
    DepositProof {
        deposit_id,
        account,
        asset,
        amount,
        l1_height: 100,
        l1_confirmations: MIN_L1_CONFIRMATIONS,
    }
}

fn l1_exit_proof(
    exit_id: ExitId,
    account: AccountId,
    asset: u32,
    amount: u64,
    dest: [u8; 32],
) -> L1ExitProof {
    L1ExitProof {
        exit_id,
        account,
        asset,
        amount,
        l1_destination: dest,
        l1_height: 200,
        l1_confirmations: MIN_L1_CONFIRMATIONS,
    }
}

// ---------- deterministic fakes (evidence enters only via traits) ----------

fn fake_sign(account: &AccountId, message: &[u8]) -> Signature {
    // Fold EVERY message byte into the signature: the previous sampling
    // (message[i] for i in 0..64) never reached the amount/nonce tail of
    // a transfer signing message (bytes 76..92), so a signature could be
    // transplanted to a larger amount and still verify under this fake.
    let mut sig = [0u8; 64];
    for i in 0..64 {
        let mut v = account[i % 33] ^ 0xA5;
        for (j, byte) in message.iter().enumerate() {
            if j % 64 == i {
                v ^= byte ^ (j as u8);
            }
        }
        sig[i] = v;
    }
    sig
}

struct FakeVerifier;
impl SignatureVerifier for FakeVerifier {
    fn verify(&self, account: &AccountId, message: &[u8], signature: &Signature) -> bool {
        &fake_sign(account, message) == signature
    }
}

/// Confirmed L1 deposits, keyed exactly as the turnstile binds them.
struct FakeDeposits {
    confirmed: Vec<DepositProof>,
}
impl DepositVerifier for FakeDeposits {
    fn verify_deposit(&self, proof: &DepositProof) -> Result<(), LedgerError> {
        for d in &self.confirmed {
            if d.deposit_id == proof.deposit_id {
                if d == proof {
                    return Ok(());
                }
                if d.account != proof.account {
                    return Err(LedgerError::DepositAccountMismatch);
                }
                return Err(LedgerError::DepositUnconfirmed);
            }
        }
        Err(LedgerError::DepositUnconfirmed)
    }
}

/// Confirmed L1 force-exits, keyed exactly as [743-F2] binds them. The
/// core must additionally enforce finality, pre-commitment, dedup by
/// `exit_id`, and sufficiency from its own state.
#[derive(Default)]
struct FakeL1Exits {
    confirmed: Vec<L1ExitProof>,
}
impl L1ExitVerifier for FakeL1Exits {
    fn verify_l1_exit(&self, proof: &L1ExitProof) -> Result<(), LedgerError> {
        if self.confirmed.iter().any(|p| p == proof) {
            Ok(())
        } else {
            Err(LedgerError::L1ExitUnconfirmed)
        }
    }
}

struct FakeOracle {
    available: bool,
}
impl PayloadAvailability for FakeOracle {
    fn payload_available(&self, _epoch: EpochId, _commitment: &[u8; 32]) -> bool {
        self.available
    }
}

#[derive(Default)]
struct VecWal {
    records: Vec<WalRecord>,
}
impl WalSink for VecWal {
    fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
        self.records.push(record.clone());
        Ok(())
    }
}

/// A WAL sink whose every append fails (disk full / fsync error).
struct FailingWal;
impl WalSink for FailingWal {
    fn append(&mut self, _record: &WalRecord) -> Result<(), LedgerError> {
        Err(LedgerError::WalSinkFailed)
    }
}

// ---------- harness ----------

struct Harness {
    state: LedgerState,
    deposits: FakeDeposits,
    l1_exits: FakeL1Exits,
    wal: VecWal,
}

impl Harness {
    fn new() -> Self {
        Harness {
            state: LedgerState::new(),
            deposits: FakeDeposits { confirmed: Vec::new() },
            l1_exits: FakeL1Exits::default(),
            wal: VecWal::default(),
        }
    }

    fn apply(&mut self, t: &Transition) -> Result<TransitionReceipt, LedgerError> {
        self.state
            .apply_transition(t, &FakeVerifier, &self.deposits, &self.l1_exits, &mut self.wal)
    }

    fn apply_with_failing_wal(&mut self, t: &Transition) -> Result<TransitionReceipt, LedgerError> {
        self.state
            .apply_transition(t, &FakeVerifier, &self.deposits, &self.l1_exits, &mut FailingWal)
    }

    /// Confirm an L1 force-exit and import it; liveness-asserts success.
    fn import_l1_exit(&mut self, proof: L1ExitProof) {
        self.l1_exits.confirmed.push(proof.clone());
        let r = self.apply(&Transition::ImportL1Exit { proof });
        must_ok(&r, "importing a confirmed final L1 force-exit");
    }

    /// Confirm an L1 deposit and credit it; liveness-asserts success.
    fn fund(&mut self, account: AccountId, asset: u32, amount: u64, salt: u8) -> DepositId {
        self.fund_with_precommitment(account, asset, amount, salt, None)
    }

    fn fund_with_precommitment(
        &mut self,
        account: AccountId,
        asset: u32,
        amount: u64,
        salt: u8,
        pre: Option<ExitPrecommitment>,
    ) -> DepositId {
        let mut deposit_id = [0u8; 36];
        deposit_id[0] = salt;
        deposit_id[1] = 0xDE;
        let proof = deposit_proof(deposit_id, account, asset, amount);
        self.deposits.confirmed.push(proof.clone());
        let r = self.apply(&Transition::PegInCredit { proof, exit_precommitment: pre });
        must_ok(&r, "peg-in credit against a confirmed deposit");
        deposit_id
    }

    fn anchor_current(&mut self, payload_commitment: [u8; 32]) {
        let epoch = self.state.current_epoch();
        let c = match self.state.state_commitment() {
            Ok(c) => c,
            Err(e) => panic!("liveness: state_commitment must succeed, got {e:?}"),
        };
        let r = self.apply(&Transition::EpochAnchor {
            epoch,
            state_commitment: c,
            payload_commitment,
            anchor_txid: [0xAA; 32],
        });
        must_ok(&r, "epoch anchor naming the produced state commitment");
    }

    fn snapshot(&self, accounts: &[AccountId]) -> Vec<(u64, u64)> {
        accounts
            .iter()
            .map(|a| (self.state.balance_of(a, ASSET), self.state.nonce_of(a)))
            .collect()
    }
}

fn must_ok<T>(r: &Result<T, LedgerError>, what: &str) {
    assert!(r.is_ok(), "liveness: {what} must succeed, got {:?}", r.as_ref().err());
}

fn expect_refused(r: &Result<TransitionReceipt, LedgerError>, what: &str) -> LedgerError {
    match r {
        Err(e) => e.clone(),
        Ok(_) => panic!("attack: {what} must be refused, but it was accepted"),
    }
}

fn acct(seed: u8) -> AccountId {
    let mut a = [seed; 33];
    a[0] = 0x02;
    a
}

fn signed_transfer(from: AccountId, to: AccountId, asset: u32, amount: u64, nonce: u64) -> SignedTransfer {
    signed_transfer_on(NET, from, to, asset, amount, nonce)
}

fn signed_transfer_on(
    network: LedgerNetwork,
    from: AccountId,
    to: AccountId,
    asset: u32,
    amount: u64,
    nonce: u64,
) -> SignedTransfer {
    let t = Transfer { from, to, asset, amount, nonce };
    let signature = fake_sign(&from, &t.signing_bytes(network));
    SignedTransfer { transfer: t, signature }
}

fn signed_exit(from: AccountId, asset: u32, amount: u64, nonce: u64, dest: [u8; 32]) -> SignedExit {
    signed_exit_on(NET, from, asset, amount, nonce, dest)
}

fn signed_exit_on(
    network: LedgerNetwork,
    from: AccountId,
    asset: u32,
    amount: u64,
    nonce: u64,
    dest: [u8; 32],
) -> SignedExit {
    let e = ExitRequest { from, asset, amount, nonce, l1_destination: dest };
    let signature = fake_sign(&from, &e.signing_bytes(network));
    SignedExit { exit: e, signature }
}

/// A PegOut authorizes with the distinct `0x03` tag ([743-F4]); an Exit
/// signature must never verify in its place.
fn signed_pegout(from: AccountId, asset: u32, amount: u64, nonce: u64, dest: [u8; 32]) -> SignedExit {
    let e = ExitRequest { from, asset, amount, nonce, l1_destination: dest };
    let signature = fake_sign(&from, &e.pegout_signing_bytes(NET));
    SignedExit { exit: e, signature }
}

fn precommitment(account: AccountId, asset: u32, dest: [u8; 32]) -> ExitPrecommitment {
    ExitPrecommitment {
        account,
        asset,
        l1_destination: dest,
        exit_template_hash: [0x41; 32],
    }
}

// ---------- liveness baseline ----------

#[test]
fn happy_path_pegin_transfer_anchor_exit() {
    let (alice, bob) = (acct(1), acct(2));
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 100, 1, Some(precommitment(alice, ASSET, dest)));
    assert_eq!(h.state.balance_of(&alice, ASSET), 100);
    assert_eq!(h.state.reserve(ASSET), 100);

    let r = h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 30, 0)));
    must_ok(&r, "valid signed transfer");
    assert_eq!(
        r.as_ref().map(|rec| (rec.kind, rec.epoch)),
        Ok((TransitionKind::Transfer, 0)),
        "receipt must record the applied variant and epoch (spec §4)"
    );
    assert_eq!(h.state.balance_of(&alice, ASSET), 70);
    assert_eq!(h.state.balance_of(&bob, ASSET), 30);
    assert_eq!(h.state.nonce_of(&alice), 1);

    h.anchor_current([0x50; 32]);
    assert_eq!(h.state.current_epoch(), 1);

    let r = h.apply(&Transition::Exit(signed_exit(alice, ASSET, 70, 1, dest)));
    must_ok(&r, "exit of the full current balance");
    assert_eq!(h.state.balance_of(&alice, ASSET), 0);
    assert_eq!(h.state.reserve(ASSET), 30);
    assert_eq!(h.state.total_balances(ASSET), h.state.reserve(ASSET));
}

// ---------- replay class (I2) ----------

#[test]
fn attack_replay_same_transfer_twice_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    h.fund(alice, ASSET, 50, 1);
    let tx = signed_transfer(alice, bob, ASSET, 20, 0);
    must_ok(&h.apply(&Transition::Transfer(tx.clone())), "first submission");
    let e = expect_refused(&h.apply(&Transition::Transfer(tx)), "replayed signed transfer");
    assert!(
        matches!(e, LedgerError::NonceReplay { expected: 1, got: 0 }),
        "replay must fail as NonceReplay{{expected:1, got:0}}, got {e:?}"
    );
    assert_eq!(h.state.balance_of(&bob, ASSET), 20, "replay must not credit twice");
}

#[test]
fn attack_nonce_gap_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    h.fund(alice, ASSET, 50, 1);
    let e = expect_refused(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 10, 5))),
        "transfer skipping nonces 0..4",
    );
    assert!(
        matches!(e, LedgerError::NonceGap { expected: 0, got: 5 }),
        "gap must fail as NonceGap{{expected:0, got:5}}, got {e:?}"
    );
    must_ok(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 10, 0))),
        "the exact-next nonce after a refused gap",
    );
}

#[test]
fn attack_nonce_reuse_across_epochs_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    h.fund(alice, ASSET, 50, 1);
    let tx = signed_transfer(alice, bob, ASSET, 10, 0);
    must_ok(&h.apply(&Transition::Transfer(tx.clone())), "epoch-0 transfer");
    h.anchor_current([0x51; 32]);
    let e = expect_refused(
        &h.apply(&Transition::Transfer(tx)),
        "epoch-0 signed transfer replayed after the anchor",
    );
    assert!(
        matches!(e, LedgerError::NonceReplay { .. }),
        "nonces never reset at anchors; cross-epoch reuse must be NonceReplay, got {e:?}"
    );
}

#[test]
fn attack_bad_signature_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    h.fund(alice, ASSET, 50, 1);
    let mut tx = signed_transfer(alice, bob, ASSET, 10, 0);
    tx.signature[0] ^= 0x01;
    let e = expect_refused(&h.apply(&Transition::Transfer(tx)), "bit-flipped signature");
    assert!(matches!(e, LedgerError::BadSignature), "got {e:?}");
    // A valid signature over amount=10 must not authorize amount=11.
    let mut tx2 = signed_transfer(alice, bob, ASSET, 10, 0);
    tx2.transfer.amount = 11;
    let e2 = expect_refused(&h.apply(&Transition::Transfer(tx2)), "signature transplanted to a larger amount");
    assert!(matches!(e2, LedgerError::BadSignature), "got {e2:?}");
    assert_eq!(h.state.balance_of(&alice, ASSET), 50);
}

// ---------- overspend class (I3) ----------

#[test]
fn attack_overspend_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    h.fund(alice, ASSET, 50, 1);
    let e = expect_refused(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 51, 0))),
        "transfer of 51 against a balance of 50",
    );
    assert!(matches!(e, LedgerError::InsufficientBalance), "got {e:?}");
    // Two's-complement "-1" is just u64::MAX here — same refusal, no mint.
    let e2 = expect_refused(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, u64::MAX, 0))),
        "u64::MAX amount against a balance of 50",
    );
    assert!(matches!(e2, LedgerError::InsufficientBalance), "got {e2:?}");
    assert_eq!(h.state.total_balances(ASSET), 50);
}

#[test]
fn attack_zero_amount_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    h.fund(alice, ASSET, 50, 1);
    let e = expect_refused(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 0, 0))),
        "zero-amount transfer",
    );
    assert!(matches!(e, LedgerError::ZeroAmount), "got {e:?}");
    assert_eq!(h.state.nonce_of(&alice), 0, "a refused zero transfer must not consume the nonce");
}

#[test]
fn attack_amount_overflow_mint_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    h.fund(alice, ASSET, u64::MAX, 1);
    // A second confirmed deposit of 1 must be refused, not wrapped to 0.
    let mut deposit_id = [0u8; 36];
    deposit_id[0] = 2;
    deposit_id[1] = 0xDE;
    let proof = deposit_proof(deposit_id, alice, ASSET, 1);
    h.deposits.confirmed.push(proof.clone());
    let e = expect_refused(
        &h.apply(&Transition::PegInCredit { proof, exit_precommitment: None }),
        "credit that would overflow the balance/reserve past u64::MAX",
    );
    assert!(matches!(e, LedgerError::AmountOverflow), "got {e:?}");
    assert_eq!(h.state.balance_of(&alice, ASSET), u64::MAX);
    assert_eq!(h.state.reserve(ASSET), u64::MAX, "wrap must never mint or burn");
    // Reserve-side overflow across holders ([745-F1]): bob alone holds
    // MAX-5 of ASSET_B, so a further confirmed peg-in of 100 to alice
    // would overflow reserve(ASSET_B) by 95. I3/I4 (and Shadow::admit
    // below) require AmountOverflow — a fixture demanding success here
    // contradicts the frozen spec and forces a saturating reserve,
    // after which sum(balances) > reserve and bob's exit locks up.
    h.fund(bob, ASSET_B, u64::MAX - 5, 3);
    let wal_before: Vec<u8> = h
        .wal
        .records
        .iter()
        .flat_map(|r| r.encode().expect("WAL record encodes"))
        .collect();
    let commitment_before =
        h.state.state_commitment().expect("state_commitment must succeed");
    let mut deposit_id4 = [0u8; 36];
    deposit_id4[0] = 4;
    deposit_id4[1] = 0xDE;
    let proof4 = deposit_proof(deposit_id4, alice, ASSET_B, 100);
    h.deposits.confirmed.push(proof4.clone());
    let e2 = expect_refused(
        &h.apply(&Transition::PegInCredit { proof: proof4, exit_precommitment: None }),
        "peg-in that would overflow the asset reserve past u64::MAX",
    );
    assert!(matches!(e2, LedgerError::AmountOverflow), "got {e2:?}");
    // A refused transition changes nothing, anywhere (I4): balances,
    // reserve, spent-deposit set, commitment, and WAL bytes identical.
    assert_eq!(h.state.balance_of(&bob, ASSET_B), u64::MAX - 5);
    assert_eq!(h.state.balance_of(&alice, ASSET_B), 0, "refused peg-in must not credit");
    assert_eq!(h.state.reserve(ASSET_B), u64::MAX - 5, "refused peg-in must not move reserve");
    assert_eq!(h.state.total_balances(ASSET_B), h.state.reserve(ASSET_B));
    assert!(
        !h.state.deposit_already_credited(&deposit_id4),
        "a refused peg-in must not burn the deposit"
    );
    assert_eq!(
        h.state.state_commitment().expect("state_commitment must succeed"),
        commitment_before,
        "refused peg-in must leave committed state byte-identical"
    );
    let wal_after: Vec<u8> = h
        .wal
        .records
        .iter()
        .flat_map(|r| r.encode().expect("WAL record encodes"))
        .collect();
    assert_eq!(wal_after, wal_before, "refused peg-in must leave the WAL byte-identical");
    // Paired boundary liveness: exactly filling the reserve to MAX is
    // admissible, and transferring those 5 lands bob exactly at MAX.
    // Transfer credit-side overflow itself is unreachable through the
    // public API under I4 (sender balance <= MAX - recipient balance
    // whenever sum(balances) == reserve <= MAX); its checked credit is
    // pinned white-box in state.rs unit tests.
    h.fund(alice, ASSET_B, 5, 5);
    assert_eq!(h.state.reserve(ASSET_B), u64::MAX);
    must_ok(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET_B, 5, 0))),
        "transfer landing the recipient exactly at u64::MAX",
    );
    assert_eq!(h.state.balance_of(&bob, ASSET_B), u64::MAX);
    assert_eq!(h.state.balance_of(&alice, ASSET_B), 0);
    assert_eq!(h.state.total_balances(ASSET_B), h.state.reserve(ASSET_B));
}

/// Gemini's [745-F1] lockup case: with a saturating reserve, the bogus
/// overflow fund above left sum(balances) > reserve, so the first
/// holder's exit of MAX-5 then underflowed reserve and failed with
/// ConservationViolated forever. With the overflow fund refused, that
/// exit must stay live.
#[test]
fn scenario_overflow_fund_refusal_keeps_first_holder_exit_live() {
    let (alice, bob) = (acct(1), acct(2));
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(
        bob,
        ASSET_B,
        u64::MAX - 5,
        3,
        Some(precommitment(bob, ASSET_B, dest)),
    );
    let wal_len = h.wal.records.len();
    let mut deposit_id = [0u8; 36];
    deposit_id[0] = 4;
    deposit_id[1] = 0xDE;
    let proof = deposit_proof(deposit_id, alice, ASSET_B, 100);
    h.deposits.confirmed.push(proof.clone());
    let e = expect_refused(
        &h.apply(&Transition::PegInCredit { proof: proof.clone(), exit_precommitment: None }),
        "peg-in overflowing reserve by 95 after bob holds MAX-5",
    );
    assert!(matches!(e, LedgerError::AmountOverflow), "got {e:?}");
    assert_eq!(h.state.balance_of(&bob, ASSET_B), u64::MAX - 5);
    assert_eq!(h.state.reserve(ASSET_B), u64::MAX - 5);
    assert_eq!(h.wal.records.len(), wal_len, "refused peg-in must not append to the WAL");
    // The lockup assertion: bob's full exit still succeeds.
    must_ok(
        &h.apply(&Transition::Exit(signed_exit(bob, ASSET_B, u64::MAX - 5, 0, dest))),
        "first holder's exit of u64::MAX - 5 after the refused overflow fund",
    );
    assert_eq!(h.state.balance_of(&bob, ASSET_B), 0);
    assert_eq!(h.state.reserve(ASSET_B), 0);
    assert_eq!(h.state.total_balances(ASSET_B), h.state.reserve(ASSET_B));
    // And the refused deposit was not burned: with reserve headroom
    // restored by the exit, the same confirmed deposit credits once.
    must_ok(
        &h.apply(&Transition::PegInCredit { proof, exit_precommitment: None }),
        "the previously refused deposit once reserve headroom exists",
    );
    assert_eq!(h.state.balance_of(&alice, ASSET_B), 100);
    assert_eq!(h.state.reserve(ASSET_B), 100);
}

// ---------- conservation (I4) ----------

#[test]
fn attack_failed_transition_changes_nothing() {
    let (alice, bob) = (acct(1), acct(2));
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    let dep = h.fund_with_precommitment(alice, ASSET, 80, 1, Some(precommitment(alice, ASSET, dest)));
    let before = h.snapshot(&[alice, bob]);
    let wal_len = h.wal.records.len();

    let invalid: Vec<Transition> = vec![
        Transition::Transfer(signed_transfer(alice, bob, ASSET, 81, 0)), // overspend
        Transition::Transfer(signed_transfer(alice, bob, ASSET, 0, 0)),  // zero
        Transition::Transfer(signed_transfer(alice, bob, ASSET, 1, 9)),  // nonce gap
        Transition::Exit(signed_exit(alice, ASSET, 81, 0, dest)),        // exit too much
        Transition::Exit(signed_exit(alice, ASSET, 10, 0, [0xEE; 32])),  // destination != pre-commitment
        Transition::PegInCredit {
            // same deposit again
            proof: deposit_proof(dep, alice, ASSET, 80),
            exit_precommitment: None,
        },
    ];
    for (i, t) in invalid.iter().enumerate() {
        let r = h.apply(t);
        assert!(r.is_err(), "invalid transition #{i} must be refused, got Ok");
        assert_eq!(h.snapshot(&[alice, bob]), before, "failed transition #{i} changed balances/nonces");
        assert_eq!(h.state.reserve(ASSET), 80, "failed transition #{i} changed reserve");
        assert_eq!(h.wal.records.len(), wal_len, "failed transition #{i} appended to the WAL");
    }
}

/// Independent shadow model for the property test: re-derives the spec's
/// accept/refuse decision without sharing code with the crate.
#[derive(Default)]
struct Shadow {
    balances: BTreeMap<(AccountId, u32), u64>,
    nonces: BTreeMap<AccountId, u64>,
    reserve: BTreeMap<u32, u64>,
    credited: BTreeSet<DepositId>,
    precommitments: BTreeSet<(AccountId, u32)>,
    imported_exits: BTreeSet<ExitId>,
}

impl Shadow {
    fn bal(&self, a: AccountId, asset: u32) -> u64 {
        self.balances.get(&(a, asset)).copied().unwrap_or(0)
    }
    fn nonce(&self, a: AccountId) -> u64 {
        self.nonces.get(&a).copied().unwrap_or(0)
    }
    /// Returns true iff the spec admits the transition; applies it if so.
    /// (All generated signatures are valid; deposits listed in `confirmed`.)
    fn admit(&mut self, t: &Transition, confirmed: &[DepositProof]) -> bool {
        match t {
            Transition::PegInCredit { proof, exit_precommitment } => {
                if !confirmed.contains(proof) || self.credited.contains(&proof.deposit_id) {
                    return false;
                }
                if proof.amount == 0 || proof.l1_confirmations < MIN_L1_CONFIRMATIONS {
                    return false;
                }
                if let Some(p) = exit_precommitment {
                    // Generated pre-commitments always name (who, asset)
                    // with the same destination, so mismatch/conflict
                    // never fire here; dedicated tests pin those variants.
                    if p.account != proof.account || p.asset != proof.asset {
                        return false;
                    }
                }
                let nb = match self.bal(proof.account, proof.asset).checked_add(proof.amount) {
                    Some(v) => v,
                    None => return false,
                };
                let nr = match self.reserve.get(&proof.asset).copied().unwrap_or(0).checked_add(proof.amount) {
                    Some(v) => v,
                    None => return false,
                };
                self.balances.insert((proof.account, proof.asset), nb);
                self.reserve.insert(proof.asset, nr);
                self.credited.insert(proof.deposit_id);
                if let Some(p) = exit_precommitment {
                    self.precommitments.insert((p.account, p.asset));
                }
                true
            }
            Transition::Transfer(st) => {
                let t = &st.transfer;
                if t.amount == 0 || t.nonce != self.nonce(t.from) || self.bal(t.from, t.asset) < t.amount {
                    return false;
                }
                let credit = if t.from == t.to {
                    self.bal(t.to, t.asset)
                } else {
                    match self.bal(t.to, t.asset).checked_add(t.amount) {
                        Some(v) => v,
                        None => return false,
                    }
                };
                self.balances.insert((t.from, t.asset), self.bal(t.from, t.asset) - t.amount);
                self.balances.insert((t.to, t.asset), credit);
                self.nonces.insert(t.from, t.nonce + 1);
                true
            }
            Transition::Exit(se) | Transition::PegOut(se) => {
                let e = &se.exit;
                if e.amount == 0 || e.nonce != self.nonce(e.from) || self.bal(e.from, e.asset) < e.amount {
                    return false;
                }
                if matches!(t, Transition::Exit(_)) && !self.precommitments.contains(&(e.from, e.asset)) {
                    return false;
                }
                self.balances.insert((e.from, e.asset), self.bal(e.from, e.asset) - e.amount);
                let r = self.reserve.get(&e.asset).copied().unwrap_or(0);
                self.reserve.insert(e.asset, r - e.amount);
                self.nonces.insert(e.from, e.nonce + 1);
                true
            }
            Transition::ImportL1Exit { proof } => {
                // No nonce is required or advanced ([743-F2]); the burn
                // is deduplicated by exit_id and needs a pre-commitment.
                if proof.amount == 0
                    || proof.l1_confirmations < MIN_L1_CONFIRMATIONS
                    || self.imported_exits.contains(&proof.exit_id)
                    || !self.precommitments.contains(&(proof.account, proof.asset))
                    || self.bal(proof.account, proof.asset) < proof.amount
                {
                    return false;
                }
                self.balances
                    .insert((proof.account, proof.asset), self.bal(proof.account, proof.asset) - proof.amount);
                let r = self.reserve.get(&proof.asset).copied().unwrap_or(0);
                self.reserve.insert(proof.asset, r - proof.amount);
                self.imported_exits.insert(proof.exit_id);
                true
            }
            Transition::EpochAnchor { .. } | Transition::UnwindEpoch { .. } | Transition::PrivateTransfer(_) => {
                unreachable!("anchors and private transfers are covered by dedicated suites, not the random transparent sequence")
            }
        }
    }
}

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn attack_conservation_random_sequences() {
    let accounts = [acct(1), acct(2), acct(3)];
    let assets = [ASSET, ASSET_B];
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    let mut shadow = Shadow::default();
    let mut rng: u64 = 0x9E3779B97F4A7C15;
    let mut salt: u8 = 0;
    let mut accepted = 0usize;

    for step in 0..400usize {
        let r = xorshift(&mut rng);
        let who = accounts[(r % 3) as usize];
        let peer = accounts[((r >> 8) % 3) as usize];
        let asset = assets[((r >> 16) % 2) as usize];
        let amount = (r >> 24) % 120;
        let t = match r % 4 {
            0 => {
                salt = salt.wrapping_add(1);
                let mut deposit_id = [0u8; 36];
                deposit_id[0] = salt;
                deposit_id[35] = (step % 251) as u8;
                let proof = deposit_proof(deposit_id, who, asset, amount);
                // ~3/4 of deposits are genuinely confirmed on L1.
                if (r >> 40) % 4 != 0 {
                    h.deposits.confirmed.push(proof.clone());
                }
                let pre = if salt % 2 == 0 { Some(precommitment(who, asset, dest)) } else { None };
                Transition::PegInCredit { proof, exit_precommitment: pre }
            }
            1 => {
                // Mostly the shadow-correct nonce, sometimes a replay/gap.
                let n = shadow.nonce(who);
                let nonce = if (r >> 40) % 5 == 0 { n.wrapping_add(3) } else { n };
                Transition::Transfer(signed_transfer(who, peer, asset, amount, nonce))
            }
            2 => Transition::Exit(signed_exit(who, asset, amount, shadow.nonce(who), dest)),
            _ => Transition::PegOut(signed_pegout(who, asset, amount, shadow.nonce(who), dest)),
        };
        let want_ok = shadow.admit(&t, &h.deposits.confirmed);
        let got = h.apply(&t);
        assert_eq!(
            got.is_ok(),
            want_ok,
            "step {step}: decision divergence on {t:?} — impl {got:?}, shadow admit={want_ok}"
        );
        if want_ok {
            accepted += 1;
        }
        for a in assets {
            assert_eq!(
                h.state.total_balances(a),
                h.state.reserve(a),
                "step {step}: conservation violated for asset {a}"
            );
        }
    }
    assert!(accepted > 50, "property sequence must exercise many accepted transitions, got {accepted}");
    for a in &accounts {
        for asset in assets {
            assert_eq!(h.state.balance_of(a, asset), shadow.bal(*a, asset), "final balance divergence");
        }
        assert_eq!(h.state.nonce_of(a), shadow.nonce(*a), "final nonce divergence");
    }
}

// ---------- exit attacks (I5) ----------

#[test]
fn attack_exit_more_than_balance_refused() {
    let alice = acct(1);
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 60, 1, Some(precommitment(alice, ASSET, dest)));
    let e = expect_refused(
        &h.apply(&Transition::Exit(signed_exit(alice, ASSET, 61, 0, dest))),
        "exit of 61 against a balance of 60",
    );
    assert!(matches!(e, LedgerError::InsufficientBalance), "got {e:?}");
    assert_eq!(h.state.reserve(ASSET), 60);
}

#[test]
fn attack_exit_after_transfer_away_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 60, 1, Some(precommitment(alice, ASSET, dest)));
    must_ok(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 60, 0))),
        "transferring the whole balance away",
    );
    let e = expect_refused(
        &h.apply(&Transition::Exit(signed_exit(alice, ASSET, 60, 1, dest))),
        "exit of a balance already transferred away",
    );
    assert!(matches!(e, LedgerError::InsufficientBalance), "got {e:?}");
    assert_eq!(h.state.balance_of(&bob, ASSET), 60);
    assert_eq!(h.state.reserve(ASSET), 60, "the stale exit must not drain reserve backing bob");
}

#[test]
fn attack_double_exit_inlayer_l1_race_refused() {
    let alice = acct(1);
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 75, 1, Some(precommitment(alice, ASSET, dest)));
    // Direction 1: the in-layer exit lands first and burns the balance.
    let exit = signed_exit(alice, ASSET, 75, 0, dest);
    must_ok(&h.apply(&Transition::Exit(exit.clone())), "first (in-layer) exit");
    assert_eq!(h.state.reserve(ASSET), 0);
    let e0 = expect_refused(
        &h.apply(&Transition::Exit(exit)),
        "replayed in-layer exit for already-exited balance",
    );
    assert!(
        matches!(e0, LedgerError::InsufficientBalance | LedgerError::NonceReplay { .. }),
        "double exit must be refused, got {e0:?}"
    );
    // The holder's L1 force-exit is then observed. Importing it needs no
    // "MCL1" signature and no nonce ([743-F2]), but must find nothing
    // left to burn — refused, and the exit_id is NOT marked imported by
    // a refused import (callers treat this as a halt condition, spec §6).
    let proof = l1_exit_proof([0xE1; 36], alice, ASSET, 75, dest);
    h.l1_exits.confirmed.push(proof.clone());
    let e = expect_refused(
        &h.apply(&Transition::ImportL1Exit { proof }),
        "L1 exit import racing a completed in-layer exit",
    );
    assert!(matches!(e, LedgerError::InsufficientBalance), "got {e:?}");
    assert!(!h.state.l1_exit_already_imported(&[0xE1; 36]), "a refused import must not burn the exit_id");
    // And a fresh-nonce retry must equally fail: no balance remains.
    let e2 = expect_refused(
        &h.apply(&Transition::PegOut(signed_pegout(alice, ASSET, 75, 1, dest))),
        "peg-out retry after the balance was exited",
    );
    assert!(matches!(e2, LedgerError::InsufficientBalance), "got {e2:?}");
    assert_eq!(h.state.total_balances(ASSET), h.state.reserve(ASSET));
}

#[test]
fn attack_double_exit_l1_import_first_race_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 75, 1, Some(precommitment(alice, ASSET, dest)));
    // Direction 2 ([743-F2]): the uncooperative holder force-exits on
    // Bitcoin L1 alone. A watcher imports it — no holder "MCL1"
    // signature, no nonce consumed — and the balance burns exactly once.
    h.import_l1_exit(l1_exit_proof([0xE2; 36], alice, ASSET, 75, dest));
    assert_eq!(h.state.balance_of(&alice, ASSET), 0);
    assert_eq!(h.state.reserve(ASSET), 0);
    assert_eq!(h.state.nonce_of(&alice), 0, "import must not require or advance next_nonce");
    assert!(h.state.l1_exit_already_imported(&[0xE2; 36]));
    // Duplicate import of the same L1 exit is deduplicated by exit_id.
    let e_dup = expect_refused(
        &h.apply(&Transition::ImportL1Exit { proof: l1_exit_proof([0xE2; 36], alice, ASSET, 75, dest) }),
        "importing the same L1 exit twice",
    );
    assert!(matches!(e_dup, LedgerError::L1ExitAlreadyImported), "got {e_dup:?}");
    // The double-spend Gemini named: alice's still-valid-nonce in-layer
    // transfer and exit must now find nothing left.
    let e = expect_refused(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 75, 0))),
        "in-layer transfer after the L1 exit was imported",
    );
    assert!(matches!(e, LedgerError::InsufficientBalance), "got {e:?}");
    let e2 = expect_refused(
        &h.apply(&Transition::Exit(signed_exit(alice, ASSET, 75, 0, dest))),
        "in-layer exit after the L1 exit was imported",
    );
    assert!(matches!(e2, LedgerError::InsufficientBalance), "got {e2:?}");
    let e3 = expect_refused(
        &h.apply(&Transition::PegOut(signed_pegout(alice, ASSET, 75, 0, dest))),
        "peg-out after the L1 exit was imported",
    );
    assert!(matches!(e3, LedgerError::InsufficientBalance), "got {e3:?}");
    assert_eq!(h.state.balance_of(&bob, ASSET), 0, "the L1-exited balance must not reach a counterparty");
    assert_eq!(h.state.total_balances(ASSET), h.state.reserve(ASSET));
}

#[test]
fn attack_l1_exit_import_unconfirmed_refused() {
    let alice = acct(1);
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 50, 1, Some(precommitment(alice, ASSET, dest)));
    // Never observed on L1: the verifier has no such exit.
    let e = expect_refused(
        &h.apply(&Transition::ImportL1Exit { proof: l1_exit_proof([0xE3; 36], alice, ASSET, 50, dest) }),
        "importing an L1 exit that never confirmed",
    );
    assert!(matches!(e, LedgerError::L1ExitUnconfirmed), "got {e:?}");
    // Below finality, even a verifier-listed exit must not burn.
    let mut shallow = l1_exit_proof([0xE4; 36], alice, ASSET, 50, dest);
    shallow.l1_confirmations = MIN_L1_CONFIRMATIONS - 1;
    h.l1_exits.confirmed.push(shallow.clone());
    let e2 = expect_refused(
        &h.apply(&Transition::ImportL1Exit { proof: shallow }),
        "importing an L1 exit below the finality floor",
    );
    assert!(matches!(e2, LedgerError::L1ExitUnconfirmed), "got {e2:?}");
    assert_eq!(h.state.balance_of(&alice, ASSET), 50, "refused imports must not burn");
    assert_eq!(h.state.reserve(ASSET), 50);
}

#[test]
fn attack_exit_during_pending_epoch_settles_once() {
    let (alice, bob) = (acct(1), acct(2));
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 90, 1, Some(precommitment(alice, ASSET, dest)));
    // Provisional activity in the still-unanchored epoch.
    must_ok(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 25, 0))),
        "provisional transfer in a pending epoch",
    );
    assert_eq!(h.state.current_epoch(), 0, "epoch is still pending");
    must_ok(
        &h.apply(&Transition::Exit(signed_exit(alice, ASSET, 65, 1, dest))),
        "exit of the exact provisional balance during a pending epoch",
    );
    let e = expect_refused(
        &h.apply(&Transition::Exit(signed_exit(alice, ASSET, 65, 2, dest))),
        "repeat exit in the same pending epoch",
    );
    assert!(matches!(e, LedgerError::InsufficientBalance), "got {e:?}");
    // The pending epoch can still anchor afterwards without resurrecting it.
    h.anchor_current([0x52; 32]);
    assert_eq!(h.state.balance_of(&alice, ASSET), 0);
    assert_eq!(h.state.reserve(ASSET), 25);
}

// ---------- deposit attacks (I6) ----------

#[test]
fn attack_pegin_without_confirmed_deposit_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    let mut deposit_id = [0u8; 36];
    deposit_id[0] = 9;
    // Never confirmed on L1: the verifier has no such deposit.
    let proof = deposit_proof(deposit_id, alice, ASSET, 1000);
    let e = expect_refused(
        &h.apply(&Transition::PegInCredit { proof, exit_precommitment: None }),
        "peg-in credit with no confirmed L1 deposit",
    );
    assert!(matches!(e, LedgerError::DepositUnconfirmed), "got {e:?}");
    assert_eq!(h.state.balance_of(&alice, ASSET), 0);
    assert_eq!(h.state.reserve(ASSET), 0);
}

#[test]
fn attack_pegin_same_deposit_twice_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    let dep = h.fund(alice, ASSET, 40, 1);
    // The verifier still (correctly) attests the deposit exists; the CORE
    // must refuse the second credit from its own spent-deposit set.
    let proof = deposit_proof(dep, alice, ASSET, 40);
    let e = expect_refused(
        &h.apply(&Transition::PegInCredit { proof, exit_precommitment: None }),
        "crediting the same L1 deposit a second time",
    );
    assert!(matches!(e, LedgerError::DepositAlreadyCredited), "got {e:?}");
    assert_eq!(h.state.balance_of(&alice, ASSET), 40);
    assert_eq!(h.state.reserve(ASSET), 40);
}

#[test]
fn attack_pegin_wrong_account_refused() {
    let (alice, mallory) = (acct(1), acct(9));
    let mut h = Harness::new();
    // L1 deposit exists and names alice; mallory tries to claim it.
    let mut deposit_id = [0u8; 36];
    deposit_id[0] = 7;
    deposit_id[1] = 0xDE;
    h.deposits.confirmed.push(deposit_proof(deposit_id, alice, ASSET, 55));
    let proof = deposit_proof(deposit_id, mallory, ASSET, 55);
    let e = expect_refused(
        &h.apply(&Transition::PegInCredit { proof, exit_precommitment: None }),
        "crediting alice's deposit to mallory",
    );
    assert!(matches!(e, LedgerError::DepositAccountMismatch), "got {e:?}");
    assert_eq!(h.state.balance_of(&mallory, ASSET), 0);
    assert!(!h.state.deposit_already_credited(&deposit_id), "a refused claim must not burn the deposit");
    // The rightful holder can still claim it exactly once.
    let proof = deposit_proof(deposit_id, alice, ASSET, 55);
    must_ok(
        &h.apply(&Transition::PegInCredit { proof, exit_precommitment: None }),
        "the deposit's named account claiming it",
    );
}

// ---------- anchor attacks (I7, I8, I9) ----------

#[test]
fn attack_anchor_wrong_state_commitment_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    h.fund(alice, ASSET, 100, 1);
    must_ok(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 10, 0))),
        "producing a state to anchor",
    );
    let real = match h.state.state_commitment() {
        Ok(c) => c,
        Err(e) => panic!("liveness: state_commitment must succeed, got {e:?}"),
    };
    let mut forged = real;
    forged[0] ^= 0xFF;
    let e = expect_refused(
        &h.apply(&Transition::EpochAnchor {
            epoch: 0,
            state_commitment: forged,
            payload_commitment: [0x53; 32],
            anchor_txid: [0xAA; 32],
        }),
        "anchor committing a state the transitions never produced",
    );
    assert!(matches!(e, LedgerError::AnchorStateMismatch), "got {e:?}");
    assert_eq!(h.state.current_epoch(), 0, "a refused anchor must not close the epoch");
    let e2 = expect_refused(
        &h.apply(&Transition::EpochAnchor {
            epoch: 7,
            state_commitment: real,
            payload_commitment: [0x53; 32],
            anchor_txid: [0xAA; 32],
        }),
        "anchor for a future epoch",
    );
    assert!(matches!(e2, LedgerError::AnchorEpochOutOfOrder { .. }), "got {e2:?}");
}

#[test]
fn attack_withheld_payload_escalates_exit_not_gated() {
    let alice = acct(1);
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 45, 1, Some(precommitment(alice, ASSET, dest)));
    h.anchor_current([0x54; 32]);

    // The epoch payload is withheld: status must report escalation...
    let status = h.state.payload_status(0, &FakeOracle { available: false });
    assert_eq!(status, PayloadStatus::WithheldEscalated, "withholding must engage the R4 escalation signal");
    // ...but the holder's exit reads only the single state + pre-commitment
    // and must never be gated on payload availability.
    must_ok(
        &h.apply(&Transition::Exit(signed_exit(alice, ASSET, 45, 0, dest))),
        "individual exit while the epoch payload is withheld",
    );
    assert_eq!(h.state.balance_of(&alice, ASSET), 0);
}

#[test]
fn attack_reorg_unwind_restores_pre_anchor_state() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    h.fund(alice, ASSET, 100, 1);
    h.anchor_current([0x55; 32]); // epoch 0 settles
    must_ok(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 40, 0))),
        "epoch-1 transfer (lands in epoch 1, before its anchor)",
    );
    let pre_anchor = h.snapshot(&[alice, bob]);
    let pre_reserve = h.state.reserve(ASSET);
    h.anchor_current([0x56; 32]); // epoch 1 settles
    assert_eq!(h.state.current_epoch(), 2);

    // Frozen unwind semantics ([743-F5], spec §4): unwind only un-closes
    // the most recent anchor; it never rolls back transitions (exits in
    // a pending epoch are final in-layer, I5). Non-vacuous half: once a
    // post-anchor transition lands in epoch 2, unwinding epoch 1 must
    // be refused rather than silently discarding or keeping it.
    must_ok(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 10, 1))),
        "post-anchor epoch-2 transfer",
    );
    let after_post_anchor = h.snapshot(&[alice, bob]);
    let e = expect_refused(
        &h.apply(&Transition::UnwindEpoch { epoch: 1 }),
        "unwinding epoch 1 after epoch-2 activity landed",
    );
    assert!(matches!(e, LedgerError::UnwindPostAnchorActivity), "got {e:?}");
    assert_eq!(h.snapshot(&[alice, bob]), after_post_anchor, "a refused unwind must change nothing");
    assert_eq!(h.state.current_epoch(), 2, "a refused unwind must not reopen the epoch");

    // Admissible half, on a fresh ledger where nothing post-anchor has
    // landed: the reorged anchor un-closes, epoch-1's provisional
    // transfer stays exactly as produced (no burn, no duplication, no
    // nonce reset beyond the pre-anchor value), and the epoch re-anchors.
    let mut h2 = Harness::new();
    h2.fund(alice, ASSET, 100, 1);
    h2.anchor_current([0x55; 32]);
    must_ok(
        &h2.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 40, 0))),
        "epoch-1 transfer in the unwindable ledger",
    );
    h2.anchor_current([0x56; 32]);
    assert_eq!(h2.state.current_epoch(), 2);
    must_ok(&h2.apply(&Transition::UnwindEpoch { epoch: 1 }), "unwinding the reorged anchor");
    assert_eq!(h2.state.current_epoch(), 1, "unwound epoch reopens");
    assert_eq!(h2.snapshot(&[alice, bob]), pre_anchor, "balances/nonces must equal the pre-anchor log");
    assert_eq!(h2.snapshot(&[alice, bob]), vec![(60, 1), (40, 0)], "non-vacuous: epoch-1 transfer survives unwind");
    assert_eq!(h2.state.reserve(ASSET), pre_reserve);
    assert_eq!(h2.state.total_balances(ASSET), h2.state.reserve(ASSET), "no burn, no duplication");

    // No permanent tombstone: the reopened epoch accepts further
    // provisional activity and re-anchors cleanly; unwinding an epoch
    // that is not the latest anchor is refused.
    must_ok(
        &h2.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 5, 1))),
        "further provisional transfer in the reopened epoch",
    );
    h2.anchor_current([0x57; 32]);
    let e2 = expect_refused(&h2.apply(&Transition::UnwindEpoch { epoch: 0 }), "unwinding a buried epoch");
    assert!(matches!(e2, LedgerError::UnwindUnknownEpoch), "got {e2:?}");
}

// ---------- WAL class (I10, I11) ----------

fn sample_records() -> Vec<WalRecord> {
    vec![
        WalRecord::PegInCredited {
            deposit_id: [1; 36],
            account: acct(1),
            asset: ASSET,
            amount: 10,
            exit_precommitment: Some(precommitment(acct(1), ASSET, [0xD0; 32])),
        },
        WalRecord::TransferApplied { from: acct(1), to: acct(2), asset: ASSET, amount: 3, nonce: 0 },
        WalRecord::ExitApplied { from: acct(1), asset: ASSET, amount: 7, nonce: 1, l1_destination: [0xD0; 32] },
        WalRecord::PegOutApplied { from: acct(2), asset: ASSET, amount: 2, nonce: 0, l1_destination: [0xD1; 32] },
        WalRecord::EpochAnchored { epoch: 0, state_commitment: [0x11; 32], payload_commitment: [0x12; 32], anchor_txid: [0x13; 32] },
        WalRecord::EpochUnwound { epoch: 0 },
        WalRecord::L1ExitImported { exit_id: [0xE9; 36], account: acct(1), asset: ASSET, amount: 10, l1_destination: [0xD0; 32], l1_height: 200 },
        WalRecord::PrivateUnshieldSettled { account: acct(1), asset: ASSET, amount: 4, nullifiers: [[4u8; 32], [5u8; 32]] },
    ]
}

#[test]
fn attack_wal_tags_unique_never_cross_decode() {
    let tags = WalRecord::all_tags();
    for i in 0..tags.len() {
        assert_ne!(tags[i], 0x00, "0x00 is reserved-invalid");
        for j in (i + 1)..tags.len() {
            assert_ne!(tags[i], tags[j], "two record kinds share tag {:#04x}", tags[i]);
        }
    }
    for rec in sample_records() {
        assert!(tags.contains(&rec.tag()), "{rec:?} has an unallocated tag");
        let bytes = match rec.encode() {
            Ok(b) => b,
            Err(e) => panic!("liveness: encoding {rec:?} must succeed, got {e:?}"),
        };
        // Frozen framing: length(u32 BE) || tag || payload || checksum.
        assert_eq!(bytes[4], rec.tag(), "encoded tag byte must be the allocated tag");
        let (back, used) = match WalRecord::decode(&bytes) {
            Ok(v) => v,
            Err(e) => panic!("liveness: decoding own encoding must succeed, got {e:?}"),
        };
        assert_eq!(used, bytes.len());
        assert_eq!(back, rec, "a record must replay as itself, never another kind");
        // Forging the tag byte to any other kind's tag must be refused,
        // never silently decoded as that other kind. Frozen precedence
        // ([743-F5]): the forged tag IS allocated, so decode proceeds to
        // the checksum/domain checks and fails there — a known-tag forgery
        // with a stale checksum is `WalChecksumMismatch`, never a record.
        for other in tags {
            if other == rec.tag() {
                continue;
            }
            let mut forged = bytes.clone();
            forged[4] = other;
            assert!(
                matches!(WalRecord::decode(&forged), Err(LedgerError::WalChecksumMismatch)),
                "record tagged {:#04x} re-tagged {:#04x} must fail as WalChecksumMismatch, not cross-decode",
                rec.tag(),
                other
            );
        }
        // Unknown tags fail closed with the frozen variant, checked
        // BEFORE the checksum: mutating the tag without recomputing the
        // checksum must still report WalUnknownTag, not a checksum error.
        // The reserved 0x07 (v1 standalone pre-commitment, [743-F3]) and
        // 0x00 are unknown for decode purposes.
        for bad_tag in [0x7Fu8, 0x07, 0x00] {
            let mut unknown = bytes.clone();
            unknown[4] = bad_tag;
            assert!(
                matches!(WalRecord::decode(&unknown), Err(LedgerError::WalUnknownTag(t)) if t == bad_tag),
                "tag {bad_tag:#04x} must be WalUnknownTag before any checksum check"
            );
        }
    }
}

#[test]
fn attack_wal_torn_tail_refuses_to_start() {
    let alice = acct(1);
    let recs = vec![
        WalRecord::PegInCredited { deposit_id: [3; 36], account: alice, asset: ASSET, amount: 64, exit_precommitment: None },
        WalRecord::TransferApplied { from: alice, to: acct(2), asset: ASSET, amount: 4, nonce: 0 },
    ];
    let mut wal_bytes = Vec::new();
    for r in &recs {
        match r.encode() {
            Ok(b) => wal_bytes.extend_from_slice(&b),
            Err(e) => panic!("liveness: encoding WAL records must succeed, got {e:?}"),
        }
    }
    // Liveness: the intact WAL replays to the produced state.
    let restored = match LedgerState::replay(&wal_bytes) {
        Ok(s) => s,
        Err(e) => panic!("liveness: replaying an intact WAL must succeed, got {e:?}"),
    };
    assert_eq!(restored.balance_of(&alice, ASSET), 60);
    assert_eq!(restored.reserve(ASSET), 64);

    // Torn tail: truncating the final record must refuse startup with a
    // typed error and yield NO state — partial state is never served.
    for cut in [1usize, 3, 8] {
        let torn = &wal_bytes[..wal_bytes.len() - cut];
        match LedgerState::replay(torn) {
            Err(LedgerError::WalTruncated) | Err(LedgerError::WalChecksumMismatch) => {}
            Err(e) => panic!("torn WAL (cut {cut}) must fail as WalTruncated/WalChecksumMismatch, got {e:?}"),
            Ok(_) => panic!("torn WAL (cut {cut}) replayed to a partial state — must refuse to start"),
        }
    }
    // Corrupted final payload: checksum must catch it.
    let mut corrupt = wal_bytes.clone();
    let last = corrupt.len() - 5;
    corrupt[last] ^= 0xFF;
    assert!(
        matches!(LedgerState::replay(&corrupt), Err(LedgerError::WalChecksumMismatch)),
        "a corrupted final record must be WalChecksumMismatch"
    );
}

// ---------- Slice A v2 amendments ([743-F3/F4/F5]) ----------

#[test]
fn attack_pegin_precommitment_single_wal_append_atomic() {
    let alice = acct(1);
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    let pre = precommitment(alice, ASSET, dest);
    // Liveness: the peg-in + pre-commitment succeed together.
    h.fund_with_precommitment(alice, ASSET, 100, 1, Some(pre.clone()));
    // Atomicity: exactly ONE record was appended, and it carries the
    // pre-commitment inline ([743-F3]) — a two-append implementation
    // leaves a persisted credit behind if the second append fails.
    assert_eq!(h.wal.records.len(), 1, "peg-in with pre-commitment must append exactly one WalRecord");
    assert!(
        matches!(
            &h.wal.records[0],
            WalRecord::PegInCredited { exit_precommitment: Some(p), .. } if *p == pre
        ),
        "the single record must carry the pre-commitment, got {:?}",
        h.wal.records[0]
    );
    // A peg-in through a failing WAL changes nothing: no credit, no
    // reserve, no spent deposit, no pre-commitment — and the same
    // deposit still credits cleanly once the WAL works.
    let bob = acct(2);
    let mut deposit_id = [0u8; 36];
    deposit_id[0] = 42;
    deposit_id[1] = 0xDE;
    let proof = deposit_proof(deposit_id, bob, ASSET, 25);
    h.deposits.confirmed.push(proof.clone());
    let t = Transition::PegInCredit { proof, exit_precommitment: Some(precommitment(bob, ASSET, dest)) };
    let e = expect_refused(&h.apply_with_failing_wal(&t), "peg-in whose WAL append fails");
    assert!(matches!(e, LedgerError::WalSinkFailed), "got {e:?}");
    assert_eq!(h.state.balance_of(&bob, ASSET), 0, "failed WAL append must not credit");
    assert_eq!(h.state.reserve(ASSET), 100, "failed WAL append must not move reserve");
    assert!(!h.state.deposit_already_credited(&deposit_id), "failed WAL append must not burn the deposit");
    assert!(h.state.exit_precommitment(&bob, ASSET).is_none(), "failed WAL append must not register");
    must_ok(&h.apply(&t), "the same peg-in once the WAL works again");
    assert_eq!(h.state.balance_of(&bob, ASSET), 25);
}

#[test]
fn attack_pegin_precommitment_mismatch_and_conflict_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 100, 1, Some(precommitment(alice, ASSET, dest)));
    // Pre-commitment naming another account (or asset) than the deposit
    // it rides on: refused, deposit not burned ([743-F3]).
    let mut deposit_id = [0u8; 36];
    deposit_id[0] = 5;
    deposit_id[1] = 0xDE;
    let proof = deposit_proof(deposit_id, alice, ASSET, 10);
    h.deposits.confirmed.push(proof.clone());
    let e = expect_refused(
        &h.apply(&Transition::PegInCredit {
            proof: proof.clone(),
            exit_precommitment: Some(precommitment(bob, ASSET, dest)),
        }),
        "pre-commitment for bob riding on alice's deposit",
    );
    assert!(matches!(e, LedgerError::ExitPrecommitmentMismatch), "got {e:?}");
    let e_asset = expect_refused(
        &h.apply(&Transition::PegInCredit {
            proof,
            exit_precommitment: Some(precommitment(alice, ASSET_B, dest)),
        }),
        "pre-commitment for another asset riding on this deposit",
    );
    assert!(matches!(e_asset, LedgerError::ExitPrecommitmentMismatch), "got {e_asset:?}");
    assert!(!h.state.deposit_already_credited(&deposit_id), "mismatch refusal must not burn the deposit");
    assert_eq!(h.state.balance_of(&alice, ASSET), 100);
    // Conflicting re-registration for the same (account, asset): refused.
    let mut deposit_id2 = [0u8; 36];
    deposit_id2[0] = 6;
    deposit_id2[1] = 0xDE;
    let proof2 = deposit_proof(deposit_id2, alice, ASSET, 10);
    h.deposits.confirmed.push(proof2.clone());
    let e2 = expect_refused(
        &h.apply(&Transition::PegInCredit {
            proof: proof2,
            exit_precommitment: Some(precommitment(alice, ASSET, [0xEE; 32])),
        }),
        "re-registering (alice, ASSET) with a different L1 destination",
    );
    assert!(matches!(e2, LedgerError::ExitPrecommitmentConflict), "got {e2:?}");
    // Identical re-registration is idempotent and admissible.
    let proof2 = deposit_proof(deposit_id2, alice, ASSET, 10);
    must_ok(
        &h.apply(&Transition::PegInCredit {
            proof: proof2,
            exit_precommitment: Some(precommitment(alice, ASSET, dest)),
        }),
        "idempotent re-registration with the identical pre-commitment",
    );
    assert_eq!(h.state.balance_of(&alice, ASSET), 110);
}

#[test]
fn attack_cross_network_signature_replay_refused() {
    let (alice, bob) = (acct(1), acct(2));
    let dest = [0xD0; 32];
    let mut h = Harness::new(); // mainnet state
    h.fund_with_precommitment(alice, ASSET, 100, 1, Some(precommitment(alice, ASSET, dest)));
    assert_eq!(h.state.network(), LedgerNetwork::Mainnet);
    // Signatures minted for any other network must not replay here.
    for other in [LedgerNetwork::Testnet, LedgerNetwork::Signet, LedgerNetwork::Regtest] {
        let e = expect_refused(
            &h.apply(&Transition::Transfer(signed_transfer_on(other, alice, bob, ASSET, 10, 0))),
            "transfer signed for another network replayed on mainnet",
        );
        assert!(matches!(e, LedgerError::BadSignature), "network {other:?}: got {e:?}");
        let e2 = expect_refused(
            &h.apply(&Transition::Exit(signed_exit_on(other, alice, ASSET, 10, 0, dest))),
            "exit signed for another network replayed on mainnet",
        );
        assert!(matches!(e2, LedgerError::BadSignature), "network {other:?}: got {e2:?}");
    }
    assert_eq!(h.state.nonce_of(&alice), 0, "cross-network replays must not consume the nonce");
    must_ok(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 10, 0))),
        "the same transfer signed for this network",
    );
}

#[test]
fn attack_exit_signature_not_valid_for_pegout() {
    let alice = acct(1);
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 100, 1, Some(precommitment(alice, ASSET, dest)));
    // An Exit-tagged (0x02) signature replayed as a PegOut must fail:
    // PegOut verifies the distinct 0x03 signing bytes ([743-F4]).
    let e = expect_refused(
        &h.apply(&Transition::PegOut(signed_exit(alice, ASSET, 40, 0, dest))),
        "Exit signature replayed into PegOut",
    );
    assert!(matches!(e, LedgerError::BadSignature), "got {e:?}");
    // And a PegOut-tagged signature replayed as an Exit must fail.
    let e2 = expect_refused(
        &h.apply(&Transition::Exit(signed_pegout(alice, ASSET, 40, 0, dest))),
        "PegOut signature replayed into Exit",
    );
    assert!(matches!(e2, LedgerError::BadSignature), "got {e2:?}");
    // Each in its own variant succeeds.
    must_ok(&h.apply(&Transition::PegOut(signed_pegout(alice, ASSET, 40, 0, dest))), "peg-out with a peg-out signature");
    must_ok(&h.apply(&Transition::Exit(signed_exit(alice, ASSET, 60, 1, dest))), "exit with an exit signature");
    assert_eq!(h.state.reserve(ASSET), 0);
}

#[test]
fn attack_wal_sink_failure_rolls_back_transfer() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    h.fund(alice, ASSET, 50, 1);
    let wal_len = h.wal.records.len();
    let e = expect_refused(
        &h.apply_with_failing_wal(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 20, 0))),
        "transfer whose WAL append fails",
    );
    assert!(matches!(e, LedgerError::WalSinkFailed), "got {e:?}");
    assert_eq!(h.state.balance_of(&alice, ASSET), 50, "failed WAL append must not debit");
    assert_eq!(h.state.balance_of(&bob, ASSET), 0, "failed WAL append must not credit");
    assert_eq!(h.state.nonce_of(&alice), 0, "failed WAL append must not consume the nonce");
    assert_eq!(h.wal.records.len(), wal_len);
    must_ok(
        &h.apply(&Transition::Transfer(signed_transfer(alice, bob, ASSET, 20, 0))),
        "the same transfer once the WAL works again",
    );
}

#[test]
fn attack_exit_without_precommitment_refused() {
    let alice = acct(1);
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund(alice, ASSET, 50, 1); // no pre-commitment registered
    let e = expect_refused(
        &h.apply(&Transition::Exit(signed_exit(alice, ASSET, 50, 0, dest))),
        "force-exit with no registered pre-commitment",
    );
    assert!(matches!(e, LedgerError::ExitNoPrecommitment), "got {e:?}");
    // The cooperative PegOut is the path for holders with none (spec §4).
    must_ok(&h.apply(&Transition::PegOut(signed_pegout(alice, ASSET, 50, 0, dest))), "peg-out without a pre-commitment");
    assert_eq!(h.state.reserve(ASSET), 0);
}

#[test]
fn attack_exit_destination_mismatch_refused() {
    let alice = acct(1);
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 50, 1, Some(precommitment(alice, ASSET, dest)));
    let e = expect_refused(
        &h.apply(&Transition::Exit(signed_exit(alice, ASSET, 50, 0, [0xEE; 32]))),
        "exit to a destination other than the pre-committed one",
    );
    assert!(matches!(e, LedgerError::ExitDestinationMismatch), "got {e:?}");
    must_ok(
        &h.apply(&Transition::Exit(signed_exit(alice, ASSET, 50, 0, dest))),
        "exit to the pre-committed destination",
    );
}

#[test]
fn attack_zero_amount_pegin_exit_pegout_refused() {
    let alice = acct(1);
    let dest = [0xD0; 32];
    let mut h = Harness::new();
    h.fund_with_precommitment(alice, ASSET, 50, 1, Some(precommitment(alice, ASSET, dest)));
    let e = expect_refused(
        &h.apply(&Transition::Exit(signed_exit(alice, ASSET, 0, 0, dest))),
        "zero-amount exit",
    );
    assert!(matches!(e, LedgerError::ZeroAmount), "got {e:?}");
    let e2 = expect_refused(
        &h.apply(&Transition::PegOut(signed_pegout(alice, ASSET, 0, 0, dest))),
        "zero-amount peg-out",
    );
    assert!(matches!(e2, LedgerError::ZeroAmount), "got {e2:?}");
    let mut deposit_id = [0u8; 36];
    deposit_id[0] = 8;
    deposit_id[1] = 0xDE;
    let proof = deposit_proof(deposit_id, alice, ASSET, 0);
    h.deposits.confirmed.push(proof.clone());
    let e3 = expect_refused(
        &h.apply(&Transition::PegInCredit { proof, exit_precommitment: None }),
        "zero-amount peg-in credit",
    );
    assert!(matches!(e3, LedgerError::ZeroAmount), "got {e3:?}");
    assert_eq!(h.state.nonce_of(&alice), 0, "refused zero exits must not consume the nonce");
    assert_eq!(h.state.reserve(ASSET), 50);
}

#[test]
fn attack_pegin_below_finality_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, ASSET, 10, 1); // liveness at the finality floor
    // A reorgable deposit (below MIN_L1_CONFIRMATIONS) never credits,
    // even when the verifier lists it: credits are final once admitted
    // and this crate has no deposit-debit transition (spec §4, [743-F5]).
    let mut deposit_id = [0u8; 36];
    deposit_id[0] = 11;
    deposit_id[1] = 0xDE;
    let mut proof = deposit_proof(deposit_id, alice, ASSET, 500);
    proof.l1_confirmations = MIN_L1_CONFIRMATIONS - 1;
    h.deposits.confirmed.push(proof.clone());
    let e = expect_refused(
        &h.apply(&Transition::PegInCredit { proof, exit_precommitment: None }),
        "peg-in credit below the L1 finality floor",
    );
    assert!(matches!(e, LedgerError::DepositUnconfirmed), "got {e:?}");
    assert_eq!(h.state.balance_of(&alice, ASSET), 10);
    assert!(!h.state.deposit_already_credited(&deposit_id), "below-finality refusal must not burn the deposit");
}

// ---------- boundary (I1) ----------

#[test]
fn no_public_mutation_bypasses_apply_transition() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::new();
    // Every pure read on a fresh state observes emptiness and changes none.
    assert_eq!(h.state.balance_of(&alice, ASSET), 0);
    assert_eq!(h.state.nonce_of(&alice), 0);
    assert_eq!(h.state.reserve(ASSET), 0);
    assert_eq!(h.state.total_balances(ASSET), 0);
    assert_eq!(h.state.current_epoch(), 0);
    assert!(h.state.exit_precommitment(&alice, ASSET).is_none());
    assert!(!h.state.deposit_already_credited(&[0u8; 36]));

    // State changes exactly once here — through apply_transition.
    h.fund(alice, ASSET, 33, 1);
    assert_eq!(h.state.balance_of(&alice, ASSET), 33, "apply_transition must actually mutate (non-vacuous boundary)");

    // Hammer every other public method; none may move a balance, a nonce,
    // reserve, the epoch, or append to the WAL. `LedgerState`'s fields are
    // private and this external test crate names the complete public
    // surface it can reach — `apply_transition` is the only `&mut self`
    // entry on it, so any future bypass must first widen this list in
    // review (and break this test's snapshot equality when exercised).
    let before = h.snapshot(&[alice, bob]);
    let wal_len = h.wal.records.len();
    let _ = h.state.balance_of(&alice, ASSET);
    let _ = h.state.nonce_of(&alice);
    let _ = h.state.reserve(ASSET);
    let _ = h.state.total_balances(ASSET);
    let _ = h.state.current_epoch();
    let _ = h.state.exit_precommitment(&alice, ASSET);
    let _ = h.state.deposit_already_credited(&[1u8; 36]);
    let _ = h.state.state_commitment();
    let _ = h.state.payload_status(0, &FakeOracle { available: true });
    let _ = h.state.network();
    let _ = h.state.l1_exit_already_imported(&[0u8; 36]);
    let _ = LedgerState::replay(&[]);
    let _ = LedgerState::replay_for_network(&[], LedgerNetwork::Regtest);
    assert_eq!(h.snapshot(&[alice, bob]), before, "a public read mutated balances/nonces");
    assert_eq!(h.state.reserve(ASSET), 33, "a public read mutated reserve");
    assert_eq!(h.wal.records.len(), wal_len, "a public read appended to the WAL");
}

#[test]
fn attack_replay_exit_without_precommitment_refused() {
    let alice = acct(1);
    let mut wal = WalRecord::PegInCredited {
        deposit_id: [3u8; 36],
        account: alice,
        asset: ASSET,
        amount: 100,
        exit_precommitment: None,
    }
    .encode()
    .unwrap();
    wal.extend_from_slice(
        &WalRecord::ExitApplied {
            from: alice,
            asset: ASSET,
            amount: 100,
            nonce: 0,
            l1_destination: [0xEE; 32],
        }
        .encode()
        .unwrap(),
    );
    assert!(
        matches!(
            LedgerState::replay(&wal),
            Err(LedgerError::ExitNoPrecommitment)
        ),
        "replayed ExitApplied without a precommitment must refuse"
    );
}

#[test]
fn attack_replay_l1_exit_without_precommitment_refused() {
    let alice = acct(1);
    let mut wal = WalRecord::PegInCredited {
        deposit_id: [3u8; 36],
        account: alice,
        asset: ASSET,
        amount: 100,
        exit_precommitment: None,
    }
    .encode()
    .unwrap();
    wal.extend_from_slice(
        &WalRecord::L1ExitImported {
            exit_id: [9u8; 36],
            account: alice,
            asset: ASSET,
            amount: 100,
            l1_destination: [0xEE; 32],
            l1_height: 200,
        }
        .encode()
        .unwrap(),
    );
    assert!(
        matches!(
            LedgerState::replay(&wal),
            Err(LedgerError::ExitNoPrecommitment)
        ),
        "replayed L1ExitImported without a precommitment must refuse"
    );
}

#[test]
fn attack_wal_noncanonical_zero_padding_refused() {
    use mastercoin_ledger_core::PrivateDeltaMode;
    let rec = WalRecord::PrivateTransferApplied {
        asset: ASSET,
        mode: PrivateDeltaMode::Transfer,
        delta_amount: 0,
        bound_account: None,
        merkle_root: [1u8; 32],
        nullifiers: [[2u8; 32], [3u8; 32]],
        new_commitments: [[4u8; 32], [5u8; 32]],
        shield_nonce: None,
        new_merkle_root: [6u8; 32],
        proof_sha256: [7u8; 32],
    };
    let mut bytes = rec.encode().unwrap();
    // First bound-account padding byte (framing 4 + tag/payload offsets).
    bytes[20] = 0xFF;
    // Recompute the FNV-1a-32 checksum over tag+payload.
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let mut h: u32 = 0x811c_9dc5;
    for &b in &bytes[4..4 + len] {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    bytes[4 + len..4 + len + 4].copy_from_slice(&h.to_be_bytes());
    assert!(
        WalRecord::decode(&bytes).is_err(),
        "non-zero reserved padding must not decode as the canonical record"
    );
}

#[test]
fn attack_wal_batch_noncanonical_zero_padding_refused() {
    use mastercoin_ledger_core::wal::WalBatchEntry;
    use mastercoin_ledger_core::PrivateDeltaMode;
    let rec = WalRecord::PrivateBatchApplied {
        roots: vec![[1u8; 32]],
        entries: vec![WalBatchEntry {
            asset: ASSET,
            mode: PrivateDeltaMode::Transfer,
            delta_amount: 0,
            bound_account: None,
            root_idx: 0,
            nullifiers: [[2u8; 32], [3u8; 32]],
            new_commitments: [[4u8; 32], [5u8; 32]],
            shield_nonce: None,
        }],
        new_merkle_root: [6u8; 32],
        proof_sha256: [7u8; 32],
    };
    let canonical = rec.encode().unwrap();
    // Liveness: the canonical (zero-padded) record decodes to itself.
    assert_eq!(WalRecord::decode(&canonical).unwrap().0, rec);
    // Framed layout for 1 root / 1 entry: len(4) tag(1) domain(1)
    // root_count(1) root(32) entry_count(2) asset(4) mode(1) delta(8)
    // bound_flag@54 bound_bytes@55..88 root_idx@88 nullifiers(64)
    // commitments(64) nonce_flag@217 nonce_value@218..226.
    assert_eq!(canonical[54], 0, "bound flag offset");
    assert!(canonical[55..88].iter().all(|&b| b == 0));
    assert_eq!(canonical[217], 0, "nonce flag offset");
    assert!(canonical[218..226].iter().all(|&b| b == 0));
    let resealed = |mut bytes: Vec<u8>, offset: usize| -> Vec<u8> {
        bytes[offset] = 0xFF;
        // Recompute the FNV-1a-32 checksum over tag+payload.
        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let mut h: u32 = 0x811c_9dc5;
        for &b in &bytes[4..4 + len] {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        bytes[4 + len..4 + len + 4].copy_from_slice(&h.to_be_bytes());
        bytes
    };
    assert!(
        matches!(
            WalRecord::decode(&resealed(canonical.clone(), 55)),
            Err(LedgerError::WalChecksumMismatch)
        ),
        "batch bound-account zero-flag with nonzero padding must not decode"
    );
    assert!(
        matches!(
            WalRecord::decode(&resealed(canonical, 225)),
            Err(LedgerError::WalChecksumMismatch)
        ),
        "batch shield-nonce zero-flag with nonzero padding must not decode"
    );
}


