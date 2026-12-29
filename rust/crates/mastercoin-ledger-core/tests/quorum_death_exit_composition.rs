//! Composition checks for #306: one spent fact, one writer, unilateral exit.
//!
//! Transition map (this crate):
//! - Consume private notes: `PrivateTransfer` in Transfer/Unshield mode,
//!   and `apply_private_batch` entries of those modes. Shield also inserts
//!   its dummy input nullifiers into the same `LedgerState` set.
//! - Public exits: `Exit` (pre-committed force exit), `PegOut` (cooperative
//!   release), `ImportL1Exit` (confirmed L1 force-exit import). These burn
//!   transparent balance only.
//! - Private exit: `Unshield`, which spends note nullifiers and credits a
//!   transparent account. `settle_private_unshield` then burns that credit
//!   when the L1 host settles on transparent tallies.
//!
//! Every private spend writes `LedgerState.nullifiers`. Public exits never
//! open a second spent-note registry. These tests drive the real
//! `LedgerState` through both orderings, replay, and WAL failure.

use mastercoin_ledger_core::wal::WalRecord;
use mastercoin_ledger_core::{
    extract_private_pool_sync_from_wal, shield_signing_bytes, AccountId, DepositId, DepositProof,
    DepositVerifier, ExitPrecommitment, ExitRequest, L1ExitProof, L1ExitVerifier, LedgerError,
    LedgerNetwork, LedgerState, PrivateBatchEntry, PrivateBatchVerifier, PrivateDeltaMode,
    PrivateProofVerifier, PrivateTransfer, PrivateTransferBatch, PrivateTransferStatement,
    ShieldAuth, Signature, SignatureVerifier, SignedExit, SignedTransfer, Transfer, Transition,
    WalSink, BABY_BEAR_P, MIN_L1_CONFIRMATIONS,
};

const ASSET: u32 = 1; // MSC (Mastercoin), Property ID 1
const NET: LedgerNetwork = LedgerNetwork::Mainnet;
const DEST: [u8; 32] = [0xD0; 32];

fn acct(seed: u8) -> AccountId {
    let mut a = [seed; 33];
    a[0] = 0x02;
    a
}

fn digest(seed: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8u32 {
        let w = seed.wrapping_mul(1000).wrapping_add(i * 17 + 3) % (BABY_BEAR_P - 1);
        out[(i * 4) as usize..(i * 4 + 4) as usize].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn must_ok(r: &Result<impl Sized, LedgerError>, what: &str) {
    if let Err(e) = r {
        panic!("liveness: {what} must succeed, got {e:?}");
    }
}

fn fake_sign(account: &AccountId, message: &[u8]) -> Signature {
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

struct FakeDeposits {
    confirmed: Vec<DepositProof>,
}
impl DepositVerifier for FakeDeposits {
    fn verify_deposit(&self, proof: &DepositProof) -> Result<(), LedgerError> {
        if self.confirmed.iter().any(|d| d == proof) {
            Ok(())
        } else {
            Err(LedgerError::DepositUnconfirmed)
        }
    }
}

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
impl VecWal {
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for r in &self.records {
            out.extend_from_slice(&r.encode().expect("encode WAL record"));
        }
        out
    }
}

struct FailingWal;
impl WalSink for FailingWal {
    fn append(&mut self, _record: &WalRecord) -> Result<(), LedgerError> {
        Err(LedgerError::WalSinkFailed)
    }
}

fn mock_word(d: &[u8; 32], i: usize) -> u32 {
    u32::from_be_bytes([d[i * 4], d[i * 4 + 1], d[i * 4 + 2], d[i * 4 + 3]])
}

fn mock_hash(network: LedgerNetwork, level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        let mut v = mock_word(left, i).wrapping_mul(0x9E37_79B1)
            ^ mock_word(right, i).wrapping_mul(0x85EB_CA6B)
            ^ (u32::from(level) + 1).wrapping_mul(0x27D4_EB2F)
            ^ u32::from(network.tag_byte()).wrapping_mul(0x1656_67B1)
            ^ (i as u32).wrapping_mul(0x9E37_79B9);
        v ^= v >> 16;
        let w = v % BABY_BEAR_P;
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn statement_bytes(out: &mut Vec<u8>, st: &PrivateTransferStatement) {
    out.extend_from_slice(&st.asset.to_be_bytes());
    out.push(st.mode.tag_byte());
    out.extend_from_slice(&st.delta_amount.to_be_bytes());
    match &st.bound_account {
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 33]);
        }
        Some(a) => {
            out.push(1);
            out.extend_from_slice(a);
        }
    }
    out.extend_from_slice(&st.merkle_root);
    out.extend_from_slice(&st.nullifiers[0]);
    out.extend_from_slice(&st.nullifiers[1]);
    out.extend_from_slice(&st.new_commitments[0]);
    out.extend_from_slice(&st.new_commitments[1]);
}

fn fold_proof(prefix: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut fold = [0u8; 32];
    for (j, b) in bytes.iter().enumerate() {
        fold[j % 32] ^= b ^ (j as u8).wrapping_mul(7);
    }
    let mut out = prefix.to_vec();
    out.extend_from_slice(&fold);
    out
}

fn expected_proof(network: LedgerNetwork, st: &PrivateTransferStatement) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.push(network.tag_byte());
    bytes.extend_from_slice(&network.chain_id().to_be_bytes());
    statement_bytes(&mut bytes, st);
    fold_proof(b"MOCKSTARK1", &bytes)
}

fn expected_batch_proof(
    network: LedgerNetwork,
    roots: &[[u8; 32]],
    statements: &[PrivateTransferStatement],
) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.push(network.tag_byte());
    bytes.extend_from_slice(&network.chain_id().to_be_bytes());
    bytes.extend_from_slice(&(roots.len() as u64).to_be_bytes());
    for r in roots {
        bytes.extend_from_slice(r);
    }
    bytes.extend_from_slice(&(statements.len() as u64).to_be_bytes());
    for st in statements {
        statement_bytes(&mut bytes, st);
    }
    fold_proof(b"MOCKBATCH1", &bytes)
}

struct MockVerifier;
impl PrivateProofVerifier for MockVerifier {
    fn empty_merkle_root(&self, network: LedgerNetwork) -> [u8; 32] {
        let mut cur = [0u8; 32];
        for lvl in 0..20u8 {
            cur = mock_hash(network, lvl, &cur, &cur);
        }
        cur
    }
    fn hash_merkle_node(
        &self,
        network: LedgerNetwork,
        level: u8,
        left: &[u8; 32],
        right: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError> {
        Ok(mock_hash(network, level, left, right))
    }
    fn verify_private_transfer(
        &self,
        network: LedgerNetwork,
        statement: &PrivateTransferStatement,
        stark_proof: &[u8],
    ) -> Result<(), LedgerError> {
        if stark_proof == expected_proof(network, statement) {
            Ok(())
        } else {
            Err(LedgerError::InvalidStarkProof)
        }
    }
}
impl PrivateBatchVerifier for MockVerifier {
    fn verify_private_batch(
        &self,
        network: LedgerNetwork,
        roots: &[[u8; 32]],
        statements: &[PrivateTransferStatement],
        stark_proof: &[u8],
    ) -> Result<(), LedgerError> {
        if stark_proof == expected_batch_proof(network, roots, statements) {
            Ok(())
        } else {
            Err(LedgerError::InvalidStarkProof)
        }
    }
}

fn precommitment(account: AccountId) -> ExitPrecommitment {
    ExitPrecommitment {
        account,
        asset: ASSET,
        l1_destination: DEST,
        exit_template_hash: [0x41; 32],
    }
}

fn signed_transfer(from: AccountId, to: AccountId, amount: u64, nonce: u64) -> SignedTransfer {
    let t = Transfer {
        from,
        to,
        asset: ASSET,
        amount,
        nonce,
    };
    let signature = fake_sign(&from, &t.signing_bytes(NET));
    SignedTransfer {
        transfer: t,
        signature,
    }
}

fn signed_exit(from: AccountId, amount: u64, nonce: u64, dest: [u8; 32]) -> SignedExit {
    let e = ExitRequest {
        from,
        asset: ASSET,
        amount,
        nonce,
        l1_destination: dest,
    };
    let signature = fake_sign(&from, &e.signing_bytes(NET));
    SignedExit { exit: e, signature }
}

fn signed_pegout(from: AccountId, amount: u64, nonce: u64, dest: [u8; 32]) -> SignedExit {
    let e = ExitRequest {
        from,
        asset: ASSET,
        amount,
        nonce,
        l1_destination: dest,
    };
    let signature = fake_sign(&from, &e.pegout_signing_bytes(NET));
    SignedExit { exit: e, signature }
}

fn l1_exit_proof(account: AccountId, amount: u64, salt: u8) -> L1ExitProof {
    let mut exit_id = [0u8; 36];
    exit_id[0] = salt;
    exit_id[1] = 0xE1;
    L1ExitProof {
        exit_id,
        account,
        asset: ASSET,
        amount,
        l1_destination: DEST,
        l1_height: 200,
        l1_confirmations: MIN_L1_CONFIRMATIONS,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Snap {
    commitment: [u8; 32],
    alice: u64,
    bob: u64,
    reserve: u64,
    supply: u64,
    notes: u64,
    nonce: u64,
    wal_len: usize,
}

struct Harness {
    state: LedgerState,
    deposits: FakeDeposits,
    l1_exits: FakeL1Exits,
    wal: VecWal,
}

impl Harness {
    fn new() -> Self {
        Harness {
            state: LedgerState::with_network(NET),
            deposits: FakeDeposits {
                confirmed: Vec::new(),
            },
            l1_exits: FakeL1Exits::default(),
            wal: VecWal::default(),
        }
    }

    fn apply(
        &mut self,
        t: &Transition,
    ) -> Result<mastercoin_ledger_core::TransitionReceipt, LedgerError> {
        self.state.apply_transition(
            t,
            &FakeVerifier,
            &self.deposits,
            &self.l1_exits,
            &mut self.wal,
        )
    }

    fn apply_private(
        &mut self,
        t: &Transition,
    ) -> Result<mastercoin_ledger_core::TransitionReceipt, LedgerError> {
        self.state.apply_transition_with_private(
            t,
            &FakeVerifier,
            &self.deposits,
            &self.l1_exits,
            &MockVerifier,
            &mut self.wal,
        )
    }

    fn apply_private_failing(
        &mut self,
        t: &Transition,
    ) -> Result<mastercoin_ledger_core::TransitionReceipt, LedgerError> {
        self.state.apply_transition_with_private(
            t,
            &FakeVerifier,
            &self.deposits,
            &self.l1_exits,
            &MockVerifier,
            &mut FailingWal,
        )
    }

    fn apply_failing(
        &mut self,
        t: &Transition,
    ) -> Result<mastercoin_ledger_core::TransitionReceipt, LedgerError> {
        self.state.apply_transition(
            t,
            &FakeVerifier,
            &self.deposits,
            &self.l1_exits,
            &mut FailingWal,
        )
    }

    fn fund(&mut self, account: AccountId, amount: u64, salt: u8, pre: Option<ExitPrecommitment>) {
        let mut deposit_id: DepositId = [0u8; 36];
        deposit_id[0] = salt;
        deposit_id[1] = 0xDE;
        let proof = DepositProof {
            deposit_id,
            account,
            asset: ASSET,
            amount,
            l1_height: 100,
            l1_confirmations: MIN_L1_CONFIRMATIONS,
        };
        self.deposits.confirmed.push(proof.clone());
        let r = self.apply(&Transition::PegInCredit {
            proof,
            exit_precommitment: pre,
        });
        must_ok(&r, "peg-in credit against a confirmed deposit");
    }

    fn root(&self) -> [u8; 32] {
        self.state
            .current_note_root()
            .unwrap_or_else(|| MockVerifier.empty_merkle_root(NET))
    }

    fn statement(
        &self,
        mode: PrivateDeltaMode,
        delta: u64,
        bound: Option<AccountId>,
        nf_seed: u32,
        cm_seed: u32,
    ) -> PrivateTransferStatement {
        PrivateTransferStatement {
            asset: ASSET,
            mode,
            delta_amount: delta,
            bound_account: bound,
            merkle_root: self.root(),
            nullifiers: [digest(nf_seed), digest(nf_seed + 10_000)],
            new_commitments: [digest(cm_seed), digest(cm_seed + 10_000)],
        }
    }

    fn shield_tx(&self, from: AccountId, amount: u64, nonce: u64, nf: u32, cm: u32) -> Transition {
        let st = self.statement(PrivateDeltaMode::Shield, amount, Some(from), nf, cm);
        let sig = fake_sign(
            &from,
            &shield_signing_bytes(NET, &from, ASSET, amount, nonce, &st.new_commitments),
        );
        Transition::PrivateTransfer(PrivateTransfer {
            stark_proof: expected_proof(NET, &st),
            statement: st,
            shield_auth: Some(ShieldAuth {
                from,
                nonce,
                signature: sig,
            }),
            encrypted_memos: Vec::new(),
        })
    }

    fn transfer_tx(&self, nf: u32, cm: u32) -> Transition {
        let st = self.statement(PrivateDeltaMode::Transfer, 0, None, nf, cm);
        Transition::PrivateTransfer(PrivateTransfer {
            stark_proof: expected_proof(NET, &st),
            statement: st,
            shield_auth: None,
            encrypted_memos: Vec::new(),
        })
    }

    fn unshield_tx(&self, to: AccountId, amount: u64, nf: u32, cm: u32) -> Transition {
        let st = self.statement(PrivateDeltaMode::Unshield, amount, Some(to), nf, cm);
        Transition::PrivateTransfer(PrivateTransfer {
            stark_proof: expected_proof(NET, &st),
            statement: st,
            shield_auth: None,
            encrypted_memos: Vec::new(),
        })
    }

    fn shield(&mut self, from: AccountId, amount: u64, nonce: u64, nf: u32, cm: u32) {
        let t = self.shield_tx(from, amount, nonce, nf, cm);
        must_ok(&self.apply_private(&t), "valid shield");
    }

    fn snap(&self, alice: AccountId, bob: AccountId) -> Snap {
        Snap {
            commitment: self.state.state_commitment().expect("state commitment"),
            alice: self.state.balance_of(&alice, ASSET),
            bob: self.state.balance_of(&bob, ASSET),
            reserve: self.state.reserve(ASSET),
            supply: self.state.shielded_supply(ASSET),
            notes: self.state.note_count(),
            nonce: self.state.nonce_of(&alice),
            wal_len: self.wal.records.len(),
        }
    }

    fn assert_conservation(&self) {
        assert_eq!(
            self.state.total_balances(ASSET) + self.state.shielded_supply(ASSET),
            self.state.reserve(ASSET),
            "transparent balances plus shielded supply must equal reserve"
        );
    }

    fn replay(&self) -> LedgerState {
        LedgerState::replay_for_network_with_private(&self.wal.bytes(), NET, &MockVerifier)
            .expect("WAL replay with private verifier")
    }
}

fn as_private(t: &Transition) -> PrivateTransfer {
    match t {
        Transition::PrivateTransfer(pt) => pt.clone(),
        other => panic!("expected PrivateTransfer, got {other:?}"),
    }
}

fn retry_unshield(h: &Harness, original: &Transition, cm: u32) -> Transition {
    let mut pt = as_private(original);
    pt.statement.merkle_root = h.root();
    pt.statement.new_commitments = [digest(cm), digest(cm + 10_000)];
    pt.stark_proof = expected_proof(NET, &pt.statement);
    Transition::PrivateTransfer(pt)
}

#[test]
fn transfer_then_exit_and_exit_then_transfer_both_spend_once() {
    let (alice, bob) = (acct(1), acct(2));

    // Order A: transfer first, then exit the remainder.
    let mut a = Harness::new();
    a.fund(alice, 100, 1, Some(precommitment(alice)));
    must_ok(
        &a.apply(&Transition::Transfer(signed_transfer(alice, bob, 40, 0))),
        "transfer 40 to bob",
    );
    must_ok(
        &a.apply(&Transition::Exit(signed_exit(alice, 60, 1, DEST))),
        "unilateral exit of the remaining 60",
    );
    assert_eq!(a.state.balance_of(&alice, ASSET), 0);
    assert_eq!(a.state.balance_of(&bob, ASSET), 40);
    let stale = a.apply(&Transition::Exit(signed_exit(alice, 40, 2, DEST)));
    assert!(
        matches!(stale, Err(LedgerError::InsufficientBalance)),
        "exit after the balance moved must refuse, got {stale:?}"
    );
    a.assert_conservation();

    // Order B: exit first, then transfer the remainder.
    let mut b = Harness::new();
    b.fund(alice, 100, 1, Some(precommitment(alice)));
    must_ok(
        &b.apply(&Transition::Exit(signed_exit(alice, 60, 0, DEST))),
        "unilateral exit of 60",
    );
    must_ok(
        &b.apply(&Transition::Transfer(signed_transfer(alice, bob, 40, 1))),
        "transfer of the remaining 40",
    );
    assert_eq!(b.state.balance_of(&alice, ASSET), 0);
    assert_eq!(b.state.balance_of(&bob, ASSET), 40);
    let replayed_exit = b.apply(&Transition::Exit(signed_exit(alice, 60, 2, DEST)));
    assert!(
        matches!(replayed_exit, Err(LedgerError::InsufficientBalance)),
        "second exit of already-exited value must refuse, got {replayed_exit:?}"
    );
    b.assert_conservation();
}

#[test]
fn private_spend_then_exit_and_exit_remainder_then_private_spend() {
    let alice = acct(1);

    // Order A: shield, private transfer, unshield, then public exit.
    let mut a = Harness::new();
    a.fund(alice, 100, 1, Some(precommitment(alice)));
    a.shield(alice, 40, 0, 100, 200);
    let spend = a.transfer_tx(300, 400);
    must_ok(
        &a.apply_private(&spend),
        "private spend of the shielded notes",
    );
    let spent_nf = as_private(&spend).statement.nullifiers[0];
    assert!(a.state.nullifier_spent(&spent_nf));
    let unshield = a.unshield_tx(alice, 40, 500, 600);
    must_ok(&a.apply_private(&unshield), "unshield after private spend");
    let unshield_nf = as_private(&unshield).statement.nullifiers[0];
    assert!(a.state.nullifier_spent(&unshield_nf));
    must_ok(
        &a.apply(&Transition::Exit(signed_exit(alice, 100, 1, DEST))),
        "exit of the restored transparent balance",
    );
    let respend = retry_unshield(&a, &unshield, 700);
    let r = a.apply_private(&respend);
    assert!(
        matches!(r, Err(LedgerError::NullifierAlreadySpent)),
        "notes spent by unshield must stay spent after the public exit, got {r:?}"
    );
    a.assert_conservation();

    // Order B: shield, exit the transparent remainder, then private spend.
    let mut b = Harness::new();
    b.fund(alice, 100, 1, Some(precommitment(alice)));
    b.shield(alice, 40, 0, 100, 200);
    must_ok(
        &b.apply(&Transition::Exit(signed_exit(alice, 60, 1, DEST))),
        "exit of the transparent remainder while notes stay live",
    );
    assert_eq!(b.state.balance_of(&alice, ASSET), 0);
    assert_eq!(b.state.shielded_supply(ASSET), 40);
    let spend_b = b.transfer_tx(300, 400);
    must_ok(
        &b.apply_private(&spend_b),
        "private spend after the public exit",
    );
    let unshield_b = b.unshield_tx(alice, 40, 500, 600);
    must_ok(
        &b.apply_private(&unshield_b),
        "unshield after public exit of the transparent remainder",
    );
    assert_eq!(b.state.balance_of(&alice, ASSET), 40);
    must_ok(
        &b.apply(&Transition::Exit(signed_exit(alice, 40, 2, DEST))),
        "exit of the unshielded credit",
    );
    let respend_b = retry_unshield(&b, &unshield_b, 800);
    let r = b.apply_private(&respend_b);
    assert!(
        matches!(r, Err(LedgerError::NullifierAlreadySpent)),
        "unshield nullifiers must stay spent after the later exit, got {r:?}"
    );
    b.assert_conservation();
}

#[test]
fn shield_full_balance_blocks_public_exit_and_unshield_still_releases() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 80, 1, Some(precommitment(alice)));
    h.shield(alice, 80, 0, 110, 210);
    assert_eq!(h.state.balance_of(&alice, ASSET), 0);
    assert_eq!(h.state.shielded_supply(ASSET), 80);

    let public_exit = h.apply(&Transition::Exit(signed_exit(alice, 80, 1, DEST)));
    assert!(
        matches!(public_exit, Err(LedgerError::InsufficientBalance)),
        "public exit cannot burn shielded value, got {public_exit:?}"
    );
    let proof = l1_exit_proof(alice, 80, 3);
    h.l1_exits.confirmed.push(proof.clone());
    let imported = h.apply(&Transition::ImportL1Exit { proof });
    assert!(
        matches!(imported, Err(LedgerError::InsufficientBalance)),
        "L1 exit import cannot burn shielded value, got {imported:?}"
    );

    // Private exit needs the holder's proof only. No operator signature.
    let unshield = h.unshield_tx(alice, 80, 310, 410);
    must_ok(
        &h.apply_private(&unshield),
        "unilateral unshield of the full shielded balance",
    );
    assert_eq!(h.state.shielded_supply(ASSET), 0);
    assert_eq!(h.state.balance_of(&alice, ASSET), 80);
    must_ok(
        &h.apply(&Transition::Exit(signed_exit(alice, 80, 1, DEST))),
        "public exit of the unshielded credit",
    );
    h.assert_conservation();
}

#[test]
fn duplicate_exit_without_precommitment_and_wrong_destination_refuse() {
    let alice = acct(1);

    let mut missing = Harness::new();
    missing.fund(alice, 50, 1, None);
    let before = missing.snap(alice, acct(2));
    let r = missing.apply(&Transition::Exit(signed_exit(alice, 50, 0, DEST)));
    assert!(
        matches!(r, Err(LedgerError::ExitNoPrecommitment)),
        "exit without a precommitment must refuse, got {r:?}"
    );
    assert_eq!(missing.snap(alice, acct(2)), before);
    must_ok(
        &missing.apply(&Transition::PegOut(signed_pegout(alice, 50, 0, DEST))),
        "cooperative peg-out remains available without a precommitment",
    );

    let mut wrong = Harness::new();
    wrong.fund(alice, 50, 2, Some(precommitment(alice)));
    let before = wrong.snap(alice, acct(2));
    let r = wrong.apply(&Transition::Exit(signed_exit(alice, 50, 0, [0xEE; 32])));
    assert!(
        matches!(r, Err(LedgerError::ExitDestinationMismatch)),
        "exit to a destination other than the precommitment must refuse, got {r:?}"
    );
    assert_eq!(wrong.snap(alice, acct(2)), before);
    must_ok(
        &wrong.apply(&Transition::Exit(signed_exit(alice, 50, 0, DEST))),
        "exit to the precommitted destination",
    );
    let dup = wrong.apply(&Transition::Exit(signed_exit(alice, 50, 1, DEST)));
    assert!(
        matches!(dup, Err(LedgerError::InsufficientBalance)),
        "duplicate exit must refuse, got {dup:?}"
    );
    assert_eq!(wrong.state.reserve(ASSET), 0);
}

#[test]
fn unilateral_exit_and_unshield_need_no_operator_or_quorum() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 70, 1, Some(precommitment(alice)));
    h.shield(alice, 30, 0, 120, 220);

    // Unshield carries no ShieldAuth and consults no L1ExitVerifier.
    let unshield = h.unshield_tx(alice, 30, 320, 420);
    assert!(as_private(&unshield).shield_auth.is_none());
    must_ok(
        &h.apply_private(&unshield),
        "unshield with holder proof only",
    );

    // Exit carries only the holder signature. ImportL1Exit is unused.
    must_ok(
        &h.apply(&Transition::Exit(signed_exit(alice, 70, 1, DEST))),
        "force-exit with holder signature and precommitment only",
    );
    assert_eq!(h.state.balance_of(&alice, ASSET), 0);
    assert_eq!(h.state.reserve(ASSET), 0);
    assert!(!h.state.l1_exit_already_imported(&[0u8; 36]));
    h.assert_conservation();
}

#[test]
fn replay_after_mixed_exit_and_private_spend_matches_commitments() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, Some(precommitment(alice)));
    h.shield(alice, 40, 0, 130, 230);
    let spend = h.transfer_tx(330, 430);
    must_ok(&h.apply_private(&spend), "private spend");
    must_ok(
        &h.apply(&Transition::Exit(signed_exit(alice, 60, 1, DEST))),
        "exit of the transparent remainder",
    );
    let unshield = h.unshield_tx(alice, 40, 530, 630);
    must_ok(&h.apply_private(&unshield), "unshield after exit");
    let live = h.state.state_commitment().expect("live commitment");
    let spent = [
        as_private(&spend).statement.nullifiers,
        as_private(&unshield).statement.nullifiers,
        as_private(&h.shield_tx(alice, 40, 0, 130, 230))
            .statement
            .nullifiers,
    ];

    let mut restored = h.replay();
    assert_eq!(
        restored.state_commitment().expect("replayed commitment"),
        live,
        "replay must reproduce the live state commitment"
    );
    assert_eq!(
        restored.balance_of(&alice, ASSET),
        h.state.balance_of(&alice, ASSET)
    );
    assert_eq!(restored.reserve(ASSET), h.state.reserve(ASSET));
    assert_eq!(
        restored.shielded_supply(ASSET),
        h.state.shielded_supply(ASSET)
    );
    for pair in spent {
        assert!(restored.nullifier_spent(&pair[0]));
        assert!(restored.nullifier_spent(&pair[1]));
        assert!(h.state.nullifier_spent(&pair[0]));
    }

    let respend = retry_unshield(&h, &unshield, 730);
    let mut sink = VecWal::default();
    let r = restored.apply_transition_with_private(
        &respend,
        &FakeVerifier,
        &FakeDeposits {
            confirmed: Vec::new(),
        },
        &FakeL1Exits::default(),
        &MockVerifier,
        &mut sink,
    );
    assert!(
        matches!(r, Err(LedgerError::NullifierAlreadySpent)),
        "replayed state must refuse a second spend of the exited notes, got {r:?}"
    );
    assert!(sink.records.is_empty());

    let sync = extract_private_pool_sync_from_wal(&h.wal.bytes()).expect("WAL sync extract");
    for pair in spent {
        assert!(sync.spent_nullifiers.contains(&pair[0]));
        assert!(sync.spent_nullifiers.contains(&pair[1]));
        assert_eq!(
            sync.spent_nullifiers.contains(&pair[0]),
            restored.nullifier_spent(&pair[0])
        );
    }
}

#[test]
fn wal_failure_on_unshield_or_exit_accepts_no_partial_spend() {
    let alice = acct(1);
    let bob = acct(2);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, Some(precommitment(alice)));
    h.shield(alice, 40, 0, 140, 240);
    let unshield = h.unshield_tx(alice, 40, 340, 440);
    let nf = as_private(&unshield).statement.nullifiers[0];

    let before = h.snap(alice, bob);
    let r = h.apply_private_failing(&unshield);
    assert!(matches!(r, Err(LedgerError::WalSinkFailed)), "got {r:?}");
    assert_eq!(
        h.snap(alice, bob),
        before,
        "failed unshield WAL must change nothing"
    );
    assert!(
        !h.state.nullifier_spent(&nf),
        "failed unshield must not mark notes spent"
    );
    assert_eq!(h.state.shielded_supply(ASSET), 40);

    must_ok(
        &h.apply_private(&unshield),
        "same unshield once the WAL works",
    );
    assert!(h.state.nullifier_spent(&nf));
    assert_eq!(h.state.balance_of(&alice, ASSET), 100);

    let before_exit = h.snap(alice, bob);
    let exit = Transition::Exit(signed_exit(alice, 100, 1, DEST));
    let r = h.apply_failing(&exit);
    assert!(matches!(r, Err(LedgerError::WalSinkFailed)), "got {r:?}");
    assert_eq!(
        h.snap(alice, bob),
        before_exit,
        "failed exit WAL must change nothing"
    );
    assert!(
        h.state.nullifier_spent(&nf),
        "failed exit must not resurrect spent notes"
    );
    assert_eq!(h.state.balance_of(&alice, ASSET), 100);

    must_ok(&h.apply(&exit), "same exit once the WAL works");
    assert_eq!(h.state.balance_of(&alice, ASSET), 0);
    h.assert_conservation();
}

#[test]
fn batch_unshield_and_single_spend_share_one_nullifier_set() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 90, 1, Some(precommitment(alice)));
    h.shield(alice, 50, 0, 150, 250);

    let root = h.root();
    let entry = PrivateBatchEntry {
        asset: ASSET,
        mode: PrivateDeltaMode::Unshield,
        delta_amount: 50,
        bound_account: Some(alice),
        root_idx: 0,
        nullifiers: [digest(350), digest(10_350)],
        new_commitments: [digest(450), digest(10_450)],
        shield_auth: None,
        encrypted_memos: Vec::new(),
    };
    let statements = vec![entry.statement(&[root]).expect("root idx")];
    let batch = PrivateTransferBatch {
        roots: vec![root],
        entries: vec![entry],
        stark_proof: expected_batch_proof(NET, &[root], &statements),
    };
    let r = h
        .state
        .apply_private_batch(&batch, &FakeVerifier, &MockVerifier, &mut h.wal);
    must_ok(&r, "batch unshield");
    assert!(h.state.nullifier_spent(&digest(350)));
    assert_eq!(h.state.shielded_supply(ASSET), 0);

    // A later single-path spend of the same nullifiers must hit the same set.
    let mut retry = h.unshield_tx(alice, 50, 350, 550);
    if let Transition::PrivateTransfer(pt) = &mut retry {
        pt.statement.nullifiers = [digest(350), digest(10_350)];
        pt.stark_proof = expected_proof(NET, &pt.statement);
    }
    let refused = h.apply_private(&retry);
    assert!(
        matches!(refused, Err(LedgerError::NullifierAlreadySpent)),
        "single-path respend after batch unshield must refuse as NullifierAlreadySpent, got {refused:?}"
    );
    // Restore live supply, then respend the same batch nullifiers again.
    h.shield(alice, 20, 1, 160, 260);
    let mut live_retry = h.transfer_tx(350, 560);
    if let Transition::PrivateTransfer(pt) = &mut live_retry {
        pt.statement.nullifiers = [digest(350), digest(10_350)];
        pt.stark_proof = expected_proof(NET, &pt.statement);
    }
    let refused = h.apply_private(&live_retry);
    assert!(
        matches!(refused, Err(LedgerError::NullifierAlreadySpent)),
        "batch-spent nullifiers must refuse on the single path, got {refused:?}"
    );

    must_ok(
        &h.apply(&Transition::Exit(signed_exit(alice, 70, 2, DEST))),
        "exit of the unshielded plus remaining transparent credit",
    );
    let restored = h.replay();
    assert_eq!(
        restored.state_commitment().expect("replayed"),
        h.state.state_commitment().expect("live")
    );
    assert!(restored.nullifier_spent(&digest(350)));
    h.assert_conservation();
}

#[test]
fn settle_then_exit_cannot_respend_unshielded_notes() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, Some(precommitment(alice)));
    h.shield(alice, 40, 0, 170, 270);
    let unshield = h.unshield_tx(alice, 40, 370, 470);
    let statement = as_private(&unshield).statement.clone();
    must_ok(&h.apply_private(&unshield), "unshield");
    h.state
        .settle_private_unshield(&statement, &mut h.wal)
        .expect("settle the unshield credit out of the ledger");
    assert_eq!(h.state.balance_of(&alice, ASSET), 60);
    must_ok(
        &h.apply(&Transition::Exit(signed_exit(alice, 60, 1, DEST))),
        "exit of the remaining transparent balance after settle",
    );
    let respend = retry_unshield(&h, &unshield, 770);
    let r = h.apply_private(&respend);
    assert!(
        matches!(r, Err(LedgerError::NullifierAlreadySpent)),
        "settled unshield notes must stay spent, got {r:?}"
    );
    let restored = h.replay();
    assert_eq!(
        restored.state_commitment().expect("replayed"),
        h.state.state_commitment().expect("live")
    );
    assert!(restored.nullifier_spent(&statement.nullifiers[0]));
    h.assert_conservation();
}
