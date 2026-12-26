//! Adversarial attack suite for STARK self-batching slice 2A-1
//! (STARK-BATCHING-DESIGN §3-§4): frozen `PrivateTransferBatch`
//! types, atomic WAL `0x0b`, snapshot-root rule, per-entry Shield
//! funding ids. Every attack pairs a liveness assertion (a valid
//! batch succeeds, appending exactly one WAL record and pushing
//! exactly one root) with a refusal assertion (the malicious batch
//! is refused with the exact error, appending zero WAL records and
//! mutating zero pool state — checked via the state commitment).
//!
//! The batch STARK verifier is a deterministic fake entering only
//! through `PrivateBatchVerifier`, mirroring
//! `stark_private_attack_suite.rs`: it accepts precisely one proof
//! blob per `(network, roots, statements)`.

use mastercoin_ledger_core::wal::{WalBatchEntry, WalRecord, TAG_PRIVATE_BATCH_APPLIED};
use mastercoin_ledger_core::{
    batch_funding_id, shield_signing_bytes, AccountId, DepositId, DepositProof, DepositVerifier,
    LedgerError, LedgerNetwork, LedgerState, PrivateBatchEntry, PrivateBatchVerifier,
    PrivateDeltaMode, PrivateProofVerifier, PrivateTransfer, PrivateTransferBatch,
    PrivateTransferStatement, RejectPrivateProofs, ShieldAuth, Signature, SignatureVerifier,
    Transition, TransitionKind, TransitionReceipt, WalSink, BABY_BEAR_P, EMPTY_LEAF,
    MAX_BATCH_TRANSFERS, MAX_ENCRYPTED_MEMO_BYTES, MAX_STARK_BATCH_PROOF_BYTES,
    MIN_L1_CONFIRMATIONS,
};

use std::cell::Cell;

const ASSET: u32 = 31;
const NET: LedgerNetwork = LedgerNetwork::Mainnet;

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

fn must_ok_batch(r: &Result<TransitionReceipt, LedgerError>, what: &str) {
    match r {
        Ok(receipt) => assert_eq!(receipt.kind, TransitionKind::PrivateBatch, "{what}"),
        Err(e) => panic!("liveness: {what} must succeed, got {e:?}"),
    }
}

// ---------- fakes ----------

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

struct NoL1Exits;
impl mastercoin_ledger_core::L1ExitVerifier for NoL1Exits {
    fn verify_l1_exit(
        &self,
        _proof: &mastercoin_ledger_core::L1ExitProof,
    ) -> Result<(), LedgerError> {
        Err(LedgerError::L1ExitUnconfirmed)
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

// ---------- mock STARK verifiers (test-only, not cryptographic) ----------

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

struct MockBatchVerifier;
impl PrivateProofVerifier for MockBatchVerifier {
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
impl PrivateBatchVerifier for MockBatchVerifier {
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

// ---------- harness ----------

struct Harness {
    state: LedgerState,
    deposits: FakeDeposits,
    wal: VecWal,
}

/// Full observable state used for atomicity assertions: a refused
/// batch must leave every field identical.
#[derive(Debug, PartialEq, Eq)]
struct Snap {
    commitment: [u8; 32],
    note_count: u64,
    root: Option<[u8; 32]>,
    root_count: usize,
    supply: u64,
    wal_len: usize,
    alice_balance: u64,
    bob_balance: u64,
    alice_nonce: u64,
}

impl Harness {
    fn new() -> Self {
        Harness {
            state: LedgerState::with_network(NET),
            deposits: FakeDeposits { confirmed: Vec::new() },
            wal: VecWal::default(),
        }
    }

    fn fund(&mut self, account: AccountId, amount: u64, salt: u8) {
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
        let r = self.state.apply_transition_with_private(
            &Transition::PegInCredit { proof, exit_precommitment: None },
            &FakeVerifier,
            &self.deposits,
            &NoL1Exits,
            &MockBatchVerifier,
            &mut self.wal,
        );
        assert!(r.is_ok(), "liveness: peg-in credit must succeed, got {r:?}");
    }

    fn root(&self) -> [u8; 32] {
        self.state
            .current_note_root()
            .unwrap_or_else(|| MockBatchVerifier.empty_merkle_root(NET))
    }

    fn snap(&self) -> Snap {
        Snap {
            commitment: self.state.state_commitment().expect("state commitment"),
            note_count: self.state.note_count(),
            root: self.state.current_note_root(),
            root_count: self.state.valid_merkle_root_count(),
            supply: self.state.shielded_supply(ASSET),
            wal_len: self.wal.records.len(),
            alice_balance: self.state.balance_of(&acct(1), ASSET),
            bob_balance: self.state.balance_of(&acct(2), ASSET),
            alice_nonce: self.state.nonce_of(&acct(1)),
        }
    }

    /// v1 single shield: initializes the note tree and seeds the
    /// shielded supply through the unchanged v1 acceptance path.
    fn shield_single(&mut self, from: AccountId, amount: u64, nonce: u64) {
        let st = PrivateTransferStatement {
            asset: ASSET,
            mode: PrivateDeltaMode::Shield,
            delta_amount: amount,
            bound_account: Some(from),
            merkle_root: self.root(),
            nullifiers: [digest(100), digest(5_100)],
            new_commitments: [digest(200), digest(5_200)],
        };
        let sig = fake_sign(
            &from,
            &shield_signing_bytes(NET, &from, ASSET, amount, nonce, &st.new_commitments),
        );
        let t = Transition::PrivateTransfer(PrivateTransfer {
            stark_proof: expected_proof(NET, &st),
            statement: st,
            shield_auth: Some(ShieldAuth { from, nonce, signature: sig }),
            encrypted_memos: Vec::new(),
        });
        let r = self.state.apply_transition_with_private(
            &t,
            &FakeVerifier,
            &self.deposits,
            &NoL1Exits,
            &MockBatchVerifier,
            &mut self.wal,
        );
        assert!(r.is_ok(), "liveness: v1 shield must succeed, got {r:?}");
    }

    fn single_transfer(&mut self, nf: u32, cm: u32) {
        let st = PrivateTransferStatement {
            asset: ASSET,
            mode: PrivateDeltaMode::Transfer,
            delta_amount: 0,
            bound_account: None,
            merkle_root: self.root(),
            nullifiers: [digest(nf), digest(nf + 5_000)],
            new_commitments: [digest(cm), digest(cm + 5_000)],
        };
        let t = Transition::PrivateTransfer(PrivateTransfer {
            stark_proof: expected_proof(NET, &st),
            statement: st,
            shield_auth: None,
            encrypted_memos: Vec::new(),
        });
        let r = self.state.apply_transition_with_private(
            &t,
            &FakeVerifier,
            &self.deposits,
            &NoL1Exits,
            &MockBatchVerifier,
            &mut self.wal,
        );
        assert!(r.is_ok(), "liveness: v1 transfer must succeed, got {r:?}");
    }

    fn transfer_entry(&self, nf: u32, cm: u32) -> PrivateBatchEntry {
        PrivateBatchEntry {
            asset: ASSET,
            mode: PrivateDeltaMode::Transfer,
            delta_amount: 0,
            bound_account: None,
            root_idx: 0,
            nullifiers: [digest(nf), digest(nf + 5_000)],
            new_commitments: [digest(cm), digest(cm + 5_000)],
            shield_auth: None,
            encrypted_memos: Vec::new(),
        }
    }

    fn shield_entry(
        &self,
        from: AccountId,
        amount: u64,
        nonce: u64,
        nf: u32,
        cm: u32,
    ) -> PrivateBatchEntry {
        let cms = [digest(cm), digest(cm + 5_000)];
        let sig = fake_sign(&from, &shield_signing_bytes(NET, &from, ASSET, amount, nonce, &cms));
        PrivateBatchEntry {
            asset: ASSET,
            mode: PrivateDeltaMode::Shield,
            delta_amount: amount,
            bound_account: Some(from),
            root_idx: 0,
            nullifiers: [digest(nf), digest(nf + 5_000)],
            new_commitments: cms,
            shield_auth: Some(ShieldAuth { from, nonce, signature: sig }),
            encrypted_memos: Vec::new(),
        }
    }

    fn unshield_entry(
        &self,
        to: AccountId,
        amount: u64,
        nf: u32,
        cm: u32,
    ) -> PrivateBatchEntry {
        PrivateBatchEntry {
            asset: ASSET,
            mode: PrivateDeltaMode::Unshield,
            delta_amount: amount,
            bound_account: Some(to),
            root_idx: 0,
            nullifiers: [digest(nf), digest(nf + 5_000)],
            new_commitments: [digest(cm), digest(cm + 5_000)],
            shield_auth: None,
            encrypted_memos: Vec::new(),
        }
    }

    fn batch(&self, entries: Vec<PrivateBatchEntry>) -> PrivateTransferBatch {
        self.batch_with_roots(vec![self.root()], entries)
    }

    fn batch_with_roots(
        &self,
        roots: Vec<[u8; 32]>,
        entries: Vec<PrivateBatchEntry>,
    ) -> PrivateTransferBatch {
        let statements: Vec<PrivateTransferStatement> = entries
            .iter()
            .map(|e| e.statement(&roots).unwrap_or(PrivateTransferStatement {
                asset: e.asset,
                mode: e.mode,
                delta_amount: e.delta_amount,
                bound_account: e.bound_account,
                merkle_root: digest(424_242),
                nullifiers: e.nullifiers,
                new_commitments: e.new_commitments,
            }))
            .collect();
        PrivateTransferBatch {
            stark_proof: expected_batch_proof(NET, &roots, &statements),
            roots,
            entries,
        }
    }

    fn proof_for(&self, batch: &PrivateTransferBatch) -> Vec<u8> {
        let statements = batch
            .statements()
            .expect("test batch root indices must be in range for proof_for");
        expected_batch_proof(NET, &batch.roots, &statements)
    }

    fn apply_batch(
        &mut self,
        batch: &PrivateTransferBatch,
    ) -> Result<TransitionReceipt, LedgerError> {
        self.state.apply_private_batch(batch, &FakeVerifier, &MockBatchVerifier, &mut self.wal)
    }

    fn assert_conservation(&self) {
        assert_eq!(
            self.state.total_balances(ASSET) + self.state.shielded_supply(ASSET),
            self.state.reserve(ASSET),
            "extended conservation must hold"
        );
    }

    /// Funded + tree initialized + `supply` shielded (alice nonce 0 consumed).
    fn seeded(fund: u64, supply: u64) -> Self {
        let mut h = Self::new();
        h.fund(acct(1), fund, 1);
        h.shield_single(acct(1), supply, 0);
        h
    }
}

// ---------- frozen vector V2 + liveness ----------

#[test]
fn batch_funding_id_frozen_vector_v2() {
    let txid = [0x11u8; 32];
    let id0 = batch_funding_id(&txid, 0, 0);
    let id1 = batch_funding_id(&txid, 0, 1);
    assert_eq!(id0.len(), 36);
    assert_ne!(id0, id1, "per-entry funding ids must differ across Shield entries");
    assert_eq!(&id0[32..], &[0x00, 0x00, 0x00, 0x00], "entry 0 suffix is 0u32 LE");
    assert_eq!(&id1[32..], &[0x01, 0x00, 0x00, 0x00], "entry 1 suffix is 1u32 LE");
    assert_eq!(id0, batch_funding_id(&txid, 0, 0), "derivation is deterministic");
    assert_ne!(
        id0,
        batch_funding_id(&txid, 1, 0),
        "a different funding vout must derive a different id"
    );
    assert_ne!(
        id0,
        batch_funding_id(&[0x22u8; 32], 0, 0),
        "a different funding txid must derive a different id"
    );
    // Exact frozen bytes (independently computed SHA-256 over
    // "MCPT-BATCH-FUND-v2" || txid || vout_le || entry_idx_be, plus
    // the entry_idx_le suffix): mutating the domain separator or
    // either endianness in the derivation fails here.
    let hex = |id: &[u8; 36]| id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(&id0),
        "d8cafa09861d1acbc384c77d10a7d3a750352a7dd951ed473df9cdb986926ae100000000"
    );
    assert_eq!(
        hex(&id1),
        "e355c8560eeb61d7c60b541ee325bb4b7bebc5a4c53e99118f11646d7823c12401000000"
    );
}

#[test]
fn batch_valid_mixed_shield_transfer_unshield_one_wal_one_root() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();
    let batch = h.batch(vec![
        h.shield_entry(alice, 50, 1, 1_000, 20_000),
        h.transfer_entry(1_010, 20_010),
        h.unshield_entry(bob, 30, 1_020, 20_020),
    ]);
    let r = h.apply_batch(&batch);
    must_ok_batch(&r, "valid mixed Shield+Transfer+Unshield batch");
    let after = h.snap();
    assert_eq!(after.wal_len, before.wal_len + 1, "exactly ONE WAL record per batch");
    assert_eq!(
        h.wal.records.last().map(WalRecord::tag),
        Some(TAG_PRIVATE_BATCH_APPLIED),
        "the batch record carries tag 0x0b"
    );
    assert_eq!(TAG_PRIVATE_BATCH_APPLIED, 0x0b);
    assert_eq!(after.root_count, before.root_count + 1, "exactly ONE post-batch root");
    assert_eq!(after.note_count, before.note_count + 6, "2N notes inserted in wire order");
    assert_eq!(after.supply, 120, "100 + 50 shield - 30 unshield");
    assert_eq!(after.alice_balance, 850);
    assert_eq!(after.bob_balance, 30);
    assert_eq!(after.alice_nonce, 2, "the batch Shield consumed nonce 1");
    assert!(h.state.nullifier_spent(&digest(1_000)), "entry 0 nullifier is spent");
    assert!(h.state.note_commitment_exists(&digest(20_020)), "last commitments exist");
    h.assert_conservation();
}

#[test]
fn attack_batch_empty_over_cap_and_root_table_bounds_refused() {
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();

    let empty = h.batch(Vec::new());
    let r = h.apply_batch(&empty);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "N=0 must refuse, got {r:?}"
    );

    // Literal pin (F-3): building the over-cap batch from the
    // constant under test would stay green if the cap were raised,
    // so the 101-entry refusal is literal (the constant itself is
    // asserted only after the refusal, as a belt to its braces).
    let big: Vec<PrivateBatchEntry> =
        (0..101u32).map(|i| h.transfer_entry(1_000 + i, 20_000 + i)).collect();
    assert_eq!(big.len(), 101, "literal 101 entries, one over the cap");
    let big = h.batch(big);
    let r = h.apply_batch(&big);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "N=101 must refuse before any entry work, got {r:?}"
    );
    assert_eq!(MAX_BATCH_TRANSFERS, 100, "the batch transfer cap is the literal 100");

    let no_roots = PrivateTransferBatch {
        roots: Vec::new(),
        entries: vec![h.transfer_entry(1_100, 20_100)],
        stark_proof: Vec::new(),
    };
    let r = h.apply_batch(&no_roots);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "R=0 must refuse, got {r:?}"
    );

    let root = h.root();
    let too_many_roots = h.batch_with_roots(vec![root; 9], vec![h.transfer_entry(1_110, 20_110)]);
    let r = h.apply_batch(&too_many_roots);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "R=9 must refuse, got {r:?}"
    );

    let dup_roots = h.batch_with_roots(vec![root, root], vec![h.transfer_entry(1_120, 20_120)]);
    let r = h.apply_batch(&dup_roots);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "duplicate snapshot roots must refuse, got {r:?}"
    );

    let mut bad_idx = h.transfer_entry(1_130, 20_130);
    bad_idx.root_idx = 1;
    let bad_idx = h.batch(vec![bad_idx]);
    let r = h.apply_batch(&bad_idx);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "root_idx >= R must refuse, got {r:?}"
    );

    assert_eq!(h.snap(), before, "every bounds refusal changes nothing");
    h.assert_conservation();
}

#[test]
fn attack_batch_intra_duplicate_nullifier_refused_atomic() {
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();

    // Across entries: entry 1 reuses entry 0's second nullifier.
    let mut e1 = h.transfer_entry(1_010, 20_010);
    e1.nullifiers[0] = digest(6_000);
    let mut batch = h.batch(vec![h.transfer_entry(1_000, 20_000), e1]);
    batch.stark_proof = h.proof_for(&batch);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::DuplicateNullifierInTx)),
        "intra-batch duplicate nullifier must refuse, got {r:?}"
    );

    // Within one entry: nf_0 == nf_1.
    let mut e = h.transfer_entry(1_100, 20_100);
    e.nullifiers[1] = e.nullifiers[0];
    let mut batch = h.batch(vec![e]);
    batch.stark_proof = h.proof_for(&batch);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::DuplicateNullifierInTx)),
        "nf_0 == nf_1 inside a batch entry must refuse, got {r:?}"
    );

    // Already spent by the seeding v1 shield.
    let mut e = h.transfer_entry(1_200, 20_200);
    e.nullifiers[0] = digest(100);
    let mut batch = h.batch(vec![e]);
    batch.stark_proof = h.proof_for(&batch);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::NullifierAlreadySpent)),
        "a nullifier spent before the batch must refuse, got {r:?}"
    );

    assert_eq!(h.snap(), before, "nullifier refusals are atomic");
    h.assert_conservation();
}

#[test]
fn attack_batch_duplicate_and_zero_commitment_refused_atomic() {
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();

    let mut e1 = h.transfer_entry(1_010, 20_010);
    e1.new_commitments[1] = digest(20_000);
    let mut batch = h.batch(vec![h.transfer_entry(1_000, 20_000), e1]);
    batch.stark_proof = h.proof_for(&batch);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::DuplicateNoteCommitment)),
        "intra-batch duplicate commitment must refuse, got {r:?}"
    );

    let mut e = h.transfer_entry(1_100, 20_100);
    e.new_commitments[0] = EMPTY_LEAF;
    let mut batch = h.batch(vec![e]);
    batch.stark_proof = h.proof_for(&batch);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidNoteCommitment)),
        "the zero/empty commitment must refuse, got {r:?}"
    );

    let mut e = h.transfer_entry(1_200, 20_200);
    e.new_commitments[0] = digest(200);
    let mut batch = h.batch(vec![e]);
    batch.stark_proof = h.proof_for(&batch);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::DuplicateNoteCommitment)),
        "a commitment already in the tree must refuse, got {r:?}"
    );

    assert_eq!(h.snap(), before, "commitment refusals are atomic");
    h.assert_conservation();
}

#[test]
fn attack_batch_noncanonical_root_nf_cm_aliasing_refused_atomic() {
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();
    let at_p = |d: &mut [u8; 32]| d[0..4].copy_from_slice(&BABY_BEAR_P.to_be_bytes());

    let mut bad_root = h.root();
    at_p(&mut bad_root);
    let batch = h.batch_with_roots(vec![bad_root], vec![h.transfer_entry(1_000, 20_000)]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::NonCanonicalFieldEncoding)),
        "non-canonical root (word == p) must refuse, got {r:?}"
    );

    let mut e = h.transfer_entry(1_010, 20_010);
    let w0 = mock_word(&e.nullifiers[0], 0) + BABY_BEAR_P;
    e.nullifiers[0][0..4].copy_from_slice(&w0.to_be_bytes());
    let mut batch = h.batch(vec![e]);
    batch.stark_proof = h.proof_for(&batch);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::NonCanonicalFieldEncoding)),
        "nf + p alias must refuse before the spent-set lookup, got {r:?}"
    );

    let mut e = h.transfer_entry(1_020, 20_020);
    at_p(&mut e.new_commitments[1]);
    let mut batch = h.batch(vec![e]);
    batch.stark_proof = h.proof_for(&batch);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::NonCanonicalFieldEncoding)),
        "non-canonical commitment must refuse, got {r:?}"
    );

    assert_eq!(h.snap(), before, "aliasing refusals are atomic");
    h.assert_conservation();
}

#[test]
fn attack_batch_unknown_and_evicted_root_refused_atomic() {
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();
    let forged = h.batch_with_roots(vec![digest(999_999)], vec![h.transfer_entry(1_000, 20_000)]);
    let r = h.apply_batch(&forged);
    assert!(
        matches!(r, Err(LedgerError::UnknownMerkleRoot)),
        "a root this state never produced must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before);

    // Evicted: push the genesis empty root out of the 128-root
    // window with v1 transfers, then reference it in a batch.
    let empty_root = MockBatchVerifier.empty_merkle_root(NET);
    assert!(h.state.is_known_merkle_root(&empty_root));
    let mut i = 0u32;
    while h.state.is_known_merkle_root(&empty_root) {
        h.single_transfer(40_000 + i, 60_000 + i);
        i += 1;
        assert!(i < 140, "empty root must evict within the window budget");
    }
    let mid = h.snap();
    let stale = h.batch_with_roots(vec![empty_root], vec![h.transfer_entry(1_100, 20_100)]);
    let r = h.apply_batch(&stale);
    assert!(
        matches!(r, Err(LedgerError::UnknownMerkleRoot)),
        "an evicted root must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), mid, "evicted-root refusal changes nothing");
    h.assert_conservation();
}

#[test]
fn attack_batch_intra_batch_chained_spend_snapshot_root_refused() {
    let mut h = Harness::seeded(1_000, 100);
    let e0 = h.transfer_entry(1_000, 20_000);

    // The root that WOULD exist after entry 0 alone, derived on a
    // cloned state through the real v1 apply path.
    let mut probe = h.state.clone();
    let mut probe_wal = VecWal::default();
    let st = PrivateTransferStatement {
        asset: ASSET,
        mode: PrivateDeltaMode::Transfer,
        delta_amount: 0,
        bound_account: None,
        merkle_root: h.root(),
        nullifiers: e0.nullifiers,
        new_commitments: e0.new_commitments,
    };
    let t = Transition::PrivateTransfer(PrivateTransfer {
        stark_proof: expected_proof(NET, &st),
        statement: st,
        shield_auth: None,
        encrypted_memos: Vec::new(),
    });
    let r = probe.apply_transition_with_private(
        &t,
        &FakeVerifier,
        &h.deposits,
        &NoL1Exits,
        &MockBatchVerifier,
        &mut probe_wal,
    );
    assert!(r.is_ok(), "probe single transfer must succeed, got {r:?}");
    let mid_root = probe.current_note_root().expect("probe root");
    assert!(
        !h.state.is_known_merkle_root(&mid_root),
        "the intra-batch intermediate root is not valid before the batch"
    );

    // Entry 1 chained onto entry 0's post-root: refused, because
    // only pre-batch snapshot roots are valid.
    let before = h.snap();
    let mut e1 = h.transfer_entry(1_010, 20_010);
    e1.root_idx = 1;
    let chained = h.batch_with_roots(vec![h.root(), mid_root], vec![e0.clone(), e1]);
    let r = h.apply_batch(&chained);
    assert!(
        matches!(r, Err(LedgerError::UnknownMerkleRoot)),
        "an intra-batch chained spend must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before, "chained-spend refusal changes nothing");

    // Liveness: entry 0 alone under the snapshot root succeeds and
    // lands exactly on the probed root — the root becomes valid
    // only once a real prior transition produced it.
    let single = h.batch(vec![e0]);
    let r = h.apply_batch(&single);
    must_ok_batch(&r, "entry 0 alone under its snapshot root");
    assert_eq!(h.state.current_note_root(), Some(mid_root));
    h.assert_conservation();
}

#[test]
fn attack_batch_shield_nonce_gap_replay_and_aggregate_debit_refused() {
    let alice = acct(1);

    // Liveness + mutation pin: sequential nonces 1, 2 in one batch
    // both land, so deleting the running-nonce increment fails here.
    let mut h = Harness::seeded(1_000, 100);
    let batch = h.batch(vec![
        h.shield_entry(alice, 10, 1, 1_000, 20_000),
        h.shield_entry(alice, 10, 2, 1_010, 20_010),
    ]);
    let r = h.apply_batch(&batch);
    must_ok_batch(&r, "two Shields by one signer with sequential nonces");
    assert_eq!(h.state.nonce_of(&alice), 3);
    assert_eq!(h.state.shielded_supply(ASSET), 120);
    h.assert_conservation();

    // Gap: nonces 1, 3.
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();
    let batch = h.batch(vec![
        h.shield_entry(alice, 10, 1, 1_000, 20_000),
        h.shield_entry(alice, 10, 3, 1_010, 20_010),
    ]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::NonceGap { expected: 2, got: 3 })),
        "an intra-batch nonce gap must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before);

    // Replay: nonces 1, 1.
    let batch = h.batch(vec![
        h.shield_entry(alice, 10, 1, 1_100, 20_100),
        h.shield_entry(alice, 10, 1, 1_110, 20_110),
    ]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::NonceReplay { expected: 2, got: 1 })),
        "an intra-batch nonce replay must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before);

    // Aggregate debit: each Shield fits the balance alone (60), the
    // pair (40 + 40) does not.
    let mut h = Harness::seeded(100, 40);
    let before = h.snap();
    let batch = h.batch(vec![
        h.shield_entry(alice, 40, 1, 1_000, 20_000),
        h.shield_entry(alice, 40, 2, 1_010, 20_010),
    ]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InsufficientBalance)),
        "the running balance must refuse the second Shield, got {r:?}"
    );
    assert_eq!(h.snap(), before);
    h.assert_conservation();
}

#[test]
fn attack_batch_sequential_turnstile_dip_refused_atomic() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::seeded(100, 40);
    let before = h.snap();

    let batch = h.batch(vec![
        h.unshield_entry(bob, 30, 1_000, 20_000),
        h.unshield_entry(bob, 30, 1_010, 20_010),
    ]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::ShieldedTurnstileExceeded)),
        "the second Unshield dips the running supply below zero, got {r:?}"
    );
    assert_eq!(h.snap(), before);

    // Net-zero is not enough: Unshield-then-Shield still dips first.
    let batch = h.batch(vec![
        h.unshield_entry(bob, 50, 1_100, 20_100),
        h.shield_entry(alice, 50, 1, 1_110, 20_110),
    ]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::ShieldedTurnstileExceeded)),
        "a later Shield cannot cover an earlier dip, got {r:?}"
    );
    assert_eq!(h.snap(), before);

    // The same amounts in the other order are valid.
    let batch = h.batch(vec![
        h.shield_entry(alice, 50, 1, 1_200, 20_200),
        h.unshield_entry(bob, 50, 1_210, 20_210),
    ]);
    let r = h.apply_batch(&batch);
    must_ok_batch(&r, "Shield before Unshield keeps the turnstile non-negative");
    assert_eq!(h.state.shielded_supply(ASSET), 40);
    assert_eq!(h.state.balance_of(&bob, ASSET), 50);
    h.assert_conservation();
}

#[test]
fn attack_batch_atomic_rollback_when_last_entry_fails() {
    let alice = acct(1);
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();
    let mut last = h.transfer_entry(1_020, 20_020);
    last.new_commitments[0] = digest(20_000);
    let mut batch = h.batch(vec![
        h.shield_entry(alice, 10, 1, 1_000, 20_000),
        h.transfer_entry(1_010, 20_010),
        last,
    ]);
    batch.stark_proof = h.proof_for(&batch);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::DuplicateNoteCommitment)),
        "the failing entry N-1 must refuse the batch, got {r:?}"
    );
    assert_eq!(h.snap(), before, "zero WAL records, zero pool mutation on any entry failure");
    assert!(!h.state.nullifier_spent(&digest(1_000)), "entry 0 nullifier is NOT spent");
    assert!(!h.state.note_commitment_exists(&digest(20_010)), "entry 1 notes never landed");
    h.assert_conservation();

    // The same valid prefix still applies as its own batch.
    let batch = h.batch(vec![
        h.shield_entry(alice, 10, 1, 1_000, 20_000),
        h.transfer_entry(1_010, 20_010),
    ]);
    let r = h.apply_batch(&batch);
    must_ok_batch(&r, "the rolled-back entries remain spendable");
    h.assert_conservation();
}

#[test]
fn attack_batch_bad_proof_bad_shield_sig_and_parked_verifier_refused() {
    let alice = acct(1);
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();

    let mut batch = h.batch(vec![h.transfer_entry(1_000, 20_000)]);
    batch.stark_proof[0] ^= 0xFF;
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidStarkProof)),
        "a mutated batch proof must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before);

    let mut e = h.shield_entry(alice, 10, 1, 1_100, 20_100);
    if let Some(auth) = e.shield_auth.as_mut() {
        auth.signature[0] ^= 0xFF;
    }
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::BadSignature)),
        "a forged Shield signature inside a batch must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before);

    // Parked default: the fail-closed verifier refuses every batch.
    let batch = h.batch(vec![h.transfer_entry(1_200, 20_200)]);
    let r =
        h.state.apply_private_batch(&batch, &FakeVerifier, &RejectPrivateProofs, &mut h.wal);
    assert!(
        matches!(r, Err(LedgerError::InvalidStarkProof)),
        "the parked RejectPrivateProofs verifier must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before);
    h.assert_conservation();
}

#[test]
fn batch_wal_0x0b_truncation_corruption_and_replay_roundtrip() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::seeded(1_000, 100);
    let batch = h.batch(vec![
        h.shield_entry(alice, 50, 1, 1_000, 20_000),
        h.unshield_entry(bob, 30, 1_010, 20_010),
    ]);
    let proof = batch.stark_proof.clone();
    let r = h.apply_batch(&batch);
    must_ok_batch(&r, "valid batch for the WAL roundtrip");

    let record = h.wal.records.last().expect("batch record").clone();
    assert_eq!(record.tag(), TAG_PRIVATE_BATCH_APPLIED);
    match &record {
        WalRecord::PrivateBatchApplied { roots, entries, new_merkle_root, .. } => {
            assert_eq!(roots.len(), 1);
            assert_eq!(entries.len(), 2);
            assert_eq!(Some(*new_merkle_root), h.state.current_note_root());
            assert_eq!(entries[0].shield_nonce, Some(1));
            assert_eq!(entries[1].shield_nonce, None);
        }
        other => panic!("expected PrivateBatchApplied, got {other:?}"),
    }
    let bytes = record.encode().expect("encode batch record");
    assert_eq!(bytes[4], 0x0b, "framed tag byte is 0x0b");
    assert!(
        !bytes.windows(proof.len()).any(|w| w == proof.as_slice()),
        "the STARK proof bytes must never be stored in the WAL"
    );
    let (back, used) = WalRecord::decode(&bytes).expect("decode own batch record");
    assert_eq!(used, bytes.len());
    assert_eq!(back, record, "the batch record roundtrips as itself");

    // Truncation and corruption fail closed with the frozen errors.
    assert!(
        matches!(WalRecord::decode(&bytes[..bytes.len() - 1]), Err(LedgerError::WalTruncated)),
        "a truncated 0x0b record must refuse as WalTruncated"
    );
    assert!(
        matches!(WalRecord::decode(&bytes[..6]), Err(LedgerError::WalTruncated)),
        "a torn 0x0b header must refuse as WalTruncated"
    );
    let mut corrupt = bytes.clone();
    corrupt[10] ^= 0x01;
    assert!(
        matches!(WalRecord::decode(&corrupt), Err(LedgerError::WalChecksumMismatch)),
        "a corrupted 0x0b payload must refuse as WalChecksumMismatch"
    );
    let mut retagged = bytes.clone();
    retagged[4] = 0x07;
    assert!(
        matches!(WalRecord::decode(&retagged), Err(LedgerError::WalUnknownTag(0x07))),
        "reserved-dead 0x07 stays unknown and is checked before the checksum"
    );

    // Full replay through the private verifier reproduces the state.
    let wal_bytes = h.wal.bytes();
    let restored = LedgerState::replay_for_network_with_private(&wal_bytes, NET, &MockBatchVerifier)
        .expect("replay with the batch-capable verifier");
    assert_eq!(
        restored.state_commitment().expect("restored commitment"),
        h.state.state_commitment().expect("live commitment"),
        "replayed batch state must equal live state"
    );
    assert_eq!(restored.note_count(), h.state.note_count());
    assert_eq!(restored.shielded_supply(ASSET), h.state.shielded_supply(ASSET));
    assert_eq!(restored.current_note_root(), h.state.current_note_root());
    assert_eq!(restored.valid_merkle_root_count(), h.state.valid_merkle_root_count());
    assert_eq!(restored.balance_of(&bob, ASSET), 30);

    // Without a private verifier, private WAL records refuse replay.
    assert!(
        matches!(LedgerState::replay(&wal_bytes), Err(LedgerError::PrivateVerifierRequired)),
        "plain replay must refuse private records"
    );
    // A torn batch tail yields no state at all.
    let torn = &wal_bytes[..wal_bytes.len() - 1];
    assert!(
        matches!(
            LedgerState::replay_for_network_with_private(torn, NET, &MockBatchVerifier),
            Err(LedgerError::WalTruncated)
        ),
        "a torn WAL tail must refuse startup"
    );
    h.assert_conservation();
}

#[test]
fn batch_128_root_window_non_eviction_under_n100() {
    let mut h = Harness::seeded(1_000, 100);
    // Pre-fill the window so per-entry root pushes WOULD evict the
    // oldest roots: 40 single-entry batches push 40 roots.
    for i in 0..40u32 {
        let b = h.batch(vec![h.transfer_entry(3_000 + i, 23_000 + i)]);
        let r = h.apply_batch(&b);
        must_ok_batch(&r, "window pre-fill single-entry batch");
    }
    let empty_root = MockBatchVerifier.empty_merkle_root(NET);
    let before = h.snap();
    assert!(h.state.is_known_merkle_root(&empty_root), "genesis root starts known");

    let entries: Vec<PrivateBatchEntry> =
        (0..100u32).map(|i| h.transfer_entry(1_000 + i, 20_000 + i)).collect();
    let batch = h.batch(entries);
    let r = h.apply_batch(&batch);
    must_ok_batch(&r, "N=100 batch at the cap");
    let after = h.snap();
    assert_eq!(
        after.root_count,
        before.root_count + 1,
        "an N=100 batch pushes exactly ONE root, never 100"
    );
    assert_eq!(after.note_count, before.note_count + 200);
    assert_eq!(after.wal_len, before.wal_len + 1, "one WAL record for all 100 entries");
    assert!(
        h.state.is_known_merkle_root(&empty_root),
        "the genesis root survives an N=100 batch (no window eviction)"
    );
    assert!(
        before.root.is_some_and(|r| h.state.is_known_merkle_root(&r)),
        "the pre-batch root is still valid for in-flight proofs"
    );
    h.assert_conservation();
}

// ---------- validation ordering: no Merkle hashes before auth ----------

/// Mock batch verifier that counts `hash_merkle_node` calls (each
/// `insert_note` makes NOTE_TREE_DEPTH of them) and
/// `verify_private_batch` calls, so tests can prove unauthenticated
/// batches cost ZERO Merkle hashes.
struct CountingBatchVerifier {
    hashes: Cell<usize>,
    batch_checks: Cell<usize>,
    reject_batch: bool,
}
impl CountingBatchVerifier {
    fn new(reject_batch: bool) -> Self {
        Self { hashes: Cell::new(0), batch_checks: Cell::new(0), reject_batch }
    }
}
impl PrivateProofVerifier for CountingBatchVerifier {
    fn empty_merkle_root(&self, network: LedgerNetwork) -> [u8; 32] {
        MockBatchVerifier.empty_merkle_root(network)
    }
    fn hash_merkle_node(
        &self,
        network: LedgerNetwork,
        level: u8,
        left: &[u8; 32],
        right: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError> {
        self.hashes.set(self.hashes.get() + 1);
        Ok(mock_hash(network, level, left, right))
    }
    fn verify_private_transfer(
        &self,
        network: LedgerNetwork,
        statement: &PrivateTransferStatement,
        stark_proof: &[u8],
    ) -> Result<(), LedgerError> {
        MockBatchVerifier.verify_private_transfer(network, statement, stark_proof)
    }
}
impl PrivateBatchVerifier for CountingBatchVerifier {
    fn verify_private_batch(
        &self,
        network: LedgerNetwork,
        roots: &[[u8; 32]],
        statements: &[PrivateTransferStatement],
        stark_proof: &[u8],
    ) -> Result<(), LedgerError> {
        self.batch_checks.set(self.batch_checks.get() + 1);
        if self.reject_batch {
            return Err(LedgerError::InvalidStarkProof);
        }
        MockBatchVerifier.verify_private_batch(network, roots, statements, stark_proof)
    }
}

#[test]
fn attack_batch_no_merkle_hashes_before_sig_and_proof_checks() {
    let alice = acct(1);
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();

    // Forged Shield signature, otherwise fully valid: refused as
    // BadSignature with ZERO Merkle hashes and zero proof checks.
    let mut e = h.shield_entry(alice, 10, 1, 1_000, 20_000);
    if let Some(auth) = e.shield_auth.as_mut() {
        auth.signature[0] ^= 0xFF;
    }
    let batch = h.batch(vec![e, h.transfer_entry(1_010, 20_010)]);
    let v = CountingBatchVerifier::new(false);
    let r = h.state.apply_private_batch(&batch, &FakeVerifier, &v, &mut h.wal);
    assert!(
        matches!(r, Err(LedgerError::BadSignature)),
        "a forged Shield signature must refuse as BadSignature, got {r:?}"
    );
    assert_eq!(v.hashes.get(), 0, "no Merkle hashes may run before the signature check");
    assert_eq!(v.batch_checks.get(), 0, "the proof check must not run after a bad signature");
    assert_eq!(h.snap(), before);

    // Garbage STARK proof, otherwise fully valid: the proof check
    // runs exactly once and still ZERO Merkle hashes precede it.
    let mut batch = h.batch(vec![
        h.shield_entry(alice, 10, 1, 1_100, 20_100),
        h.transfer_entry(1_110, 20_110),
    ]);
    batch.stark_proof = vec![0xEE; 8];
    let v = CountingBatchVerifier::new(false);
    let r = h.state.apply_private_batch(&batch, &FakeVerifier, &v, &mut h.wal);
    assert!(
        matches!(r, Err(LedgerError::InvalidStarkProof)),
        "a garbage batch proof must refuse, got {r:?}"
    );
    assert_eq!(v.hashes.get(), 0, "no Merkle hashes may run before the proof check");
    assert_eq!(v.batch_checks.get(), 1, "verify_private_batch must be reached exactly once");
    assert_eq!(h.snap(), before);

    // A verifier that rejects every batch proof is REACHED (its
    // verify_private_batch, not just its Merkle hash, refuses).
    let batch = h.batch(vec![h.transfer_entry(1_200, 20_200)]);
    let v = CountingBatchVerifier::new(true);
    let r = h.state.apply_private_batch(&batch, &FakeVerifier, &v, &mut h.wal);
    assert!(
        matches!(r, Err(LedgerError::InvalidStarkProof)),
        "a rejecting batch verifier must refuse, got {r:?}"
    );
    assert_eq!(v.hashes.get(), 0, "rejection must happen before any Merkle hash");
    assert_eq!(v.batch_checks.get(), 1, "verify_private_batch itself must be the refuser");
    assert_eq!(h.snap(), before);

    // Liveness through the counting verifier: a valid 2-entry batch
    // applies and pays exactly 2 entries * 2 notes * 20 levels.
    let batch = h.batch(vec![
        h.shield_entry(alice, 10, 1, 1_300, 20_300),
        h.transfer_entry(1_310, 20_310),
    ]);
    let v = CountingBatchVerifier::new(false);
    let r = h.state.apply_private_batch(&batch, &FakeVerifier, &v, &mut h.wal);
    must_ok_batch(&r, "valid batch through the counting verifier");
    assert_eq!(v.batch_checks.get(), 1);
    assert_eq!(v.hashes.get(), 80, "2 entries * 2 notes * NOTE_TREE_DEPTH(20) hashes");
    h.assert_conservation();
}

#[test]
fn attack_batch_forged_sig_error_precedence_over_nonce_and_balance() {
    let alice = acct(1);
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();

    // Forged signature AND a nonce gap (expected 1, got 7): v1
    // precedence refuses as BadSignature, never NonceGap.
    let mut e = h.shield_entry(alice, 10, 7, 1_000, 20_000);
    if let Some(auth) = e.shield_auth.as_mut() {
        auth.signature[0] ^= 0xFF;
    }
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::BadSignature)),
        "forged sig + nonce gap must refuse as BadSignature (v1 precedence), got {r:?}"
    );
    assert_eq!(h.snap(), before);

    // Forged signature AND an amount beyond the balance (900 left):
    // still BadSignature, never InsufficientBalance.
    let mut e = h.shield_entry(alice, 10_000, 1, 1_100, 20_100);
    if let Some(auth) = e.shield_auth.as_mut() {
        auth.signature[0] ^= 0xFF;
    }
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::BadSignature)),
        "forged sig + insufficient balance must refuse as BadSignature, got {r:?}"
    );
    assert_eq!(h.snap(), before);
    h.assert_conservation();
}

#[test]
fn reject_private_proofs_verify_private_batch_refuses_directly() {
    // Direct trait call: mutating
    // RejectPrivateProofs::verify_private_batch to Ok(()) fails
    // here even though no Merkle hash is involved.
    let st = PrivateTransferStatement {
        asset: ASSET,
        mode: PrivateDeltaMode::Transfer,
        delta_amount: 0,
        bound_account: None,
        merkle_root: digest(7),
        nullifiers: [digest(8), digest(9)],
        new_commitments: [digest(10), digest(11)],
    };
    let r = RejectPrivateProofs.verify_private_batch(NET, &[digest(7)], &[st], b"proof");
    assert!(
        matches!(r, Err(LedgerError::InvalidStarkProof)),
        "the parked verifier must refuse every batch proof, got {r:?}"
    );
}

#[test]
fn batch_on_uninitialized_tree_uses_empty_root_and_applies() {
    // No v1 seeding: the note tree does not exist yet, so
    // validation must read the verifier's empty root (zero
    // hash_merkle_node calls) and the frontier update must build
    // the empty-subtree hashes only after the proof verifies.
    let mut h = Harness::new();
    h.fund(acct(1), 1_000, 1);
    assert_eq!(h.state.note_count(), 0);
    assert_eq!(h.state.current_note_root(), None);

    let batch = h.batch(vec![h.transfer_entry(1_000, 20_000)]);
    assert_eq!(batch.roots, vec![MockBatchVerifier.empty_merkle_root(NET)]);
    let v = CountingBatchVerifier::new(false);
    let r = h.state.apply_private_batch(&batch, &FakeVerifier, &v, &mut h.wal);
    must_ok_batch(&r, "first-ever private op is a batch under the empty root");
    assert_eq!(v.batch_checks.get(), 1);
    assert_eq!(
        v.hashes.get(),
        60,
        "20 empty-subtree hashes (post-proof) + 1 entry * 2 notes * 20 levels"
    );
    assert_eq!(h.state.note_count(), 2);
    let restored =
        LedgerState::replay_for_network_with_private(&h.wal.bytes(), NET, &MockBatchVerifier)
            .expect("uninitialized-tree batch replay");
    assert_eq!(
        restored.state_commitment().expect("restored commitment"),
        h.state.state_commitment().expect("live commitment")
    );
    h.assert_conservation();
}

#[test]
fn batch_valid_multi_root_entries_reference_distinct_roots() {
    let mut h = Harness::seeded(1_000, 100);
    let empty_root = MockBatchVerifier.empty_merkle_root(NET);
    let current = h.root();
    assert_ne!(empty_root, current);
    assert!(h.state.is_known_merkle_root(&empty_root), "older root stays valid");

    let mut e_old = h.transfer_entry(1_000, 20_000);
    e_old.root_idx = 0;
    let mut e_cur = h.transfer_entry(1_010, 20_010);
    e_cur.root_idx = 1;
    let batch = h.batch_with_roots(vec![empty_root, current], vec![e_old, e_cur]);

    // The statement projection must resolve each root_idx to ITS
    // root (ignoring root_idx and using roots[0] fails here).
    let statements = batch.statements().expect("in-range root indices");
    assert_eq!(statements[0].merkle_root, empty_root);
    assert_eq!(statements[1].merkle_root, current);

    let before = h.snap();
    let r = h.apply_batch(&batch);
    must_ok_batch(&r, "valid multi-root batch with root_idx 0 and 1");
    let after = h.snap();
    assert_eq!(after.wal_len, before.wal_len + 1);
    assert_eq!(after.root_count, before.root_count + 1, "still exactly one post-batch root");
    assert_eq!(after.note_count, before.note_count + 4);
    match h.wal.records.last().expect("batch record") {
        WalRecord::PrivateBatchApplied { roots, entries, .. } => {
            assert_eq!(roots.len(), 2, "WAL 0x0b stores both snapshot roots");
            assert_eq!(entries[0].root_idx, 0);
            assert_eq!(entries[1].root_idx, 1);
        }
        other => panic!("expected PrivateBatchApplied, got {other:?}"),
    }
    // Replay of the multi-root WAL reproduces the live state.
    let restored =
        LedgerState::replay_for_network_with_private(&h.wal.bytes(), NET, &MockBatchVerifier)
            .expect("multi-root batch replay");
    assert_eq!(
        restored.state_commitment().expect("restored commitment"),
        h.state.state_commitment().expect("live commitment")
    );
    h.assert_conservation();
}

// ---------- batch intake caps (F-1: literal boundaries) ----------

#[test]
fn attack_batch_oversized_proof_and_entry_memo_caps_refused_atomic() {
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();

    // One byte over the batch proof cap: refused by size alone.
    // Deleting the `MAX_STARK_BATCH_PROOF_BYTES` check in
    // `apply_private_batch` turns this into InvalidStarkProof.
    let mut batch = h.batch(vec![h.transfer_entry(1_000, 20_000)]);
    batch.stark_proof = vec![0u8; 262_145];
    assert_eq!(batch.stark_proof.len(), 262_145, "literal one over the batch proof cap");
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::ProofTooLarge)),
        "262,145-byte batch proof must refuse as ProofTooLarge, got {r:?}"
    );
    assert_eq!(h.snap(), before, "oversized batch proof changes nothing");

    // Exactly at the cap the size gate passes, so the (garbage)
    // proof is refused by the verifier instead — never ProofTooLarge
    // and never accepted. This pins the boundary from below.
    let mut batch = h.batch(vec![h.transfer_entry(1_010, 20_010)]);
    batch.stark_proof = vec![0u8; 262_144];
    assert_eq!(batch.stark_proof.len(), 262_144, "literal exactly at the batch proof cap");
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidStarkProof)),
        "262,144-byte batch proof must pass the size gate and refuse as \
         InvalidStarkProof (not ProofTooLarge, not accepted), got {r:?}"
    );
    assert_eq!(h.snap(), before, "at-cap garbage batch proof changes nothing");

    // One byte over the per-entry memo cap on the only entry.
    // Deleting the `MAX_ENCRYPTED_MEMO_BYTES` check in
    // `apply_private_batch` accepts this otherwise-valid batch.
    let mut e = h.transfer_entry(1_020, 20_020);
    e.encrypted_memos = vec![0xAB; 513];
    assert_eq!(e.encrypted_memos.len(), 513, "literal one over the memo cap");
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "513-byte entry memo must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before, "oversized entry memo changes nothing");

    // The cap is per entry: an oversized memo on the SECOND entry
    // refuses too (a first-entry-only check would accept this).
    let mut e1 = h.transfer_entry(1_040, 20_040);
    e1.encrypted_memos = vec![0xCD; 513];
    let batch = h.batch(vec![h.transfer_entry(1_030, 20_030), e1]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "513-byte memo on entry 1 must refuse the whole batch, got {r:?}"
    );
    assert_eq!(h.snap(), before, "second-entry oversized memo changes nothing");

    // Liveness at the boundary: a memo of exactly 512 bytes lands.
    let mut e = h.transfer_entry(1_050, 20_050);
    e.encrypted_memos = vec![0xEF; 512];
    assert_eq!(e.encrypted_memos.len(), 512, "literal exactly at the memo cap");
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    must_ok_batch(&r, "batch entry memo at exactly the 512-byte cap");
    let after = h.snap();
    assert_eq!(after.wal_len, before.wal_len + 1, "at-cap memo batch appends one WAL record");
    assert_eq!(after.note_count, before.note_count + 2);
    // Belt to the literal refusals above: the caps themselves.
    assert_eq!(MAX_STARK_BATCH_PROOF_BYTES, 262_144, "batch proof cap is 256 KiB");
    assert_eq!(MAX_ENCRYPTED_MEMO_BYTES, 512, "per-entry memo cap is 512 bytes");
    h.assert_conservation();
}

// ---------- batch mode/shape refusals (F-2: live path) ----------

#[test]
fn attack_batch_mode_shape_refusals_refused_atomic() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::seeded(1_000, 100);
    // Fund bob (no nonce consumed) so the bound-mismatch case below
    // is a real theft shape: without the `bound_account ==
    // shield_auth.from` check it would debit bob on alice's signature.
    h.fund(bob, 1_000, 2);
    let before = h.snap();
    assert_eq!(before.bob_balance, 1_000);
    assert_eq!(before.alice_nonce, 1, "seeding consumed alice nonce 0");

    // Shield with delta_amount == 0, correctly signed over the zero
    // amount so only the ZeroAmount check can refuse it. Deleting
    // that check mints notes and consumes the nonce for free.
    let batch = h.batch(vec![h.shield_entry(alice, 0, 1, 5_000, 25_000)]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::ZeroAmount)),
        "Shield with delta_amount == 0 must refuse as ZeroAmount, got {r:?}"
    );
    assert_eq!(h.snap(), before, "zero Shield changes nothing");

    // Unshield with delta_amount == 0. Deleting its ZeroAmount
    // check lets a no-value Unshield mint notes against the pool.
    let batch = h.batch(vec![h.unshield_entry(bob, 0, 5_010, 25_010)]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::ZeroAmount)),
        "Unshield with delta_amount == 0 must refuse as ZeroAmount, got {r:?}"
    );
    assert_eq!(h.snap(), before, "zero Unshield changes nothing");

    // Transfer with a non-zero delta: a pure transfer must not move
    // value across the turnstile in either direction.
    let mut e = h.transfer_entry(5_020, 25_020);
    e.delta_amount = 10;
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "Transfer with delta_amount != 0 must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before, "valued Transfer changes nothing");

    // Transfer with a bound account.
    let mut e = h.transfer_entry(5_030, 25_030);
    e.bound_account = Some(alice);
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "Transfer with a bound account must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before, "bound Transfer changes nothing");

    // Shield without shield_auth: no holder signature, no debit.
    let mut e = h.shield_entry(alice, 10, 1, 5_040, 25_040);
    e.shield_auth = None;
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "Shield without shield_auth must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before, "unauthenticated Shield changes nothing");

    // Shield whose bound_account != shield_auth.from: alice signs
    // (nonce 0, which is bob's next nonce, so the sequential nonce
    // check against bob would also pass) but the statement bounds
    // bob. Without the binding check this debits bob's funded
    // balance on alice's signature alone and succeeds.
    let mut e = h.shield_entry(alice, 10, 0, 5_050, 25_050);
    e.bound_account = Some(bob);
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "Shield with bound_account != shield_auth.from must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before, "misbound Shield changes nothing (bob is not debited)");

    // The None sub-case of the same binding: Shield with an auth
    // but no bound account at all.
    let mut e = h.shield_entry(alice, 10, 1, 5_060, 25_060);
    e.bound_account = None;
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "Shield with bound_account == None must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before, "unbound Shield changes nothing");

    // Transfer carrying shield_auth. The auth is well-formed for
    // this entry's commitments, so only the mode/auth shape check
    // can refuse it; without that check the entry lands as a plain
    // transfer and its WAL summary would claim a consumed nonce.
    let mut e = h.transfer_entry(5_070, 25_070);
    let cms = e.new_commitments;
    e.shield_auth = Some(ShieldAuth {
        from: alice,
        nonce: 1,
        signature: fake_sign(&alice, &shield_signing_bytes(NET, &alice, ASSET, 0, 1, &cms)),
    });
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "Transfer carrying shield_auth must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before, "auth-carrying Transfer changes nothing");

    // Unshield carrying shield_auth: the release destination comes
    // from the proof's bound account, never from a holder signature.
    let mut e = h.unshield_entry(bob, 10, 5_080, 25_080);
    let cms = e.new_commitments;
    e.shield_auth = Some(ShieldAuth {
        from: alice,
        nonce: 1,
        signature: fake_sign(&alice, &shield_signing_bytes(NET, &alice, ASSET, 10, 1, &cms)),
    });
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "Unshield carrying shield_auth must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before, "auth-carrying Unshield changes nothing");

    // Unshield without a bound account has nowhere to release to.
    let mut e = h.unshield_entry(bob, 10, 5_090, 25_090);
    e.bound_account = None;
    let batch = h.batch(vec![e]);
    let r = h.apply_batch(&batch);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "Unshield with bound_account == None must refuse, got {r:?}"
    );
    assert_eq!(h.snap(), before, "unbound Unshield changes nothing");
    h.assert_conservation();

    // Liveness: the well-shaped versions of all three modes in one
    // batch still land (alice nonce 1 was consumed by no refusal).
    let batch = h.batch(vec![
        h.shield_entry(alice, 10, 1, 6_100, 26_100),
        h.transfer_entry(6_110, 26_110),
        h.unshield_entry(bob, 10, 6_120, 26_120),
    ]);
    let r = h.apply_batch(&batch);
    must_ok_batch(&r, "well-shaped Shield+Transfer+Unshield batch after shape refusals");
    assert_eq!(h.state.nonce_of(&alice), 2);
    assert_eq!(h.state.shielded_supply(ASSET), 100, "100 + 10 shield - 10 unshield");
    assert_eq!(h.state.balance_of(&bob, ASSET), 1_010, "only the valid Unshield credits bob");
    h.assert_conservation();
}

// ---------- batch mode/shape refusals (F-2: WAL-replay arm) ----------

#[test]
fn attack_batch_wal_replay_mode_shape_and_zero_delta_refusals() {
    let (alice, bob) = (acct(1), acct(2));
    let mut h = Harness::seeded(1_000, 100);
    let before = h.snap();
    let prefix = h.wal.bytes();
    let root = h.root();

    // Liveness: the seeded prefix alone replays to the live state,
    // so every refusal below is caused by the forged 0x0b record.
    let restored = LedgerState::replay_for_network_with_private(&prefix, NET, &MockBatchVerifier)
        .expect("seeded WAL prefix replay (liveness)");
    assert_eq!(
        restored.state_commitment().expect("restored commitment"),
        h.state.state_commitment().expect("live commitment")
    );

    fn wal_entry(
        mode: PrivateDeltaMode,
        delta_amount: u64,
        bound_account: Option<AccountId>,
        shield_nonce: Option<u64>,
        nf: u32,
        cm: u32,
    ) -> WalBatchEntry {
        WalBatchEntry {
            asset: ASSET,
            mode,
            delta_amount,
            bound_account,
            root_idx: 0,
            nullifiers: [digest(nf), digest(nf + 5_000)],
            new_commitments: [digest(cm), digest(cm + 5_000)],
            shield_nonce,
        }
    }

    // Replay the honest prefix plus one forged 0x0b record. On
    // replay the auth shape is `shield_nonce` (the live
    // `shield_auth` is not stored), and `validate_private_batch`
    // runs before the stored root is checked, so the dummy stored
    // root (the canonical current root) is never reached when a
    // shape check refuses. Each entry is otherwise valid against
    // the prefix state: known root, fresh canonical nullifiers and
    // commitments, alice's next nonce is 1, supply is 100.
    let forge_replay = |entry: WalBatchEntry| -> Result<LedgerState, LedgerError> {
        let record = WalRecord::PrivateBatchApplied {
            roots: vec![root],
            entries: vec![entry],
            new_merkle_root: root,
            proof_sha256: [0u8; 32],
        };
        let mut bytes = prefix.clone();
        bytes.extend_from_slice(
            &record.encode().expect("encode forged 0x0b record (counts within caps)"),
        );
        LedgerState::replay_for_network_with_private(&bytes, NET, &MockBatchVerifier)
    };

    assert!(
        matches!(
            forge_replay(wal_entry(PrivateDeltaMode::Shield, 0, Some(alice), Some(1), 7_000, 27_000)),
            Err(LedgerError::ZeroAmount)
        ),
        "WAL Shield with delta_amount == 0 must refuse replay as ZeroAmount"
    );
    assert!(
        matches!(
            forge_replay(wal_entry(PrivateDeltaMode::Unshield, 0, Some(bob), None, 7_010, 27_010)),
            Err(LedgerError::ZeroAmount)
        ),
        "WAL Unshield with delta_amount == 0 must refuse replay as ZeroAmount"
    );
    assert!(
        matches!(
            forge_replay(wal_entry(PrivateDeltaMode::Transfer, 10, None, None, 7_020, 27_020)),
            Err(LedgerError::InvalidPrivateStatement)
        ),
        "WAL Transfer with delta_amount != 0 must refuse replay"
    );
    assert!(
        matches!(
            forge_replay(wal_entry(PrivateDeltaMode::Transfer, 0, Some(alice), None, 7_030, 27_030)),
            Err(LedgerError::InvalidPrivateStatement)
        ),
        "WAL Transfer with a bound account must refuse replay"
    );
    assert!(
        matches!(
            forge_replay(wal_entry(PrivateDeltaMode::Transfer, 0, None, Some(1), 7_040, 27_040)),
            Err(LedgerError::InvalidPrivateStatement)
        ),
        "WAL Transfer with shield_nonce == Some must refuse replay"
    );
    assert!(
        matches!(
            forge_replay(wal_entry(PrivateDeltaMode::Unshield, 10, Some(bob), Some(1), 7_050, 27_050)),
            Err(LedgerError::InvalidPrivateStatement)
        ),
        "WAL Unshield with shield_nonce == Some must refuse replay"
    );
    assert!(
        matches!(
            forge_replay(wal_entry(PrivateDeltaMode::Shield, 10, Some(alice), None, 7_060, 27_060)),
            Err(LedgerError::InvalidPrivateStatement)
        ),
        "WAL Shield with shield_nonce == None must refuse replay"
    );
    assert!(
        matches!(
            forge_replay(wal_entry(PrivateDeltaMode::Shield, 10, None, Some(1), 7_070, 27_070)),
            Err(LedgerError::InvalidPrivateStatement)
        ),
        "WAL Shield with bound_account == None must refuse replay"
    );
    assert!(
        matches!(
            forge_replay(wal_entry(PrivateDeltaMode::Unshield, 10, None, None, 7_080, 27_080)),
            Err(LedgerError::InvalidPrivateStatement)
        ),
        "WAL Unshield with bound_account == None must refuse replay"
    );
    assert_eq!(h.snap(), before, "forged replay attempts never touch the live state");

    // Liveness: a genuine batch applied live still replays from
    // its WAL to exactly the live state.
    let batch = h.batch(vec![
        h.shield_entry(alice, 10, 1, 7_100, 27_100),
        h.unshield_entry(bob, 10, 7_110, 27_110),
    ]);
    let r = h.apply_batch(&batch);
    must_ok_batch(&r, "genuine batch for WAL-replay liveness");
    let restored =
        LedgerState::replay_for_network_with_private(&h.wal.bytes(), NET, &MockBatchVerifier)
            .expect("genuine batch WAL replay (liveness)");
    assert_eq!(
        restored.state_commitment().expect("restored commitment"),
        h.state.state_commitment().expect("live commitment")
    );
    h.assert_conservation();
}
