//! State-level subset of the STARK private-transfer attack matrix
//! (STARK-PRIVATE-TRANSFER-SPEC §4): tests #1, #2, #5, #6, #7, #8,
//! #9, #10, #11, #14 with their exact frozen names, plus the
//! turnstile and parked-default legs. Circuit-logic tests (#3, #4,
//! #12, #13) live in `mastercoin-stark/tests/stark_attack_suite.rs`.
//!
//! Every test pairs a liveness assertion (a valid private operation
//! must succeed) with its attack assertion (the malicious operation
//! must be refused with the frozen error variant, changing nothing).
//! The STARK verifier is a deterministic fake entering only through
//! the `PrivateProofVerifier` trait, exactly like the signature,
//! deposit, and L1-exit fakes in `attack_suite.rs`: the fake accepts
//! precisely one proof blob per `(network, statement)`, so mutating
//! any statement field or proof byte is a proof failure — the same
//! contract the real Plonky3 verifier must satisfy in Slice B.

use mastercoin_ledger_core::wal::WalRecord;
use mastercoin_ledger_core::{
    shield_signing_bytes, AccountId, DepositId, DepositProof, DepositVerifier, EpochId,
    ExitPrecommitment, ExitRequest, L1ExitProof, L1ExitVerifier, LedgerError, LedgerNetwork,
    LedgerState, PayloadAvailability, PayloadStatus, PrivateDeltaMode, PrivateProofVerifier,
    PrivateTransfer, PrivateTransferStatement, ShieldAuth, Signature, SignatureVerifier,
    SignedExit, Transition, TransitionReceipt, WalSink, BABY_BEAR_P, MAX_STARK_PROOF_BYTES,
    MIN_L1_CONFIRMATIONS,
};

const ASSET: u32 = 31;
const NET: LedgerNetwork = LedgerNetwork::Mainnet;

fn acct(seed: u8) -> AccountId {
    let mut a = [seed; 33];
    a[0] = 0x02;
    a
}

/// A canonical, non-zero digest for a small seed.
fn digest(seed: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8u32 {
        let w = seed
            .wrapping_mul(1000)
            .wrapping_add(i * 17 + 3)
            % (BABY_BEAR_P - 1);
        out[(i * 4) as usize..(i * 4 + 4) as usize].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn must_ok(r: &Result<TransitionReceipt, LedgerError>, what: &str) {
    match r {
        Ok(_) => {}
        Err(e) => panic!("liveness: {what} must succeed, got {e:?}"),
    }
}

// ---------- fakes (evidence enters only via traits) ----------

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
impl VecWal {
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for r in &self.records {
            out.extend_from_slice(&r.encode().expect("encode WAL record"));
        }
        out
    }
}

// ---------- mock STARK verifier ----------

fn mock_word(d: &[u8; 32], i: usize) -> u32 {
    u32::from_be_bytes([d[i * 4], d[i * 4 + 1], d[i * 4 + 2], d[i * 4 + 3]])
}

/// Deterministic, canonical mock Merkle hash. Test-only: it stands in
/// for `Poseidon2BabyBear<24>` so the ledger-side frontier/root logic
/// can be exercised; it is not a cryptographic hash.
fn mock_hash(network: LedgerNetwork, level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        let mut v = mock_word(left, i)
            .wrapping_mul(0x9E37_79B1)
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

/// The one proof blob the mock accepts for `(network, statement)`:
/// a fold over every statement byte, so mutating the mode, asset,
/// bound account, root, nullifiers, or commitments invalidates it.
fn expected_proof(network: LedgerNetwork, st: &PrivateTransferStatement) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.push(network.tag_byte());
    bytes.extend_from_slice(&network.chain_id().to_be_bytes());
    bytes.extend_from_slice(&st.asset.to_be_bytes());
    bytes.push(st.mode.tag_byte());
    bytes.extend_from_slice(&st.delta_amount.to_be_bytes());
    match &st.bound_account {
        None => {
            bytes.push(0);
            bytes.extend_from_slice(&[0u8; 33]);
        }
        Some(a) => {
            bytes.push(1);
            bytes.extend_from_slice(a);
        }
    }
    bytes.extend_from_slice(&st.merkle_root);
    bytes.extend_from_slice(&st.nullifiers[0]);
    bytes.extend_from_slice(&st.nullifiers[1]);
    bytes.extend_from_slice(&st.new_commitments[0]);
    bytes.extend_from_slice(&st.new_commitments[1]);
    let mut fold = [0u8; 32];
    for (j, b) in bytes.iter().enumerate() {
        fold[j % 32] ^= b ^ (j as u8).wrapping_mul(7);
    }
    let mut out = b"MOCKSTARK1".to_vec();
    out.extend_from_slice(&fold);
    out
}

struct MockPrivateVerifier;
impl PrivateProofVerifier for MockPrivateVerifier {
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

// ---------- harness ----------

struct Harness {
    state: LedgerState,
    deposits: FakeDeposits,
    l1_exits: FakeL1Exits,
    wal: VecWal,
    network: LedgerNetwork,
}

impl Harness {
    fn new() -> Self {
        Self::with_network(NET)
    }

    fn with_network(network: LedgerNetwork) -> Self {
        Harness {
            state: LedgerState::with_network(network),
            deposits: FakeDeposits { confirmed: Vec::new() },
            l1_exits: FakeL1Exits::default(),
            wal: VecWal::default(),
            network,
        }
    }

    fn apply(&mut self, t: &Transition) -> Result<TransitionReceipt, LedgerError> {
        self.state
            .apply_transition(t, &FakeVerifier, &self.deposits, &self.l1_exits, &mut self.wal)
    }

    fn apply_private(&mut self, t: &Transition) -> Result<TransitionReceipt, LedgerError> {
        self.state.apply_transition_with_private(
            t,
            &FakeVerifier,
            &self.deposits,
            &self.l1_exits,
            &MockPrivateVerifier,
            &mut self.wal,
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
        let r = self.apply(&Transition::PegInCredit { proof, exit_precommitment: pre });
        must_ok(&r, "peg-in credit against a confirmed deposit");
    }

    fn root(&self) -> [u8; 32] {
        self.state
            .current_note_root()
            .unwrap_or_else(|| MockPrivateVerifier.empty_merkle_root(self.network))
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
            &shield_signing_bytes(self.network, &from, ASSET, amount, nonce, &st.new_commitments),
        );
        Transition::PrivateTransfer(PrivateTransfer {
            stark_proof: expected_proof(self.network, &st),
            statement: st,
            shield_auth: Some(ShieldAuth { from, nonce, signature: sig }),
            encrypted_memos: Vec::new(),
        })
    }

    fn transfer_tx(&self, nf: u32, cm: u32) -> Transition {
        let st = self.statement(PrivateDeltaMode::Transfer, 0, None, nf, cm);
        Transition::PrivateTransfer(PrivateTransfer {
            stark_proof: expected_proof(self.network, &st),
            statement: st,
            shield_auth: None,
            encrypted_memos: Vec::new(),
        })
    }

    fn unshield_tx(&self, to: AccountId, amount: u64, nf: u32, cm: u32) -> Transition {
        let st = self.statement(PrivateDeltaMode::Unshield, amount, Some(to), nf, cm);
        Transition::PrivateTransfer(PrivateTransfer {
            stark_proof: expected_proof(self.network, &st),
            statement: st,
            shield_auth: None,
            encrypted_memos: Vec::new(),
        })
    }

    fn shield(&mut self, from: AccountId, amount: u64, nonce: u64, nf: u32, cm: u32) {
        let t = self.shield_tx(from, amount, nonce, nf, cm);
        let r = self.apply_private(&t);
        must_ok(&r, "valid shield (private peg-in)");
    }

    fn anchor(&mut self) {
        let epoch = self.state.current_epoch();
        let c = self.state.state_commitment().expect("state commitment");
        let r = self.apply(&Transition::EpochAnchor {
            epoch,
            state_commitment: c,
            payload_commitment: [0x50; 32],
            anchor_txid: [0xAA; 32],
        });
        must_ok(&r, "anchoring the current epoch");
    }

    /// I4': transparent balances + shielded supply == reserve.
    fn assert_conservation(&self) {
        assert_eq!(
            self.state.total_balances(ASSET) + self.state.shielded_supply(ASSET),
            self.state.reserve(ASSET),
            "extended conservation I4' must hold"
        );
    }
}

fn as_private(t: &Transition) -> PrivateTransfer {
    match t {
        Transition::PrivateTransfer(pt) => pt.clone(),
        other => panic!("expected PrivateTransfer, got {other:?}"),
    }
}

// ---------- spec §4 attack matrix (state-level tests) ----------

#[test]
fn attack_double_spend_nullifier_same_tx_and_cross_epoch_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    h.shield(alice, 40, 0, 100, 200);
    // Liveness: a first spend of fresh nullifiers succeeds.
    let spend = h.transfer_tx(300, 400);
    let r = h.apply_private(&spend);
    must_ok(&r, "first spend of fresh nullifiers");

    // Same-tx double spend: nf_0 == nf_1.
    let mut dup = as_private(&h.transfer_tx(500, 600));
    dup.statement.nullifiers[1] = dup.statement.nullifiers[0];
    dup.stark_proof = expected_proof(NET, &dup.statement);
    let r = h.apply_private(&Transition::PrivateTransfer(dup));
    assert!(
        matches!(r, Err(LedgerError::DuplicateNullifierInTx)),
        "nf_0 == nf_1 must refuse as DuplicateNullifierInTx, got {r:?}"
    );

    // Cross-epoch replay: anchor, then resubmit the first spend.
    h.anchor();
    let notes_before = h.state.note_count();
    let mut replay = as_private(&spend);
    replay.statement.new_commitments = [digest(700), digest(10_700)];
    replay.stark_proof = expected_proof(NET, &replay.statement);
    let r = h.apply_private(&Transition::PrivateTransfer(replay));
    assert!(
        matches!(r, Err(LedgerError::NullifierAlreadySpent)),
        "replayed nullifier must refuse as NullifierAlreadySpent, got {r:?}"
    );
    assert_eq!(h.state.note_count(), notes_before, "refusal changes nothing");
    h.assert_conservation();
}

#[test]
fn attack_noncanonical_field_limb_nullifier_aliasing_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    h.shield(alice, 40, 0, 100, 200);
    let spend = h.transfer_tx(300, 400);
    let r = h.apply_private(&spend);
    must_ok(&r, "canonical spend (liveness)");

    // Alias: add p to word 0 of the spent nf_0. The bytes are fresh
    // to a BTreeSet<[u8;32]> but congruent mod p; canonicality must
    // refuse before the spent-set lookup or any proof work.
    let mut aliased = as_private(&spend);
    let w0 = mock_word(&aliased.statement.nullifiers[0], 0) + BABY_BEAR_P;
    aliased.statement.nullifiers[0][0..4].copy_from_slice(&w0.to_be_bytes());
    aliased.statement.new_commitments = [digest(800), digest(10_800)];
    aliased.stark_proof = expected_proof(NET, &aliased.statement);
    let r = h.apply_private(&Transition::PrivateTransfer(aliased));
    assert!(
        matches!(r, Err(LedgerError::NonCanonicalFieldEncoding)),
        "nf + p alias must refuse as NonCanonicalFieldEncoding, got {r:?}"
    );
    // Exactly p is also non-canonical, in any digest slot.
    let mut at_p = as_private(&h.transfer_tx(900, 1000));
    at_p.statement.new_commitments[0][0..4].copy_from_slice(&BABY_BEAR_P.to_be_bytes());
    let r = h.apply_private(&Transition::PrivateTransfer(at_p));
    assert!(matches!(r, Err(LedgerError::NonCanonicalFieldEncoding)), "got {r:?}");
    h.assert_conservation();
}

#[test]
fn attack_forged_or_evicted_merkle_root_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    h.shield(alice, 40, 0, 100, 200);

    // Forged root: well-formed canonical digest this state never made.
    let mut forged = as_private(&h.transfer_tx(300, 400));
    forged.statement.merkle_root = digest(999_999);
    forged.stark_proof = expected_proof(NET, &forged.statement);
    let r = h.apply_private(&Transition::PrivateTransfer(forged));
    assert!(
        matches!(r, Err(LedgerError::UnknownMerkleRoot)),
        "attacker-built root must refuse as UnknownMerkleRoot, got {r:?}"
    );

    // Evicted root: the empty-tree root was valid at genesis; push it
    // out of the 128-root window with real transfers, then reuse it.
    let empty_root = MockPrivateVerifier.empty_merkle_root(NET);
    assert!(h.state.is_known_merkle_root(&empty_root), "empty root starts known");
    let mut seed = 1_000u32;
    while h.state.is_known_merkle_root(&empty_root) {
        let t = h.transfer_tx(seed, seed + 50_000);
        let r = h.apply_private(&t);
        must_ok(&r, "window-filling private transfer");
        seed += 1;
        assert!(seed < 1_200, "empty root must evict within the window budget");
    }
    let mut stale = as_private(&h.transfer_tx(seed, seed + 50_000));
    stale.statement.merkle_root = empty_root;
    stale.stark_proof = expected_proof(NET, &stale.statement);
    let r = h.apply_private(&Transition::PrivateTransfer(stale));
    assert!(
        matches!(r, Err(LedgerError::UnknownMerkleRoot)),
        "evicted root must refuse as UnknownMerkleRoot, got {r:?}"
    );
    h.assert_conservation();
}

#[test]
fn attack_malformed_truncated_mutated_and_oversized_fri_proof_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    h.shield(alice, 40, 0, 100, 200);
    let good = h.transfer_tx(300, 400);
    let r = h.apply_private(&good);
    must_ok(&r, "well-formed proof (liveness)");
    let notes = h.state.note_count();

    // One flipped bit anywhere in the blob.
    let mut mutated = as_private(&h.transfer_tx(500, 600));
    let last = mutated.stark_proof.len() - 1;
    mutated.stark_proof[last] ^= 0x01;
    let r = h.apply_private(&Transition::PrivateTransfer(mutated));
    assert!(matches!(r, Err(LedgerError::InvalidStarkProof)), "got {r:?}");

    // Truncated and empty blobs.
    let mut truncated = as_private(&h.transfer_tx(500, 600));
    truncated.stark_proof.truncate(10);
    let r = h.apply_private(&Transition::PrivateTransfer(truncated));
    assert!(matches!(r, Err(LedgerError::InvalidStarkProof)), "got {r:?}");
    let mut empty = as_private(&h.transfer_tx(500, 600));
    empty.stark_proof.clear();
    let r = h.apply_private(&Transition::PrivateTransfer(empty));
    assert!(matches!(r, Err(LedgerError::InvalidStarkProof)), "got {r:?}");

    // One byte over the intake cap: refused by size, before verify.
    // Cap raised to 262_144 = 256 KiB per Antony approval t794s2755,
    // 9:15 AM ET 22 Dec 2026, so oversized is now 262_145 bytes.
    let mut oversized = as_private(&h.transfer_tx(500, 600));
    oversized.stark_proof = vec![0u8; MAX_STARK_PROOF_BYTES + 1];
    let r = h.apply_private(&Transition::PrivateTransfer(oversized));
    assert!(
        matches!(r, Err(LedgerError::ProofTooLarge)),
        "262_145-byte proof must refuse as ProofTooLarge, got {r:?}"
    );
    // The old oversized size (131_073 bytes, one over the former
    // 128 KiB cap) now passes the size gate: it must be refused by
    // the verifier as InvalidStarkProof, never as ProofTooLarge,
    // and never accepted.
    let mut formerly_oversized = as_private(&h.transfer_tx(500, 600));
    formerly_oversized.stark_proof = vec![0u8; 131_073];
    let r = h.apply_private(&Transition::PrivateTransfer(formerly_oversized));
    assert!(
        matches!(r, Err(LedgerError::InvalidStarkProof)),
        "131_073-byte proof must pass the 256 KiB size gate and refuse as \
         InvalidStarkProof (not ProofTooLarge, not accepted), got {r:?}"
    );
    assert_eq!(h.state.note_count(), notes, "every refusal changes nothing");
    h.assert_conservation();
}

#[test]
fn attack_cross_network_and_chain_id_proof_replay_refused() {
    let alice = acct(1);
    // Build a valid spend on signet (tag 0x02, chain 0x4D53_4302).
    let mut signet = Harness::with_network(LedgerNetwork::Signet);
    signet.fund(alice, 100, 1, None);
    signet.shield(alice, 40, 0, 100, 200);
    let signet_spend = signet.transfer_tx(300, 400);
    let r = signet.apply_private(&signet_spend);
    must_ok(&r, "valid signet spend on signet (liveness)");

    // Replay it verbatim on mainnet: its root was never produced by
    // the mainnet state (roots are network-bound), and even a direct
    // verifier call for the wrong network refuses the proof, because
    // network tag + chain_id are public inputs.
    let mut mainnet = Harness::new();
    mainnet.fund(alice, 100, 1, None);
    mainnet.shield(alice, 40, 0, 100, 200);
    let r = mainnet.apply_private(&signet_spend);
    assert!(
        matches!(
            r,
            Err(LedgerError::UnknownMerkleRoot) | Err(LedgerError::InvalidStarkProof)
        ),
        "signet proof on mainnet must refuse, got {r:?}"
    );
    let owned = as_private(&signet_spend);
    let st = &owned.statement;
    let proof = expected_proof(LedgerNetwork::Signet, st);
    assert!(matches!(
        MockPrivateVerifier.verify_private_transfer(LedgerNetwork::Testnet, st, &proof),
        Err(LedgerError::InvalidStarkProof)
    ));
    assert!(matches!(
        MockPrivateVerifier.verify_private_transfer(LedgerNetwork::Mainnet, st, &proof),
        Err(LedgerError::InvalidStarkProof)
    ));
    mainnet.assert_conservation();
}

#[test]
fn attack_reorg_unwind_and_wal_replay_never_resurrect_nullifier() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    h.shield(alice, 40, 0, 100, 200);
    let spend = h.transfer_tx(300, 400);
    let r = h.apply_private(&spend);
    must_ok(&r, "spend before anchor (liveness)");
    let spent_nf = as_private(&spend).statement.nullifiers[0];
    h.anchor();
    let epoch = h.state.current_epoch() - 1;

    // Unwind the anchor (allowed: no post-anchor activity). I9: it
    // un-closes the epoch only; transitions and nullifiers persist.
    let r = h.apply(&Transition::UnwindEpoch { epoch });
    must_ok(&r, "unwinding a fresh anchor with no later activity");
    assert!(h.state.nullifier_spent(&spent_nf), "unwind must not resurrect");

    // Replay the full WAL: plain replay refuses private records
    // without a verifier; verifier replay reproduces the spent set.
    let bytes = h.wal.bytes();
    assert!(matches!(
        LedgerState::replay(&bytes),
        Err(LedgerError::PrivateVerifierRequired)
    ));
    let mut restored = LedgerState::replay_for_network_with_private(&bytes, NET, &MockPrivateVerifier)
        .expect("replay with verifier");
    assert!(restored.nullifier_spent(&spent_nf), "replay must keep nf spent");
    assert_eq!(restored.shielded_supply(ASSET), 40);
    assert_eq!(restored.note_count(), h.state.note_count());

    // Resubmit the spent nullifier on both states.
    for state in [&mut h.state, &mut restored] {
        let mut dead_wal = VecWal::default();
        let mut retry = as_private(&spend);
        retry.statement.new_commitments = [digest(700), digest(10_700)];
        let r = state.apply_transition_with_private(
            &Transition::PrivateTransfer(retry),
            &FakeVerifier,
            &FakeDeposits { confirmed: Vec::new() },
            &FakeL1Exits::default(),
            &MockPrivateVerifier,
            &mut dead_wal,
        );
        assert!(
            matches!(r, Err(LedgerError::NullifierAlreadySpent)),
            "resurrected spend must refuse, got {r:?}"
        );
        assert!(dead_wal.records.is_empty(), "refusal must not append WAL");
    }
    h.assert_conservation();
}

#[test]
fn attack_unshield_recipient_substitution_malleability_refused() {
    let alice = acct(1);
    let david = acct(2);
    let attacker = acct(9);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    h.shield(alice, 40, 0, 100, 200);

    // Liveness: unshield to David lands exactly there.
    let to_david = h.unshield_tx(david, 15, 300, 400);
    let r = h.apply_private(&to_david);
    must_ok(&r, "unshield to the bound recipient");
    assert_eq!(h.state.balance_of(&david, ASSET), 15);

    // Attack: same proof, bound account swapped to the attacker. The
    // account is a public input, so the proof no longer verifies.
    let mut hijacked = as_private(&h.unshield_tx(david, 10, 500, 600));
    hijacked.statement.bound_account = Some(attacker);
    let r = h.apply_private(&Transition::PrivateTransfer(hijacked));
    assert!(
        matches!(r, Err(LedgerError::InvalidStarkProof)),
        "recipient substitution must refuse as InvalidStarkProof, got {r:?}"
    );
    assert_eq!(h.state.balance_of(&attacker, ASSET), 0);
    assert_eq!(h.state.shielded_supply(ASSET), 25, "pool unchanged by refusal");
    h.assert_conservation();
}

#[test]
fn attack_shield_pegin_commitment_frontrun_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);

    // Liveness: Alice's own shield lands.
    let legit = h.shield_tx(alice, 40, 0, 100, 200);
    let r = h.apply_private(&legit);
    must_ok(&r, "Alice's signed shield");

    // Attack 1: reuse Alice's (nonce-1) shield signature shape with
    // the attacker's own output commitments. The tag-0x04 message
    // binds cm_out_0/cm_out_1, so the transplanted signature fails.
    let mut frontrun = as_private(&h.shield_tx(alice, 30, 1, 300, 400));
    let good_sig = frontrun.shield_auth.as_ref().expect("auth").signature;
    frontrun.statement.new_commitments = [digest(777), digest(10_777)];
    frontrun.shield_auth.as_mut().expect("auth").signature = good_sig;
    frontrun.stark_proof = expected_proof(NET, &frontrun.statement);
    let wal_len = h.wal.records.len();
    let r = h.apply_private(&Transition::PrivateTransfer(frontrun));
    assert!(
        matches!(r, Err(LedgerError::BadSignature)),
        "commitment swap under a reused signature must refuse, got {r:?}"
    );

    // Attack 2: signature made over the same layout but with the
    // Transfer tag (0x01) instead of Shield (0x04).
    let mut cross_tag = as_private(&h.shield_tx(alice, 30, 1, 300, 400));
    let mut wrong_tag_msg = shield_signing_bytes(
        NET,
        &alice,
        ASSET,
        30,
        1,
        &cross_tag.statement.new_commitments,
    );
    wrong_tag_msg[5] = 0x01;
    cross_tag.shield_auth.as_mut().expect("auth").signature = fake_sign(&alice, &wrong_tag_msg);
    let r = h.apply_private(&Transition::PrivateTransfer(cross_tag));
    assert!(
        matches!(r, Err(LedgerError::BadSignature)),
        "cross-tag signature must refuse as BadSignature, got {r:?}"
    );
    assert_eq!(h.wal.records.len(), wal_len, "refusals must not append WAL");
    assert_eq!(h.state.nonce_of(&alice), 1, "refusals must not consume nonce");
    h.assert_conservation();
}

#[test]
fn attack_duplicate_or_zero_output_commitment_fund_lock_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    h.shield(alice, 40, 0, 100, 200);
    let existing_cm = digest(200);

    // Empty leaf as an output.
    let mut zero_cm = as_private(&h.transfer_tx(300, 400));
    zero_cm.statement.new_commitments[0] = [0u8; 32];
    zero_cm.stark_proof = expected_proof(NET, &zero_cm.statement);
    let r = h.apply_private(&Transition::PrivateTransfer(zero_cm));
    assert!(
        matches!(r, Err(LedgerError::InvalidNoteCommitment)),
        "empty-leaf output must refuse, got {r:?}"
    );

    // cm_out_0 == cm_out_1.
    let mut twin = as_private(&h.transfer_tx(300, 400));
    twin.statement.new_commitments[1] = twin.statement.new_commitments[0];
    twin.stark_proof = expected_proof(NET, &twin.statement);
    let r = h.apply_private(&Transition::PrivateTransfer(twin));
    assert!(
        matches!(r, Err(LedgerError::DuplicateNoteCommitment)),
        "twin outputs must refuse, got {r:?}"
    );

    // A commitment already in the tree (would collide nullifiers and
    // lock reserve behind an unspendable duplicate note).
    let mut dupe = as_private(&h.transfer_tx(300, 400));
    dupe.statement.new_commitments[0] = existing_cm;
    dupe.stark_proof = expected_proof(NET, &dupe.statement);
    let r = h.apply_private(&Transition::PrivateTransfer(dupe));
    assert!(
        matches!(r, Err(LedgerError::DuplicateNoteCommitment)),
        "reused commitment must refuse, got {r:?}"
    );

    // Liveness: fresh outputs still land.
    let ok = h.transfer_tx(300, 400);
    let r = h.apply_private(&ok);
    must_ok(&r, "fresh output commitments");
    h.assert_conservation();
}

fn precommitment(account: AccountId) -> ExitPrecommitment {
    ExitPrecommitment {
        account,
        asset: ASSET,
        l1_destination: [0xD0; 32],
        exit_template_hash: [0x41; 32],
    }
}

fn signed_exit(from: AccountId, amount: u64, nonce: u64) -> Transition {
    let exit = ExitRequest {
        from,
        asset: ASSET,
        amount,
        nonce,
        l1_destination: [0xD0; 32],
    };
    let signature = fake_sign(&from, &exit.signing_bytes(NET));
    Transition::Exit(SignedExit { exit, signature })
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
        l1_destination: [0xD0; 32],
        l1_height: 200,
        l1_confirmations: MIN_L1_CONFIRMATIONS,
    }
}

#[test]
fn attack_withheld_da_unshield_and_l1_force_exit_race_safe() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, Some(precommitment(alice)));
    h.shield(alice, 40, 0, 100, 200);
    h.anchor();
    let anchored_epoch = h.state.current_epoch() - 1;

    // DA withheld and escalated (I8): status reports it, but no
    // individual claim is gated by it.
    let status = h
        .state
        .payload_status(anchored_epoch, &FakeOracle { available: false });
    assert_eq!(status, PayloadStatus::WithheldEscalated);

    // Unshield to Alice's own pre-committed account still succeeds.
    let back = h.unshield_tx(alice, 15, 300, 400);
    let r = h.apply_private(&back);
    must_ok(&r, "unshield under withheld DA (I8)");
    assert_eq!(h.state.balance_of(&alice, ASSET), 75);

    // Race order A: cooperative Exit drains 75 first; a racing
    // ImportL1Exit for the same funds then has nothing to burn.
    let r = h.apply(&signed_exit(alice, 75, 1));
    must_ok(&r, "force-exit of the unshielded balance");
    let proof = l1_exit_proof(alice, 1, 7);
    h.l1_exits.confirmed.push(proof.clone());
    let r = h.apply(&Transition::ImportL1Exit { proof });
    assert!(
        matches!(r, Err(LedgerError::InsufficientBalance)),
        "second exit leg must refuse (I5), got {r:?}"
    );
    h.assert_conservation();

    // Race order B (fresh state): ImportL1Exit first, Exit second.
    let mut h2 = Harness::new();
    h2.fund(alice, 50, 1, Some(precommitment(alice)));
    let proof = l1_exit_proof(alice, 50, 9);
    h2.l1_exits.confirmed.push(proof.clone());
    let r = h2.apply(&Transition::ImportL1Exit { proof });
    must_ok(&r, "importing the confirmed L1 force-exit first");
    let r = h2.apply(&signed_exit(alice, 1, 0));
    assert!(
        matches!(r, Err(LedgerError::InsufficientBalance)),
        "second exit leg must refuse (I5), got {r:?}"
    );
    h2.assert_conservation();
}

// ---------- extra legs required by §1.3/§3 (beyond the frozen 14) ----------

#[test]
fn unshield_turnstile_exceeded_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    h.shield(alice, 40, 0, 100, 200);
    // Try to release 41 of the 40 shielded: the turnstile refuses
    // before any proof is consulted, isolating transparent balances.
    let greedy = h.unshield_tx(alice, 41, 300, 400);
    let r = h.apply_private(&greedy);
    assert!(
        matches!(r, Err(LedgerError::ShieldedTurnstileExceeded)),
        "over-release must refuse at the turnstile, got {r:?}"
    );
    // Exactly the shielded amount is releasable (liveness).
    let exact = h.unshield_tx(alice, 40, 300, 400);
    let r = h.apply_private(&exact);
    must_ok(&r, "unshielding exactly the pool supply");
    assert_eq!(h.state.shielded_supply(ASSET), 0);
    assert_eq!(h.state.balance_of(&alice, ASSET), 100);
    h.assert_conservation();
}

#[test]
fn private_transfer_parked_without_verifier_refused() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    // The plain boundary passes RejectPrivateProofs: even a transfer
    // the mock would accept is refused and changes nothing.
    let t = h.shield_tx(alice, 40, 0, 100, 200);
    let wal_len = h.wal.records.len();
    let r = h.apply(&t);
    assert!(
        matches!(r, Err(LedgerError::InvalidStarkProof)),
        "parked boundary must refuse private transfers, got {r:?}"
    );
    assert_eq!(h.wal.records.len(), wal_len);
    assert_eq!(h.state.balance_of(&alice, ASSET), 100);
    assert_eq!(h.state.note_count(), 0);
    // The same state still emits the frozen v1 commitment layout:
    // anchoring before any private note behaves exactly as #748.
    h.anchor();
    h.assert_conservation();
}

#[test]
fn settle_private_unshield_only_burns_an_applied_unshield_once() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    h.shield(alice, 40, 0, 100, 200);
    assert_eq!(h.state.balance_of(&alice, ASSET), 60);
    assert_eq!(h.state.reserve(ASSET), 100);

    // Forged settle: this Unshield statement was never applied, so
    // there is no credit of its to burn. It must refuse and append
    // nothing — before the guard, settle burned any funded
    // account on the caller's word alone.
    let forged = h.statement(PrivateDeltaMode::Unshield, 40, Some(alice), 900, 1000);
    let wal_len = h.wal.records.len();
    let r = h.state.settle_private_unshield(&forged, &mut h.wal);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "settling a never-applied unshield must refuse, got {r:?}"
    );
    assert_eq!(h.wal.records.len(), wal_len);
    assert_eq!(h.state.balance_of(&alice, ASSET), 60);
    assert_eq!(h.state.reserve(ASSET), 100);

    // The real Unshield credits 40 in-ledger; settling it burns
    // exactly that credit and its reserve backing.
    let un = h.unshield_tx(alice, 40, 300, 400);
    let Transition::PrivateTransfer(pt) = &un else { unreachable!() };
    let statement = pt.statement.clone();
    let r = h.apply_private(&un);
    must_ok(&r, "unshielding the shielded amount");
    assert_eq!(h.state.balance_of(&alice, ASSET), 100);
    h.state
        .settle_private_unshield(&statement, &mut h.wal)
        .expect("settling the just-applied unshield");
    assert_eq!(h.state.balance_of(&alice, ASSET), 60);
    assert_eq!(h.state.reserve(ASSET), 60);
    h.assert_conservation();

    // One-shot: the same statement cannot settle twice, even
    // though the account still holds enough to burn.
    let wal_len = h.wal.records.len();
    let r = h.state.settle_private_unshield(&statement, &mut h.wal);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "double settle must refuse, got {r:?}"
    );
    assert_eq!(h.wal.records.len(), wal_len);
    assert_eq!(h.state.balance_of(&alice, ASSET), 60);
    assert_eq!(h.state.reserve(ASSET), 60);

    // The settle counts in the epoch ([743-F5]): after anchoring, a
    // settle alone is enough activity to block UnwindEpoch.
    h.shield(alice, 10, 1, 500, 600);
    let un2 = h.unshield_tx(alice, 10, 700, 800);
    let Transition::PrivateTransfer(pt2) = &un2 else { unreachable!() };
    let statement2 = pt2.statement.clone();
    let r = h.apply_private(&un2);
    must_ok(&r, "second unshield");
    h.anchor();
    let epoch = h.state.current_epoch() - 1;
    h.state
        .settle_private_unshield(&statement2, &mut h.wal)
        .expect("settling after the anchor");
    let r = h.apply(&Transition::UnwindEpoch { epoch });
    assert!(
        matches!(r, Err(LedgerError::UnwindPostAnchorActivity)),
        "unwind after a post-anchor settle must refuse as activity, got {r:?}"
    );
    h.assert_conservation();

    // Replay rebuilds the same balances/reserve (and refuses to
    // re-settle either statement).
    let mut restored =
        LedgerState::replay_for_network_with_private(&h.wal.bytes(), NET, &MockPrivateVerifier)
            .expect("replay across settles");
    assert_eq!(restored.balance_of(&alice, ASSET), h.state.balance_of(&alice, ASSET));
    assert_eq!(restored.reserve(ASSET), h.state.reserve(ASSET));
    let mut sink = VecWal::default();
    let r = restored.settle_private_unshield(&statement, &mut sink);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "replayed state must not re-settle, got {r:?}"
    );
}

#[test]
fn private_state_commitment_v2_anchors_after_first_note() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 100, 1, None);
    let v1 = h.state.state_commitment().expect("v1 commitment");
    h.shield(alice, 40, 0, 100, 200);
    let v2 = h.state.state_commitment().expect("v2 commitment");
    assert_ne!(v1, v2, "first note must switch the commitment layout");
    // Anchoring binds the v2 commitment and replays end-to-end.
    h.anchor();
    let restored =
        LedgerState::replay_for_network_with_private(&h.wal.bytes(), NET, &MockPrivateVerifier)
            .expect("replay across the v2 anchor");
    assert_eq!(
        restored.state_commitment().expect("restored commitment"),
        h.state.state_commitment().expect("live commitment")
    );
    h.assert_conservation();
}

#[test]
fn attack_identical_amount_unshields_cannot_double_settle_after_replay() {
    let alice = acct(1);
    let mut h = Harness::new();
    h.fund(alice, 200, 1, None);
    h.shield(alice, 100, 0, 100, 200);
    let un1 = h.unshield_tx(alice, 40, 300, 400);
    let un2 = h.unshield_tx(alice, 40, 500, 600);
    let stmt1 = as_private(&un1).statement.clone();
    let stmt2 = as_private(&un2).statement.clone();
    must_ok(&h.apply_private(&un1), "first identical-amount unshield");
    must_ok(&h.apply_private(&un2), "second identical-amount unshield");
    h.state
        .settle_private_unshield(&stmt2, &mut h.wal)
        .expect("live settle of the second unshield");
    assert_eq!(h.state.balance_of(&alice, ASSET), 140);

    let mut restored =
        LedgerState::replay_for_network_with_private(&h.wal.bytes(), NET, &MockPrivateVerifier)
            .expect("replay with two identical-amount unshields");
    assert_eq!(restored.balance_of(&alice, ASSET), 140);
    let mut sink = VecWal::default();
    let r = restored.settle_private_unshield(&stmt2, &mut sink);
    assert!(
        matches!(r, Err(LedgerError::InvalidPrivateStatement)),
        "an already-settled unshield must not settle again after replay, got {r:?}"
    );
    restored
        .settle_private_unshield(&stmt1, &mut sink)
        .expect("the still-unsettled unshield settles exactly once after replay");
    assert_eq!(restored.balance_of(&alice, ASSET), 100);
}
