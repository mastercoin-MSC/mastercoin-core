//! Slice C daemon-wiring attack/acceptance suite.
//!
//! New-surface tests (no pre-fix behaviour existed to fail against;
//! the surface itself is new in Slice C):
//! `mainnet_rejects_ledger_transfer_signet_accepts`,
//! `wal_crash_replay_to_last_committed_record` (core `replay`
//! refuses a torn WAL per I11 — crash-safe *recovery to the last
//! committed record* is the new daemon behaviour under test),
//! `competing_anchors_first_valid_wins_fp4`,
//! `unconfirmed_anchor_never_derives_state`.
//!
//! Tests over failure modes that pre-existed in partial form (these
//! fail if the Slice C guard is removed, because the frozen core
//! alone accepts the transition once its own checks pass):
//! `rbf_replaced_anchor_does_not_corrupt_state` (core has no notion
//! of an unconfirmed anchor — without the tracker's confirmation
//! gate in `LedgerDaemon::submit`, a mempool/RBF'd anchor applies),
//! `reorged_anchor_unwinds_then_reanchors` (core `UnwindEpoch`
//! existed; the daemon pairing of reorg observation → unwind is
//! what is exercised), and
//! `fee_attachment_cannot_malleate_signed_payload` (core signature
//! check existed; the relay digest/FP-1 gate is the new refusal
//! that fires *before* it, asserted separately).
//!
//! Sponsor-attribution forgery coverage lives in
//! `mastercoin-sponsor` (`mode2` tests + `tests/mode2_absorption.rs`).

use mastercoin_ledger_core::daemon::{
    LedgerDaemon, ObservedAnchor, VecWalSink as DaemonVecWalSink,
};
use mastercoin_ledger_core::wal::WalRecord;
use mastercoin_ledger_core::{
    attach_fees, load_daemon_from_file, load_daemon_from_wal_bytes, recover_wal_bytes,
    verify_relay_package, AccountId, DaemonError, DepositProof, DepositVerifier, FeeAttachment,
    L1ExitProof, L1ExitVerifier, LedgerError, LedgerNetwork, LedgerState, RelayEnvelope,
    Signature, SignatureVerifier, SignedTransfer, Transfer, Transition,
    SIGHASH_ALL_ANYONECANPAY, MIN_L1_CONFIRMATIONS,
};

const ASSET: u32 = 31;
const HEIGHT: i64 = 900_000;

fn acct(seed: u8) -> AccountId {
    let mut a = [0u8; 33];
    a[0] = 0x02;
    a[1] = seed;
    a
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

#[derive(Default)]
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
impl L1ExitVerifier for NoL1Exits {
    fn verify_l1_exit(&self, _proof: &L1ExitProof) -> Result<(), LedgerError> {
        Err(LedgerError::L1ExitUnconfirmed)
    }
}

fn signed_transfer(net: LedgerNetwork, from: AccountId, to: AccountId, amount: u64, nonce: u64) -> SignedTransfer {
    let transfer = Transfer { from, to, asset: ASSET, amount, nonce };
    let signature = fake_sign(&from, &transfer.signing_bytes(net));
    SignedTransfer { transfer, signature }
}

fn funded_daemon(net: LedgerNetwork) -> (LedgerDaemon<DaemonVecWalSink>, FakeDeposits) {
    let alice = acct(1);
    let proof = DepositProof {
        deposit_id: [7u8; 36],
        account: alice,
        asset: ASSET,
        amount: 1_000,
        l1_height: 100,
        l1_confirmations: MIN_L1_CONFIRMATIONS,
    };
    let deposits = FakeDeposits { confirmed: vec![proof.clone()] };
    let mut daemon = LedgerDaemon::new(net, DaemonVecWalSink::default());
    if daemon.is_active(HEIGHT) {
        daemon
            .submit(
                &Transition::PegInCredit { proof, exit_precommitment: None },
                HEIGHT,
                &FakeVerifier,
                &deposits,
                &NoL1Exits,
            )
            .expect("fund alice on an active network");
    }
    (daemon, deposits)
}

/// Fund a state directly through the core (bypassing the daemon
/// gate) so mainnet tests can prove the *gate* — not an empty
/// balance — is what refuses the transfer.
fn funded_state_direct(net: LedgerNetwork) -> (LedgerState, Vec<u8>, FakeDeposits) {
    let alice = acct(1);
    let proof = DepositProof {
        deposit_id: [7u8; 36],
        account: alice,
        asset: ASSET,
        amount: 1_000,
        l1_height: 100,
        l1_confirmations: MIN_L1_CONFIRMATIONS,
    };
    let deposits = FakeDeposits { confirmed: vec![proof.clone()] };
    let mut state = LedgerState::with_network(net);
    let mut wal = DaemonVecWalSink::default();
    state
        .apply_transition(
            &Transition::PegInCredit { proof, exit_precommitment: None },
            &FakeVerifier,
            &deposits,
            &NoL1Exits,
            &mut wal,
        )
        .expect("direct core fund");
    (state, wal.bytes, deposits)
}

#[test]
fn mainnet_rejects_ledger_transfer_signet_accepts() {
    let (alice, bob) = (acct(1), acct(2));

    // Mainnet: even a perfectly valid, funded, correctly signed
    // transfer is refused by the activation gate and changes nothing.
    let (state, wal_bytes, deposits) = funded_state_direct(LedgerNetwork::Mainnet);
    let mut mainnet = LedgerDaemon::from_state(
        state,
        DaemonVecWalSink { bytes: wal_bytes },
    );
    assert_eq!(mainnet.balance_of(&alice, ASSET), 1_000);
    let st = signed_transfer(LedgerNetwork::Mainnet, alice, bob, 250, 0);
    let err = mainnet.submit(
        &Transition::Transfer(st),
        HEIGHT,
        &FakeVerifier,
        &deposits,
        &NoL1Exits,
    );
    assert_eq!(
        err,
        Err(DaemonError::NotActivated { network: LedgerNetwork::Mainnet, height: HEIGHT })
    );
    assert_eq!(mainnet.balance_of(&alice, ASSET), 1_000);
    assert_eq!(mainnet.balance_of(&bob, ASSET), 0);
    assert_eq!(mainnet.nonce_of(&alice), 0);

    // Signet: the identical flow is accepted, and read-only queries
    // serve the result.
    let (mut signet, deposits) = funded_daemon(LedgerNetwork::Signet);
    let st = signed_transfer(LedgerNetwork::Signet, alice, bob, 250, 0);
    signet
        .submit(&Transition::Transfer(st), HEIGHT, &FakeVerifier, &deposits, &NoL1Exits)
        .expect("signet accepts the same transfer");
    assert_eq!(signet.balance_of(&alice, ASSET), 750);
    assert_eq!(signet.balance_of(&bob, ASSET), 250);
    assert_eq!(signet.nonce_of(&alice), 1);
    assert_eq!(signet.current_epoch(), 0);
    assert!(signet.state_commitment().is_ok());

    // Regtest exercises the path too; testnet stays inert.
    assert!(LedgerDaemon::new(LedgerNetwork::Regtest, DaemonVecWalSink::default()).is_active(1));
    assert!(!LedgerDaemon::new(LedgerNetwork::Testnet, DaemonVecWalSink::default()).is_active(HEIGHT));
}

#[test]
fn wal_crash_replay_to_last_committed_record() {
    let (alice, bob) = (acct(1), acct(2));
    let (mut daemon, deposits) = funded_daemon(LedgerNetwork::Regtest);
    let st = signed_transfer(LedgerNetwork::Regtest, alice, bob, 100, 0);
    daemon
        .submit(&Transition::Transfer(st), 10, &FakeVerifier, &deposits, &NoL1Exits)
        .unwrap();

    // Committed WAL = peg-in + transfer. Simulate a kill mid-write
    // of a third record: only a torn prefix of its framing landed.
    // (DaemonVecWalSink bytes are exactly the persisted WAL bytes.)
    let committed = {
        // Rebuild the two committed records' bytes via a fresh run
        // is overkill; instead take them from a crash-safe load.
        // The daemon's sink is private, so use recovery over a WAL
        // we construct from a second identical daemon below.
        let (mut d2, dep2) = funded_daemon(LedgerNetwork::Regtest);
        let st2 = signed_transfer(LedgerNetwork::Regtest, alice, bob, 100, 0);
        d2.submit(&Transition::Transfer(st2), 10, &FakeVerifier, &dep2, &NoL1Exits)
            .unwrap();
        // Recover committed bytes by replaying through the file path:
        // encode the two records we know were applied.
        let mut bytes = Vec::new();
        bytes.extend(
            WalRecord::PegInCredited {
                deposit_id: [7u8; 36],
                account: alice,
                asset: ASSET,
                amount: 1_000,
                exit_precommitment: None,
            }
            .encode()
            .unwrap(),
        );
        bytes.extend(
            WalRecord::TransferApplied { from: alice, to: bob, asset: ASSET, amount: 100, nonce: 0 }
                .encode()
                .unwrap(),
        );
        bytes
    };

    let third = WalRecord::TransferApplied {
        from: alice,
        to: bob,
        asset: ASSET,
        amount: 50,
        nonce: 1,
    }
    .encode()
    .unwrap();
    let mut torn = committed.clone();
    torn.extend_from_slice(&third[..third.len() / 2]); // kill mid-write

    // The frozen core still refuses the torn WAL outright (I11)…
    assert!(LedgerState::replay_for_network(&torn, LedgerNetwork::Regtest).is_err());
    // …while daemon recovery replays to the last committed record.
    let recovery = recover_wal_bytes(&torn).unwrap();
    assert_eq!(recovery.committed_len, committed.len());
    assert_eq!(recovery.records, 2);
    assert!(recovery.discarded_bytes > 0);
    let (loaded, report) = load_daemon_from_wal_bytes(&torn, LedgerNetwork::Regtest).unwrap();
    assert_eq!(report, recovery);
    assert_eq!(loaded.balance_of(&alice, ASSET), 900);
    assert_eq!(loaded.balance_of(&bob, ASSET), 100);
    assert_eq!(loaded.nonce_of(&alice), 1);

    // File path: on-disk torn tail is truncated on open, and the
    // recovered daemon keeps working (next nonce is 1, not 2).
    let dir = std::env::temp_dir().join(format!("mcl-wal-crash-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ledger.wal");
    std::fs::write(&path, &torn).unwrap();
    let (mut file_daemon, file_report) =
        load_daemon_from_file(&path, LedgerNetwork::Regtest).unwrap();
    assert_eq!(file_report.committed_len, committed.len());
    assert_eq!(std::fs::metadata(&path).unwrap().len(), committed.len() as u64);
    let st = signed_transfer(LedgerNetwork::Regtest, alice, bob, 50, 1);
    file_daemon
        .submit(&Transition::Transfer(st), 11, &FakeVerifier, &deposits, &NoL1Exits)
        .expect("post-crash daemon accepts the retried transfer");
    assert_eq!(file_daemon.balance_of(&bob, ASSET), 150);
    let _ = std::fs::remove_dir_all(&dir);
}

fn anchor_transition(daemon: &LedgerDaemon<DaemonVecWalSink>, txid: [u8; 32]) -> Transition {
    Transition::EpochAnchor {
        epoch: daemon.current_epoch(),
        state_commitment: daemon.state_commitment().unwrap(),
        payload_commitment: [0xC0; 32],
        anchor_txid: txid,
    }
}

fn observed(daemon: &LedgerDaemon<DaemonVecWalSink>, txid: [u8; 32]) -> ObservedAnchor {
    ObservedAnchor::new(txid, daemon.current_epoch(), daemon.state_commitment().unwrap(), [0xC0; 32], None, None)
}

#[test]
fn unconfirmed_anchor_never_derives_state() {
    let (mut daemon, deposits) = funded_daemon(LedgerNetwork::Signet);
    let txid = [0xA1; 32];
    daemon.anchors.observe_mempool(observed(&daemon, txid));
    let t = anchor_transition(&daemon, txid);
    assert_eq!(
        daemon.submit(&t, HEIGHT, &FakeVerifier, &deposits, &NoL1Exits),
        Err(DaemonError::AnchorNotConfirmed)
    );
    assert_eq!(daemon.current_epoch(), 0);
}

#[test]
fn rbf_replaced_anchor_does_not_corrupt_state() {
    let (alice, bob) = (acct(1), acct(2));
    let (mut daemon, deposits) = funded_daemon(LedgerNetwork::Signet);
    let before = daemon.state_commitment().unwrap();
    let doomed = [0xB0u8; 32];
    daemon.anchors.observe_mempool(observed(&daemon, doomed));
    // Carrier RBF-replaced before confirmation: forgotten, and no
    // state was ever derived from it.
    daemon.anchors.rbf_replaced(&doomed).unwrap();
    let t = anchor_transition(&daemon, doomed);
    assert_eq!(
        daemon.submit(&t, HEIGHT, &FakeVerifier, &deposits, &NoL1Exits),
        Err(DaemonError::AnchorNotConfirmed)
    );
    assert_eq!(daemon.state_commitment().unwrap(), before);
    assert_eq!(daemon.current_epoch(), 0);
    // Ledger keeps working provisionally in the same epoch.
    let st = signed_transfer(LedgerNetwork::Signet, alice, bob, 10, 0);
    daemon
        .submit(&Transition::Transfer(st), HEIGHT, &FakeVerifier, &deposits, &NoL1Exits)
        .unwrap();
    assert_eq!(daemon.balance_of(&bob, ASSET), 10);
}

#[test]
fn competing_anchors_first_valid_wins_fp4() {
    let (mut daemon, deposits) = funded_daemon(LedgerNetwork::Signet);
    let later = [0xB2; 32];
    let earlier = [0xB1; 32];
    // Both confirmed; `earlier` sits at a lower (height, tx_index).
    let mut a_later = observed(&daemon, later);
    a_later.block_height = Some(HEIGHT + 1);
    a_later.tx_index = Some(0);
    let mut a_earlier = observed(&daemon, earlier);
    a_earlier.block_height = Some(HEIGHT);
    a_earlier.tx_index = Some(5);
    daemon.anchors.observe_confirmed(a_later);
    daemon.anchors.observe_confirmed(a_earlier);
    assert_eq!(daemon.anchors.winner(0).unwrap().txid, earlier);

    // The loser is refused even though it is confirmed and valid.
    let t_loser = anchor_transition(&daemon, later);
    assert_eq!(
        daemon.submit(&t_loser, HEIGHT + 1, &FakeVerifier, &deposits, &NoL1Exits),
        Err(DaemonError::AnchorNotWinner)
    );
    assert_eq!(daemon.current_epoch(), 0);
    // The winner settles the epoch.
    let t_winner = anchor_transition(&daemon, earlier);
    daemon
        .submit(&t_winner, HEIGHT + 1, &FakeVerifier, &deposits, &NoL1Exits)
        .unwrap();
    assert_eq!(daemon.current_epoch(), 1);
}

#[test]
fn reorged_anchor_unwinds_then_reanchors() {
    let (mut daemon, deposits) = funded_daemon(LedgerNetwork::Signet);
    let txid = [0xC1; 32];
    let mut a = observed(&daemon, txid);
    a.block_height = Some(HEIGHT);
    a.tx_index = Some(0);
    daemon.anchors.observe_confirmed(a);
    let pre_anchor_commitment = daemon.state_commitment().unwrap();
    let t = anchor_transition(&daemon, txid);
    daemon.submit(&t, HEIGHT, &FakeVerifier, &deposits, &NoL1Exits).unwrap();
    assert_eq!(daemon.current_epoch(), 1);

    // Reorg removes the anchor block before any post-anchor
    // activity: demote + unwind reopens epoch 0 with state exactly
    // as the pre-anchor transition log produced it.
    daemon.anchors.reorg_out(&txid).unwrap();
    daemon
        .submit(
            &Transition::UnwindEpoch { epoch: 0 },
            HEIGHT,
            &FakeVerifier,
            &deposits,
            &NoL1Exits,
        )
        .unwrap();
    assert_eq!(daemon.current_epoch(), 0);
    assert_eq!(daemon.state_commitment().unwrap(), pre_anchor_commitment);

    // It can re-anchor (possibly from a new carrier) afterwards.
    let txid2 = [0xC2; 32];
    let mut a2 = observed(&daemon, txid2);
    a2.block_height = Some(HEIGHT + 2);
    a2.tx_index = Some(0);
    daemon.anchors.observe_confirmed(a2);
    let t2 = anchor_transition(&daemon, txid2);
    daemon
        .submit(&t2, HEIGHT + 2, &FakeVerifier, &deposits, &NoL1Exits)
        .unwrap();
    assert_eq!(daemon.current_epoch(), 1);
}

#[test]
fn fee_attachment_cannot_malleate_signed_payload() {
    let (alice, bob) = (acct(1), acct(2));
    let (mut daemon, deposits) = funded_daemon(LedgerNetwork::Regtest);
    let holder_prevout = [0x11; 36];
    let signed = signed_transfer(LedgerNetwork::Regtest, alice, bob, 300, 0);

    // Without ANYONECANPAY the envelope cannot be relay-built.
    assert_eq!(
        RelayEnvelope::new(signed.clone(), 0x01, holder_prevout, [0u8; 64]),
        Err(DaemonError::MissingAnyoneCanPay)
    );

    // Holder authorizes the (prevout, sighash) binding with their
    // key (B-4); a relayer cannot forge this.
    let auth = fake_sign(
        &alice,
        &mastercoin_ledger_core::relay_holder_authorization_message(
            &signed, SIGHASH_ALL_ANYONECANPAY, &holder_prevout, LedgerNetwork::Regtest,
        ),
    );
    let envelope =
        RelayEnvelope::new(signed, SIGHASH_ALL_ANYONECANPAY, holder_prevout, auth).unwrap();
    // FP-1: funder may not "attach" the holder's own prevout.
    assert_eq!(
        attach_fees(
            envelope.clone(),
            FeeAttachment { funder_prevouts: vec![holder_prevout], fee_sats: 500, via_p2a: false },
            LedgerNetwork::Regtest,
        ),
        Err(DaemonError::FeeAttachmentInvalid)
    );

    // Honest third-party attachment: relayed and applied.
    let package = attach_fees(
        envelope.clone(),
        FeeAttachment { funder_prevouts: vec![[0x22; 36]], fee_sats: 500, via_p2a: false },
        LedgerNetwork::Regtest,
    )
    .unwrap();
    assert!(verify_relay_package(&package, LedgerNetwork::Regtest).is_ok());
    daemon
        .submit_relayed_transfer(&package, 10, &FakeVerifier, &deposits, &NoL1Exits)
        .expect("0-BTC holder transfer relayed by a fee-paying third party");
    assert_eq!(daemon.balance_of(&bob, ASSET), 300);

    // Malleation: bump the amount after attachment. The relay
    // digest refuses it before the core signature check, and the
    // daemon's relay entry point therefore never applies it.
    let mut malleated = package.clone();
    malleated.envelope.signed.transfer.amount = 999;
    malleated.envelope.signed.transfer.nonce = 1;
    assert_eq!(
        verify_relay_package(&malleated, LedgerNetwork::Regtest),
        Err(DaemonError::FeeAttachmentInvalid)
    );
    assert_eq!(
        daemon.submit_relayed_transfer(&malleated, 10, &FakeVerifier, &deposits, &NoL1Exits),
        Err(DaemonError::FeeAttachmentInvalid)
    );
    assert_eq!(daemon.balance_of(&bob, ASSET), 300);
    assert_eq!(daemon.nonce_of(&alice), 1);
}
