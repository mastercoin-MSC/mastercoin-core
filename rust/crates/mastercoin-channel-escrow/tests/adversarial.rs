//! Adversarial fail-closed tests for arbiter surety and channel escrow.

use mastercoin_channel_escrow::error::ChannelEscrowError;
use mastercoin_channel_escrow::{
    issue_profile, parse_command, verify_arbiter_eligible, ArbiterRegistry, ArbiterRevocation,
    ChannelCoordinator, ChannelEscrow, ChannelEscrowState, ChannelEscrowTerms, MockTransport,
    RulingOutcome, SignedAction, ACTION_DISPUTE, ACTION_FUND, ACTION_MILESTONE, ACTION_REFUND,
    ACTION_RELEASE, ACTION_RULE,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::Network;
use mastercoin_wire::tx::OutPoint;

const NOW: u64 = 1_800_000_000;
const CEILING: u64 = 50_000_000;
const AMOUNT: u64 = 10_000_000;

fn sk(seed: u8) -> SecretKey {
    let mut bytes = [0u8; 32];
    bytes[31] = seed;
    SecretKey::from_bytes(bytes, Network::Regtest).expect("valid key")
}

fn nonce(tag: u8) -> [u8; 32] {
    let mut n = [0u8; 32];
    n[0] = tag;
    n[31] = 0xa5;
    n
}

struct Fixture {
    buyer: SecretKey,
    seller: SecretKey,
    arbiter: SecretKey,
    insurer: SecretKey,
    registry: ArbiterRegistry,
    terms: ChannelEscrowTerms,
}

fn fixture() -> Fixture {
    fixture_with(Network::Regtest, 1, CEILING, NOW - 10, NOW + 10_000)
}

fn fixture_with(
    network: Network,
    property_id: u32,
    ceiling: u64,
    valid_from: u64,
    valid_until: u64,
) -> Fixture {
    let buyer = sk(11);
    let seller = sk(22);
    let arbiter = sk(33);
    let insurer = sk(44);
    let profile = issue_profile(
        &arbiter,
        &insurer,
        50,
        ceiling,
        Some("bond-address-example".into()),
        [0x11; 32],
        valid_from,
        valid_until,
    )
    .expect("profile");
    let mut registry = ArbiterRegistry::new();
    registry.register(profile, NOW).expect("register");
    let terms = ChannelEscrowTerms {
        network,
        property_id,
        amount_atomic: AMOUNT,
        buyer_pubkey: buyer.compressed_pubkey(),
        seller_pubkey: seller.compressed_pubkey(),
        arbiter_pubkey: arbiter.compressed_pubkey(),
        timeout_unix: NOW + 1_000,
        milestone_amounts: vec![AMOUNT],
    };
    Fixture {
        buyer,
        seller,
        arbiter,
        insurer,
        registry,
        terms,
    }
}

fn propose(fx: &Fixture) -> ChannelEscrow {
    ChannelEscrow::propose(fx.terms.clone(), &fx.registry, NOW).expect("propose")
}

fn fund(escrow: &mut ChannelEscrow, fx: &Fixture) {
    let auth = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_FUND,
        nonce(1),
        [0x21; 32],
        &fx.buyer,
    );
    escrow
        .mark_funded(
            &fx.registry,
            NOW,
            OutPoint {
                txid: [0xab; 32],
                vout: 1,
            },
            25_000,
            &auth,
        )
        .expect("fund");
}

fn milestone(escrow: &mut ChannelEscrow, fx: &Fixture) {
    let auth = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_MILESTONE,
        nonce(2),
        [0x22; 32],
        &fx.seller,
    );
    escrow.mark_milestone_pending(&auth, 0).expect("milestone");
}

#[test]
fn happy_path_release_after_milestone() {
    let fx = fixture();
    let mut escrow = propose(&fx);
    fund(&mut escrow, &fx);
    milestone(&mut escrow, &fx);
    let buyer = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RELEASE,
        nonce(3),
        [0x33; 32],
        &fx.buyer,
    );
    let seller = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RELEASE,
        nonce(3),
        [0x33; 32],
        &fx.seller,
    );
    escrow.release(&buyer, &seller).expect("release");
    assert_eq!(escrow.state, ChannelEscrowState::Released);
}

#[test]
fn invalid_release_from_proposed_and_funded_fails_closed() {
    let fx = fixture();
    let mut escrow = propose(&fx);
    let buyer = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RELEASE,
        nonce(3),
        [0x33; 32],
        &fx.buyer,
    );
    let seller = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RELEASE,
        nonce(3),
        [0x33; 32],
        &fx.seller,
    );
    let err = escrow.release(&buyer, &seller).unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::InvalidStateTransition { .. }
    ));

    fund(&mut escrow, &fx);
    let err = escrow.release(&buyer, &seller).unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::InvalidStateTransition { .. }
    ));
}

#[test]
fn fund_twice_is_invalid_transition() {
    let fx = fixture();
    let mut escrow = propose(&fx);
    fund(&mut escrow, &fx);
    let auth = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_FUND,
        nonce(9),
        [0x21; 32],
        &fx.buyer,
    );
    let err = escrow
        .mark_funded(
            &fx.registry,
            NOW,
            OutPoint {
                txid: [0xcd; 32],
                vout: 0,
            },
            25_000,
            &auth,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::InvalidStateTransition { .. }
    ));
}

#[test]
fn under_bonded_arbiter_rejected() {
    let fx = fixture_with(Network::Regtest, 1, AMOUNT - 1, NOW - 10, NOW + 10_000);
    let err = ChannelEscrow::propose(fx.terms.clone(), &fx.registry, NOW).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::UnderBonded { .. }));
}

#[test]
fn expired_surety_rejected() {
    let arbiter = sk(33);
    let insurer = sk(44);
    let profile = issue_profile(
        &arbiter,
        &insurer,
        10,
        CEILING,
        None,
        [0x44; 32],
        NOW - 100,
        NOW - 1,
    )
    .unwrap();
    let err = verify_arbiter_eligible(&profile, AMOUNT, NOW).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::SuretyExpired { .. }));
}

#[test]
fn revoked_arbiter_rejected() {
    let mut fx = fixture();
    let mut revocation = ArbiterRevocation {
        arbiter_pubkey: fx.arbiter.compressed_pubkey(),
        revoked_at_unix: NOW,
        reason_code: 1,
        signer_pubkey: fx.insurer.compressed_pubkey(),
        signature: Vec::new(),
    };
    revocation.sign(&fx.insurer).unwrap();
    fx.registry.apply_revocation(&revocation).unwrap();
    let err = ChannelEscrow::propose(fx.terms.clone(), &fx.registry, NOW).unwrap_err();
    assert_eq!(err, ChannelEscrowError::ArbiterRevoked);
}

#[test]
fn double_release_replay_fails_closed() {
    let fx = fixture();
    let mut escrow = propose(&fx);
    fund(&mut escrow, &fx);
    milestone(&mut escrow, &fx);
    let buyer = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RELEASE,
        nonce(3),
        [0x33; 32],
        &fx.buyer,
    );
    let seller = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RELEASE,
        nonce(3),
        [0x33; 32],
        &fx.seller,
    );
    escrow.release(&buyer, &seller).unwrap();
    let err = escrow.release(&buyer, &seller).unwrap_err();
    assert_eq!(err, ChannelEscrowError::DoubleSettlementReplay);
}

#[test]
fn arbiter_ruling_without_dispute_fails_closed() {
    let fx = fixture();
    let mut escrow = propose(&fx);
    fund(&mut escrow, &fx);
    milestone(&mut escrow, &fx);
    let payload = mastercoin_channel_escrow::codec::sha256_domain(
        b"ruling-outcome\0",
        &[RulingOutcome::ReleaseToSeller.as_byte()],
    );
    let ruling = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RULE,
        nonce(7),
        payload,
        &fx.arbiter,
    );
    let err = escrow
        .arbiter_rule(&fx.registry, NOW, &ruling, RulingOutcome::ReleaseToSeller)
        .unwrap_err();
    assert_eq!(err, ChannelEscrowError::UnauthorizedArbiterRuling);
}

#[test]
fn forged_profile_and_action_signatures_fail_closed() {
    let fx = fixture();
    let mut profile = fx
        .registry
        .get(&fx.arbiter.compressed_pubkey())
        .unwrap()
        .clone();
    profile.fee_bps = 99;
    let err = verify_arbiter_eligible(&profile, AMOUNT, NOW).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::InvalidSignature(_)));

    let mut escrow = propose(&fx);
    fund(&mut escrow, &fx);
    milestone(&mut escrow, &fx);
    let mut buyer = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RELEASE,
        nonce(3),
        [0x33; 32],
        &fx.buyer,
    );
    let seller = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RELEASE,
        nonce(3),
        [0x33; 32],
        &fx.seller,
    );
    buyer.signature[0] ^= 0xff;
    let err = escrow.release(&buyer, &seller).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::InvalidSignature(_)));
}

#[test]
fn forged_attestation_signature_rejected() {
    let arbiter = sk(33);
    let insurer = sk(44);
    let mut profile = issue_profile(
        &arbiter,
        &insurer,
        10,
        CEILING,
        None,
        [0x55; 32],
        NOW - 10,
        NOW + 100,
    )
    .unwrap();
    profile.attestation.insurer_signature[0] ^= 0x01;
    let err = verify_arbiter_eligible(&profile, AMOUNT, NOW).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::InvalidSignature(_)));
}

#[test]
fn seller_cannot_be_arbiter() {
    let mut fx = fixture();
    fx.terms.arbiter_pubkey = fx.seller.compressed_pubkey();
    let err = fx.terms.validate().unwrap_err();
    assert!(matches!(err, ChannelEscrowError::RoleCollision(_)));
}

#[test]
fn omni_mainnet_token_p2tr_funding_refused() {
    let fx = fixture_with(Network::Mainnet, 1, CEILING, NOW - 10, NOW + 10_000);
    let mut escrow = propose(&fx);
    let auth = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_FUND,
        nonce(1),
        [0x21; 32],
        &fx.buyer,
    );
    let err = escrow
        .mark_funded(
            &fx.registry,
            NOW,
            OutPoint {
                txid: [0xab; 32],
                vout: 1,
            },
            25_000,
            &auth,
        )
        .unwrap_err();
    assert_eq!(err, ChannelEscrowError::OmniMainnetTaprootRefused);
}

#[test]
fn dispute_then_arbiter_refund() {
    let fx = fixture();
    let mut escrow = propose(&fx);
    fund(&mut escrow, &fx);
    let dispute = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_DISPUTE,
        nonce(4),
        [0x44; 32],
        &fx.buyer,
    );
    escrow.open_dispute(&dispute, [0x77; 32]).unwrap();
    let payload = mastercoin_channel_escrow::codec::sha256_domain(
        b"ruling-outcome\0",
        &[RulingOutcome::RefundToBuyer.as_byte()],
    );
    let ruling = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RULE,
        nonce(5),
        payload,
        &fx.arbiter,
    );
    escrow
        .arbiter_rule(&fx.registry, NOW, &ruling, RulingOutcome::RefundToBuyer)
        .unwrap();
    assert_eq!(escrow.state, ChannelEscrowState::Refunded);
}

#[test]
fn coordinator_parser_and_mock_transport_never_need_network() {
    let fx = fixture();
    let mut escrow = propose(&fx);
    fund(&mut escrow, &fx);
    milestone(&mut escrow, &fx);

    let cmd = format!(
        "/escrow release {} {}",
        mastercoin_channel_escrow::codec::hex_encode(&escrow.terms.escrow_id()),
        mastercoin_channel_escrow::codec::hex_encode(&nonce(3))
    );
    parse_command(&cmd).expect("parse");

    let coordinator = ChannelCoordinator {
        registry: &fx.registry,
        now_unix: NOW,
    };
    let mut transport = MockTransport::default();
    let payload = coordinator
        .dispatch(&mut transport, "channel-1", &cmd, Some(&escrow))
        .expect("dispatch");
    assert!(payload.unsigned_psbt_base64.is_some());
    assert_eq!(transport.sent.len(), 1);
    assert!(!transport.sent[0].1.contains("xprv"));

    let err = parse_command("/escrow release deadbeef").unwrap_err();
    assert!(matches!(err, ChannelEscrowError::InvalidCommand(_)));
}

#[test]
fn oversized_command_rejected() {
    let huge = format!("/escrow release {}", "aa".repeat(3000));
    let err = parse_command(&huge).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::InvalidCommand(_)));
}

#[test]
fn refund_from_milestone_pending_is_invalid() {
    let fx = fixture();
    let mut escrow = propose(&fx);
    fund(&mut escrow, &fx);
    milestone(&mut escrow, &fx);
    let buyer = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_REFUND,
        nonce(8),
        [0x88; 32],
        &fx.buyer,
    );
    let err = escrow.refund(NOW, Some(&buyer), None).unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::InvalidStateTransition { .. }
    ));
}

#[test]
fn taproot_lock_has_three_distinct_leaves_and_p2tr_script() {
    let fx = fixture();
    let lock = fx.terms.validate().unwrap();
    assert_eq!(lock.script_pubkey.len(), 34);
    assert_eq!(lock.script_pubkey[0], 0x51);
    assert_ne!(lock.happy_leaf, lock.buyer_arbiter_leaf);
    assert_ne!(lock.happy_leaf, lock.seller_arbiter_leaf);
    assert_eq!(
        lock.control_block(mastercoin_channel_escrow::TapLeafKind::HappyPath)
            .len(),
        33 + 64
    );
}
