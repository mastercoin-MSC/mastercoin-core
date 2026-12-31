//! Adversarial fail-closed tests for arbiter surety and channel escrow.

use mastercoin_channel_escrow::error::ChannelEscrowError;
use mastercoin_channel_escrow::{
    issue_profile, parse_command, verify_arbiter_eligible, ArbiterRegistry, ArbiterRevocation,
    BondClaim, BondClaimReason, ChannelCoordinator, ChannelEscrow, ChannelEscrowState,
    ChannelEscrowTerms, EquivocationEvidence, MockTransport, RulingOutcome, SignedAction,
    ACTION_DISPUTE, ACTION_FUND, ACTION_MILESTONE, ACTION_REFUND, ACTION_RELEASE, ACTION_RULE,
    DEFAULT_SETTLEMENT_FEE_SATS,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::tx::OutPoint;

const NOW: u64 = 1_800_000_000;
const CEILING: u64 = 50_000_000;
const AMOUNT: u64 = 10_000_000;
// BTC locks (property_id 0) require funding to cover amount_atomic sats.
const FUNDING_SATS: u64 = AMOUNT + 25_000;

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

fn p2pkh(sk: &SecretKey) -> Vec<u8> {
    Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), Network::Regtest).script_pubkey()
}

fn negate_parity(pk: [u8; 33]) -> [u8; 33] {
    let mut out = pk;
    out[0] = if pk[0] == 0x02 { 0x03 } else { 0x02 };
    out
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
    fixture_with(Network::Regtest, 0, CEILING, NOW - 10, NOW + 10_000)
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
    registry
        .trust_insurer(insurer.compressed_pubkey())
        .expect("trust insurer");
    registry.register(profile, NOW).expect("register");
    let terms = ChannelEscrowTerms {
        network,
        property_id,
        amount_atomic: AMOUNT,
        buyer_pubkey: buyer.compressed_pubkey(),
        seller_pubkey: seller.compressed_pubkey(),
        arbiter_pubkey: arbiter.compressed_pubkey(),
        buyer_payout_spk: p2pkh(&buyer),
        seller_payout_spk: p2pkh(&seller),
        timeout_unix: NOW + 1_000,
        fee_sats: DEFAULT_SETTLEMENT_FEE_SATS,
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

fn propose(fx: &mut Fixture) -> ChannelEscrow {
    ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).expect("propose")
}

fn fund(escrow: &mut ChannelEscrow, fx: &mut Fixture) {
    let auth = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_FUND,
        nonce(1),
        [0x21; 32],
        &fx.buyer,
    );
    escrow
        .mark_funded(
            &mut fx.registry,
            NOW,
            OutPoint {
                txid: [0xab; 32],
                vout: 1,
            },
            FUNDING_SATS,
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

fn ruling_payload(outcome: RulingOutcome) -> [u8; 32] {
    mastercoin_channel_escrow::codec::sha256_domain(b"ruling-outcome\0", &[outcome.as_byte()])
}

#[test]
fn happy_path_release_after_milestone() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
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
    escrow
        .release(&mut fx.registry, &buyer, &seller)
        .expect("release");
    assert_eq!(escrow.state, ChannelEscrowState::Released);
}

#[test]
fn invalid_release_from_proposed_and_funded_fails_closed() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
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
    let err = escrow
        .release(&mut fx.registry, &buyer, &seller)
        .unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::InvalidStateTransition { .. }
    ));

    fund(&mut escrow, &mut fx);
    let err = escrow
        .release(&mut fx.registry, &buyer, &seller)
        .unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::InvalidStateTransition { .. }
    ));
}

#[test]
fn fund_twice_is_invalid_transition() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    let auth = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_FUND,
        nonce(9),
        [0x21; 32],
        &fx.buyer,
    );
    let err = escrow
        .mark_funded(
            &mut fx.registry,
            NOW,
            OutPoint {
                txid: [0xcd; 32],
                vout: 0,
            },
            FUNDING_SATS,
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
    let mut fx = fixture_with(Network::Regtest, 0, AMOUNT - 1, NOW - 10, NOW + 10_000);
    let err = ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).unwrap_err();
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
    let err = ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).unwrap_err();
    assert_eq!(err, ChannelEscrowError::ArbiterRevoked);
}

#[test]
fn require_eligible_rejects_after_apply_revocation() {
    // Regression (PR #1134 Gemini QA [B1]): apply_revocation no longer
    // mutates the signed profile's `revoked` flag, so require_eligible
    // must consult the registry's revoked_at map itself.
    let mut fx = fixture();
    fx.registry
        .require_eligible(&fx.arbiter.compressed_pubkey(), AMOUNT, NOW)
        .expect("eligible before revocation");
    assert!(!fx.registry.is_revoked(&fx.arbiter.compressed_pubkey()));
    let mut revocation = ArbiterRevocation {
        arbiter_pubkey: fx.arbiter.compressed_pubkey(),
        revoked_at_unix: NOW,
        reason_code: 1,
        signer_pubkey: fx.insurer.compressed_pubkey(),
        signature: Vec::new(),
    };
    revocation.sign(&fx.insurer).unwrap();
    fx.registry.apply_revocation(&revocation).unwrap();
    assert!(fx.registry.is_revoked(&fx.arbiter.compressed_pubkey()));
    // The stored profile still reads revoked == false (its signature
    // covers the flag); that must not be treated as unrevoked.
    assert!(!fx.registry.get(&fx.arbiter.compressed_pubkey()).unwrap().revoked);
    let err = fx
        .registry
        .require_eligible(&fx.arbiter.compressed_pubkey(), AMOUNT, NOW)
        .unwrap_err();
    assert_eq!(err, ChannelEscrowError::ArbiterRevoked);
}

#[test]
fn require_eligible_rejects_after_apply_bond_claim() {
    // Same [B1] regression via the bond-claim path: a verified
    // equivocation claim records revoked_at without touching the
    // signed profile, and require_eligible must still fail closed.
    let mut fx = fixture();
    let escrow_id = [0x43; 32];
    let claimant = fx.buyer.clone();
    let mut claim = BondClaim {
        arbiter_pubkey: fx.arbiter.compressed_pubkey(),
        escrow_id,
        reason: BondClaimReason::Equivocation,
        evidence: EquivocationEvidence {
            ruling_a: SignedAction::sign(
                escrow_id,
                ACTION_RULE,
                nonce(1),
                ruling_payload(RulingOutcome::ReleaseToSeller),
                &fx.arbiter,
            ),
            ruling_b: SignedAction::sign(
                escrow_id,
                ACTION_RULE,
                nonce(2),
                ruling_payload(RulingOutcome::RefundToBuyer),
                &fx.arbiter,
            ),
        },
        claimant_pubkey: claimant.compressed_pubkey(),
        signature: Vec::new(),
    };
    claim.sign(&claimant).unwrap();
    fx.registry.apply_bond_claim(&claim, NOW).unwrap();
    assert!(fx.registry.is_revoked(&fx.arbiter.compressed_pubkey()));
    assert!(!fx.registry.get(&fx.arbiter.compressed_pubkey()).unwrap().revoked);
    let err = fx
        .registry
        .require_eligible(&fx.arbiter.compressed_pubkey(), AMOUNT, NOW)
        .unwrap_err();
    assert_eq!(err, ChannelEscrowError::ArbiterRevoked);
}

#[test]
fn clearing_signed_revoked_flag_without_resigning_is_rejected() {
    // A profile the arbiter itself signed with revoked=true is revoked.
    let arbiter = sk(33);
    let insurer = sk(44);
    let mut profile = issue_profile(
        &arbiter,
        &insurer,
        10,
        CEILING,
        None,
        [0x44; 32],
        NOW - 100,
        NOW + 10_000,
    )
    .unwrap();
    profile.revoked = true;
    profile.sign(&arbiter).unwrap();
    assert_eq!(
        verify_arbiter_eligible(&profile, AMOUNT, NOW).unwrap_err(),
        ChannelEscrowError::ArbiterRevoked
    );
    // Clearing the flag without the arbiter's key (no re-sign) breaks
    // the profile signature, which now covers `revoked`.
    let mut cleared = profile.clone();
    cleared.revoked = false;
    assert!(cleared.verify_profile_signature().is_err());
    assert!(verify_arbiter_eligible(&cleared, AMOUNT, NOW).is_err());
    // A registry that applied a signed revocation still rejects a
    // freshly presented copy whose signed flag reads revoked=false:
    // revocation derives from the signed revocation, not the flag.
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
    let stored = fx.registry.get(&fx.arbiter.compressed_pubkey()).unwrap();
    assert!(!stored.revoked);
    assert!(stored.verify_profile_signature().is_ok());
    assert_eq!(
        fx.registry
            .verify_registered_eligible(&fx.arbiter.compressed_pubkey(), AMOUNT, NOW)
            .unwrap_err(),
        ChannelEscrowError::ArbiterRevoked
    );
}

#[test]
fn double_release_replay_fails_closed() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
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
    escrow.release(&mut fx.registry, &buyer, &seller).unwrap();
    let err = escrow
        .release(&mut fx.registry, &buyer, &seller)
        .unwrap_err();
    assert_eq!(err, ChannelEscrowError::DoubleSettlementReplay);
}

#[test]
fn arbiter_ruling_without_dispute_fails_closed() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    milestone(&mut escrow, &fx);
    let ruling = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RULE,
        nonce(7),
        ruling_payload(RulingOutcome::ReleaseToSeller),
        &fx.arbiter,
    );
    let err = escrow
        .arbiter_rule(
            &mut fx.registry,
            NOW,
            &ruling,
            RulingOutcome::ReleaseToSeller,
        )
        .unwrap_err();
    assert_eq!(err, ChannelEscrowError::UnauthorizedArbiterRuling);
}

#[test]
fn forged_profile_and_action_signatures_fail_closed() {
    let mut fx = fixture();
    let mut profile = fx
        .registry
        .get(&fx.arbiter.compressed_pubkey())
        .unwrap()
        .clone();
    profile.fee_bps = 99;
    let err = verify_arbiter_eligible(&profile, AMOUNT, NOW).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::InvalidSignature(_)));

    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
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
    let err = escrow
        .release(&mut fx.registry, &buyer, &seller)
        .unwrap_err();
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
    // Token locks are now refused on every network at validate/propose
    // time, which subsumes the former mainnet-only funding refusal.
    let mut fx = fixture_with(Network::Mainnet, 1, CEILING, NOW - 10, NOW + 10_000);
    let err = ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)), "got: {err:?}");
}

#[test]
fn dispute_then_arbiter_refund() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    let dispute = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_DISPUTE,
        nonce(4),
        [0x44; 32],
        &fx.buyer,
    );
    escrow.open_dispute(&dispute, [0x77; 32]).unwrap();
    let ruling = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RULE,
        nonce(5),
        ruling_payload(RulingOutcome::RefundToBuyer),
        &fx.arbiter,
    );
    escrow
        .arbiter_rule(&mut fx.registry, NOW, &ruling, RulingOutcome::RefundToBuyer)
        .unwrap();
    assert_eq!(escrow.state, ChannelEscrowState::Refunded);
}

#[test]
fn coordinator_parser_and_mock_transport_never_need_network() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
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
fn buyer_only_refund_from_milestone_pending_is_invalid() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    milestone(&mut escrow, &fx);
    let buyer = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_REFUND,
        nonce(8),
        [0x88; 32],
        &fx.buyer,
    );
    let err = escrow
        .refund(&mut fx.registry, Some(&buyer), None)
        .unwrap_err();
    assert_eq!(err, ChannelEscrowError::UnauthorizedParty);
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

// --- QA blocker regressions (would have passed on df8fe618) ---

#[test]
fn blocker1_disputed_buyer_only_refund_fails_closed() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    let dispute = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_DISPUTE,
        nonce(4),
        [0x44; 32],
        &fx.buyer,
    );
    escrow.open_dispute(&dispute, [0x77; 32]).unwrap();
    let buyer = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_REFUND,
        nonce(8),
        [0x88; 32],
        &fx.buyer,
    );
    let err = escrow
        .refund(&mut fx.registry, Some(&buyer), None)
        .unwrap_err();
    assert_eq!(err, ChannelEscrowError::UnauthorizedParty);
    assert_eq!(escrow.state, ChannelEscrowState::Disputed);
}

#[test]
fn blocker1_disputed_mutual_refund_succeeds() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    let dispute = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_DISPUTE,
        nonce(4),
        [0x44; 32],
        &fx.buyer,
    );
    escrow.open_dispute(&dispute, [0x77; 32]).unwrap();
    let buyer = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_REFUND,
        nonce(8),
        [0x88; 32],
        &fx.buyer,
    );
    let seller = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_REFUND,
        nonce(8),
        [0x88; 32],
        &fx.seller,
    );
    escrow
        .refund(&mut fx.registry, Some(&buyer), Some(&seller))
        .unwrap();
    assert_eq!(escrow.state, ChannelEscrowState::Refunded);
}

#[test]
fn blocker2_multi_milestone_schedule_rejected() {
    let mut fx = fixture();
    fx.terms.milestone_amounts = vec![AMOUNT / 2, AMOUNT / 2];
    let err = ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)));
}

#[test]
fn blocker3_claimant_only_bond_claim_rejected() {
    let mut fx = fixture();
    let claimant = sk(55);
    let mut claim = BondClaim {
        arbiter_pubkey: fx.arbiter.compressed_pubkey(),
        escrow_id: [0x99; 32],
        reason: BondClaimReason::Equivocation,
        evidence: EquivocationEvidence {
            ruling_a: SignedAction::sign([0x99; 32], ACTION_RULE, nonce(1), [0x01; 32], &claimant),
            ruling_b: SignedAction::sign([0x99; 32], ACTION_RULE, nonce(2), [0x02; 32], &claimant),
        },
        claimant_pubkey: claimant.compressed_pubkey(),
        signature: Vec::new(),
    };
    claim.sign(&claimant).unwrap();
    let err = fx.registry.apply_bond_claim(&claim, NOW).unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::InvalidSignature(_) | ChannelEscrowError::Policy(_)
    ));
    fx.registry
        .verify_registered_eligible(&fx.arbiter.compressed_pubkey(), AMOUNT, NOW)
        .expect("claimant-only claim must not revoke");
}

#[test]
fn blocker3_unregistered_claim_does_not_poison_revocation_map() {
    let mut fx = fixture();
    let stranger = sk(66);
    let claimant = sk(55);
    let escrow_id = [0x42; 32];
    let mut claim = BondClaim {
        arbiter_pubkey: stranger.compressed_pubkey(),
        escrow_id,
        reason: BondClaimReason::Equivocation,
        evidence: EquivocationEvidence {
            ruling_a: SignedAction::sign(
                escrow_id,
                ACTION_RULE,
                nonce(1),
                ruling_payload(RulingOutcome::ReleaseToSeller),
                &stranger,
            ),
            ruling_b: SignedAction::sign(
                escrow_id,
                ACTION_RULE,
                nonce(2),
                ruling_payload(RulingOutcome::RefundToBuyer),
                &stranger,
            ),
        },
        claimant_pubkey: claimant.compressed_pubkey(),
        signature: Vec::new(),
    };
    claim.sign(&claimant).unwrap();
    let err = fx.registry.apply_bond_claim(&claim, NOW).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)));
    // A later registration of that key must still be possible.
    let insurer = sk(44);
    let profile = issue_profile(
        &stranger,
        &insurer,
        10,
        CEILING,
        None,
        [0x21; 32],
        NOW - 1,
        NOW + 100,
    )
    .unwrap();
    fx.registry
        .register(profile, NOW)
        .expect("register stranger");
}

#[test]
fn blocker3_real_equivocation_revokes_permanently() {
    let mut fx = fixture();
    let escrow_id = [0x42; 32];
    let claimant = fx.buyer.clone();
    let mut claim = BondClaim {
        arbiter_pubkey: fx.arbiter.compressed_pubkey(),
        escrow_id,
        reason: BondClaimReason::Equivocation,
        evidence: EquivocationEvidence {
            ruling_a: SignedAction::sign(
                escrow_id,
                ACTION_RULE,
                nonce(1),
                ruling_payload(RulingOutcome::ReleaseToSeller),
                &fx.arbiter,
            ),
            ruling_b: SignedAction::sign(
                escrow_id,
                ACTION_RULE,
                nonce(2),
                ruling_payload(RulingOutcome::RefundToBuyer),
                &fx.arbiter,
            ),
        },
        claimant_pubkey: claimant.compressed_pubkey(),
        signature: Vec::new(),
    };
    claim.sign(&claimant).unwrap();
    fx.registry.apply_bond_claim(&claim, NOW).unwrap();
    let err = fx
        .registry
        .verify_registered_eligible(&fx.arbiter.compressed_pubkey(), AMOUNT, NOW)
        .unwrap_err();
    assert_eq!(err, ChannelEscrowError::ArbiterRevoked);

    let profile = issue_profile(
        &fx.arbiter,
        &fx.insurer,
        50,
        CEILING,
        None,
        [0x31; 32],
        NOW,
        NOW + 10_000,
    )
    .unwrap();
    let err = fx.registry.register(profile, NOW).unwrap_err();
    assert_eq!(err, ChannelEscrowError::ArbiterRevoked);
    let replay = fx.registry.apply_bond_claim(&claim, NOW + 1).unwrap_err();
    assert_eq!(replay, ChannelEscrowError::ArbiterRevoked);
}

#[test]
fn blocker4_release_psbt_pays_seller_not_lock() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    milestone(&mut escrow, &fx);
    let psbt = escrow.release_psbt().unwrap();
    assert_eq!(
        psbt.unsigned_tx.outputs[0].script_pubkey,
        fx.terms.seller_payout_spk
    );
    assert_ne!(
        psbt.unsigned_tx.outputs[0].script_pubkey,
        escrow.lock.script_pubkey
    );
    assert_eq!(
        psbt.unsigned_tx.outputs[0].value,
        FUNDING_SATS - DEFAULT_SETTLEMENT_FEE_SATS
    );
}

#[test]
fn blocker4_coordinator_fund_does_not_claim_transition() {
    let mut fx = fixture();
    let escrow = propose(&mut fx);
    let coordinator = ChannelCoordinator {
        registry: &fx.registry,
        now_unix: NOW,
    };
    let cmd = format!(
        "/escrow fund {} {} 1",
        mastercoin_channel_escrow::codec::hex_encode(&escrow.terms.escrow_id()),
        mastercoin_channel_escrow::codec::hex_encode(&[0xab; 32]),
    );
    let payload = coordinator
        .handle(&parse_command(&cmd).unwrap(), Some(&escrow))
        .unwrap();
    assert!(payload.status.contains("state remains Proposed"));
    assert_eq!(escrow.state, ChannelEscrowState::Proposed);
}

#[test]
fn coordinator_rejects_nonzero_milestone_id() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    let coordinator = ChannelCoordinator {
        registry: &fx.registry,
        now_unix: NOW,
    };
    let cmd = format!(
        "/escrow milestone {} 7",
        mastercoin_channel_escrow::codec::hex_encode(&escrow.terms.escrow_id()),
    );
    let err = coordinator
        .handle(&parse_command(&cmd).unwrap(), Some(&escrow))
        .unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)));
    assert_eq!(escrow.state, ChannelEscrowState::Funded);
}

#[test]
fn aggregate_exposure_rejects_second_full_ceiling_escrow() {
    let mut fx = fixture_with(Network::Regtest, 0, AMOUNT, NOW - 10, NOW + 10_000);
    let mut first = ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).unwrap();
    fund(&mut first, &mut fx);
    let mut second_terms = fx.terms.clone();
    second_terms.timeout_unix += 1;
    let mut second = ChannelEscrow::propose(second_terms, &mut fx.registry, NOW).unwrap();
    let auth = SignedAction::sign(
        second.terms.escrow_id(),
        ACTION_FUND,
        nonce(11),
        [0x21; 32],
        &fx.buyer,
    );
    let err = second
        .mark_funded(
            &mut fx.registry,
            NOW,
            OutPoint {
                txid: [0xac; 32],
                vout: 1,
            },
            FUNDING_SATS,
            &auth,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::AggregateExposureExceeded { .. }
    ));
}

#[test]
fn cosigners_must_share_payload_hash() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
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
        [0x34; 32],
        &fx.seller,
    );
    let err = escrow
        .release(&mut fx.registry, &buyer, &seller)
        .unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)));
}

#[test]
fn propose_rejects_past_timeout() {
    let mut fx = fixture();
    fx.terms.timeout_unix = NOW;
    let err = ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::TimeoutNotInFuture { .. }));
}

#[test]
fn surety_expiry_mid_dispute_allows_mutual_refund_not_buyer_only() {
    let mut fx = fixture_with(Network::Regtest, 0, CEILING, NOW - 10, NOW + 50);
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    let dispute = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_DISPUTE,
        nonce(4),
        [0x44; 32],
        &fx.buyer,
    );
    escrow.open_dispute(&dispute, [0x77; 32]).unwrap();
    let ruling = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_RULE,
        nonce(5),
        ruling_payload(RulingOutcome::RefundToBuyer),
        &fx.arbiter,
    );
    let err = escrow
        .arbiter_rule(
            &mut fx.registry,
            NOW + 50,
            &ruling,
            RulingOutcome::RefundToBuyer,
        )
        .unwrap_err();
    assert!(matches!(err, ChannelEscrowError::SuretyExpired { .. }));
    let psbt = escrow
        .refund_psbt()
        .expect("mutual refund PSBT must work after surety expiry");
    assert_eq!(
        psbt.unsigned_tx.outputs[0].script_pubkey,
        fx.terms.buyer_payout_spk
    );
    let buyer = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_REFUND,
        nonce(8),
        [0x88; 32],
        &fx.buyer,
    );
    let err = escrow
        .refund(&mut fx.registry, Some(&buyer), None)
        .unwrap_err();
    assert_eq!(err, ChannelEscrowError::UnauthorizedParty);
    let seller = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_REFUND,
        nonce(8),
        [0x88; 32],
        &fx.seller,
    );
    escrow
        .refund(&mut fx.registry, Some(&buyer), Some(&seller))
        .unwrap();
    assert_eq!(escrow.state, ChannelEscrowState::Refunded);
}

#[test]
fn untrusted_insurer_cannot_register_or_self_certify() {
    let arbiter = sk(33);
    let fake_insurer = sk(55);
    let profile = issue_profile(
        &arbiter,
        &fake_insurer,
        10,
        CEILING,
        None,
        [0x61; 32],
        NOW - 1,
        NOW + 100,
    )
    .unwrap();
    let mut registry = ArbiterRegistry::new();
    let err = registry.register(profile, NOW).unwrap_err();
    assert_eq!(err, ChannelEscrowError::UntrustedInsurer);
}

#[test]
fn older_attestation_cannot_replace_live_profile() {
    let mut fx = fixture();
    let older = issue_profile(
        &fx.arbiter,
        &fx.insurer,
        50,
        CEILING,
        None,
        [0x71; 32],
        NOW - 20,
        NOW + 10_000,
    )
    .unwrap();
    let err = fx.registry.register(older, NOW).unwrap_err();
    assert_eq!(err, ChannelEscrowError::OlderAttestationRejected);
}

#[test]
fn propose_does_not_reserve_and_duplicate_escrow_id_rejected() {
    let mut fx = fixture_with(Network::Regtest, 0, AMOUNT, NOW - 10, NOW + 10_000);
    let first = ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).unwrap();
    assert_eq!(
        fx.registry
            .reserved_exposure(&fx.arbiter.compressed_pubkey()),
        0
    );
    let err = ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).unwrap_err();
    assert_eq!(err, ChannelEscrowError::DuplicateEscrowId);
    assert_eq!(first.state, ChannelEscrowState::Proposed);
}

#[test]
fn disputed_mutual_refund_psbt_uses_happy_path() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    let dispute = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_DISPUTE,
        nonce(4),
        [0x44; 32],
        &fx.buyer,
    );
    escrow.open_dispute(&dispute, [0x77; 32]).unwrap();
    let psbt = escrow.refund_psbt().expect("happy-path refund psbt");
    assert_eq!(
        psbt.unsigned_tx.outputs[0].script_pubkey,
        fx.terms.buyer_payout_spk
    );
}

#[test]
fn equivocation_rejects_invalid_ruling_payload() {
    let mut fx = fixture();
    let escrow_id = [0x42; 32];
    let claimant = fx.buyer.clone();
    let mut claim = BondClaim {
        arbiter_pubkey: fx.arbiter.compressed_pubkey(),
        escrow_id,
        reason: BondClaimReason::Equivocation,
        evidence: EquivocationEvidence {
            ruling_a: SignedAction::sign(escrow_id, ACTION_RULE, nonce(1), [0x01; 32], &fx.arbiter),
            ruling_b: SignedAction::sign(escrow_id, ACTION_RULE, nonce(2), [0x02; 32], &fx.arbiter),
        },
        claimant_pubkey: claimant.compressed_pubkey(),
        signature: Vec::new(),
    };
    claim.sign(&claimant).unwrap();
    let err = fx.registry.apply_bond_claim(&claim, NOW).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)));
}

#[test]
fn btc_funding_must_cover_amount_atomic() {
    let mut fx = fixture_with(Network::Regtest, 0, CEILING, NOW - 10, NOW + 10_000);
    fx.terms.amount_atomic = 30_000;
    fx.terms.milestone_amounts = vec![30_000];
    let mut escrow = ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).unwrap();
    let auth = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_FUND,
        nonce(1),
        [0x21; 32],
        &fx.buyer,
    );
    let err = escrow
        .mark_funded(
            &mut fx.registry,
            NOW,
            OutPoint {
                txid: [0xab; 32],
                vout: 1,
            },
            25_000,
            &auth,
        )
        .unwrap_err();
    assert!(matches!(err, ChannelEscrowError::InvalidPsbt(_)));
}

#[test]
fn oversized_payout_script_rejected_before_u16_prefix() {
    let mut fx = fixture();
    fx.terms.buyer_payout_spk = vec![0x51; 10_001];
    let err = fx.terms.validate().unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)));
}

#[test]
fn finding1_parity_negated_role_keys_cannot_collapse_2of2_leaf() {
    let mut fx = fixture();
    fx.terms.seller_pubkey = negate_parity(fx.buyer.compressed_pubkey());
    let err = fx.terms.validate().unwrap_err();
    assert!(matches!(err, ChannelEscrowError::RoleCollision(_)));
}

#[test]
fn finding2_parity_negation_cannot_self_certify_or_bypass_revocation() {
    let mut fx = fixture();
    let negated_insurer = negate_parity(fx.arbiter.compressed_pubkey());
    let self_profile = issue_profile(
        &fx.arbiter,
        &fx.insurer,
        50,
        CEILING,
        None,
        [0x81; 32],
        NOW - 1,
        NOW + 100,
    )
    .unwrap();
    let mut forged = self_profile.clone();
    forged.attestation.insurer_pubkey = negated_insurer;
    let err = forged.attestation.verify_signatures().unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::RoleCollision(_) | ChannelEscrowError::InvalidSignature(_)
    ));

    let mut revocation = ArbiterRevocation {
        arbiter_pubkey: fx.arbiter.compressed_pubkey(),
        revoked_at_unix: NOW,
        reason_code: 1,
        signer_pubkey: fx.insurer.compressed_pubkey(),
        signature: Vec::new(),
    };
    revocation.sign(&fx.insurer).unwrap();
    fx.registry.apply_revocation(&revocation).unwrap();
    let mut readmit = issue_profile(
        &fx.arbiter,
        &fx.insurer,
        50,
        CEILING,
        None,
        [0x82; 32],
        NOW,
        NOW + 10_000,
    )
    .unwrap();
    readmit.arbiter_pubkey = negate_parity(fx.arbiter.compressed_pubkey());
    readmit.attestation.arbiter_pubkey = readmit.arbiter_pubkey;
    let err = fx.registry.register(readmit, NOW).unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::ArbiterRevoked
            | ChannelEscrowError::InvalidSignature(_)
            | ChannelEscrowError::InvalidAttestation(_)
    ));
}

#[test]
fn finding3_replacement_cannot_drop_ceiling_below_reserved_exposure() {
    let mut fx = fixture_with(Network::Regtest, 0, AMOUNT, NOW - 10, NOW + 10_000);
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    let lowered = issue_profile(
        &fx.arbiter,
        &fx.insurer,
        50,
        AMOUNT - 1,
        None,
        [0x91; 32],
        NOW,
        NOW + 10_000,
    )
    .unwrap();
    let err = fx.registry.register(lowered, NOW).unwrap_err();
    assert!(matches!(
        err,
        ChannelEscrowError::AggregateExposureExceeded { .. }
            | ChannelEscrowError::UnderBonded { .. }
    ));
    fx.registry
        .verify_registered_eligible(&fx.arbiter.compressed_pubkey(), AMOUNT, NOW)
        .expect("live ceiling still covers reserved exposure");
}

#[test]
fn finding4_coordinator_propose_and_fund_use_escrow_gates() {
    let mut fx = fixture();
    let coordinator = ChannelCoordinator {
        registry: &fx.registry,
        now_unix: NOW,
    };
    let mut off_curve = [0u8; 33];
    off_curve[0] = 0x02;
    let propose_cmd = mastercoin_channel_escrow::ChannelCommand::Propose {
        escrow_id: [0x11; 32],
        amount: AMOUNT,
        buyer_pubkey: off_curve,
        seller_pubkey: fx.seller.compressed_pubkey(),
        arbiter_pubkey: fx.arbiter.compressed_pubkey(),
    };
    let err = coordinator.handle(&propose_cmd, None).unwrap_err();
    assert!(matches!(err, ChannelEscrowError::InvalidPubkey(_)));

    let escrow = propose(&mut fx);
    let fund = mastercoin_channel_escrow::ChannelCommand::Fund {
        escrow_id: escrow.terms.escrow_id(),
        txid: [0xab; 32],
        vout: 1,
    };
    let mut revocation = ArbiterRevocation {
        arbiter_pubkey: fx.arbiter.compressed_pubkey(),
        revoked_at_unix: NOW,
        reason_code: 1,
        signer_pubkey: fx.insurer.compressed_pubkey(),
        signature: Vec::new(),
    };
    revocation.sign(&fx.insurer).unwrap();
    fx.registry.apply_revocation(&revocation).unwrap();
    let coordinator = ChannelCoordinator {
        registry: &fx.registry,
        now_unix: NOW,
    };
    let err = coordinator.handle(&fund, Some(&escrow)).unwrap_err();
    assert_eq!(err, ChannelEscrowError::ArbiterRevoked);
}

#[test]
fn token_locks_refused_on_every_network_until_supported() {
    // Settlement builds a BTC-only PSBT, so a token lock (property_id != 0)
    // must be refused everywhere, not only on mainnet.
    for network in [Network::Regtest, Network::Testnet, Network::Mainnet] {
        let mut fx = fixture_with(network, 1, CEILING, NOW - 10, NOW + 10_000);
        let err = fx.terms.validate().unwrap_err();
        assert!(
            matches!(err, ChannelEscrowError::Policy(_)),
            "network {network:?} got: {err:?}"
        );
        let err = ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).unwrap_err();
        assert!(
            matches!(err, ChannelEscrowError::Policy(_)),
            "network {network:?} got: {err:?}"
        );
    }

    // A token lock smuggled in by mutating the public terms after a BTC
    // propose must still be refused at funding time.
    let mut fx = fixture_with(Network::Regtest, 0, CEILING, NOW - 10, NOW + 10_000);
    let mut escrow = propose(&mut fx);
    escrow.terms.property_id = 31;
    let err = escrow.ensure_funding_script_allowed().unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)), "got: {err:?}");
    let auth = SignedAction::sign(
        escrow.terms.escrow_id(),
        ACTION_FUND,
        nonce(1),
        [0x21; 32],
        &fx.buyer,
    );
    let err = escrow
        .mark_funded(
            &mut fx.registry,
            NOW,
            OutPoint {
                txid: [0xab; 32],
                vout: 1,
            },
            FUNDING_SATS,
            &auth,
        )
        .unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)), "got: {err:?}");
    assert_eq!(escrow.state, ChannelEscrowState::Proposed);

    // Positive control: a BTC lock (property_id 0) still proposes.
    let mut fx = fixture_with(Network::Regtest, 0, CEILING, NOW - 10, NOW + 10_000);
    assert!(ChannelEscrow::propose(fx.terms.clone(), &mut fx.registry, NOW).is_ok());
}

#[test]
fn token_lock_smuggled_after_funding_cannot_settle() {
    let mut fx = fixture();
    let mut escrow = propose(&mut fx);
    fund(&mut escrow, &mut fx);
    milestone(&mut escrow, &fx);
    escrow.terms.property_id = 31;
    let err = escrow.release_psbt().unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)), "got: {err:?}");
    let err = escrow.refund_psbt().unwrap_err();
    assert!(matches!(err, ChannelEscrowError::Policy(_)), "got: {err:?}");
}
