//! Zero-dependency wallet-level Mastercoin escrow library implementing
//! `doc/mastercoin/COMMERCE-PRIMITIVES.md` §1.1–§1.8 (zero consensus changes).
//!
//! > *"Routine escrow mechanisms could easily be implemented to protect buyers."*
//! > — Satoshi Nakamoto, *Bitcoin: A Peer-to-Peer Electronic Cash System* (§1, Introduction)
//!
//! - Canonical BIP-67 2-of-3 (`Standard2Of3`) and 3-of-5 (`Panel3Of5`) P2SH multisig
//! - Ordinary Class C `SimpleSend` funding + pre-signed `nLockTime` buyer refund (§1.6.1)
//! - Happy-path release (agent never signs), dispute release/refund, and chained Type 0
//!   `SimpleSend` splits/fees (100% mainnet-valid on v0.12.0.1 today, zero Type 7 dependency)
//! - Portable signed `AgentCard` (JSON + compact Type 200 `AnyData`), counterparty-signed
//!   `TradeReceipt` (2-of-3 escrow), and escrow-optional `DirectTradeReceipt` /
//!   `TradeSettlementMode` for direct payments, cold-start free samples, and optional
//!   insured escrows (§1.7–§1.7.1 / issue #70)

pub mod btc_escrow;
pub mod commerce_link;
pub mod commercial_desk;
pub mod digital_goods;
pub mod dispute;
pub mod dlc;
pub mod flow;
pub mod freebay;
pub mod freebay_mirror;
pub mod freebay_privacy;
pub mod fulfillment_routing;
pub mod funding_policy;
pub mod multisig;
pub mod privacy;
pub mod property_mls;
pub mod receipt_merkle;
pub mod record_contract;
pub mod reputation;
pub mod subscriptions;
pub mod universal_shopping;
pub mod wot;
pub mod wot_mirror;
pub mod wot_pq;
pub mod wot_store;

pub use commercial_desk::{
    compute_milestone_retainage, csv_safe_cell, passport_transfer_payload, verify_passport_transfer_sig,
    verify_scoped_proof_packet, verify_warranty_register_sig, warranty_register_payload,
    CommercialAuditEntry, CommercialError, CommercialProjectContract, DirectPaySplit,
    LienWaiverKind, MilestoneSpec, MilestoneState, MilestoneStatus, PacketAudience, PunchListItem,
    PunchSeverity, PunchStatus, ScopedProofPacket, SignedLienWaiver, VendorTrackRecord,
    WarrantyAttestation, WarrantyAttestationEntry, WarrantyChainEvent, WarrantyPassport, WarrantyRecord, WarrantyStatus,
    WarrantyTransferRecord, COMMERCIAL_DESK_DCAN_PROFILE, COMMERCIAL_DESK_DOMAIN,
    COMMERCIAL_DESK_VERSION, COMMERCIAL_GENESIS_CHAIN_HASH, MAX_MILESTONES, MAX_PUNCH_LIST_ITEMS,
    MAX_RETAINAGE_BPS, MAX_SUPPLIER_SPLITS_PER_MILESTONE, MAX_WARRANTIES_PER_PASSPORT,
    MAX_WARRANTY_ID_LEN, WARRANTY_PASSPORT_DCAN_PROFILE,
};
pub use digital_goods::{
    build_digital_good_purchase_tx, buyer_extract_secret_from_settled_tx,
    buyer_sign_purchase_adaptor, derive_digital_good_listing_id, encrypt_digital_good_payload,
    seller_verify_and_settle_purchase, unlock_digital_good, verify_activated_license,
    verify_digital_good_fraud_proof, ActivatedDigitalLicense, DigitalGoodCiphertext,
    DigitalGoodFraudProof, DigitalGoodKind, DigitalGoodPurchaseDraft, DigitalGoodUnlockOutcome,
    DigitalGoodsOffer, LicenseGrantTerms, DIGITAL_GOODS_OFFER_DOMAIN,
    DIGITAL_GOOD_CIPHERTEXT_HASH_DOMAIN, DIGITAL_GOOD_CIPHERTEXT_MAC_DOMAIN,
    DIGITAL_GOOD_CIPHERTEXT_VERSION, MAX_DIGITAL_GOOD_PLAINTEXT_BYTES, MAX_EXTRA_FEE_INPUTS,
    MAX_LICENSE_PRODUCT_ID_BYTES, MAX_LICENSE_TIER_BYTES, MAX_SCRIPT_SIZE,
};
pub use dispute::{
    compute_dispute_payout_split, DisputeError, DisputeFreezeEvent, DisputeOutcome,
    DisputePayoutSplit, DisputeResolution, HeldEscrowCoordinator, HeldEscrowState,
    SignedDisputeReceipt, DISPUTE_RECEIPT_DOMAIN, MAX_DISPUTE_EVIDENCE_HASHES,
};
pub use dlc::{
    build_single_party_refund_tx, build_split_payout_cets, build_winner_take_all_cet,
    decode_adaptor_sig, encode_adaptor_sig, extract_equivocated_oracle_key,
    finalize_dlc_input_regular, finalize_dlc_input_with_oracle_scalar, sign_dlc_input_adaptor,
    sign_dlc_input_regular, verify_dlc_input_adaptor, DlcFundingOutpoint, DlcFundingScript,
    OracleAnnouncement, OracleAttestation, OracleQuorum, ADAPTOR_SIG_BYTES, DLC_OUTCOME_TAG,
    MAX_DLC_JSON_BYTES, MAX_DLC_LABEL_BYTES, MAX_DLC_OUTCOMES, MIN_DLC_OUTCOMES,
};
pub use flow::{
    build_funding_tx, build_refund_tx, build_release_agent_fee_tx, build_release_tx,
    build_settlement_leg, finalize_escrow_spend, next_continuation_outpoint, plan_split_legs,
    sign_escrow_input, txid_of, EscrowFundingResult, EscrowSpendDraft, EscrowTerms, SettlementLeg,
    LOCKTIME_ENABLED_SEQUENCE,
};
pub use freebay::{
    AuctionBook, AuctionResolution, BidOrOfferKind, BidSubmitOutcome, FreebayCategory,
    FreebayDirectory, FreebayListingKind, FreebayPropertyVaultBinding, FreebaySearchQuery,
    ItemCondition, ListingLifecycleState, RankedFreebayListing, SignedBidOrOffer,
    SignedFreebayListing, SignedListingStateUpdate, SignedOfferAcceptance, StateUpdateOutcome,
    BADGE_ATOMIC_DIGITAL_ZERO_FEE, BADGE_ESCROW_RECOMMENDED, BADGE_TRUSTED_DIRECT_ZERO_FEE,
    FREEBAY_ACCEPT_DOMAIN, FREEBAY_BID_DOMAIN, FREEBAY_CHECKOUT_MEMO_DOMAIN,
    FREEBAY_LISTING_DOMAIN, FREEBAY_LISTING_UPDATE_DOMAIN, FREEBAY_VERSION_V1, MAX_ACCEPTED_RAILS,
    MAX_ANTI_SNIPE_EXTEND_SECS, MAX_ANTI_SNIPE_WINDOW_SECS, MAX_ARBITER_FEE_BPS,
    MAX_AUCTION_EXTENSIONS, MAX_AUCTION_INCREMENT_BPS, MAX_BIDS_PER_AUCTION, MAX_BID_TTL_SECS,
    MAX_CLOCK_SKEW_SECS, MAX_DIRECTORY_LISTINGS, MAX_LISTING_MEDIA_HASHES,
    MAX_LISTING_SUMMARY_CHARS, MAX_LISTING_TITLE_CHARS, MAX_LISTING_TTL_SECS,
    MAX_RAIL_TOKEN_LEN, MAX_SEARCH_KEYWORD_LEN, MAX_SETTLE_ASSET_LEN,
    MAX_SHIPS_FROM_REGION_CHARS, MAX_TRUSTED_LISTINGS_PER_SELLER,
    MAX_UNVERIFIED_LISTINGS_PER_SELLER, MIN_AUCTION_INCREMENT_BPS,
    MIN_AUCTION_SETTLEMENT_GRACE_SECS,
};
pub use freebay_mirror::{
    decode_freebay_dcan_anchor, ensure_provenance_clear_for_checkout,
    ensure_provenance_clear_for_checkout_with_wot, parse_address_for_network,
    parse_signed_listing_json, serialize_signed_listing_json, sync_mirror_into_directory,
    sync_mirror_into_directory_with_privacy, verify_freebay_dcan_provenance_proof,
    FreebayDcanProvenanceClaim, FreebayDcanProvenanceLog, FreebayDcanProvenanceProof,
    FreebayFeedArtifact, FreebayFeedPage, FreebayMirrorClient, FreebayMirrorServer,
    FreebayProvenanceEventKind, FreebaySyncReport, DEFAULT_FREEBAY_FEED_LIMIT,
    FREEBAY_DCAN_CHAIN_DOMAIN, FREEBAY_DCAN_CLAIM_DOMAIN, FREEBAY_DCAN_PROFILE,
    GENESIS_FREEBAY_DCAN_CHAIN_HASH, MAX_ASSET_VAULT_ID_LEN, MAX_DCAN_MERKLE_SIBLINGS,
    MAX_FREEBAY_ARTIFACT_JSON_BYTES, MAX_FREEBAY_CONCURRENT_CONNS, MAX_FREEBAY_DCAN_LOG_CLAIMS,
    MAX_FREEBAY_FEED_FILE_BYTES, MAX_FREEBAY_FEED_ITEMS, MAX_FREEBAY_FEED_LIMIT,
    MAX_FREEBAY_HTTP_HEADER_BYTES, MAX_FREEBAY_ITEMS_PER_SIGNER, MAX_FREEBAY_REQUEST_BODY_BYTES,
    MAX_FREEBAY_RESPONSE_BYTES, MAX_MIRROR_SEALED_LISTINGS, MAX_MIRROR_STEALTH_ENVELOPES,
    MAX_PROVENANCE_SUMMARY_CHARS,
};
pub use freebay_privacy::{
    compute_circle_routing_tag, parse_anonymous_reviews_collection_json,
    parse_blinded_proofs_collection_json, parse_identity_card_json,
    parse_selective_merkle_bundle_json, parse_trust_manifest_json,
    serialize_selective_receipt_proof_json, serialize_trust_manifest_json,
    validate_mscm1_stealth_envelope, CircleListingKey, ListingVisibility, Mscm1Bucket,
    PrivacyStandingPassport, SealedFreebayListing, SealedListingBucket, StandingDisclosureLevel,
    StandingVerificationReport, FREEBAY_CIRCLE_TAG_DOMAIN, FREEBAY_PRIVACY_STANDING_DOMAIN,
    MAX_SEALED_LISTING_JSON_BYTES, MAX_STANDING_BLINDED_PROOFS, MAX_STANDING_BLIND_REVIEWS,
    MAX_STANDING_PASSPORT_JSON_BYTES, MAX_STANDING_PASSPORT_TTL_SECS,
    MAX_STANDING_SELECTIVE_PROOFS, MAX_STEALTH_ENVELOPE_TTL_SECS, MSCM1_BUCKET_16K_TOTAL_BYTES,
    MSCM1_BUCKET_2K_TOTAL_BYTES, MSCM1_BUCKET_4K_TOTAL_BYTES, MSCM1_HEADER_BYTES, MSCM1_MAGIC,
    MSCM1_VERSION_V1, PRIVACY_STANDING_VERSION_V1, SEALED_BUCKET_16K_BYTES,
    SEALED_BUCKET_4K_BYTES, SEALED_LISTING_MAGIC, SEALED_LISTING_VERSION,
};
pub use fulfillment_routing::{
    compute_return_weight_tolerance_grams, CarrierEventKind, CarrierEventOutcome,
    CuratorGuildStats, CuratorPayoutAuthorization, DeliveryRoutePlanner, DeliveryTier,
    FulfillmentHubRegistry, HubKind, HubServiceSpec, HubSlaScorecard, PlannedDeliveryRoute,
    RegionalStockAttestation, RegisteredHub, RouteFilterPolicy, ShipmentRecord,
    ShipmentRegistration, ShipmentSlaLedger, ShipmentStatus, SignedCarrierOracleEvent,
    SignedCuratorEndorsement, SignedFulfillmentHubProfile, CARRIER_ORACLE_EVENT_DOMAIN,
    CURATOR_ENDORSEMENT_DOMAIN, FULFILLMENT_HUB_PROFILE_DOMAIN, FULFILLMENT_ROUTING_VERSION,
    MAX_CURATOR_ENDORSEMENTS, MAX_CURATOR_FEE_BPS, MAX_ENDORSEMENT_TTL_SECS, MAX_FULFILLMENT_HUBS,
    MAX_HUB_CLOCK_SKEW_SECS, MAX_HUB_SERVICES, MAX_HUB_ZONE_PREFIXES, MAX_PROCESSED_ORACLE_EVENTS,
    MAX_RETURN_WINDOW_DAYS, MAX_STOCK_ATTESTATIONS, MAX_STOCK_ATTESTATION_TTL_SECS,
    MAX_TRACKED_SHIPMENTS, MIN_RETURN_WEIGHT_TOLERANCE_GRAMS, PRIME_FAST_VERIFIED_MAX_ETA_HOURS,
    PRIME_MAX_OMNI_ATOMIC, PRIME_MAX_UNIT_WEIGHT_GRAMS, PRIME_MIN_SLA_BPS,
    REGIONAL_STOCK_ATTESTATION_DOMAIN, RETURN_WEIGHT_TOLERANCE_BPS,
};
pub use funding_policy::{
    classify_address, classify_script_pubkey, ensure_long_lived_funding_address_allowed,
    ensure_long_lived_funding_script_allowed, is_hash_locked, FundingScriptClass,
    ALLOW_TAPROOT_FUNDING_OVERRIDE_FLAG,
};
pub use multisig::{
    assemble_p2sh_multisig_script_sig, build_multisig_redeem_script,
    estimate_p2sh_multisig_input_bytes, legacy_p2sh_sighash, sign_p2sh_multisig_input,
    verify_p2sh_multisig_script_sig, EscrowScript, EscrowTopology, PartialSig,
};
pub use privacy::{
    decrypt_commerce_memo, derive_ephemeral_escrow_pubkey, derive_ephemeral_escrow_seckey,
    derive_trade_tweak, encrypt_commerce_memo, private_receipt_commitment, random_envelope_nonce,
    random_trade_nonce, EscrowRole, PrivateCommerceEnvelope, PrivateEscrowSession,
    MAX_COMMERCE_MEMO_BYTES,
};
pub use property_mls::{
    compute_property_health_report, decode_mls_dcan_anchor, decode_property_dossier_dcan_anchor,
    export_underwriting_packet, is_actor_revoked as is_property_mls_actor_revoked,
    transfer_property_dossier, verify_underwriting_packet, ContingencyKind,
    DisasterRecoveryManifest, DisclosedDossierEvent, DossierEventKind, DossierRecordScope,
    DossierVerifierRole, MlsClosingEngine, MlsClosingPayouts, MlsClosingSettlement,
    MlsContractStatus, MlsEscrowContract, MlsListingRecord, MlsListingStatus, OpenMlsRegistry,
    PropertyDossier, PropertyHealthReport, SignedBrokerAgreement, SignedContingencySignoff,
    SignedDossierEvent, SignedMlsListing, SignedMlsListingStatusUpdate, SignedMlsOffer,
    SignedShowingPass, UnderwritingDisclosurePacket, MAX_BROKER_FEE_BPS,
    MAX_DOSSIER_DISCLOSED_EVENTS, MAX_DOSSIER_EVENTS_PER_VAULT, MAX_MLS_CONTRACTS,
    MAX_MLS_LISTINGS, MAX_MLS_LISTING_TTL_SECS, MAX_MLS_OFFERS_PER_LISTING,
    MAX_MLS_SHOWING_PASSES, MAX_PROPERTY_MLS_CLOCK_SKEW_SECS, MAX_SHOWING_PASS_TTL_SECS,
    MAX_TITLE_FEE_BPS, MAX_UNDERWRITING_PACKET_TTL_SECS, MLS_BROKER_AGREEMENT_DOMAIN,
    MLS_CLOSING_DIGEST_DOMAIN, MLS_CONTINGENCY_SIGNOFF_DOMAIN, MLS_DCAN_PROFILE,
    MLS_LISTING_DOMAIN, MLS_LISTING_STATUS_DOMAIN, MLS_OFFER_DOMAIN, MLS_REGISTRY_LEAF_DOMAIN,
    MLS_SHOWING_PASS_DOMAIN, PROPERTY_DISASTER_MANIFEST_DOMAIN, PROPERTY_DOSSIER_DCAN_PROFILE,
    PROPERTY_DOSSIER_EVENT_CHAIN_DOMAIN, PROPERTY_DOSSIER_EVENT_DOMAIN,
    PROPERTY_DOSSIER_GENESIS_CHAIN_HASH, PROPERTY_DOSSIER_VERIFIER_ATTEST_DOMAIN,
    PROPERTY_DOSSIER_VERSION, PROPERTY_MLS_MAX_OMNI_ATOMIC, PROPERTY_UNDERWRITING_DOMAIN,
};
pub use receipt_merkle::{
    compute_journal_chain_hash, export_selective_receipt_proof, leaf_hash, leaf_hash_bytes,
    node_hash, receipt_merkle_split, sign_and_export_selective_receipt_proof,
    verify_inclusion_path, verify_offline_receipt_proof, witness_pubkey_fingerprint,
    DisclosedJournalEntry, JournalEntry, JournalPostingInput, MerkleHashInput,
    OrderedTrustManifest, ReceiptMerkleTree, ReceiptProofError, SelectiveReceiptProof,
    SettlementJournal, SignedSettlementReceipt, SignedWitnessCheckpoint, TrustManifest,
    WitnessCheckpointScheme, WitnessKeyGeneration, GENESIS_CHAIN_HASH, LEAF_CHAIN_HASH_LABEL,
    MAX_WITNESS_KEY_ID_BYTES, MAX_WITNESS_PREFIX_ENTRIES,
};
pub use record_contract::{
    assert_no_private_leak, canonical_hold_authorities, compute_evidence_chain_hash_hex,
    compute_title_chain_hashes, evaluate_grant, sign_vault_legal_hold, title_dcan_anchor,
    title_genesis_payload, validate_hold_reason, vault_legal_hold_payload, vault_transfer_payload,
    verify_record_selective_proof, verify_vault_legal_hold_sig, verify_vault_transfer_sig,
    DecisionEvidence, GrantEvaluation, GrantKind, LegalHold, PaymentLane, ProjectStatus,
    PropertyVault, RecordContractError, RecordProject, RecordSelectiveProof, SignedDisputeClearance,
    SignedGrantRequest, SignedPaymentCallback, SignedProjectQuote, SubmittedPayment,
    TitleAttestation, TitleLegalHoldRecord, TitleTransferRecord, VaultStatus, WarrantyManufacturerReply,
    KNOWN_CLAIM_POLICIES, MAX_CO_OWNERS, MAX_LEGAL_HOLDS_PER_VAULT, MAX_PRIVATE_FIELDS_SCAN,
    MAX_RECOVERY_RECIPIENTS, MAX_SPLIT_CHILDREN, RECORD_CHAIN_GENESIS_HEX,
    RECORD_CONTRACT_DCAN_PROFILE, RECORD_CONTRACT_DOMAIN, RECORD_CONTRACT_VERSION, TITLE_DCAN_PROFILE,
};
pub use reputation::{
    AgentCard, DirectTradeReceipt, ReceiptOutcome, TradeReceipt, TradeSettlementMode,
};
pub use subscriptions::{
    build_milestone_agent_fee_draft, build_milestone_tranche_draft,
    build_remaining_milestone_refund_draft, carrier_oracle_attest_delivery,
    carrier_oracle_outcome_challenge, carrier_oracle_outcome_point, decrypt_escrow_adaptor_input,
    extract_escrow_adaptor_secret, sign_escrow_adaptor_input, validate_class_c_recipient_address,
    verify_cancellation_receipt, verify_escrow_adaptor_input, AuthorizedSubscriptionPayment,
    DoorstepDeliveryPair, MilestoneEscrowSchedule, MilestoneReleaseTrigger, MilestoneTrancheSpec,
    RecurringInvoiceRequest, SubscriptionBook, SubscriptionCancellationReceipt,
    SubscriptionMandate, SubscriptionStatus, TrackedSubscription, DOORSTEP_QR_DOMAIN,
    MAX_DOORSTEP_QR_URI_LEN, MAX_MILESTONE_LABEL_LEN, MAX_MILESTONE_TRANCHES,
    MAX_SETTLED_PERIODS_PER_SUBSCRIPTION, MAX_SUBSCRIPTION_LABEL_LEN,
    MAX_SUBSCRIPTION_PERIOD_SECONDS, MAX_TRACKED_SUBSCRIPTIONS, MIN_SUBSCRIPTION_PERIOD_SECONDS,
    RECURRING_INVOICE_DOMAIN, RECURRING_INVOICE_VERSION, SUBSCRIPTION_CANCEL_DOMAIN,
    SUBSCRIPTION_CANCEL_VERSION, SUBSCRIPTION_MANDATE_DOMAIN, SUBSCRIPTION_MANDATE_VERSION,
};
pub use universal_shopping::{
    blind_envelope_digest, compute_canonical_sku_id, compute_purchase_provenance_memo_hash,
    AgentMandateLedger, AgentOrderAuthorization, AgentShoppingMandate, BlindDestinationPayload,
    BlindShippingLabel, BlindShippingLabelRequest, CanonicalProductCard, CanonicalProductCode,
    CartLineItem, CartSellerPayoutLeg, CheckoutLane, CircularResaleAttestation, ComparedOffer,
    ComparisonSortMode, FulfillmentKind, FulfillmentOption, OfferCondition,
    SignedAgentPurchaseOrder, SignedMandateRevocation, UniversalCart, UniversalCartPlan,
    UniversalOfferQuote, UniversalProductIndex, AGENT_MANDATE_REVOKE_DOMAIN,
    AGENT_PURCHASE_ORDER_DOMAIN, AGENT_SHOPPING_MANDATE_DOMAIN, BLIND_SHIPPING_LABEL_DOMAIN,
    CIRCULAR_RESALE_DOMAIN, DEFAULT_UNDO_HOLD_SECS, MAX_AGENT_MANDATES, MAX_BLIND_LABEL_FIELD_LEN,
    MAX_CART_LINES, MAX_MANDATE_ALLOWED_CATEGORIES, MAX_MANDATE_ALLOWED_SKUS, MAX_MANDATE_TTL_SECS,
    MAX_MANDATE_USED_NONCES, MAX_OFFERS_PER_SELLER_PER_SKU, MAX_OFFERS_PER_SKU, MAX_OFFER_TTL_SECS,
    MAX_OMNI_ATOMIC_AMOUNT, MAX_PROTECTION_FEE_BPS, MAX_SHOPPING_CLOCK_SKEW_SECS,
    MAX_UNDO_HOLD_SECS, MAX_UNIVERSAL_SKU_INDEX, PURCHASE_PROVENANCE_MEMO_DOMAIN,
    UNIVERSAL_CART_DOMAIN, UNIVERSAL_OFFER_DOMAIN, UNIVERSAL_SHOPPING_VERSION,
    UNIVERSAL_SKU_DOMAIN,
};
pub use wot::{
    blind_review_token_digest, AnonymousReview, AttestationKind, BlindReviewToken,
    BlindedTradeProof, IdentityCard, TrustEvaluation, TrustVerdict, WotAttestation, WotGraph,
    WotRole,
};
pub use wot_mirror::{
    broadcast_artifact_to_mirrors, load_or_new_mirror_cursors, save_mirror_cursors,
    sync_mirrors_into_graph, MirrorCursorBook, MirrorFeedPage, MirrorSyncReport,
    MultiMirrorSubmitReport, MultiMirrorSyncReport, PerMirrorSubmitResult, PerMirrorSyncResult,
    SubmitOutcome, WotMirrorClient, WotMirrorServer, MAX_CURSOR_FILE_BYTES,
    MAX_MIRROR_FEED_FILE_BYTES, MAX_MIRROR_FEED_ITEMS, MAX_MIRROR_ITEMS_PER_SIGNER,
    MAX_MIRROR_REVOCATIONS_PER_SIGNER, MAX_TRACKED_MIRRORS,
};
pub use wot_pq::{
    parse_pq_wot_artifact_json, verify_pubkey_controls_bond_address, BondCapacityLedger,
    BondDelegationProof, BondRevocationProof, PostAlgebraicMode, PqIdentityBinding, PqWotArtifact,
    PqWotAttestation, PqWotOverlay, FULL_BOND_SHARE_BPS, MAX_BOND_DELEGATIONS,
    MAX_DELEGATIONS_PER_BOND_ADDR, MAX_PQ_ARTIFACT_JSON_BYTES, MAX_PQ_ATTESTATIONS,
    MAX_PQ_IDENTITY_BINDINGS, MAX_PQ_SIG_HEX_LEN,
};
pub use wot_store::{
    export_passport_bundle_json, ingest_bundle_or_artifact_json, load_or_new_wot_graph,
    load_wot_graph, parse_verified_artifact_json, save_wot_graph, serialize_wot_graph,
    IngestReport, WotArtifact, MAX_BUNDLE_ARTIFACTS, MAX_BUNDLE_BYTES, MAX_STORE_FILE_BYTES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_tx::builder::{SpendingKind, UtxoInput};
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::address::{Address, Network};
    use mastercoin_wire::payload::OmniPayload;
    use mastercoin_wire::script::parse_omni_class_c_script;
    use mastercoin_wire::tx::OutPoint;

    fn key(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Regtest).expect("valid key")
    }

    fn p2pkh_addr(sk: &SecretKey, net: Network) -> Address {
        Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), net)
    }

    fn sample_terms_2of3() -> (EscrowTerms, SecretKey, SecretKey, SecretKey) {
        let buyer_sk = key(11);
        let seller_sk = key(22);
        let agent_sk = key(33);
        let net = Network::Regtest;

        let terms = EscrowTerms {
            network: net,
            property_id: 1, // OMNI
            amount: 100_000_000,
            topology: EscrowTopology::Standard2Of3 {
                buyer: buyer_sk.compressed_pubkey(),
                seller: seller_sk.compressed_pubkey(),
                agent: agent_sk.compressed_pubkey(),
            },
            buyer_address: p2pkh_addr(&buyer_sk, net),
            seller_address: p2pkh_addr(&seller_sk, net),
            agent_fee_amount: 0,
            agent_fee_address: None,
            refund_locktime: 500_000,
        };
        (terms, buyer_sk, seller_sk, agent_sk)
    }

    #[test]
    fn happy_path_2of3_buyer_and_seller_agent_never_signs() {
        let (terms, buyer_sk, seller_sk, agent_sk) = sample_terms_2of3();

        // 1. Fund escrow
        let buyer_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0xaa; 32],
                vout: 0,
            },
            value_sats: 50_000,
            kind: SpendingKind::P2pkh,
            secret_key: Some(buyer_sk.clone()),
        };
        let funded = build_funding_tx(
            &terms,
            vec![buyer_utxo],
            vec![],
            terms.buyer_address.clone(),
            5,
            Some(20_000),
        )
        .expect("funding tx");
        assert!(funded.built.signed);
        assert_eq!(funded.escrow_script.redeem_script.len(), 105);
        // With buyer BTC change present, vout[0]=OP_RETURN, vout[1]=change, vout[2]=escrow P2SH
        assert_eq!(funded.escrow_outpoint.vout, 2);
        assert_eq!(
            funded.built.tx.outputs[funded.escrow_outpoint.vout as usize].script_pubkey,
            funded.escrow_script.script_pubkey
        );

        // 2. Happy-path release: buyer + seller co-sign, agent never touches it
        let draft = build_release_tx(
            &terms,
            funded.escrow_outpoint,
            funded.escrow_output_value_sats,
            None,
            &terms.seller_address,
            5,
        )
        .expect("release draft");

        let sig_buyer = sign_escrow_input(&draft, &buyer_sk).expect("buyer sig");
        let sig_seller = sign_escrow_input(&draft, &seller_sk).expect("seller sig");
        let finalized =
            finalize_escrow_spend(&draft, &[sig_seller, sig_buyer], None).expect("finalize");

        // Verify OP_CHECKMULTISIG independently
        let signers =
            verify_p2sh_multisig_script_sig(&finalized, 0, &funded.escrow_script.script_pubkey)
                .expect("valid 2-of-3 scriptSig");
        assert_eq!(signers.len(), 2);
        assert!(!signers.contains(&agent_sk.compressed_pubkey()));

        // Verify Omni Class C SimpleSend payload
        let raw_payload =
            parse_omni_class_c_script(&finalized.outputs[0].script_pubkey).expect("class C");
        assert_eq!(
            OmniPayload::decode(&raw_payload).expect("decode"),
            OmniPayload::SimpleSend {
                property_id: 1,
                amount: 100_000_000,
            }
        );
    }

    #[test]
    fn release_with_agent_fee_uses_chained_type0_and_fee_utxo() {
        let (mut terms, buyer_sk, seller_sk, agent_sk) = sample_terms_2of3();
        terms.agent_fee_amount = 1_000_000; // 1%
        terms.agent_fee_address = Some(p2pkh_addr(&agent_sk, Network::Regtest));

        let escrow_script = terms.validate_and_script().unwrap();
        let fee_sk = key(99);
        let fee_addr = p2pkh_addr(&fee_sk, Network::Regtest);
        let fee_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0xbb; 32],
                vout: 2,
            },
            value_sats: 15_000,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(fee_sk.clone()),
        };

        // Leg 1: Escrow holds only Omni dust (1620 sat), fee_utxo funds both legs
        let leg1 = build_release_tx(
            &terms,
            OutPoint {
                txid: [0xcc; 32],
                vout: 1,
            },
            1_620,
            Some(fee_utxo),
            &fee_addr,
            5,
        )
        .expect("release leg 1 draft");
        assert_eq!(leg1.continuation_vout, Some(1));

        let s1 = sign_escrow_input(&leg1, &buyer_sk).unwrap();
        let s2 = sign_escrow_input(&leg1, &seller_sk).unwrap();
        let tx1 = finalize_escrow_spend(&leg1, &[s1, s2], Some(&fee_sk)).unwrap();

        verify_p2sh_multisig_script_sig(&tx1, 0, &escrow_script.script_pubkey).unwrap();
        assert_eq!(tx1.inputs.len(), 2);
        assert!(!tx1.inputs[1].witness.is_empty());
        // vout[1] = escrow continuation, vout[2] (highest) = seller reference output
        assert_eq!(tx1.outputs[1].script_pubkey, escrow_script.script_pubkey);
        assert_eq!(
            tx1.outputs.last().unwrap().script_pubkey,
            terms.seller_address.script_pubkey()
        );
        let raw1 = parse_omni_class_c_script(&tx1.outputs[0].script_pubkey).unwrap();
        assert_eq!(
            OmniPayload::decode(&raw1).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 1,
                amount: 99_000_000,
            }
        );

        // Leg 2: spends leg 1's continuation UTXO to pay agent fee and sweep BTC change to fee_addr
        let (cont_op, cont_sats) = next_continuation_outpoint(&tx1, &leg1).unwrap();
        let leg2 = build_release_agent_fee_tx(&terms, cont_op, cont_sats, None, &fee_addr, 5)
            .expect("release leg 2 draft");
        assert_eq!(leg2.continuation_vout, None);

        let a1 = sign_escrow_input(&leg2, &buyer_sk).unwrap();
        let a2 = sign_escrow_input(&leg2, &seller_sk).unwrap();
        let tx2 = finalize_escrow_spend(&leg2, &[a1, a2], None).unwrap();

        verify_p2sh_multisig_script_sig(&tx2, 0, &escrow_script.script_pubkey).unwrap();
        // Recipient (agent) MUST be last vout even when fee_addr receives BTC change at vout[1]
        assert_eq!(tx2.outputs[1].script_pubkey, fee_addr.script_pubkey());
        assert_eq!(
            tx2.outputs.last().unwrap().script_pubkey,
            terms.agent_fee_address.as_ref().unwrap().script_pubkey()
        );
        let raw2 = parse_omni_class_c_script(&tx2.outputs[0].script_pubkey).unwrap();
        assert_eq!(
            OmniPayload::decode(&raw2).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 1,
                amount: 1_000_000,
            }
        );
    }

    #[test]
    fn presigned_nlocktime_refund_enforces_locktime_and_sequence() {
        let (terms, buyer_sk, seller_sk, _agent_sk) = sample_terms_2of3();
        let escrow_script = terms.validate_and_script().unwrap();

        let draft = build_refund_tx(
            &terms,
            OutPoint {
                txid: [0xdd; 32],
                vout: 1,
            },
            20_000,
            None,
            &terms.buyer_address,
            5,
            None,
        )
        .expect("refund draft");

        assert_eq!(draft.tx.lock_time, 500_000);
        assert_eq!(draft.tx.inputs[0].sequence, LOCKTIME_ENABLED_SEQUENCE);

        let s1 = sign_escrow_input(&draft, &buyer_sk).unwrap();
        let s2 = sign_escrow_input(&draft, &seller_sk).unwrap();
        let finalized = finalize_escrow_spend(&draft, &[s1, s2], None).unwrap();

        verify_p2sh_multisig_script_sig(&finalized, 0, &escrow_script.script_pubkey).unwrap();
        assert_eq!(
            finalized.outputs.last().unwrap().script_pubkey,
            terms.buyer_address.script_pubkey()
        );
    }

    #[test]
    fn dispute_split_and_agent_resolution() {
        let (mut terms, buyer_sk, _seller_sk, agent_sk) = sample_terms_2of3();
        terms.agent_fee_address = Some(p2pkh_addr(&agent_sk, Network::Regtest));
        let escrow_script = terms.validate_and_script().unwrap();

        let legs = plan_split_legs(&terms, 60_000_000, 39_000_000, 1_000_000)
            .expect("valid 3-leg split plan");
        assert_eq!(legs.len(), 3);

        let mut cur_op = OutPoint {
            txid: [0xee; 32],
            vout: 1,
        };
        let mut cur_sats = 25_000u64;
        let expected_amounts = [60_000_000u64, 39_000_000, 1_000_000];
        let expected_spks = [
            terms.buyer_address.script_pubkey(),
            terms.seller_address.script_pubkey(),
            terms.agent_fee_address.as_ref().unwrap().script_pubkey(),
        ];

        for (idx, leg) in legs.iter().enumerate() {
            let is_final = idx + 1 == legs.len();
            let draft = build_settlement_leg(
                &terms,
                leg,
                is_final,
                cur_op.clone(),
                cur_sats,
                None,
                &terms.buyer_address,
                5,
            )
            .expect("split leg draft");

            // Agent + buyer co-sign each leg of the ruling
            let s_agent = sign_escrow_input(&draft, &agent_sk).unwrap();
            let s_buyer = sign_escrow_input(&draft, &buyer_sk).unwrap();
            let tx = finalize_escrow_spend(&draft, &[s_agent, s_buyer], None).unwrap();

            let signers =
                verify_p2sh_multisig_script_sig(&tx, 0, &escrow_script.script_pubkey).unwrap();
            assert!(signers.contains(&agent_sk.compressed_pubkey()));
            assert!(signers.contains(&buyer_sk.compressed_pubkey()));
            assert_eq!(tx.outputs.last().unwrap().script_pubkey, expected_spks[idx]);

            let raw = parse_omni_class_c_script(&tx.outputs[0].script_pubkey).unwrap();
            assert_eq!(
                OmniPayload::decode(&raw).unwrap(),
                OmniPayload::SimpleSend {
                    property_id: 1,
                    amount: expected_amounts[idx],
                }
            );

            if !is_final {
                let (next_op, next_sats) = next_continuation_outpoint(&tx, &draft).unwrap();
                cur_op = next_op;
                cur_sats = next_sats;
            } else {
                assert_eq!(draft.continuation_vout, None);
            }
        }
    }

    #[test]
    fn panel_3of5_requires_three_signers_and_rejects_two() {
        let buyer_sk = key(1);
        let seller_sk = key(2);
        let a1 = key(3);
        let a2 = key(4);
        let a3 = key(5);
        let net = Network::Mainnet;

        let terms = EscrowTerms {
            network: net,
            property_id: 31,
            amount: 500_000_000,
            topology: EscrowTopology::Panel3Of5 {
                buyer: buyer_sk.compressed_pubkey(),
                seller: seller_sk.compressed_pubkey(),
                agents: [
                    a1.compressed_pubkey(),
                    a2.compressed_pubkey(),
                    a3.compressed_pubkey(),
                ],
            },
            buyer_address: p2pkh_addr(&buyer_sk, net),
            seller_address: p2pkh_addr(&seller_sk, net),
            agent_fee_amount: 0,
            agent_fee_address: None,
            refund_locktime: 900_000,
        };
        let escrow_script = terms.validate_and_script().unwrap();
        assert_eq!(escrow_script.redeem_script.len(), 173);
        assert!(escrow_script.address.to_base58().starts_with('3'));

        let draft = build_release_tx(
            &terms,
            OutPoint {
                txid: [0x11; 32],
                vout: 1,
            },
            30_000,
            None,
            &terms.seller_address,
            5,
        )
        .unwrap();

        // 2 sigs must fail
        let s_seller = sign_escrow_input(&draft, &seller_sk).unwrap();
        let s_a1 = sign_escrow_input(&draft, &a1).unwrap();
        assert!(finalize_escrow_spend(&draft, &[s_seller.clone(), s_a1.clone()], None).is_err());

        // 3 sigs (seller + 2 agents) succeeds
        let s_a3 = sign_escrow_input(&draft, &a3).unwrap();
        let finalized = finalize_escrow_spend(&draft, &[s_a3, s_seller, s_a1], None).unwrap();
        let signers =
            verify_p2sh_multisig_script_sig(&finalized, 0, &escrow_script.script_pubkey).unwrap();
        assert_eq!(signers.len(), 3);
    }

    #[test]
    fn negative_security_checks() {
        let (terms, buyer_sk, seller_sk, _agent_sk) = sample_terms_2of3();
        let escrow_script = terms.validate_and_script().unwrap();

        // Duplicate pubkey rejected
        let dup = EscrowTopology::Standard2Of3 {
            buyer: buyer_sk.compressed_pubkey(),
            seller: buyer_sk.compressed_pubkey(),
            agent: seller_sk.compressed_pubkey(),
        };
        assert!(dup.to_escrow_script(Network::Regtest).is_err());

        let draft = build_release_tx(
            &terms,
            OutPoint {
                txid: [0x22; 32],
                vout: 1,
            },
            20_000,
            None,
            &terms.seller_address,
            5,
        )
        .unwrap();

        // Non-member key rejected
        let outsider = key(77);
        assert!(sign_escrow_input(&draft, &outsider).is_err());

        // Duplicate signer rejected
        let s_buyer = sign_escrow_input(&draft, &buyer_sk).unwrap();
        assert!(finalize_escrow_spend(&draft, &[s_buyer.clone(), s_buyer.clone()], None).is_err());

        // Tampered transaction fails verify_p2sh_multisig_script_sig
        let s_seller = sign_escrow_input(&draft, &seller_sk).unwrap();
        let mut finalized = finalize_escrow_spend(&draft, &[s_buyer, s_seller], None).unwrap();
        finalized.outputs[1].value += 1;
        assert!(verify_p2sh_multisig_script_sig(
            &finalized,
            0,
            &escrow_script.script_pubkey
        )
        .is_err());
    }

    #[test]
    fn agent_card_and_trade_receipt_roundtrip_and_verify() {
        let buyer_sk = key(10);
        let seller_sk = key(20);
        let agent_sk = key(30);

        let card = AgentCard::create_signed(
            &agent_sk,
            50, // 0.50%
            Some(p2pkh_addr(&agent_sk, Network::Mainnet).to_base58()),
            "https://escrow.example/v1".to_string(),
        )
        .expect("signed card");
        assert!(card.verify().unwrap());
        assert!(card.to_json().contains("\"bond_is_reputational_only\":true"));

        // AnyData Type 200 compact roundtrip
        let anydata = card.to_anydata_payload().expect("anydata");
        let encoded = anydata.encode();
        let decoded_payload = OmniPayload::decode(&encoded).unwrap();
        let decoded_card = AgentCard::from_anydata_payload(&decoded_payload).unwrap();
        assert_eq!(decoded_card.pubkey, card.pubkey);
        assert_eq!(decoded_card.fee_bps, 50);
        assert_eq!(decoded_card.terms_uri, "https://escrow.example/v1");

        // Tampered card fails verification
        let mut tampered = card.clone();
        tampered.fee_bps = 500;
        assert!(!tampered.verify().unwrap());

        // Happy-path TradeReceipt: buyer + seller sign, agent never needed
        let mut receipt = TradeReceipt::new(
            [0xaa; 32],
            [0xbb; 32],
            1,
            100_000_000,
            buyer_sk.compressed_pubkey(),
            seller_sk.compressed_pubkey(),
            agent_sk.compressed_pubkey(),
            ReceiptOutcome::HappyPath,
        );
        receipt.sign_as_buyer(&buyer_sk).unwrap();
        assert!(!receipt.is_quorum_attested().unwrap());
        receipt.sign_as_seller(&seller_sk).unwrap();
        assert!(receipt.is_quorum_attested().unwrap());
        assert_eq!(receipt.verify_signatures().unwrap(), (true, true, false));

        // Tampered receipt fails verification
        let mut bad_receipt = receipt.clone();
        bad_receipt.amount += 1;
        assert!(bad_receipt.verify_signatures().is_err());

        // AgentCard None vs Some("") bond_address must produce distinct digests
        let card_none = AgentCard::create_signed(&agent_sk, 50, None, "https://a".into()).unwrap();
        let card_empty =
            AgentCard::create_signed(&agent_sk, 50, Some(String::new()), "https://a".into())
                .unwrap();
        assert_ne!(card_none.signing_digest(), card_empty.signing_digest());

        // Sybil TradeReceipt where buyer_pubkey == seller_pubkey must be rejected
        let mut sybil_receipt = TradeReceipt::new(
            [0xaa; 32],
            [0xbb; 32],
            1,
            100_000_000,
            buyer_sk.compressed_pubkey(),
            buyer_sk.compressed_pubkey(),
            agent_sk.compressed_pubkey(),
            ReceiptOutcome::HappyPath,
        );
        assert!(sybil_receipt.sign_as_buyer(&buyer_sk).is_err());
        assert!(sybil_receipt.is_quorum_attested().is_err());

        // Off-curve compressed pubkey (0x02 || 0x00..00 -> y^2 = 7 has no root) rejected in EscrowTopology
        let mut off_curve = [0u8; 33];
        off_curve[0] = 0x02;
        let bad_topo = EscrowTopology::Standard2Of3 {
            buyer: off_curve,
            seller: seller_sk.compressed_pubkey(),
            agent: agent_sk.compressed_pubkey(),
        };
        assert!(bad_topo.to_escrow_script(Network::Regtest).is_err());

        // Unsigned funding input rejected; exact-amount no-change funding sets escrow_outpoint.vout == 1
        let (terms, b_sk, _, _) = sample_terms_2of3();
        let unsigned_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0x91; 32],
                vout: 0,
            },
            value_sats: 50_000,
            kind: SpendingKind::P2pkh,
            secret_key: None,
        };
        assert!(build_funding_tx(
            &terms,
            vec![unsigned_utxo],
            vec![],
            terms.buyer_address.clone(),
            5,
            Some(20_000),
        )
        .is_err());

        let exact_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0x92; 32],
                vout: 0,
            },
            value_sats: 21_200, // 20_000 ref + ~1_100 fee -> remaining < 546 dust -> no change output!
            kind: SpendingKind::P2pkh,
            secret_key: Some(b_sk),
        };
        let funded_no_change = build_funding_tx(
            &terms,
            vec![exact_utxo],
            vec![],
            terms.buyer_address.clone(),
            5,
            Some(20_000),
        )
        .expect("no-change funding tx");
        assert_eq!(funded_no_change.built.tx.outputs.len(), 2);
        assert_eq!(funded_no_change.escrow_outpoint.vout, 1);
        assert_eq!(
            funded_no_change.built.tx.outputs[1].script_pubkey,
            funded_no_change.escrow_script.script_pubkey
        );
    }

    #[test]
    fn escrow_terms_reject_zero_refund_locktime_and_unsafe_recipients() {
        let (terms, buyer_sk, seller_sk, _agent_sk) = sample_terms_2of3();
        let escrow_script = terms.validate_and_script().unwrap();
        let op = OutPoint {
            txid: [0x44; 32],
            vout: 1,
        };

        // Zero refund_locktime would make the pre-signed refund immediately valid.
        let mut zero = terms.clone();
        zero.refund_locktime = 0;
        let err = zero.validate_and_script().unwrap_err();
        assert!(err.contains("refund_locktime"), "got: {err}");
        assert!(build_refund_tx(
            &zero,
            op.clone(),
            20_000,
            None,
            &zero.buyer_address,
            5,
            None
        )
        .is_err());

        // Exodus recipients are skipped by Class C reference selection.
        let exodus = Address::parse("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv").unwrap();
        let mut bad_buyer = terms.clone();
        bad_buyer.buyer_address = exodus.clone();
        let err = bad_buyer.validate_and_script().unwrap_err();
        assert!(err.contains("Exodus"), "got: {err}");
        let mut bad_seller = terms.clone();
        bad_seller.seller_address = exodus.clone();
        let err = bad_seller.validate_and_script().unwrap_err();
        assert!(err.contains("Exodus"), "got: {err}");
        let mut bad_agent = terms.clone();
        bad_agent.agent_fee_amount = 1_000;
        bad_agent.agent_fee_address = Some(exodus.clone());
        let err = bad_agent.validate_and_script().unwrap_err();
        assert!(err.contains("Exodus"), "got: {err}");

        // The escrow P2SH address itself must not be a payout recipient.
        let mut self_terms = terms.clone();
        self_terms.seller_address = escrow_script.address.clone();
        let err = self_terms.validate_and_script().unwrap_err();
        assert!(err.contains("escrow"), "got: {err}");

        // Mainnet native witness recipients are ignored by Omni v0.12.0.1
        // during Class C reference selection.
        let mut main_witness = terms.clone();
        main_witness.network = Network::Mainnet;
        main_witness.buyer_address = p2pkh_addr(&buyer_sk, Network::Mainnet);
        main_witness.seller_address =
            Address::p2wpkh_from_pubkey(&seller_sk.compressed_pubkey(), Network::Mainnet);
        let err = main_witness.validate_and_script().unwrap_err();
        assert!(err.contains("Mainnet"), "got: {err}");
        let mut main_taproot = terms.clone();
        main_taproot.network = Network::Mainnet;
        main_taproot.seller_address = p2pkh_addr(&seller_sk, Network::Mainnet);
        main_taproot.buyer_address = Address {
            network: Network::Mainnet,
            kind: mastercoin_wire::address::AddressKind::P2tr([0x66; 32]),
        };
        let err = main_taproot.validate_and_script().unwrap_err();
        assert!(err.contains("Mainnet"), "got: {err}");

        // Custom settlement legs bypass the terms addresses, so the spend
        // builder itself must refuse unsafe recipients too.
        for recipient in [exodus.clone(), escrow_script.address.clone()] {
            let leg = SettlementLeg {
                recipient,
                amount: 1_000,
            };
            assert!(build_settlement_leg(
                &terms,
                &leg,
                true,
                op.clone(),
                20_000,
                None,
                &terms.buyer_address,
                5
            )
            .is_err());
        }
        let mut main_ok = terms.clone();
        main_ok.network = Network::Mainnet;
        main_ok.buyer_address = p2pkh_addr(&buyer_sk, Network::Mainnet);
        main_ok.seller_address = p2pkh_addr(&seller_sk, Network::Mainnet);
        let witness_leg = SettlementLeg {
            recipient: Address::p2wpkh_from_pubkey(
                &seller_sk.compressed_pubkey(),
                Network::Mainnet,
            ),
            amount: 1_000,
        };
        assert!(build_settlement_leg(
            &main_ok,
            &witness_leg,
            true,
            op.clone(),
            20_000,
            None,
            &main_ok.buyer_address,
            5
        )
        .is_err());

        // Positive controls: valid terms pass, and the documented immediate
        // dispute refund (explicit override 0 on valid terms) still builds.
        assert!(terms.validate_and_script().is_ok());
        let immediate = build_refund_tx(&terms, op, 20_000, None, &terms.buyer_address, 5, Some(0))
            .expect("immediate dispute refund");
        assert_eq!(immediate.tx.lock_time, 0);
    }
}
