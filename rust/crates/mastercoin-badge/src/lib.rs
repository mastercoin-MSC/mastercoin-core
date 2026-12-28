//! `mastercoin-badge` — Zero-dependency opt-in `MSC` ownership badges & private L2 forums.
//!
//! Mastercoin (`MSC`, Property ID `1`) imposes zero forced tolling and zero protocol burns.
//! This crate implements purely voluntary cryptographic signaling for `MSC` holders:
//! - [`tiers`]: opt-in `MSC` tiers (`Spark` `0.01+`, `Holder` `1+`, `Steward` `10+`,
//!   `Patron` `100+`, `Whale` `1,000+`, or `Custom(willets)`).
//! - [`l1_badge`]: Mode A public L1 BIP-340 Schnorr badges over `omni_getbalance(addr, 1)`
//!   snapshots + optional holding-age floor (live on Bitcoin mainnet today).
//! - [`zk_badge`]: Mode B private L2 zero-knowledge badges using real 64-bit `Bulletproofs`
//!   range proofs + dual-key linkable AOS ring signatures (zero balance/address leakage,
//!   deterministic per-scope anti-Sybil nullifier, cross-forum unlinkability).
//! - [`forum`]: hybrid private gated Mastercoin discussion rooms (E2EE `SHAKE256`+`SHA3-256`
//!   off-chain envelopes, relay admission without plaintext visibility, and RFC 9162 §2.1
//!   history Merkle roots for optional Bitcoin L1 `AnyData` anchoring).

pub mod forum;
pub mod forum_server;
pub mod l1_badge;
pub mod tiers;
pub mod zk_badge;

pub use forum::{
    decode_forum_l1_anchor_payload, l1_scoped_nullifier, open_and_verify_forum_post,
    seal_forum_post, seal_forum_post_for_member, verify_forum_inclusion_proof, AdmittedMember,
    EncryptedForumEnvelope, ForumInclusionProof, ForumRoomKey, ForumRoomLog, OpenedForumPost,
    FORUM_L1_ANCHOR_LEN, FORUM_L1_ANCHOR_MAGIC, FORUM_L1_ANCHOR_VERSION, MAX_FORUM_BODY_BYTES,
    MAX_ROOM_LOG_POSTS, MAX_ROOM_MEMBERS,
};
pub use forum_server::{
    ForumRelayConfig, ForumRelayServer, ForumRelayStore, DEFAULT_MAX_ROOMS, MAX_HTTP_BODY_BYTES,
    MAX_HTTP_HEADER_BYTES, MAX_POSTS_PAGE_LIMIT,
};
pub use l1_badge::{
    prove_l1_msc_badge, verify_l1_msc_badge, L1BadgeClaim, L1BadgeProof, L1BalanceSnapshot,
};
pub use tiers::{
    format_msc_willets, validate_handle, validate_scope_id, validate_xonly_pubkey, MscTier,
    MAX_HANDLE_BYTES, MAX_MSC_SUPPLY_WILLETS, MAX_SCOPE_ID_BYTES, MSC_PROPERTY_ID,
    WILLETS_PER_MSC,
};
pub use zk_badge::{
    decode_zk_ring_bytes, encode_zk_ring_bytes, prove_zk_msc_badge, scope_nullifier_generator,
    verify_zk_msc_badge, BadgeNullifierRegistry, ShieldedMscNotePublic, ShieldedMscNoteSecret,
    ZkBadgeScope, ZkMscBadgeProof, MAX_ZK_BADGE_RING_SIZE, MIN_ZK_BADGE_RING_SIZE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_shielded::secp256k1::{
        asset_generator, mul_g_ct, pedersen_commit_asset, random_scalar_from_urandom,
        scalar_mul_ct, Scalar,
    };
    use mastercoin_tx::SecretKey;
    use mastercoin_wire::Network;

    fn make_test_ring(
        holder_idx: usize,
        ring_size: usize,
        holder_balance_willets: u64,
    ) -> (Vec<ShieldedMscNotePublic>, ShieldedMscNoteSecret) {
        let mut ring = Vec::with_capacity(ring_size);
        let mut secret_out = None;
        for i in 0..ring_size {
            let sk = random_scalar_from_urandom();
            let blinding = random_scalar_from_urandom();
            let val = if i == holder_idx {
                holder_balance_willets
            } else {
                // Diverse decoy balances from 0.01 MSC up to 500 MSC
                ((i as u64) + 1) * 50_000_000
            };
            let sec = ShieldedMscNoteSecret {
                note_sk: sk,
                value_willets: val,
                blinding,
            };
            ring.push(sec.to_public().unwrap());
            if i == holder_idx {
                secret_out = Some(sec);
            }
        }
        (ring, secret_out.unwrap())
    }

    #[test]
    fn l1_public_badge_proves_tier_age_and_rejects_underfunded_or_replayed_claims() {
        let holder_sk = SecretKey::from_bytes([0x11; 32], Network::Mainnet).unwrap();
        let posting_sk = SecretKey::from_bytes([0x22; 32], Network::Mainnet).unwrap();

        let claim = L1BadgeClaim {
            network: Network::Mainnet,
            scope_id: "escrow:arbiter-directory".to_string(),
            epoch: 12,
            block_height: 890_000,
            min_age_blocks: 1_008,
            tier: MscTier::Patron, // [100+ MSC]
            handle: "arbiter_alice".to_string(),
            holder_pubkey_xonly: holder_sk.xonly_pubkey(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let proof = prove_l1_msc_badge(claim, &holder_sk).expect("sign L1 badge");

        let ok_snap = L1BalanceSnapshot {
            network: Network::Mainnet,
            holder_pubkey_xonly: holder_sk.xonly_pubkey(),
            block_height: 890_000,
            msc_balance_willets: 150 * WILLETS_PER_MSC, // holds 150 MSC, proves [100+ MSC]
            held_age_blocks: 2_500,
        };
        verify_l1_msc_badge(
            &proof,
            Network::Mainnet,
            "escrow:arbiter-directory",
            12,
            MscTier::Holder,
            1_008,
            ok_snap,
        )
        .expect("valid L1 Patron badge satisfies Holder requirement");

        // Under-age flash-borrow snapshot MUST fail
        let flash_snap = L1BalanceSnapshot {
            held_age_blocks: 50,
            ..ok_snap
        };
        assert!(verify_l1_msc_badge(
            &proof,
            Network::Mainnet,
            "escrow:arbiter-directory",
            12,
            MscTier::Holder,
            1_008,
            flash_snap,
        )
        .is_err());

        // Under-funded balance MUST fail
        let low_snap = L1BalanceSnapshot {
            msc_balance_willets: 99 * WILLETS_PER_MSC,
            ..ok_snap
        };
        assert!(verify_l1_msc_badge(
            &proof,
            Network::Mainnet,
            "escrow:arbiter-directory",
            12,
            MscTier::Holder,
            1_008,
            low_snap,
        )
        .is_err());

        // Cross-scope replay & cross-network replay MUST fail
        assert!(verify_l1_msc_badge(
            &proof,
            Network::Mainnet,
            "forum:other",
            12,
            MscTier::Holder,
            1_008,
            ok_snap,
        )
        .is_err());
        assert!(verify_l1_msc_badge(
            &proof,
            Network::Regtest,
            "escrow:arbiter-directory",
            12,
            MscTier::Holder,
            1_008,
            ok_snap,
        )
        .is_err());
    }

    #[test]
    fn zk_msc_badge_proves_1msc_tier_hides_balance_blocks_sybil_and_is_cross_forum_unlinkable() {
        // Holder actually owns 7.5 MSC at secret index 3 in an 8-note ring, chooses to display [1+ MSC]
        let (ring, secret) = make_test_ring(3, 8, 750_000_000);
        let posting_sk = SecretKey::from_bytes([0x33; 32], Network::Mainnet).unwrap();

        let scope_a = ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:mastercoin-dev".to_string(),
            epoch: 1,
            tier: MscTier::Holder, // [1+ MSC]
            handle: "anon_og".to_string(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let proof_a1 = prove_zk_msc_badge(&ring, 3, &secret, scope_a.clone()).expect("prove ZK");
        verify_zk_msc_badge(
            &ring,
            &proof_a1,
            Network::Mainnet,
            "forum:mastercoin-dev",
            1,
            MscTier::Holder,
        )
        .expect("ZK [1+ MSC] badge must verify");

        // Exact balance 7.5 MSC satisfies Holder, but attempting to claim Steward (10 MSC) MUST fail
        let too_high_scope = ZkBadgeScope {
            tier: MscTier::Steward,
            ..scope_a.clone()
        };
        assert!(prove_zk_msc_badge(&ring, 3, &secret, too_high_scope).is_err());

        // Anti-Sybil: re-proving with a second ephemeral handle/key in the SAME forum+epoch
        // MUST emit the EXACT SAME scoped_nullifier, so BadgeNullifierRegistry rejects it!
        let posting_sk_2 = SecretKey::from_bytes([0x34; 32], Network::Mainnet).unwrap();
        let scope_a_sybil = ZkBadgeScope {
            handle: "sybil_sockpuppet".to_string(),
            posting_pubkey_xonly: posting_sk_2.xonly_pubkey(),
            ..scope_a.clone()
        };
        let proof_a2 =
            prove_zk_msc_badge(&ring, 3, &secret, scope_a_sybil).expect("prove second badge");
        assert_eq!(proof_a1.scoped_nullifier, proof_a2.scoped_nullifier);

        let mut reg = BadgeNullifierRegistry::new();
        reg.claim(proof_a1.scoped_nullifier).expect("first claim ok");
        assert!(reg.claim(proof_a2.scoped_nullifier).is_err());

        // Cross-forum unlinkability: same note in Forum B emits a completely different nullifier!
        let scope_b = ZkBadgeScope {
            scope_id: "forum:sponsor-ops".to_string(),
            ..scope_a
        };
        let proof_b = prove_zk_msc_badge(&ring, 3, &secret, scope_b).expect("prove forum B");
        verify_zk_msc_badge(
            &ring,
            &proof_b,
            Network::Mainnet,
            "forum:sponsor-ops",
            1,
            MscTier::Holder,
        )
        .expect("forum B badge must verify");
        assert_ne!(proof_a1.scoped_nullifier, proof_b.scoped_nullifier);

        // Adversarial tampers MUST fail closed
        let mut tampered_tier = proof_a1.clone();
        tampered_tier.scope.tier = MscTier::Patron;
        assert!(verify_zk_msc_badge(
            &ring,
            &tampered_tier,
            Network::Mainnet,
            "forum:mastercoin-dev",
            1,
            MscTier::Holder
        )
        .is_err());

        let mut tampered_handle = proof_a1.clone();
        tampered_handle.scope.handle = "impostor".to_string();
        assert!(verify_zk_msc_badge(
            &ring,
            &tampered_handle,
            Network::Mainnet,
            "forum:mastercoin-dev",
            1,
            MscTier::Holder
        )
        .is_err());

        let mut tampered_bp = proof_a1.clone();
        tampered_bp.range_proof.tau_x = tampered_bp.range_proof.tau_x.add(Scalar::ONE);
        assert!(verify_zk_msc_badge(
            &ring,
            &tampered_bp,
            Network::Mainnet,
            "forum:mastercoin-dev",
            1,
            MscTier::Holder
        )
        .is_err());

        let mut tampered_ring = ring.clone();
        tampered_ring[0].value_commitment =
            pedersen_commit_asset(999, Scalar::from_u64(42), MSC_PROPERTY_ID).to_bytes();
        assert!(verify_zk_msc_badge(
            &tampered_ring,
            &proof_a1,
            Network::Mainnet,
            "forum:mastercoin-dev",
            1,
            MscTier::Holder
        )
        .is_err());
    }

    #[test]
    fn zk_badge_exact_boundary_1msc_succeeds_and_one_willet_short_fails() {
        let (ring_exact, sec_exact) = make_test_ring(0, 4, WILLETS_PER_MSC); // exact 1.00000000 MSC (delta == 0)
        let posting_sk = SecretKey::from_bytes([0x77; 32], Network::Mainnet).unwrap();
        let scope = ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:exact".to_string(),
            epoch: 1,
            tier: MscTier::Holder,
            handle: "exact_one".to_string(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let proof = prove_zk_msc_badge(&ring_exact, 0, &sec_exact, scope.clone())
            .expect("exact 1.00000000 MSC must prove [1+ MSC] with delta=0");
        verify_zk_msc_badge(
            &ring_exact,
            &proof,
            Network::Mainnet,
            "forum:exact",
            1,
            MscTier::Holder,
        )
        .expect("exact boundary proof must verify");

        let (ring_short, sec_short) = make_test_ring(0, 4, WILLETS_PER_MSC - 1); // 0.99999999 MSC
        assert!(prove_zk_msc_badge(&ring_short, 0, &sec_short, scope).is_err());
    }

    #[test]
    fn adversarial_mix_and_match_small_key_with_whale_commitment_cannot_verify() {
        // Attacker owns index 0 (0.01 MSC) and tries to forge a [100+ MSC] badge using
        // whale's commitment at index 1 (500 MSC): prove_zk_msc_badge refuses, and even a
        // hand-crafted swapped witness fails verification.
        let small = ShieldedMscNoteSecret {
            note_sk: random_scalar_from_urandom(),
            value_willets: MscTier::Spark.min_willets(),
            blinding: random_scalar_from_urandom(),
        };
        let whale = ShieldedMscNoteSecret {
            note_sk: random_scalar_from_urandom(),
            value_willets: 500 * WILLETS_PER_MSC,
            blinding: random_scalar_from_urandom(),
        };
        let ring = vec![small.to_public().unwrap(), whale.to_public().unwrap()];
        let posting_sk = SecretKey::from_bytes([0x55; 32], Network::Mainnet).unwrap();
        let scope = ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:whales".to_string(),
            epoch: 1,
            tier: MscTier::Patron,
            handle: "faker".to_string(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };

        // Constructing a hybrid witness with small.note_sk + whale's balance/blinding fails immediately
        let hybrid = ShieldedMscNoteSecret {
            note_sk: small.note_sk,
            value_willets: whale.value_willets,
            blinding: whale.blinding,
        };
        assert!(prove_zk_msc_badge(&ring, 0, &hybrid, scope.clone()).is_err());
        assert!(prove_zk_msc_badge(&ring, 1, &hybrid, scope.clone()).is_err());

        // Even if attacker builds a valid proof on a fake mixed ring where PK_0 is paired with C_1,
        // verifying that proof against the REAL pool ring MUST fail!
        let mut fake_ring = ring.clone();
        fake_ring[0] = ShieldedMscNotePublic {
            note_pk: mul_g_ct(small.note_sk).to_bytes(),
            value_commitment: scalar_mul_ct(Scalar::from_u64(whale.value_willets), asset_generator(1))
                .to_bytes(),
        };
        let valid_on_whale = prove_zk_msc_badge(&ring, 1, &whale, scope).unwrap();
        assert!(verify_zk_msc_badge(
            &fake_ring,
            &valid_on_whale,
            Network::Mainnet,
            "forum:whales",
            1,
            MscTier::Patron
        )
        .is_err());
    }

    #[test]
    fn private_e2ee_gated_forum_end_to_end_and_tamper_rejection() {
        let (ring, secret) = make_test_ring(2, 6, 12 * WILLETS_PER_MSC); // holds 12 MSC
        let posting_sk = SecretKey::from_bytes([0x66; 32], Network::Mainnet).unwrap();
        let room_key = ForumRoomKey::generate();

        let scope = ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:msc-holders".to_string(),
            epoch: 7,
            tier: MscTier::Steward, // displays [10+ MSC] without revealing 12 MSC
            handle: "steward_42".to_string(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let badge = prove_zk_msc_badge(&ring, 2, &secret, scope).expect("prove steward badge");

        let mut relay = ForumRoomLog::new(
            Network::Mainnet,
            "forum:msc-holders",
            7,
            MscTier::Holder,
        )
        .expect("create room");
        let admitted = relay.admit_zk_member(&ring, &badge).expect("admit member");
        assert_eq!(admitted.tier, MscTier::Steward);
        assert_eq!(relay.member_count(), 1);

        // Sybil re-admission with the same note MUST fail
        assert!(relay.admit_zk_member(&ring, &badge).is_err());

        // Seal & append two E2EE posts (relay verifies signatures without seeing room_key!)
        let env1 = seal_forum_post(
            &room_key,
            &badge,
            &posting_sk,
            1,
            "Zero tolling, pure opt-in MSC badges on L2.",
        )
        .expect("seal post 1");
        let env2 = seal_forum_post(
            &room_key,
            &badge,
            &posting_sk,
            2,
            "Optional 75B Bitcoin L1 Merkle history anchor keeps relays honest.",
        )
        .expect("seal post 2");

        // Ciphertext must not leak plaintext
        assert!(!env1.ciphertext.windows(7).any(|w| w == b"tolling"));

        relay.append_encrypted_envelope(&env1).expect("append 1");
        relay.append_encrypted_envelope(&env2).expect("append 2");
        assert_eq!(relay.post_count(), 2);

        let root = relay.history_merkle_root().expect("room history merkle root");
        assert_ne!(root, [0u8; 32]);

        // Authorized member with room_key decrypts and verifies both posts
        let p1 = open_and_verify_forum_post(
            &room_key,
            "forum:msc-holders",
            7,
            &admitted,
            &env1,
        )
        .expect("open post 1");
        assert_eq!(p1.author_tier.label(), "[10+ MSC]");
        assert_eq!(p1.body, "Zero tolling, pure opt-in MSC badges on L2.");

        // Tampered ciphertext or wrong room key MUST fail closed
        let mut tampered_env = env1.clone();
        tampered_env.ciphertext[0] ^= 0xff;
        assert!(open_and_verify_forum_post(
            &room_key,
            "forum:msc-holders",
            7,
            &admitted,
            &tampered_env,
        )
        .is_err());

        let wrong_key = ForumRoomKey::generate();
        assert!(open_and_verify_forum_post(
            &wrong_key,
            "forum:msc-holders",
            7,
            &admitted,
            &env1,
        )
        .is_err());
    }

    #[test]
    fn adversarial_client_forum_post_forgery_of_tier_handle_or_nullifier_rejected() {
        // Mallory holds only 0.01 MSC (Spark) and is legitimately admitted to a Spark-gated room,
        // holding both her own posting_sk and the shared ForumRoomKey. She then locally crafts
        // validly encrypted & signed envelopes claiming Whale tier, another handle, or another
        // member's nullifier. Client-side open_and_verify_forum_post MUST reject all three!
        let (ring, mallory_sec) = make_test_ring(0, 4, MscTier::Spark.min_willets());
        let mallory_posting_sk = SecretKey::from_bytes([0x81; 32], Network::Mainnet).unwrap();
        let room_key = ForumRoomKey::generate();

        let mallory_scope = ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:open-msc".to_string(),
            epoch: 3,
            tier: MscTier::Spark,
            handle: "mallory".to_string(),
            posting_pubkey_xonly: mallory_posting_sk.xonly_pubkey(),
        };
        let mallory_badge =
            prove_zk_msc_badge(&ring, 0, &mallory_sec, mallory_scope).expect("prove spark badge");

        let mut relay = ForumRoomLog::new(Network::Mainnet, "forum:open-msc", 3, MscTier::Spark)
            .expect("create room");
        let admitted_mallory = relay
            .admit_zk_member(&ring, &mallory_badge)
            .expect("admit spark member");

        // 1. Forged Whale tier flair signed with Mallory's real posting_sk & encrypted with room_key
        let mut forged_tier_badge = mallory_badge.clone();
        forged_tier_badge.scope.tier = MscTier::Whale;
        let forged_tier_env = seal_forum_post(
            &room_key,
            &forged_tier_badge,
            &mallory_posting_sk,
            1,
            "I claim to be a [1,000+ MSC] whale!",
        )
        .expect("seal forged tier");
        assert!(open_and_verify_forum_post(
            &room_key,
            "forum:open-msc",
            3,
            &admitted_mallory,
            &forged_tier_env,
        )
        .is_err());

        // 2. Forged handle impersonating another member
        let mut forged_handle_badge = mallory_badge.clone();
        forged_handle_badge.scope.handle = "honest_whale".to_string();
        let forged_handle_env = seal_forum_post(
            &room_key,
            &forged_handle_badge,
            &mallory_posting_sk,
            1,
            "Impersonating handle",
        )
        .expect("seal forged handle");
        assert!(open_and_verify_forum_post(
            &room_key,
            "forum:open-msc",
            3,
            &admitted_mallory,
            &forged_handle_env,
        )
        .is_err());

        // 3. Forged author_nullifier impersonating another admitted member's identity
        let mut forged_nullifier_badge = mallory_badge.clone();
        forged_nullifier_badge.scoped_nullifier[1] ^= 0x01;
        let forged_nullifier_env = seal_forum_post(
            &room_key,
            &forged_nullifier_badge,
            &mallory_posting_sk,
            1,
            "Impersonating nullifier",
        )
        .expect("seal forged nullifier");
        assert!(open_and_verify_forum_post(
            &room_key,
            "forum:open-msc",
            3,
            &admitted_mallory,
            &forged_nullifier_env,
        )
        .is_err());

        // 4. Duplicate posting_pubkey_xonly across two distinct shielded notes MUST be rejected
        let bob_sec = ShieldedMscNoteSecret {
            note_sk: random_scalar_from_urandom(),
            value_willets: 5 * WILLETS_PER_MSC,
            blinding: random_scalar_from_urandom(),
        };
        let mut ring_with_bob = ring.clone();
        ring_with_bob[1] = bob_sec.to_public().unwrap();
        let bob_dup_key_scope = ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:open-msc".to_string(),
            epoch: 3,
            tier: MscTier::Holder,
            handle: "bob".to_string(),
            posting_pubkey_xonly: mallory_posting_sk.xonly_pubkey(),
        };
        let bob_badge =
            prove_zk_msc_badge(&ring_with_bob, 1, &bob_sec, bob_dup_key_scope).expect("bob proof");
        assert!(relay.admit_zk_member(&ring_with_bob, &bob_badge).is_err());
    }

    #[test]
    fn adversarial_l1_flash_borrow_zero_min_age_and_mismatched_snapshot_rejected() {
        let attacker_sk = SecretKey::from_bytes([0x91; 32], Network::Mainnet).unwrap();
        let whale_sk = SecretKey::from_bytes([0x92; 32], Network::Mainnet).unwrap();
        let posting_sk = SecretKey::from_bytes([0x93; 32], Network::Mainnet).unwrap();

        // Attacker flash-borrows 100 MSC for 0 blocks and sets claim.min_age_blocks = 0
        let flash_claim = L1BadgeClaim {
            network: Network::Mainnet,
            scope_id: "escrow:arbiter-directory".to_string(),
            epoch: 12,
            block_height: 890_000,
            min_age_blocks: 0,
            tier: MscTier::Patron,
            handle: "flash_borrower".to_string(),
            holder_pubkey_xonly: attacker_sk.xonly_pubkey(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let flash_proof = prove_l1_msc_badge(flash_claim, &attacker_sk).expect("sign flash claim");

        let flash_snap = L1BalanceSnapshot {
            network: Network::Mainnet,
            holder_pubkey_xonly: attacker_sk.xonly_pubkey(),
            block_height: 890_000,
            msc_balance_willets: 100 * WILLETS_PER_MSC,
            held_age_blocks: 0,
        };
        // Verifier enforces 1,008-block (~1 week) holding age: MUST reject even though claim.min_age_blocks == 0
        assert!(verify_l1_msc_badge(
            &flash_proof,
            Network::Mainnet,
            "escrow:arbiter-directory",
            12,
            MscTier::Patron,
            1_008,
            flash_snap,
        )
        .is_err());

        // Even with high snapshot held_age_blocks, claim.min_age_blocks < verifier floor MUST fail
        let aged_snap = L1BalanceSnapshot {
            held_age_blocks: 5_000,
            ..flash_snap
        };
        assert!(verify_l1_msc_badge(
            &flash_proof,
            Network::Mainnet,
            "escrow:arbiter-directory",
            12,
            MscTier::Patron,
            1_008,
            aged_snap,
        )
        .is_err());

        // Snapshot belonging to a DIFFERENT holder (whale_sk) MUST fail even if attacker signs valid claim
        let honest_age_claim = L1BadgeClaim {
            network: Network::Mainnet,
            scope_id: "escrow:arbiter-directory".to_string(),
            epoch: 12,
            block_height: 890_000,
            min_age_blocks: 1_008,
            tier: MscTier::Patron,
            handle: "impostor".to_string(),
            holder_pubkey_xonly: attacker_sk.xonly_pubkey(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let attacker_proof =
            prove_l1_msc_badge(honest_age_claim, &attacker_sk).expect("sign claim");
        let whale_snap = L1BalanceSnapshot {
            network: Network::Mainnet,
            holder_pubkey_xonly: whale_sk.xonly_pubkey(),
            block_height: 890_000,
            msc_balance_willets: 500 * WILLETS_PER_MSC,
            held_age_blocks: 10_000,
        };
        assert!(verify_l1_msc_badge(
            &attacker_proof,
            Network::Mainnet,
            "escrow:arbiter-directory",
            12,
            MscTier::Patron,
            1_008,
            whale_snap,
        )
        .is_err());

        // Cross-network snapshot (Testnet snapshot passed to Mainnet verifier) MUST fail
        let wrong_net_snap = L1BalanceSnapshot {
            network: Network::Testnet,
            holder_pubkey_xonly: attacker_sk.xonly_pubkey(),
            block_height: 890_000,
            msc_balance_willets: 500 * WILLETS_PER_MSC,
            held_age_blocks: 10_000,
        };
        assert!(verify_l1_msc_badge(
            &attacker_proof,
            Network::Mainnet,
            "escrow:arbiter-directory",
            12,
            MscTier::Patron,
            1_008,
            wrong_net_snap,
        )
        .is_err());
    }

    #[test]
    fn adversarial_msc_tier_ordering_and_custom_variant_mutation_cannot_bypass_gates() {
        // 1 willet Custom(1) MUST sort strictly below Spark and Whale
        assert!(MscTier::Custom(1) < MscTier::Spark);
        assert!(MscTier::Custom(1) < MscTier::Whale);
        assert!(!(MscTier::Custom(1) >= MscTier::Whale));

        // Custom(100_000_000) == Holder and MUST sort strictly below Steward & Whale
        assert_eq!(MscTier::Custom(WILLETS_PER_MSC), MscTier::Holder);
        assert!(MscTier::Custom(WILLETS_PER_MSC) < MscTier::Steward);
        assert!(MscTier::Custom(WILLETS_PER_MSC) < MscTier::Whale);
        assert!(!(MscTier::Custom(WILLETS_PER_MSC) >= MscTier::Whale));
        assert_eq!(
            MscTier::Custom(1_000 * WILLETS_PER_MSC).label(),
            MscTier::Whale.label()
        );

        // Mutating a valid Holder proof's tier field to Custom(100_000_000) CANNOT escalate it
        // above Steward or Whale under either verify_zk_msc_badge or MscTier::Ord
        let (ring, secret) = make_test_ring(0, 4, 2 * WILLETS_PER_MSC);
        let posting_sk = SecretKey::from_bytes([0xa1; 32], Network::Mainnet).unwrap();
        let scope = ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:tiers".to_string(),
            epoch: 1,
            tier: MscTier::Holder,
            handle: "holder_1".to_string(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let mut proof = prove_zk_msc_badge(&ring, 0, &secret, scope).expect("prove holder");
        proof.scope.tier = MscTier::Custom(WILLETS_PER_MSC);
        assert!(!(proof.scope.tier >= MscTier::Whale));
        assert!(verify_zk_msc_badge(
            &ring,
            &proof,
            Network::Mainnet,
            "forum:tiers",
            1,
            MscTier::Steward,
        )
        .is_err());
    }

    #[test]
    fn adversarial_zk_cross_network_isolation_and_off_curve_posting_key_rejected() {
        let (ring, secret) = make_test_ring(1, 4, 5 * WILLETS_PER_MSC);
        let posting_sk = SecretKey::from_bytes([0xb1; 32], Network::Mainnet).unwrap();

        let mainnet_scope = ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:cross-net".to_string(),
            epoch: 1,
            tier: MscTier::Holder,
            handle: "alice".to_string(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let testnet_scope = ZkBadgeScope {
            network: Network::Testnet,
            ..mainnet_scope.clone()
        };

        let mainnet_proof =
            prove_zk_msc_badge(&ring, 1, &secret, mainnet_scope).expect("prove mainnet");
        let testnet_proof =
            prove_zk_msc_badge(&ring, 1, &secret, testnet_scope).expect("prove testnet");

        // Same note across Mainnet vs Testnet MUST produce distinct nullifiers
        assert_ne!(
            mainnet_proof.scoped_nullifier,
            testnet_proof.scoped_nullifier
        );

        // Cross-network verification MUST fail closed
        assert!(verify_zk_msc_badge(
            &ring,
            &mainnet_proof,
            Network::Testnet,
            "forum:cross-net",
            1,
            MscTier::Holder,
        )
        .is_err());

        // Off-curve / >= P x-only posting pubkey MUST be rejected for both L1 and ZK badges
        let invalid_xonly = [0xffu8; 32];
        assert!(validate_xonly_pubkey(&invalid_xonly, "posting_pubkey_xonly").is_err());
        let bad_zk_scope = ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:cross-net".to_string(),
            epoch: 1,
            tier: MscTier::Holder,
            handle: "badkey".to_string(),
            posting_pubkey_xonly: invalid_xonly,
        };
        assert!(prove_zk_msc_badge(&ring, 1, &secret, bad_zk_scope).is_err());

        let holder_sk = SecretKey::from_bytes([0xb2; 32], Network::Mainnet).unwrap();
        let bad_l1_claim = L1BadgeClaim {
            network: Network::Mainnet,
            scope_id: "forum:cross-net".to_string(),
            epoch: 1,
            block_height: 890_000,
            min_age_blocks: 100,
            tier: MscTier::Holder,
            handle: "badkey".to_string(),
            holder_pubkey_xonly: holder_sk.xonly_pubkey(),
            posting_pubkey_xonly: invalid_xonly,
        };
        assert!(prove_l1_msc_badge(bad_l1_claim, &holder_sk).is_err());
    }
}
