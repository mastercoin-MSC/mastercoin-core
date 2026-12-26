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
pub mod l1_badge;
pub mod tiers;
pub mod zk_badge;

pub use forum::{
    open_and_verify_forum_post, seal_forum_post, AdmittedMember, EncryptedForumEnvelope,
    ForumRoomKey, ForumRoomLog, OpenedForumPost, MAX_FORUM_BODY_BYTES, MAX_ROOM_LOG_POSTS,
};
pub use l1_badge::{
    prove_l1_msc_badge, verify_l1_msc_badge, L1BadgeClaim, L1BadgeProof, L1BalanceSnapshot,
};
pub use tiers::{
    format_msc_willets, validate_handle, validate_scope_id, MscTier, MAX_HANDLE_BYTES,
    MAX_MSC_SUPPLY_WILLETS, MAX_SCOPE_ID_BYTES, MSC_PROPERTY_ID, WILLETS_PER_MSC,
};
pub use zk_badge::{
    prove_zk_msc_badge, scope_nullifier_generator, verify_zk_msc_badge, BadgeNullifierRegistry,
    ShieldedMscNotePublic, ShieldedMscNoteSecret, ZkBadgeScope, ZkMscBadgeProof,
    MAX_ZK_BADGE_RING_SIZE, MIN_ZK_BADGE_RING_SIZE,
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
            ok_snap,
        )
        .is_err());
        assert!(verify_l1_msc_badge(
            &proof,
            Network::Regtest,
            "escrow:arbiter-directory",
            12,
            MscTier::Holder,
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
            scope_id: "forum:mastercoin-dev".to_string(),
            epoch: 1,
            tier: MscTier::Holder, // [1+ MSC]
            handle: "anon_og".to_string(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let proof_a1 = prove_zk_msc_badge(&ring, 3, &secret, scope_a.clone()).expect("prove ZK");
        verify_zk_msc_badge(&ring, &proof_a1, "forum:mastercoin-dev", 1, MscTier::Holder)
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
        verify_zk_msc_badge(&ring, &proof_b, "forum:sponsor-ops", 1, MscTier::Holder)
            .expect("forum B badge must verify");
        assert_ne!(proof_a1.scoped_nullifier, proof_b.scoped_nullifier);

        // Adversarial tampers MUST fail closed
        let mut tampered_tier = proof_a1.clone();
        tampered_tier.scope.tier = MscTier::Patron;
        assert!(verify_zk_msc_badge(
            &ring,
            &tampered_tier,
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
            scope_id: "forum:exact".to_string(),
            epoch: 1,
            tier: MscTier::Holder,
            handle: "exact_one".to_string(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let proof = prove_zk_msc_badge(&ring_exact, 0, &sec_exact, scope.clone())
            .expect("exact 1.00000000 MSC must prove [1+ MSC] with delta=0");
        verify_zk_msc_badge(&ring_exact, &proof, "forum:exact", 1, MscTier::Holder)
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
        assert!(verify_zk_msc_badge(&fake_ring, &valid_on_whale, "forum:whales", 1, MscTier::Patron).is_err());
    }

    #[test]
    fn private_e2ee_gated_forum_end_to_end_and_tamper_rejection() {
        let (ring, secret) = make_test_ring(2, 6, 12 * WILLETS_PER_MSC); // holds 12 MSC
        let posting_sk = SecretKey::from_bytes([0x66; 32], Network::Mainnet).unwrap();
        let room_key = ForumRoomKey::generate();

        let scope = ZkBadgeScope {
            scope_id: "forum:msc-holders".to_string(),
            epoch: 7,
            tier: MscTier::Steward, // displays [10+ MSC] without revealing 12 MSC
            handle: "steward_42".to_string(),
            posting_pubkey_xonly: posting_sk.xonly_pubkey(),
        };
        let badge = prove_zk_msc_badge(&ring, 2, &secret, scope).expect("prove steward badge");

        let mut relay =
            ForumRoomLog::new("forum:msc-holders", 7, MscTier::Holder).expect("create room");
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
            &admitted.posting_pubkey_xonly,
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
            &admitted.posting_pubkey_xonly,
            &tampered_env,
        )
        .is_err());

        let wrong_key = ForumRoomKey::generate();
        assert!(open_and_verify_forum_post(
            &wrong_key,
            "forum:msc-holders",
            7,
            &admitted.posting_pubkey_xonly,
            &env1,
        )
        .is_err());
    }
}
