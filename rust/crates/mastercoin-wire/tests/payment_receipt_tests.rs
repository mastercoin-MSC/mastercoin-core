use mastercoin_wire::address::Network;
use mastercoin_wire::error::WireError;
use mastercoin_wire::hash::{hmac_sha256, Sha256};
use mastercoin_wire::hex;
use mastercoin_wire::payment_receipt::{
    hash_memo, open_outgoing_record, payment_commitment, receipt_hrp, recipient_tag_from_address,
    seal_outgoing_record, verify_payment_receipt, verify_payment_receipt_for_outpoint,
    verify_payment_receipt_with_verifier, OutgoingPaymentRecord, OutgoingViewingKey,
    PaymentReceiptV1, ReceiptSigScheme, ReceiptSigner, ReceiptVerifier, MAX_OUTGOING_ENVELOPE_BYTES,
    MAX_RECEIPT_AMOUNT, MAX_RECEIPT_BECH32M_LEN, MAX_RECEIPT_BINARY_BYTES, MAX_RECEIPT_FIELD_BYTES,
    OUTGOING_NONCE_BYTES, RECEIPT_BONSAI_CTX, RECEIPT_BONSAI_PK_BYTES, RECEIPT_BONSAI_SIG_BYTES,
    RECEIPT_VERSION_V1,
};
use mastercoin_wire::pq_hash::{hash_commit_256, verify_hash_commit_256, HashMerkleKeypair};
use mastercoin_wire::unified_addr::{UnifiedNetwork, BECH32M_CONST};

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn test_seed() -> [u8; 32] {
    [
        0x42, 0x91, 0xa7, 0x13, 0x55, 0xef, 0x08, 0x7c, 0x19, 0x3b, 0x82, 0xd4, 0x60, 0x2f, 0xaa,
        0x9e, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xab, 0xcd, 0xef, 0x10, 0x20,
        0x30, 0x40,
    ]
}

fn test_signer_seed(tag: u8) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"test-receipt-authorizing-signer:");
    h.update(&[tag]);
    h.finalize()
}

fn test_signer(tag: u8) -> HashMerkleKeypair {
    // Height 3 = 8 WOTS+-SHA256 leaves, fast setup and verification.
    HashMerkleKeypair::from_seed(test_signer_seed(tag), 3).expect("valid HashMerkle signer")
}

fn test_txid(tag: u8) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"test-txid:");
    h.update(&[tag]);
    h.finalize()
}

fn test_rseed(tag: u8) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"test-rseed:");
    h.update(&[tag]);
    h.finalize()
}

fn sample_record(network: UnifiedNetwork) -> OutgoingPaymentRecord {
    let addr = match network {
        UnifiedNetwork::Mainnet => "msc1qpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9x8gf2tvdw0s3jn54kh",
        UnifiedNetwork::Testnet => "tmsc1qpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9x8gf2tvdw0s3jn54kh",
        UnifiedNetwork::Signet => "smsc1qpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9x8gf2tvdw0s3jn54kh",
        UnifiedNetwork::Regtest => "rmsc1qpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9x8gf2tvdw0s3jn54kh",
    };
    OutgoingPaymentRecord::new(
        network,
        31, // USDT
        250_000_000,
        addr.to_string(),
        recipient_tag_from_address(addr),
        test_rseed(1),
        "Coffee & croissant — Paris 2026".to_string(),
        Some("INV-2026-00042".to_string()),
    )
    .expect("valid sample outgoing record")
}

/// Helper to craft arbitrary Bech32 or Bech32m strings with custom HRP / checksum constant
/// for negative parser tests.
fn encode_custom_bech32(hrp: &str, payload: &[u8], checksum_const: u32) -> String {
    fn polymod(values: &[u32]) -> u32 {
        const GEN: [u32; 5] = [
            0x3b6a_57b2,
            0x2650_8e6d,
            0x1ea1_19fa,
            0x3d42_33dd,
            0x2a14_62b3,
        ];
        let mut chk: u32 = 1;
        for &v in values {
            let top = chk >> 25;
            chk = ((chk & 0x01ff_ffff) << 5) ^ v;
            for (i, &g) in GEN.iter().enumerate() {
                if (top >> i) & 1 == 1 {
                    chk ^= g;
                }
            }
        }
        chk
    }

    let mut words = Vec::with_capacity((payload.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in payload {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            words.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        words.push(((acc << (5 - bits)) & 31) as u8);
    }

    let mut values = Vec::with_capacity(hrp.len() * 2 + 1 + words.len() + 6);
    for b in hrp.bytes() {
        values.push(u32::from(b >> 5));
    }
    values.push(0);
    for b in hrp.bytes() {
        values.push(u32::from(b & 31));
    }
    values.extend(words.iter().map(|&w| u32::from(w)));
    values.extend_from_slice(&[0u32; 6]);
    let pm = polymod(&values) ^ checksum_const;

    let mut out = String::with_capacity(hrp.len() + 1 + words.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &w in &words {
        out.push(BECH32_CHARSET[usize::from(w)] as char);
    }
    for i in 0..6 {
        let idx = ((pm >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[idx] as char);
    }
    out
}

#[test]
fn ovk_derivation_is_deterministic_and_domain_separated() {
    let seed = test_seed();
    let main_0a = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 0);
    let main_0b = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 0);
    assert_eq!(main_0a, main_0b);
    assert_eq!(main_0a.bound_network(), Some(UnifiedNetwork::Mainnet));

    // Matches unified derivation for Mainnet / Testnet / Regtest
    assert_eq!(
        main_0a,
        OutgoingViewingKey::derive_from_root_unified(&seed, UnifiedNetwork::Mainnet, 0)
    );
    assert_eq!(
        OutgoingViewingKey::derive_from_root(&seed, Network::Testnet, 7),
        OutgoingViewingKey::derive_from_root_unified(&seed, UnifiedNetwork::Testnet, 7)
    );
    assert_eq!(
        OutgoingViewingKey::derive_from_root(&seed, Network::Regtest, 7),
        OutgoingViewingKey::derive_from_root_unified(&seed, UnifiedNetwork::Regtest, 7)
    );

    // Distinct across all 4 networks
    let test_0 = OutgoingViewingKey::derive_from_root_unified(&seed, UnifiedNetwork::Testnet, 0);
    let signet_0 = OutgoingViewingKey::derive_from_root_unified(&seed, UnifiedNetwork::Signet, 0);
    let reg_0 = OutgoingViewingKey::derive_from_root_unified(&seed, UnifiedNetwork::Regtest, 0);
    let all = [&main_0a, &test_0, &signet_0, &reg_0];
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            assert_ne!(all[i], all[j], "networks {i} and {j} must not collide");
        }
    }

    // Distinct across account indices and seeds
    let main_1 = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 1);
    assert_ne!(main_0a, main_1);

    let mut other_seed = seed;
    other_seed[0] ^= 0x01;
    let other_main_0 = OutgoingViewingKey::derive_from_root(&other_seed, Network::Mainnet, 0);
    assert_ne!(main_0a, other_main_0);

    // Fail-closed checked constructors
    assert!(OutgoingViewingKey::try_derive_from_root(&[], Network::Mainnet, 0).is_err());
    assert!(OutgoingViewingKey::try_derive_from_root(&[1u8; 15], Network::Mainnet, 0).is_err());
    assert!(OutgoingViewingKey::try_derive_from_root(&[0u8; 32], Network::Mainnet, 0).is_err());
    assert!(OutgoingViewingKey::try_derive_from_root(&seed, Network::Mainnet, 0).is_ok());
    assert!(OutgoingViewingKey::from_bytes([0u8; 32]).is_err());
    assert!(OutgoingViewingKey::from_bytes_for_network(UnifiedNetwork::Mainnet, [0u8; 32]).is_err());
}

#[test]
fn outgoing_record_seal_open_randomized_nonce_round_trip() {
    let seed = test_seed();
    let ovk = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 0);
    let txid = test_txid(1);
    let record = sample_record(UnifiedNetwork::Mainnet);

    let ct1 = seal_outgoing_record(&ovk, &txid, 2, &record).expect("seal 1");
    let ct2 = seal_outgoing_record(&ovk, &txid, 2, &record).expect("seal 2");
    assert_ne!(
        ct1, ct2,
        "every seal must carry a fresh random nonce rather than reusing a CTR keystream"
    );
    assert_ne!(&ct1[1..1 + OUTGOING_NONCE_BYTES], &ct2[1..1 + OUTGOING_NONCE_BYTES]);

    // Seed-only recovery: re-derive OVK from root seed and open both envelopes
    let restored_ovk = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 0);
    let opened1 =
        open_outgoing_record(&restored_ovk, UnifiedNetwork::Mainnet, &txid, 2, &ct1).expect("open 1");
    let opened2 =
        open_outgoing_record(&restored_ovk, UnifiedNetwork::Mainnet, &txid, 2, &ct2).expect("open 2");
    assert_eq!(opened1, record);
    assert_eq!(opened2, record);

    // Minimal record without memo or invoice_id also round-trips
    let minimal = OutgoingPaymentRecord::new(
        UnifiedNetwork::Signet,
        1,
        1,
        "smsc1minimal".to_string(),
        recipient_tag_from_address("smsc1minimal"),
        test_rseed(9),
        String::new(),
        None,
    )
    .expect("minimal record");
    let ovk_signet =
        OutgoingViewingKey::derive_from_root_unified(&seed, UnifiedNetwork::Signet, 0);
    let ct_min = seal_outgoing_record(&ovk_signet, &txid, 0, &minimal).expect("seal minimal");
    let opened_min =
        open_outgoing_record(&ovk_signet, UnifiedNetwork::Signet, &txid, 0, &ct_min)
            .expect("open minimal");
    assert_eq!(opened_min, minimal);
}

#[test]
fn outgoing_record_tampering_and_wrong_context_fail_closed() {
    let seed = test_seed();
    let ovk = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 0);
    let wrong_ovk_acct = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 1);
    let wrong_ovk_net = OutgoingViewingKey::derive_from_root(&seed, Network::Testnet, 0);
    let txid = test_txid(2);
    let wrong_txid = test_txid(3);
    let record = sample_record(UnifiedNetwork::Mainnet);

    let ct = seal_outgoing_record(&ovk, &txid, 4, &record).expect("seal");

    // Wrong txid, output_index, expected_network, network-OVK, or account-OVK
    assert!(open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &wrong_txid, 4, &ct).is_err());
    assert!(open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &txid, 5, &ct).is_err());
    assert!(open_outgoing_record(&ovk, UnifiedNetwork::Testnet, &txid, 4, &ct).is_err());
    assert!(open_outgoing_record(&wrong_ovk_net, UnifiedNetwork::Mainnet, &txid, 4, &ct).is_err());
    assert!(open_outgoing_record(&wrong_ovk_acct, UnifiedNetwork::Mainnet, &txid, 4, &ct).is_err());
    assert!(open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &[0u8; 32], 4, &ct).is_err());

    // Flip every byte position across version, 32-byte nonce, ciphertext, and MAC tag
    for pos in 0..ct.len() {
        let mut tampered = ct.clone();
        tampered[pos] ^= 0x01;
        assert!(
            open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &txid, 4, &tampered).is_err(),
            "bit flip at byte {pos} must fail closed"
        );
    }

    // Truncation, trailing byte, unknown version, oversized
    assert!(
        open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &txid, 4, &ct[..ct.len() - 1]).is_err()
    );
    let mut with_trailing = ct.clone();
    with_trailing.push(0x00);
    assert!(open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &txid, 4, &with_trailing).is_err());

    let mut bad_ver = ct.clone();
    bad_ver[0] = 0x02;
    assert!(open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &txid, 4, &bad_ver).is_err());

    let oversized = vec![0x01u8; MAX_OUTGOING_ENVELOPE_BYTES + 1];
    assert!(matches!(
        open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &txid, 4, &oversized),
        Err(WireError::PayloadTooLarge { .. })
    ));

    // Invalid outgoing records rejected on seal
    assert!(seal_outgoing_record(&ovk, &[0u8; 32], 0, &record).is_err());
    let mut bad_cm = record.clone();
    bad_cm.note_commitment[0] ^= 0xff;
    assert!(seal_outgoing_record(&ovk, &txid, 4, &bad_cm).is_err());
}

#[test]
fn receipt_round_trip_binary_and_bech32m_across_all_networks() {
    let txid = test_txid(10);

    let cases = [
        (UnifiedNetwork::Mainnet, "mscreceipt1"),
        (UnifiedNetwork::Testnet, "tmscreceipt1"),
        (UnifiedNetwork::Signet, "smscreceipt1"),
        (UnifiedNetwork::Regtest, "rmscreceipt1"),
    ];

    for (idx, (network, expected_prefix)) in cases.iter().enumerate() {
        let mut signer = test_signer(idx as u8 + 1);
        let expected_pk = signer.public_key_bytes();
        let record = sample_record(*network);
        let vout = idx as u32;

        // Full disclosure (memo included)
        let receipt = record
            .to_payment_receipt(&mut signer, txid, vout, true)
            .expect("create receipt");
        assert_eq!(receipt.version, RECEIPT_VERSION_V1);
        assert_eq!(receipt.sig_scheme, ReceiptSigScheme::HashMerkleWotsSha256);
        assert_eq!(receipt.disclosed_memo.as_deref(), Some(record.memo.as_str()));

        // Binary round-trip
        let bin = receipt.to_bytes().expect("to_bytes");
        let from_bin = PaymentReceiptV1::from_bytes(&bin).expect("from_bytes");
        assert_eq!(from_bin, receipt);

        // Bech32m round-trip
        let encoded = receipt.to_bech32m().expect("to_bech32m");
        assert!(
            encoded.starts_with(expected_prefix),
            "expected prefix {expected_prefix}, got {encoded}"
        );
        assert!(encoded.len() <= MAX_RECEIPT_BECH32M_LEN);

        let decoded = PaymentReceiptV1::from_bech32m(&encoded).expect("from_bech32m");
        assert_eq!(decoded, receipt);
        assert_eq!(
            PaymentReceiptV1::from_bech32m_for(*network, &encoded).expect("from_bech32m_for"),
            receipt
        );

        // All-uppercase BIP-350 string decodes identically
        let upper = encoded.to_ascii_uppercase();
        assert_eq!(
            PaymentReceiptV1::from_bech32m(&upper).expect("uppercase decode"),
            receipt
        );

        // Third-party auditor verification (pins network, txid, vout, commitment, signer pubkey)
        verify_payment_receipt(
            &decoded,
            *network,
            &txid,
            vout,
            &record.note_commitment,
            &expected_pk,
        )
        .expect("third-party auditor verification");
        verify_payment_receipt_for_outpoint(
            &decoded,
            *network,
            &txid,
            vout,
            &record.note_commitment,
            &expected_pk,
        )
        .expect("outpoint verification");

        // Selective disclosure: withhold plaintext memo while keeping memo_hash
        let redacted_memo_receipt = record
            .to_payment_receipt(&mut signer, txid, vout, false)
            .expect("create receipt without disclosed memo");
        assert!(redacted_memo_receipt.disclosed_memo.is_none());
        let encoded_no_memo = redacted_memo_receipt.to_bech32m().expect("encode no-memo");
        let decoded_no_memo =
            PaymentReceiptV1::from_bech32m(&encoded_no_memo).expect("decode no-memo");
        assert!(decoded_no_memo.disclosed_memo.is_none());
        verify_payment_receipt(
            &decoded_no_memo,
            *network,
            &txid,
            vout,
            &record.note_commitment,
            &expected_pk,
        )
        .expect("verify receipt with withheld memo");
    }
}

#[test]
fn receipt_boundary_max_values_round_trip() {
    let mut signer = test_signer(99);
    let signer_pk = signer.public_key_bytes();
    let txid = test_txid(77);
    let max_addr = "a".repeat(MAX_RECEIPT_FIELD_BYTES);
    let max_tag = recipient_tag_from_address(&max_addr);
    let max_memo = "m".repeat(MAX_RECEIPT_FIELD_BYTES);
    let max_inv = "I".repeat(MAX_RECEIPT_FIELD_BYTES);

    let receipt = PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        u32::MAX,
        u32::MAX,
        MAX_RECEIPT_AMOUNT,
        max_addr,
        max_tag,
        test_rseed(88),
        hash_memo(max_memo.as_bytes()),
        Some(max_memo),
        Some(max_inv),
    )
    .expect("max-field receipt");

    let bin = receipt.to_bytes().expect("to_bytes");
    assert!(bin.len() <= MAX_RECEIPT_BINARY_BYTES);
    let bech = receipt.to_bech32m().expect("to_bech32m");
    assert!(bech.len() <= MAX_RECEIPT_BECH32M_LEN);
    let decoded = PaymentReceiptV1::from_bech32m(&bech).expect("decode max receipt");
    assert_eq!(decoded, receipt);
    verify_payment_receipt(
        &decoded,
        UnifiedNetwork::Mainnet,
        &txid,
        u32::MAX,
        &receipt.note_commitment,
        &signer_pk,
    )
    .expect("verify max");
}

/// Negative regression test for Blocker 1:
/// - `PaymentReceiptV1` publishes no MAC key (`receipt_proof_key` / `receipt_mac` removed).
/// - Rewriting `invoice_id` or `recipient_address` cannot be re-authenticated from anything
///   in the receipt, from `note_rseed`, OR from the sender's `OutgoingViewingKey` (`OVK`).
/// - Even if an attacker (holding both the honest receipt AND `OVK`) mints their own signing
///   keypair (e.g. seeded from `OVK` or random bytes), updates `signer_pubkey`, and signs the
///   tampered receipt, `verify_payment_receipt` rejects it against `alice_signer_pk`.
/// - Also verifies `ReceiptSigScheme::BonsaiSha256` explicit fail-closed gating in
///   `DefaultReceiptVerifier` until PR #1059 merges, plus full 40-byte PK + 7,812-byte sig
///   `ReceiptSigner` / `ReceiptVerifier` trait wire round-trip.
#[test]
fn negative_finding1_receipt_unforgeable_from_public_fields_ovk_or_attacker_key() {
    let seed = test_seed();
    let alice_ovk = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 0);
    let mut alice_signer = test_signer(0x11);
    let alice_pk = alice_signer.public_key_bytes();
    let txid = test_txid(0xaa);
    let vout = 0u32;

    let record = sample_record(UnifiedNetwork::Mainnet);
    let honest = record
        .to_payment_receipt(&mut alice_signer, txid, vout, true)
        .expect("honest receipt");

    // 1. Rewriting invoice_id while keeping Alice's signature fails verify, to_bytes, and from_bytes
    let mut rewritten_inv = honest.clone();
    rewritten_inv.invoice_id = Some("INV-ATTACKER".to_string());
    assert!(verify_payment_receipt(
        &rewritten_inv,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &record.note_commitment,
        &alice_pk,
    )
    .is_err());
    assert!(rewritten_inv.to_bytes().is_err());

    // 2. Rewriting recipient_address (both without and with updating recipient_tag) fails closed
    let attacker_addr = "msc1attacker";
    let mut rewritten_addr_stale_tag = honest.clone();
    rewritten_addr_stale_tag.recipient_address = attacker_addr.to_string();
    assert!(rewritten_addr_stale_tag.validate_bounds().is_err());
    assert!(verify_payment_receipt(
        &rewritten_addr_stale_tag,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &record.note_commitment,
        &alice_pk,
    )
    .is_err());

    let mut rewritten_addr_matched_tag = honest.clone();
    rewritten_addr_matched_tag.recipient_address = attacker_addr.to_string();
    rewritten_addr_matched_tag.recipient_tag = recipient_tag_from_address(attacker_addr);
    assert!(verify_payment_receipt(
        &rewritten_addr_matched_tag,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &record.note_commitment,
        &alice_pk,
    )
    .is_err());

    // 3. Viewing-vs-authorizing separation: an attacker holding BOTH the honest receipt
    //    AND Alice's OutgoingViewingKey (OVK) derives a signing key from OVK bytes and
    //    signs a rewritten invoice_id + recipient_address receipt.
    let mut ovk_derived_attacker_signer =
        HashMerkleKeypair::from_seed(*alice_ovk.expose_secret(), 2)
            .expect("attacker derives HashMerkle key from leaked OVK");
    assert_ne!(ovk_derived_attacker_signer.public_key_bytes(), alice_pk);

    let forged_with_ovk = PaymentReceiptV1::create(
        &mut ovk_derived_attacker_signer,
        UnifiedNetwork::Mainnet,
        txid,
        vout,
        honest.property_id,
        honest.amount,
        attacker_addr.to_string(),
        recipient_tag_from_address(attacker_addr),
        honest.note_rseed,
        honest.memo_hash,
        honest.disclosed_memo.clone(),
        Some("INV-ATTACKER".to_string()),
    )
    .expect("attacker self-signs forged receipt under attacker key");

    // Must FAIL verification against Alice's expected authorizing public key!
    assert!(verify_payment_receipt(
        &forged_with_ovk,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &record.note_commitment,
        &alice_pk,
    )
    .is_err());

    // If attacker overwrites `signer_pubkey` back to `alice_pk` while keeping attacker signature,
    // both `from_bytes` and `verify_payment_receipt` reject it fail-closed.
    let mut forged_spoofed_pk = forged_with_ovk.clone();
    forged_spoofed_pk.signer_pubkey = alice_pk.clone();
    assert!(forged_spoofed_pk.to_bytes().is_err());
    assert!(verify_payment_receipt(
        &forged_spoofed_pk,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &record.note_commitment,
        &alice_pk,
    )
    .is_err());

    // 4. Disclosing an honest receipt also reveals nothing capable of decrypting OVK envelopes.
    let mut pubkey_32 = [0u8; 32];
    pubkey_32.copy_from_slice(&honest.signer_pubkey);
    let pk_as_ovk = OutgoingViewingKey::from_bytes(pubkey_32).expect("non-zero pk");
    let env = seal_outgoing_record(&alice_ovk, &txid, vout, &record).expect("seal");
    assert!(open_outgoing_record(&pk_as_ovk, UnifiedNetwork::Mainnet, &txid, vout, &env).is_err());

    // 5. Explicit PR #1059 BonsaiSha256 trait contract & fail-closed default gating check:
    struct MockBonsaiAdapter {
        sk: [u8; 32],
        pk: [u8; RECEIPT_BONSAI_PK_BYTES],
    }
    impl ReceiptSigner for MockBonsaiAdapter {
        fn scheme(&self) -> ReceiptSigScheme {
            ReceiptSigScheme::BonsaiSha256
        }
        fn public_key_bytes(&self) -> Vec<u8> {
            self.pk.to_vec()
        }
        fn sign_receipt_digest(&mut self, signing_digest: &[u8; 32]) -> Result<Vec<u8>, WireError> {
            let mut tag_input = Vec::with_capacity(
                RECEIPT_BONSAI_CTX.len() + self.pk.len() + signing_digest.len(),
            );
            tag_input.extend_from_slice(RECEIPT_BONSAI_CTX);
            tag_input.extend_from_slice(&self.pk);
            tag_input.extend_from_slice(signing_digest);
            let tag = hmac_sha256(&self.sk, &tag_input);
            let mut sig = vec![0x5au8; RECEIPT_BONSAI_SIG_BYTES];
            sig[..32].copy_from_slice(&tag);
            Ok(sig)
        }
    }
    impl ReceiptVerifier for MockBonsaiAdapter {
        fn verify_receipt_digest(
            &self,
            scheme: ReceiptSigScheme,
            signer_pubkey: &[u8],
            signing_digest: &[u8; 32],
            signature: &[u8],
        ) -> Result<(), WireError> {
            if scheme != ReceiptSigScheme::BonsaiSha256
                || signer_pubkey != self.pk
                || signature.len() != RECEIPT_BONSAI_SIG_BYTES
            {
                return Err(WireError::InvalidChecksum);
            }
            let mut tag_input = Vec::with_capacity(
                RECEIPT_BONSAI_CTX.len() + signer_pubkey.len() + signing_digest.len(),
            );
            tag_input.extend_from_slice(RECEIPT_BONSAI_CTX);
            tag_input.extend_from_slice(signer_pubkey);
            tag_input.extend_from_slice(signing_digest);
            let expected = hmac_sha256(&self.sk, &tag_input);
            if signature[..32] != expected {
                return Err(WireError::InvalidChecksum);
            }
            Ok(())
        }
    }

    let mut bonsai_adapter = MockBonsaiAdapter {
        sk: test_signer_seed(0xfe),
        pk: [0x37u8; RECEIPT_BONSAI_PK_BYTES],
    };
    let bonsai_receipt = record
        .to_payment_receipt(&mut bonsai_adapter, txid, vout, true)
        .expect("create BonsaiSha256 receipt via ReceiptSigner trait");
    let bonsai_bin = bonsai_receipt.to_bytes().expect("serialize 7812B sig receipt");
    let bonsai_bech = bonsai_receipt
        .to_bech32m()
        .expect("Bech32m encode 7812B sig receipt");

    // Default verifier MUST gate BonsaiSha256 fail-closed until PR #1059 lands on main
    assert!(PaymentReceiptV1::from_bytes(&bonsai_bin).is_err());
    assert!(PaymentReceiptV1::from_bech32m(&bonsai_bech).is_err());
    assert!(verify_payment_receipt(
        &bonsai_receipt,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &record.note_commitment,
        &bonsai_adapter.pk,
    )
    .is_err());

    // Explicit ReceiptVerifier verifies the exact 40B PK + 7812B sig wire & Bech32m round-trip
    let decoded_bonsai =
        PaymentReceiptV1::from_bech32m_with_verifier(&bonsai_bech, &bonsai_adapter)
            .expect("decode BonsaiSha256 with explicit ReceiptVerifier");
    verify_payment_receipt_with_verifier(
        &decoded_bonsai,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &record.note_commitment,
        &bonsai_adapter.pk,
        &bonsai_adapter,
    )
    .expect("verify BonsaiSha256 receipt via trait");
}

/// Negative regression test for Blocker 2:
/// - `verify_payment_receipt` mandatorily binds `(expected_network, expected_txid, expected_output_index)`.
/// - Moving a valid receipt or valid note opening `(property_id, amount, note_rseed)` to a
///   different `network`, `txid`, or `output_index` (`vout`) fails closed whether the attacker
///   keeps the original receipt, mutates its outpoint/network fields, or mints a new signature
///   under an attacker keypair.
#[test]
fn negative_finding2_receipt_cannot_be_rebound_across_network_txid_or_vout() {
    let mut alice_signer = test_signer(0x22);
    let alice_pk = alice_signer.public_key_bytes();
    let txid_1 = test_txid(0x11);
    let txid_2 = test_txid(0x22);
    let vout_1 = 0u32;
    let vout_2 = 7u32;

    let record = sample_record(UnifiedNetwork::Mainnet);
    let cm = record.note_commitment;
    let receipt = record
        .to_payment_receipt(&mut alice_signer, txid_1, vout_1, true)
        .expect("honest receipt");

    // Baseline succeeds for exact (Mainnet, txid_1, vout_1)
    verify_payment_receipt(
        &receipt,
        UnifiedNetwork::Mainnet,
        &txid_1,
        vout_1,
        &cm,
        &alice_pk,
    )
    .expect("exact outpoint & network must verify");

    // 1. Presenting unmodified receipt against wrong network, wrong txid, or wrong vout fails closed
    for wrong_net in [
        UnifiedNetwork::Testnet,
        UnifiedNetwork::Signet,
        UnifiedNetwork::Regtest,
    ] {
        assert!(
            matches!(
                verify_payment_receipt(&receipt, wrong_net, &txid_1, vout_1, &cm, &alice_pk),
                Err(WireError::UnsupportedNetwork(_))
            ),
            "wrong network {wrong_net} must fail closed"
        );
    }
    assert!(verify_payment_receipt(
        &receipt,
        UnifiedNetwork::Mainnet,
        &txid_2,
        vout_1,
        &cm,
        &alice_pk,
    )
    .is_err());
    assert!(verify_payment_receipt(
        &receipt,
        UnifiedNetwork::Mainnet,
        &txid_1,
        vout_2,
        &cm,
        &alice_pk,
    )
    .is_err());

    // 2. Mutating receipt's network, txid, or output_index invalidates Alice's signature
    let mut moved_txid = receipt.clone();
    moved_txid.txid = txid_2;
    assert!(verify_payment_receipt(
        &moved_txid,
        UnifiedNetwork::Mainnet,
        &txid_2,
        vout_1,
        &cm,
        &alice_pk,
    )
    .is_err());

    let mut moved_vout = receipt.clone();
    moved_vout.output_index = vout_2;
    assert!(verify_payment_receipt(
        &moved_vout,
        UnifiedNetwork::Mainnet,
        &txid_1,
        vout_2,
        &cm,
        &alice_pk,
    )
    .is_err());

    let mut moved_net = receipt.clone();
    moved_net.network = UnifiedNetwork::Testnet;
    assert!(verify_payment_receipt(
        &moved_net,
        UnifiedNetwork::Testnet,
        &txid_1,
        vout_1,
        &cm,
        &alice_pk,
    )
    .is_err());

    // 3. Recipient/observer who learned the note opening `(property_id, amount, note_rseed)`
    //    mints a fresh receipt on `(Testnet, txid_2, vout_2)` signed with their own keypair.
    let mut recipient_signer = test_signer(0x99);
    let rebound_by_recipient = PaymentReceiptV1::create(
        &mut recipient_signer,
        UnifiedNetwork::Testnet,
        txid_2,
        vout_2,
        receipt.property_id,
        receipt.amount,
        "tmsc1recipient".to_string(),
        recipient_tag_from_address("tmsc1recipient"),
        receipt.note_rseed,
        receipt.memo_hash,
        receipt.disclosed_memo.clone(),
        receipt.invoice_id.clone(),
    )
    .expect("recipient signs own claim");
    assert_eq!(rebound_by_recipient.note_commitment, cm);

    // Fails closed when verified against Alice's expected signer public key!
    assert!(verify_payment_receipt(
        &rebound_by_recipient,
        UnifiedNetwork::Testnet,
        &txid_2,
        vout_2,
        &cm,
        &alice_pk,
    )
    .is_err());
}

/// Negative regression test for Blocker 3:
/// - Sealing two distinct `OutgoingPaymentRecord` values (amounts `100` vs `200`, or different
///   `note_rseed`s) under the exact same `(ovk, txid, output_index)` generates fresh 32-byte
///   random nonces and distinct per-record keystreams, defeating two-time-pad XOR recovery.
/// - Injecting an all-zero nonce into an envelope fails closed.
#[test]
fn negative_finding3_resealing_same_outpoint_uses_fresh_nonce_and_prevents_xor_leak() {
    let seed = test_seed();
    let ovk = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 0);
    let txid = test_txid(0x31);
    let vout = 0u32;
    let addr = "msc1qpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9x8gf2tvdw0s3jn54kh";
    let rtag = recipient_tag_from_address(addr);

    let rec_100 = OutgoingPaymentRecord::new(
        UnifiedNetwork::Mainnet,
        31,
        100,
        addr.to_string(),
        rtag,
        test_rseed(0xa1),
        "first draft".to_string(),
        Some("INV-1".to_string()),
    )
    .expect("rec 100");
    let rec_200 = OutgoingPaymentRecord::new(
        UnifiedNetwork::Mainnet,
        31,
        200,
        addr.to_string(),
        rtag,
        test_rseed(0xb2),
        "first draft".to_string(),
        Some("INV-1".to_string()),
    )
    .expect("rec 200");

    let env_100 = seal_outgoing_record(&ovk, &txid, vout, &rec_100).expect("seal 100");
    let env_200 = seal_outgoing_record(&ovk, &txid, vout, &rec_200).expect("seal 200");
    assert_eq!(env_100.len(), env_200.len());

    let nonce_1 = &env_100[1..1 + OUTGOING_NONCE_BYTES];
    let nonce_2 = &env_200[1..1 + OUTGOING_NONCE_BYTES];
    assert_ne!(nonce_1, &[0u8; OUTGOING_NONCE_BYTES]);
    assert_ne!(nonce_2, &[0u8; OUTGOING_NONCE_BYTES]);
    assert_ne!(nonce_1, nonce_2, "reseal must draw a fresh unique nonce");

    // Plaintext layout inside ciphertext (starts at envelope offset 1 + 32 = 33):
    // network(0), property_id(1..5), amount(5..13), recipient_tag(13..45), note_rseed(45..77)
    let ct1 = &env_100[1 + OUTGOING_NONCE_BYTES..env_100.len() - 32];
    let ct2 = &env_200[1 + OUTGOING_NONCE_BYTES..env_200.len() - 32];

    let mut ct_amount_xor = [0u8; 8];
    let mut pt_amount_xor = [0u8; 8];
    let amt1 = 100u64.to_be_bytes();
    let amt2 = 200u64.to_be_bytes();
    for i in 0..8 {
        ct_amount_xor[i] = ct1[5 + i] ^ ct2[5 + i];
        pt_amount_xor[i] = amt1[i] ^ amt2[i];
    }
    assert_ne!(
        ct_amount_xor, pt_amount_xor,
        "ciphertext XOR of amount field must NOT leak plaintext XOR (two-time pad eliminated)"
    );

    // Identical `recipient_tag` field (bytes 13..45) across both records must NOT cancel to zero!
    let mut ct_rtag_xor = [0u8; 32];
    for i in 0..32 {
        ct_rtag_xor[i] = ct1[13 + i] ^ ct2[13 + i];
    }
    assert_ne!(
        ct_rtag_xor, [0u8; 32],
        "identical plaintext fields across reseals must not XOR to zero"
    );

    // Both envelopes decrypt cleanly under OVK
    assert_eq!(
        open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &txid, vout, &env_100).expect("open 1"),
        rec_100
    );
    assert_eq!(
        open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &txid, vout, &env_200).expect("open 2"),
        rec_200
    );

    // Zeroed nonce in envelope fails closed before MAC/decryption
    let mut zero_nonce_env = env_100.clone();
    zero_nonce_env[1..1 + OUTGOING_NONCE_BYTES].fill(0);
    assert!(
        open_outgoing_record(&ovk, UnifiedNetwork::Mainnet, &txid, vout, &zero_nonce_env).is_err()
    );
}

/// Negative regression test for Blocker 4:
/// - Outgoing `Enc` and `Mac` subkeys and the Encrypt-then-MAC tag are domain-separated by `network`.
/// - Sealing a `Testnet` record under a `Mainnet`-derived OVK fails closed immediately.
/// - Even when a raw `OutgoingViewingKey::from_bytes` key is reused across networks, an envelope
///   sealed for network `A` cannot be opened under `expected_network = B` (`A != B`) across all
///   12 ordered network pairs.
#[test]
fn negative_finding4_outgoing_envelope_domain_separated_by_network() {
    let seed = test_seed();
    let txid = test_txid(0x41);
    let vout = 1u32;

    // 1. Grok Build probe 1: Testnet record sealed with a Mainnet-derived OVK MUST fail closed
    let mainnet_ovk = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 0);
    let testnet_record = sample_record(UnifiedNetwork::Testnet);
    assert!(matches!(
        seal_outgoing_record(&mainnet_ovk, &txid, vout, &testnet_record),
        Err(WireError::UnsupportedNetwork(_))
    ));

    // Also pinned `from_bytes_for_network` OVK rejects mismatched network on both seal and open
    let pinned_main =
        OutgoingViewingKey::from_bytes_for_network(UnifiedNetwork::Mainnet, [0x77u8; 32])
            .expect("pinned ovk");
    assert!(matches!(
        seal_outgoing_record(&pinned_main, &txid, vout, &testnet_record),
        Err(WireError::UnsupportedNetwork(_))
    ));

    // 2. Grok Build probe 2: Raw `OutgoingViewingKey::from_bytes` reused across all 4 networks
    let raw_shared_ovk = OutgoingViewingKey::from_bytes([0x77u8; 32]).expect("raw ovk");
    for actual_net in UnifiedNetwork::ALL {
        let rec = sample_record(actual_net);
        let env = seal_outgoing_record(&raw_shared_ovk, &txid, vout, &rec)
            .expect("seal with raw shared OVK");

        // Opening under matching expected_network succeeds
        let opened = open_outgoing_record(&raw_shared_ovk, actual_net, &txid, vout, &env)
            .expect("matching network opens");
        assert_eq!(opened, rec);

        // Opening under every other expected_network MUST fail closed at MAC verification
        for wrong_net in UnifiedNetwork::ALL {
            if wrong_net != actual_net {
                assert!(
                    matches!(
                        open_outgoing_record(&raw_shared_ovk, wrong_net, &txid, vout, &env),
                        Err(WireError::InvalidChecksum)
                    ),
                    "envelope sealed on {actual_net} must fail MAC under {wrong_net} even with identical raw OVK bytes"
                );
            }
        }
    }
}

/// Negative regression test for Blocker 5:
/// - `payment_commitment`, `OutgoingPaymentRecord::note_commitment`, and
///   `PaymentReceiptV1::note_commitment` reuse `pq_hash::hash_commit_256`
///   (`"Mastercoin:NoteCommit:v3"`) verbatim.
/// - The removed bespoke `"Mastercoin:NoteCommit:v1"` 5-field digest differs and is rejected
///   by `OutgoingPaymentRecord::validate`, `seal_outgoing_record`, `PaymentReceiptV1::from_bytes`,
///   and `verify_payment_receipt`.
#[test]
fn negative_finding5_note_commitment_matches_pq_hash_commit_256_and_rejects_legacy_v1() {
    let mut signer = test_signer(0x51);
    let signer_pk = signer.public_key_bytes();
    let txid = test_txid(0x51);
    let vout = 2u32;

    let record = sample_record(UnifiedNetwork::Mainnet);
    let pq_cm = hash_commit_256(record.property_id, record.amount, &record.note_rseed);
    assert!(verify_hash_commit_256(
        &pq_cm,
        record.property_id,
        record.amount,
        &record.note_rseed
    ));
    assert_eq!(
        payment_commitment(record.property_id, record.amount, &record.note_rseed),
        pq_cm
    );
    assert_eq!(record.note_commitment, pq_cm);

    let receipt = record
        .to_payment_receipt(&mut signer, txid, vout, true)
        .expect("create receipt");
    assert_eq!(receipt.note_commitment, pq_cm);

    // Third-party verifier using `pq_hash::hash_commit_256` directly verifies the receipt
    verify_payment_receipt(
        &receipt,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &pq_cm,
        &signer_pk,
    )
    .expect("receipt verifies directly against pq_hash::hash_commit_256");

    // Compute the legacy bespoke `"Mastercoin:NoteCommit:v1"` 5-field hash and confirm rejection
    let memo_hash = hash_memo(record.memo.as_bytes());
    let mut legacy_h = Sha256::new();
    legacy_h.update(b"Mastercoin:NoteCommit:v1");
    legacy_h.update(&record.property_id.to_be_bytes());
    legacy_h.update(&record.amount.to_be_bytes());
    legacy_h.update(&record.recipient_tag);
    legacy_h.update(&record.note_rseed);
    legacy_h.update(&memo_hash);
    let legacy_v1_cm = legacy_h.finalize();
    assert_ne!(legacy_v1_cm, pq_cm);

    assert!(verify_payment_receipt(
        &receipt,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &legacy_v1_cm,
        &signer_pk,
    )
    .is_err());

    let mut legacy_record = record.clone();
    legacy_record.note_commitment = legacy_v1_cm;
    assert!(legacy_record.validate().is_err());

    // Even if a signer manually signs a struct carrying `legacy_v1_cm`, verify & to_bytes reject it
    let mut bad_receipt = receipt.clone();
    bad_receipt.note_commitment = legacy_v1_cm;
    let bad_digest = bad_receipt.signing_digest().expect("digest");
    bad_receipt.signature = signer.sign_receipt_digest(&bad_digest).expect("sign");
    assert!(bad_receipt.to_bytes().is_err());
    assert!(verify_payment_receipt(
        &bad_receipt,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &legacy_v1_cm,
        &signer_pk,
    )
    .is_err());
}

#[test]
fn receipt_field_tampering_fails_closed() {
    let mut signer = test_signer(0x33);
    let signer_pk = signer.public_key_bytes();
    let wrong_signer = test_signer(0x34);
    let wrong_signer_pk = wrong_signer.public_key_bytes();
    let txid = test_txid(0x33);
    let vout = 1u32;
    let record = sample_record(UnifiedNetwork::Mainnet);
    let receipt = record
        .to_payment_receipt(&mut signer, txid, vout, true)
        .expect("create receipt");
    let cm = record.note_commitment;

    // Tamper amount
    let mut r = receipt.clone();
    r.amount += 1;
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );

    // Tamper property_id
    let mut r = receipt.clone();
    r.property_id += 1;
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );

    // Tamper recipient_tag
    let mut r = receipt.clone();
    r.recipient_tag[0] ^= 0x01;
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );

    // Tamper note_rseed
    let mut r = receipt.clone();
    r.note_rseed[0] ^= 0x01;
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );

    // Tamper memo_hash
    let mut r = receipt.clone();
    r.memo_hash[0] ^= 0x01;
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );

    // Tamper note_commitment
    let mut r = receipt.clone();
    r.note_commitment[0] ^= 0x01;
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );
    assert!(verify_payment_receipt(
        &r,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &r.note_commitment,
        &signer_pk,
    )
    .is_err());

    // Tamper disclosed_memo
    let mut r = receipt.clone();
    r.disclosed_memo = Some("Altered memo".to_string());
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );

    // Tamper recipient_address
    let mut r = receipt.clone();
    r.recipient_address.push('x');
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );

    // Tamper invoice_id
    let mut r = receipt.clone();
    r.invoice_id = Some("INV-TAMPERED".to_string());
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );

    // Tamper signature / signer_pubkey
    let mut r = receipt.clone();
    r.signature[50] ^= 0x80;
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );

    let mut r = receipt.clone();
    r.signer_pubkey[0] ^= 0x80;
    assert!(
        verify_payment_receipt(&r, UnifiedNetwork::Mainnet, &txid, vout, &cm, &signer_pk).is_err()
    );

    // Wrong expected_note_commitment or wrong expected_signer_pubkey
    let mut wrong_cm = cm;
    wrong_cm[0] ^= 0x01;
    assert!(verify_payment_receipt(
        &receipt,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &wrong_cm,
        &signer_pk,
    )
    .is_err());
    assert!(verify_payment_receipt(
        &receipt,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &[0u8; 32],
        &signer_pk,
    )
    .is_err());
    assert!(verify_payment_receipt(
        &receipt,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &cm,
        &wrong_signer_pk,
    )
    .is_err());

    // Even if sender signs a completely self-consistent fake receipt with a different amount,
    // verifying against the on-chain expected_note_commitment MUST fail closed!
    let fake_receipt = PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        vout,
        record.property_id,
        record.amount + 100,
        record.recipient_address.clone(),
        record.recipient_tag,
        record.note_rseed,
        hash_memo(record.memo.as_bytes()),
        Some(record.memo.clone()),
        record.invoice_id.clone(),
    )
    .expect("self-consistent fake");
    assert!(verify_payment_receipt(
        &fake_receipt,
        UnifiedNetwork::Mainnet,
        &txid,
        vout,
        &cm,
        &signer_pk,
    )
    .is_err());
}

#[test]
fn malformed_bech32m_and_wire_bounds_fail_closed() {
    let mut signer = test_signer(0x55);
    let txid = test_txid(0x55);
    let record = sample_record(UnifiedNetwork::Mainnet);
    let receipt = record
        .to_payment_receipt(&mut signer, txid, 0, true)
        .expect("create receipt");
    let valid_bin = receipt.to_bytes().expect("valid bin");
    let valid_bech = receipt.to_bech32m().expect("valid bech32m");

    // 1. Empty & whitespace / non-ASCII
    assert!(PaymentReceiptV1::from_bech32m("").is_err());
    assert!(PaymentReceiptV1::from_bech32m(&format!(" {valid_bech}")).is_err());
    assert!(PaymentReceiptV1::from_bech32m(&format!("{valid_bech}\n")).is_err());

    // 2. Mixed case
    let mut mixed = valid_bech.clone();
    mixed.replace_range(0..1, "M");
    assert!(PaymentReceiptV1::from_bech32m(&mixed).is_err());

    // 3. Corrupted checksum (flip last char)
    let mut bad_cksum = valid_bech.clone();
    let last = bad_cksum.pop().expect("non-empty");
    bad_cksum.push(if last == 'q' { 'p' } else { 'q' });
    assert!(matches!(
        PaymentReceiptV1::from_bech32m(&bad_cksum),
        Err(WireError::InvalidChecksum)
    ));

    // 4. Plain BIP-173 Bech32 checksum (const = 1) instead of BIP-350 Bech32m MUST fail closed
    let legacy_bech32 = encode_custom_bech32(receipt_hrp(UnifiedNetwork::Mainnet), &valid_bin, 1);
    assert!(matches!(
        PaymentReceiptV1::from_bech32m(&legacy_bech32),
        Err(WireError::InvalidChecksum)
    ));

    // 5. Cross-network HRP spoofing (Mainnet binary wrapped in tmscreceipt / smscreceipt / rmscreceipt)
    for wrong_net in [
        UnifiedNetwork::Testnet,
        UnifiedNetwork::Signet,
        UnifiedNetwork::Regtest,
    ] {
        let spoofed = encode_custom_bech32(receipt_hrp(wrong_net), &valid_bin, BECH32M_CONST);
        assert!(
            matches!(
                PaymentReceiptV1::from_bech32m(&spoofed),
                Err(WireError::UnsupportedNetwork(_))
            ),
            "cross-network HRP {wrong_net} must fail closed"
        );
    }

    // All 12 ordered cross-network pairs fail closed in from_bech32m_for
    for (idx, actual) in UnifiedNetwork::ALL.into_iter().enumerate() {
        let mut net_signer = test_signer(0x60 + idx as u8);
        let net_rec = sample_record(actual);
        let s = net_rec
            .to_payment_receipt(&mut net_signer, txid, 0, false)
            .expect("create")
            .to_bech32m()
            .expect("encode");
        for expected in UnifiedNetwork::ALL {
            if expected == actual {
                assert!(PaymentReceiptV1::from_bech32m_for(expected, &s).is_ok());
            } else {
                assert!(PaymentReceiptV1::from_bech32m_for(expected, &s).is_err());
            }
        }
    }

    // 6. Unknown HRP
    let unknown_hrp = encode_custom_bech32("msc", &valid_bin, BECH32M_CONST);
    assert!(PaymentReceiptV1::from_bech32m(&unknown_hrp).is_err());

    // 7. Trailing garbage bytes (both raw binary AND valid Bech32m)
    let mut with_trailing = valid_bin.clone();
    with_trailing.push(0xde);
    assert!(PaymentReceiptV1::from_bytes(&with_trailing).is_err());
    let bech_trailing =
        encode_custom_bech32(receipt_hrp(UnifiedNetwork::Mainnet), &with_trailing, BECH32M_CONST);
    assert!(PaymentReceiptV1::from_bech32m(&bech_trailing).is_err());

    // 8. Truncated binary & Bech32m
    assert!(PaymentReceiptV1::from_bytes(&valid_bin[..valid_bin.len() - 1]).is_err());
    assert!(PaymentReceiptV1::from_bech32m(&valid_bech[..valid_bech.len() - 10]).is_err());

    // 9. Oversized Bech32m string & oversized binary
    let huge_bech = format!("mscreceipt1{}", "q".repeat(MAX_RECEIPT_BECH32M_LEN));
    assert!(matches!(
        PaymentReceiptV1::from_bech32m(&huge_bech),
        Err(WireError::PayloadTooLarge { .. })
    ));
    let huge_bin = vec![0x01u8; MAX_RECEIPT_BINARY_BYTES + 1];
    assert!(matches!(
        PaymentReceiptV1::from_bytes(&huge_bin),
        Err(WireError::PayloadTooLarge { .. })
    ));

    // 10. Unknown version = 2 (and version = 0)
    for bad_ver in [0u8, 2u8, 255u8] {
        let mut ver_bin = valid_bin.clone();
        ver_bin[0] = bad_ver;
        assert!(PaymentReceiptV1::from_bytes(&ver_bin).is_err());
        let ver_bech =
            encode_custom_bech32(receipt_hrp(UnifiedNetwork::Mainnet), &ver_bin, BECH32M_CONST);
        assert!(PaymentReceiptV1::from_bech32m(&ver_bech).is_err());
    }

    // 11. Zero amount, amount > i64::MAX, zero property_id, mismatched recipient_address vs recipient_tag
    let rseed = test_rseed(12);
    let rtag = recipient_tag_from_address("msc1bounds");
    let mhash = hash_memo(b"");
    assert!(PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        0,
        31,
        0,
        String::new(),
        rtag,
        rseed,
        mhash,
        None,
        None,
    )
    .is_err());
    assert!(PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        0,
        31,
        MAX_RECEIPT_AMOUNT + 1,
        String::new(),
        rtag,
        rseed,
        mhash,
        None,
        None,
    )
    .is_err());
    assert!(PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        0,
        0,
        100,
        String::new(),
        rtag,
        rseed,
        mhash,
        None,
        None,
    )
    .is_err());
    assert!(PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        0,
        31,
        100,
        "msc1differentaddress".to_string(),
        rtag,
        rseed,
        mhash,
        None,
        None,
    )
    .is_err());

    // Mutate raw binary amount/property_id fields and re-encode Bech32m
    // Offsets: version(0), network(1), txid(2..34), output_index(34..38), property_id(38..42), amount(42..50)
    let mut zero_prop = valid_bin.clone();
    zero_prop[38..42].copy_from_slice(&0u32.to_be_bytes());
    assert!(PaymentReceiptV1::from_bech32m(&encode_custom_bech32(
        receipt_hrp(UnifiedNetwork::Mainnet),
        &zero_prop,
        BECH32M_CONST
    ))
    .is_err());

    let mut zero_amt = valid_bin.clone();
    zero_amt[42..50].copy_from_slice(&0u64.to_be_bytes());
    assert!(PaymentReceiptV1::from_bech32m(&encode_custom_bech32(
        receipt_hrp(UnifiedNetwork::Mainnet),
        &zero_amt,
        BECH32M_CONST
    ))
    .is_err());

    let mut huge_amt = valid_bin.clone();
    huge_amt[42..50].copy_from_slice(&(MAX_RECEIPT_AMOUNT + 1).to_be_bytes());
    assert!(PaymentReceiptV1::from_bech32m(&encode_custom_bech32(
        receipt_hrp(UnifiedNetwork::Mainnet),
        &huge_amt,
        BECH32M_CONST
    ))
    .is_err());

    // 12. Oversized memo / invoice / recipient (> 256 B), control chars, empty Some("") invoice_id
    let over_256 = "x".repeat(MAX_RECEIPT_FIELD_BYTES + 1);
    let over_256_tag = recipient_tag_from_address(&over_256);
    assert!(PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        0,
        31,
        10,
        over_256.clone(),
        over_256_tag,
        rseed,
        mhash,
        None,
        None,
    )
    .is_err());
    assert!(PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        0,
        31,
        10,
        String::new(),
        rtag,
        rseed,
        hash_memo(over_256.as_bytes()),
        Some(over_256.clone()),
        None,
    )
    .is_err());
    assert!(PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        0,
        31,
        10,
        String::new(),
        rtag,
        rseed,
        mhash,
        None,
        Some(over_256),
    )
    .is_err());
    assert!(PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        0,
        31,
        10,
        String::new(),
        rtag,
        rseed,
        mhash,
        None,
        Some(String::new()),
    )
    .is_err());
    let ctrl_memo = "bad\x00memo".to_string();
    assert!(PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        0,
        31,
        10,
        String::new(),
        rtag,
        rseed,
        hash_memo(ctrl_memo.as_bytes()),
        Some(ctrl_memo),
        None,
    )
    .is_err());
}

#[test]
fn debug_output_redacts_ovk_note_rseed_and_signer_seed() {
    let seed = test_seed();
    let ovk = OutgoingViewingKey::derive_from_root(&seed, Network::Mainnet, 0);
    let signer_seed = test_signer_seed(0x99);
    let mut signer = HashMerkleKeypair::from_seed(signer_seed, 2).expect("signer");
    let txid = test_txid(0x99);
    let record = sample_record(UnifiedNetwork::Mainnet);
    let receipt = record
        .to_payment_receipt(&mut signer, txid, 3, true)
        .expect("create receipt");

    let ovk_hex = hex::encode(ovk.expose_secret());
    let rseed_hex = hex::encode(&record.note_rseed);
    let signer_seed_hex = hex::encode(&signer_seed);

    let ovk_dbg = format!("{ovk:?}");
    let rec_dbg = format!("{record:?}");
    let rct_dbg = format!("{receipt:?}");
    let sig_dbg = format!("{signer:?}");

    // Must contain explicit redaction markers
    assert!(ovk_dbg.contains("[redacted]"), "ovk debug: {ovk_dbg}");
    assert!(rec_dbg.contains("[redacted]"), "record debug: {rec_dbg}");
    assert!(rct_dbg.contains("[redacted]"), "receipt debug: {rct_dbg}");
    assert!(sig_dbg.contains("[redacted]"), "signer debug: {sig_dbg}");

    // Must NEVER leak raw secret hex (lower or upper) or decimal byte slice
    let ovk_dec = format!("{:?}", ovk.expose_secret());
    let rseed_dec = format!("{:?}", &record.note_rseed);
    let signer_dec = format!("{:?}", &signer_seed);

    for secret in [
        ovk_hex.as_str(),
        &ovk_hex.to_ascii_uppercase(),
        &ovk_dec,
        rseed_hex.as_str(),
        &rseed_hex.to_ascii_uppercase(),
        &rseed_dec,
        signer_seed_hex.as_str(),
        &signer_seed_hex.to_ascii_uppercase(),
        &signer_dec,
    ] {
        assert!(!ovk_dbg.contains(secret), "ovk debug leaked secret!");
        assert!(!rec_dbg.contains(secret), "record debug leaked secret!");
        assert!(!rct_dbg.contains(secret), "receipt debug leaked secret!");
        assert!(!sig_dbg.contains(secret), "signer debug leaked secret!");
    }
}

#[test]
fn bidi_invalid_utf8_tags_and_bech32m_padding_fail_closed() {
    let mut signer = test_signer(0x71);
    let txid = test_txid(0x71);
    let rseed = test_rseed(0x71);
    let rtag = recipient_tag_from_address("msc1bidi");

    // 1. BiDi override (U+202E RLO) and C1 control (U+0085) rejected in memo
    for bad_memo in ["Pay \u{202E}001 USDT", "Line\u{0085}break", "Zero\u{200F}mark"] {
        assert!(PaymentReceiptV1::create(
            &mut signer,
            UnifiedNetwork::Mainnet,
            txid,
            0,
            31,
            100,
            String::new(),
            rtag,
            rseed,
            hash_memo(bad_memo.as_bytes()),
            Some(bad_memo.to_string()),
            None,
        )
        .is_err());
        assert!(OutgoingPaymentRecord::new(
            UnifiedNetwork::Mainnet,
            31,
            100,
            "msc1bidi".to_string(),
            rtag,
            rseed,
            bad_memo.to_string(),
            None,
        )
        .is_err());
    }

    // 2. Invalid network byte (0x04), invalid disclosed_memo tag (0x02), and invalid UTF-8 bytes
    let receipt = PaymentReceiptV1::create(
        &mut signer,
        UnifiedNetwork::Mainnet,
        txid,
        0,
        31,
        100,
        String::new(),
        rtag,
        rseed,
        hash_memo(b"ok"),
        Some("ok".to_string()),
        None,
    )
    .expect("valid base receipt");
    let valid_bin = receipt.to_bytes().expect("bytes");

    let mut bad_net = valid_bin.clone();
    bad_net[1] = 0x04;
    assert!(matches!(
        PaymentReceiptV1::from_bytes(&bad_net),
        Err(WireError::UnsupportedNetwork(_))
    ));

    // Layout with empty recipient_address:
    // fixed header before variable fields = 1+1+32+4+4+8+32+32+32+32 = 178
    // recipient_address len (2B = 0) at 178..180
    // disclosed_memo tag (1B = 0x01) at 180, len (2B = 2) at 181..183, bytes "ok" at 183..185
    let mut bad_tag = valid_bin.clone();
    bad_tag[180] = 0x02;
    assert!(PaymentReceiptV1::from_bytes(&bad_tag).is_err());

    let mut bad_utf8 = valid_bin.clone();
    bad_utf8[183] = 0xff;
    bad_utf8[184] = 0xfe;
    assert!(PaymentReceiptV1::from_bytes(&bad_utf8).is_err());

    // Unknown signature scheme byte (offset right after invoice_id tag = 185 when invoice_id is None)
    let mut bad_scheme = valid_bin.clone();
    bad_scheme[186] = 0x99;
    assert!(PaymentReceiptV1::from_bytes(&bad_scheme).is_err());

    // 3. Non-canonical non-zero trailing Bech32m padding bits MUST fail closed
    let valid_bech = receipt.to_bech32m().expect("bech32m");
    let sep = valid_bech.rfind('1').expect("sep");
    let hrp = &valid_bech[..sep];
    let data_part = &valid_bech[sep + 1..];
    let mut words: Vec<u8> = data_part[..data_part.len() - 6]
        .bytes()
        .map(|b| BECH32_CHARSET.iter().position(|&c| c == b).expect("b32") as u8)
        .collect();
    // Append an extra zero 5-bit word (causes bits >= 5 excess padding in 5->8 conversion)
    words.push(0);
    // Recompute valid Bech32m checksum over padded words
    let mut values = Vec::with_capacity(hrp.len() * 2 + 1 + words.len() + 6);
    for b in hrp.bytes() {
        values.push(u32::from(b >> 5));
    }
    values.push(0);
    for b in hrp.bytes() {
        values.push(u32::from(b & 31));
    }
    values.extend(words.iter().map(|&w| u32::from(w)));
    values.extend_from_slice(&[0u32; 6]);
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in &values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v;
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    let pm = chk ^ BECH32M_CONST;
    let mut bad_pad = String::from(hrp);
    bad_pad.push('1');
    for &w in &words {
        bad_pad.push(BECH32_CHARSET[usize::from(w)] as char);
    }
    for i in 0..6 {
        let idx = ((pm >> (5 * (5 - i))) & 31) as usize;
        bad_pad.push(BECH32_CHARSET[idx] as char);
    }
    assert!(PaymentReceiptV1::from_bech32m(&bad_pad).is_err());
}
