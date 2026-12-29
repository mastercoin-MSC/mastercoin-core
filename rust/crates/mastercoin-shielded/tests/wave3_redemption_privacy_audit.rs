//! Wave 3 Adversarial Regression Suite — Redemption, Exit Safety & Privacy Hardening
//!
//! Verifies concrete exploit regressions identified in the Pass 1 hostile audit:
//! - **EXIT-C2**: HTTP `/v2/transfer`, `/v2/epoch/submit`, and `/v2/swap/lock` MUST reject
//!   transactions whose decoy ring references any L1-exited vault note (closing the off-lock
//!   bypass where Wave 2B skipped `ensure_ring_not_exited`).
//! - **EXIT-H3**: Evicting an unsettled `Locked` adaptor swap because an unrelated decoy owner
//!   force-exited on L1 MUST release the innocent Maker's reserved nullifier so the Maker can
//!   re-spend with a fresh ring (while the exited note itself remains permanently blocked).
//! - **PRIV-C1**: `verify_shielded_adaptor_lock` MUST reject mismatched `claim_tx` vs `refund_tx`
//!   decoy rings (`claim_ring ∩ refund_ring` deanonymization), while accepting identical rings.
//! - **PRIV-C2**: Envelope v3 `SubaddressWallet::try_decrypt_note` MUST reject an active Janus
//!   cross-subaddress linking envelope (`R = r * D_1`, `S = r * C_1` encrypted to `A_2`).
//! - **EXIT-H4**: `L1BridgeWatcher` rejects zero/sub-dust BTC peg-outs at queue time and preserves
//!   both unsent and frozen (`blocked`) peg-outs on mid-flush failure.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use mastercoin_shielded::force_exit::{
    derive_nullifier, ConfirmedExitEvidence, Outpoint, VaultDescriptor, VaultOuterForm,
    EXIT_MARKER,
};
use mastercoin_shielded::l1_bridge::{L1BridgeWatcher, OmniRpcClient, PendingPegout};
use mastercoin_shielded::pool_server::{EpochFlushPolicy, ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::pq_kem::mlkem768_encaps;
use mastercoin_shielded::secp256k1::{
    asset_generator, mul_g_ct, point_add, scalar_mul_ct, AffinePoint, Scalar,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::subaddress::{
    encrypt_subaddress_note_envelope, SubaddressIndex, SubaddressWallet, ENV_VERSION_SUBADDR_V3,
    ENVELOPE_BLOCK_SIZE, SUBADDR_KEY_ID_BYTES,
};
use mastercoin_shielded::swap_lock::{
    prove_transfer_m2_adaptor, verify_shielded_adaptor_lock, ShieldedAdaptorLockM2,
};
use mastercoin_wire::hex;

fn pedersen_commit_asset(amount: u64, blinding: Scalar, asset_id: u32) -> AffinePoint {
    let h_a = asset_generator(asset_id);
    point_add(scalar_mul_ct(Scalar::from_u64(amount), h_a), mul_g_ct(blinding))
}

fn pubkey_for(seed: u8) -> [u8; 33] {
    let mut bytes = [0u8; 32];
    bytes[31] = seed.max(1);
    let sk = Scalar::from_be_bytes_mod_n(&bytes);
    mul_g_ct(sk).to_bytes()
}

fn secret_bytes(seed: u8) -> [u8; 32] {
    let mut buf = b"wave3-audit-seed:".to_vec();
    buf.push(seed);
    sha256(&buf)
}

fn tagged_hash_byte(prefix: &[u8], tag: u8) -> [u8; 32] {
    let mut buf = prefix.to_vec();
    buf.push(tag);
    sha256(&buf)
}

struct TestNote {
    amount: u64,
    asset_id: u32,
    blinding: Scalar,
    note_sk: Scalar,
    commitment: [u8; 33],
    note_pk: [u8; 33],
}

fn make_note(amount: u64, asset_id: u32, seed: u8) -> TestNote {
    let blinding = Scalar::from_be_bytes_mod_n(&secret_bytes(seed));
    let note_sk = Scalar::from_be_bytes_mod_n(&secret_bytes(seed.wrapping_add(77)));
    let commitment = pedersen_commit_asset(amount, blinding, asset_id).to_bytes();
    let note_pk = mul_g_ct(note_sk).to_bytes();
    TestNote {
        amount,
        asset_id,
        blinding,
        note_sk,
        commitment,
        note_pk,
    }
}

fn http_post_json(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect pool server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write request");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read response");
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp)
}

#[test]
fn exit_c2_http_transfer_and_epoch_submit_reject_l1_exited_ring() {
    let pool_id = sha256(b"wave3-exit-c2-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();

    let operators = [pubkey_for(11), pubkey_for(12), pubkey_for(13)];
    let mut notes = Vec::new();
    let mut outpoints = Vec::new();
    for i in 0..4u8 {
        let note = make_note(10_000, 0, 10 + i);
        let op = Outpoint {
            tx_hash: tagged_hash_byte(b"c2-vault:", i),
            vout: 0,
        };
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            pubkey_for(20 + i),
            operators,
            200_000,
            tagged_hash_byte(b"c2-pre:", i),
        )
        .unwrap();
        pool.peg_in_vault_backed(note.commitment, note.note_pk, vec![0xAA; 16], op, vault, 2)
            .unwrap();
        notes.push(note);
        outpoints.push(op);
    }

    // Build a valid M2 transfer spending note 0 with ring [0, 1, 2, 3].
    let ring_pts = pool.ring_points().unwrap();
    let witness = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: 10_000,
        asset_id: 0,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(99),
            envelope_bytes: vec![0xBB; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("prove valid transfer");
    let tx_hex = hex::encode(&tx.serialize());

    // Mark vault 0 as force-exited on L1!
    let nf0 = derive_nullifier(&notes[0].commitment, &outpoints[0]);
    let mut opret0 = Vec::from(EXIT_MARKER.as_slice());
    opret0.extend_from_slice(&nf0);
    let ev0 = ConfirmedExitEvidence {
        vault_outpoint: outpoints[0],
        nullifier: nf0,
        nullifier_opreturn: opret0,
    };
    assert!(pool.import_confirmed_l1_exit(&ev0).unwrap());

    // Serve over real HTTP and verify BOTH /v2/transfer and /v2/epoch/submit fail closed!
    let mut server = ShieldedPoolServer::start_with_policy(
        "127.0.0.1:0",
        pool,
        [0x55u8; 32],
        None,
        EpochFlushPolicy::default(),
    )
    .expect("start pool server");
    let addr = server.bind_addr.clone();

    let payload = format!(r#"{{"tx_hex":"{tx_hex}"}}"#);
    let (st_tx, body_tx) = http_post_json(&addr, "/v2/transfer", &payload);
    assert_eq!(
        st_tx, 400,
        "POST /v2/transfer must reject L1-exited ring, got {st_tx}: {body_tx}"
    );
    assert!(
        body_tx.contains("force-exited on L1"),
        "expected force-exited error, got: {body_tx}"
    );

    let (st_ep, body_ep) = http_post_json(&addr, "/v2/epoch/submit", &payload);
    assert_eq!(
        st_ep, 400,
        "POST /v2/epoch/submit must reject L1-exited ring, got {st_ep}: {body_ep}"
    );
    assert!(
        body_ep.contains("force-exited on L1"),
        "expected force-exited error, got: {body_ep}"
    );

    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.notes.len(), 4, "no unbacked notes may be minted");
        assert!(
            st.pending_epoch_txs.is_empty(),
            "poisoned tx must not enter pending_epoch_txs"
        );
    }
    server.stop();
}

#[test]
fn exit_h3_evicting_locked_swap_on_decoy_l1_exit_releases_innocent_maker_nullifier() {
    let pool_id = sha256(b"wave3-exit-h3-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();

    let operators = [pubkey_for(31), pubkey_for(32), pubkey_for(33)];
    let mut notes = Vec::new();
    let mut outpoints = Vec::new();
    // Peg in 5 notes so Maker (note 0) has an alternative clean ring [0, 2, 3, 4] after decoy 1 exits.
    for i in 0..5u8 {
        let note = make_note(10_000, 0, 40 + i);
        let op = Outpoint {
            tx_hash: tagged_hash_byte(b"h3-vault:", i),
            vout: 0,
        };
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            pubkey_for(50 + i),
            operators,
            200_000,
            tagged_hash_byte(b"h3-pre:", i),
        )
        .unwrap();
        pool.peg_in_vault_backed(note.commitment, note.note_pk, vec![0xCC; 16], op, vault, 2)
            .unwrap();
        notes.push(note);
        outpoints.push(op);
    }

    // Innocent Maker owns note 0 and locks a swap using ring [0, 1, 2, 3] (note 1 is just a DECOY!).
    let ring_pts = pool.ring_points().unwrap();
    let t_pt = mul_g_ct(Scalar::from_u64(999));
    let witness_0123 = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: 10_000,
        asset_id: 0,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };
    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness_0123.clone()],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(88),
            envelope_bytes: vec![0x11; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
        t_pt,
    )
    .unwrap();
    let (refund_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness_0123],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(89),
            envelope_bytes: vec![0x22; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    let lock = ShieldedAdaptorLockM2::new(&ring_pts, t_pt.to_bytes(), 5, presig, claim_tx, refund_tx)
        .unwrap();
    let swap_id = pool.lock_adaptor_swap(&lock.serialize()).unwrap();
    assert!(pool.swaps.contains_key(&swap_id));

    // Unrelated owner of DECOY note 1 force-exits on L1!
    let nf1 = derive_nullifier(&notes[1].commitment, &outpoints[1]);
    let mut opret1 = Vec::from(EXIT_MARKER.as_slice());
    opret1.extend_from_slice(&nf1);
    let ev1 = ConfirmedExitEvidence {
        vault_outpoint: outpoints[1],
        nullifier: nf1,
        nullifier_opreturn: opret1,
    };
    assert!(pool.import_confirmed_l1_exit(&ev1).unwrap());
    assert!(
        !pool.swaps.contains_key(&swap_id),
        "swap referencing decoy 1 must be purged"
    );

    // Innocent Maker (note 0) MUST be able to spend note 0 cleanly using fresh ring [0, 2, 3, 4]!
    let witness_0234 = DecoyInputWitnessM2 {
        ring_indices: vec![0, 2, 3, 4],
        secret_pos_in_ring: 0,
        amount: 10_000,
        asset_id: 0,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };
    let (recovery_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness_0234],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(90),
            envelope_bytes: vec![0x33; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    pool.queue_transfer_m2(&recovery_tx.serialize())
        .expect("innocent Maker's nullifier must be released after decoy L1 exit eviction");
    let _ = pool.flush_epoch(None).expect("flush recovery transfer");
    assert_eq!(pool.notes.len(), 6);

    // Meanwhile, the actually L1-exited note 1 MUST STILL be permanently blocked!
    let witness_exited = DecoyInputWitnessM2 {
        ring_indices: vec![1, 2, 3, 4],
        secret_pos_in_ring: 0,
        amount: 10_000,
        asset_id: 0,
        blinding: notes[1].blinding,
        note_sk: notes[1].note_sk,
    };
    let (bad_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness_exited],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(91),
            envelope_bytes: vec![0x44; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    assert!(
        pool.queue_transfer_m2(&bad_tx.serialize()).is_err(),
        "L1-exited note 1 must stay permanently blocked"
    );
}

#[test]
fn priv_c1_verify_shielded_adaptor_lock_rejects_mismatched_claim_and_refund_decoy_rings() {
    let pool_id = sha256(b"wave3-priv-c1-pool");
    let allowed = vec![1u32];
    let mut ring_pts = Vec::new();
    let mut notes = Vec::new();
    for i in 0..8u8 {
        let n = make_note(5_000, 1, 70 + i);
        ring_pts.push((
            AffinePoint::from_bytes(&n.commitment).unwrap(),
            AffinePoint::from_bytes(&n.note_pk).unwrap(),
        ));
        notes.push(n);
    }

    let t_pt = mul_g_ct(Scalar::from_u64(4242));
    // Claim uses ring [0, 1, 2, 3], refund uses ring [0, 4, 5, 6] -> intersection = {0}!
    let claim_w = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: 5_000,
        asset_id: 1,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };
    let refund_w_mismatched = DecoyInputWitnessM2 {
        ring_indices: vec![0, 4, 5, 6],
        secret_pos_in_ring: 0,
        amount: 5_000,
        asset_id: 1,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };

    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        pool_id,
        &allowed,
        &[claim_w.clone()],
        &[BlindedOutputSpecM2 {
            amount: 5_000,
            asset_id: 1,
            note_pk: pubkey_for(101),
            envelope_bytes: vec![1u8; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
        t_pt,
    )
    .unwrap();
    let (refund_tx_bad, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[refund_w_mismatched],
        &[BlindedOutputSpecM2 {
            amount: 5_000,
            asset_id: 1,
            note_pk: pubkey_for(102),
            envelope_bytes: vec![2u8; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    let bad_lock = ShieldedAdaptorLockM2::new(
        &ring_pts,
        t_pt.to_bytes(),
        10,
        presig.clone(),
        claim_tx.clone(),
        refund_tx_bad,
    )
    .unwrap();
    let err = verify_shielded_adaptor_lock(&ring_pts, &pool_id, &allowed, 4, &bad_lock)
        .expect_err("mismatched claim/refund decoy rings must be rejected");
    assert!(
        err.contains("identical decoy ring_indices"),
        "expected ring parity error, got: {err}"
    );

    // Matching rings MUST succeed.
    let (refund_tx_good, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[claim_w],
        &[BlindedOutputSpecM2 {
            amount: 5_000,
            asset_id: 1,
            note_pk: pubkey_for(102),
            envelope_bytes: vec![2u8; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    let good_lock =
        ShieldedAdaptorLockM2::new(&ring_pts, t_pt.to_bytes(), 10, presig, claim_tx, refund_tx_good)
            .unwrap();
    verify_shielded_adaptor_lock(&ring_pts, &pool_id, &allowed, 4, &good_lock)
        .expect("identical claim/refund decoy rings must verify");
}

#[test]
fn priv_c2_subaddress_envelope_v3_rejects_active_janus_linking_attack() {
    let mut wallet = SubaddressWallet::from_seed(&[0x7Au8; 32]).unwrap();
    let a1 = wallet.subaddress(SubaddressIndex::new(0, 1)).unwrap();
    let a2 = wallet.subaddress(SubaddressIndex::new(0, 2)).unwrap();

    // Sanity check: honest envelope to A_2 decrypts cleanly.
    let bl = Scalar::from_u64(0x123456);
    let (honest_pk, honest_env) =
        encrypt_subaddress_note_envelope(&a2, 1, 50_000, bl, b"honest").unwrap();
    let honest_comm = pedersen_commit_asset(50_000, bl, 1).to_bytes();
    let dec = wallet
        .scan_pool_note(0, &honest_comm, &honest_pk, &honest_env, &BTreeSet::new())
        .expect("honest envelope v3 must decrypt");
    assert_eq!(dec.subaddress, SubaddressIndex::new(0, 2));
    assert_eq!(dec.amount, 50_000);
    let mut vk = wallet.export_view_key().unwrap();
    assert!(
        vk.try_decrypt_note(&honest_pk, &honest_env).is_some(),
        "view key must decrypt honest envelope v3"
    );

    // Active Janus attack: attacker suspects A_1 and A_2 share `view_sk`, so they craft
    // an envelope addressed to A_2 (using A_2's spend_pk/view_pk/mlkem768_ek and key_id),
    // BUT compute `R = r * D_1` and `s_classical = r * C_1` using A_1's keys!
    let r = Scalar::from_u64(0xBEEF_CAFE);
    let d1 = AffinePoint::from_bytes(&a1.spend_pk).unwrap();
    let c1 = AffinePoint::from_bytes(&a1.view_pk).unwrap();
    let d2 = AffinePoint::from_bytes(&a2.spend_pk).unwrap();

    let r_pub = scalar_mul_ct(r, d1).to_bytes(); // R = r * D_1 (WRONG subaddress!)
    let s_classical = scalar_mul_ct(r, c1).to_bytes(); // S = r * C_1 = view_sk * R

    let mlkem_msg = [0x33u8; 32];
    let (ss_pq, mlkem_ct) = mlkem768_encaps(&a2.mlkem768_ek, &mlkem_msg).unwrap();

    let key_id_full = mastercoin_shielded::keccak::sha3_256(
        &[b"Mastercoin:SubaddrKeyId:v3".as_slice(), &a2.spend_pk].concat(),
    );
    let pad_full = mastercoin_shielded::keccak::sha3_256(
        &[
            b"Mastercoin:SubaddrKeyIdPad:v3".as_slice(),
            &s_classical,
            &r_pub,
        ]
        .concat(),
    );
    let mut masked_key_id = [0u8; SUBADDR_KEY_ID_BYTES];
    for i in 0..SUBADDR_KEY_ID_BYTES {
        masked_key_id[i] = key_id_full[i] ^ pad_full[i];
    }

    let mut hybrid_in = Vec::new();
    hybrid_in.extend_from_slice(b"Mastercoin:SubaddrHybridSS:v3");
    hybrid_in.extend_from_slice(&s_classical);
    hybrid_in.extend_from_slice(&ss_pq);
    hybrid_in.extend_from_slice(&r_pub);
    hybrid_in.extend_from_slice(&mlkem_ct);
    hybrid_in.extend_from_slice(&a2.spend_pk);
    hybrid_in.extend_from_slice(&a2.view_pk);
    let ss_hybrid = mastercoin_shielded::keccak::sha3_256(&hybrid_in);

    let tweak_h = mastercoin_shielded::keccak::sha3_256(
        &[b"Mastercoin:StealthTweak:v3".as_slice(), &ss_hybrid].concat(),
    );
    let tweak = Scalar::from_be_bytes_mod_n(&tweak_h);
    let janus_note_pk = point_add(d2, mul_g_ct(tweak)).to_bytes();

    // Even embedding `r` inside plaintext cannot satisfy `r * D_2 == r * D_1`!
    let mut pt = vec![0u8; ENVELOPE_BLOCK_SIZE];
    pt[0..4].copy_from_slice(&1u32.to_be_bytes());
    pt[4..12].copy_from_slice(&50_000u64.to_be_bytes());
    pt[12..44].copy_from_slice(&bl.to_be_bytes());
    pt[44..76].copy_from_slice(&r.to_be_bytes());
    pt[76..78].copy_from_slice(&0u16.to_be_bytes());

    let keystream = mastercoin_shielded::keccak::shake256(
        &[b"Mastercoin:SubaddrEnvEnc:v3".as_slice(), &ss_hybrid].concat(),
        pt.len(),
    );
    let ct: Vec<u8> = pt.iter().zip(keystream.iter()).map(|(a, b)| a ^ b).collect();

    let mac_key = mastercoin_shielded::keccak::sha3_256(
        &[b"Mastercoin:SubaddrEnvMacKey:v3".as_slice(), &ss_hybrid].concat(),
    );
    let mut mac_in = Vec::new();
    mac_in.extend_from_slice(b"Mastercoin:SubaddrEnvMac:v3");
    mac_in.extend_from_slice(&mac_key);
    mac_in.extend_from_slice(&r_pub);
    mac_in.extend_from_slice(&masked_key_id);
    mac_in.extend_from_slice(&mlkem_ct);
    mac_in.extend_from_slice(&ct);
    let mac = mastercoin_shielded::keccak::sha3_256(&mac_in);

    let mut janus_env = Vec::new();
    janus_env.push(ENV_VERSION_SUBADDR_V3);
    janus_env.extend_from_slice(&r_pub);
    janus_env.extend_from_slice(&masked_key_id);
    janus_env.extend_from_slice(&mlkem_ct);
    janus_env.extend_from_slice(&mac);
    janus_env.extend_from_slice(&ct);

    let before_count = wallet.registered_subaddress_count();
    assert!(
        vk.try_decrypt_note(&janus_note_pk, &janus_env).is_none(),
        "active Janus envelope (R = r * D_1 addressed to A_2) MUST be rejected"
    );
    let comm = pedersen_commit_asset(50_000, bl, 1).to_bytes();
    assert!(
        wallet
            .scan_pool_note(0, &comm, &janus_note_pk, &janus_env, &BTreeSet::new())
            .is_none(),
        "scan_pool_note must also reject active Janus envelope"
    );
    assert_eq!(
        wallet.registered_subaddress_count(),
        before_count,
        "rejected Janus probe must not mutate subaddress lookahead state"
    );
}

#[test]
fn exit_h4_l1_bridge_rejects_dust_btc_pegout_and_preserves_blocked_exits_on_flush_error() {
    let rpc = OmniRpcClient::new("127.0.0.1:1");
    let mut w = L1BridgeWatcher::new(
        rpc,
        "127.0.0.1:1",
        "00",
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        &[0, 1],
        1,
    );
    w.require_threshold_for_btc_pegouts = false;

    // Zero amount and sub-dust (< 546 sats) BTC peg-outs MUST fail closed at queue time.
    assert!(w
        .queue_pegout(PendingPegout {
            asset_id: 1,
            amount_atomic: 0,
            exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            release_after_epoch: 0,
        })
        .is_err());
    assert!(w
        .queue_pegout(PendingPegout {
            asset_id: 0,
            amount_atomic: 545,
            exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            release_after_epoch: 0,
        })
        .is_err());

    // Queue 1 frozen (blocked) exit + 1 normal exit, then fail broadcast: BOTH must survive!
    let frozen_addr = "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr";
    w.frozen_exit_addresses.insert(frozen_addr.to_string());
    w.queue_pegout(PendingPegout {
        asset_id: 0,
        amount_atomic: 2_000,
        exit_address: frozen_addr.to_string(),
        release_after_epoch: 0,
    })
    .unwrap();
    w.queue_pegout(PendingPegout {
        asset_id: 0,
        amount_atomic: 3_000,
        exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
        release_after_epoch: 0,
    })
    .unwrap();

    assert!(w.flush_pegouts_for_epoch(0).is_err());
    assert_eq!(
        w.pending_pegouts.len(),
        2,
        "both the failed normal exit and the frozen (blocked) exit must remain queued after RPC error"
    );
}
