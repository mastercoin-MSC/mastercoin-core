//! End-to-end live TCP + crash-safe WAL + adversarial security test suite for
//! `mastercoin-badge`'s blind E2EE MSC-badge-gated L2 forum relay server.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_badge::{
    decode_forum_l1_anchor_payload, encode_zk_ring_bytes, open_and_verify_forum_post,
    prove_l1_msc_badge, prove_zk_msc_badge, seal_forum_post, seal_forum_post_for_member,
    verify_forum_inclusion_proof, EncryptedForumEnvelope, ForumInclusionProof, ForumRelayConfig,
    ForumRelayServer, ForumRelayStore, ForumRoomKey, ForumRoomLog, L1BadgeClaim, L1BadgeProof,
    MscTier, ShieldedMscNotePublic, ShieldedMscNoteSecret, ZkBadgeScope, ZkMscBadgeProof,
    DEFAULT_MAX_ROOMS, FORUM_L1_ANCHOR_LEN, MAX_HTTP_BODY_BYTES, WILLETS_PER_MSC,
};
use mastercoin_shielded::secp256k1::random_scalar_from_urandom;
use mastercoin_tx::SecretKey;
use mastercoin_wire::{hex, Network};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("msc-badge-relay-{tag}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn send_raw_http(addr: SocketAddr, raw: &[u8]) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).expect("connect loopback relay");
    s.write_all(raw).expect("write raw http");
    s.flush().unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).expect("read http response");
    let text = String::from_utf8(buf).expect("valid utf8 response");
    let (head, body) = text.split_once("\r\n\r\n").expect("http head/body split");
    let status_line = head.lines().next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, head.to_string(), body.to_string())
}

fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    admin_token: Option<&str>,
    body: Option<&str>,
) -> (u16, String, String) {
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if let Some(tok) = admin_token {
        req.push_str(&format!("X-Forum-Admin: {tok}\r\n"));
    }
    req.push_str("\r\n");
    let mut raw = req.into_bytes();
    raw.extend_from_slice(body_bytes);
    send_raw_http(addr, &raw)
}

fn extract_json_str(body: &str, key: &str) -> String {
    let pat = format!(r#""{key}":""#);
    let start = body.find(&pat).unwrap_or_else(|| panic!("missing {key} in {body}")) + pat.len();
    let rest = &body[start..];
    let end = rest.find('"').expect("closing quote");
    rest[..end].to_string()
}

fn make_ring(holder_idx: usize, ring_size: usize, holder_willets: u64) -> (Vec<ShieldedMscNotePublic>, ShieldedMscNoteSecret) {
    let mut ring = Vec::with_capacity(ring_size);
    let mut holder_sec = None;
    for i in 0..ring_size {
        let sec = ShieldedMscNoteSecret {
            note_sk: random_scalar_from_urandom(),
            value_willets: if i == holder_idx {
                holder_willets
            } else {
                ((i as u64) + 1) * WILLETS_PER_MSC
            },
            blinding: random_scalar_from_urandom(),
        };
        ring.push(sec.to_public().unwrap());
        if i == holder_idx {
            holder_sec = Some(sec);
        }
    }
    (ring, holder_sec.unwrap())
}

#[test]
fn live_tcp_blind_e2ee_hybrid_zk_and_l1_forum_with_wal_restart_and_rfc9162_proofs() {
    let dir = temp_dir("e2e");
    let admin = "relay-admin-secret-0123456789";
    let cfg = ForumRelayConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        allow_non_loopback: false,
        data_dir: Some(dir.clone()),
        admin_token: Some(admin.to_string()),
        max_rooms: DEFAULT_MAX_ROOMS,
        min_l1_age_blocks: 144,
    };

    // Debug must NEVER leak admin_token
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("[REDACTED]"), "dbg={dbg}");
    assert!(!dbg.contains(admin), "admin token leaked in Debug: {dbg}");

    let server = ForumRelayServer::spawn(cfg.clone()).expect("spawn relay");
    let addr = server.addr();

    // 1. Health check includes security headers
    let (st, head, body) = http_json(addr, "GET", "/health", None, None);
    assert_eq!(st, 200);
    assert!(head.contains("Cache-Control: no-store"));
    assert!(head.contains("X-Content-Type-Options: nosniff"));
    assert!(body.contains(r#""blind_e2ee":true"#));

    // 2. Create [1+ MSC] room with committed ZK ring
    let (ring, alice_sec) = make_ring(3, 8, 5 * WILLETS_PER_MSC); // Alice secretly holds 5 MSC
    let ring_hex = hex::encode(&encode_zk_ring_bytes(&ring).unwrap());
    let forum_id = "forum:mastercoin-builders";
    let create_body = format!(
        r#"{{"forum_id":"{forum_id}","network":"mainnet","epoch":7,"min_tier_willets":{},"ring_hex":"{ring_hex}"}}"#,
        MscTier::Holder.min_willets()
    );
    let (st, _, body) = http_json(addr, "POST", "/v1/rooms", Some(admin), Some(&create_body));
    assert_eq!(st, 201, "create room failed: {body}");

    // 3. Admit Alice via Mode B ZK proof ([1+ MSC] badge, 5 MSC exact balance undisclosed)
    let alice_post_sk = SecretKey::from_bytes([0x11; 32], Network::Mainnet).unwrap();
    let alice_badge = prove_zk_msc_badge(
        &ring,
        3,
        &alice_sec,
        ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: forum_id.to_string(),
            epoch: 7,
            tier: MscTier::Holder,
            handle: "alice_zk".to_string(),
            posting_pubkey_xonly: alice_post_sk.xonly_pubkey(),
        },
    )
    .unwrap();
    let alice_badge_hex = hex::encode(&alice_badge.to_bytes().unwrap());
    // Roundtrip wire check
    assert_eq!(
        ZkMscBadgeProof::from_bytes(&alice_badge.to_bytes().unwrap())
            .unwrap()
            .scoped_nullifier,
        alice_badge.scoped_nullifier
    );
    let (st, _, body) = http_json(
        addr,
        "POST",
        "/v1/rooms/forum:mastercoin-builders/admit-zk",
        None,
        Some(&format!(r#"{{"badge_hex":"{alice_badge_hex}"}}"#)),
    );
    assert_eq!(st, 200, "admit-zk failed: {body}");
    assert!(body.contains(r#""balance_disclosed":false"#));
    assert!(body.contains(r#""tier":"[1+ MSC]""#));

    // Sybil re-admission with same note must return 409 Conflict
    let (st_dup, _, _) = http_json(
        addr,
        "POST",
        "/v1/rooms/forum:mastercoin-builders/admit-zk",
        None,
        Some(&format!(r#"{{"badge_hex":"{alice_badge_hex}"}}"#)),
    );
    assert_eq!(st_dup, 409);

    // 4. Admit Bob via Mode A L1 BIP-340 badge ([100+ MSC] patron)
    let bob_holder_sk = SecretKey::from_bytes([0x22; 32], Network::Mainnet).unwrap();
    let bob_post_sk = SecretKey::from_bytes([0x23; 32], Network::Mainnet).unwrap();
    let bob_badge = prove_l1_msc_badge(
        L1BadgeClaim {
            network: Network::Mainnet,
            scope_id: forum_id.to_string(),
            epoch: 7,
            block_height: 900_123,
            min_age_blocks: 1_008,
            tier: MscTier::Patron,
            handle: "bob_l1".to_string(),
            holder_pubkey_xonly: bob_holder_sk.xonly_pubkey(),
            posting_pubkey_xonly: bob_post_sk.xonly_pubkey(),
        },
        &bob_holder_sk,
    )
    .unwrap();
    let bob_badge_hex = hex::encode(&bob_badge.to_bytes().unwrap());
    assert_eq!(
        L1BadgeProof::from_bytes(&bob_badge.to_bytes().unwrap()).unwrap(),
        bob_badge
    );
    let (st, _, body) = http_json(
        addr,
        "POST",
        "/v1/rooms/forum:mastercoin-builders/admit-l1",
        Some(admin),
        Some(&format!(
            r#"{{"badge_hex":"{bob_badge_hex}","block_height":900123,"msc_balance_willets":{},"held_age_blocks":2000}}"#,
            150 * WILLETS_PER_MSC
        )),
    );
    assert_eq!(st, 200, "admit-l1 failed: {body}");
    assert!(body.contains(r#""tier":"[100+ MSC]""#));
    let bob_nf_hex = extract_json_str(&body, "scoped_nullifier_hex");
    let mut bob_nf = [0u8; 33];
    bob_nf.copy_from_slice(&hex::decode(&bob_nf_hex).unwrap());

    // 5. Alice & Bob post E2EE messages under shared out-of-band ForumRoomKey (server NEVER sees key!)
    let room_key = ForumRoomKey::generate();
    let secret_msg_1 = "SUPER_SECRET_ALICE_PLAINTEXT_9911";
    let secret_msg_2 = "SUPER_SECRET_BOB_PLAINTEXT_7744";

    let env1 = seal_forum_post(&room_key, &alice_badge, &alice_post_sk, 1, secret_msg_1).unwrap();
    let env1_hex = hex::encode(&env1.to_bytes().unwrap());
    let (st, _, post1_body) = http_json(
        addr,
        "POST",
        "/v1/rooms/forum:mastercoin-builders/posts",
        None,
        Some(&format!(r#"{{"envelope_hex":"{env1_hex}"}}"#)),
    );
    assert_eq!(st, 201, "post 1 failed: {post1_body}");

    let bob_member = mastercoin_badge::AdmittedMember {
        scoped_nullifier: bob_nf,
        tier: MscTier::Patron,
        handle: "bob_l1".to_string(),
        posting_pubkey_xonly: bob_post_sk.xonly_pubkey(),
    };
    let env2 = seal_forum_post_for_member(
        &room_key,
        forum_id,
        7,
        &bob_member,
        &bob_post_sk,
        2,
        secret_msg_2,
    )
    .unwrap();
    let env2_hex = hex::encode(&env2.to_bytes().unwrap());
    let (st, _, post2_body) = http_json(
        addr,
        "POST",
        "/v1/rooms/forum:mastercoin-builders/posts",
        None,
        Some(&format!(r#"{{"envelope_hex":"{env2_hex}"}}"#)),
    );
    assert_eq!(st, 201, "post 2 failed: {post2_body}");

    let root_before_restart = extract_json_str(&post2_body, "history_merkle_root_hex");
    let anchor_hex = extract_json_str(&post2_body, "l1_anchor_payload_hex");
    let anchor_bytes = hex::decode(&anchor_hex).unwrap();
    assert_eq!(anchor_bytes.len(), FORUM_L1_ANCHOR_LEN);
    // 49B MCFB payload + 10B Omni Class C AnyData header = 59B <= 83B Bitcoin standard OP_RETURN
    assert!(anchor_bytes.len() + 10 <= 83);
    let (a_epoch, a_count, a_root) = decode_forum_l1_anchor_payload(&anchor_bytes).unwrap();
    assert_eq!(a_epoch, 7);
    assert_eq!(a_count, 2);
    assert_eq!(hex::encode(&a_root), root_before_restart);

    // 6. Verify WAL on disk is 100% blind (ZERO plaintext substrings!)
    let wal_text = fs::read_to_string(dir.join("forum_relay.wal")).unwrap();
    assert!(!wal_text.contains(secret_msg_1), "plaintext 1 leaked into WAL!");
    assert!(!wal_text.contains(secret_msg_2), "plaintext 2 leaked into WAL!");

    // 7. Fetch posts & RFC 9162 inclusion proofs and decrypt client-side
    let (st, _, posts_body) = http_json(
        addr,
        "GET",
        "/v1/rooms/forum:mastercoin-builders/posts?since=0&limit=10",
        None,
        None,
    );
    assert_eq!(st, 200);
    assert!(posts_body.contains(&env1_hex));
    assert!(posts_body.contains(&env2_hex));

    let alice_member = mastercoin_badge::AdmittedMember {
        scoped_nullifier: alice_badge.scoped_nullifier,
        tier: MscTier::Holder,
        handle: "alice_zk".to_string(),
        posting_pubkey_xonly: alice_post_sk.xonly_pubkey(),
    };
    let dec1 = open_and_verify_forum_post(
        &room_key,
        forum_id,
        7,
        &alice_member,
        &EncryptedForumEnvelope::from_bytes(&hex::decode(&env1_hex).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(dec1.body, secret_msg_1);
    assert_eq!(dec1.author_tier, MscTier::Holder);

    let dec2 = open_and_verify_forum_post(
        &room_key,
        forum_id,
        7,
        &bob_member,
        &EncryptedForumEnvelope::from_bytes(&hex::decode(&env2_hex).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(dec2.body, secret_msg_2);
    assert_eq!(dec2.author_tier, MscTier::Patron);

    // Verify RFC 9162 inclusion proof from GET /proof/2
    let (st, _, proof_body) = http_json(
        addr,
        "GET",
        "/v1/rooms/forum:mastercoin-builders/proof/2",
        None,
        None,
    );
    assert_eq!(st, 200, "proof 2 failed: {proof_body}");
    let sib_hex = {
        let pat = r#""siblings_hex":[""#;
        let s = proof_body.find(pat).unwrap() + pat.len();
        let e = proof_body[s..].find('"').unwrap();
        proof_body[s..s + e].to_string()
    };
    let mut sib = [0u8; 32];
    sib.copy_from_slice(&hex::decode(&sib_hex).unwrap());
    let proof2 = ForumInclusionProof {
        leaf_index: 1,
        tree_size: 2,
        envelope_digest: env2.commitment_digest(),
        siblings: vec![sib],
    };
    verify_forum_inclusion_proof(&proof2, &a_root).expect("RFC 9162 inclusion proof must verify");

    // 8. Shut down relay and restart from WAL — confirm bit-identical root & persistent anti-Sybil
    server.shutdown();
    let restarted = ForumRelayServer::spawn(cfg).expect("restart from WAL");
    let addr2 = restarted.addr();

    let (st, _, rooms_body) = http_json(addr2, "GET", "/v1/rooms", None, None);
    assert_eq!(st, 200);
    assert!(
        rooms_body.contains(&root_before_restart),
        "restarted room root diverged: {rooms_body}"
    );
    // Sybil replay of Alice's badge MUST still be rejected after restart
    let (st_dup2, _, _) = http_json(
        addr2,
        "POST",
        "/v1/rooms/forum:mastercoin-builders/admit-zk",
        None,
        Some(&format!(r#"{{"badge_hex":"{alice_badge_hex}"}}"#)),
    );
    assert_eq!(st_dup2, 409);

    restarted.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn adversarial_http_smuggling_auth_forgery_and_wal_tamper_rejected() {
    // 1. Non-loopback bind refused fail-closed without explicit opt-in
    let bad_bind = ForumRelayConfig {
        bind_addr: "0.0.0.0:18950".parse().unwrap(),
        allow_non_loopback: false,
        data_dir: None,
        admin_token: Some("tok".to_string()),
        max_rooms: DEFAULT_MAX_ROOMS,
        min_l1_age_blocks: 0,
    };
    assert!(ForumRelayServer::spawn(bad_bind).is_err());

    // 2. Missing admin token fails closed with 403 on admin routes
    let no_admin_srv = ForumRelayServer::spawn(ForumRelayConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        allow_non_loopback: false,
        data_dir: None,
        admin_token: None,
        max_rooms: DEFAULT_MAX_ROOMS,
        min_l1_age_blocks: 0,
    })
    .unwrap();
    let (st, _, _) = http_json(
        no_admin_srv.addr(),
        "POST",
        "/v1/rooms",
        Some("anything"),
        Some(r#"{"forum_id":"forum:test","epoch":1,"min_tier_willets":1000000}"#),
    );
    assert_eq!(st, 403);
    no_admin_srv.shutdown();

    // 3. Spawn live relay with admin token for HTTP smuggling & forging attacks
    let dir = temp_dir("adv");
    let admin = "strict-admin-token-xyz";
    let srv = ForumRelayServer::spawn(ForumRelayConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        allow_non_loopback: false,
        data_dir: Some(dir.clone()),
        admin_token: Some(admin.to_string()),
        max_rooms: DEFAULT_MAX_ROOMS,
        min_l1_age_blocks: 0,
    })
    .unwrap();
    let addr = srv.addr();

    // Wrong admin token -> 401
    let (st, _, _) = http_json(
        addr,
        "POST",
        "/v1/rooms",
        Some("wrong-token"),
        Some(r#"{"forum_id":"forum:sec","epoch":1,"min_tier_willets":1000000}"#),
    );
    assert_eq!(st, 401);

    // HTTP smuggling: Transfer-Encoding + Content-Length -> 400
    let smuggle = b"POST /v1/rooms HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}";
    let (st, _, _) = send_raw_http(addr, smuggle);
    assert_eq!(st, 400);

    // Duplicate Content-Length -> 400
    let dup_cl = b"POST /v1/rooms HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
    let (st, _, _) = send_raw_http(addr, dup_cl);
    assert_eq!(st, 400);

    // Oversized Content-Length -> 413
    let big_cl = format!(
        "POST /v1/rooms HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
        MAX_HTTP_BODY_BYTES + 1
    );
    let (st, _, _) = send_raw_http(addr, big_cl.as_bytes());
    assert_eq!(st, 413);

    // Path traversal in forum_id -> 400
    let (st, _, _) = http_json(addr, "GET", "/v1/rooms/..%2Fetc%2Fpasswd/posts", None, None);
    assert_eq!(st, 400);

    // Create room + admit [1+ MSC] member, then attempt flair forgery ([1,000+ MSC]) -> 400
    let (ring, sec) = make_ring(1, 4, 2 * WILLETS_PER_MSC);
    let ring_hex = hex::encode(&encode_zk_ring_bytes(&ring).unwrap());
    let (st, _, _) = http_json(
        addr,
        "POST",
        "/v1/rooms",
        Some(admin),
        Some(&format!(
            r#"{{"forum_id":"forum:sec","network":"mainnet","epoch":1,"min_tier_willets":{},"ring_hex":"{ring_hex}"}}"#,
            MscTier::Holder.min_willets()
        )),
    );
    assert_eq!(st, 201);

    let post_sk = SecretKey::from_bytes([0x33; 32], Network::Mainnet).unwrap();
    let badge = prove_zk_msc_badge(
        &ring,
        1,
        &sec,
        ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:sec".to_string(),
            epoch: 1,
            tier: MscTier::Holder,
            handle: "honest".to_string(),
            posting_pubkey_xonly: post_sk.xonly_pubkey(),
        },
    )
    .unwrap();
    let (st, _, _) = http_json(
        addr,
        "POST",
        "/v1/rooms/forum:sec/admit-zk",
        None,
        Some(&format!(r#"{{"badge_hex":"{}"}}"#, hex::encode(&badge.to_bytes().unwrap()))),
    );
    assert_eq!(st, 200);

    let room_key = ForumRoomKey::generate();
    let forged_member = mastercoin_badge::AdmittedMember {
        scoped_nullifier: badge.scoped_nullifier,
        tier: MscTier::Whale, // Forged [1,000+ MSC] flair!
        handle: "honest".to_string(),
        posting_pubkey_xonly: post_sk.xonly_pubkey(),
    };
    let forged_env =
        seal_forum_post_for_member(&room_key, "forum:sec", 1, &forged_member, &post_sk, 1, "spoof")
            .unwrap();
    let (st, _, body) = http_json(
        addr,
        "POST",
        "/v1/rooms/forum:sec/posts",
        None,
        Some(&format!(
            r#"{{"envelope_hex":"{}"}}"#,
            hex::encode(&forged_env.to_bytes().unwrap())
        )),
    );
    assert_eq!(st, 400, "forged flair must be rejected: {body}");

    // Tampered BIP-340 signature on honest envelope -> 400
    let mut bad_sig_env = seal_forum_post(&room_key, &badge, &post_sk, 1, "hi").unwrap();
    bad_sig_env.author_sig[0] ^= 0x80;
    let (st, _, _) = http_json(
        addr,
        "POST",
        "/v1/rooms/forum:sec/posts",
        None,
        Some(&format!(
            r#"{{"envelope_hex":"{}"}}"#,
            hex::encode(&bad_sig_env.to_bytes().unwrap())
        )),
    );
    assert_eq!(st, 400);

    srv.shutdown();

    // 4. Tamper with WAL file checksum -> ForumRelayStore::open MUST fail closed
    let wal_path = dir.join("forum_relay.wal");
    let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
    writeln!(f, "V1|{}|ROOM|forum:evil|mainnet|1|1000000", "00".repeat(32)).unwrap();
    drop(f);
    let err = ForumRelayStore::open(Some(&dir), DEFAULT_MAX_ROOMS)
        .err()
        .expect("tampered WAL line must fail closed");
    assert!(err.contains("checksum mismatch"), "err={err}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rfc9162_forum_inclusion_proofs_verify_across_non_power_of_two_tree_sizes() {
    let room_key = ForumRoomKey::generate();
    let holder_sk = SecretKey::from_bytes([0x55; 32], Network::Mainnet).unwrap();
    let post_sk = SecretKey::from_bytes([0x56; 32], Network::Mainnet).unwrap();
    let badge = prove_l1_msc_badge(
        L1BadgeClaim {
            network: Network::Mainnet,
            scope_id: "forum:merkle".to_string(),
            epoch: 3,
            block_height: 880_000,
            min_age_blocks: 0,
            tier: MscTier::Spark,
            handle: "merkle_tester".to_string(),
            holder_pubkey_xonly: holder_sk.xonly_pubkey(),
            posting_pubkey_xonly: post_sk.xonly_pubkey(),
        },
        &holder_sk,
    )
    .unwrap();
    let snap = mastercoin_badge::L1BalanceSnapshot {
        network: Network::Mainnet,
        holder_pubkey_xonly: holder_sk.xonly_pubkey(),
        block_height: 880_000,
        msc_balance_willets: WILLETS_PER_MSC,
        held_age_blocks: 100,
    };
    let mut room = ForumRoomLog::new(Network::Mainnet, "forum:merkle", 3, MscTier::Spark).unwrap();
    let member = room.admit_l1_member(&badge, 0, snap).unwrap();

    // Test every tree size N = 1..=7 and every leaf index 0..N
    for seq in 1..=7u64 {
        let env = seal_forum_post_for_member(
            &room_key,
            "forum:merkle",
            3,
            &member,
            &post_sk,
            seq,
            &format!("post #{seq}"),
        )
        .unwrap();
        room.append_encrypted_envelope(&env).unwrap();
        let root = room.history_merkle_root().unwrap();
        for target in 1..=seq {
            let mut proof = room.inclusion_proof(target).unwrap();
            verify_forum_inclusion_proof(&proof, &root)
                .unwrap_or_else(|e| panic!("size={seq} target={target} failed: {e}"));
            // Flipping envelope digest must fail verification
            proof.envelope_digest[0] ^= 0x01;
            assert!(verify_forum_inclusion_proof(&proof, &root).is_err());
        }
    }
}
