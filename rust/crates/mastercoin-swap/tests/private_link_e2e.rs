//! RFC 8439 ChaCha20-Poly1305 KAT, fail-closed Tor transport policy,
//! self-authenticating `mastercoin://link` URI, and E2EE PrivateLinkServer/Client tests.

use std::process::Command;

use mastercoin_swap::daemon::{maker_operator_token_hash, MakerConfig, MakerSwapServer};

const TEST_OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
use mastercoin_swap::dleq::{ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, U256};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::private_link::{
    aead_chacha20_poly1305_open, aead_chacha20_poly1305_seal, is_valid_tor_v3_onion,
    load_or_create_identity_key, pad_to_fixed_bucket, seal_private_request,
    unpad_from_fixed_bucket, xonly_pubkey_from_scalar, MastercoinConnectLink,
    PrivacyTransportPolicy, PrivateLinkClient, PrivateLinkServer,
};
use mastercoin_swap::secp340::{mul_g_ct, scalar_mul_ct, scalar_mul_public, AffinePoint, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

/// Official RFC 8439 Section 2.8.2 ChaCha20-Poly1305 AEAD Known-Answer Test Vector.
#[test]
fn test_rfc8439_section_2_8_2_chacha20_poly1305_kat() {
    let key: [u8; 32] = hex::decode(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let nonce: [u8; 12] = hex::decode("070000004041424344454647")
        .unwrap()
        .try_into()
        .unwrap();
    let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    let expected_ct = hex::decode(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    )
    .unwrap();
    let expected_tag: [u8; 16] = hex::decode("1ae10b594f09e26a7e902ecbd0600691")
        .unwrap()
        .try_into()
        .unwrap();

    let (ct, tag) = aead_chacha20_poly1305_seal(&key, &nonce, &aad, plaintext);
    assert_eq!(ct, expected_ct, "RFC 8439 ciphertext mismatch");
    assert_eq!(tag, expected_tag, "RFC 8439 Poly1305 tag mismatch");

    let decrypted = aead_chacha20_poly1305_open(&key, &nonce, &aad, &ct, &tag).unwrap();
    assert_eq!(decrypted.as_slice(), plaintext);

    // Flipping 1 bit in tag, ciphertext, or AAD MUST fail authentication!
    let mut bad_tag = tag;
    bad_tag[0] ^= 1;
    assert!(aead_chacha20_poly1305_open(&key, &nonce, &aad, &ct, &bad_tag).is_err());

    let mut bad_ct = ct.clone();
    bad_ct[5] ^= 1;
    assert!(aead_chacha20_poly1305_open(&key, &nonce, &aad, &bad_ct, &tag).is_err());

    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 1;
    assert!(aead_chacha20_poly1305_open(&key, &nonce, &bad_aad, &ct, &tag).is_err());
}

#[test]
fn test_fail_closed_privacy_transport_policy_and_mastercoin_uri() {
    let v3_onion = "a".repeat(56) + ".onion";
    assert!(is_valid_tor_v3_onion(&v3_onion));
    assert!(!is_valid_tor_v3_onion("shortv2onion1234.onion"));
    assert!(!is_valid_tor_v3_onion("example.com"));

    let strict = PrivacyTransportPolicy::tor_strict("127.0.0.1:9050");
    // Valid Tor v3 .onion succeeds and routes strictly through SOCKS5
    assert_eq!(
        strict.resolve_route(&format!("{v3_onion}:18800")).unwrap(),
        Some("127.0.0.1:9050")
    );
    // Clearnet IP, clearnet domain, v2 onion, and loopback MUST be blocked fail-closed!
    assert!(strict.resolve_route("93.184.216.34:18800").is_err());
    assert!(strict.resolve_route("swap.example.com:18800").is_err());
    assert!(strict.resolve_route("shortv2onion1234.onion:18800").is_err());
    assert!(strict.resolve_route("127.0.0.1:18800").is_err());

    // LoopbackOnly allows 127.0.0.1 and blocks all remote targets
    assert_eq!(
        PrivacyTransportPolicy::LoopbackOnly
            .resolve_route("127.0.0.1:18800")
            .unwrap(),
        None
    );
    assert!(PrivacyTransportPolicy::LoopbackOnly
        .resolve_route(&format!("{v3_onion}:18800"))
        .is_err());

    // Self-authenticating mastercoin://link URI roundtrip & tamper detection
    let sk = Scalar::from_be_bytes_mod_n(&sha256(b"mastercoin-peer-identity"));
    let pk = mul_g_ct(sk).x_only_bytes();
    let link = MastercoinConnectLink {
        endpoint: format!("{v3_onion}:18800"),
        peer_xonly_pk: pk,
        network: "mainnet".to_string(),
        capabilities: vec!["clearinghouse".into(), "swap".into(), "private-transfer".into()],
        mode: "tor-strict".to_string(),
    };
    let uri = link.to_uri().expect("encode uri");
    assert!(uri.starts_with("mastercoin://link?ep="));
    assert_eq!(MastercoinConnectLink::parse_uri(&uri).unwrap(), link);

    // Tampering with network or endpoint breaks checksum immediately
    let tampered = uri.replace("net=mainnet", "net=regtest");
    assert!(MastercoinConnectLink::parse_uri(&tampered).is_err());

    // A tor-strict connect link pointing to a clearnet IP must fail validation
    let deceptive_clearnet = MastercoinConnectLink {
        endpoint: "93.184.216.34:18800".to_string(),
        peer_xonly_pk: pk,
        network: "mainnet".to_string(),
        capabilities: vec!["swap".into()],
        mode: "tor-strict".to_string(),
    };
    assert!(deceptive_clearnet.to_uri().is_err());
}

#[test]
fn test_fixed_bucket_padding_and_e2ee_private_link_server_client_and_adversarial() {
    // Verify small & medium payloads pad to identical 512-byte bucket
    let p1 = pad_to_fixed_bucket(b"quote").unwrap();
    let p2 = pad_to_fixed_bucket(b"a much longer swap proposal payload with hex ids").unwrap();
    assert_eq!(p1.len(), 512);
    assert_eq!(p2.len(), 512);
    assert_eq!(unpad_from_fixed_bucket(&p1).unwrap(), b"quote");
    assert_eq!(
        unpad_from_fixed_bucket(&p2).unwrap(),
        b"a much longer swap proposal payload with hex ids"
    );

    let server_sk = Scalar::from_be_bytes_mod_n(&sha256(b"private-link-server-sk-v1"));
    let srv = PrivateLinkServer::start(
        "127.0.0.1:0",
        server_sk,
        "mainnet",
        vec!["clearinghouse".into(), "private-transfer".into()],
        "loopback-only",
        None,
        |req| {
            let mut out = b"CLEARED:".to_vec();
            out.extend_from_slice(req);
            out
        },
    )
    .expect("start private link server");

    let uri = srv.connect_link.to_uri().expect("server uri");
    let client = PrivateLinkClient::from_uri(&uri, PrivacyTransportPolicy::LoopbackOnly)
        .expect("construct client from URI");

    // 1. Honest E2EE roundtrip
    let reply = client
        .send_private(br#"{"op":"rfq_route","from":"eip155:42161:USDT","to":"monero:mainnet:XMR"}"#)
        .expect("private RPC roundtrip");
    assert_eq!(
        reply,
        br#"CLEARED:{"op":"rfq_route","from":"eip155:42161:USDT","to":"monero:mainnet:XMR"}"#
    );

    // 2. Adversarial: replaying the exact same sealed envelope MUST be rejected (409 Conflict)
    let (env, session) = seal_private_request(&srv.connect_link, b"one-time-request").unwrap();
    let wire = env.to_bytes();
    assert_eq!(
        client.send_raw_envelope(&wire, &session).unwrap(),
        b"CLEARED:one-time-request"
    );
    assert!(
        client.send_raw_envelope(&wire, &session).is_err(),
        "replayed encrypted envelope must be rejected"
    );

    // 3. Adversarial: MITM / wrong pinned server public key MUST fail decryption!
    let wrong_sk = Scalar::from_be_bytes_mod_n(&sha256(b"mitm-attacker-sk"));
    let mut wrong_link = srv.connect_link.clone();
    wrong_link.peer_xonly_pk = mul_g_ct(wrong_sk).x_only_bytes();
    let wrong_client = PrivateLinkClient::from_uri(
        &wrong_link.to_uri().unwrap(),
        PrivacyTransportPolicy::LoopbackOnly,
    )
    .unwrap();
    assert!(
        wrong_client.send_private(b"secret trade").is_err(),
        "mismatched peer identity key must fail authentication"
    );
}

#[test]
fn test_private_link_loopback_http_tunnel_wrapping_live_maker_and_cli_e2e() {
    // 1. Start a REAL MakerSwapServer on loopback (simulating Maker/Clearinghouse daemon).
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pl-maker-internal"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pl-maker-refund"));
    let view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"pl-maker-view")));
    let maker = MakerSwapServer::start(
        "127.0.0.1:0",
        MakerConfig {
            internal_sk,
            refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
            xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk)),
            xmr_lock_view_sk_le: Some(view_sk.to_le_bytes()),
            btc_network: TaprootNetwork::Signet,
            xmr_network: MoneroNetwork::Stagenet,
            btc_amount_sats: 123_456,
            xmr_amount_piconero: 500_000_000_000,
            csv_refund_blocks: 144,
            context: "mastercoin:private-link:e2e".to_string(),
            operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
        },
    )
    .expect("start live MakerSwapServer");

    // 2. Adversarial SSRF check: tunnel MUST refuse non-loopback upstream hosts!
    let srv_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pl-tunnel-server-sk"));
    assert!(
        PrivateLinkServer::start_loopback_http_tunnel(
            "127.0.0.1:0",
            srv_sk,
            "93.184.216.34:80",
            "signet",
            vec!["swap".into()],
            "loopback-only",
            None,
        )
        .is_err(),
        "tunnel must block non-loopback SSRF upstream"
    );

    // 3. Wrap live MakerSwapServer behind encrypted PrivateLinkServer tunnel.
    let tunnel = PrivateLinkServer::start_loopback_http_tunnel(
        "127.0.0.1:0",
        srv_sk,
        maker.bind_addr.clone(),
        "signet",
        vec!["clearinghouse".into(), "swap".into()],
        "loopback-only",
        None,
    )
    .expect("start PrivateLinkServer loopback HTTP tunnel");

    let uri = tunnel.connect_link.to_uri().expect("tunnel uri");
    let client =
        PrivateLinkClient::from_uri(&uri, PrivacyTransportPolicy::LoopbackOnly).unwrap();

    // 4. Encrypted padded GET /swap/quote through PrivateLink -> live MakerSwapServer!
    let resp = client
        .call_http("GET", "/swap/quote", b"")
        .expect("GET /swap/quote via private_link");
    assert_eq!(resp.status, 200);
    let body_str = String::from_utf8(resp.body).unwrap();
    assert!(
        body_str.contains("123456") && body_str.contains("500000000000"),
        "expected Maker quote JSON, got: {body_str}"
    );

    // 5. Adversarial: CRLF injection in path & unsupported method MUST be blocked client-side!
    assert!(client
        .call_http("GET", "/swap/quote\r\nX-Injected: evil", b"")
        .is_err());
    assert!(client.call_http("TRACE", "/swap/quote", b"").is_err());

    // 6. Verify identity key file persistence (`load_or_create_identity_key`) is deterministic.
    let key_path = std::env::temp_dir().join(format!(
        "mc_pl_key_{}.hex",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&key_path);
    let k1 = load_or_create_identity_key(&key_path).unwrap();
    let k2 = load_or_create_identity_key(&key_path).unwrap();
    assert_eq!(
        xonly_pubkey_from_scalar(k1).unwrap(),
        xonly_pubkey_from_scalar(k2).unwrap()
    );
    let _ = std::fs::remove_file(&key_path);

    // 7. Live CLI binary smoke test: private-link-gen -> private-link-verify -> private-link-call!
    let bin = env!("CARGO_BIN_EXE_mastercoin-swap");

    let v3_onion = format!("{}.onion:18900", "b".repeat(56));
    let gen_out = Command::new(bin)
        .args([
            "private-link-gen",
            "--endpoint",
            &v3_onion,
            "--network",
            "mainnet",
            "--mode",
            "tor-strict",
        ])
        .output()
        .expect("run private-link-gen");
    assert!(
        gen_out.status.success(),
        "private-link-gen failed: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );
    let gen_stdout = String::from_utf8(gen_out.stdout).unwrap();
    assert!(gen_stdout.contains("mastercoin://link?ep="));

    let verify_out = Command::new(bin)
        .args(["private-link-verify", "--uri", &uri])
        .output()
        .expect("run private-link-verify");
    assert!(
        verify_out.status.success(),
        "private-link-verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert!(String::from_utf8(verify_out.stdout)
        .unwrap()
        .contains("\"valid\": true"));

    let call_out = Command::new(bin)
        .args([
            "private-link-call",
            "--uri",
            &uri,
            "--method",
            "GET",
            "--path",
            "/swap/quote",
        ])
        .output()
        .expect("run private-link-call");
    assert!(
        call_out.status.success(),
        "private-link-call failed: {}",
        String::from_utf8_lossy(&call_out.stderr)
    );
    let call_stdout = String::from_utf8(call_out.stdout).unwrap();
    assert!(
        call_stdout.contains("\"status\":200") && call_stdout.contains("123456"),
        "unexpected private-link-call output: {call_stdout}"
    );

    // 8. B-1 regression: constant-time scalar_mul_ct agrees with scalar_mul_public across points
    let a = Scalar::from_be_bytes_mod_n(&sha256(b"ct-ecdh-a"));
    let b = Scalar::from_be_bytes_mod_n(&sha256(b"ct-ecdh-b"));
    let pa = mul_g_ct(a);
    let pb = mul_g_ct(b);
    assert_eq!(scalar_mul_ct(a, pb), scalar_mul_ct(b, pa));
    assert_eq!(scalar_mul_ct(a, pb), scalar_mul_public(a, pb));
    assert!(scalar_mul_ct(Scalar::ZERO, pb).infinity);
    assert!(scalar_mul_ct(a, AffinePoint::INFINITY).infinity);
}

#[test]
fn test_rt_m2_authenticated_timestamp_window_and_restart_replay_rejection() {
    use mastercoin_swap::private_link::{seal_private_request_at, MAX_ENVELOPE_CLOCK_SKEW_SECS};
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let server_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-m2-server-sk"));
    let srv = PrivateLinkServer::start(
        "127.0.0.1:0",
        server_sk,
        "mainnet",
        vec!["swap".into()],
        "loopback-only",
        None,
        |req| req.to_vec(),
    )
    .expect("start srv1");
    let link = srv.connect_link.clone();
    let client = PrivateLinkClient::from_uri(&link.to_uri().unwrap(), PrivacyTransportPolicy::LoopbackOnly)
        .expect("client");

    // Stale envelope (now - 121s) rejected with 401
    let (stale_env, stale_sess) =
        seal_private_request_at(&link, b"stale", now - MAX_ENVELOPE_CLOCK_SKEW_SECS - 1).unwrap();
    let err_stale = client
        .send_raw_envelope(&stale_env.to_bytes(), &stale_sess)
        .unwrap_err()
        .to_string();
    assert!(err_stale.contains("401"), "expected 401 for stale envelope: {err_stale}");

    // Future-dated envelope (now + 121s) rejected with 401
    let (fut_env, fut_sess) =
        seal_private_request_at(&link, b"future", now + MAX_ENVELOPE_CLOCK_SKEW_SECS + 1).unwrap();
    let err_fut = client
        .send_raw_envelope(&fut_env.to_bytes(), &fut_sess)
        .unwrap_err()
        .to_string();
    assert!(err_fut.contains("401"), "expected 401 for future envelope: {err_fut}");

    // Fresh envelope (now - 60s) accepted once, replay rejected with 409
    let (fresh_env, fresh_sess) = seal_private_request_at(&link, b"fresh-ok", now - 60).unwrap();
    let wire = fresh_env.to_bytes();
    assert_eq!(client.send_raw_envelope(&wire, &fresh_sess).unwrap(), b"fresh-ok");
    let err_rep = client.send_raw_envelope(&wire, &fresh_sess).unwrap_err().to_string();
    assert!(err_rep.contains("409"), "expected 409 for replay: {err_rep}");

    drop(srv);

    // Freshly restarted server with empty in-memory cache still rejects the stale & future envelopes!
    let srv2 = PrivateLinkServer::start(
        "127.0.0.1:0",
        server_sk,
        "mainnet",
        vec!["swap".into()],
        "loopback-only",
        None,
        |req| req.to_vec(),
    )
    .expect("start srv2");
    let client2 = PrivateLinkClient::from_uri(
        &srv2.connect_link.to_uri().unwrap(),
        PrivacyTransportPolicy::LoopbackOnly,
    )
    .expect("client2");
    let err_stale_restart = client2
        .send_raw_envelope(&stale_env.to_bytes(), &stale_sess)
        .unwrap_err()
        .to_string();
    assert!(
        err_stale_restart.contains("401"),
        "restarted server must still reject stale envelope: {err_stale_restart}"
    );
    let err_fut_restart = client2
        .send_raw_envelope(&fut_env.to_bytes(), &fut_sess)
        .unwrap_err()
        .to_string();
    assert!(
        err_fut_restart.contains("401"),
        "restarted server must still reject future envelope: {err_fut_restart}"
    );
}
