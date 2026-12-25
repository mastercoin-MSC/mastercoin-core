//! RFC 8439 ChaCha20-Poly1305 KAT, fail-closed Tor transport policy,
//! self-authenticating `mastercoin://link` URI, and E2EE PrivateLinkServer/Client tests.

use mastercoin_swap::private_link::{
    aead_chacha20_poly1305_open, aead_chacha20_poly1305_seal, is_valid_tor_v3_onion,
    pad_to_fixed_bucket, seal_private_request, unpad_from_fixed_bucket, MastercoinConnectLink,
    PrivacyTransportPolicy, PrivateLinkClient, PrivateLinkServer,
};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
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
