//! Regression for QA #548 FU-1/FU-2 (audit #481 F1): the maker daemon must
//! convey the shared Monero lock view secret to the taker in the propose
//! response, before any XMR funding, or the taker cannot import the 2-of-2
//! lock wallet and unilaterally sweep its XMR refund after a maker abort.
//! Secrets are never printed: comparisons use `assert!(a == b)`, and the
//! quote/`Debug` surfaces are checked not to contain the secret hex.

use std::io::{Read, Write};
use std::net::TcpStream;

use mastercoin_swap::daemon::{maker_operator_token_hash, MakerConfig, MakerSwapServer, TakerSwapClient};

const TEST_OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
use mastercoin_swap::dleq::{ed_reduce_mod_l, U256};
use mastercoin_swap::monero_leg::{monero_public_from_secret_le, MoneroNetwork};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

fn view_sk_le(tag: &[u8]) -> [u8; 32] {
    ed_reduce_mod_l(U256::from_be_bytes(&sha256(tag))).to_le_bytes()
}

fn config(lock_view: Option<[u8; 32]>) -> (MakerConfig, [u8; 32]) {
    let secret = view_sk_le(b"lock-view-conveyance-view-sk");
    let cfg = MakerConfig {
        internal_sk: Scalar::from_be_bytes_mod_n(&sha256(b"lock-view-internal")),
        refund_xonly: mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"lock-view-refund")))
            .x_only_bytes(),
        xmr_view_pk: monero_public_from_secret_le(&secret),
        xmr_lock_view_sk_le: lock_view,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:lock-view:test".to_string(),
        operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
    };
    (cfg, secret)
}

fn raw_quote_body(bind_addr: &str) -> String {
    let mut stream = TcpStream::connect(bind_addr).expect("connect maker");
    stream
        .write_all(b"GET /swap/quote HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .expect("write quote request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read quote");
    raw
}

#[test]
fn taker_receives_lock_view_secret_matching_quoted_view_key() {
    let (cfg, secret) = config(Some(view_sk_le(b"lock-view-conveyance-view-sk")));
    let server = MakerSwapServer::start("127.0.0.1:0", cfg).expect("start maker");

    // The public quote must never carry the secret (anyone can fetch it).
    let quote_raw = raw_quote_body(&server.bind_addr);
    assert!(
        !quote_raw.contains(&hex::encode(&secret)),
        "quote leaked the lock view secret"
    );

    let client = TakerSwapClient::new(server.bind_addr.clone());
    let (quote, proposal, settlement) = client
        .execute_full_negotiation(sha256(b"lock-view-sighash"))
        .expect("full negotiation conveys the lock view secret");
    assert!(settlement.cross_curve_secret_verified);

    // 712-F4: the taker holds a fresh per-swap view secret, never the
    // daemon master secret. It opens only this swap's conveyed per-swap
    // view key, which differs from the quoted master view key.
    assert!(proposal.xmr_lock_view_sk_le != secret);
    assert!(proposal.xmr_lock_view_pk != quote.maker_xmr_view_pk);
    assert!(
        monero_public_from_secret_le(&proposal.xmr_lock_view_sk_le) == proposal.xmr_lock_view_pk
    );

    // Debug output must redact the secret.
    let dbg = format!("{proposal:?}");
    assert!(!dbg.contains(&hex::encode(&secret)), "Debug leaked secret");
    assert!(dbg.contains("[redacted]"));
}

#[test]
fn maker_without_matching_lock_view_secret_refuses_propose() {
    // Attack/broken-maker case: no secret configured at all.
    let (cfg_none, _secret) = config(None);
    let server_none = MakerSwapServer::start("127.0.0.1:0", cfg_none).expect("start maker");
    let client_none = TakerSwapClient::new(server_none.bind_addr.clone());
    assert!(
        client_none
            .execute_full_negotiation(sha256(b"lock-view-none-sighash"))
            .is_err(),
        "propose must fail closed when the maker cannot convey the view secret"
    );

    // A secret that does not open the quoted view public key is equally refused.
    let (cfg_wrong, _secret) = config(Some(view_sk_le(b"a-different-view-secret")));
    let server_wrong = MakerSwapServer::start("127.0.0.1:0", cfg_wrong).expect("start maker");
    let client_wrong = TakerSwapClient::new(server_wrong.bind_addr.clone());
    assert!(
        client_wrong
            .execute_full_negotiation(sha256(b"lock-view-wrong-sighash"))
            .is_err(),
        "propose must fail closed when the view secret mismatches the view key"
    );
}
