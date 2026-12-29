//! Corrupt journal reload must refuse new maker proposals.

use mastercoin_swap::daemon::{
    compute_swap_id, MakerConfig, MakerLiveBackend, MakerSwapServer, TakerSwapClient,
};
use mastercoin_swap::dleq::{
    generate_adaptor_secret, prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS,
};
use mastercoin_swap::journal::SwapJournal;
use mastercoin_swap::monero_leg::{monero_public_from_secret_le, MoneroNetwork};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

fn maker_config() -> MakerConfig {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"reload-poison-internal"));
    let refund_xonly =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"reload-poison-refund"))).x_only_bytes();
    let xmr_view_sk_le = sha256(b"reload-poison-view");
    MakerConfig {
        internal_sk,
        refund_xonly,
        xmr_view_pk: monero_public_from_secret_le(&xmr_view_sk_le),
        xmr_lock_view_sk_le: Some(xmr_view_sk_le),
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 1_000_000_000,
        csv_refund_blocks: 6,
        context: "mastercoin-swap:reload-poison:test".to_string(),
    }
}

#[test]
fn corrupt_journal_record_fails_list_and_refuses_new_proposals() {
    let dir = std::env::temp_dir().join(format!(
        "mastercoin-journal-reload-poison-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("open journal");
    let swap_id = [0xABu8; 32];
    let path = dir.join(format!("{}.json", hex::encode(&swap_id)));
    std::fs::write(&path, b"{not-valid-journal").expect("write corrupt record");

    let err = journal
        .list()
        .expect_err("corrupt well-named journal record must fail list");
    assert!(
        err.to_string().contains("journal") || err.to_string().contains("JSON") || err.to_string().contains("parse") || err.to_string().contains("Invalid"),
        "got: {err}"
    );

    let live = MakerLiveBackend {
        journal: Some(journal),
        btc_rpc: None,
        xmr_rpc: None,
        refund_sk: None,
        xmr_view_sk_le: None,
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let server = MakerSwapServer::start_with_live("127.0.0.1:0", maker_config(), live)
        .expect("start maker with corrupt journal");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let quote = client.fetch_quote().expect("quote still served");
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_, _, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let sighash = sha256(b"reload-poison-sighash");
    let id = compute_swap_id(&t_secp, &t_ed, &sighash);
    let taker_refund =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"reload-poison-taker-refund"))).x_only_bytes();
    let err = client
        .propose_swap(&id, &t_secp, &t_ed, &proof, &sighash, &taker_refund)
        .expect_err("poisoned reload must refuse new proposals")
        .to_string();
    assert!(
        err.contains("503") && err.contains("journal reload failed"),
        "got: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
