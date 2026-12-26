//! Round-trip CLI tests for managed-property and crowdsale offline builders (#245):
//! `build-grant`, `build-revoke`, `build-freeze`, `build-unfreeze`, `build-close-crowdsale`,
//! and their corresponding `payload` hex subcommands.

use std::process::Command;

use mastercoin_tx::SecretKey;
use mastercoin_wire::script::extract_tx_omni_class_c_payload;
use mastercoin_wire::{hex, Address, Network, OmniPayload, Transaction};

const EXODUS_MAINNET: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mastercoin-tx")
}

fn run_cli(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(bin())
        .args(args)
        .output()
        .expect("spawn mastercoin-tx");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn json_str(json: &str, key: &str) -> String {
    let needle = format!("\"{}\":\"", key);
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key '{}' in {}", key, json))
        + needle.len();
    let rest = &json[start..];
    let end = rest.find('"').expect("unterminated json string");
    rest[..end].to_string()
}

fn test_key(seed: u8, net: Network) -> SecretKey {
    let mut b = [0u8; 32];
    b[0] = 0x31;
    b[1] = 0x77;
    b[31] = seed;
    SecretKey::from_bytes(b, net).unwrap()
}

fn decode_tx_and_payload(raw_tx_hex: &str) -> (Transaction, OmniPayload) {
    let raw = hex::decode(raw_tx_hex).expect("valid raw_tx_hex");
    let tx = Transaction::deserialize(&raw).expect("valid tx");
    let (op_idx, payload_bytes) =
        extract_tx_omni_class_c_payload(&tx).expect("Class C OP_RETURN payload");
    assert_eq!(op_idx, 0, "Class C OP_RETURN must be at vout 0");
    let payload = OmniPayload::decode(&payload_bytes).expect("decode OmniPayload");
    (tx, payload)
}

#[test]
fn test_payload_subcommands_roundtrip() {
    // 1. payload grant
    let (ok, out, err) = run_cli(&[
        "payload",
        "grant",
        "--property",
        "42",
        "--amount",
        "500000000",
        "--info",
        "mint-batch-1",
    ]);
    assert!(ok, "stderr: {}", err);
    let payload = OmniPayload::decode(&hex::decode(&json_str(&out, "payload_hex")).unwrap()).unwrap();
    assert_eq!(
        payload,
        OmniPayload::Grant {
            property_id: 42,
            amount: 500_000_000,
            info: "mint-batch-1".into(),
        }
    );

    // 2. payload revoke
    let (ok, out, err) = run_cli(&[
        "payload",
        "revoke",
        "--property",
        "42",
        "--amount",
        "100000000",
        "--memo",
        "burn-q4",
    ]);
    assert!(ok, "stderr: {}", err);
    let payload = OmniPayload::decode(&hex::decode(&json_str(&out, "payload_hex")).unwrap()).unwrap();
    assert_eq!(
        payload,
        OmniPayload::Revoke {
            property_id: 42,
            amount: 100_000_000,
            memo: "burn-q4".into(),
        }
    );

    // 3. payload freeze + unfreeze
    let target_sk = test_key(9, Network::Mainnet);
    let target_addr =
        Address::p2sh_p2wpkh_from_pubkey(&target_sk.compressed_pubkey(), Network::Mainnet)
            .to_base58();

    let (ok, out, err) = run_cli(&[
        "payload",
        "freeze",
        "--property",
        "42",
        "--address",
        &target_addr,
    ]);
    assert!(ok, "stderr: {}", err);
    let decoded_freeze =
        OmniPayload::decode(&hex::decode(&json_str(&out, "payload_hex")).unwrap()).unwrap();
    assert_eq!(
        decoded_freeze,
        OmniPayload::freeze_tokens_for_address(42, 0, &target_addr).unwrap()
    );

    let (ok, out, err) = run_cli(&[
        "payload",
        "unfreeze",
        "--property",
        "42",
        "--address",
        &target_addr,
    ]);
    assert!(ok, "stderr: {}", err);
    let decoded_unfreeze =
        OmniPayload::decode(&hex::decode(&json_str(&out, "payload_hex")).unwrap()).unwrap();
    assert_eq!(
        decoded_unfreeze,
        OmniPayload::unfreeze_tokens_for_address(42, 0, &target_addr).unwrap()
    );

    // 4. payload close-crowdsale
    let (ok, out, err) = run_cli(&["payload", "close-crowdsale", "--property", "77"]);
    assert!(ok, "stderr: {}", err);
    let decoded_close =
        OmniPayload::decode(&hex::decode(&json_str(&out, "payload_hex")).unwrap()).unwrap();
    assert_eq!(decoded_close, OmniPayload::CloseCrowdsale { property_id: 77 });
}

#[test]
fn test_build_grant_explicit_recipient_with_fee_utxo_and_self_grant() {
    let issuer_sk = test_key(1, Network::Mainnet);
    let fee_sk = test_key(2, Network::Mainnet);
    let holder_sk = test_key(3, Network::Mainnet);

    let issuer_addr =
        Address::p2sh_p2wpkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Mainnet);
    let fee_addr = Address::p2pkh_from_pubkey(&fee_sk.compressed_pubkey(), Network::Mainnet);
    let holder_addr =
        Address::p2sh_p2wpkh_from_pubkey(&holder_sk.compressed_pubkey(), Network::Mainnet);

    let issuer_utxo = format!(
        "{}:0:5000:p2sh-p2wpkh:{}",
        "11".repeat(32),
        issuer_sk.to_wif()
    );
    let fee_utxo = format!("{}:1:50000:p2pkh:{}", "22".repeat(32), fee_sk.to_wif());

    // 1. Grant with explicit --to and --fee-utxo: change MUST be vout 1, recipient highest vout 2
    let (ok, out, err) = run_cli(&[
        "build-grant",
        "--property",
        "42",
        "--amount",
        "2500000000",
        "--to",
        &holder_addr.to_base58(),
        "--info",
        "treasury-mint",
        "--utxo",
        &issuer_utxo,
        "--fee-utxo",
        &fee_utxo,
        "--change",
        &fee_addr.to_base58(),
        "--rate",
        "10",
    ]);
    assert!(ok, "stderr: {}", err);
    assert!(out.contains("\"signed\":true"), "out: {}", out);

    let (tx, payload) = decode_tx_and_payload(&json_str(&out, "raw_tx_hex"));
    assert_eq!(
        payload,
        OmniPayload::Grant {
            property_id: 42,
            amount: 2_500_000_000,
            info: "treasury-mint".into(),
        }
    );
    assert_eq!(tx.outputs.len(), 3);
    assert_eq!(
        tx.outputs[1].script_pubkey,
        fee_addr.script_pubkey(),
        "BTC change must precede recipient reference output"
    );
    assert_eq!(
        tx.outputs[2].script_pubkey,
        holder_addr.script_pubkey(),
        "recipient reference output must sit at highest spendable vout"
    );

    // 2. Self-grant (no --to, no --fee-utxo): OP_RETURN + sender change only
    let issuer_large_utxo = format!(
        "{}:0:50000:p2sh-p2wpkh:{}",
        "33".repeat(32),
        issuer_sk.to_wif()
    );
    let (ok, out, err) = run_cli(&[
        "build-grant",
        "--property",
        "42",
        "--amount",
        "100000000",
        "--utxo",
        &issuer_large_utxo,
        "--change",
        &issuer_addr.to_base58(),
        "--rate",
        "10",
    ]);
    assert!(ok, "stderr: {}", err);
    let (tx, payload) = decode_tx_and_payload(&json_str(&out, "raw_tx_hex"));
    assert_eq!(
        payload,
        OmniPayload::Grant {
            property_id: 42,
            amount: 100_000_000,
            info: "".into(),
        }
    );
    assert_eq!(tx.outputs.len(), 2);
    assert_eq!(tx.outputs[1].script_pubkey, issuer_addr.script_pubkey());

    // 3. Reject omitted --to when --fee-utxo is used (would misroute grant to fee sponsor)
    let (ok, _, err) = run_cli(&[
        "build-grant",
        "--property",
        "42",
        "--amount",
        "100000000",
        "--utxo",
        &issuer_utxo,
        "--fee-utxo",
        &fee_utxo,
        "--change",
        &fee_addr.to_base58(),
        "--rate",
        "10",
    ]);
    assert!(!ok);
    assert!(err.contains("--to is required when --fee-utxo is used"), "err: {}", err);

    // 4. Reject ExodusAddress as --to recipient
    let (ok, _, err) = run_cli(&[
        "build-grant",
        "--property",
        "42",
        "--amount",
        "100000000",
        "--to",
        EXODUS_MAINNET,
        "--utxo",
        &issuer_large_utxo,
        "--change",
        &issuer_addr.to_base58(),
        "--rate",
        "10",
    ]);
    assert!(!ok);
    assert!(err.contains("ExodusAddress"), "err: {}", err);
}

#[test]
fn test_build_revoke_freeze_unfreeze_and_close_crowdsale_roundtrip() {
    let issuer_sk = test_key(11, Network::Mainnet);
    let fee_sk = test_key(12, Network::Mainnet);
    let target_sk = test_key(13, Network::Mainnet);

    let fee_addr = Address::p2pkh_from_pubkey(&fee_sk.compressed_pubkey(), Network::Mainnet);
    let target_addr =
        Address::p2sh_p2wpkh_from_pubkey(&target_sk.compressed_pubkey(), Network::Mainnet)
            .to_base58();

    let issuer_utxo = format!(
        "{}:0:5000:p2sh-p2wpkh:{}",
        "44".repeat(32),
        issuer_sk.to_wif()
    );
    let fee_utxo = format!("{}:0:50000:p2pkh:{}", "55".repeat(32), fee_sk.to_wif());

    // Revoke
    let (ok, out, err) = run_cli(&[
        "build-revoke",
        "--property",
        "42",
        "--amount",
        "50000000",
        "--memo",
        "redemption-001",
        "--utxo",
        &issuer_utxo,
        "--fee-utxo",
        &fee_utxo,
        "--change",
        &fee_addr.to_base58(),
        "--rate",
        "10",
    ]);
    assert!(ok, "stderr: {}", err);
    let (tx, payload) = decode_tx_and_payload(&json_str(&out, "raw_tx_hex"));
    assert_eq!(tx.outputs.len(), 2);
    assert_eq!(
        payload,
        OmniPayload::Revoke {
            property_id: 42,
            amount: 50_000_000,
            memo: "redemption-001".into(),
        }
    );

    // Freeze
    let (ok, out, err) = run_cli(&[
        "build-freeze",
        "--property",
        "42",
        "--address",
        &target_addr,
        "--utxo",
        &issuer_utxo,
        "--fee-utxo",
        &fee_utxo,
        "--change",
        &fee_addr.to_base58(),
        "--rate",
        "10",
    ]);
    assert!(ok, "stderr: {}", err);
    let (tx, payload) = decode_tx_and_payload(&json_str(&out, "raw_tx_hex"));
    assert_eq!(tx.outputs.len(), 2);
    assert_eq!(
        payload,
        OmniPayload::freeze_tokens_for_address(42, 0, &target_addr).unwrap()
    );

    // Unfreeze
    let (ok, out, err) = run_cli(&[
        "build-unfreeze",
        "--property",
        "42",
        "--address",
        &target_addr,
        "--utxo",
        &issuer_utxo,
        "--fee-utxo",
        &fee_utxo,
        "--change",
        &fee_addr.to_base58(),
        "--rate",
        "10",
    ]);
    assert!(ok, "stderr: {}", err);
    let (tx, payload) = decode_tx_and_payload(&json_str(&out, "raw_tx_hex"));
    assert_eq!(tx.outputs.len(), 2);
    assert_eq!(
        payload,
        OmniPayload::unfreeze_tokens_for_address(42, 0, &target_addr).unwrap()
    );

    // Close Crowdsale
    let (ok, out, err) = run_cli(&[
        "build-close-crowdsale",
        "--property",
        "99",
        "--utxo",
        &issuer_utxo,
        "--fee-utxo",
        &fee_utxo,
        "--change",
        &fee_addr.to_base58(),
        "--rate",
        "10",
    ]);
    assert!(ok, "stderr: {}", err);
    let (tx, payload) = decode_tx_and_payload(&json_str(&out, "raw_tx_hex"));
    assert_eq!(tx.outputs.len(), 2);
    assert_eq!(payload, OmniPayload::CloseCrowdsale { property_id: 99 });
}

#[test]
fn test_cli_flag_validation_rejects_unknown_and_missing_values() {
    // Unknown flag
    let (ok, _, err) = run_cli(&["build-grant", "--property", "42", "--bogus", "1"]);
    assert!(!ok);
    assert!(err.contains("unknown flag '--bogus'"), "err: {}", err);

    // Missing value at end of args
    let (ok, _, err) = run_cli(&["build-close-crowdsale", "--property"]);
    assert!(!ok);
    assert!(err.contains("missing --property"), "err: {}", err);

    // Zero property id rejected
    let (ok, _, err) = run_cli(&["payload", "close-crowdsale", "--property", "0"]);
    assert!(!ok);
    assert!(err.contains("--property must be > 0"), "err: {}", err);

    // Missing --address on freeze
    let (ok, _, err) = run_cli(&["payload", "freeze", "--property", "42"]);
    assert!(!ok);
    assert!(err.contains("--address is required"), "err: {}", err);
}
