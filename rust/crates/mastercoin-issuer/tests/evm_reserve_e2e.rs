//! End-to-end CLI tests for Disclosed EVM USDC/USDT-Backed `MCPR1` Proxy Dollars
//! (`reserve-report` -> `por-sign --report-file` -> `por-verify --report-file` -> `anchor-por --report-file`).

use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::{Address, Network};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "mc-evm-reserve-e2e-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mastercoin-issuer")
}

fn sk(seed: u8) -> SecretKey {
    SecretKey::from_bytes(sha256(&[seed; 32]), Network::Testnet).unwrap()
}

fn hex_of(b: &[u8]) -> String {
    mastercoin_wire::hex::encode(b)
}

#[test]
fn evm_usdc_proxy_dollar_cli_lifecycle_and_tamper_rejection() {
    let dir = unique_dir("arb-usdc");
    let report_path = dir.join("reserve_report.json");
    let att_path = dir.join("por_attestation.json");
    let issuer_wif = dir.join("issuer.wif");
    let auditor_wif = dir.join("auditor.wif");

    let issuer_sk = sk(41);
    let auditor_sk = sk(42);
    let issuer_addr = Address::p2wpkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Testnet).encode();
    fs::write(&issuer_wif, format!("{}\n", issuer_sk.to_wif())).unwrap();
    fs::write(&auditor_wif, format!("{}\n", auditor_sk.to_wif())).unwrap();

    // 1. Create canonical Arbitrum One USDC reserve disclosure report
    let gen = Command::new(bin())
        .args([
            "reserve-report",
            "--backing-model",
            "evm_usdc_backed",
            "--network-tag",
            "signet",
            "--property",
            "7",
            "--token-label",
            "mUSD (Arb USDC-backed)",
            "--l1-freeze-enabled",
            "true",
            "--evm-chain-id",
            "42161",
            "--evm-vault",
            "0x1111111111111111111111111111111111111111",
            "--evm-vault-kind",
            "multisig",
            "--evm-block-number",
            "290000000",
            "--evm-observed-balance",
            "105000000000",
            "--out",
            report_path.to_str().unwrap(),
        ])
        .output()
        .expect("run reserve-report");
    assert!(
        gen.status.success(),
        "reserve-report failed: {}",
        String::from_utf8_lossy(&gen.stderr)
    );
    let gen_out = String::from_utf8(gen.stdout).unwrap();
    assert!(gen_out.contains(r#""backing_model":"evm_usdc_backed""#));
    assert!(gen_out.contains(r#""upstream_freeze_risk":true"#));
    assert!(gen_out.contains("Circle holds a global EVM blacklist/freeze switch"));

    // 2. Dual-sign MC_ISSUER_POR_V1 attestation bound to --report-file
    let now = 1_767_100_000u64;
    let sign = Command::new(bin())
        .args([
            "por-sign",
            "--network-tag",
            "signet",
            "--property",
            "7",
            "--epoch",
            "1",
            "--l1-circulating",
            "10000000000000",
            "--offchain-reserves",
            "10500000000000",
            "--issuer-wif-file",
            issuer_wif.to_str().unwrap(),
            "--auditor-wif-file",
            auditor_wif.to_str().unwrap(),
            "--report-file",
            report_path.to_str().unwrap(),
            "--timestamp",
            &now.to_string(),
            "--expiry",
            &(now + 86_400).to_string(),
            "--now",
            &now.to_string(),
        ])
        .output()
        .expect("run por-sign");
    assert!(
        sign.status.success(),
        "por-sign failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );
    fs::write(&att_path, &sign.stdout).unwrap();

    // 3. Public por-verify with --report-file emits backing_model, evm_reserve & risk_disclosure
    let verify = Command::new(bin())
        .args([
            "por-verify",
            "--issuer-pubkey",
            &hex_of(&issuer_sk.xonly_pubkey()),
            "--auditor-pubkey",
            &hex_of(&auditor_sk.xonly_pubkey()),
            "--network-tag",
            "signet",
            "--attestation-file",
            att_path.to_str().unwrap(),
            "--report-file",
            report_path.to_str().unwrap(),
            "--now",
            &now.to_string(),
        ])
        .output()
        .expect("run por-verify");
    assert!(
        verify.status.success(),
        "por-verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let ver_out = String::from_utf8(verify.stdout).unwrap();
    assert!(ver_out.contains(r#""ok":true"#));
    assert!(ver_out.contains(r#""backing_model":"evm_usdc_backed""#));
    assert!(ver_out.contains(r#""token_label":"mUSD (Arb USDC-backed)""#));
    assert!(ver_out.contains(r#""upstream_freeze_risk":true"#));
    assert!(ver_out.contains("0xaf88d065e77c8cc2239327c5edb3a432268e5831"));

    // 4. anchor-por succeeds with --report-file and zero-argv @wif_file
    let anchor = Command::new(bin())
        .args([
            "anchor-por",
            "--issuer-pubkey",
            &hex_of(&issuer_sk.xonly_pubkey()),
            "--auditor-pubkey",
            &hex_of(&auditor_sk.xonly_pubkey()),
            "--network-tag",
            "signet",
            "--attestation-file",
            att_path.to_str().unwrap(),
            "--report-file",
            report_path.to_str().unwrap(),
            "--now",
            &now.to_string(),
            "--utxo",
            &format!("{}:0:50000:p2wpkh:@{}", "aa".repeat(32), issuer_wif.to_str().unwrap()),
            "--change",
            &issuer_addr,
            "--rate",
            "2",
        ])
        .output()
        .expect("run anchor-por");
    assert!(
        anchor.status.success(),
        "anchor-por failed: {}",
        String::from_utf8_lossy(&anchor.stderr)
    );

    // 5. Tamper 1 byte in reserve_report.json vault address -> por-verify MUST FAIL CLOSED
    let tampered = fs::read_to_string(&report_path)
        .unwrap()
        .replace(
            "0x1111111111111111111111111111111111111111",
            "0x1111111111111111111111111111111111111112",
        );
    fs::write(&report_path, tampered).unwrap();
    let bad_verify = Command::new(bin())
        .args([
            "por-verify",
            "--issuer-pubkey",
            &hex_of(&issuer_sk.xonly_pubkey()),
            "--auditor-pubkey",
            &hex_of(&auditor_sk.xonly_pubkey()),
            "--network-tag",
            "signet",
            "--attestation-file",
            att_path.to_str().unwrap(),
            "--report-file",
            report_path.to_str().unwrap(),
            "--now",
            &now.to_string(),
        ])
        .output()
        .expect("run tampered por-verify");
    assert!(!bad_verify.status.success());
    assert!(String::from_utf8_lossy(&bad_verify.stderr).contains("SHA-256"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reserve_report_rejects_impersonation_wrong_contract_and_sepolia_on_mainnet() {
    // Trademark impersonation ("USDC")
    let bad_label = Command::new(bin())
        .args([
            "reserve-report",
            "--backing-model",
            "evm_usdc_backed",
            "--network-tag",
            "signet",
            "--property",
            "9",
            "--token-label",
            "USDC",
            "--evm-chain-id",
            "42161",
            "--evm-vault",
            "0x1111111111111111111111111111111111111111",
        ])
        .output()
        .unwrap();
    assert!(!bad_label.status.success());

    // Non-canonical contract without --allow-custom-erc20
    let bad_contract = Command::new(bin())
        .args([
            "reserve-report",
            "--backing-model",
            "evm_usdt_backed",
            "--network-tag",
            "mainnet",
            "--property",
            "9",
            "--token-label",
            "mUSD (Arb USDT-backed)",
            "--evm-chain-id",
            "42161",
            "--evm-vault",
            "0x1111111111111111111111111111111111111111",
            "--evm-token-contract",
            "0x2222222222222222222222222222222222222222",
        ])
        .output()
        .unwrap();
    assert!(!bad_contract.status.success());

    // Sepolia testnet chain refused on mainnet
    let bad_chain = Command::new(bin())
        .args([
            "reserve-report",
            "--backing-model",
            "evm_usdc_backed",
            "--network-tag",
            "mainnet",
            "--property",
            "9",
            "--token-label",
            "mUSD (Sepolia proxy)",
            "--evm-chain-id",
            "11155111",
            "--evm-token-contract",
            "0x2222222222222222222222222222222222222222",
            "--evm-vault",
            "0x1111111111111111111111111111111111111111",
        ])
        .output()
        .unwrap();
    assert!(!bad_chain.status.success());

    // Bank custody USD works cleanly without --evm-* flags
    let bank = Command::new(bin())
        .args([
            "reserve-report",
            "--backing-model",
            "bank_custody_usd",
            "--network-tag",
            "signet",
            "--property",
            "3",
            "--token-label",
            "mUSD (Signet PoR)",
        ])
        .output()
        .unwrap();
    assert!(bank.status.success());
    let out = String::from_utf8(bank.stdout).unwrap();
    assert!(out.contains(r#""backing_model":"bank_custody_usd""#));
    assert!(out.contains(r#""evm_reserve":null"#));
}

#[test]
fn multicurrency_optimism_eurc_paxg_xaut_and_xreserve_cli_e2e() {
    // 1. Optimism USDC with circle_xreserve succeeds and pins canonical OP USDC
    let op = Command::new(bin())
        .args([
            "reserve-report",
            "--backing-model",
            "evm_usdc_backed",
            "--network-tag",
            "mainnet",
            "--property",
            "21",
            "--token-label",
            "mUSD (OP USDCx-backed)",
            "--evm-chain-id",
            "10",
            "--evm-vault",
            "0x1111111111111111111111111111111111111111",
            "--evm-vault-kind",
            "circle_xreserve",
        ])
        .output()
        .unwrap();
    assert!(op.status.success(), "stderr={}", String::from_utf8_lossy(&op.stderr));
    let op_out = String::from_utf8(op.stdout).unwrap();
    assert!(op_out.contains("0x0b2c639c533813f4aa9d7837caf62653d097ff85"));
    assert!(op_out.contains(r#""vault_kind":"circle_xreserve""#));

    // 2. Base EURC pins canonical Base EURC
    let eur = Command::new(bin())
        .args([
            "reserve-report",
            "--backing-model",
            "evm_eurc_backed",
            "--network-tag",
            "mainnet",
            "--property",
            "22",
            "--token-label",
            "mEUR (Base EURC-backed)",
            "--evm-chain-id",
            "8453",
            "--evm-vault",
            "0x2222222222222222222222222222222222222222",
        ])
        .output()
        .unwrap();
    assert!(eur.status.success(), "stderr={}", String::from_utf8_lossy(&eur.stderr));
    let eur_out = String::from_utf8(eur.stdout).unwrap();
    assert!(eur_out.contains("0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42"));

    // 3. Ethereum PAXG pins 18-decimal Paxos Gold contract
    let paxg = Command::new(bin())
        .args([
            "reserve-report",
            "--backing-model",
            "evm_paxg_backed",
            "--network-tag",
            "mainnet",
            "--property",
            "23",
            "--token-label",
            "mXAU (Eth PAXG-backed)",
            "--evm-chain-id",
            "1",
            "--evm-vault",
            "0x3333333333333333333333333333333333333333",
        ])
        .output()
        .unwrap();
    assert!(paxg.status.success(), "stderr={}", String::from_utf8_lossy(&paxg.stderr));
    let paxg_out = String::from_utf8(paxg.stdout).unwrap();
    assert!(paxg_out.contains("0x45804880de22913dafe09f4980848ece6ecbaf78"));
    assert!(paxg_out.contains(r#""token_decimals":18"#));

    // 4. Negative: circle_xreserve refused for USDT
    let bad_xr = Command::new(bin())
        .args([
            "reserve-report",
            "--backing-model",
            "evm_usdt_backed",
            "--network-tag",
            "mainnet",
            "--property",
            "24",
            "--token-label",
            "mUSD (OP USDT-backed)",
            "--evm-chain-id",
            "10",
            "--evm-vault",
            "0x4444444444444444444444444444444444444444",
            "--evm-vault-kind",
            "circle_xreserve",
        ])
        .output()
        .unwrap();
    assert!(!bad_xr.status.success());

    // 5. Negative: bare EURC / USDCx labels refused
    let bad_lbl = Command::new(bin())
        .args([
            "reserve-report",
            "--backing-model",
            "evm_eurc_backed",
            "--network-tag",
            "signet",
            "--property",
            "25",
            "--token-label",
            "EURC",
            "--evm-chain-id",
            "8453",
            "--evm-vault",
            "0x5555555555555555555555555555555555555555",
        ])
        .output()
        .unwrap();
    assert!(!bad_lbl.status.success());
}
