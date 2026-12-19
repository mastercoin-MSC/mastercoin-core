//! LIVE default-signet end-to-end for the #306 force-exit stack,
//! production code only (job 20261219-1140, stacked on PR #494 +
//! PR #495). Companion to `exit_l1_regtest_e2e`: same production
//! APIs (`force_exit` + `exit_l1` + `mastercoin-wire`/`-tx`),
//! but against an EXTERNAL signet node and the real signet
//! mempool — no spawned node, no mining, no reorg tricks. What
//! signet proves that regtest cannot: `testmempoolaccept` /
//! relay under real standardness policy (MINIMALIF, dust,
//! min-relay fee, datacarrier) and confirmation by third-party
//! signet block producers.
//!
//! Scenario (two legs — see the run report for WHY they are
//! separate; in short: production has no cooperative-branch
//! serializer, so an on-L1 rotation spend cannot be built):
//!   Leg R (rotation binding, #494): A pegs in vault-1 on L1;
//!     `plan_note_rotation` re-binds the note to B's rotated
//!     vault in the registry; B `accept_note`s against a quorum
//!     checkpoint; A's stale position no longer resolves in the
//!     registry (evidence path dead).
//!   Leg E (unilateral exit, #495): vault-2 naming B is funded
//!     in the same peg-in tx. Operators are synthetic pubkeys
//!     whose secrets never exist in this process (operator death
//!     is structural, stronger than key deletion). After the
//!     CLTV matures, B builds + serializes the exit through
//!     `build_and_serialize_exit`, the tx must pass signet
//!     `testmempoolaccept` AS BUILT, broadcasts, confirms, and
//!     the evidence producer + import verify against the real
//!     block. Negatives: stale-A registry refusal (leg R) and
//!     B's second exit refused by the node + `DoubleClaim`.
//!
//! DEVIATION D1 (disclosed, load-bearing): production
//! `VaultDescriptor::validate` hard-binds
//! `cltv = funding_height + 26_208`; there is NO short-delay
//! parameter. To run on signet at all this harness back-dates
//! the *descriptor's* `funding_height` argument so that
//! `cltv = tip_at_build + SIGNET306_CLTV_OFFSET_BLOCKS`.
//! Production code is unchanged and every script/tx byte comes
//! from production functions, but the ladder semantics of the
//! 26,208-block delay are NOT what this run proves (regtest
//! already proved those); this run proves serializer output
//! under real mempool policy. The report states the offset.
//!
//! Usage:
//!   # 1. Print faucet instructions (no node needed):
//!   cargo test -p mastercoin-shielded --test exit_signet_live -- --nocapture
//!   # 2. Fund holder A's printed tb1 address (>= 21,000 sats),
//!   #    then run for real:
//!   REQUIRE_SIGNET306=1 SIGNET306_RPC=127.0.0.1:38332 \
//!   SIGNET306_RPC_USER=... SIGNET306_RPC_PASS=... \
//!   SIGNET306_FUND_TXID=<display txid> SIGNET306_FUND_VOUT=0 \
//!   SIGNET306_FUND_VALUE_SATS=<value> \
//!   cargo test -p mastercoin-shielded --test exit_signet_live -- --nocapture
//!
//! Optional env: `SIGNET306_CLTV_OFFSET_BLOCKS` (default 6),
//! `SIGNET306_FEE_RATE` (default 2 sat/vB), `SIGNET306_MIN_CONFS`
//! (default 2), `SIGNET306_POLL_SECS` (default 60),
//! `SIGNET306_EVIDENCE_FILE`.

use std::fs;
use std::time::{Duration, Instant};

use mastercoin_shielded::exit_l1::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::l1_bridge::OmniRpcClient;
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::{sign_p2wpkh_input, SecretKey};
use mastercoin_wire::address::Address;
use mastercoin_wire::hash::hash160;
use mastercoin_wire::tx::{OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

const DENOM: u64 = 10_000; // smallest production denomination
const FUNDING_FEE: u64 = 600;

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}
fn env_u32(name: &str, default: u32) -> u32 {
    env_u64(name, default as u64) as u32
}

fn holder_a_secret() -> [u8; 32] {
    sha256(b"signet-306 holder A secret (signet test only, deterministic)")
}
fn holder_b_secret() -> [u8; 32] {
    sha256(b"signet-306 holder B secret (signet test only, deterministic)")
}
fn key(secret: [u8; 32]) -> SecretKey {
    // Signet shares testnet address encoding (tb1); the wire
    // Network enum has no distinct Signet variant.
    SecretKey::from_bytes(secret, Network::Testnet).unwrap()
}
fn p2wpkh_spk(pk: &[u8; 33]) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(&hash160(pk));
    s
}
fn p2wpkh_addr(pk: &[u8; 33]) -> String {
    Address::p2wpkh_from_pubkey(pk, Network::Testnet).encode()
}

struct Evidence(Vec<String>);
impl Evidence {
    fn log(&mut self, line: String) {
        println!("EVIDENCE {line}");
        self.0.push(line);
    }
    fn flush(&self) {
        if let Ok(path) = std::env::var("SIGNET306_EVIDENCE_FILE") {
            let _ = fs::write(path, self.0.join("\n") + "\n");
        }
    }
}

fn call(rpc: &OmniRpcClient, method: &str, params: &str) -> String {
    rpc.call_raw(method, params)
        .unwrap_or_else(|e| panic!("rpc {method} {params}: {e}"))
}
fn clone_rpc(c: &OmniRpcClient) -> OmniRpcClient {
    let mut n = OmniRpcClient::new(c.endpoint.clone());
    n.basic_auth = c.basic_auth.clone();
    n.timeout_secs = c.timeout_secs;
    n
}
fn tip(rpc: &OmniRpcClient) -> u32 {
    RpcChainView::new(clone_rpc(rpc)).tip_height().unwrap()
}
fn wait_tip(rpc: &OmniRpcClient, target: u32, what: &str, ev: &mut Evidence) {
    let poll = env_u64("SIGNET306_POLL_SECS", 60);
    loop {
        let t = tip(rpc);
        ev.log(format!("wait_{what} tip={t} target={target}"));
        if t >= target {
            return;
        }
        std::thread::sleep(Duration::from_secs(poll.max(5)));
    }
}
fn wait_tx_confirmed(rpc: &OmniRpcClient, txid: &str, ev: &mut Evidence) -> u32 {
    let poll = env_u64("SIGNET306_POLL_SECS", 60);
    loop {
        let r = call(rpc, "getrawtransaction", &format!(r#"["{txid}",true]"#));
        if r.contains("\"blockhash\"") {
            // Height via the production chain view on the block hash.
            let h = tip(rpc);
            ev.log(format!("tx_confirmed txid={txid} tip_at_observation={h}"));
            // Find the exact height by scanning back from the tip
            // with the production block parser (bounded lookback).
            let chain = RpcChainView::new(clone_rpc(rpc));
            for height in (h.saturating_sub(200))..=h {
                let Some(hash) = chain.block_hash_at_height(height).unwrap() else { continue };
                let Some(raw) = chain.raw_block(&hash).unwrap() else { continue };
                let block = parse_block(&raw).unwrap();
                if block.txs.iter().any(|t| t.txid_hex() == txid) {
                    ev.log(format!("tx_height txid={txid} height={height}"));
                    return height;
                }
            }
            panic!("tx {txid} reports confirmed but not found in last 200 blocks");
        }
        std::thread::sleep(Duration::from_secs(poll.max(5)));
    }
}

#[test]
fn exit_signet_live() {
    let mut ev = Evidence(Vec::new());
    let a = key(holder_a_secret());
    let b = key(holder_b_secret());
    let a_pk = a.compressed_pubkey();
    let b_pk = b.compressed_pubkey();
    let need = 2 * DENOM + FUNDING_FEE;

    if std::env::var_os("REQUIRE_SIGNET306").is_none() {
        println!("SIGNET306 FUNDING INSTRUCTIONS");
        println!("  holder A (fund THIS address): {}", p2wpkh_addr(&a_pk));
        println!("  holder B (exit payout dest):  {}", p2wpkh_addr(&b_pk));
        println!("  minimum funding: {need} sats in ONE utxo to holder A");
        println!("  then re-run with REQUIRE_SIGNET306=1 and SIGNET306_FUND_* env (see file header)");
        eprintln!("skipping live run: REQUIRE_SIGNET306 not set");
        return;
    }

    let t0 = Instant::now();
    let endpoint = std::env::var("SIGNET306_RPC").expect("SIGNET306_RPC=host:port");
    let user = std::env::var("SIGNET306_RPC_USER").expect("SIGNET306_RPC_USER");
    let pass = std::env::var("SIGNET306_RPC_PASS").expect("SIGNET306_RPC_PASS");
    let fund_txid = std::env::var("SIGNET306_FUND_TXID").expect("SIGNET306_FUND_TXID");
    let fund_vout: u32 = env_u32("SIGNET306_FUND_VOUT", 0);
    let fund_value: u64 = std::env::var("SIGNET306_FUND_VALUE_SATS")
        .expect("SIGNET306_FUND_VALUE_SATS")
        .parse()
        .expect("fund value parse");
    assert!(fund_value >= need, "funding utxo {fund_value} < needed {need}");

    let cltv_offset = env_u32("SIGNET306_CLTV_OFFSET_BLOCKS", 6);
    let fee_rate = env_u64("SIGNET306_FEE_RATE", 2);
    let min_confs = env_u32("SIGNET306_MIN_CONFS", 2);

    let mut rpc = OmniRpcClient::new(endpoint).with_basic_auth(&user, &pass);
    rpc.timeout_secs = 120;
    let chain = RpcChainView::new(clone_rpc(&rpc));
    let tip0 = tip(&rpc);
    ev.log(format!(
        "signet_tip_at_start={tip0} cltv_offset_blocks={cltv_offset} fee_rate={fee_rate} min_confs={min_confs} denom={DENOM}"
    ));

    // --- Peg-in descriptors (production construction) ---
    // DEVIATION D1: back-dated descriptor funding_height; see header.
    let target_cltv = tip0 + cltv_offset;
    let descriptor_funding_height = target_cltv
        .checked_sub(CLTV_INITIAL_DELAY)
        .expect("tip too low for D1 back-date arithmetic");
    ev.log(format!(
        "deviation_D1 descriptor_funding_height={descriptor_funding_height} target_cltv={target_cltv} (production delay constant={CLTV_INITIAL_DELAY})"
    ));
    let operators = [
        synthetic_pubkey(b"signet306-op1"),
        synthetic_pubkey(b"signet306-op2"),
        synthetic_pubkey(b"signet306-op3"),
    ];
    let preimage_a = sha256(b"signet-306 vault-A preimage");
    let preimage_b = sha256(b"signet-306 vault-B preimage");
    let vault_a = VaultDescriptor::new(
        VaultOuterForm::default_form(), DENOM, a_pk, operators,
        descriptor_funding_height, sha256(&preimage_a),
    ).unwrap();
    let vault_b = VaultDescriptor::new(
        VaultOuterForm::default_form(), DENOM, b_pk, operators,
        descriptor_funding_height, sha256(&preimage_b),
    ).unwrap();
    assert_eq!(vault_a.cltv_height(), target_cltv);
    assert_eq!(vault_b.cltv_height(), target_cltv);

    // --- Peg-in funding tx (holder-built, production wire/tx) ---
    let fund_outpoint = outpoint_from_display_txid(&fund_txid, fund_vout).unwrap();
    let a_spk = p2wpkh_spk(&a_pk);
    let b_spk = p2wpkh_spk(&b_pk);
    let mut funding_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: WireOutPoint { txid: fund_outpoint.tx_hash, vout: fund_vout },
            script_sig: Vec::new(),
            sequence: 0xFFFF_FFFE,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut { value: DENOM, script_pubkey: vault_a.script_pubkey().unwrap() },
            TxOut { value: DENOM, script_pubkey: vault_b.script_pubkey().unwrap() },
            TxOut { value: fund_value - 2 * DENOM - FUNDING_FEE, script_pubkey: a_spk.clone() },
        ],
        lock_time: 0,
    };
    sign_p2wpkh_input(&mut funding_tx, 0, fund_value, &a).unwrap();
    let funding_txid_hex = funding_tx.txid_hex();
    let funding_hex = mastercoin_wire::hex::encode(&funding_tx.serialize());
    let accepted = call(&rpc, "testmempoolaccept", &format!(r#"[["{funding_hex}"]]"#));
    assert!(accepted.contains("\"allowed\":true"), "peg-in funding not mempool-accepted: {accepted}");
    ev.log(format!("pegin_mempool_accepted=true txid={funding_txid_hex}"));
    let sent = call(&rpc, "sendrawtransaction", &format!(r#"["{funding_hex}"]"#));
    assert!(sent.contains(&funding_txid_hex), "peg-in broadcast: {sent}");
    let funding_height = wait_tx_confirmed(&rpc, &funding_txid_hex, &mut ev);
    ev.log(format!("pegin_confirmed txid={funding_txid_hex} height={funding_height}"));

    // Exit packages minted against the REAL funding outpoints.
    let op_a = outpoint_from_display_txid(&funding_txid_hex, 0).unwrap();
    let op_b = outpoint_from_display_txid(&funding_txid_hex, 1).unwrap();
    let mut note = [0u8; 33];
    note[0] = 0x02;
    note[1..].copy_from_slice(&sha256(b"signet-306 circulating note"));
    let pkg_a = ExitPackage::new(op_a, vault_a.clone(), preimage_a, derive_nullifier(&note, &op_a), note).unwrap();
    let mut registry = BindingRegistry::new(2); // network_tag: signet lane (test choice, stated)
    registry.bind(&note, &op_a, DENOM).unwrap();
    let mut ledger = ExitLedger::new();
    ev.log("pegin_bound note->vaultA registry=ok".to_string());

    // --- Leg R: rotation binding A -> B (#494, model layer on
    // real outpoints; the L1 rotation spend has no production
    // serializer — GAP G3 in the report) ---
    let preimage_b_rot = sha256(b"signet-306 vault-B-rotated preimage");
    // The rotated vault's would-be outpoint: leg E's funded
    // vault-B outpoint is used as the registry target so every
    // outpoint in this leg is a real signet UTXO. The rotated
    // *descriptor* differs from vault-B's funded descriptor
    // (rebind_count 1, CLTV one ladder step earlier); the two
    // B artifacts are deliberately NOT conflated.
    let rotation = plan_note_rotation(
        &mut registry, &ledger, &note,
        &(op_a, vault_a.clone()), op_b, b_pk, preimage_b_rot, &a_pk,
    ).unwrap();
    assert_eq!(rotation.new_exit_package.vault.holder_pubkey(), &b_pk);
    assert_eq!(rotation.new_exit_package.vault.rebind_count(), 1);
    assert_eq!(registry.bound_note_for_vault(&op_a), None, "stale A vault must not resolve");
    assert_eq!(registry.bound_vault_for_note(&note), Some(op_b));
    assert!(registry.is_superseded_vault(&op_a));
    ev.log(format!(
        "rotation_bound note->vaultB binding_index={} stale_A_resolves=false superseded=true",
        rotation.binding_index
    ));

    // B accepts the note against a quorum checkpoint (production
    // wallet verification: vault script + binding proof + epoch).
    let pool_id = sha256(b"signet-306 pool");
    let checkpoint = quorum_checkpoint(&pool_id, 0, &registry, vec![operators[0], operators[1]]);
    let idx = registry.binding_index_for_note(&note).unwrap();
    let merkle = registry.prove(idx).expect("binding proof");
    let proof = BindingProof {
        note_commitment: note,
        vault_outpoint: op_b,
        denomination_sats: DENOM,
        network_tag: 2,
        merkle,
    };
    let vault_unspent = !call(&rpc, "gettxout", &format!(r#"["{funding_txid_hex}",1]"#))
        .contains("\"result\":null");
    accept_note(
        &vault_b, &op_b, &note,
        &vault_b.script_pubkey().unwrap(), &vault_b.witness_script(),
        &proof, &checkpoint, &pool_id, &operators, 0, vault_unspent,
    ).unwrap();
    ev.log("accept_note_B=ok (vault script + binding proof + checkpoint verified)".to_string());

    // Negative 1 (ledger/registry half): A's pre-transfer exit
    // position is dead — the evidence producer sources the bound
    // note from the registry, which no longer resolves vault-A,
    // so no ConfirmedExitEvidence can ever be produced for it.
    // (UTXO half requires the L1 rotation spend; GAP G3.)
    let scan_now = scan_block_at_height(&chain, funding_height, &registry, 1).unwrap();
    assert!(scan_now.exits.is_empty());
    ev.log("negative1_stale_A registry_refused=true utxo_half=NOT_RUNNABLE_GAP_G3".to_string());
    let _ = pkg_a; // A's package exists holder-side but is position-dead.

    // --- Operator death: structural (synthetic pubkeys; no
    // operator secret ever existed in this process). Nothing to
    // stop or delete; stated, not simulated. ---
    ev.log("operator_death=structural_synthetic_pubkeys_no_secrets_exist".to_string());

    // --- Leg E: B waits out the CLTV, exits alone (#495) ---
    let pkg_b = ExitPackage::new(op_b, vault_b.clone(), preimage_b, derive_nullifier(&note, &op_b), note).unwrap();
    // Wallet refuses before maturity.
    let early = build_and_serialize_exit(&pkg_b, &holder_b_secret(), fee_rate, tip(&rpc), &b_spk, &b_spk);
    if tip(&rpc) < target_cltv {
        assert!(
            matches!(early, Err(ExitL1Error::ForceExit(ForceExitError::CltvNotMature))),
            "pre-CLTV exit must refuse: {early:?}"
        );
        ev.log("pre_cltv_wallet_refusal=CltvNotMature".to_string());
    }
    wait_tip(&rpc, target_cltv + 1, "cltv", &mut ev);
    let exit_desc = build_unilateral_exit(&pkg_b, fee_rate, tip(&rpc)).unwrap();
    let ser = serialize_exit_tx(&exit_desc, &pkg_b, &holder_b_secret(), &b_spk, &b_spk).unwrap();
    assert_eq!(ser.payout_sats + ser.anchor_sats + ser.fee_sats, DENOM);
    // Pre-broadcast audit: strict inverse parse (production).
    let parsed = parse_exit_transaction(&ser.tx).unwrap();
    assert_eq!(parsed.vault_outpoint, op_b);
    ev.log(format!(
        "exit_built txid={} payout={} anchor={} fee={} vsize={} locktime={} sequence={:#010x}",
        ser.txid_hex, ser.payout_sats, ser.anchor_sats, ser.fee_sats, ser.vsize, exit_desc.locktime, exit_desc.sequence
    ));

    // THE signet-policy gate: accepted as broadcast, no fix-ups.
    let exit_hex = mastercoin_wire::hex::encode(&ser.raw);
    let accepted = call(&rpc, "testmempoolaccept", &format!(r#"[["{exit_hex}"]]"#));
    assert!(accepted.contains("\"allowed\":true"), "exit NOT signet-mempool-accepted: {accepted}");
    ev.log("exit_mempool_accepted=true (signet policy, as-built bytes)".to_string());
    let sent = call(&rpc, "sendrawtransaction", &format!(r#"["{exit_hex}"]"#));
    assert!(sent.contains(&ser.txid_hex), "exit broadcast: {sent}");
    let exit_height = wait_tx_confirmed(&rpc, &ser.txid_hex, &mut ev);
    ev.log(format!("exit_confirmed txid={} height={exit_height}", ser.txid_hex));

    // Node-side reconciliation: vault spent, exact payout to B.
    let vault_out = call(&rpc, "gettxout", &format!(r#"["{funding_txid_hex}",1]"#));
    assert!(vault_out.contains("\"result\":null"), "vault-B UTXO must be spent: {vault_out}");
    let pay_out = call(&rpc, "gettxout", &format!(r#"["{}",0]"#, ser.txid_hex));
    assert!(!pay_out.contains("\"result\":null"), "payout output must exist: {pay_out}");
    ev.log(format!("reconcile vaultB_spent=true payout_sats={} (denom {} - fee {} - anchor {})",
        ser.payout_sats, DENOM, ser.fee_sats, ser.anchor_sats));

    // --- Evidence producer + import against the real block ---
    wait_tip(&rpc, exit_height + min_confs - 1, "evidence_depth", &mut ev);
    let scan = scan_block_at_height(&chain, exit_height, &registry, min_confs).unwrap();
    assert_eq!(scan.exits.len(), 1, "scan: {scan:?}");
    let scanned = scan.exits[0].clone();
    assert_eq!(scanned.txid_hex(), ser.txid_hex);
    ev.log(format!(
        "evidence_produced block={} height={} txid={} confs={}",
        scanned.block_hash_hex(), scanned.block_height, scanned.txid_hex(), scanned.confirmations_at_scan
    ));
    assert_eq!(import_scanned_exit(&mut ledger, &registry, &chain, &scanned, min_confs), Ok(true));
    assert!(ledger.is_note_spent(&note));
    assert!(ledger.is_nullifier_spent(&pkg_b.nullifier));
    ev.log("import=ok note_spent=true".to_string());

    // Negative 2: B's second exit — fresh fee (distinct txid)
    // refused by the node (UTXO gone); re-import is DoubleClaim.
    let exit2 = build_unilateral_exit(&pkg_b, fee_rate + 1, tip(&rpc)).unwrap();
    let ser2 = serialize_exit_tx(&exit2, &pkg_b, &holder_b_secret(), &b_spk, &b_spk).unwrap();
    assert_ne!(ser2.txid_hex, ser.txid_hex);
    let hex2 = mastercoin_wire::hex::encode(&ser2.raw);
    let retry = rpc.call_raw("sendrawtransaction", &format!(r#"["{hex2}"]"#));
    assert!(retry.is_err(), "second exit must be refused by node: {retry:?}");
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, min_confs),
        Err(ExitL1Error::ForceExit(ForceExitError::DoubleClaim))
    );
    ev.log(format!("negative2_second_exit node_refused=true double_import=DoubleClaim txid={}", ser2.txid_hex));

    ev.log(format!("DONE total_secs={:.1}", t0.elapsed().as_secs_f64()));
    ev.flush();
}
