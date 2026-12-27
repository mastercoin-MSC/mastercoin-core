//! Phase 2C end-to-end & adversarial tests for Mastercoin Private Perps (#816):
//! - Maxwell privacy-preserving Merkle-Sum solvency tree across N=1..5 accounts
//! - Compact 76-byte Bitcoin Class C `MCPP1` `OP_RETURN` checkpoint (<= 80 bytes)
//! - Zero-tollman wire enforcement (`protocol_fee_bps == 0`)
//! - Live loopback HTTP server `/checkpoint` (admin-auth) & `/force-exit/proof` (owner BIP-340 auth)
//! - Offline `ForceExitRegistry` unilateral Bitcoin L1 escape hatch + adversarial tamper/replay guards

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mastercoin_perps::oracle::DEFAULT_NETWORK_TAG;
use mastercoin_perps::server::{
    owner_force_exit_proof_digest, spawn_loopback_server, PerpEngineState,
};
use mastercoin_perps::solvency::{
    verify_force_exit_proof, ForceExitRegistry, PerpsL1Checkpoint, SolvencyTree,
    DEFAULT_FORCE_EXIT_HALT_BLOCKS, PERPS_CHECKPOINT_WIRE_BYTES,
};
use mastercoin_perps::{
    MarketParams, PerpMarket, Side, TimeInForce, INSURANCE_BACKSTOP_ACCOUNT, SCALE,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::hex::{decode as hex_decode, encode as hex_encode};
use mastercoin_wire::Network;

fn test_sk(seed: u8) -> SecretKey {
    let mut bytes = [0u8; 32];
    bytes[0] = 0x22;
    bytes[31] = seed;
    SecretKey::from_bytes(bytes, Network::Mainnet).expect("valid sk")
}

fn btc_perp_params() -> MarketParams {
    MarketParams {
        symbol: "BTC-USD-PERP".to_string(),
        initial_margin_bps: 1_000,
        maintenance_margin_bps: 500,
        tick_size: 100_000_000,
        lot_size: 1_000_000,
    }
}

fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &str,
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect perps server");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write req");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read resp");
    let (hdr, b) = resp.split_once("\r\n\r\n").expect("valid http response");
    let status = hdr
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, b.to_string())
}

#[test]
fn solvency_merkle_sum_tree_l1_checkpoint_and_unilateral_force_exit_across_odd_and_even_sizes() {
    let mark0 = 100_000 * SCALE as u64;
    let mut market = PerpMarket::new(btc_perp_params(), mark0).unwrap();

    // 5 accounts (non-power-of-two) exercising odd-node RFC 9162 promotion + active positions + funding.
    let accts: Vec<[u8; 32]> = (1u8..=5).map(|i| test_sk(i).xonly_pubkey()).collect();
    for &a in &accts {
        market.deposit_collateral(a, 50_000 * SCALE).unwrap();
    }
    market.fund_insurance(10_000 * SCALE).unwrap();

    // Alice (accts[0]) goes +1.0 BTC long vs Bob (accts[1]) -1.0 BTC short at $100k
    market
        .place_order(accts[1], Side::Sell, mark0, SCALE as u64, TimeInForce::Gtc, false)
        .unwrap();
    let (_oid, fills) = market
        .place_order(accts[0], Side::Buy, mark0, SCALE as u64, TimeInForce::Ioc, false)
        .unwrap();
    assert_eq!(fills.len(), 1);

    // Carol (accts[2]) goes +0.5 BTC long vs Dave (accts[3]) -0.5 BTC short at $100k
    market
        .place_order(accts[3], Side::Sell, mark0, (SCALE / 2) as u64, TimeInForce::Gtc, false)
        .unwrap();
    market
        .place_order(accts[2], Side::Buy, mark0, (SCALE / 2) as u64, TimeInForce::Ioc, false)
        .unwrap();

    // Mark moves +$4,000 -> Alice +$4k, Bob -$4k, Carol +$2k, Dave -$2k, Erin flat $50k
    let mark1 = 104_000 * SCALE as u64;
    market.update_mark_price(mark1).unwrap();
    market.apply_funding(5).unwrap(); // 5 bps funding tick (zero-sum)

    // Build Phase 2C SolvencyTree & compact 76-byte Bitcoin L1 OP_RETURN checkpoint
    let tree1 = SolvencyTree::build(&market, 1).expect("build epoch 1 solvency tree");
    assert_eq!(tree1.checkpoint.account_count, 5);
    assert_eq!(tree1.checkpoint.protocol_fee_bps, 0);
    assert_eq!(tree1.root.sum_position, 0);
    assert!(tree1.root.sum_equity <= tree1.checkpoint.vault_reserves_atomic as u128);

    // Encode/decode 76-byte MCPP1 payload (<= 80-byte standard Bitcoin OP_RETURN!)
    let wire = tree1.checkpoint.encode().expect("encode MCPP1");
    assert_eq!(wire.len(), PERPS_CHECKPOINT_WIRE_BYTES);
    assert!(wire.len() <= 80, "must fit standard 80-byte Bitcoin OP_RETURN");
    assert_eq!(&wire[..5], b"MCPP1");
    let decoded = PerpsL1Checkpoint::decode(&wire).expect("decode MCPP1");
    assert_eq!(decoded, tree1.checkpoint);

    // Privacy check: epoch 2 produces completely distinct salted leaf hashes and state root.
    let tree2 = SolvencyTree::build(&market, 2).expect("build epoch 2 solvency tree");
    assert_ne!(tree1.checkpoint.state_root, tree2.checkpoint.state_root);
    assert_ne!(tree1.leaves[0].leaf_salt, tree2.leaves[0].leaf_salt);

    // Simulate engine halt at Bitcoin L1 height 900_000: every single trader can unilaterally force-exit!
    let anchor_h = 900_000u64;
    let mut registry =
        ForceExitRegistry::new(decoded, anchor_h, DEFAULT_FORCE_EXIT_HALT_BLOCKS).unwrap();

    let mut total_paid = 0u64;
    for &acct in &accts {
        let proof = tree1.generate_force_exit_proof(&acct).expect("generate proof");

        // Premature exit BEFORE halt window matures MUST fail closed!
        let early_err = registry
            .execute_force_exit(&proof, anchor_h + DEFAULT_FORCE_EXIT_HALT_BLOCKS - 1)
            .expect_err("premature force-exit before halt window must fail");
        assert!(early_err.contains("timelock not matured"), "got: {early_err}");

        // Matured exit succeeds with exact mark-to-market equity!
        let (payout, nullifier) = registry
            .execute_force_exit(&proof, anchor_h + DEFAULT_FORCE_EXIT_HALT_BLOCKS)
            .expect("matured unilateral force-exit must succeed");
        let expected_eq = market.account_equity(&acct).unwrap() as u64;
        assert_eq!(payout, expected_eq);
        assert!(registry.is_nullifier_spent(&nullifier));
        total_paid = total_paid.checked_add(payout).unwrap();

        // Double-exit replay MUST fail closed!
        let replay_err = registry
            .execute_force_exit(&proof, anchor_h + DEFAULT_FORCE_EXIT_HALT_BLOCKS + 10)
            .expect_err("double force-exit replay must be refused");
        assert!(replay_err.contains("already spent"), "got: {replay_err}");
    }

    assert_eq!(total_paid as u128, tree1.root.sum_equity);
    // Remaining reserves equal the untouched insurance fund (10,000 * SCALE).
    assert_eq!(
        registry.remaining_vault_reserves_atomic as i128,
        market.insurance_fund
    );
}

#[test]
fn adversarial_force_exit_forgeries_and_mcpp1_wire_tampering_fail_closed() {
    let mark = 100_000 * SCALE as u64;
    let mut market = PerpMarket::new(btc_perp_params(), mark).unwrap();
    let alice = test_sk(31).xonly_pubkey();
    let bob = test_sk(32).xonly_pubkey();
    market.deposit_collateral(alice, 20_000 * SCALE).unwrap();
    market.deposit_collateral(bob, 20_000 * SCALE).unwrap();
    market.fund_insurance(5_000 * SCALE).unwrap();

    let tree = SolvencyTree::build(&market, 1).unwrap();
    let base_proof = tree.generate_force_exit_proof(&alice).unwrap();
    let anchor_h = 850_000u64;
    let mature_h = anchor_h + DEFAULT_FORCE_EXIT_HALT_BLOCKS;

    // 1. Inflating claimable_atomic by +1 sat MUST fail closed.
    let mut p_claim_inflated = base_proof.clone();
    p_claim_inflated.claimable_atomic += 1;
    assert!(verify_force_exit_proof(&p_claim_inflated, anchor_h, mature_h, DEFAULT_FORCE_EXIT_HALT_BLOCKS).is_err());

    // 2. Inflating leaf.equity + claimable_atomic by +1 sat MUST fail independent equity recomputation.
    let mut p_eq_inflated = base_proof.clone();
    p_eq_inflated.leaf.equity += 1;
    p_eq_inflated.claimable_atomic += 1;
    assert!(verify_force_exit_proof(&p_eq_inflated, anchor_h, mature_h, DEFAULT_FORCE_EXIT_HALT_BLOCKS).is_err());

    // 3. Inflating leaf.collateral + net_balance + equity + claimable by +1 sat MUST fail Merkle root check.
    let mut p_col_inflated = base_proof.clone();
    p_col_inflated.leaf.collateral += 1;
    p_col_inflated.leaf.net_balance += 1;
    p_col_inflated.leaf.equity += 1;
    p_col_inflated.claimable_atomic += 1;
    let root_err = verify_force_exit_proof(&p_col_inflated, anchor_h, mature_h, DEFAULT_FORCE_EXIT_HALT_BLOCKS)
        .expect_err("forged collateral must fail Merkle root check");
    assert!(root_err.contains("root mismatch"), "got: {root_err}");

    // 4. Tampering sibling sum or sibling hash MUST fail Merkle root check.
    let mut p_sib_tamper = base_proof.clone();
    p_sib_tamper.proof_steps[0].sibling_sum_equity += 1;
    assert!(verify_force_exit_proof(&p_sib_tamper, anchor_h, mature_h, DEFAULT_FORCE_EXIT_HALT_BLOCKS).is_err());

    // 5. Reserved INSURANCE_BACKSTOP_ACCOUNT can never generate or verify a force-exit proof.
    assert!(tree.generate_force_exit_proof(&INSURANCE_BACKSTOP_ACCOUNT).is_err());
    let mut p_backstop = base_proof.clone();
    p_backstop.leaf.account_id = INSURANCE_BACKSTOP_ACCOUNT;
    let backstop_err = verify_force_exit_proof(&p_backstop, anchor_h, mature_h, DEFAULT_FORCE_EXIT_HALT_BLOCKS)
        .expect_err("backstop account must be refused");
    assert!(backstop_err.contains("INSURANCE_BACKSTOP_ACCOUNT"), "got: {backstop_err}");

    // 6. MCPP1 wire tampering: non-zero protocol_fee_bps (Zero-Tollman violation), bad magic, bad version, bad len.
    let good_wire = tree.checkpoint.encode().unwrap();
    let mut bad_fee = good_wire;
    bad_fee[75] = 1; // protocol_fee_bps = 1 != 0
    assert!(
        PerpsL1Checkpoint::decode(&bad_fee)
            .unwrap_err()
            .contains("zero-tollman")
    );
    let mut bad_magic = good_wire;
    bad_magic[0] = b'X';
    assert!(PerpsL1Checkpoint::decode(&bad_magic).is_err());
    let mut bad_ver = good_wire;
    bad_ver[5] = 9;
    assert!(PerpsL1Checkpoint::decode(&bad_ver).is_err());
    assert!(PerpsL1Checkpoint::decode(&good_wire[..75]).is_err());
}

#[test]
fn live_http_checkpoint_and_owner_signed_force_exit_proof_e2e() {
    let alice_sk = test_sk(41);
    let bob_sk = test_sk(42);
    let session_sk = test_sk(43);
    let alice = alice_sk.xonly_pubkey();
    let bob = bob_sk.xonly_pubkey();
    let alice_hex = hex_encode(&alice);
    let bob_hex = hex_encode(&bob);
    let session_hex = hex_encode(&session_sk.xonly_pubkey());
    let admin_tok = "perps-2c-admin-secret-token";
    let admin_hdr = format!("X-Perps-Admin: Bearer {admin_tok}\r\n");

    let mark = 100_000 * SCALE as u64;
    let mut market = PerpMarket::new(btc_perp_params(), mark).unwrap();
    market.deposit_collateral(alice, 30_000 * SCALE).unwrap();
    market.deposit_collateral(bob, 30_000 * SCALE).unwrap();
    market.fund_insurance(5_000 * SCALE).unwrap();

    let state = Arc::new(Mutex::new(
        PerpEngineState::new(market, None, true).with_admin_token(admin_tok),
    ));
    let srv = spawn_loopback_server("127.0.0.1:0".parse().unwrap(), state.clone()).unwrap();
    let addr = srv.local_addr();

    // 1. GET /checkpoint before any publish returns 404
    let (st, _) = http_req(addr, "GET", "/checkpoint", "", "");
    assert_eq!(st, 404);

    // 2. Unauthenticated POST /checkpoint fails closed (401)
    let (st, _) = http_req(addr, "POST", "/checkpoint", "", "{}");
    assert_eq!(st, 401);

    // 3. Admin-authenticated POST /checkpoint publishes epoch 1 (76-byte MCPP1 OP_RETURN)
    let (st, cp_body) = http_req(addr, "POST", "/checkpoint", &admin_hdr, "{}");
    assert_eq!(st, 200, "cp_body: {cp_body}");
    assert!(cp_body.contains("\"epoch\":1"), "got: {cp_body}");
    assert!(cp_body.contains("\"protocol_fee_bps\":0"), "got: {cp_body}");
    assert!(cp_body.contains("\"op_return_bytes\":76"), "got: {cp_body}");
    assert!(cp_body.contains("\"account_count\":2"), "got: {cp_body}");

    // Extract op_return_hex and verify it decodes as a valid 76-byte MCPP1 checkpoint!
    let marker = "\"op_return_hex\":\"";
    let p = cp_body.find(marker).expect("op_return_hex present") + marker.len();
    let op_hex = &cp_body[p..p + 152];
    let op_bytes = hex_decode(op_hex).expect("valid 76-byte hex");
    let decoded_cp = PerpsL1Checkpoint::decode(&op_bytes).expect("valid MCPP1 checkpoint");
    assert_eq!(decoded_cp.epoch, 1);

    // 4. GET /checkpoint now returns the same public checkpoint (no user balances exposed!)
    let (st, get_body) = http_req(addr, "GET", "/checkpoint", "", "");
    assert_eq!(st, 200);
    assert_eq!(get_body, cp_body);
    assert!(!get_body.contains(&alice_hex));
    assert!(!get_body.contains(&bob_hex));

    // 5. Privacy guard: trade-only session key CANNOT fetch /force-exit/proof (403)
    let (st, sess_body) = http_req(
        addr,
        "POST",
        "/force-exit/proof",
        "",
        &format!(
            "{{\"account_hex\":\"{alice_hex}\",\"session_key_hex\":\"{session_hex}\",\"epoch\":1,\"nonce\":1,\"owner_sig_hex\":\"{}\"}}",
            "00".repeat(64)
        ),
    );
    assert_eq!(st, 403, "got: {sess_body}");

    // 6. Privacy guard: Bob signing for Alice's account fails closed (403)
    let d_alice = owner_force_exit_proof_digest(DEFAULT_NETWORK_TAG, "BTC-USD-PERP", &alice, 1, 1);
    let bad_sig_by_bob = hex_encode(&bob_sk.sign_bip340(&d_alice).unwrap());
    let (st, _) = http_req(
        addr,
        "POST",
        "/force-exit/proof",
        "",
        &format!(
            "{{\"account_hex\":\"{alice_hex}\",\"epoch\":1,\"nonce\":1,\"owner_sig_hex\":\"{bad_sig_by_bob}\"}}"
        ),
    );
    assert_eq!(st, 403, "Bob must never be able to enumerate Alice's private force-exit proof");

    // 7. Owner-signed request by Alice returns her verified proof, and nonce replay returns 403!
    let good_sig_alice = hex_encode(&alice_sk.sign_bip340(&d_alice).unwrap());
    let req_alice = format!(
        "{{\"account_hex\":\"{alice_hex}\",\"epoch\":1,\"nonce\":1,\"owner_sig_hex\":\"{good_sig_alice}\"}}"
    );
    let (st, proof_body) = http_req(addr, "POST", "/force-exit/proof", "", &req_alice);
    assert_eq!(st, 200, "proof_body: {proof_body}");
    assert!(proof_body.contains(&format!("\"claimable_atomic\":{}", 30_000 * SCALE)));
    assert!(proof_body.contains("\"proof_steps\":[{"));

    let (st_replay, _) = http_req(addr, "POST", "/force-exit/proof", "", &req_alice);
    assert_eq!(st_replay, 403, "owner nonce replay must fail closed");

    srv.shutdown();
}

#[test]
fn test_adversarial_secret_salt_blinding_floor_division_and_conservation_check() {
    use mastercoin_perps::solvency::{
        compute_leaf_equity_at_mark, ForceExitProof, ForceExitStep, SolvencyLeaf,
    };

    // 1. Asymmetric zero-sum market: two -1_000_000 shorts vs one +2_000_000 long,
    //    insurance_fund == 0, and mark_price not divisible by 100 (previously caused +1
    //    truncating-division drift DoS in SolvencyTree::build!).
    let entry_px = 100_000 * (SCALE as u64);
    let mut market = PerpMarket::new(btc_perp_params(), entry_px).unwrap();
    let alice = test_sk(11).xonly_pubkey();
    let bob = test_sk(12).xonly_pubkey();
    let carol = test_sk(13).xonly_pubkey();
    market.deposit_collateral(alice, 50_000 * SCALE).unwrap();
    market.deposit_collateral(bob, 50_000 * SCALE).unwrap();
    market.deposit_collateral(carol, 50_000 * SCALE).unwrap();

    // Bob and Carol each sell 1_000_000 (0.01 BTC); Alice buys 2_000_000 (0.02 BTC)
    market
        .place_order(bob, Side::Sell, entry_px, 1_000_000, TimeInForce::Gtc, false)
        .unwrap();
    market
        .place_order(carol, Side::Sell, entry_px, 1_000_000, TimeInForce::Gtc, false)
        .unwrap();
    let (_oid, fills) = market
        .place_order(alice, Side::Buy, entry_px, 2_000_000, TimeInForce::Ioc, false)
        .unwrap();
    assert_eq!(fills.len(), 2);

    // Move mark_price to non-divisible 100_000 * SCALE + 50 with insurance_fund == 0
    market.update_mark_price(entry_px + 50).unwrap();
    assert_eq!(market.insurance_fund, 0);

    // Build twice with fresh OS CSPRNG secrets: both MUST succeed (no rounding-drift DoS)
    // and MUST produce distinct leaf_salts and roots!
    let tree1 = SolvencyTree::build(&market, 1).expect("floor division prevents rounding drift DoS");
    let tree2 = SolvencyTree::build(&market, 1).expect("second CSPRNG build succeeds");
    assert_ne!(
        tree1.checkpoint.state_root, tree2.checkpoint.state_root,
        "CSPRNG per-epoch blinding must prevent publicly recomputable deterministic roots"
    );
    assert_ne!(
        tree1.leaves[0].leaf_salt, tree2.leaves[0].leaf_salt,
        "CSPRNG leaf_salt must differ across independent builds"
    );
    assert!(
        SolvencyTree::build_with_secret_salt(&market, 1, &[0u8; 32]).is_err(),
        "all-zero blinding secret must fail closed"
    );

    // 2. All accounts verify offline against both CSPRNG builds, and per-epoch CSPRNG
    //    Fisher-Yates leaf permutation breaks deterministic lexical BTreeMap neighbor order!
    for tree in [&tree1, &tree2] {
        for acct in [alice, bob, carol] {
            let proof = tree.generate_force_exit_proof(&acct).unwrap();
            let (payout, _) = verify_force_exit_proof(
                &proof,
                900_000,
                900_000 + DEFAULT_FORCE_EXIT_HALT_BLOCKS,
                DEFAULT_FORCE_EXIT_HALT_BLOCKS,
            )
            .expect("verified offline force-exit proof");
            assert!(payout > 0);
        }
    }

    // Verify with an 8-account market that leaves are permuted away from lexical BTreeMap
    // order and vary across epochs/secrets (no deterministic neighbor correlation).
    let mut perm_market = PerpMarket::new(btc_perp_params(), entry_px).unwrap();
    let mut sorted_accts = Vec::new();
    for i in 1u8..=8u8 {
        let acct = [i; 32];
        perm_market
            .deposit_collateral(acct, 1_000_000 * (i as i128))
            .unwrap();
        sorted_accts.push(acct);
    }
    let det_a = SolvencyTree::build_with_secret_salt(&perm_market, 1, &[0x11u8; 32]).unwrap();
    let det_b = SolvencyTree::build_with_secret_salt(&perm_market, 2, &[0x22u8; 32]).unwrap();
    let order_a: Vec<[u8; 32]> = det_a.leaves.iter().map(|l| l.account_id).collect();
    let order_b: Vec<[u8; 32]> = det_b.leaves.iter().map(|l| l.account_id).collect();
    assert_ne!(order_a, sorted_accts, "leaves must not stay in lexical BTreeMap order");
    assert_ne!(order_b, sorted_accts, "leaves must not stay in lexical BTreeMap order");
    assert_ne!(order_a, order_b, "distinct epoch secrets must produce distinct leaf permutations");
    for acct in &sorted_accts {
        let proof = det_a.generate_force_exit_proof(acct).unwrap();
        verify_force_exit_proof(
            &proof,
            900_000,
            900_000 + DEFAULT_FORCE_EXIT_HALT_BLOCKS,
            DEFAULT_FORCE_EXIT_HALT_BLOCKS,
        )
        .expect("permuted leaf force-exit proof must verify offline");
    }

    // 3. Offline verifier MUST reject a forged proof whose root sum_net_balance + insurance_fund
    //    does NOT equal checkpoint.vault_reserves_atomic (even if root hash & sum_position == 0 match)!
    let fake_acct = [0x44u8; 32];
    let col = 10_000i128;
    let eq = compute_leaf_equity_at_mark(col, 0, 0, entry_px).unwrap() as u128;
    let fake_leaf = SolvencyLeaf {
        account_id: fake_acct,
        collateral: col,
        position_size: 0,
        open_notional: 0,
        net_balance: col,
        equity: eq,
        leaf_salt: [0x99u8; 32],
    };
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MC_PERPS_SUM_LEAF_V1");
    pre.extend_from_slice(&fake_leaf.account_id);
    pre.extend_from_slice(&fake_leaf.leaf_salt);
    pre.extend_from_slice(&fake_leaf.collateral.to_be_bytes());
    pre.extend_from_slice(&fake_leaf.position_size.to_be_bytes());
    pre.extend_from_slice(&fake_leaf.open_notional.to_be_bytes());
    pre.extend_from_slice(&fake_leaf.net_balance.to_be_bytes());
    pre.extend_from_slice(&fake_leaf.equity.to_be_bytes());
    let leaf_hash = mastercoin_wire::hash::sha256(&pre);
    let forged = ForceExitProof {
        checkpoint: PerpsL1Checkpoint {
            epoch: 1,
            state_root: leaf_hash,
            mark_price: entry_px,
            vault_reserves_atomic: 20_000,
            insurance_fund_atomic: 0,
            account_count: 1,
            protocol_fee_bps: 0,
        },
        leaf: fake_leaf,
        proof_steps: Vec::<ForceExitStep>::new(),
        claimable_atomic: 10_000,
    };
    let err = verify_force_exit_proof(
        &forged,
        900_000,
        900_000 + DEFAULT_FORCE_EXIT_HALT_BLOCKS,
        DEFAULT_FORCE_EXIT_HALT_BLOCKS,
    )
    .expect_err("offline verifier must reject sum_net_balance conservation mismatch");
    assert!(err.contains("conservation mismatch"), "got: {err}");
}
