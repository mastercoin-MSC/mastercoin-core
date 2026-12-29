//! E2E & adversarial tests for the `MCPP1` Mastercoin Private Perps Bitcoin L1
//! Solvency Checkpoint Indexer & Unilateral Force-Exit Halt Monitor (#816).

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use mastercoin_indexer::{
    dispatch_jsonrpc, DecodedMcpp1Checkpoint, OmniState, ParsedOmniTx, ReorgSafeIndexer,
    DEFAULT_PERPS_HALT_BLOCKS, MCPP1_WIRE_BYTES,
};
use mastercoin_wire::{Network, OmniPayload};

fn make_anydata_tx(txid: &str, sender: &str, data: Vec<u8>) -> ParsedOmniTx {
    let payload = OmniPayload::AnyData { data: data.clone() };
    ParsedOmniTx {
        txid: txid.to_string(),
        sender: sender.to_string(),
        reference: None,
        stm_outputs: BTreeMap::new(),
        payload,
        raw_payload: data,
        fee_paid: 0,
    }
}

fn sample_cp(epoch: u64, root_byte: u8) -> DecodedMcpp1Checkpoint {
    DecodedMcpp1Checkpoint {
        epoch,
        state_root: [root_byte; 32],
        mark_price: 95_000_000_000,
        vault_reserves_atomic: 10_000_000_000,
        insurance_fund_atomic: 500_000_000,
        account_count: 42,
        protocol_fee_bps: 0,
    }
}

fn call_rpc(idx: &Arc<RwLock<ReorgSafeIndexer>>, body: &str) -> (u16, String) {
    dispatch_jsonrpc(body, idx, None)
}

#[test]
fn mcpp1_checkpoint_indexing_halt_arming_equivocation_and_reorg_e2e() {
    let op = "bcrt1qperpsoperator000000000000000000000001";
    let idx = Arc::new(RwLock::new(ReorgSafeIndexer::new(Network::Regtest, 32)));

    let baseline_state_hash = idx.read().unwrap().state.state_hash();

    // 1. Anchor epoch 1 at block 100
    let cp1 = sample_cp(1, 0xaa);
    let raw1 = cp1.encode().unwrap();
    assert_eq!(raw1.len(), MCPP1_WIRE_BYTES);
    idx.write().unwrap().connect_block_with_time(
        100,
        "blk100".to_string(),
        1_700_000_000,
        &[make_anydata_tx("tx_cp1", op, raw1.to_vec())],
    );

    // Zero L1 consensus impact check: perps_checkpoints is excluded from consensus state_hash.
    assert_ne!(idx.read().unwrap().state.state_hash(), baseline_state_hash);
    let mut control = ReorgSafeIndexer::new(Network::Regtest, 32);
    control.connect_block_with_time(
        100,
        "blk100".to_string(),
        1_700_000_000,
        &[make_anydata_tx("tx_cp1", op, b"non-mcpp1-data".to_vec())],
    );
    assert_eq!(
        idx.read().unwrap().state.state_hash(),
        control.state.state_hash(),
        "MCPP1 indexing must never alter L1 Omni consensus state_hash"
    );

    // 2. Duplicate re-broadcast of identical epoch 1 increments duplicate_deliveries, NOT equivocation
    idx.write().unwrap().connect_block_with_time(
        101,
        "blk101".to_string(),
        1_700_000_600,
        &[make_anydata_tx("tx_cp1_dup", op, raw1.to_vec())],
    );
    let (code, resp) = call_rpc(
        &idx,
        &format!(r#"{{"id":1,"method":"omni_getperpscheckpoint","params":["{op}",1]}}"#),
    );
    assert_eq!(code, 200);
    assert!(resp.contains(r#""found":true"#), "resp={resp}");
    assert!(resp.contains(r#""equivocated":false"#), "resp={resp}");
    assert!(resp.contains(r#""duplicatedeliveries":1"#), "resp={resp}");
    assert!(resp.contains(r#""protocolfeebps":0"#), "resp={resp}");

    // 3. Healthy halt status before 144 blocks elapse
    let (code, st_ok) = call_rpc(
        &idx,
        &format!(r#"{{"id":2,"method":"omni_getperpshaltstatus","params":["{op}"]}}"#),
    );
    assert_eq!(code, 200);
    assert!(st_ok.contains(r#""forceexitarmed":false"#), "st_ok={st_ok}");
    assert!(st_ok.contains(&format!(r#""haltblocks":{DEFAULT_PERPS_HALT_BLOCKS}"#)));

    // 4. Advance tip past custom halt window (10 blocks) -> force_exit_armed flips TRUE!
    for h in 102..=110 {
        idx.write().unwrap().connect_block_with_time(
            h,
            format!("blk{h}"),
            1_700_000_000 + (h as u64) * 600,
            &[],
        );
    }
    let (code, st_halted) = call_rpc(
        &idx,
        &format!(r#"{{"id":3,"method":"omni_getperpshaltstatus","params":["{op}",10]}}"#),
    );
    assert_eq!(code, 200);
    assert!(st_halted.contains(r#""forceexitarmed":true"#), "st_halted={st_halted}");
    assert!(st_halted.contains(r#""blockssincecheckpoint":10"#), "st_halted={st_halted}");

    // 5. Operator anchors epoch 2 at block 111 -> healthy again!
    let cp2 = sample_cp(2, 0xbb);
    idx.write().unwrap().connect_block_with_time(
        111,
        "blk111".to_string(),
        1_700_070_000,
        &[make_anydata_tx("tx_cp2", op, cp2.encode().unwrap().to_vec())],
    );
    let (_, st_recovered) = call_rpc(
        &idx,
        &format!(r#"{{"id":4,"method":"omni_getperpshaltstatus","params":["{op}",10]}}"#),
    );
    assert!(st_recovered.contains(r#""forceexitarmed":false"#), "st_recovered={st_recovered}");
    assert!(st_recovered.contains(r#""epoch":2"#), "st_recovered={st_recovered}");

    // 6. Operator equivocates on epoch 2 at block 112 using UPPERCASE Bech32 address
    // -> case normalization catches the split and arms force_exit_armed immediately!
    let cp2_evil = sample_cp(2, 0xee);
    let op_upper = op.to_ascii_uppercase();
    idx.write().unwrap().connect_block_with_time(
        112,
        "blk112_evil".to_string(),
        1_700_070_600,
        &[make_anydata_tx("tx_cp2_evil", &op_upper, cp2_evil.encode().unwrap().to_vec())],
    );
    let (_, st_eq) = call_rpc(
        &idx,
        &format!(r#"{{"id":5,"method":"omni_getperpshaltstatus","params":["{op}",144]}}"#),
    );
    assert!(st_eq.contains(r#""equivocated":true"#), "st_eq={st_eq}");
    assert!(st_eq.contains(r#""forceexitarmed":true"#), "st_eq={st_eq}");
    assert!(st_eq.contains(r#""equivocatedepochs":[2]"#), "st_eq={st_eq}");

    // 7. Reorg block 112 away -> equivocation vanishes and operator returns to healthy!
    idx.write().unwrap().rollback_to_before(112).expect("rollback block 112");
    let (_, st_post_reorg) = call_rpc(
        &idx,
        &format!(r#"{{"id":6,"method":"omni_getperpshaltstatus","params":["{op}",144]}}"#),
    );
    assert!(st_post_reorg.contains(r#""equivocated":false"#), "st_post_reorg={st_post_reorg}");
    assert!(st_post_reorg.contains(r#""forceexitarmed":false"#), "st_post_reorg={st_post_reorg}");

    // 8. omni_listperpscheckpoints returns epochs 1 and 2
    let (code, list_resp) = call_rpc(
        &idx,
        &format!(r#"{{"id":7,"method":"omni_listperpscheckpoints","params":["{op}"]}}"#),
    );
    assert_eq!(code, 200);
    assert!(list_resp.contains(&"aa".repeat(32)));
    assert!(list_resp.contains(&"bb".repeat(32)));
}

#[test]
fn mcpp1_rejects_zero_tollman_violation_insolvency_and_exodus_sender() {
    let op = "bcrt1qperpsoperator000000000000000000000002";
    let idx = Arc::new(RwLock::new(ReorgSafeIndexer::new(Network::Regtest, 8)));

    // 1. Non-zero protocol_fee_bps (violates zero-tollman invariant)
    let mut bad_fee = sample_cp(1, 0x11).encode().unwrap();
    bad_fee[74..76].copy_from_slice(&5u16.to_be_bytes());
    assert!(DecodedMcpp1Checkpoint::decode(&bad_fee).is_err());

    // 2. insurance_fund_atomic > vault_reserves_atomic
    let mut bad_ins = sample_cp(2, 0x22).encode().unwrap();
    bad_ins[54..62].copy_from_slice(&100u64.to_be_bytes());
    bad_ins[62..70].copy_from_slice(&200u64.to_be_bytes());
    assert!(DecodedMcpp1Checkpoint::decode(&bad_ins).is_err());

    // 3. Zero state_root & truncated length
    let mut bad_root = sample_cp(3, 0x33).encode().unwrap();
    bad_root[14..46].fill(0);
    assert!(DecodedMcpp1Checkpoint::decode(&bad_root).is_err());
    assert!(DecodedMcpp1Checkpoint::decode(&bad_root[..75]).is_err());

    // 4. Valid checkpoint from ExodusAddress MUST be ignored
    let valid_raw = sample_cp(4, 0x44).encode().unwrap();

    idx.write().unwrap().connect_block_with_time(
        50,
        "blk50".to_string(),
        1_700_000_000,
        &[
            make_anydata_tx("tx_bad_fee", op, bad_fee.to_vec()),
            make_anydata_tx("tx_bad_ins", op, bad_ins.to_vec()),
            make_anydata_tx("tx_bad_root", op, bad_root.to_vec()),
            make_anydata_tx(
                "tx_exodus",
                "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
                valid_raw.to_vec(),
            ),
        ],
    );

    {
        let g = idx.read().unwrap();
        assert!(g.state.perps_checkpoints.checkpoints.is_empty());
        assert_eq!(g.state.perps_checkpoints.ignored_invalid_mcpp1, 4);
    }

    // RPC parameter validation rejects epoch=0 and halt_blocks=0
    let (c1, _) = call_rpc(
        &idx,
        &format!(r#"{{"id":10,"method":"omni_getperpscheckpoint","params":["{op}",0]}}"#),
    );
    assert_eq!(c1, 500);
    let (c2, _) = call_rpc(
        &idx,
        &format!(r#"{{"id":11,"method":"omni_getperpshaltstatus","params":["{op}",0]}}"#),
    );
    assert_eq!(c2, 500);
}
