//! End-to-end & adversarial tests for Phase 3 Guardian-Reversible Savings
//! (`FEATURE_SAVINGS = 23`, Types 10, 11, 0 v1) and Rate-Limited Addresses
//! (`FEATURE_RATELIMIT = 24`, Types 12, 14) per A12-decided specifications.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use mastercoin_indexer::{
    dispatch_jsonrpc, OmniState, ParsedOmniTx, ReorgSafeIndexer, FEATURE_RATELIMIT,
    FEATURE_SAVINGS, MAX_PENDING_SENDS_PER_ADDRESS,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::payload::{txid_from_display_hex, SavingsMarkSubaction};
use mastercoin_wire::{Address, Network, OmniPayload};

fn addr(seed: u8, net: Network) -> String {
    let mut pk = [seed; 33];
    pk[0] = 0x02;
    Address::p2wpkh_from_pubkey(&pk, net).encode()
}

fn txid_hex(tag: u32) -> String {
    format!("{:064x}", tag)
}

fn make_tx(txid: &str, sender: &str, reference: Option<&str>, payload: OmniPayload) -> ParsedOmniTx {
    let raw_payload = payload.encode();
    ParsedOmniTx {
        txid: txid.to_string(),
        sender: sender.to_string(),
        reference: reference.map(|s| s.to_string()),
        stm_outputs: BTreeMap::new(),
        payload,
        raw_payload,
        fee_paid: 1_000,
    }
}

fn rpc_call(state: &OmniState, method: &str, params_json: &str) -> (u16, String) {
    let shared = Arc::new(RwLock::new(ReorgSafeIndexer::from_state(state.clone(), 4)));
    let body = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\",\"params\":{}}}",
        method, params_json
    );
    dispatch_jsonrpc(&body, &shared, None)
}

#[test]
fn inactivity_invariance_state_hash_mscsnap5_and_mscsnap6_tamper_guards() {
    // 1. Default activation heights are None (inactive) on Mainnet, Testnet, AND Regtest.
    for net in [Network::Mainnet, Network::Testnet, Network::Regtest] {
        let st = OmniState::new(net);
        assert!(!st.feature_active(FEATURE_SAVINGS, 0));
        assert!(!st.feature_active(FEATURE_SAVINGS, 10_000_000));
        assert!(!st.feature_active(FEATURE_RATELIMIT, 0));
        assert!(!st.feature_active(FEATURE_RATELIMIT, 10_000_000));
    }

    // 2. While inactive, Types 10, 11, 0 v1, 12, 14 are rejected and snapshot stays MSCSNAP5.
    let mut idx = ReorgSafeIndexer::new(Network::Mainnet, 8);
    let alice = addr(0x11, Network::Mainnet);
    let bob = addr(0x12, Network::Mainnet);
    let base_hash = idx.state.state_hash();
    let base_snap = idx.state.to_snapshot_bytes();
    assert_eq!(&base_snap[..8], b"MSCSNAP5");

    // Legacy omni_getbalance has no savings fields while FEATURE_SAVINGS is inactive.
    let (status, resp) = rpc_call(&idx.state, "omni_getbalance", &format!("[\"{}\", 1]", alice));
    assert_eq!(status, 200);
    assert!(!resp.contains("savings_reserved"));
    assert!(!resp.contains("savings_incoming_pending"));

    let txs = vec![
        make_tx(
            &txid_hex(1),
            &alice,
            Some(&bob),
            OmniPayload::SavingsMark {
                subaction: SavingsMarkSubaction::SetOrTighten,
                window_blocks: 144,
            },
        ),
        make_tx(
            &txid_hex(2),
            &alice,
            Some(&bob),
            OmniPayload::SimpleSendReversible {
                property_id: 1,
                amount: 10,
                window_blocks: 6,
            },
        ),
        make_tx(
            &txid_hex(3),
            &alice,
            None,
            OmniPayload::RateLimitMark {
                property_id: 1,
                cap: 100,
                window_blocks: 6,
                removal_delay: 144,
            },
        ),
        make_tx(
            &txid_hex(4),
            &alice,
            None,
            OmniPayload::RateLimitRemove { property_id: 1 },
        ),
    ];
    for tx in &txs {
        let res = idx.state.apply_tx(tx, 800_000);
        assert!(!res.valid, "must reject while feature inactive: {:?}", tx.payload);
    }
    assert_eq!(idx.state.state_hash(), base_hash);
    assert_eq!(&idx.state.to_snapshot_bytes()[..8], b"MSCSNAP5");
    assert_eq!(
        OmniState::from_snapshot_bytes(&base_snap).unwrap(),
        OmniState::new(Network::Mainnet)
    );

    // 3. When active & populated, snapshot emits MSCSNAP6, round-trips bit-exactly,
    //    and rejects corrupted SAVINGS_RESERVE sum invariants.
    let mut reg = ReorgSafeIndexer::new(Network::Regtest, 8);
    let s = addr(0x21, Network::Regtest);
    let g = addr(0x22, Network::Regtest);
    let r = addr(0x23, Network::Regtest);
    reg.state.activated_features.insert(FEATURE_SAVINGS);
    reg.state.activated_features.insert(FEATURE_RATELIMIT);
    reg.state.credit_exodus_purchase(&s, 10_000_000, 110, 1_700_000_000);

    let res = reg.connect_block(
        111,
        "blk111".into(),
        &[
            make_tx(
                &txid_hex(10),
                &s,
                Some(&g),
                OmniPayload::SavingsMark {
                    subaction: SavingsMarkSubaction::SetOrTighten,
                    window_blocks: 6,
                },
            ),
            make_tx(
                &txid_hex(11),
                &s,
                None,
                OmniPayload::RateLimitMark {
                    property_id: 1,
                    cap: 500_000_000,
                    window_blocks: 6,
                    removal_delay: 5,
                },
            ),
            make_tx(
                &txid_hex(12),
                &s,
                Some(&r),
                OmniPayload::SimpleSend {
                    property_id: 1,
                    amount: 100_000_000,
                },
            ),
        ],
    );
    assert!(res.iter().all(|x| x.valid), "{:?}", res);

    let snap6 = reg.state.to_snapshot_bytes();
    assert_eq!(&snap6[..8], b"MSCSNAP6");
    let reloaded = OmniState::from_snapshot_bytes(&snap6).expect("MSCSNAP6 round-trip");
    assert_eq!(reloaded, reg.state);
    assert_eq!(reloaded.state_hash(), reg.state.state_hash());

    // Tamper savings_reserve in-memory, serialize a mismatched MSCSNAP6 with valid SHA-256,
    // and confirm from_snapshot_bytes rejects the SAVINGS_RESERVE sum invariant violation.
    let mut bad = reg.state.clone();
    bad.savings_reserve.insert((s.clone(), 1), 99_999_999);
    let bad_snap = bad.to_snapshot_bytes();
    let err = OmniState::from_snapshot_bytes(&bad_snap).expect_err("corrupted savings_reserve sum");
    assert!(
        err.contains("savings_reserve sum invariant mismatch"),
        "unexpected error: {}",
        err
    );

    // Tamper rate-limit spent_by_block above cap and verify snapshot loader rejects it.
    let mut bad_rl = reg.state.clone();
    bad_rl
        .rate_limits
        .get_mut(&(s.clone(), 1))
        .unwrap()
        .spent_by_block
        .insert(111, 500_000_001);
    let bad_rl_snap = bad_rl.to_snapshot_bytes();
    assert!(OmniState::from_snapshot_bytes(&bad_rl_snap).is_err());

    // Also verify checksum tamper rejection on MSCSNAP6.
    let mut bitflip = snap6.clone();
    bitflip[20] ^= 0xff;
    let body = &bitflip[..bitflip.len() - 32];
    assert_ne!(sha256(body).as_slice(), &bitflip[bitflip.len() - 32..]);
    assert!(OmniState::from_snapshot_bytes(&bitflip).is_err());
}

#[test]
fn savings_full_lifecycle_interception_clawback_finalize_blocking_sweep_reorg_and_shutdown() {
    let mut idx = ReorgSafeIndexer::new(Network::Regtest, 32);
    let issuer = addr(0x01, Network::Regtest);
    let s = addr(0x02, Network::Regtest);
    let g = addr(0x03, Network::Regtest);
    let g2 = addr(0x04, Network::Regtest);
    let r = addr(0x05, Network::Regtest);
    let recovery = addr(0x06, Network::Regtest);
    let self_user = addr(0x07, Network::Regtest);
    let unmarked = addr(0x08, Network::Regtest);
    let cs_issuer = addr(0x09, Network::Regtest);

    // Activate FEATURE_SAVINGS (23) and FEATURE_RATELIMIT (24) via Type 65534 (regtest notice window 5..=10).
    let act = idx.connect_block(
        101,
        "blk101".into(),
        &[
            make_tx(
                &txid_hex(100),
                &issuer,
                None,
                OmniPayload::ActivateFeature {
                    feature_id: FEATURE_SAVINGS,
                    activation_block: 106,
                    min_client_version: 0,
                },
            ),
            make_tx(
                &txid_hex(101),
                &issuer,
                None,
                OmniPayload::ActivateFeature {
                    feature_id: FEATURE_RATELIMIT,
                    activation_block: 106,
                    min_client_version: 0,
                },
            ),
        ],
    );
    assert!(act.iter().all(|x| x.valid), "{:?}", act);
    assert!(!idx.state.feature_active(FEATURE_SAVINGS, 105));

    // Seed balances and create managed property #3 (freezable), managed NFT #4, and active crowdsale #5.
    idx.state.credit_exodus_purchase(&s, 10_000_000, 102, 1_700_000_000); // 1_000_000_000 MSC
    idx.state.credit_exodus_purchase(&self_user, 5_000_000, 102, 1_700_000_000);
    idx.state.credit_exodus_purchase(&unmarked, 5_000_000, 102, 1_700_000_000);
    let setup = idx.connect_block_with_time(
        106,
        "blk106".into(),
        1_700_000_100,
        &[
            // Property #3: managed fungible with freezing enabled
            make_tx(
                &txid_hex(102),
                &issuer,
                None,
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "Fin".into(),
                    subcategory: "USD".into(),
                    name: "mUSD".into(),
                    url: String::new(),
                    data: String::new(),
                },
            ),
            make_tx(
                &txid_hex(103),
                &issuer,
                None,
                OmniPayload::EnableFreezing { property_id: 3 },
            ),
            make_tx(
                &txid_hex(104),
                &issuer,
                Some(&s),
                OmniPayload::Grant {
                    property_id: 3,
                    amount: 500_000_000,
                    info: String::new(),
                },
            ),
            // Property #4: managed NFT granted to `s`
            make_tx(
                &txid_hex(105),
                &issuer,
                None,
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 5,
                    previous_property_id: 0,
                    category: "Art".into(),
                    subcategory: "NFT".into(),
                    name: "VaultNFT".into(),
                    url: String::new(),
                    data: String::new(),
                },
            ),
            make_tx(
                &txid_hex(106),
                &issuer,
                Some(&s),
                OmniPayload::Grant {
                    property_id: 4,
                    amount: 3,
                    info: "meta".into(),
                },
            ),
            // Property #5: active crowdsale run by `cs_issuer` accepting MSC (#1)
            make_tx(
                &txid_hex(107),
                &cs_issuer,
                None,
                OmniPayload::IssuanceVariable {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "CS".into(),
                    subcategory: "Sale".into(),
                    name: "CrowdToken".into(),
                    url: String::new(),
                    data: String::new(),
                    property_id_desired: 1,
                    amount_per_unit: 100_000_000,
                    deadline: 1_800_000_000,
                    early_bonus: 0,
                    issuer_percentage: 0,
                },
            ),
            // Pre-mark DEx sell offer on `s` (to verify CANCEL is still allowed after marking!)
            make_tx(
                &txid_hex(108),
                &s,
                None,
                OmniPayload::DexSell {
                    property_id: 1,
                    amount_for_sale: 50_000_000,
                    amount_desired: 1_000_000,
                    time_limit: 10,
                    min_fee: 100,
                    sub_action: 1,
                },
            ),
        ],
    );
    assert!(setup.iter().all(|x| x.valid), "{:?}", setup);
    assert!(idx.state.feature_active(FEATURE_SAVINGS, 106));
    assert!(idx.state.feature_active(FEATURE_RATELIMIT, 106));

    // Block 107: Mark `s` with guardian `g` (window = 4) and `self_user` with self-guardian (window = 3).
    let b107 = idx.connect_block_with_time(
        107,
        "blk107".into(),
        1_700_000_200,
        &[
            make_tx(
                &txid_hex(200),
                &s,
                Some(&g),
                OmniPayload::SavingsMark {
                    subaction: SavingsMarkSubaction::SetOrTighten,
                    window_blocks: 4,
                },
            ),
            make_tx(
                &txid_hex(201),
                &self_user,
                None,
                OmniPayload::SavingsMark {
                    subaction: SavingsMarkSubaction::SetOrTighten,
                    window_blocks: 3,
                },
            ),
            // Self-send on marked address must be rejected.
            make_tx(
                &txid_hex(202),
                &s,
                Some(&s),
                OmniPayload::SimpleSend {
                    property_id: 1,
                    amount: 10_000_000,
                },
            ),
            // Type 0 v0 from `s` -> `r` intercepted into SAVINGS_RESERVE (expires at 107 + 4 = 111).
            make_tx(
                &txid_hex(203),
                &s,
                Some(&r),
                OmniPayload::SimpleSend {
                    property_id: 1,
                    amount: 100_000_000,
                },
            ),
            // Type 0 v0 from `s` -> `cs_issuer` intercepted: MUST NOT trigger crowdsale #5!
            make_tx(
                &txid_hex(204),
                &s,
                Some(&cs_issuer),
                OmniPayload::SimpleSend {
                    property_id: 1,
                    amount: 100_000_000,
                },
            ),
            // Type 0 v1 from unmarked address -> `r` (self-reversible, expires at 107 + 2 = 109).
            make_tx(
                &txid_hex(205),
                &unmarked,
                Some(&r),
                OmniPayload::SimpleSendReversible {
                    property_id: 1,
                    amount: 50_000_000,
                    window_blocks: 2,
                },
            ),
            // Type 0 v1 from marked `s` with shorter window (2 < 4) uses max(4, 2) = 4 (expires 111).
            make_tx(
                &txid_hex(206),
                &s,
                Some(&r),
                OmniPayload::SimpleSendReversible {
                    property_id: 1,
                    amount: 25_000_000,
                    window_blocks: 2,
                },
            ),
            // Type 0 v0 from `self_user` -> `r` (self-guardian, expires 107 + 3 = 110).
            make_tx(
                &txid_hex(207),
                &self_user,
                Some(&r),
                OmniPayload::SimpleSend {
                    property_id: 1,
                    amount: 40_000_000,
                },
            ),
        ],
    );
    assert!(b107[0].valid);
    assert!(b107[1].valid);
    assert!(!b107[2].valid, "self-send on savings address must fail");
    assert!(b107[3].valid);
    assert!(b107[4].valid);
    assert!(b107[5].valid);
    assert!(b107[6].valid);
    assert!(b107[7].valid);

    // Crowdsale participation was suppressed for reversible send to cs_issuer!
    assert_eq!(idx.state.balance_of(&s, 5), 0);
    assert_eq!(idx.state.balance_of(&r, 1), 0);
    assert_eq!(idx.state.savings_reserve_of(&s, 1), 225_000_000);
    assert_eq!(
        idx.state.pending_reversible_sends[&txid_hex(206)].expiry_block,
        111
    );
    assert_eq!(
        idx.state.pending_reversible_sends[&txid_hex(205)].guardian,
        unmarked
    );

    // Verify RPCs: omni_getbalance shows savings_reserved & savings_incoming_pending (never in balance!),
    // omni_getsavingsinfo, omni_listpendingsavings.
    let (st_r, body_r) = rpc_call(&idx.state, "omni_getbalance", &format!("[\"{}\", 1]", r));
    assert_eq!(st_r, 200);
    assert!(body_r.contains("\"balance\":\"0.00000000\""), "{}", body_r);
    assert!(
        body_r.contains("\"savings_incoming_pending\":\"2.15000000\""),
        "{}",
        body_r
    );
    let (st_info, body_info) = rpc_call(&idx.state, "omni_getsavingsinfo", &format!("[\"{}\"]", s));
    assert_eq!(st_info, 200);
    assert!(body_info.contains("\"marked\":true"), "{}", body_info);
    assert!(body_info.contains("\"pendingoutgoingcount\":3"), "{}", body_info);
    let (st_list, body_list) = rpc_call(
        &idx.state,
        "omni_listpendingsavings",
        &format!("[\"{}\", 1]", s),
    );
    assert_eq!(st_list, 200);
    assert!(body_list.contains(&txid_hex(203)));
    assert!(body_list.contains(&txid_hex(204)));
    assert!(body_list.contains(&txid_hex(206)));
    assert!(!body_list.contains(&txid_hex(205)));

    // Block 108: Test non-conforming tx rejection from `s`, allowed DEx CANCEL, clawback, and early finalize!
    let b108 = idx.connect_block(
        108,
        "blk108".into(),
        &[
            // Non-conforming outbound types from `s` MUST all fail:
            make_tx(&txid_hex(210), &s, Some(&r), OmniPayload::SendAll { ecosystem: 1 }),
            make_tx(
                &txid_hex(211),
                &s,
                None,
                OmniPayload::SendToOwners {
                    property_id: 1,
                    amount: 10_000_000,
                    distribution_property: 1,
                },
            ),
            make_tx(
                &txid_hex(212),
                &s,
                Some(&r),
                OmniPayload::SendNonFungible {
                    property_id: 4,
                    token_start: 1,
                    token_end: 1,
                },
            ),
            make_tx(
                &txid_hex(213),
                &s,
                None,
                OmniPayload::MetaDexTrade {
                    property_for_sale: 1,
                    amount_for_sale: 10_000_000,
                    property_desired: 3,
                    amount_desired: 10_000_000,
                },
            ),
            make_tx(
                &txid_hex(214),
                &s,
                None,
                OmniPayload::Revoke {
                    property_id: 3,
                    amount: 10_000_000,
                    memo: String::new(),
                },
            ),
            make_tx(
                &txid_hex(215),
                &s,
                None,
                OmniPayload::DexSell {
                    property_id: 1,
                    amount_for_sale: 60_000_000,
                    amount_desired: 1_000_000,
                    time_limit: 10,
                    min_fee: 100,
                    sub_action: 2, // UPDATE rejected
                },
            ),
            // DEx CANCEL (sub_action = 3) MUST be allowed!
            make_tx(
                &txid_hex(216),
                &s,
                None,
                OmniPayload::DexSell {
                    property_id: 1,
                    amount_for_sale: 0,
                    amount_desired: 0,
                    time_limit: 0,
                    min_fee: 0,
                    sub_action: 3,
                },
            ),
            // Early-finalize on tx 203: `s` (when G != S) REJECTED, `r` REJECTED, `g` SUCCEEDS!
            make_tx(
                &txid_hex(217),
                &s,
                None,
                OmniPayload::SavingsEarlyFinalize {
                    target_txid: txid_from_display_hex(&txid_hex(203)).unwrap(),
                },
            ),
            make_tx(
                &txid_hex(218),
                &r,
                None,
                OmniPayload::SavingsEarlyFinalize {
                    target_txid: txid_from_display_hex(&txid_hex(203)).unwrap(),
                },
            ),
            make_tx(
                &txid_hex(219),
                &g,
                None,
                OmniPayload::SavingsEarlyFinalize {
                    target_txid: txid_from_display_hex(&txid_hex(203)).unwrap(),
                },
            ),
            // Clawback tx 204 by `s` succeeds; returns to `s`!
            make_tx(
                &txid_hex(220),
                &s,
                None,
                OmniPayload::SavingsClawbackSend {
                    target_txid: txid_from_display_hex(&txid_hex(204)).unwrap(),
                },
            ),
            // Self-guardian `self_user` CAN early-finalize its own tx 207!
            make_tx(
                &txid_hex(221),
                &self_user,
                None,
                OmniPayload::SavingsEarlyFinalize {
                    target_txid: txid_from_display_hex(&txid_hex(207)).unwrap(),
                },
            ),
        ],
    );
    for i in 0..=5 {
        assert!(!b108[i].valid, "non-conforming tx {} must fail", i);
    }
    assert!(b108[6].valid, "DEx cancel must succeed: {:?}", b108[6]);
    assert!(!b108[7].valid, "sender cannot early-finalize when G != S");
    assert!(!b108[8].valid, "recipient cannot early-finalize");
    assert!(b108[9].valid, "guardian early-finalize must succeed");
    assert!(b108[10].valid, "sender clawback must succeed");
    assert!(b108[11].valid, "self-guardian early-finalize must succeed");
    assert_eq!(idx.state.balance_of(&r, 1), 140_000_000); // 100M (203) + 40M (207)

    // Block 109: tx 205 (expiry_block = 109) auto-finalizes at block begin; clawback at 109 rejected!
    let b109 = idx.connect_block(
        109,
        "blk109".into(),
        &[make_tx(
            &txid_hex(230),
            &unmarked,
            None,
            OmniPayload::SavingsClawbackSend {
                target_txid: txid_from_display_hex(&txid_hex(205)).unwrap(),
            },
        )],
    );
    assert!(!b109[0].valid, "clawback at expiry_block must be rejected");
    assert_eq!(idx.state.balance_of(&r, 1), 190_000_000); // +50M (205)

    // Reorg rollback to before block 109 restores tx 205 as pending!
    let pre109_state = {
        let mut copy = idx.clone();
        copy.rollback_to_before(109).unwrap();
        assert_eq!(copy.state.balance_of(&r, 1), 140_000_000);
        assert!(copy.state.pending_reversible_sends.contains_key(&txid_hex(205)));
        copy
    };
    let mut replay = pre109_state;
    replay.connect_block(109, "blk109".into(), &[]);
    assert_eq!(replay.state.balance_of(&r, 1), 190_000_000);
    assert_eq!(replay.state.state_hash(), idx.state.state_hash());

    // Block 110: Delayed change (rotate guardian to g2) -> regtest delay max(4, 5) = 5 -> effective 115.
    // Duplicate change rejected (first-announcement-wins); guardian `g` cancels via subaction=3.
    let b110 = idx.connect_block(
        110,
        "blk110".into(),
        &[
            make_tx(
                &txid_hex(240),
                &s,
                Some(&g2),
                OmniPayload::SavingsMark {
                    subaction: SavingsMarkSubaction::RequestChangeOrRemove,
                    window_blocks: 2,
                },
            ),
            make_tx(
                &txid_hex(241),
                &s,
                None,
                OmniPayload::SavingsMark {
                    subaction: SavingsMarkSubaction::RequestChangeOrRemove,
                    window_blocks: 0,
                },
            ),
            make_tx(
                &txid_hex(242),
                &g,
                Some(&s),
                OmniPayload::SavingsMark {
                    subaction: SavingsMarkSubaction::CancelPendingChange,
                    window_blocks: 0,
                },
            ),
            // Set a tight rate limit on `s` for MSC (#1) = 10_000_000 and schedule Type 14 removal,
            // plus freeze `s` on property #3 to test COMPROMISED_SWEEP interactions!
            make_tx(
                &txid_hex(243),
                &s,
                None,
                OmniPayload::RateLimitMark {
                    property_id: 1,
                    cap: 10_000_000,
                    window_blocks: 6,
                    removal_delay: 5,
                },
            ),
            make_tx(
                &txid_hex(244),
                &s,
                None,
                OmniPayload::RateLimitRemove { property_id: 1 },
            ),
            make_tx(
                &txid_hex(245),
                &issuer,
                None,
                OmniPayload::freeze_tokens_for_address(3, 1, &s).unwrap(),
            ),
            // Re-announce savings mark removal (to confirm COMPROMISED_SWEEP cancels it too).
            make_tx(
                &txid_hex(246),
                &s,
                None,
                OmniPayload::SavingsMark {
                    subaction: SavingsMarkSubaction::RequestChangeOrRemove,
                    window_blocks: 0,
                },
            ),
        ],
    );
    assert!(b110[0].valid);
    assert!(!b110[1].valid, "duplicate pending change must be rejected");
    assert!(b110[2].valid, "guardian cancel must succeed");
    assert!(b110[3].valid);
    assert!(b110[4].valid);
    assert!(b110[5].valid);
    assert!(b110[6].valid);
    assert!(idx.state.rate_limits[&(s.clone(), 1)].pending_change.is_some());
    assert!(idx.state.savings_marks[&s].pending_change.is_some());

    // Block 110 (still before tx 206 expiry at 111): test COMPROMISED_SWEEP!
    // First confirm self-guardian sweep and unauthorized sweep fail, then guardian `g` sweeps `s` -> `recovery`.
    let pre_sweep_s_msc = idx.state.balance_of(&s, 1) + idx.state.savings_reserve_of(&s, 1);
    assert!(pre_sweep_s_msc > 10_000_000, "must exceed s's rate limit cap to verify OPEN-4 bypass");
    let b110_sweep = idx.connect_block(
        110,
        "blk110b".into(),
        &[
            // Self-guardian cannot sweep itself!
            make_tx(
                &txid_hex(250),
                &self_user,
                Some(&recovery),
                OmniPayload::savings_compromised_sweep_for_address(&self_user).unwrap(),
            ),
            // Unauthorized caller cannot sweep `s`!
            make_tx(
                &txid_hex(251),
                &r,
                Some(&recovery),
                OmniPayload::savings_compromised_sweep_for_address(&s).unwrap(),
            ),
            // Guardian `g` sweeps `s` -> `recovery`!
            make_tx(
                &txid_hex(252),
                &g,
                Some(&recovery),
                OmniPayload::savings_compromised_sweep_for_address(&s).unwrap(),
            ),
            // Compromised `s` cannot send after sweep!
            make_tx(
                &txid_hex(253),
                &s,
                Some(&r),
                OmniPayload::SimpleSend {
                    property_id: 1,
                    amount: 1,
                },
            ),
            // Re-sweep of empty compromised `s` fails!
            make_tx(
                &txid_hex(254),
                &g,
                Some(&recovery),
                OmniPayload::savings_compromised_sweep_for_address(&s).unwrap(),
            ),
        ],
    );
    assert!(!b110_sweep[0].valid, "self-guardian sweep must fail");
    assert!(!b110_sweep[1].valid, "non-guardian sweep must fail");
    assert!(b110_sweep[2].valid, "guardian sweep must succeed: {:?}", b110_sweep[2]);
    assert!(!b110_sweep[3].valid, "compromised address cannot send");
    assert!(!b110_sweep[4].valid, "re-sweep with zero sweepable balance must fail");

    // Verify all atomic COMPROMISED_SWEEP postconditions:
    assert!(idx.state.is_address_compromised(&s));
    assert_eq!(idx.state.balance_of(&s, 1), 0);
    assert_eq!(idx.state.savings_reserve_of(&s, 1), 0);
    assert!(!idx.state.pending_reversible_sends.contains_key(&txid_hex(206)));
    assert_eq!(idx.state.balance_of(&recovery, 1), pre_sweep_s_msc); // bypassed rate limit (OPEN-4)!
    assert_eq!(idx.state.balance_of(&s, 3), 500_000_000); // frozen property #3 skipped!
    assert_eq!(idx.state.balance_of(&recovery, 3), 0);
    assert_eq!(idx.state.balance_of(&s, 4), 3); // NFT property #4 skipped (OPEN-5)!
    assert_eq!(idx.state.balance_of(&recovery, 4), 0);
    assert!(idx.state.savings_marks[&s].pending_change.is_none());
    assert!(
        idx.state.rate_limits[&(s.clone(), 1)].pending_change.is_none(),
        "COMPROMISED_SWEEP must cancel pending Type 14 removal"
    );

    // Late deposit arriving at compromised `s` CAN be re-swept by `g`!
    let late = idx.connect_block(
        111,
        "blk111".into(),
        &[
            make_tx(
                &txid_hex(260),
                &unmarked,
                Some(&s),
                OmniPayload::SimpleSend {
                    property_id: 1,
                    amount: 7_000_000,
                },
            ),
            make_tx(
                &txid_hex(261),
                &g,
                Some(&recovery),
                OmniPayload::savings_compromised_sweep_for_address(&s).unwrap(),
            ),
        ],
    );
    assert!(late[0].valid && late[1].valid, "{:?}", late);
    assert_eq!(idx.state.balance_of(&s, 1), 0);
    assert_eq!(idx.state.balance_of(&recovery, 1), pre_sweep_s_msc + 7_000_000);

    // Verify MAX_PENDING_SENDS_PER_ADDRESS = 256 cap + emergency deactivation shutdown_savings (OPEN-6)!
    let cap_sender = addr(0x55, Network::Regtest);
    idx.state
        .credit_exodus_purchase(&cap_sender, 10_000_000, 112, 1_700_000_000);
    let mut cap_txs = Vec::with_capacity(MAX_PENDING_SENDS_PER_ADDRESS + 1);
    for k in 0..=MAX_PENDING_SENDS_PER_ADDRESS {
        cap_txs.push(make_tx(
            &txid_hex(10_000 + k as u32),
            &cap_sender,
            Some(&r),
            OmniPayload::SimpleSendReversible {
                property_id: 1,
                amount: 1_000,
                window_blocks: 10,
            },
        ));
    }
    let cap_res = idx.connect_block(112, "blk112".into(), &cap_txs);
    assert!(cap_res[..MAX_PENDING_SENDS_PER_ADDRESS].iter().all(|x| x.valid));
    assert!(
        !cap_res[MAX_PENDING_SENDS_PER_ADDRESS].valid,
        "257th concurrent pending send must be rejected"
    );
    assert_eq!(
        idx.state.savings_reserve_of(&cap_sender, 1),
        (MAX_PENDING_SENDS_PER_ADDRESS as u64) * 1_000
    );

    // Emergency deactivation of FEATURE_SAVINGS immediately returns all SAVINGS_RESERVE to senders!
    let deact = idx.connect_block(
        113,
        "blk113".into(),
        &[make_tx(
            &txid_hex(20_000),
            &issuer,
            None,
            OmniPayload::DeactivateFeature {
                feature_id: FEATURE_SAVINGS,
            },
        )],
    );
    assert!(deact[0].valid, "{:?}", deact[0]);
    assert!(!idx.state.feature_active(FEATURE_SAVINGS, 113));
    assert!(idx.state.pending_reversible_sends.is_empty());
    assert!(idx.state.savings_reserve.is_empty());
    assert!(idx.state.savings_marks.is_empty());
    assert_eq!(idx.state.balance_of(&cap_sender, 1), 1_000_000_000);
}

#[test]
fn savings_frozen_sender_expiry_auto_returns_to_sender() {
    let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
    idx.state.activated_features.insert(FEATURE_SAVINGS);
    let issuer = addr(0x71, Network::Regtest);
    let s = addr(0x72, Network::Regtest);
    let g = addr(0x73, Network::Regtest);
    let r = addr(0x74, Network::Regtest);

    idx.connect_block(
        10,
        "b10".into(),
        &[
            make_tx(
                &txid_hex(1),
                &issuer,
                None,
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "F".into(),
                    subcategory: "S".into(),
                    name: "FreezeTok".into(),
                    url: String::new(),
                    data: String::new(),
                },
            ),
            make_tx(
                &txid_hex(2),
                &issuer,
                None,
                OmniPayload::EnableFreezing { property_id: 3 },
            ),
            make_tx(
                &txid_hex(3),
                &issuer,
                Some(&s),
                OmniPayload::Grant {
                    property_id: 3,
                    amount: 500,
                    info: String::new(),
                },
            ),
            make_tx(
                &txid_hex(4),
                &s,
                Some(&g),
                OmniPayload::SavingsMark {
                    subaction: SavingsMarkSubaction::SetOrTighten,
                    window_blocks: 3,
                },
            ),
            // Pending send 1 (expires at 13), pending send 2 (to clawback while frozen).
            make_tx(
                &txid_hex(5),
                &s,
                Some(&r),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 200,
                },
            ),
            make_tx(
                &txid_hex(6),
                &s,
                Some(&r),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 100,
                },
            ),
        ],
    );

    // Block 11: Freeze `s` on property #3. Early-finalize must be blocked, clawback must succeed!
    let b11 = idx.connect_block(
        11,
        "b11".into(),
        &[
            make_tx(
                &txid_hex(7),
                &issuer,
                None,
                OmniPayload::freeze_tokens_for_address(3, 1, &s).unwrap(),
            ),
            make_tx(
                &txid_hex(8),
                &g,
                None,
                OmniPayload::SavingsEarlyFinalize {
                    target_txid: txid_from_display_hex(&txid_hex(5)).unwrap(),
                },
            ),
            make_tx(
                &txid_hex(9),
                &g,
                None,
                OmniPayload::SavingsClawbackSend {
                    target_txid: txid_from_display_hex(&txid_hex(6)).unwrap(),
                },
            ),
        ],
    );
    assert!(b11[0].valid);
    assert!(!b11[1].valid, "early finalize must be blocked when sender is frozen");
    assert!(b11[2].valid, "clawback must succeed even when sender is frozen");
    assert_eq!(idx.state.balance_of(&s, 3), 300);

    // Block 13: tx 5 expires while `s` is frozen -> auto-returns to `s`, NOT `r`!
    idx.connect_block(13, "b13".into(), &[]);
    assert_eq!(idx.state.balance_of(&s, 3), 500);
    assert_eq!(idx.state.balance_of(&r, 3), 0);
    assert_eq!(idx.state.savings_reserve_of(&s, 3), 0);
}

#[test]
fn ratelimit_rolling_window_overflow_all_tx_types_delay_and_shutdown() {
    let mut idx = ReorgSafeIndexer::new(Network::Regtest, 16);
    idx.state.activated_features.insert(FEATURE_RATELIMIT);
    idx.state.activated_features.insert(8); // TRADEALLPAIRS for MetaDEx

    let alice = addr(0x31, Network::Regtest);
    let bob = addr(0x32, Network::Regtest);
    let issuer = addr(0x33, Network::Regtest);

    // Seed balances at height 2 (intentionally testing height < window_blocks = 6 for no underflow!).
    idx.state.credit_exodus_purchase(&alice, 10_000_000, 101, 1_700_000_000); // 1_000_000_000 MSC
    idx.state.credit_exodus_purchase(&bob, 10_000_000, 101, 1_700_000_000);

    // Create managed fungible #3 & #4 and NFT #5 so we test STO, SendAll, Revoke, NFT, DEx, MetaDEx.
    let setup = idx.connect_block(
        2,
        "b2".into(),
        &[
            make_tx(
                &txid_hex(1),
                &issuer,
                None,
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "C".into(),
                    subcategory: "S".into(),
                    name: "TokA".into(),
                    url: String::new(),
                    data: String::new(),
                },
            ),
            make_tx(
                &txid_hex(2),
                &issuer,
                Some(&alice),
                OmniPayload::Grant {
                    property_id: 3,
                    amount: 1_000,
                    info: String::new(),
                },
            ),
            make_tx(
                &txid_hex(3),
                &issuer,
                Some(&bob),
                OmniPayload::Grant {
                    property_id: 3,
                    amount: 1_000,
                    info: String::new(),
                },
            ),
            make_tx(
                &txid_hex(4),
                &issuer,
                None,
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "C".into(),
                    subcategory: "S".into(),
                    name: "TokB".into(),
                    url: String::new(),
                    data: String::new(),
                },
            ),
            make_tx(
                &txid_hex(5),
                &issuer,
                Some(&alice),
                OmniPayload::Grant {
                    property_id: 4,
                    amount: 500,
                    info: String::new(),
                },
            ),
            make_tx(
                &txid_hex(6),
                &issuer,
                None,
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 5,
                    previous_property_id: 0,
                    category: "N".into(),
                    subcategory: "F".into(),
                    name: "NFT5".into(),
                    url: String::new(),
                    data: String::new(),
                },
            ),
            make_tx(
                &txid_hex(7),
                &issuer,
                Some(&alice),
                OmniPayload::Grant {
                    property_id: 5,
                    amount: 10,
                    info: String::new(),
                },
            ),
        ],
    );
    assert!(setup.iter().all(|x| x.valid), "{:?}", setup);

    // Block 100: Mark (alice, prop 3) cap=100, window=6, removal_delay=5.
    // Spend 60 + 40 in same block (100/100), then spend 1 fails!
    let b100 = idx.connect_block(
        100,
        "b100".into(),
        &[
            make_tx(
                &txid_hex(10),
                &alice,
                None,
                OmniPayload::RateLimitMark {
                    property_id: 3,
                    cap: 100,
                    window_blocks: 6,
                    removal_delay: 5,
                },
            ),
            make_tx(
                &txid_hex(11),
                &alice,
                Some(&bob),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 60,
                },
            ),
            // Self-send counts! (60 + 40 = 100)
            make_tx(
                &txid_hex(12),
                &alice,
                Some(&alice),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 40,
                },
            ),
            // 101st unit in block 100 rejected!
            make_tx(
                &txid_hex(13),
                &alice,
                Some(&bob),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 1,
                },
            ),
        ],
    );
    assert!(b100[0].valid && b100[1].valid && b100[2].valid);
    assert!(!b100[3].valid, "spend above cap must fail");

    // Verify RPC omni_getratelimit & omni_listratelimits!
    let (st_rl, body_rl) = rpc_call(
        &idx.state,
        "omni_getratelimit",
        &format!("[\"{}\", 3]", alice),
    );
    assert_eq!(st_rl, 200);
    assert!(body_rl.contains("\"limited\":true"), "{}", body_rl);
    assert!(body_rl.contains("\"spent_in_window\":\"0.00000100\""), "{}", body_rl);
    assert!(body_rl.contains("\"remaining_budget\":\"0.00000000\""), "{}", body_rl);
    assert!(body_rl.contains("\"next_budget_release_block\":106"), "{}", body_rl);
    let (st_list, body_list) = rpc_call(&idx.state, "omni_listratelimits", "[]");
    assert_eq!(st_list, 200);
    assert!(body_list.contains(&alice));

    // Blocks 101..=105: window (H - 6, H] still includes block 100 -> spend 1 rejected!
    for h in 101..=105 {
        let r = idx.connect_block(
            h,
            format!("b{}", h),
            &[make_tx(
                &txid_hex(100 + h),
                &alice,
                Some(&bob),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 1,
                },
            )],
        );
        assert!(!r[0].valid, "block {} must still be capped", h);
    }

    // Block 106: cutoff = 100 -> entry 100 pruned -> full 100 budget restored!
    // Test Revoke (counts 50) + SendAll atomic reject (tries to move remaining 890 of #3 and 500 of #4 -> rejects BOTH!).
    let pre_sendall_p4 = idx.state.balance_of(&alice, 4);
    let b106 = idx.connect_block(
        106,
        "b106".into(),
        &[
            make_tx(
                &txid_hex(200),
                &alice,
                None,
                OmniPayload::Revoke {
                    property_id: 3,
                    amount: 50,
                    memo: String::new(),
                },
            ),
            make_tx(
                &txid_hex(201),
                &alice,
                Some(&bob),
                OmniPayload::SendAll { ecosystem: 1 },
            ),
        ],
    );
    assert!(b106[0].valid, "Revoke within cap succeeds");
    assert!(!b106[1].valid, "SendAll exceeding cap on #3 must atomically reject");
    assert_eq!(
        idx.state.balance_of(&alice, 4),
        pre_sendall_p4,
        "SendAll rejection must leave #4 untouched"
    );

    // Block 107: Test MetaDEx upfront check + cancel no-refund, DEx UPDATE preserves old offer on reject,
    // STO transferFee counting, and MAX_INT_8_BYTES overflow safety!
    let b107 = idx.connect_block(
        107,
        "b107".into(),
        &[
            // Bob places resting MetaDEx order selling #4 for #3.
            make_tx(
                &txid_hex(300),
                &bob,
                None,
                OmniPayload::MetaDexTrade {
                    property_for_sale: 1,
                    amount_for_sale: 100,
                    property_desired: 3,
                    amount_desired: 100,
                },
            ),
            // Alice has 50 remaining on #3; MetaDexTrade for 60 fails upfront (does NOT match Bob's order!).
            make_tx(
                &txid_hex(301),
                &alice,
                None,
                OmniPayload::MetaDexTrade {
                    property_for_sale: 3,
                    amount_for_sale: 60,
                    property_desired: 1,
                    amount_desired: 60,
                },
            ),
            // Alice places 40 on MetaDEx (total 90/100), then cancels -> NO refund (remaining still 10)!
            make_tx(
                &txid_hex(302),
                &alice,
                None,
                OmniPayload::MetaDexTrade {
                    property_for_sale: 3,
                    amount_for_sale: 40,
                    property_desired: 4,
                    amount_desired: 40,
                },
            ),
            make_tx(
                &txid_hex(303),
                &alice,
                None,
                OmniPayload::MetaDexCancelPair {
                    property_for_sale: 3,
                    property_desired: 4,
                },
            ),
            // After cancel, 15 > remaining 10 MUST still fail!
            make_tx(
                &txid_hex(304),
                &alice,
                Some(&bob),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 15,
                },
            ),
            // Set rate limit on (alice, MSC #1) cap = 1_000, window = 6, delay = 5.
            make_tx(
                &txid_hex(305),
                &alice,
                None,
                OmniPayload::RateLimitMark {
                    property_id: 1,
                    cap: 1_000,
                    window_blocks: 6,
                    removal_delay: 5,
                },
            ),
            // DEx sell offer for 600 MSC (spent 600/1000).
            make_tx(
                &txid_hex(306),
                &alice,
                None,
                OmniPayload::DexSell {
                    property_id: 1,
                    amount_for_sale: 600,
                    amount_desired: 100,
                    time_limit: 10,
                    min_fee: 10,
                    sub_action: 1,
                },
            ),
            // DEx UPDATE to 1_100 MSC (delta = 500 > remaining 400): MUST REJECT AND PRESERVE 600 OFFER!
            make_tx(
                &txid_hex(307),
                &alice,
                None,
                OmniPayload::DexSell {
                    property_id: 1,
                    amount_for_sale: 1_100,
                    amount_desired: 200,
                    time_limit: 10,
                    min_fee: 10,
                    sub_action: 2,
                },
            ),
            // STO of 1 unit of #4 (cross-property dist #3 -> 1 receiver Bob -> transferFee = 1000 MSC!)
            // Alice has only 400 MSC budget left -> STO MUST BE REJECTED because transferFee counts (OPEN-4)!
            make_tx(
                &txid_hex(308),
                &alice,
                None,
                OmniPayload::SendToOwners {
                    property_id: 4,
                    amount: 1,
                    distribution_property: 3,
                },
            ),
            // MAX_INT_8_BYTES cap overflow-safety check on property #4.
            make_tx(
                &txid_hex(309),
                &alice,
                None,
                OmniPayload::RateLimitMark {
                    property_id: 4,
                    cap: i64::MAX as u64,
                    window_blocks: 6,
                    removal_delay: 5,
                },
            ),
            make_tx(
                &txid_hex(310),
                &alice,
                Some(&bob),
                OmniPayload::SimpleSend {
                    property_id: 4,
                    amount: 10,
                },
            ),
            // NFT #5 rate limit (cap = 2): send 2 succeeds, send 1 more fails!
            make_tx(
                &txid_hex(311),
                &alice,
                None,
                OmniPayload::RateLimitMark {
                    property_id: 5,
                    cap: 2,
                    window_blocks: 6,
                    removal_delay: 5,
                },
            ),
            make_tx(
                &txid_hex(312),
                &alice,
                Some(&bob),
                OmniPayload::SendNonFungible {
                    property_id: 5,
                    token_start: 1,
                    token_end: 2,
                },
            ),
            make_tx(
                &txid_hex(313),
                &alice,
                Some(&bob),
                OmniPayload::SendNonFungible {
                    property_id: 5,
                    token_start: 3,
                    token_end: 3,
                },
            ),
        ],
    );
    assert!(b107[0].valid);
    assert!(!b107[1].valid, "MetaDexTrade above cap must reject upfront");
    assert_eq!(idx.state.metadex_orders.len(), 1, "Bob's resting order must stay intact");
    assert!(b107[2].valid && b107[3].valid);
    assert!(!b107[4].valid, "MetaDEx cancel must not refund rate-limit budget");
    assert!(b107[5].valid && b107[6].valid);
    assert!(!b107[7].valid, "over-cap DEx update must fail");
    assert_eq!(
        idx.state.dex_offers[&(alice.clone(), 1)].amount_original,
        600,
        "over-cap DEx update must preserve existing offer"
    );
    assert!(!b107[8].valid, "STO must reject when transferFee exceeds MSC rate limit");
    assert!(b107[9].valid && b107[10].valid);
    assert!(b107[11].valid && b107[12].valid);
    assert!(!b107[13].valid, "NFT send above cap must fail");

    // Block 108: Test shortening removal_delay (delayed!), first-announcement-wins,
    // immediate tightening/lengthening cancelling pending change, and matured Type 14 removal!
    let b108 = idx.connect_block(
        108,
        "b108".into(),
        &[
            // Shortening removal_delay (5 -> 2) is a loosening: schedules pending_change at 108 + 5 = 113!
            make_tx(
                &txid_hex(400),
                &alice,
                None,
                OmniPayload::RateLimitMark {
                    property_id: 3,
                    cap: 100,
                    window_blocks: 6,
                    removal_delay: 2,
                },
            ),
            // Second announcement (Type 14) while pending exists -> rejected (first-announcement-wins)!
            make_tx(
                &txid_hex(401),
                &alice,
                None,
                OmniPayload::RateLimitRemove { property_id: 3 },
            ),
            // Tightening/lengthening (cap=80, window=6, delay=6) applies IMMEDIATELY and cancels pending!
            make_tx(
                &txid_hex(402),
                &alice,
                None,
                OmniPayload::RateLimitMark {
                    property_id: 3,
                    cap: 80,
                    window_blocks: 6,
                    removal_delay: 6,
                },
            ),
            // Now Type 14 removal schedules removal at 108 + 6 = 114!
            make_tx(
                &txid_hex(403),
                &alice,
                None,
                OmniPayload::RateLimitRemove { property_id: 3 },
            ),
        ],
    );
    assert!(b108[0].valid);
    assert!(!b108[1].valid, "first-announcement-wins must reject duplicate removal");
    assert!(b108[2].valid);
    assert!(b108[3].valid);
    assert_eq!(idx.state.rate_limits[&(alice.clone(), 3)].cap, 80);
    assert_eq!(idx.state.rate_limits[&(alice.clone(), 3)].removal_delay, 6);
    assert_eq!(
        idx.state.rate_limits[&(alice.clone(), 3)]
            .pending_change
            .as_ref()
            .unwrap()
            .effective_block,
        114
    );

    // At block 113 still limited; at block 114 mark removed!
    idx.connect_block(113, "b113".into(), &[]);
    assert!(idx.state.rate_limits.contains_key(&(alice.clone(), 3)));
    idx.connect_block(114, "b114".into(), &[]);
    assert!(!idx.state.rate_limits.contains_key(&(alice.clone(), 3)));

    // Emergency deactivation of FEATURE_RATELIMIT clears all remaining rate_limits immediately (OPEN-5)!
    assert!(!idx.state.rate_limits.is_empty());
    let deact = idx.connect_block(
        115,
        "b115".into(),
        &[make_tx(
            &txid_hex(500),
            &issuer,
            None,
            OmniPayload::DeactivateFeature {
                feature_id: FEATURE_RATELIMIT,
            },
        )],
    );
    assert!(deact[0].valid);
    assert!(!idx.state.feature_active(FEATURE_RATELIMIT, 115));
    assert!(idx.state.rate_limits.is_empty());
}
