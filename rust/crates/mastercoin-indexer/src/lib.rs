//! Standalone `std`-only Rust L1 Omni/Mastercoin Indexer (`REVIVAL-ROADMAP.md` Step 15).
//!
//! Reads raw Bitcoin blocks from an unmodified `bitcoind` (or `omnicored`) node via
//! `getblock(hash, 3)`, decodes Class C Omni payloads via `mastercoin-wire`, applies
//! deterministic L1 state transitions with reorg rollback, and supports willet-for-willet
//! differential parity verification against `omnicored`.

pub mod parse;
pub mod rpc;
pub mod state;

pub use parse::{decode_omni_address_bytes, parse_class_c_tx, script_pubkey_to_address, ParsedOmniTx};
pub use rpc::{parse_getblock_v3_omni_txs, BitcoinRpcClient};
pub use state::{IndexedTxResult, MetaDexOrder, OmniState, PropertyInfo, ReorgSafeIndexer};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use mastercoin_wire::script::{
        omni_class_c_script, p2pkh_script_pubkey, p2tr_script_pubkey, p2wpkh_script_pubkey,
    };
    use mastercoin_wire::{Address, Network, OmniPayload, OutPoint, Transaction, TxIn, TxOut};

    fn make_tx(payload: &OmniPayload, outputs: Vec<TxOut>) -> Transaction {
        let mut all_outs = vec![TxOut {
            value: 0,
            script_pubkey: omni_class_c_script(&payload.encode(), true).unwrap(),
        }];
        all_outs.extend(outputs);
        Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: [0x11; 32],
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            }],
            outputs: all_outs,
            lock_time: 0,
        }
    }

    #[test]
    fn test_full_l1_state_machine_delegates_stm_metadex_freeze_and_reorg() {
        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 16);

        let issuer = Address::p2pkh_from_pubkey(&[0x02; 33], Network::Regtest);
        let delegate = Address::p2wpkh_from_pubkey(&[0x03; 33], Network::Regtest);
        let taproot_user = Address::p2tr_from_xonly(&[0x44; 32], Network::Regtest);
        let exodus = Address::parse("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv").unwrap();

        // Block 101: Issue managed #3 (RegtestUSD) & #4 (RegtestEUR)
        let issue_usd = parse_class_c_tx(
            &make_tx(
                &OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "Fin".into(),
                    subcategory: "USD".into(),
                    name: "RegtestUSD".into(),
                    url: String::new(),
                    data: String::new(),
                },
                vec![TxOut {
                    value: 10000,
                    script_pubkey: issuer.script_pubkey(),
                }],
            ),
            issuer.encode(),
            Network::Regtest,
        )
        .unwrap()
        .unwrap();
        let issue_eur = parse_class_c_tx(
            &make_tx(
                &OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "Fin".into(),
                    subcategory: "EUR".into(),
                    name: "RegtestEUR".into(),
                    url: String::new(),
                    data: String::new(),
                },
                vec![TxOut {
                    value: 10000,
                    script_pubkey: issuer.script_pubkey(),
                }],
            ),
            issuer.encode(),
            Network::Regtest,
        )
        .unwrap()
        .unwrap();

        let r101 = idx.connect_block(101, "hash101".into(), &[issue_usd, issue_eur]);
        assert!(r101.iter().all(|r| r.valid));
        assert_eq!(idx.state.properties[&3].name, "RegtestUSD");
        assert_eq!(idx.state.properties[&4].name, "RegtestEUR");

        // Block 102: AddDelegate (#3 -> delegate), then delegate mints 5.00 USD to taproot_user
        // Also verifies Exodus output is skipped for Class C reference selection!
        let add_del = parse_class_c_tx(
            &make_tx(
                &OmniPayload::AddDelegate { property_id: 3 },
                vec![
                    TxOut {
                        value: 10000,
                        script_pubkey: issuer.script_pubkey(),
                    },
                    TxOut {
                        value: 882,
                        script_pubkey: delegate.script_pubkey(),
                    },
                    TxOut {
                        value: 1638,
                        script_pubkey: exodus.script_pubkey(),
                    },
                ],
            ),
            issuer.encode(),
            Network::Regtest,
        )
        .unwrap()
        .unwrap();
        assert_eq!(add_del.reference.as_deref(), Some(delegate.encode().as_str()));

        let del_mint = parse_class_c_tx(
            &make_tx(
                &OmniPayload::Grant {
                    property_id: 3,
                    amount: 500_000_000,
                    info: String::new(),
                },
                vec![
                    TxOut {
                        value: 10000,
                        script_pubkey: delegate.script_pubkey(),
                    },
                    TxOut {
                        value: 990,
                        script_pubkey: taproot_user.script_pubkey(),
                    },
                ],
            ),
            delegate.encode(),
            Network::Regtest,
        )
        .unwrap()
        .unwrap();

        let r102 = idx.connect_block(102, "hash102".into(), &[add_del, del_mint]);
        assert!(r102.iter().all(|r| r.valid));
        assert_eq!(idx.state.balance_of(&taproot_user.encode(), 3), 500_000_000);

        let hash_before_103 = idx.state.state_hash();

        // Block 103: Taproot user sends Type 7 SendToMany (2.00 to issuer, 1.00 to delegate)
        let stm = parse_class_c_tx(
            &make_tx(
                &OmniPayload::SendToMany {
                    property_id: 3,
                    outputs: vec![(1, 200_000_000), (2, 100_000_000)],
                },
                vec![
                    TxOut {
                        value: 1638,
                        script_pubkey: issuer.script_pubkey(),
                    },
                    TxOut {
                        value: 882,
                        script_pubkey: delegate.script_pubkey(),
                    },
                    TxOut {
                        value: 5000,
                        script_pubkey: taproot_user.script_pubkey(),
                    },
                ],
            ),
            taproot_user.encode(),
            Network::Regtest,
        )
        .unwrap()
        .unwrap();

        let r103 = idx.connect_block(103, "hash103".into(), &[stm]);
        assert!(r103[0].valid);
        assert_eq!(idx.state.balance_of(&taproot_user.encode(), 3), 200_000_000);
        assert_eq!(idx.state.balance_of(&issuer.encode(), 3), 200_000_000);
        assert_eq!(idx.state.balance_of(&delegate.encode(), 3), 100_000_000);
        assert_ne!(idx.state.state_hash(), hash_before_103);

        // Block 104: MetaDEx 1:1 swap (#4 vs #3) + Freeze Taproot address (33B WITNESS_V1_BYTE)
        let mint_eur = ParsedOmniTx {
            txid: "aa".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            payload: OmniPayload::Grant {
                property_id: 4,
                amount: 200_000_000,
                info: String::new(),
            },
        };
        let maker = ParsedOmniTx {
            txid: "bb".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            payload: OmniPayload::MetaDexTrade {
                property_for_sale: 4,
                amount_for_sale: 200_000_000,
                property_desired: 3,
                amount_desired: 200_000_000,
            },
        };
        let taker = ParsedOmniTx {
            txid: "cc".repeat(32),
            sender: taproot_user.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            payload: OmniPayload::MetaDexTrade {
                property_for_sale: 3,
                amount_for_sale: 200_000_000,
                property_desired: 4,
                amount_desired: 200_000_000,
            },
        };
        let en_freeze = ParsedOmniTx {
            txid: "dd".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            payload: OmniPayload::EnableFreezing { property_id: 3 },
        };
        let freeze_tr = ParsedOmniTx {
            txid: "ee".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            payload: OmniPayload::freeze_tokens_for_address(3, 0, &taproot_user.encode()).unwrap(),
        };
        let r104 = idx.connect_block(
            104,
            "hash104".into(),
            &[mint_eur, maker, taker, en_freeze, freeze_tr],
        );
        assert!(r104.iter().all(|r| r.valid));
        assert_eq!(idx.state.balance_of(&taproot_user.encode(), 4), 200_000_000);
        assert_eq!(idx.state.balance_of(&issuer.encode(), 3), 400_000_000);
        assert!(idx.state.is_frozen(&taproot_user.encode(), 3));

        // Reorg rollback to before block 103 restores exact prior state_hash!
        idx.rollback_to_before(103).expect("rollback to before 103");
        assert_eq!(idx.state.state_hash(), hash_before_103);
        assert_eq!(idx.state.balance_of(&taproot_user.encode(), 3), 500_000_000);
        assert!(!idx.state.is_frozen(&taproot_user.encode(), 3));
    }

    #[test]
    fn test_script_pubkey_to_address_all_types() {
        let pkh = [0x11u8; 20];
        let xonly = [0x22u8; 32];
        assert_eq!(
            script_pubkey_to_address(&p2pkh_script_pubkey(&pkh), Network::Mainnet)
                .unwrap()
                .encode()
                .starts_with('1'),
            true
        );
        assert_eq!(
            script_pubkey_to_address(&p2wpkh_script_pubkey(&pkh), Network::Regtest)
                .unwrap()
                .encode()
                .starts_with("bcrt1q"),
            true
        );
        assert_eq!(
            script_pubkey_to_address(&p2tr_script_pubkey(&xonly), Network::Regtest)
                .unwrap()
                .encode()
                .starts_with("bcrt1p"),
            true
        );
    }
}
