//! Offline Class C Simple Send transaction builder implementing `OMNILAB-EVAL.md` §2(b):
//! - Sender inputs first, optional fee-address inputs (`--funded-by` / `omni_funded_send` rule)
//! - Exact output ordering: OP_RETURN payload (0 sat) -> reference output (>= Omni dust) -> change
//! - Modeled BIP141 vsize fee calculation matching `contrib/mastercoin/size.py`
//! - Offline BIP 143 (P2SH-P2WPKH) and legacy (P2PKH) signing

use mastercoin_wire::dust::{omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::script::omni_class_c_script;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};
use mastercoin_wire::vsize::{estimate_vsize, fee_sats, output_size_for_script, InputType};
use mastercoin_wire::{Address, OmniPayload};

use crate::crypto::SecretKey;
use crate::sighash::{sign_p2pkh_input, sign_p2sh_p2wpkh_input};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendingKind {
    P2shP2wpkh,
    P2pkh,
}

impl SpendingKind {
    pub fn from_str_name(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "p2sh-p2wpkh" | "p2sh_p2wpkh" | "wrapped-segwit" | "p2sh" => Ok(SpendingKind::P2shP2wpkh),
            "p2pkh" | "legacy" => Ok(SpendingKind::P2pkh),
            other => Err(format!(
                "unsupported input kind '{}' (use 'p2sh-p2wpkh' or 'p2pkh'; native witness is not active on Omni mainnet)",
                other
            )),
        }
    }

    pub fn to_vsize_input_type(self) -> InputType {
        match self {
            SpendingKind::P2shP2wpkh => InputType::P2shP2wpkh,
            SpendingKind::P2pkh => InputType::P2pkh,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UtxoInput {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub kind: SpendingKind,
    pub secret_key: Option<SecretKey>,
}

#[derive(Debug, Clone)]
pub struct BuildSimpleSendRequest {
    pub property_id: u32,
    pub amount: u64,
    pub recipient: Address,
    /// Sender's own UTXOs (consumed first; index 0 establishes the Omni sender).
    pub sender_inputs: Vec<UtxoInput>,
    /// Optional fee-payer UTXOs (`--funded-by` / `omni_funded_send` funding rule).
    pub fee_inputs: Vec<UtxoInput>,
    /// Change destination (should be fee address when `fee_inputs` is used, else sender address).
    pub change_address: Address,
    /// Target fee rate in sat/vB.
    pub fee_rate_sat_vb: u64,
    /// Node `minRelayTxFee` / dust relay rate in sat/kvB (default 3,000 sat/kvB).
    pub min_relay_fee_sat_kvb: u64,
    /// Optional explicit reference output amount; defaults to `OmniGetDustThreshold(recipient)`.
    pub reference_amount_sats: Option<u64>,
}

impl BuildSimpleSendRequest {
    pub fn default_min_relay_fee() -> u64 {
        DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB
    }
}

#[derive(Debug, Clone)]
pub struct BuiltTransaction {
    pub tx: Transaction,
    pub payload_hex: String,
    pub signed: bool,
    pub reference_sats: u64,
    pub change_sats: u64,
    pub fee_sats: u64,
    pub modeled_vsize: usize,
    pub actual_vsize: usize,
}

/// Assemble (and optionally offline-sign) an Omni Class C Simple Send transaction.
pub fn build_simple_send(req: &BuildSimpleSendRequest) -> Result<BuiltTransaction, String> {
    if req.sender_inputs.is_empty() {
        return Err("at least one sender UTXO is required".to_string());
    }
    if req.fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".to_string());
    }

    // 1. Build Class C OP_RETURN script ("omni" + Type 0 SimpleSend payload)
    let payload = OmniPayload::SimpleSend {
        property_id: req.property_id,
        amount: req.amount,
    };
    let payload_bytes = payload.encode();
    let op_return_script =
        omni_class_c_script(&payload_bytes, true).map_err(|e| e.to_string())?;

    // 2. Enforce Omni dust discipline (3x Core dust) on recipient reference output
    let recipient_spk = req.recipient.script_pubkey();
    let min_ref_dust = omni_dust_threshold(&recipient_spk, req.min_relay_fee_sat_kvb);
    let reference_sats = match req.reference_amount_sats {
        Some(v) if v < min_ref_dust => {
            return Err(format!(
                "reference output {} sat is below Omni dust threshold {} sat (at {} sat/kvB)",
                v, min_ref_dust, req.min_relay_fee_sat_kvb
            ));
        }
        Some(v) => v,
        None => min_ref_dust,
    };

    let change_spk = req.change_address.script_pubkey();
    let min_change_dust = omni_dust_threshold(&change_spk, req.min_relay_fee_sat_kvb);

    // 3. Combine inputs: sender inputs first, then fee-address inputs (omni_funded_send rule)
    let mut all_inputs: Vec<&UtxoInput> = Vec::with_capacity(req.sender_inputs.len() + req.fee_inputs.len());
    for u in &req.sender_inputs {
        all_inputs.push(u);
    }
    for u in &req.fee_inputs {
        all_inputs.push(u);
    }

    let total_in: u64 = all_inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.value_sats))
        .ok_or_else(|| "input value overflow".to_string())?;

    let input_types: Vec<InputType> = all_inputs
        .iter()
        .map(|u| u.kind.to_vsize_input_type())
        .collect();

    let op_ret_out_size = output_size_for_script(op_return_script.len());
    let ref_out_size = output_size_for_script(recipient_spk.len());
    let change_out_size = output_size_for_script(change_spk.len());

    // 4. Compute fee with change output first; omit change if leftover is below dust threshold
    let vsize_with_change = estimate_vsize(
        &input_types,
        &[op_ret_out_size, ref_out_size, change_out_size],
    )
    .map_err(|e| e.to_string())?;
    let fee_with_change = fee_sats(vsize_with_change, req.fee_rate_sat_vb);

    let (outputs, change_sats, actual_fee, modeled_vsize) =
        if total_in >= reference_sats.saturating_add(fee_with_change).saturating_add(min_change_dust)
        {
            let change = total_in - reference_sats - fee_with_change;
            let outs = vec![
                TxOut {
                    value: 0,
                    script_pubkey: op_return_script,
                },
                TxOut {
                    value: reference_sats,
                    script_pubkey: recipient_spk,
                },
                TxOut {
                    value: change,
                    script_pubkey: change_spk,
                },
            ];
            (outs, change, fee_with_change, vsize_with_change)
        } else {
            // Re-estimate without change output
            let vsize_no_change =
                estimate_vsize(&input_types, &[op_ret_out_size, ref_out_size])
                    .map_err(|e| e.to_string())?;
            let min_fee_no_change = fee_sats(vsize_no_change, req.fee_rate_sat_vb);
            let required = reference_sats.saturating_add(min_fee_no_change);
            if total_in < required {
                return Err(format!(
                    "insufficient funds: total_in={} sat, required={} sat (ref={} + fee={} at {} sat/vB for {} vB)",
                    total_in, required, reference_sats, min_fee_no_change, req.fee_rate_sat_vb, vsize_no_change
                ));
            }
            let fee = total_in - reference_sats;
            let outs = vec![
                TxOut {
                    value: 0,
                    script_pubkey: op_return_script,
                },
                TxOut {
                    value: reference_sats,
                    script_pubkey: recipient_spk,
                },
            ];
            (outs, 0, fee, vsize_no_change)
        };

    // 5. Assemble unsigned Transaction
    let mut tx = Transaction {
        version: 2,
        inputs: all_inputs
            .iter()
            .map(|u| TxIn {
                previous_output: u.outpoint.clone(),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            })
            .collect(),
        outputs,
        lock_time: 0,
    };

    // 6. Sign any inputs that supplied a secret key
    let mut signed_count = 0usize;
    for (idx, u) in all_inputs.iter().enumerate() {
        if let Some(ref sk) = u.secret_key {
            match u.kind {
                SpendingKind::P2shP2wpkh => {
                    sign_p2sh_p2wpkh_input(&mut tx, idx, u.value_sats, sk)?;
                }
                SpendingKind::P2pkh => {
                    sign_p2pkh_input(&mut tx, idx, sk)?;
                }
            }
            signed_count += 1;
        }
    }

    let signed = signed_count == all_inputs.len();
    let actual_vsize = tx.vsize();

    Ok(BuiltTransaction {
        tx,
        payload_hex: mastercoin_wire::hex::encode(&payload_bytes),
        signed,
        reference_sats,
        change_sats,
        fee_sats: actual_fee,
        modeled_vsize,
        actual_vsize,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::script::parse_omni_class_c_script;
    use mastercoin_wire::{hex, Network};

    fn test_key(seed: u8, net: Network) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        bytes[0] = 0x11;
        SecretKey::from_bytes(bytes, net).unwrap()
    }

    #[test]
    fn test_build_and_sign_p2sh_p2wpkh_simple_send_matches_197_vb_model() {
        let sender_sk = test_key(1, Network::Mainnet);
        let recipient_sk = test_key(2, Network::Mainnet);

        let sender_addr = Address::p2sh_p2wpkh_from_pubkey(&sender_sk.compressed_pubkey(), Network::Mainnet);
        let recipient_addr =
            Address::p2sh_p2wpkh_from_pubkey(&recipient_sk.compressed_pubkey(), Network::Mainnet);

        let req = BuildSimpleSendRequest {
            property_id: 2,
            amount: 10_000_000, // 0.1 TMSC (wiki vector)
            recipient: recipient_addr,
            sender_inputs: vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    0,
                )
                .unwrap(),
                value_sats: 50_000,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: Some(sender_sk),
            }],
            fee_inputs: Vec::new(),
            change_address: sender_addr,
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        };

        let built = build_simple_send(&req).unwrap();
        assert!(built.signed);
        assert_eq!(built.payload_hex, "00000000000000020000000000989680");
        assert_eq!(built.reference_sats, 1_620);
        assert_eq!(built.modeled_vsize, 197);
        // Actual signed vsize should be <= modeled 197 vB (71-72 B DER sig variance)
        assert!(built.actual_vsize <= 197 && built.actual_vsize >= 195);
        assert_eq!(built.fee_sats, 1_970);
        assert_eq!(built.change_sats, 50_000 - 1_620 - 1_970);

        // Roundtrip serialize -> deserialize -> extract Omni Class C payload
        let raw = built.tx.serialize();
        let parsed = Transaction::deserialize(&raw).unwrap();
        assert_eq!(parsed.outputs.len(), 3);
        assert_eq!(parsed.outputs[0].value, 0);
        assert_eq!(parsed.outputs[1].value, 1_620);
        let extracted = parse_omni_class_c_script(&parsed.outputs[0].script_pubkey).unwrap();
        assert_eq!(
            OmniPayload::decode(extracted).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 2,
                amount: 10_000_000
            }
        );
    }

    #[test]
    fn test_funded_by_mixed_p2sh_and_p2pkh_fee_input() {
        let sender_sk = test_key(10, Network::Testnet);
        let fee_sk = test_key(11, Network::Testnet);
        let recipient_sk = test_key(12, Network::Testnet);

        let fee_addr = Address::p2pkh_from_pubkey(&fee_sk.compressed_pubkey(), Network::Testnet);
        let recipient_addr =
            Address::p2sh_p2wpkh_from_pubkey(&recipient_sk.compressed_pubkey(), Network::Testnet);

        // Sender only has 1,620 sat (dust); fee address tops up with a P2PKH UTXO and takes change
        let req = BuildSimpleSendRequest {
            property_id: 31,
            amount: 100_000_000,
            recipient: recipient_addr,
            sender_inputs: vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(
                    "1111111111111111111111111111111111111111111111111111111111111111",
                    0,
                )
                .unwrap(),
                value_sats: 1_620,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: Some(sender_sk),
            }],
            fee_inputs: vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(
                    "2222222222222222222222222222222222222222222222222222222222222222",
                    1,
                )
                .unwrap(),
                value_sats: 100_000,
                kind: SpendingKind::P2pkh,
                secret_key: Some(fee_sk),
            }],
            change_address: fee_addr.clone(),
            fee_rate_sat_vb: 20,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        };

        let built = build_simple_send(&req).unwrap();
        assert!(built.signed);
        assert_eq!(built.tx.inputs.len(), 2);
        // Input 0 (P2SH-P2WPKH) has witness; Input 1 (P2PKH) has legacy scriptSig & empty witness
        assert_eq!(built.tx.inputs[0].witness.len(), 2);
        assert!(built.tx.inputs[1].witness.is_empty());
        assert!(!built.tx.inputs[1].script_sig.is_empty());
        // Change output goes to fee_addr
        assert_eq!(built.tx.outputs[2].script_pubkey, fee_addr.script_pubkey());
        // Raw tx roundtrips cleanly
        let raw = built.tx.serialize();
        assert_eq!(Transaction::deserialize(&raw).unwrap(), built.tx);
    }

    #[test]
    fn test_rejects_sub_dust_reference_amount() {
        let recipient = Address::parse("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P").unwrap();
        let req = BuildSimpleSendRequest {
            property_id: 1,
            amount: 100,
            recipient: recipient.clone(),
            sender_inputs: vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(&hex::encode(&[0x33u8; 32]), 0).unwrap(),
                value_sats: 50_000,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: None,
            }],
            fee_inputs: Vec::new(),
            change_address: recipient,
            fee_rate_sat_vb: 10,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: Some(546), // Below 3x Omni dust (1,638 sat for P2PKH)
        };
        let err = build_simple_send(&req).unwrap_err();
        assert!(err.contains("below Omni dust threshold"));
    }
}
