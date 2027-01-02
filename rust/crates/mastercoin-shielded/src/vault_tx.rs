//! Live L1 Bitcoin transaction builders for the #306 segregated-vault
//! guaranteed force-exit lifecycle:
//!
//! 1. [`build_vault_funding_tx`] — direct-to-vault P2WPKH -> canonical P2WSH
//!    funding transaction that verifies the vault script byte-for-byte
//!    (`wallet_verify_vault`) and mints the holder's real-outpoint
//!    [`ExitPackage`] *before* broadcast.
//! 2. [`build_cooperative_rotation_tx`] — live `OP_IF` cooperative spend
//!    (`holder AND 2-of-3 operators`) rotating a vault UTXO to a new holder
//!    with decremented CLTV and a separate fee input so the rotated vault
//!    preserves its exact full denomination, producing the new holder's
//!    [`ExitPackage`].
//! 3. [`build_cpfp_exit_bump_tx`] — holder-funded CPFP child transaction
//!    spending the unilateral exit's 1,000-sat anchor (vout 2) plus an
//!    external P2WPKH fee UTXO, guaranteeing exit confirmation even for the
//!    smallest 10,000-sat denomination at arbitrarily high mempool fee rates.

#![forbid(unsafe_code)]

use mastercoin_tx::{
    bip143_p2wsh_sighash, sign_p2wpkh_input, validate_compressed_pubkey, verify_ecdsa_der,
    SecretKey,
};
use mastercoin_wire::hash::hash160;
use mastercoin_wire::script::p2wpkh_script_pubkey;
use mastercoin_wire::tx::{OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

use crate::exit_l1::{
    classify_vault_spend, is_standard_spendable_script, SerializedExit, VaultSpendBranch,
    DUST_LIMIT_SATS, SIGHASH_ALL,
};
use crate::force_exit::{
    cpfp_child_fee, derive_nullifier, verify_rotation_outputs, wallet_verify_vault, ExitPackage,
    ForceExitError, Outpoint, VaultDescriptor, CPFP_ANCHOR_SATS, EXIT_PREIMAGE_LEN, EXIT_SEQUENCE,
};
use crate::sha256::sha256;

const MAX_VAULT_TX_FEE_SATS: u64 = 10_000_000; // 0.1 BTC sanity ceiling
const NORMAL_SEQUENCE: u32 = 0xFFFF_FFFE;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultTxError {
    ForceExit(ForceExitError),
    InvalidSecretKey(&'static str),
    KeyMismatch(&'static str),
    OperatorNotInVault(usize),
    DuplicateOperator,
    EmptyInputs,
    DuplicateOutpoint,
    ZeroFeeRate,
    InsufficientFunds { have: u64, need: u64 },
    FeeExceedsCap { fee: u64, cap: u64 },
    NonStandardScript(&'static str),
    SigningFailed(String),
    SignatureInvalid(&'static str),
    WitnessClassificationMismatch,
    RoundTripMismatch,
}

impl std::fmt::Display for VaultTxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for VaultTxError {}
impl From<ForceExitError> for VaultTxError {
    fn from(e: ForceExitError) -> Self {
        Self::ForceExit(e)
    }
}

pub type VaultTxResult<T> = Result<T, VaultTxError>;

/// A spendable P2WPKH funding UTXO owned by the holder (or fee sponsor).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundingUtxo {
    pub outpoint: Outpoint,
    pub value_sats: u64,
}

fn to_wire_outpoint(op: &Outpoint) -> WireOutPoint {
    WireOutPoint {
        txid: op.tx_hash,
        vout: op.vout,
    }
}

fn check_no_duplicate_outpoints(utxos: &[FundingUtxo]) -> VaultTxResult<()> {
    for i in 0..utxos.len() {
        for j in (i + 1)..utxos.len() {
            if utxos[i].outpoint == utxos[j].outpoint {
                return Err(VaultTxError::DuplicateOutpoint);
            }
        }
    }
    Ok(())
}

/// Output of [`build_vault_funding_tx`]: real signed funding tx + real
/// funded vault outpoint + pre-verified [`ExitPackage`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundedVaultTx {
    pub tx: Transaction,
    pub raw: Vec<u8>,
    pub txid_hex: String,
    pub vault_outpoint: Outpoint,
    pub vault: VaultDescriptor,
    pub exit_package: ExitPackage,
    pub fee_sats: u64,
    pub change_sats: u64,
    pub vsize: u64,
}

/// Build and sign a direct-to-vault funding transaction paying the exact
/// `denomination_sats` into the canonical P2WSH force-exit vault on vout 0,
/// returning any non-dust change to `funder_secret`'s P2WPKH script.
///
/// Verifies the vault script byte-for-byte via [`wallet_verify_vault`] and
/// mints the holder's real-outpoint [`ExitPackage`] *before* the transaction
/// is ever broadcast.
#[allow(clippy::too_many_arguments)]
pub fn build_vault_funding_tx(
    funder_utxos: &[FundingUtxo],
    funder_secret: &[u8; 32],
    holder_pubkey: [u8; 33],
    operator_pubkeys: [[u8; 33]; 3],
    denomination_sats: u64,
    funding_height: u32,
    exit_preimage: [u8; EXIT_PREIMAGE_LEN],
    note_commitment: [u8; 33],
    fee_rate_sat_per_vb: u64,
    network: Network,
) -> VaultTxResult<FundedVaultTx> {
    if funder_utxos.is_empty() {
        return Err(VaultTxError::EmptyInputs);
    }
    if fee_rate_sat_per_vb == 0 {
        return Err(VaultTxError::ZeroFeeRate);
    }
    check_no_duplicate_outpoints(funder_utxos)?;
    validate_compressed_pubkey(&holder_pubkey)
        .map_err(|_| VaultTxError::KeyMismatch("holder_pubkey off-curve"))?;

    let funder_key = SecretKey::from_bytes(*funder_secret, network)
        .map_err(|_| VaultTxError::InvalidSecretKey("funder_secret"))?;
    let change_spk = p2wpkh_script_pubkey(&hash160(&funder_key.compressed_pubkey()));

    let preimage_hash = sha256(&exit_preimage);
    let vault = VaultDescriptor::new(
        crate::force_exit::VaultOuterForm::default_form(),
        denomination_sats,
        holder_pubkey,
        operator_pubkeys,
        funding_height,
        preimage_hash,
    )?;
    let vault_spk = vault.script_pubkey()?;
    let vault_ws = vault.witness_script();
    // Enforce T4 script verification before funding a single satoshi.
    wallet_verify_vault(&vault, &vault_spk, &vault_ws)?;

    let total_in: u64 = funder_utxos
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.value_sats))
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;

    // Size with dummy P2WPKH witnesses (72-byte DER+sighash + 33-byte pubkey).
    let make_skeleton = |include_change: bool, change_val: u64| -> Transaction {
        let mut outputs = vec![TxOut {
            value: denomination_sats,
            script_pubkey: vault_spk.clone(),
        }];
        if include_change {
            outputs.push(TxOut {
                value: change_val,
                script_pubkey: change_spk.clone(),
            });
        }
        Transaction {
            version: 2,
            inputs: funder_utxos
                .iter()
                .map(|u| TxIn {
                    previous_output: to_wire_outpoint(&u.outpoint),
                    script_sig: Vec::new(),
                    sequence: NORMAL_SEQUENCE,
                    witness: vec![vec![0u8; 72], funder_key.compressed_pubkey().to_vec()],
                })
                .collect(),
            outputs,
            lock_time: 0,
        }
    };

    let skel_with_change = make_skeleton(true, 0);
    let fee_with_change = (skel_with_change.vsize() as u64)
        .checked_mul(fee_rate_sat_per_vb)
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
    let need_with_change = denomination_sats
        .checked_add(fee_with_change)
        .and_then(|v| v.checked_add(DUST_LIMIT_SATS));
    let mut tx = if need_with_change.is_some_and(|threshold| total_in >= threshold) {
        if fee_with_change > MAX_VAULT_TX_FEE_SATS {
            return Err(VaultTxError::FeeExceedsCap {
                fee: fee_with_change,
                cap: MAX_VAULT_TX_FEE_SATS,
            });
        }
        let change = total_in
            .checked_sub(denomination_sats)
            .and_then(|v| v.checked_sub(fee_with_change))
            .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
        make_skeleton(true, change)
    } else {
        let skel_no_change = make_skeleton(false, 0);
        let min_fee = (skel_no_change.vsize() as u64)
            .checked_mul(fee_rate_sat_per_vb)
            .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
        let need = denomination_sats
            .checked_add(min_fee)
            .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
        if total_in < need {
            return Err(VaultTxError::InsufficientFunds {
                have: total_in,
                need,
            });
        }
        let actual_fee = total_in
            .checked_sub(denomination_sats)
            .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
        if actual_fee > MAX_VAULT_TX_FEE_SATS {
            return Err(VaultTxError::FeeExceedsCap {
                fee: actual_fee,
                cap: MAX_VAULT_TX_FEE_SATS,
            });
        }
        make_skeleton(false, 0)
    };

    for (i, u) in funder_utxos.iter().enumerate() {
        sign_p2wpkh_input(&mut tx, i, u.value_sats, &funder_key)
            .map_err(|e| VaultTxError::SigningFailed(e.to_string()))?;
    }

    let raw = tx.serialize();
    let decoded = Transaction::deserialize(&raw).map_err(|_| VaultTxError::RoundTripMismatch)?;
    if decoded.serialize() != raw {
        return Err(VaultTxError::RoundTripMismatch);
    }

    let change_sats = tx.outputs.get(1).map_or(0, |o| o.value);
    let fee_sats = total_in
        .checked_sub(denomination_sats)
        .and_then(|v| v.checked_sub(change_sats))
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
    let vsize = tx.vsize() as u64;
    let vault_outpoint = Outpoint {
        tx_hash: tx.txid_bytes(),
        vout: 0,
    };
    let nullifier = derive_nullifier(&note_commitment, &vault_outpoint);
    let exit_package = ExitPackage::new(
        vault_outpoint,
        vault.clone(),
        exit_preimage,
        nullifier,
        note_commitment,
    )?;

    Ok(FundedVaultTx {
        txid_hex: tx.txid_hex(),
        tx,
        raw,
        vault_outpoint,
        vault,
        exit_package,
        fee_sats,
        change_sats,
        vsize,
    })
}

/// Output of [`build_cooperative_rotation_tx`]: finalized `OP_IF` rotation tx
/// spending `old_outpoint` into `new_outpoint`, plus the new holder's
/// pre-verified [`ExitPackage`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CooperativeRotationTx {
    pub tx: Transaction,
    pub raw: Vec<u8>,
    pub txid_hex: String,
    pub old_outpoint: Outpoint,
    pub new_outpoint: Outpoint,
    pub new_vault: VaultDescriptor,
    pub new_exit_package: ExitPackage,
    pub fee_sats: u64,
    pub change_sats: u64,
    pub vsize: u64,
}

/// Build and sign a live L1 cooperative vault rotation (`OP_IF` branch:
/// `old_holder AND 2-of-3 operators`) transferring backing from `old_vault`
/// to a fresh canonical vault owned by `new_holder_pubkey` with decremented
/// CLTV (`old_vault.rebind(...)`) and exact preserved denomination on vout 0.
///
/// The miner fee is paid by `fee_utxo` (input 1, P2WPKH owned by `fee_secret`)
/// so the vault's pegged satoshi value never erodes across transfers.
#[allow(clippy::too_many_arguments)]
pub fn build_cooperative_rotation_tx(
    old_outpoint: Outpoint,
    old_vault: &VaultDescriptor,
    old_holder_secret: &[u8; 32],
    operator_secrets: [&[u8; 32]; 2],
    new_holder_pubkey: [u8; 33],
    new_exit_preimage: [u8; EXIT_PREIMAGE_LEN],
    note_commitment: [u8; 33],
    fee_utxo: FundingUtxo,
    fee_secret: &[u8; 32],
    fee_rate_sat_per_vb: u64,
    network: Network,
) -> VaultTxResult<CooperativeRotationTx> {
    if fee_rate_sat_per_vb == 0 {
        return Err(VaultTxError::ZeroFeeRate);
    }
    if fee_utxo.outpoint == old_outpoint {
        return Err(VaultTxError::DuplicateOutpoint);
    }
    old_vault.validate()?;
    validate_compressed_pubkey(&new_holder_pubkey)
        .map_err(|_| VaultTxError::KeyMismatch("new_holder_pubkey off-curve"))?;

    let holder_key = SecretKey::from_bytes(*old_holder_secret, network)
        .map_err(|_| VaultTxError::InvalidSecretKey("old_holder_secret"))?;
    if holder_key.compressed_pubkey() != *old_vault.holder_pubkey() {
        return Err(VaultTxError::KeyMismatch("old_holder_secret != old_vault.holder_pubkey"));
    }

    // Resolve the two operator keys and order them in exact `old_vault.operator_pubkeys()`
    // script order so Bitcoin's `OP_CHECKMULTISIG` verifies both cleanly.
    let op_keys: [SecretKey; 2] = [
        SecretKey::from_bytes(*operator_secrets[0], network)
            .map_err(|_| VaultTxError::InvalidSecretKey("operator_secret[0]"))?,
        SecretKey::from_bytes(*operator_secrets[1], network)
            .map_err(|_| VaultTxError::InvalidSecretKey("operator_secret[1]"))?,
    ];
    let mut positioned_ops: Vec<(usize, &SecretKey)> = Vec::with_capacity(2);
    for (k_idx, key) in op_keys.iter().enumerate() {
        let pk = key.compressed_pubkey();
        let pos = old_vault
            .operator_pubkeys()
            .iter()
            .position(|op| *op == pk)
            .ok_or(VaultTxError::OperatorNotInVault(k_idx))?;
        positioned_ops.push((pos, key));
    }
    if positioned_ops[0].0 == positioned_ops[1].0 {
        return Err(VaultTxError::DuplicateOperator);
    }
    positioned_ops.sort_by_key(|(pos, _)| *pos);

    let fee_key = SecretKey::from_bytes(*fee_secret, network)
        .map_err(|_| VaultTxError::InvalidSecretKey("fee_secret"))?;
    let fee_change_spk = p2wpkh_script_pubkey(&hash160(&fee_key.compressed_pubkey()));

    // Construct and verify the rotated vault descriptor (decremented CLTV).
    let new_preimage_hash = sha256(&new_exit_preimage);
    let new_vault = old_vault.rebind(new_holder_pubkey, new_preimage_hash)?;
    let new_vault_spk = new_vault.script_pubkey()?;
    let new_vault_ws = new_vault.witness_script();
    wallet_verify_vault(&new_vault, &new_vault_spk, &new_vault_ws)?;

    // Check sender-side rotation output policy (ensures old holder only signs
    // a rotation paying the exact intended recipient key & denomination).
    verify_rotation_outputs(old_vault, &new_vault, &new_holder_pubkey, &new_preimage_hash)?;

    let old_ws = old_vault.witness_script();
    let make_skeleton = |include_change: bool, change_val: u64| -> Transaction {
        let mut outputs = vec![TxOut {
            value: old_vault.denomination_sats(),
            script_pubkey: new_vault_spk.clone(),
        }];
        if include_change {
            outputs.push(TxOut {
                value: change_val,
                script_pubkey: fee_change_spk.clone(),
            });
        }
        Transaction {
            version: 2,
            inputs: vec![
                TxIn {
                    previous_output: to_wire_outpoint(&old_outpoint),
                    script_sig: Vec::new(),
                    sequence: NORMAL_SEQUENCE,
                    // Worst-case OP_IF cooperative witness:
                    // ["", op_sig1(72), op_sig2(72), holder_sig(72), [0x01], old_ws]
                    witness: vec![
                        Vec::new(),
                        vec![0u8; 72],
                        vec![0u8; 72],
                        vec![0u8; 72],
                        vec![0x01],
                        old_ws.clone(),
                    ],
                },
                TxIn {
                    previous_output: to_wire_outpoint(&fee_utxo.outpoint),
                    script_sig: Vec::new(),
                    sequence: NORMAL_SEQUENCE,
                    witness: vec![vec![0u8; 72], fee_key.compressed_pubkey().to_vec()],
                },
            ],
            outputs,
            lock_time: 0,
        }
    };

    let skel_with_change = make_skeleton(true, 0);
    let fee_with_change = (skel_with_change.vsize() as u64)
        .checked_mul(fee_rate_sat_per_vb)
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
    let need_with_change = fee_with_change.checked_add(DUST_LIMIT_SATS);
    let mut tx = if need_with_change.is_some_and(|threshold| fee_utxo.value_sats >= threshold) {
        if fee_with_change > MAX_VAULT_TX_FEE_SATS {
            return Err(VaultTxError::FeeExceedsCap {
                fee: fee_with_change,
                cap: MAX_VAULT_TX_FEE_SATS,
            });
        }
        let change = fee_utxo
            .value_sats
            .checked_sub(fee_with_change)
            .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
        make_skeleton(true, change)
    } else {
        let skel_no_change = make_skeleton(false, 0);
        let min_fee = (skel_no_change.vsize() as u64)
            .checked_mul(fee_rate_sat_per_vb)
            .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
        if fee_utxo.value_sats < min_fee {
            return Err(VaultTxError::InsufficientFunds {
                have: fee_utxo.value_sats,
                need: min_fee,
            });
        }
        if fee_utxo.value_sats > MAX_VAULT_TX_FEE_SATS {
            return Err(VaultTxError::FeeExceedsCap {
                fee: fee_utxo.value_sats,
                cap: MAX_VAULT_TX_FEE_SATS,
            });
        }
        make_skeleton(false, 0)
    };

    // Sign input 0 (old P2WSH vault, OP_IF cooperative branch) using BIP-143.
    let vault_sighash =
        bip143_p2wsh_sighash(&tx, 0, &old_ws, old_vault.denomination_sats())
            .map_err(|e| VaultTxError::SigningFailed(e.to_string()))?;

    let sign_and_verify = |key: &SecretKey, pk: &[u8; 33], label: &'static str| -> VaultTxResult<Vec<u8>> {
        let mut sig = key.sign_ecdsa_der(&vault_sighash);
        match verify_ecdsa_der(pk, &vault_sighash, &sig) {
            Ok(true) => {}
            _ => return Err(VaultTxError::SignatureInvalid(label)),
        }
        sig.push(SIGHASH_ALL);
        Ok(sig)
    };

    let op_sig_1 = sign_and_verify(
        positioned_ops[0].1,
        &positioned_ops[0].1.compressed_pubkey(),
        "operator_1",
    )?;
    let op_sig_2 = sign_and_verify(
        positioned_ops[1].1,
        &positioned_ops[1].1.compressed_pubkey(),
        "operator_2",
    )?;
    let holder_sig = sign_and_verify(&holder_key, old_vault.holder_pubkey(), "old_holder")?;

    tx.inputs[0].witness = vec![
        Vec::new(), // BIP-147 NULLDUMMY for OP_CHECKMULTISIG
        op_sig_1,
        op_sig_2,
        holder_sig,
        vec![0x01], // MINIMALIF true selector for OP_IF
        old_ws,
    ];

    // Sign input 1 (external P2WPKH fee input).
    sign_p2wpkh_input(&mut tx, 1, fee_utxo.value_sats, &fee_key)
        .map_err(|e| VaultTxError::SigningFailed(e.to_string()))?;

    // Audit witness classification: must classify unambiguously as Cooperative
    // (never UnilateralExit or Ambiguous) so scanners never mistake rotation for exit!
    if classify_vault_spend(&tx.inputs[0]) != VaultSpendBranch::Cooperative {
        return Err(VaultTxError::WitnessClassificationMismatch);
    }

    let raw = tx.serialize();
    let decoded = Transaction::deserialize(&raw).map_err(|_| VaultTxError::RoundTripMismatch)?;
    if decoded.serialize() != raw {
        return Err(VaultTxError::RoundTripMismatch);
    }

    let change_sats = tx.outputs.get(1).map_or(0, |o| o.value);
    let fee_sats = fee_utxo
        .value_sats
        .checked_sub(change_sats)
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
    let vsize = tx.vsize() as u64;
    let new_outpoint = Outpoint {
        tx_hash: tx.txid_bytes(),
        vout: 0,
    };
    let new_nullifier = derive_nullifier(&note_commitment, &new_outpoint);
    let new_exit_package = ExitPackage::new(
        new_outpoint,
        new_vault.clone(),
        new_exit_preimage,
        new_nullifier,
        note_commitment,
    )?;

    Ok(CooperativeRotationTx {
        txid_hex: tx.txid_hex(),
        tx,
        raw,
        old_outpoint,
        new_outpoint,
        new_vault,
        new_exit_package,
        fee_sats,
        change_sats,
        vsize,
    })
}

/// Output of [`build_cpfp_exit_bump_tx`]: a signed CPFP child transaction
/// lifting a parent unilateral exit to any target mempool fee rate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpfpExitBumpTx {
    pub tx: Transaction,
    pub raw: Vec<u8>,
    pub txid_hex: String,
    pub child_fee_sats: u64,
    pub combined_fee_sats: u64,
    pub combined_vsize: u64,
    pub effective_fee_rate_sat_per_vb: u64,
    pub change_sats: u64,
}

/// Build and sign a CPFP child transaction spending `parent`'s 1,000-sat
/// CPFP anchor (vout 2, P2WPKH owned by `anchor_secret`) together with an
/// external holder P2WPKH `fee_utxo` (`fee_secret`), paying any remaining
/// value to `change_script_pubkey`.
///
/// Guarantees that even the smallest 10,000-sat vault can exit and confirm
/// at arbitrarily high Bitcoin mempool fee rates (e.g., 500 sat/vB) where
/// the vault alone could not cover `267 * fee_rate`.
#[allow(clippy::too_many_arguments)]
pub fn build_cpfp_exit_bump_tx(
    parent: &SerializedExit,
    anchor_secret: &[u8; 32],
    fee_utxo: FundingUtxo,
    fee_secret: &[u8; 32],
    change_script_pubkey: &[u8],
    target_fee_rate_sat_per_vb: u64,
    network: Network,
) -> VaultTxResult<CpfpExitBumpTx> {
    if target_fee_rate_sat_per_vb == 0 {
        return Err(VaultTxError::ZeroFeeRate);
    }
    if !is_standard_spendable_script(change_script_pubkey) {
        return Err(VaultTxError::NonStandardScript("change_script_pubkey"));
    }
    if parent.tx.outputs.len() < 3 || parent.tx.outputs[2].value != CPFP_ANCHOR_SATS {
        return Err(VaultTxError::NonStandardScript("parent missing CPFP anchor at vout 2"));
    }

    let anchor_key = SecretKey::from_bytes(*anchor_secret, network)
        .map_err(|_| VaultTxError::InvalidSecretKey("anchor_secret"))?;
    let expected_anchor_spk = p2wpkh_script_pubkey(&hash160(&anchor_key.compressed_pubkey()));
    if parent.tx.outputs[2].script_pubkey != expected_anchor_spk {
        return Err(VaultTxError::KeyMismatch("anchor_secret != parent anchor scriptPubKey"));
    }

    let fee_key = SecretKey::from_bytes(*fee_secret, network)
        .map_err(|_| VaultTxError::InvalidSecretKey("fee_secret"))?;
    let anchor_outpoint = Outpoint {
        tx_hash: parent.tx.txid_bytes(),
        vout: 2,
    };
    if fee_utxo.outpoint == anchor_outpoint {
        return Err(VaultTxError::DuplicateOutpoint);
    }

    let total_in = CPFP_ANCHOR_SATS
        .checked_add(fee_utxo.value_sats)
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;

    let mut tx = Transaction {
        version: 2,
        inputs: vec![
            TxIn {
                previous_output: to_wire_outpoint(&anchor_outpoint),
                script_sig: Vec::new(),
                // Signal BIP-125 opt-in RBF (0xFFFF_FFFD) so an unconfirmed CPFP
                // exit child can be directly fee-replaced during escalating
                // mempool spikes without chaining a grandchild under BIP-125 limits.
                sequence: EXIT_SEQUENCE,
                witness: vec![vec![0u8; 72], anchor_key.compressed_pubkey().to_vec()],
            },
            TxIn {
                previous_output: to_wire_outpoint(&fee_utxo.outpoint),
                script_sig: Vec::new(),
                sequence: EXIT_SEQUENCE,
                witness: vec![vec![0u8; 72], fee_key.compressed_pubkey().to_vec()],
            },
        ],
        outputs: vec![TxOut {
            value: 0,
            script_pubkey: change_script_pubkey.to_vec(),
        }],
        lock_time: 0,
    };

    let child_vsize_est = tx.vsize() as u64;
    let required_child_fee = cpfp_child_fee(
        parent.vsize,
        child_vsize_est,
        target_fee_rate_sat_per_vb,
        parent.fee_sats,
    )?;
    // Enforce minimum child own-rate too so child is never below target rate.
    let child_own_min = child_vsize_est
        .checked_mul(target_fee_rate_sat_per_vb)
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
    let target_child_fee = required_child_fee.max(child_own_min);
    if target_child_fee > MAX_VAULT_TX_FEE_SATS {
        return Err(VaultTxError::FeeExceedsCap {
            fee: target_child_fee,
            cap: MAX_VAULT_TX_FEE_SATS,
        });
    }
    let need = target_child_fee
        .checked_add(DUST_LIMIT_SATS)
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
    if total_in < need {
        return Err(VaultTxError::InsufficientFunds {
            have: total_in,
            need,
        });
    }
    let change_sats = total_in
        .checked_sub(target_child_fee)
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
    tx.outputs[0].value = change_sats;

    sign_p2wpkh_input(&mut tx, 0, CPFP_ANCHOR_SATS, &anchor_key)
        .map_err(|e| VaultTxError::SigningFailed(e.to_string()))?;
    sign_p2wpkh_input(&mut tx, 1, fee_utxo.value_sats, &fee_key)
        .map_err(|e| VaultTxError::SigningFailed(e.to_string()))?;

    let raw = tx.serialize();
    let decoded = Transaction::deserialize(&raw).map_err(|_| VaultTxError::RoundTripMismatch)?;
    if decoded.serialize() != raw {
        return Err(VaultTxError::RoundTripMismatch);
    }

    let child_vsize = tx.vsize() as u64;
    let combined_vsize = parent
        .vsize
        .checked_add(child_vsize)
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
    let combined_fee_sats = parent
        .fee_sats
        .checked_add(target_child_fee)
        .ok_or(VaultTxError::ForceExit(ForceExitError::Overflow))?;
    let effective_fee_rate_sat_per_vb = combined_fee_sats / combined_vsize.max(1);

    Ok(CpfpExitBumpTx {
        txid_hex: tx.txid_hex(),
        tx,
        raw,
        child_fee_sats: target_child_fee,
        combined_fee_sats,
        combined_vsize,
        effective_fee_rate_sat_per_vb,
        change_sats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit_l1::build_and_serialize_exit;
    use crate::force_exit::{synthetic_pubkey, VaultOuterForm};

    #[test]
    fn cpfp_exit_bump_signals_bip125_rbf_on_all_inputs() {
        let holder_secret = sha256(b"vault-tx-cpfp-rbf-holder");
        let holder_pk = SecretKey::from_bytes(holder_secret, Network::Regtest)
            .unwrap()
            .compressed_pubkey();
        let fee_secret = sha256(b"vault-tx-cpfp-rbf-fee");
        let fee_pk = SecretKey::from_bytes(fee_secret, Network::Regtest)
            .unwrap()
            .compressed_pubkey();
        let holder_spk = p2wpkh_script_pubkey(&hash160(&holder_pk));
        let fee_spk = p2wpkh_script_pubkey(&hash160(&fee_pk));
        let preimage = sha256(b"vault-tx-cpfp-rbf-preimage");
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            100_000,
            holder_pk,
            [
                synthetic_pubkey(b"op1"),
                synthetic_pubkey(b"op2"),
                synthetic_pubkey(b"op3"),
            ],
            800_000,
            sha256(&preimage),
        )
        .unwrap();
        let outpoint = Outpoint {
            tx_hash: sha256(b"vault-tx-cpfp-rbf-outpoint"),
            vout: 0,
        };
        let mut note = [0u8; 33];
        note[0] = 0x02;
        note[1..].copy_from_slice(&sha256(b"vault-tx-cpfp-rbf-note"));
        let nf = derive_nullifier(&note, &outpoint);
        let pkg = ExitPackage::new(outpoint, vault.clone(), preimage, nf, note).unwrap();
        let parent = build_and_serialize_exit(
            &pkg,
            &holder_secret,
            2,
            vault.cltv_height(),
            &holder_spk,
            &holder_spk,
        )
        .unwrap();
        let bump = build_cpfp_exit_bump_tx(
            &parent,
            &holder_secret,
            FundingUtxo {
                outpoint: Outpoint {
                    tx_hash: sha256(b"vault-tx-cpfp-rbf-fee-utxo"),
                    vout: 1,
                },
                value_sats: 300_000,
            },
            &fee_secret,
            &fee_spk,
            500,
            Network::Regtest,
        )
        .unwrap();
        assert_eq!(bump.tx.inputs.len(), 2);
        assert!(
            bump.tx
                .inputs
                .iter()
                .all(|inp| inp.sequence == EXIT_SEQUENCE && inp.sequence <= 0xFFFF_FFFD),
            "CPFP exit child inputs must signal BIP-125 RBF (0xFFFF_FFFD)"
        );
        assert!(bump.effective_fee_rate_sat_per_vb >= 500);
    }
}

