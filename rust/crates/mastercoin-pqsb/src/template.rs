//! Omni Class C spend template and finalization for a PQSB lock.
//!
//! Shape rules enforced here (design doc section 2 + AGENTS.md Class
//! C gotchas):
//!
//! * single input: the P2SH-P2WSH PQSB lock prevout, so Omni's
//!   `vin[0]` sender attribution is the lock's P2SH address;
//! * exactly one OP_RETURN output, carrying the Omni Class C payload
//!   — the grind nonce lives on locktime/sequence, never here;
//! * the recipient is a classical P2PKH or P2SH script (never a
//!   witness program, never the Exodus address, never empty) and is
//!   the *highest-vout spendable* output, because `omnicored` picks
//!   that output as the Class C reference and skips Exodus;
//! * optional change therefore goes *before* the recipient.
//!
//! `finalize_spend` attaches the witness (openings, then the witness
//! script as the final witness item per BIP 141 P2WSH) and re-checks
//! the result: witness item sizes, single OP_RETURN, recipient last.
//! It produces a transaction value for inspection; nothing here
//! broadcasts anything. Mainnet use of the resulting transaction
//! is possible only through the guarded CLI path
//! (`mainnet_guard`), which refuses mainnet by default.

use mastercoin_wire::address::{Address, AddressKind};
use mastercoin_wire::Network;
use mastercoin_wire::script::{omni_class_c_script, OP_RETURN};
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, MAX_MONEY_SATS};

use crate::error::PqsbError;
use crate::grinder::PrototypeGrindHit;
use crate::prover::SpendWitness;
use crate::script::{
    P2shP2wshWrapper, MAX_STANDARD_WITNESS_ITEM_SIZE, MAX_STANDARD_WITNESS_STACK_ITEMS,
};

/// 20-byte P2PKH hash160 of Mainnet `1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`.
const EXODUS_MAINNET_HASH160: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];

/// 20-byte P2PKH hash160 of Testnet/Regtest `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`.
const EXODUS_TESTNET_HASH160: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

/// Exodus addresses whose use as recipient (or placeholder) silently
/// misroutes Class C tokens (AGENTS.md). Checked both by parsed address
/// and directly by 20-byte P2PKH script hash in [`validate_recipient_script`].
fn is_exodus_address(addr: &str) -> bool {
    addr == "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P" || addr == "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"
}

/// Validate a recipient *scriptPubKey* for the spend:
/// exactly a P2PKH (25 B) or P2SH (23 B) pattern with a nonzero hash,
/// and never the Mainnet or Testnet/Regtest Exodus P2PKH scriptPubKey
/// (which `omnicored` explicitly skips during Class C reference selection).
pub fn validate_recipient_script(script_pubkey: &[u8]) -> Result<(), PqsbError> {
    let p2pkh = script_pubkey.len() == 25
        && script_pubkey[0] == 0x76 // OP_DUP
        && script_pubkey[1] == 0xa9 // OP_HASH160
        && script_pubkey[2] == 20
        && script_pubkey[23] == 0x88 // OP_EQUALVERIFY
        && script_pubkey[24] == 0xac; // OP_CHECKSIG
    let p2sh = script_pubkey.len() == 23
        && script_pubkey[0] == 0xa9
        && script_pubkey[1] == 20
        && script_pubkey[22] == 0x87; // OP_EQUAL
    if !p2pkh && !p2sh {
        return Err(PqsbError::InvalidRecipient(
            "recipient scriptPubKey is not a classical P2PKH/P2SH pattern; \
             witness programs and empty scripts are refused for Omni sender/recipient handling"
                .into(),
        ));
    }
    let hash: &[u8] = if p2pkh {
        &script_pubkey[3..23]
    } else {
        &script_pubkey[2..22]
    };
    if hash.iter().all(|&b| b == 0) {
        return Err(PqsbError::InvalidRecipient(
            "recipient hash is all zeros (empty-script class)".into(),
        ));
    }
    if p2pkh && (hash == EXODUS_MAINNET_HASH160 || hash == EXODUS_TESTNET_HASH160) {
        return Err(PqsbError::InvalidRecipient(
            "Exodus scriptPubKey: omnicored explicitly skips Exodus as a Class C reference, which would misroute tokens".into(),
        ));
    }
    Ok(())
}

/// Validate a recipient address string for the active chain `network`:
/// refuse Exodus, witness kinds, unparsable strings, and any address whose
/// parsed network does not match `network`, then defer to the script
/// pattern check.
///
/// Testnet and Regtest share the classical base58 version bytes
/// (`0x6f`/`0xc4`, see `Network::p2pkh_version`), so a classical address
/// cannot distinguish them and they form one network family here; Mainnet
/// never matches either. There is no network-free overload: every caller
/// must name the active chain.
pub fn validate_recipient_address(
    addr: &str,
    network: Network,
) -> Result<Vec<u8>, PqsbError> {
    if is_exodus_address(addr) {
        return Err(PqsbError::InvalidRecipient(
            "Exodus address: omnicored explicitly skips it as a Class C reference, which would misroute the tokens".into(),
        ));
    }
    let parsed = Address::parse(addr)
        .map_err(|e| PqsbError::InvalidRecipient(format!("unparsable address: {e}")))?;
    let expected_main = network == Network::Mainnet;
    let parsed_main = parsed.network == Network::Mainnet;
    if parsed_main != expected_main {
        return Err(PqsbError::InvalidRecipient(format!(
            "network mismatch: active chain is {network:?} but recipient address parses as {:?}",
            parsed.network
        )));
    }
    match parsed.kind {
        AddressKind::P2pkh(_) | AddressKind::P2sh(_) => {}
        _ => {
            return Err(PqsbError::InvalidRecipient(
                "recipient must be classical P2PKH/P2SH for this prototype".into(),
            ))
        }
    }
    let script = parsed.script_pubkey();
    validate_recipient_script(&script)?;
    Ok(script)
}

/// Validate a standard Bitcoin recipient *scriptPubKey* for a pure
/// BTC-only PQSB spend (no Omni Class C reference-output rules):
/// accepts P2PKH (25 B), P2SH (23 B), P2WPKH (22 B), P2WSH (34 B),
/// and P2TR (34 B), always refusing empty scripts, all-zero hashes,
/// and the unspendable Mastercoin Exodus burn scriptPubKeys.
pub fn validate_btc_recipient_script(script_pubkey: &[u8]) -> Result<(), PqsbError> {
    let p2pkh = script_pubkey.len() == 25
        && script_pubkey[0] == 0x76
        && script_pubkey[1] == 0xa9
        && script_pubkey[2] == 20
        && script_pubkey[23] == 0x88
        && script_pubkey[24] == 0xac;
    let p2sh = script_pubkey.len() == 23
        && script_pubkey[0] == 0xa9
        && script_pubkey[1] == 20
        && script_pubkey[22] == 0x87;
    let p2wpkh = script_pubkey.len() == 22 && script_pubkey[0] == 0x00 && script_pubkey[1] == 20;
    let p2wsh = script_pubkey.len() == 34 && script_pubkey[0] == 0x00 && script_pubkey[1] == 32;
    let p2tr = script_pubkey.len() == 34 && script_pubkey[0] == 0x51 && script_pubkey[1] == 32;
    let hash: &[u8] = if p2pkh {
        &script_pubkey[3..23]
    } else if p2sh || p2wpkh {
        &script_pubkey[2..22]
    } else if p2wsh || p2tr {
        &script_pubkey[2..34]
    } else {
        return Err(PqsbError::InvalidRecipient(
            "recipient scriptPubKey is not a standard Bitcoin output (P2PKH/P2SH/P2WPKH/P2WSH/P2TR)"
                .into(),
        ));
    };
    if hash.iter().all(|&b| b == 0) {
        return Err(PqsbError::InvalidRecipient(
            "recipient script hash/program is all zeros".into(),
        ));
    }
    if p2pkh && (hash == EXODUS_MAINNET_HASH160 || hash == EXODUS_TESTNET_HASH160) {
        return Err(PqsbError::InvalidRecipient(
            "Exodus scriptPubKey is an unspendable burn address; refusing pure BTC spend".into(),
        ));
    }
    Ok(())
}

/// Validate a standard Bitcoin recipient address string for a pure
/// BTC-only PQSB spend on the active chain `network`.
///
/// Witness addresses (`P2WPKH`, `P2WSH`, `P2TR`) carry distinct Bech32/Bech32m
/// HRPs across all three network families (`bc` = Mainnet, `tb` = Testnet/Signet,
/// `bcrt` = Regtest) and must match `network` strictly. Classical Base58
/// addresses (`P2PKH`, `P2SH`) share version bytes `0x6f`/`0xc4` between
/// Testnet/Signet and Regtest while strictly isolating Mainnet (`0x00`/`0x05`).
/// The unspendable Mastercoin Exodus burn addresses are always refused.
pub fn validate_btc_recipient_address(
    addr: &str,
    network: Network,
) -> Result<Vec<u8>, PqsbError> {
    if is_exodus_address(addr) {
        return Err(PqsbError::InvalidRecipient(
            "Exodus address is an unspendable burn address; refusing pure BTC spend".into(),
        ));
    }
    let parsed = Address::parse(addr)
        .map_err(|e| PqsbError::InvalidRecipient(format!("unparsable address: {e}")))?;
    match parsed.kind {
        AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_) => {
            if parsed.network != network {
                return Err(PqsbError::InvalidRecipient(format!(
                    "network mismatch: active chain is {network:?} (HRP '{}') but witness address parses as {:?} (HRP '{}')",
                    network.bech32_hrp(),
                    parsed.network,
                    parsed.network.bech32_hrp()
                )));
            }
        }
        AddressKind::P2pkh(_) | AddressKind::P2sh(_) => {
            let expected_main = network == Network::Mainnet;
            let parsed_main = parsed.network == Network::Mainnet;
            if parsed_main != expected_main {
                return Err(PqsbError::InvalidRecipient(format!(
                    "network mismatch: active chain is {network:?} but recipient address parses as {:?}",
                    parsed.network
                )));
            }
        }
    }
    let script = parsed.script_pubkey();
    validate_btc_recipient_script(&script)?;
    Ok(script)
}

/// Inputs to the pure BTC-only PQSB spend template builder (zero OP_RETURN).
#[derive(Debug, Clone)]
pub struct BtcTemplateArgs {
    /// The funded PQSB lock prevout (`vin[0]`).
    pub lock_prevout: OutPoint,
    /// Wrapper derived from the built witness script.
    pub wrapper: P2shP2wshWrapper,
    /// Recipient scriptPubKey (standard P2PKH/P2SH/P2WPKH/P2WSH/P2TR).
    pub recipient_script_pubkey: Vec<u8>,
    /// Recipient amount in satoshis (`1..=MAX_MONEY_SATS`).
    pub recipient_value_sats: u64,
    /// Optional (scriptPubKey, value) change output.
    pub change: Option<(Vec<u8>, u64)>,
}

/// Build a pure BTC-only PQSB grind template: single PQSB lock input,
/// zero `OP_RETURN` outputs, and outputs `[(change)?, recipient]`.
pub fn build_btc_template(
    args: &BtcTemplateArgs,
    median_time_past: u32,
) -> Result<Transaction, PqsbError> {
    validate_btc_recipient_script(&args.recipient_script_pubkey)?;
    if args.recipient_script_pubkey == args.wrapper.script_pubkey {
        return Err(PqsbError::InvalidRecipient(
            "recipient cannot be the retiring one-time PQSB lock itself (HORS single-use retirement rule)".into(),
        ));
    }
    if args.recipient_value_sats == 0 {
        return Err(PqsbError::InvalidRecipient(
            "recipient value is zero; omit or supply a positive satoshi amount".into(),
        ));
    }
    if args.recipient_value_sats > MAX_MONEY_SATS {
        return Err(PqsbError::InvalidRecipient(format!(
            "recipient value ({}) exceeds Bitcoin MAX_MONEY ({MAX_MONEY_SATS} sats)",
            args.recipient_value_sats
        )));
    }
    let mut total_out = args.recipient_value_sats;
    if let Some((change_script, change_value)) = &args.change {
        validate_btc_recipient_script(change_script)
            .map_err(|e| PqsbError::InvalidTemplate(format!("invalid change output: {e}")))?;
        if change_script == &args.wrapper.script_pubkey {
            return Err(PqsbError::InvalidTemplate(
                "change output cannot pay back into the retiring one-time PQSB lock".into(),
            ));
        }
        if *change_value == 0 {
            return Err(PqsbError::InvalidTemplate(
                "change value is zero; omit the output instead".into(),
            ));
        }
        if *change_value > MAX_MONEY_SATS {
            return Err(PqsbError::InvalidTemplate(format!(
                "change value ({change_value}) exceeds Bitcoin MAX_MONEY ({MAX_MONEY_SATS} sats)"
            )));
        }
        total_out = total_out
            .checked_add(*change_value)
            .ok_or_else(|| PqsbError::InvalidTemplate("output value overflow".into()))?;
        if total_out > MAX_MONEY_SATS {
            return Err(PqsbError::InvalidTemplate(format!(
                "total outputs ({total_out}) exceed Bitcoin MAX_MONEY ({MAX_MONEY_SATS} sats)"
            )));
        }
    }
    let first_nonce = crate::grinder::nonce_at(median_time_past, 0)?;

    let mut outputs = Vec::with_capacity(2);
    if let Some((change_script, change_value)) = &args.change {
        outputs.push(TxOut {
            value: *change_value,
            script_pubkey: change_script.clone(),
        });
    }
    outputs.push(TxOut {
        value: args.recipient_value_sats,
        script_pubkey: args.recipient_script_pubkey.clone(),
    });

    Ok(Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: args.lock_prevout.clone(),
            script_sig: args.wrapper.script_sig(),
            sequence: first_nonce.sequence_vin0,
            witness: vec![],
        }],
        outputs,
        lock_time: first_nonce.locktime,
    })
}

/// Offline cryptographic verification of a claimed funding UTXO (`expected_prevout`,
/// `expected_value_sats`, and optionally the derived PQSB lock `scriptPubKey`)
/// against the raw serialized funding transaction (`--prev-tx-hex` / `--prev-tx-file`).
///
/// Both CLI spend paths require the raw funding transaction
/// (`--prev-tx-hex` / `--prev-tx-file`) and call this before burning the
/// one-time lock, so a mis-typed `--prev-sats`, `--prev-vout`,
/// RBF-replaced `--prev-txid`, or mismatched
/// `--seed-file`/`--profile` is refused while the lock is
/// still unburned. The P2SH `scriptPubKey` (`OP_HASH160 <hash>
/// OP_EQUAL`) is byte-identical on every network, so this comparison
/// binds the seed and profile but cannot detect a wrong `--network`;
/// network binding comes from address validation against the active
/// chain, not from this check. Callers must invoke it pre-burn; this
/// check alone does not burn or reserve anything.
pub fn validate_prevout_against_raw_tx(
    raw_prev_tx: &[u8],
    expected_prevout: &OutPoint,
    expected_value_sats: u64,
    expected_lock_script_pubkey: Option<&[u8]>,
) -> Result<(), PqsbError> {
    let tx = Transaction::deserialize(raw_prev_tx).map_err(|e| {
        PqsbError::InvalidTemplate(format!("cannot deserialize funding transaction: {e}"))
    })?;
    if tx.txid_bytes() != expected_prevout.txid {
        return Err(PqsbError::InvalidTemplate(format!(
            "funding transaction txid mismatch: raw tx hashes to {} but --prev-txid is {} \
             (verify confirmed txid and ensure funding was not RBF-replaced)",
            tx.txid_hex(),
            expected_prevout.display_txid()
        )));
    }
    let vout_idx = usize::try_from(expected_prevout.vout).map_err(|_| {
        PqsbError::InvalidTemplate(format!(
            "--prev-vout {} overflows platform index",
            expected_prevout.vout
        ))
    })?;
    let out = tx.outputs.get(vout_idx).ok_or_else(|| {
        PqsbError::InvalidTemplate(format!(
            "funding transaction {} has {} output(s); --prev-vout {} is out of range",
            tx.txid_hex(),
            tx.outputs.len(),
            expected_prevout.vout
        ))
    })?;
    if out.value != expected_value_sats {
        return Err(PqsbError::InvalidTemplate(format!(
            "funding output {}:{} holds {} sats, but --prev-sats is {} sats",
            tx.txid_hex(),
            expected_prevout.vout,
            out.value,
            expected_value_sats
        )));
    }
    if let Some(lock_spk) = expected_lock_script_pubkey {
        if out.script_pubkey != lock_spk {
            return Err(PqsbError::InvalidTemplate(format!(
                "funding output {}:{} scriptPubKey ({}) does not match this lock's derived \
                 P2SH-P2WSH scriptPubKey ({}); check --seed-file and --profile \
                 (the scriptPubKey is network-independent and cannot verify --network)",
                tx.txid_hex(),
                expected_prevout.vout,
                mastercoin_wire::hex::encode(&out.script_pubkey),
                mastercoin_wire::hex::encode(lock_spk)
            )));
        }
    }
    Ok(())
}

/// Inputs to the Class C template builder. Amounts are explicit —
/// this crate does no coin selection and no fee estimation; it only
/// assembles the template the grinder stamps nonces onto.
#[derive(Debug, Clone)]
pub struct ClassCTemplateArgs {
    /// The funded PQSB lock prevout (`vin[0]`).
    pub lock_prevout: OutPoint,
    /// Wrapper derived from the built witness script (scriptSig and
    /// the funding scriptPubKey both come from here).
    pub wrapper: P2shP2wshWrapper,
    /// Recipient scriptPubKey (validated classical P2PKH/P2SH).
    pub recipient_script_pubkey: Vec<u8>,
    /// Recipient amount in satoshis (Omni dust discipline is the
    /// caller's — this builder only refuses zero-value spendable
    /// outputs, which would be unspendable noise).
    pub recipient_value_sats: u64,
    /// Omni payload bytes *without* the `omni` marker (the builder
    /// adds the Class C framing via `mastercoin-wire`).
    pub omni_payload: Vec<u8>,
    /// Optional (scriptPubKey, value) change output, placed before
    /// the recipient. Must be classical too.
    pub change: Option<(Vec<u8>, u64)>,
}

/// Build the grind template: outputs are
/// `[OP_RETURN omni-payload, (change)?, recipient]` so the recipient
/// is the highest-vout spendable output. Locktime/sequence start at
/// the first candidate of the grind enumeration for the given MTP
/// (`sequence = 0xFFFF_FFFF`, `locktime = mtp`); the grinder restamps
/// them per trial.
pub fn build_class_c_template(
    args: &ClassCTemplateArgs,
    median_time_past: u32,
) -> Result<Transaction, PqsbError> {
    validate_recipient_script(&args.recipient_script_pubkey)?;
    if args.recipient_script_pubkey == args.wrapper.script_pubkey {
        return Err(PqsbError::InvalidRecipient(
            "recipient cannot be the retiring one-time PQSB lock itself (HORS single-use retirement rule)".into(),
        ));
    }
    if args.recipient_value_sats == 0 {
        return Err(PqsbError::InvalidRecipient(
            "recipient value is zero; a zero-value spendable output cannot be the Class C reference".into(),
        ));
    }
    if let Some((change_script, change_value)) = &args.change {
        validate_recipient_script(change_script)
            .map_err(|e| PqsbError::InvalidTemplate(format!("invalid change output: {e}")))?;
        if change_script == &args.wrapper.script_pubkey {
            return Err(PqsbError::InvalidTemplate(
                "change output cannot pay back into the retiring one-time PQSB lock".into(),
            ));
        }
        if *change_value == 0 {
            return Err(PqsbError::InvalidTemplate(
                "change value is zero; omit the output instead".into(),
            ));
        }
    }
    let op_return = omni_class_c_script(&args.omni_payload, true)
        .map_err(|e| PqsbError::InvalidTemplate(format!("Omni payload framing failed: {e}")))?;
    let first_nonce = crate::grinder::nonce_at(median_time_past, 0)?;

    let mut outputs = Vec::with_capacity(3);
    outputs.push(TxOut {
        value: 0,
        script_pubkey: op_return,
    });
    if let Some((change_script, change_value)) = &args.change {
        outputs.push(TxOut {
            value: *change_value,
            script_pubkey: change_script.clone(),
        });
    }
    outputs.push(TxOut {
        value: args.recipient_value_sats,
        script_pubkey: args.recipient_script_pubkey.clone(),
    });

    Ok(Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: args.lock_prevout.clone(),
            script_sig: args.wrapper.script_sig(),
            sequence: first_nonce.sequence_vin0,
            witness: vec![],
        }],
        outputs,
        lock_time: first_nonce.locktime,
    })
}

/// Count OP_RETURN outputs in a transaction (first byte of the
/// scriptPubKey; `is_unspendable`'s prefix rule).
pub fn count_op_return_outputs(tx: &Transaction) -> usize {
    tx.outputs
        .iter()
        .filter(|o| o.script_pubkey.first() == Some(&OP_RETURN))
        .count()
}

/// BIP 141 witness stack for the spend input: the prover's opening
/// items followed by the witness script as the final item.
pub fn witness_stack(witness: &SpendWitness, witness_script: &[u8]) -> Vec<Vec<u8>> {
    let mut stack = witness.items.clone();
    stack.push(witness_script.to_vec());
    stack
}

/// Finalize a grind hit into a complete spend transaction: stamp the
/// winning nonce (already stamped in `hit.candidate`, re-asserted
/// here), attach the witness stack, and re-validate the shape rules
/// on the *result* rather than trusting the inputs.
pub fn finalize_spend(
    hit: &PrototypeGrindHit,
    witness: &SpendWitness,
    witness_script: &[u8],
) -> Result<Transaction, PqsbError> {
    let mut tx = hit.candidate.clone();
    if tx.inputs.len() != 1 {
        return Err(PqsbError::InvalidTemplate(format!(
            "prototype spend must be single-input, got {}",
            tx.inputs.len()
        )));
    }
    // Re-assert the winning nonce: a candidate whose locktime or
    // sequence drifted from the hit would invalidate the digests the
    // prover selected against.
    tx.lock_time = hit.nonce.locktime;
    tx.inputs[0].sequence = hit.nonce.sequence_vin0;

    if witness.items.len() + 1 > MAX_STANDARD_WITNESS_STACK_ITEMS {
        return Err(PqsbError::ScriptPolicy(format!(
            "witness stack would hold {} items > {MAX_STANDARD_WITNESS_STACK_ITEMS} policy",
            witness.items.len() + 1
        )));
    }
    if witness
        .items
        .iter()
        .any(|i| i.len() > MAX_STANDARD_WITNESS_ITEM_SIZE)
    {
        return Err(PqsbError::ScriptPolicy(format!(
            "a witness opening exceeds {MAX_STANDARD_WITNESS_ITEM_SIZE} bytes policy"
        )));
    }
    tx.inputs[0].witness = witness_stack(witness, witness_script);

    // Re-validate the assembled transaction shape.
    if count_op_return_outputs(&tx) != 1 {
        return Err(PqsbError::InvalidTemplate(format!(
            "final transaction has {} OP_RETURN outputs, expected exactly the one Omni Class C output",
            count_op_return_outputs(&tx)
        )));
    }
    let last = tx.outputs.last().ok_or_else(|| {
        PqsbError::InvalidTemplate("final transaction has no outputs".into())
    })?;
    validate_recipient_script(&last.script_pubkey).map_err(|_| {
        PqsbError::InvalidTemplate(
            "highest-vout output of the final transaction is not the classical recipient".into(),
        )
    })?;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::SecretPool;
    use crate::params::PuzzleParams;
    use crate::script::{build_prototype_witness_script, wrap_p2sh_p2wsh, CommitmentPool};
    use mastercoin_wire::script::{
        omni_class_c_script, p2pkh_script_pubkey, p2sh_script_pubkey, p2wsh_script_pubkey,
        parse_omni_class_c_script,
    };

    const MTP: u32 = 1_796_000_000;

    fn setup() -> (PuzzleParams, Vec<u8>, P2shP2wshWrapper) {
        let puzzle = PuzzleParams::prototype_test();
        let secrets = SecretPool::from_seed(&[21u8; 32], puzzle.pool_size).unwrap();
        let pool = CommitmentPool::new_sized(secrets.commitments(), puzzle.pool_size).unwrap();
        let script = build_prototype_witness_script(&pool, &puzzle).unwrap();
        let wrapper = wrap_p2sh_p2wsh(&script).unwrap();
        (puzzle, script, wrapper)
    }

    fn args(wrapper: P2shP2wshWrapper) -> ClassCTemplateArgs {
        ClassCTemplateArgs {
            lock_prevout: OutPoint { txid: [0x55; 32], vout: 2 },
            wrapper,
            recipient_script_pubkey: p2pkh_script_pubkey(&[0x66; 20]),
            recipient_value_sats: 546,
            omni_payload: vec![0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0x98, 0x96, 0x80, 0],
            change: None,
        }
    }

    #[test]
    fn recipient_validation_accepts_classical_only() {
        assert!(validate_recipient_script(&p2pkh_script_pubkey(&[1u8; 20])).is_ok());
        assert!(validate_recipient_script(&p2sh_script_pubkey(&[1u8; 20])).is_ok());
        // Witness programs, empty, OP_RETURN, zero hash: refused.
        assert!(validate_recipient_script(&p2wsh_script_pubkey(&[1u8; 32])).is_err());
        assert!(validate_recipient_script(&[]).is_err());
        assert!(validate_recipient_script(&omni_class_c_script(&[0u8; 4], true).unwrap()).is_err());
        assert!(validate_recipient_script(&p2pkh_script_pubkey(&[0u8; 20])).is_err());
        // Exodus by address string AND directly by raw P2PKH scriptPubKey (both network forms).
        assert!(matches!(
            validate_recipient_address("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", Network::Mainnet),
            Err(PqsbError::InvalidRecipient(_))
        ));
        assert!(matches!(
            validate_recipient_address("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv", Network::Regtest),
            Err(PqsbError::InvalidRecipient(_))
        ));
        assert!(matches!(
            validate_recipient_script(&p2pkh_script_pubkey(&EXODUS_MAINNET_HASH160)),
            Err(PqsbError::InvalidRecipient(_))
        ));
        assert!(matches!(
            validate_recipient_script(&p2pkh_script_pubkey(&EXODUS_TESTNET_HASH160)),
            Err(PqsbError::InvalidRecipient(_))
        ));
        let mut ex_args = args(setup().2);
        ex_args.recipient_script_pubkey = p2pkh_script_pubkey(&EXODUS_TESTNET_HASH160);
        assert!(build_class_c_template(&ex_args, MTP).is_err());
        assert!(validate_recipient_address("not an address", Network::Regtest).is_err());
    }

    #[test]
    fn mainnet_recipient_on_testnet_params_is_refused() {
        // Canonical cross-network attack: a Mainnet recipient template spent
        // under signet/testnet (Network::Testnet) or regtest params, and the
        // mirror image. All refused; same-network forms accepted.
        const MAINNET_ADDR: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        const TESTNET_ADDR: &str = "mg8Jz5776UdyiYcBb9Z873NTozEiADRW5H";
        assert!(matches!(
            validate_recipient_address(MAINNET_ADDR, Network::Testnet),
            Err(PqsbError::InvalidRecipient(_))
        ));
        assert!(matches!(
            validate_recipient_address(MAINNET_ADDR, Network::Regtest),
            Err(PqsbError::InvalidRecipient(_))
        ));
        assert!(matches!(
            validate_recipient_address(TESTNET_ADDR, Network::Mainnet),
            Err(PqsbError::InvalidRecipient(_))
        ));
        assert!(validate_recipient_address(MAINNET_ADDR, Network::Mainnet).is_ok());
        assert!(validate_recipient_address(TESTNET_ADDR, Network::Testnet).is_ok());
        // Regtest shares testnet's classical version bytes (one family).
        assert!(validate_recipient_address(TESTNET_ADDR, Network::Regtest).is_ok());
    }

    #[test]
    fn template_shape_recipient_last_single_op_return() {
        let (_p, _s, wrapper) = setup();
        let mut a = args(wrapper.clone());
        a.change = Some((p2pkh_script_pubkey(&[0x77; 20]), 1000));
        let tx = build_class_c_template(&a, MTP).unwrap();
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.outputs.len(), 3);
        assert_eq!(count_op_return_outputs(&tx), 1);
        // OP_RETURN carries the payload verbatim after the marker.
        let payload = parse_omni_class_c_script(&tx.outputs[0].script_pubkey).unwrap();
        assert_eq!(payload, a.omni_payload.as_slice());
        // Change precedes the recipient; recipient is highest vout.
        assert_eq!(tx.outputs[1].value, 1000);
        assert_eq!(tx.outputs[2].script_pubkey, a.recipient_script_pubkey);
        // scriptSig is the nested-SegWit push of the redeemScript.
        assert_eq!(tx.inputs[0].script_sig, wrapper.script_sig());
        // Without change: recipient is still last (vout 1).
        let tx2 = build_class_c_template(&args(wrapper), MTP).unwrap();
        assert_eq!(tx2.outputs.len(), 2);
        assert_eq!(tx2.outputs[1].value, 546);
        // First-candidate nonce fields (strictly < MTP per BIP 113 finality).
        assert_eq!(tx2.lock_time, MTP - 1);
        assert_eq!(tx2.inputs[0].sequence, 0xFFFF_FFFF);
    }

    #[test]
    fn template_refuses_bad_recipient_and_zero_values() {
        let (_p, _s, wrapper) = setup();
        let mut a = args(wrapper.clone());
        a.recipient_script_pubkey = p2wsh_script_pubkey(&[1u8; 32]);
        assert!(build_class_c_template(&a, MTP).is_err());
        let mut a = args(wrapper.clone());
        a.recipient_value_sats = 0;
        assert!(build_class_c_template(&a, MTP).is_err());
        // Paying recipient or change back into the retiring one-time PQSB lock is refused.
        let mut self_recip = args(wrapper.clone());
        self_recip.recipient_script_pubkey = wrapper.script_pubkey.clone();
        assert!(build_class_c_template(&self_recip, MTP).is_err());
        let mut self_change = args(wrapper.clone());
        self_change.change = Some((wrapper.script_pubkey.clone(), 1000));
        assert!(build_class_c_template(&self_change, MTP).is_err());
        let mut a = args(wrapper);
        a.change = Some((p2pkh_script_pubkey(&[0x77; 20]), 0));
        assert!(build_class_c_template(&a, MTP).is_err());
        // Oversize Omni payload for one standard OP_RETURN: loud error.
        let mut a = args(setup().2);
        a.omni_payload = vec![0u8; 200];
        assert!(build_class_c_template(&a, MTP).is_err());
    }

    #[test]
    fn validate_prevout_against_raw_tx_catches_txid_vout_sats_and_lock_script_mismatches() {
        let (_p, _s, wrapper) = setup();
        // Witness-bearing funding tx (so wtxid != txid; validator MUST match stripped BIP 144 txid).
        let funding_tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: [0xAB; 32],
                    vout: 0,
                },
                script_sig: vec![],
                sequence: 0xFFFF_FFFD,
                witness: vec![vec![0x30, 0x44, 0x01], vec![0x02; 33]],
            }],
            outputs: vec![
                TxOut {
                    value: 12_345,
                    script_pubkey: p2pkh_script_pubkey(&[0x44; 20]),
                },
                TxOut {
                    value: 50_000,
                    script_pubkey: wrapper.script_pubkey.clone(),
                },
            ],
            lock_time: 0,
        };
        let raw_segwit = funding_tx.serialize();
        let expected_outpoint = OutPoint {
            txid: funding_tx.txid_bytes(),
            vout: 1,
        };

        // 1. Valid SegWit and legacy serializations both pass.
        validate_prevout_against_raw_tx(
            &raw_segwit,
            &expected_outpoint,
            50_000,
            Some(&wrapper.script_pubkey),
        )
        .expect("matching SegWit funding tx must pass");
        let mut legacy_tx = funding_tx.clone();
        legacy_tx.inputs[0].witness.clear();
        validate_prevout_against_raw_tx(
            &legacy_tx.serialize(),
            &expected_outpoint,
            50_000,
            Some(&wrapper.script_pubkey),
        )
        .expect("matching non-witness funding tx must pass");

        // 2. Corrupt bytes refused.
        assert!(validate_prevout_against_raw_tx(
            &[0x00, 0x01, 0x02],
            &expected_outpoint,
            50_000,
            Some(&wrapper.script_pubkey),
        )
        .is_err());

        // 3. Wrong txid (e.g. RBF-replaced funding tx or wtxid passed by mistake) refused.
        let mut wrong_txid = expected_outpoint.clone();
        wrong_txid.txid[0] ^= 0x01;
        let err = validate_prevout_against_raw_tx(
            &raw_segwit,
            &wrong_txid,
            50_000,
            Some(&wrapper.script_pubkey),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("txid"), "{err}");

        // 4. Out-of-range vout refused.
        let mut bad_vout = expected_outpoint.clone();
        bad_vout.vout = 2;
        let err = validate_prevout_against_raw_tx(
            &raw_segwit,
            &bad_vout,
            50_000,
            Some(&wrapper.script_pubkey),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("has 2 output(s)"), "{err}");

        // 5. Wrong vout (pointing at P2PKH change output 0 instead of lock output 1) refused.
        let mut change_vout = expected_outpoint.clone();
        change_vout.vout = 0;
        let err = validate_prevout_against_raw_tx(
            &raw_segwit,
            &change_vout,
            12_345,
            Some(&wrapper.script_pubkey),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("scriptPubKey"), "{err}");

        // 6. 1-satoshi --prev-sats typo refused (would corrupt BIP 143 sighash post-burn!).
        let err = validate_prevout_against_raw_tx(
            &raw_segwit,
            &expected_outpoint,
            50_001,
            Some(&wrapper.script_pubkey),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("50000 sats") && err.contains("50001 sats"), "{err}");
    }
}


