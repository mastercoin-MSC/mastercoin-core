//! Spend verification for P2WSH inputs, using the local interpreter.

use mastercoin_wire::hash::sha256;
use mastercoin_wire::tx::Transaction;

use mastercoin_tx::crypto::verify_ecdsa_der;
use mastercoin_tx::sighash::bip143_p2wsh_sighash;

use crate::error::BitvmError;
use crate::interp::{execute, script_success, TxContext};
use crate::script::p2wsh_spk;

pub fn verify_p2wsh_spend(
    tx: &Transaction,
    input_index: usize,
    amount_sats: u64,
    script_pubkey: &[u8],
) -> Result<(), BitvmError> {
    let input = tx
        .inputs
        .get(input_index)
        .ok_or_else(|| BitvmError::InvalidInput("input index out of range".into()))?;
    if input.witness.len() < 2 {
        return Err(BitvmError::Script("P2WSH witness too short".into()));
    }
    let witness_script = input.witness.last().unwrap();
    if p2wsh_spk(witness_script) != script_pubkey {
        return Err(BitvmError::Script(
            "witness script hash does not match scriptPubKey".into(),
        ));
    }
    if sha256(witness_script).len() != 32 {
        return Err(BitvmError::Script("bad witness script hash".into()));
    }
    let sighash = bip143_p2wsh_sighash(tx, input_index, witness_script, amount_sats)
        .map_err(BitvmError::Sighash)?;
    let verify_sig = |pk: &[u8], sig: &[u8], hash: &[u8; 32]| -> bool {
        if pk.len() != 33 || sig.len() < 2 {
            return false;
        }
        let mut pk33 = [0u8; 33];
        pk33.copy_from_slice(pk);
        let der = &sig[..sig.len() - 1];
        verify_ecdsa_der(&pk33, hash, der).unwrap_or(false)
    };
    let ctx = TxContext {
        tx,
        input_index,
        amount_sats,
        script_code: witness_script,
        verify_sig: &verify_sig,
        sighash,
    };
    let mut stack: Vec<Vec<u8>> = input.witness[..input.witness.len() - 1].to_vec();
    execute(witness_script, &mut stack, &ctx)?;
    if !script_success(&stack) {
        return Err(BitvmError::Script("script did not return true".into()));
    }
    Ok(())
}
