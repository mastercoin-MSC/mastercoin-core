//! Local broadcast transaction sanity checks using `mastercoin-wire`.

use mastercoin_wire::{hex, Transaction};

use crate::config::BroadcastConfig;

#[derive(Debug, Clone)]
pub struct ValidatedTx {
    pub txid: String,
    pub raw_bytes: usize,
    pub vsize: usize,
}

/// Decode and sanity-check a raw hex transaction before forwarding `sendrawtransaction`.
pub fn validate_broadcast_tx(
    raw_hex: &str,
    cfg: &BroadcastConfig,
) -> Result<ValidatedTx, String> {
    let raw = hex::decode(raw_hex).map_err(|e| format!("invalid raw tx hex: {}", e))?;
    if raw.len() > cfg.max_tx_bytes {
        return Err(format!(
            "transaction size {} bytes exceeds max_tx_bytes {}",
            raw.len(),
            cfg.max_tx_bytes
        ));
    }
    let tx = Transaction::deserialize(&raw)
        .map_err(|e| format!("malformed bitcoin transaction: {}", e))?;
    if tx.inputs.is_empty() || tx.outputs.is_empty() {
        return Err("transaction must have at least one input and one output".to_string());
    }
    let vsize = tx.vsize();
    if vsize == 0 {
        return Err("transaction vsize is zero".to_string());
    }
    Ok(ValidatedTx {
        txid: tx.txid_hex(),
        raw_bytes: raw.len(),
        vsize,
    })
}
