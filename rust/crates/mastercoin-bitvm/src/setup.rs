//! Setup signing seam. This slice uses one key. An N-of-N committee can
//! replace `SetupAuth` later without changing the graph builders.

use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::sighash::bip143_p2wsh_sighash;
use mastercoin_wire::tx::Transaction;
use mastercoin_wire::Network;

use crate::error::BitvmError;
use crate::network::require_test_network;

pub struct SetupAuth {
    key: SecretKey,
}

impl SetupAuth {
    pub fn from_seed(network: Network) -> Result<Self, BitvmError> {
        require_test_network(network)?;
        Ok(Self {
            key: SecretKey::from_bytes([0x22; 32], network).map_err(BitvmError::Crypto)?,
        })
    }

    pub fn compressed_pubkey(&self) -> [u8; 33] {
        self.key.compressed_pubkey()
    }

    pub fn xonly_pubkey(&self) -> [u8; 32] {
        self.key.xonly_pubkey()
    }

    pub fn sign_p2wsh(
        &self,
        tx: &Transaction,
        script: &[u8],
        amount_sats: u64,
    ) -> Result<Vec<u8>, BitvmError> {
        let sighash =
            bip143_p2wsh_sighash(tx, 0, script, amount_sats).map_err(BitvmError::Sighash)?;
        let mut sig = self.key.sign_ecdsa_der(&sighash);
        sig.push(0x01);
        Ok(sig)
    }
}
