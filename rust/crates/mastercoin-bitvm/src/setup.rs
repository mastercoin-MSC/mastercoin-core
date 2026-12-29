//! N-of-N setup committee for the pre-signed dispute graph.
//!
//! Each participant contributes one compressed secp256k1 key. Script checks
//! every signature with `OP_CHECKSIGVERIFY`. One missing participant cannot
//! produce a valid setup witness.
//!
//! The supported size is 2 through 6. Size 6 is the largest committee that
//! keeps the Assert script within 201 opcodes once both branches are counted.
//!
//! Test keys are ephemeral. `delete_secrets` drops them from this process.
//! A real ceremony would delete keys on each participant machine. This crate
//! does not run that ceremony.

use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::sighash::bip143_p2wsh_sighash;
use mastercoin_wire::tx::Transaction;
use mastercoin_wire::Network;

use crate::error::BitvmError;
use crate::network::require_test_network;

/// Largest committee whose Assert script stays within 201 opcodes.
pub const MAX_SETUP_COMMITTEE: usize = 6;
/// Committee size used by the slice tests.
pub const SETUP_N: usize = 3;

pub struct SetupCommittee {
    keys: Vec<SecretKey>,
    pubkeys: Vec<[u8; 33]>,
}

impl SetupCommittee {
    /// Deterministic ephemeral keys for tests. Not real funds or identities.
    pub fn ephemeral(network: Network) -> Result<Self, BitvmError> {
        require_test_network(network)?;
        let seeds = [[0x22; 32], [0x23; 32], [0x24; 32]];
        let mut keys = Vec::with_capacity(SETUP_N);
        for seed in seeds {
            keys.push(SecretKey::from_bytes(seed, network).map_err(BitvmError::Crypto)?);
        }
        Self::from_keys(keys)
    }

    pub fn from_keys(mut keys: Vec<SecretKey>) -> Result<Self, BitvmError> {
        if keys.len() < 2 || keys.len() > MAX_SETUP_COMMITTEE {
            return Err(BitvmError::InvalidInput(format!(
                "setup committee size must be 2..={MAX_SETUP_COMMITTEE}"
            )));
        }
        keys.sort_by_key(|k| k.compressed_pubkey());
        let mut pubkeys = Vec::with_capacity(keys.len());
        for key in &keys {
            let pk = key.compressed_pubkey();
            if pubkeys.iter().any(|seen| seen == &pk) {
                return Err(BitvmError::InvalidInput(
                    "duplicate setup participant key".into(),
                ));
            }
            pubkeys.push(pk);
        }
        Ok(Self { keys, pubkeys })
    }

    pub fn n(&self) -> usize {
        self.pubkeys.len()
    }

    pub fn pubkeys(&self) -> &[[u8; 33]] {
        &self.pubkeys
    }

    pub fn secrets_present(&self) -> bool {
        self.keys.len() == self.pubkeys.len()
    }

    pub fn sign_p2wsh(
        &self,
        tx: &Transaction,
        script: &[u8],
        amount_sats: u64,
    ) -> Result<Vec<Vec<u8>>, BitvmError> {
        if !self.secrets_present() {
            return Err(BitvmError::Crypto(
                "setup secrets were deleted; cannot sign".into(),
            ));
        }
        let sighash =
            bip143_p2wsh_sighash(tx, 0, script, amount_sats).map_err(BitvmError::Sighash)?;
        let mut sigs = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            let mut sig = key.sign_ecdsa_der(&sighash);
            sig.push(0x01);
            sigs.push(sig);
        }
        Ok(sigs)
    }

    /// Drop participant secrets from this process. Pubkeys stay.
    pub fn delete_secrets(&mut self) {
        self.keys.clear();
    }
}

pub fn validate_committee(setup_pks: &[[u8; 33]]) -> Result<(), BitvmError> {
    if setup_pks.len() < 2 || setup_pks.len() > MAX_SETUP_COMMITTEE {
        return Err(BitvmError::InvalidInput(format!(
            "setup committee size must be 2..={MAX_SETUP_COMMITTEE}"
        )));
    }
    for (i, pk) in setup_pks.iter().enumerate() {
        if setup_pks[..i].iter().any(|seen| seen == pk) {
            return Err(BitvmError::InvalidInput(
                "duplicate setup participant key".into(),
            ));
        }
    }
    Ok(())
}
