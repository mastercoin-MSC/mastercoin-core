//! N-of-N setup committee for challenge and disprove pre-signatures.
//!
//! Each participant contributes one compressed secp256k1 key. Script checks
//! every signature with `OP_CHECKMULTISIG`. One missing participant cannot
//! produce a valid setup witness.
//!
//! This is not a MuSig2 aggregate. The workspace MuSig2 code is 2-of-2
//! Taproot Schnorr, and P2WSH `OP_CHECKSIG` verifies ECDSA only.
//!
//! Test keys are ephemeral. `delete_secrets` drops them from this process.
//! A real ceremony would delete keys on each participant machine. This crate
//! does not run that ceremony and is not trustless while any key remains.

use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::Network;

use crate::error::BitvmError;
use crate::network::require_test_network;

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
        if keys.len() < 2 || keys.len() > 16 {
            return Err(BitvmError::InvalidInput(
                "setup committee size must be 2..=16".into(),
            ));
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

    /// Sign `sighash` with every participant, in pubkey order.
    pub fn sign_all(&self, sighash: &[u8; 32]) -> Result<Vec<Vec<u8>>, BitvmError> {
        if !self.secrets_present() {
            return Err(BitvmError::Crypto(
                "setup secrets were deleted; cannot sign".into(),
            ));
        }
        let mut sigs = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            let mut sig = key.sign_ecdsa_der(sighash);
            sig.push(0x01);
            sigs.push(sig);
        }
        Ok(sigs)
    }

    /// Sign with every participant except `missing`. Used to prove refusal.
    pub fn sign_without(&self, missing: usize, sighash: &[u8; 32]) -> Result<Vec<Vec<u8>>, BitvmError> {
        if missing >= self.keys.len() {
            return Err(BitvmError::InvalidInput("missing index out of range".into()));
        }
        let mut sigs = Vec::new();
        for (i, key) in self.keys.iter().enumerate() {
            if i == missing {
                continue;
            }
            let mut sig = key.sign_ecdsa_der(sighash);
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
