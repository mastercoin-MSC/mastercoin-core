//! Domain-separated party authorizations. The coordinator stores signatures, never keys.

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};

use crate::codec::sha256_domain;
use crate::error::{ChannelEscrowError, Result};

pub const ESCROW_ACTION_DOMAIN: &[u8] = b"mastercoin-channel-escrow-action-v1\0";

pub const ACTION_RELEASE: u8 = 1;
pub const ACTION_REFUND: u8 = 2;
pub const ACTION_DISPUTE: u8 = 3;
pub const ACTION_RULE: u8 = 4;
pub const ACTION_MILESTONE: u8 = 5;
pub const ACTION_FUND: u8 = 6;

/// Domain-separated party authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAction {
    pub escrow_id: [u8; 32],
    pub action: u8,
    pub nonce: [u8; 32],
    pub payload_hash: [u8; 32],
    pub signer_pubkey: [u8; 33],
    pub signature: Vec<u8>,
}

impl SignedAction {
    pub fn digest(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(128);
        payload.extend_from_slice(&self.escrow_id);
        payload.push(self.action);
        payload.extend_from_slice(&self.nonce);
        payload.extend_from_slice(&self.payload_hash);
        payload.extend_from_slice(&self.signer_pubkey);
        sha256_domain(ESCROW_ACTION_DOMAIN, &payload)
    }

    pub fn sign(
        escrow_id: [u8; 32],
        action: u8,
        nonce: [u8; 32],
        payload_hash: [u8; 32],
        signer: &SecretKey,
    ) -> Self {
        let mut signed = Self {
            escrow_id,
            action,
            nonce,
            payload_hash,
            signer_pubkey: signer.compressed_pubkey(),
            signature: Vec::new(),
        };
        signed.signature = signer.sign_ecdsa_der(&signed.digest());
        signed
    }

    pub fn verify(&self) -> Result<()> {
        validate_compressed_pubkey(&self.signer_pubkey)
            .map_err(ChannelEscrowError::InvalidPubkey)?;
        if self.nonce == [0u8; 32] {
            return Err(ChannelEscrowError::Policy(
                "action nonce must be non-zero".into(),
            ));
        }
        let ok = verify_ecdsa_der(&self.signer_pubkey, &self.digest(), &self.signature)
            .map_err(ChannelEscrowError::InvalidSignature)?;
        if !ok {
            return Err(ChannelEscrowError::InvalidSignature(
                "action signature verification failed".into(),
            ));
        }
        Ok(())
    }
}
