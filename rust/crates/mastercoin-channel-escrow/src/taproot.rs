//! 2-of-3 Taproot milestone lock: NUMS internal key, three 2-of-2 leaves.

use mastercoin_tx::crypto::{tagged_hash, taproot_output_key};
use mastercoin_tx::sighash::tapleaf_hash;
use mastercoin_wire::script::p2tr_script_pubkey;

use crate::codec::canonical_key_id;
use crate::error::{ChannelEscrowError, Result};

/// BIP-341 NUMS x-only internal key (`lift_x` of the standard unspendable point).
pub const TAPROOT_NUMS_INTERNAL_XONLY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const TAPROOT_LEAF_VERSION: u8 = 0xc0;

/// Which 2-of-3 leaf a spend uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TapLeafKind {
    HappyPath,
    BuyerArbiter,
    SellerArbiter,
}

/// Constructed 2-of-3 Taproot escrow lock. Contains public keys only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaprootEscrowLock {
    pub buyer_pubkey: [u8; 33],
    pub seller_pubkey: [u8; 33],
    pub arbiter_pubkey: [u8; 33],
    pub happy_leaf: Vec<u8>,
    pub buyer_arbiter_leaf: Vec<u8>,
    pub seller_arbiter_leaf: Vec<u8>,
    pub merkle_root: [u8; 32],
    pub output_xonly: [u8; 32],
    pub output_y_odd: bool,
    pub script_pubkey: Vec<u8>,
}

fn tapbranch(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut pre = [0u8; 64];
    if a <= b {
        pre[..32].copy_from_slice(a);
        pre[32..].copy_from_slice(b);
    } else {
        pre[..32].copy_from_slice(b);
        pre[32..].copy_from_slice(a);
    }
    tagged_hash("TapBranch", &pre)
}

fn two_of_two_leaf(pk_a: &[u8; 33], pk_b: &[u8; 33]) -> Result<Vec<u8>> {
    let mut xa = canonical_key_id(pk_a)?;
    let mut xb = canonical_key_id(pk_b)?;
    if xa == xb {
        return Err(ChannelEscrowError::RoleCollision(
            "2-of-2 leaf keys must be distinct x-only identities",
        ));
    }
    if xa > xb {
        std::mem::swap(&mut xa, &mut xb);
    }
    let mut script = Vec::with_capacity(68);
    script.push(32);
    script.extend_from_slice(&xa);
    script.push(OP_CHECKSIGVERIFY);
    script.push(32);
    script.extend_from_slice(&xb);
    script.push(OP_CHECKSIG);
    Ok(script)
}

pub fn distinct_role_keys(buyer: &[u8; 33], seller: &[u8; 33], arbiter: &[u8; 33]) -> Result<()> {
    let buyer_id = canonical_key_id(buyer)?;
    let seller_id = canonical_key_id(seller)?;
    let arbiter_id = canonical_key_id(arbiter)?;
    if buyer_id == seller_id {
        return Err(ChannelEscrowError::RoleCollision("buyer == seller"));
    }
    if buyer_id == arbiter_id {
        return Err(ChannelEscrowError::RoleCollision("buyer == arbiter"));
    }
    if seller_id == arbiter_id {
        return Err(ChannelEscrowError::RoleCollision("seller == arbiter"));
    }
    Ok(())
}

impl TaprootEscrowLock {
    pub fn build(
        buyer_pubkey: [u8; 33],
        seller_pubkey: [u8; 33],
        arbiter_pubkey: [u8; 33],
    ) -> Result<Self> {
        distinct_role_keys(&buyer_pubkey, &seller_pubkey, &arbiter_pubkey)?;
        let happy_leaf = two_of_two_leaf(&buyer_pubkey, &seller_pubkey)?;
        let buyer_arbiter_leaf = two_of_two_leaf(&buyer_pubkey, &arbiter_pubkey)?;
        let seller_arbiter_leaf = two_of_two_leaf(&seller_pubkey, &arbiter_pubkey)?;

        let h_happy = tapleaf_hash(&happy_leaf);
        let h_ba = tapleaf_hash(&buyer_arbiter_leaf);
        let h_sa = tapleaf_hash(&seller_arbiter_leaf);
        let branch = tapbranch(&h_happy, &h_ba);
        let merkle_root = tapbranch(&branch, &h_sa);

        let (output_xonly, output_y_odd) =
            taproot_output_key(&TAPROOT_NUMS_INTERNAL_XONLY, Some(&merkle_root)).map_err(|e| {
                ChannelEscrowError::Policy(format!("taproot output key derivation failed: {e}"))
            })?;
        let script_pubkey = p2tr_script_pubkey(&output_xonly);
        Ok(Self {
            buyer_pubkey,
            seller_pubkey,
            arbiter_pubkey,
            happy_leaf,
            buyer_arbiter_leaf,
            seller_arbiter_leaf,
            merkle_root,
            output_xonly,
            output_y_odd,
            script_pubkey,
        })
    }

    pub fn leaf_script(&self, kind: TapLeafKind) -> &[u8] {
        match kind {
            TapLeafKind::HappyPath => &self.happy_leaf,
            TapLeafKind::BuyerArbiter => &self.buyer_arbiter_leaf,
            TapLeafKind::SellerArbiter => &self.seller_arbiter_leaf,
        }
    }

    /// Control block: `(0xc0 | parity) || internal_key || sibling hashes`.
    pub fn control_block(&self, kind: TapLeafKind) -> Vec<u8> {
        let h_happy = tapleaf_hash(&self.happy_leaf);
        let h_ba = tapleaf_hash(&self.buyer_arbiter_leaf);
        let h_sa = tapleaf_hash(&self.seller_arbiter_leaf);
        let branch = tapbranch(&h_happy, &h_ba);
        let mut out = Vec::with_capacity(33 + 64);
        out.push(TAPROOT_LEAF_VERSION | (self.output_y_odd as u8));
        out.extend_from_slice(&TAPROOT_NUMS_INTERNAL_XONLY);
        match kind {
            TapLeafKind::HappyPath => {
                out.extend_from_slice(&h_ba);
                out.extend_from_slice(&h_sa);
            }
            TapLeafKind::BuyerArbiter => {
                out.extend_from_slice(&h_happy);
                out.extend_from_slice(&h_sa);
            }
            TapLeafKind::SellerArbiter => {
                out.extend_from_slice(&branch);
            }
        }
        out
    }
}
