//! Mode A — L1 Public Signed `MSC` Ownership / Escrow Bond Badge.
//!
//! Works on Bitcoin mainnet today with zero L1 consensus changes: the holder signs a
//! domain-separated challenge using BIP-340 Schnorr binding `(network, scope_id, epoch,
//! block_height, min_age_blocks, tier_willets, handle, posting_pubkey_xonly)` to an L1
//! `MSC` (`Property 1`) balance snapshot verified via `mastercoin-indexer` or `omnicored`.

use mastercoin_tx::{verify_bip340_schnorr, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::vote::network_tag;
use mastercoin_wire::Network;

use crate::tiers::{validate_handle, validate_scope_id, validate_xonly_pubkey, MscTier};

const L1_BADGE_DOMAIN: &[u8] = b"MCBG-L1-V1\x00";

/// Public claim attested by an L1 `MSC` holder (or voluntary escrow arbiter / sponsor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L1BadgeClaim {
    pub network: Network,
    /// Scope identifier (e.g. `forum:mastercoin-dev`, `escrow:arbiter`, `sponsor:directory`).
    pub scope_id: String,
    /// Monotonic epoch number (e.g. weekly/monthly badge refresh window).
    pub epoch: u64,
    /// Bitcoin block height at which the holder's L1 `MSC` balance is checked.
    pub block_height: u32,
    /// Optional minimum holding age in blocks (e.g. `1008` for ~1 week to deter flash-borrows).
    pub min_age_blocks: u32,
    /// Chosen minimum `MSC` threshold (exact balance need not be disclosed beyond `>= tier`).
    pub tier: MscTier,
    /// Optional display handle (empty for anonymous handle).
    pub handle: String,
    /// Holder's x-only secp256k1 public key controlling the L1 `MSC` address.
    pub holder_pubkey_xonly: [u8; 32],
    /// Ephemeral x-only secp256k1 posting key delegated for forum/escrow messages in this scope.
    pub posting_pubkey_xonly: [u8; 32],
}

/// Verified snapshot facts supplied by an L1 indexer (`mastercoin-indexer` / `omnicored`)
/// when checking an [`L1BadgeProof`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L1BalanceSnapshot {
    /// Network on which this snapshot was queried (must match `expected_network`).
    pub network: Network,
    /// Holder's x-only secp256k1 public key whose L1 `MSC` balance was queried.
    pub holder_pubkey_xonly: [u8; 32],
    pub block_height: u32,
    /// Confirmed Property `1` (`MSC`) balance in willets at `block_height`.
    pub msc_balance_willets: u64,
    /// Confirmed consecutive blocks this address has held at least `tier.min_willets()`.
    pub held_age_blocks: u32,
}

/// Signed L1 public `MSC` ownership badge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L1BadgeProof {
    pub claim: L1BadgeClaim,
    /// 64-byte BIP-340 Schnorr signature over [`L1BadgeClaim::challenge_digest`].
    pub signature: [u8; 64],
}

impl L1BadgeClaim {
    pub fn validate(&self) -> Result<(), String> {
        validate_scope_id(&self.scope_id)?;
        validate_handle(&self.handle)?;
        self.tier.validate()?;
        if self.block_height == 0 {
            return Err("block_height must be >= 1".to_string());
        }
        validate_xonly_pubkey(&self.holder_pubkey_xonly, "holder_pubkey_xonly")?;
        validate_xonly_pubkey(&self.posting_pubkey_xonly, "posting_pubkey_xonly")?;
        Ok(())
    }

    /// Canonical domain-separated 32-byte signing digest.
    pub fn challenge_digest(&self) -> Result<[u8; 32], String> {
        self.validate()?;
        let mut buf = Vec::with_capacity(192);
        buf.extend_from_slice(L1_BADGE_DOMAIN);
        let net_tag = network_tag(self.network);
        buf.extend_from_slice(&(net_tag.len() as u16).to_be_bytes());
        buf.extend_from_slice(net_tag.as_bytes());
        buf.extend_from_slice(&(self.scope_id.len() as u16).to_be_bytes());
        buf.extend_from_slice(self.scope_id.as_bytes());
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        buf.extend_from_slice(&self.block_height.to_be_bytes());
        buf.extend_from_slice(&self.min_age_blocks.to_be_bytes());
        buf.extend_from_slice(&self.tier.min_willets().to_be_bytes());
        buf.extend_from_slice(&(self.handle.len() as u16).to_be_bytes());
        buf.extend_from_slice(self.handle.as_bytes());
        buf.extend_from_slice(&self.posting_pubkey_xonly);
        buf.extend_from_slice(&self.holder_pubkey_xonly);
        Ok(sha256(&buf))
    }
}

/// Sign an L1 public `MSC` ownership badge with `holder_sk`.
pub fn prove_l1_msc_badge(
    mut claim: L1BadgeClaim,
    holder_sk: &SecretKey,
) -> Result<L1BadgeProof, String> {
    if holder_sk.xonly_pubkey() != claim.holder_pubkey_xonly {
        return Err("holder_sk does not match claim.holder_pubkey_xonly".to_string());
    }
    claim.tier = claim.tier.canonical();
    let digest = claim.challenge_digest()?;
    let signature = holder_sk.sign_bip340(&digest)?;
    Ok(L1BadgeProof { claim, signature })
}

/// Verify an L1 public `MSC` ownership badge against a confirmed L1 balance snapshot.
///
/// Enforces verifier-controlled policy floors (`expected_network`, `expected_scope_id`,
/// `expected_epoch`, `min_required_tier`, and `min_required_age_blocks`) as well as exact
/// binding of `snapshot` to `proof.claim.holder_pubkey_xonly` and `expected_network`.
pub fn verify_l1_msc_badge(
    proof: &L1BadgeProof,
    expected_network: Network,
    expected_scope_id: &str,
    expected_epoch: u64,
    min_required_tier: MscTier,
    min_required_age_blocks: u32,
    snapshot: L1BalanceSnapshot,
) -> Result<(), String> {
    min_required_tier.validate()?;
    let digest = proof.claim.challenge_digest()?;
    if proof.claim.network != expected_network {
        return Err("badge network mismatch".to_string());
    }
    if snapshot.network != expected_network {
        return Err("snapshot network mismatch".to_string());
    }
    if snapshot.holder_pubkey_xonly != proof.claim.holder_pubkey_xonly {
        return Err("snapshot holder_pubkey_xonly does not match badge claim".to_string());
    }
    if proof.claim.scope_id != expected_scope_id {
        return Err("badge scope_id mismatch".to_string());
    }
    if proof.claim.epoch != expected_epoch {
        return Err("badge epoch mismatch".to_string());
    }
    if proof.claim.tier < min_required_tier {
        return Err(format!(
            "badge tier {} below required minimum {}",
            proof.claim.tier.label(),
            min_required_tier.label()
        ));
    }
    if proof.claim.min_age_blocks < min_required_age_blocks {
        return Err(format!(
            "badge claimed min_age_blocks {} is below verifier policy {} blocks",
            proof.claim.min_age_blocks, min_required_age_blocks
        ));
    }
    if snapshot.block_height != proof.claim.block_height {
        return Err(format!(
            "snapshot height {} does not match badge claim height {}",
            snapshot.block_height, proof.claim.block_height
        ));
    }
    if snapshot.msc_balance_willets < proof.claim.tier.min_willets() {
        return Err(format!(
            "L1 MSC balance {} willets is below claimed tier {} willets",
            snapshot.msc_balance_willets,
            proof.claim.tier.min_willets()
        ));
    }
    let effective_min_age = proof.claim.min_age_blocks.max(min_required_age_blocks);
    if snapshot.held_age_blocks < effective_min_age {
        return Err(format!(
            "MSC holding age {} blocks is below required {} blocks",
            snapshot.held_age_blocks, effective_min_age
        ));
    }
    let ok = verify_bip340_schnorr(&proof.claim.holder_pubkey_xonly, &digest, &proof.signature)?;
    if !ok {
        return Err("invalid BIP-340 Schnorr signature on L1 MSC badge".to_string());
    }
    Ok(())
}

const L1_PROOF_WIRE_MAGIC: &[u8; 4] = b"MBL1";
const L1_PROOF_WIRE_VERSION: u8 = 1;

fn encode_net_byte(net: Network) -> u8 {
    match net {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Regtest => 2,
    }
}

fn decode_net_byte(b: u8) -> Result<Network, String> {
    match b {
        0 => Ok(Network::Mainnet),
        1 => Ok(Network::Testnet),
        2 => Ok(Network::Regtest),
        other => Err(format!("invalid network byte {other}")),
    }
}

impl L1BadgeProof {
    /// Encode this L1 badge proof into a canonical length-prefixed binary representation.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        self.claim.validate()?;
        let scope_b = self.claim.scope_id.as_bytes();
        let handle_b = self.claim.handle.as_bytes();
        let mut out = Vec::with_capacity(4 + 1 + 1 + 2 + scope_b.len() + 8 + 4 + 4 + 8 + 2 + handle_b.len() + 32 + 32 + 64);
        out.extend_from_slice(L1_PROOF_WIRE_MAGIC);
        out.push(L1_PROOF_WIRE_VERSION);
        out.push(encode_net_byte(self.claim.network));
        out.extend_from_slice(&(scope_b.len() as u16).to_be_bytes());
        out.extend_from_slice(scope_b);
        out.extend_from_slice(&self.claim.epoch.to_be_bytes());
        out.extend_from_slice(&self.claim.block_height.to_be_bytes());
        out.extend_from_slice(&self.claim.min_age_blocks.to_be_bytes());
        out.extend_from_slice(&self.claim.tier.min_willets().to_be_bytes());
        out.extend_from_slice(&(handle_b.len() as u16).to_be_bytes());
        out.extend_from_slice(handle_b);
        out.extend_from_slice(&self.claim.holder_pubkey_xonly);
        out.extend_from_slice(&self.claim.posting_pubkey_xonly);
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Decode and validate a canonical [`L1BadgeProof`] rejecting truncation or trailing bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
            let end = pos.checked_add(n).ok_or_else(|| "length overflow".to_string())?;
            if end > data.len() {
                return Err("truncated L1BadgeProof wire payload".to_string());
            }
            let slice = &data[*pos..end];
            *pos = end;
            Ok(slice)
        };

        if take(&mut pos, 4)? != L1_PROOF_WIRE_MAGIC {
            return Err("invalid L1BadgeProof magic".to_string());
        }
        let ver = take(&mut pos, 1)?[0];
        if ver != L1_PROOF_WIRE_VERSION {
            return Err(format!("unsupported L1BadgeProof version {ver}"));
        }
        let network = decode_net_byte(take(&mut pos, 1)?[0])?;
        let scope_len = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
        let scope_id = std::str::from_utf8(take(&mut pos, scope_len)?)
            .map_err(|_| "invalid UTF-8 in scope_id".to_string())?
            .to_string();
        let epoch = u64::from_be_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let block_height = u32::from_be_bytes(take(&mut pos, 4)?.try_into().unwrap());
        let min_age_blocks = u32::from_be_bytes(take(&mut pos, 4)?.try_into().unwrap());
        let tier_willets = u64::from_be_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let tier = MscTier::from_min_willets(tier_willets)?;
        let handle_len = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
        let handle = std::str::from_utf8(take(&mut pos, handle_len)?)
            .map_err(|_| "invalid UTF-8 in handle".to_string())?
            .to_string();
        let mut holder_pubkey_xonly = [0u8; 32];
        holder_pubkey_xonly.copy_from_slice(take(&mut pos, 32)?);
        let mut posting_pubkey_xonly = [0u8; 32];
        posting_pubkey_xonly.copy_from_slice(take(&mut pos, 32)?);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(take(&mut pos, 64)?);
        if pos != data.len() {
            return Err("trailing bytes in L1BadgeProof wire payload".to_string());
        }
        let claim = L1BadgeClaim {
            network,
            scope_id,
            epoch,
            block_height,
            min_age_blocks,
            tier,
            handle,
            holder_pubkey_xonly,
            posting_pubkey_xonly,
        };
        claim.validate()?;
        Ok(Self { claim, signature })
    }
}

