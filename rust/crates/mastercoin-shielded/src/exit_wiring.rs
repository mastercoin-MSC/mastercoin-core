//! Production daemon wiring for the #306 force-exit (#416 module,
//! #494 rotation binding, #495 L1 serializer/evidence producer).
//!
//! This module is the shared glue the pool, bridge and wallet
//! daemons use to carry a vault binding alongside an ordinary
//! shielded peg-in. It contains no mechanism of its own: vault
//! construction, binding and exit building stay in `force_exit`,
//! L1 serialization and evidence production stay in `exit_l1`.
//!
//! Activation stays parked. `force_exit::FORCE_EXIT_ACTIVATION_BLOCK`
//! is still `i32::MAX` and nothing here changes any consensus rule.
//! The daemons only take the vault path when an operator set is
//! explicitly configured (`ForceExitConfig`); with no config every
//! daemon behaves exactly as before this wiring existed.
//!
//! Known shape limits of the wiring (module API facts, not bugs
//! papered over here):
//! - `VaultDescriptor` has private fields and no serde, so the wire
//!   form below carries the descriptor's *final construction
//!   parameters* plus its ladder position (`rebind_count`), which
//!   `VaultDescriptor::new_with_rebind_count` reconstructs exactly
//!   (RT-03: the count used to be dropped here, so a rotated vault
//!   silently came back as a fresh one after a restart).
//! - `plan_direct_pegin` binds exit packages to synthetic funding
//!   outpoints (#495 finding F4), so the production peg-in flow
//!   cannot use it against a real funding transaction. The flow
//!   wired here builds the descriptor first (the vault script does
//!   not commit to the outpoint), funds it on L1, and only then
//!   finalizes the binding claim and the holder's `ExitPackage`
//!   against the real outpoint.

use mastercoin_tx::SecretKey;
use mastercoin_wire::address::{Address, AddressKind};
use mastercoin_wire::Network;

use crate::force_exit::{
    ForceExitError, FxResult, Outpoint, VaultDescriptor, VaultOuterForm,
    DENOMINATIONS_SATS,
};
use crate::sha256::sha256;

/// Fixed byte length of a `VaultBindingClaim` in its WAL codec form
/// (v2: trailing `rebind_count`, RT-03).
pub const VAULT_CLAIM_WAL_LEN: usize = 8 + 4 + 33 + 99 + 32 + 32 + 4 + 4;
/// v1 codec length (no `rebind_count`). Accepted on decode so WALs
/// and sidecars written before RT-03 still replay, with
/// `rebind_count == 0` — the only value v1 could ever have meant.
pub const VAULT_CLAIM_WAL_LEN_V1: usize = VAULT_CLAIM_WAL_LEN - 4;

/// How far below the confirmed deposit height a vault's claimed
/// `funding_height` may sit before the bridge refuses to mint.
/// One CLTV decrement step: generous enough for a deposit that
/// waited in the mempool, small enough that a back-dated descriptor
/// cannot shave meaningful time off the exit timelock. Slice-1
/// policy value; a live pool wants a maintainer ruling here.
pub const MAX_FUNDING_HEIGHT_LAG: u32 = crate::force_exit::CLTV_DECREMENT_STEP;

/// Operator-supplied activation for the daemon vault path. Absence
/// of this config is the parked state: peg-ins mint notes exactly
/// as before and every force-exit endpoint falls through to the
/// daemon's ordinary not-found response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForceExitConfig {
    /// The 2-of-3 operator keys every wired vault must name. A
    /// binding claim naming any other set is refused, so a deposit
    /// can never bind to a vault the quorum does not recognize.
    pub operator_pubkeys: [[u8; 33]; 3],
    /// Binding-registry network tag (`BindingRegistry::new`).
    pub network_tag: u8,
}

/// Everything needed to reconstruct a fresh vault descriptor and
/// bind it to a note: the descriptor's construction parameters
/// plus the real L1 outpoint the funding transaction created.
/// All fields are public data (the preimage itself never travels;
/// only its hash, which the vault script reveals anyway).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultBindingClaim {
    pub denomination_sats: u64,
    pub funding_height: u32,
    pub holder_pubkey: [u8; 33],
    pub operator_pubkeys: [[u8; 33]; 3],
    pub exit_preimage_hash: [u8; 32],
    pub vault_outpoint: Outpoint,
    /// Ladder position of the descriptor these final parameters
    /// describe (RT-03). Fresh peg-in vaults are always 0; a
    /// rotated vault carries its count so reconstruction yields
    /// the rotated descriptor, never a fresh one.
    pub rebind_count: u32,
}

impl VaultBindingClaim {
    /// Rebuild and fully validate the descriptor this claim names.
    /// Any claim `VaultDescriptor::new` would refuse (bad
    /// denomination, degenerate quorum, ladder-inconsistent CLTV)
    /// fails here, before any state changes anywhere.
    pub fn descriptor(&self) -> FxResult<VaultDescriptor> {
        VaultDescriptor::new_with_rebind_count(
            VaultOuterForm::default_form(),
            self.denomination_sats,
            self.holder_pubkey,
            self.operator_pubkeys,
            self.funding_height,
            self.exit_preimage_hash,
            self.rebind_count,
        )
    }

    /// Refuse claims outside the configured operator set or the
    /// denomination ladder. Runs in addition to `descriptor()` so
    /// callers get the pool's policy refusal distinctly from a
    /// malformed-descriptor refusal.
    pub fn validate_against(&self, cfg: &ForceExitConfig) -> FxResult<VaultDescriptor> {
        if self.operator_pubkeys != cfg.operator_pubkeys {
            return Err(ForceExitError::DegenerateQuorum);
        }
        if !DENOMINATIONS_SATS.contains(&self.denomination_sats) {
            return Err(ForceExitError::InvalidDenomination);
        }
        self.descriptor()
    }

    /// Deposit-height window: the claimed funding height must not
    /// be in the future and must not lag the confirmed deposit by
    /// more than `MAX_FUNDING_HEIGHT_LAG` blocks.
    pub fn check_funding_window(&self, deposit_height: u32) -> FxResult<()> {
        if self.funding_height > deposit_height
            || deposit_height - self.funding_height > MAX_FUNDING_HEIGHT_LAG
        {
            return Err(ForceExitError::ScriptMismatch);
        }
        Ok(())
    }

    pub fn encode_wal(&self) -> [u8; VAULT_CLAIM_WAL_LEN] {
        let mut out = [0u8; VAULT_CLAIM_WAL_LEN];
        let mut o = 0;
        out[o..o + 8].copy_from_slice(&self.denomination_sats.to_be_bytes());
        o += 8;
        out[o..o + 4].copy_from_slice(&self.funding_height.to_be_bytes());
        o += 4;
        out[o..o + 33].copy_from_slice(&self.holder_pubkey);
        o += 33;
        for k in &self.operator_pubkeys {
            out[o..o + 33].copy_from_slice(k);
            o += 33;
        }
        out[o..o + 32].copy_from_slice(&self.exit_preimage_hash);
        o += 32;
        out[o..o + 32].copy_from_slice(&self.vault_outpoint.tx_hash);
        o += 32;
        out[o..o + 4].copy_from_slice(&self.vault_outpoint.vout.to_be_bytes());
        o += 4;
        out[o..o + 4].copy_from_slice(&self.rebind_count.to_be_bytes());
        out
    }

    pub fn decode_wal(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != VAULT_CLAIM_WAL_LEN && bytes.len() != VAULT_CLAIM_WAL_LEN_V1 {
            return None;
        }
        let mut o = 0;
        let denomination_sats = u64::from_be_bytes(bytes[o..o + 8].try_into().ok()?);
        o += 8;
        let funding_height = u32::from_be_bytes(bytes[o..o + 4].try_into().ok()?);
        o += 4;
        let holder_pubkey: [u8; 33] = bytes[o..o + 33].try_into().ok()?;
        o += 33;
        let mut operator_pubkeys = [[0u8; 33]; 3];
        for k in &mut operator_pubkeys {
            *k = bytes[o..o + 33].try_into().ok()?;
            o += 33;
        }
        let exit_preimage_hash: [u8; 32] = bytes[o..o + 32].try_into().ok()?;
        o += 32;
        let tx_hash: [u8; 32] = bytes[o..o + 32].try_into().ok()?;
        o += 32;
        let vout = u32::from_be_bytes(bytes[o..o + 4].try_into().ok()?);
        o += 4;
        let rebind_count = if bytes.len() == VAULT_CLAIM_WAL_LEN {
            u32::from_be_bytes(bytes[o..o + 4].try_into().ok()?)
        } else {
            0
        };
        Some(Self {
            denomination_sats,
            funding_height,
            holder_pubkey,
            operator_pubkeys,
            exit_preimage_hash,
            vault_outpoint: Outpoint { tx_hash, vout },
            rebind_count,
        })
    }
}

/// JSON fields for this claim, in the exact shape the pool's
/// `POST /v2/pegin-vault` handler parses. The vault outpoint is
/// carried as a display-order txid plus vout.
pub fn claim_json_fields(claim: &VaultBindingClaim) -> String {
    format!(
        r#""denomination_sats":{},"funding_height":{},"holder_pubkey":"{}","operator_pubkey_0":"{}","operator_pubkey_1":"{}","operator_pubkey_2":"{}","exit_preimage_hash":"{}","vault_txid":"{}","vault_vout":{},"rebind_count":{}"#,
        claim.denomination_sats,
        claim.funding_height,
        mastercoin_wire::hex::encode(&claim.holder_pubkey),
        mastercoin_wire::hex::encode(&claim.operator_pubkeys[0]),
        mastercoin_wire::hex::encode(&claim.operator_pubkeys[1]),
        mastercoin_wire::hex::encode(&claim.operator_pubkeys[2]),
        mastercoin_wire::hex::encode(&claim.exit_preimage_hash),
        crate::exit_l1::display_hex(&claim.vault_outpoint.tx_hash),
        claim.vault_outpoint.vout,
        claim.rebind_count,
    )
}

/// The bech32 P2WSH deposit address for a vault descriptor. The
/// scriptPubKey is `OP_0 || sha256(witnessScript)` under the
/// default outer form; anything else is refused rather than
/// guessed at.
pub fn vault_address(vault: &VaultDescriptor, network: Network) -> Result<String, String> {
    let spk = vault
        .script_pubkey()
        .map_err(|e| format!("vault scriptPubKey: {e}"))?;
    if spk.len() != 34 || spk[0] != 0x00 || spk[1] != 0x20 {
        return Err("vault scriptPubKey is not P2WSH".to_string());
    }
    let mut program = [0u8; 32];
    program.copy_from_slice(&spk[2..34]);
    Ok(Address {
        network,
        kind: AddressKind::P2wsh(program),
    }
    .encode())
}

/// Deterministic per-vault secret derivation from the wallet root
/// seed. Everything the holder needs after a seed restore hangs
/// off these functions: each vault's own L1 holder key (RT-08.2:
/// the holder key is derived at the vault's index, so one leaked
/// vault key never signs for any other vault) and each vault's
/// exit preimage. No secret material is ever stored outside the
/// seed.
fn derive_secret(seed: &[u8; 32], domain: &[u8], index: u64) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + domain.len() + 8 + 1);
    buf.extend_from_slice(seed);
    buf.extend_from_slice(domain);
    buf.extend_from_slice(&index.to_be_bytes());
    let mut counter = 0u8;
    loop {
        let mut attempt = buf.clone();
        attempt.push(counter);
        let d = sha256(&attempt);
        if SecretKey::from_bytes(d, Network::Regtest).is_ok() {
            return d;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Vault `index`'s L1 holder secret: signs that vault's exits
/// and no other vault's (RT-08.2). Distinct domain from every
/// shielded spend/view derivation.
pub fn holder_l1_secret_for(seed: &[u8; 32], index: u64) -> [u8; 32] {
    derive_secret(seed, b"Mastercoin:ForceExitHolderL1:v1", index)
}

/// The vault-index-0 L1 holder secret. Kept for callers that
/// genuinely mean vault 0; per-vault code must use
/// [`holder_l1_secret_for`] with the vault's own index.
pub fn holder_l1_secret(seed: &[u8; 32]) -> [u8; 32] {
    holder_l1_secret_for(seed, 0)
}

pub fn holder_l1_pubkey_for(seed: &[u8; 32], index: u64) -> [u8; 33] {
    SecretKey::from_bytes(holder_l1_secret_for(seed, index), Network::Regtest)
        .expect("derived secret is a valid secp256k1 scalar")
        .compressed_pubkey()
}

pub fn holder_l1_pubkey(seed: &[u8; 32]) -> [u8; 33] {
    holder_l1_pubkey_for(seed, 0)
}

/// Vault `index`'s exit preimage (holder-mirrored secret).
pub fn vault_preimage(seed: &[u8; 32], index: u64) -> [u8; 32] {
    derive_secret(seed, b"Mastercoin:ForceExitPreimage:v1", index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::force_exit::synthetic_pubkey;

    fn claim() -> VaultBindingClaim {
        VaultBindingClaim {
            denomination_sats: 100_000,
            funding_height: 111,
            holder_pubkey: synthetic_pubkey(b"holder"),
            operator_pubkeys: [
                synthetic_pubkey(b"op1"),
                synthetic_pubkey(b"op2"),
                synthetic_pubkey(b"op3"),
            ],
            exit_preimage_hash: sha256(b"preimage"),
            vault_outpoint: Outpoint {
                tx_hash: sha256(b"funding"),
                vout: 1,
            },
            rebind_count: 2,
        }
    }

    #[test]
    fn claim_wal_round_trip() {
        let c = claim();
        assert_eq!(VaultBindingClaim::decode_wal(&c.encode_wal()), Some(c.clone()));
        assert_eq!(VaultBindingClaim::decode_wal(&[0u8; 5]), None);
        // RT-03: the ladder position survives the codec and the
        // reconstructed descriptor is the rotated one (CLTV two
        // decrement steps earlier), never a fresh vault.
        let d = c.descriptor().unwrap();
        assert_eq!(d.rebind_count(), 2);
        assert_eq!(
            d.cltv_height(),
            111 + crate::force_exit::CLTV_INITIAL_DELAY
                - 2 * crate::force_exit::CLTV_DECREMENT_STEP
        );
        // v1 bytes (pre-RT-03 WALs/sidecars) still decode, as 0.
        let v1 = &c.encode_wal()[..VAULT_CLAIM_WAL_LEN_V1];
        let old = VaultBindingClaim::decode_wal(v1).unwrap();
        assert_eq!(old.rebind_count, 0);
        assert_eq!(old.descriptor().unwrap().rebind_count(), 0);
    }

    #[test]
    fn claim_descriptor_validates_and_window_enforced() {
        let c = claim();
        let cfg = ForceExitConfig {
            operator_pubkeys: c.operator_pubkeys,
            network_tag: 0,
        };
        assert!(c.validate_against(&cfg).is_ok());
        let mut wrong_ops = c.clone();
        wrong_ops.operator_pubkeys[0] = synthetic_pubkey(b"rogue");
        assert_eq!(
            wrong_ops.validate_against(&cfg),
            Err(ForceExitError::DegenerateQuorum)
        );
        assert!(c.check_funding_window(111).is_ok());
        assert!(c.check_funding_window(110).is_err());
        assert!(c.check_funding_window(111 + MAX_FUNDING_HEIGHT_LAG + 1).is_err());
    }

    #[test]
    fn derivation_is_deterministic_and_domain_separated() {
        let seed = sha256(b"seed");
        assert_eq!(holder_l1_secret(&seed), holder_l1_secret(&seed));
        assert_ne!(holder_l1_secret(&seed), vault_preimage(&seed, 0));
        assert_ne!(vault_preimage(&seed, 0), vault_preimage(&seed, 1));
        // RT-08.2: every vault index derives its own holder key;
        // index 0 is exactly the legacy wallet-wide key.
        assert_eq!(holder_l1_secret(&seed), holder_l1_secret_for(&seed, 0));
        assert_ne!(holder_l1_secret_for(&seed, 0), holder_l1_secret_for(&seed, 1));
        assert_ne!(holder_l1_secret_for(&seed, 1), holder_l1_secret_for(&seed, 2));
        assert_ne!(holder_l1_pubkey_for(&seed, 0), holder_l1_pubkey_for(&seed, 1));
        assert_ne!(holder_l1_secret_for(&seed, 1), vault_preimage(&seed, 1));
        let pk = holder_l1_pubkey(&seed);
        assert_eq!(pk.len(), 33);
    }

    #[test]
    fn vault_address_is_p2wsh_for_network() {
        let c = claim();
        let v = c.descriptor().unwrap();
        let addr = vault_address(&v, Network::Regtest).unwrap();
        assert!(addr.starts_with("bcrt1q"), "got {addr}");
        let parsed = Address::parse(&addr).unwrap();
        assert_eq!(parsed.script_pubkey(), v.script_pubkey().unwrap());
    }
}
