//! Single-seed multi-rail derivation and the universal payment profile.

use crate::error::RouterError;
use crate::hash::{blake3, hex_encode, hkdf_expand, hkdf_extract, sha256};
use crate::policy::ReceivePolicy;
use crate::rail::{Rail, RailAddress};

const KDF_SALT: &[u8] = b"Mastercoin:RailRouter:v1";
const BLAKE3_DOMAIN: &[u8] = b"Mastercoin:RailRouter:BLAKE3:v1";
const PUB_DOMAIN: &[u8] = b"Mastercoin:RailRouter:pub:v1";
const ID_DOMAIN: &[u8] = b"Mastercoin:RailRouter:id:v1";

/// Per-index rail key material derived from the master seed.
#[derive(Clone, PartialEq, Eq)]
pub struct RailKeyMaterial {
    pub rail: Rail,
    pub index: u32,
    pub spend_secret: [u8; 32],
    pub view_secret: [u8; 32],
    /// One-way public descriptor safe to publish in a contact card.
    pub public_descriptor: [u8; 32],
}

impl core::fmt::Debug for RailKeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RailKeyMaterial")
            .field("rail", &self.rail)
            .field("index", &self.index)
            .field("spend_secret", &"[redacted]")
            .field("view_secret", &"[redacted]")
            .field("public_descriptor", &self.public_descriptor)
            .finish()
    }
}

/// Deterministic multi-rail key derivation.
pub trait MultiRailKeyDeriver {
    /// Derive unlinkable spend/view material for `(rail, index)`.
    fn derive_rail_material(&self, rail: &Rail, index: u32)
        -> Result<RailKeyMaterial, RouterError>;

    /// Wallet identity fingerprint (never the raw seed).
    fn identity_fingerprint(&self) -> [u8; 32];
}

/// Reference HKDF-SHA256 + BLAKE3 domain-separated deriver.
#[derive(Clone)]
pub struct ReferenceKeyDeriver {
    master_seed: Vec<u8>,
    fingerprint: [u8; 32],
}

impl ReferenceKeyDeriver {
    /// `master_seed` must be 32 or 64 bytes.
    pub fn new(master_seed: &[u8]) -> Result<Self, RouterError> {
        if master_seed.len() != 32 && master_seed.len() != 64 {
            return Err(RouterError::InvalidSeed);
        }
        let mut id_preimage = Vec::with_capacity(ID_DOMAIN.len() + master_seed.len());
        id_preimage.extend_from_slice(ID_DOMAIN);
        id_preimage.extend_from_slice(master_seed);
        Ok(Self {
            master_seed: master_seed.to_vec(),
            fingerprint: sha256(&id_preimage),
        })
    }
}

impl MultiRailKeyDeriver for ReferenceKeyDeriver {
    fn derive_rail_material(
        &self,
        rail: &Rail,
        index: u32,
    ) -> Result<RailKeyMaterial, RouterError> {
        if let Rail::Custom(id) = rail {
            if *id == 0 {
                return Err(RouterError::DerivationFailed {
                    reason: "custom rail id must be >= 1".to_string(),
                });
            }
        }
        let spend_secret = derive_role(&self.master_seed, rail, index, b"spend")?;
        let view_secret = derive_role(&self.master_seed, rail, index, b"view")?;
        let public_descriptor = public_descriptor(rail, index, &spend_secret, &view_secret);
        Ok(RailKeyMaterial {
            rail: rail.clone(),
            index,
            spend_secret,
            view_secret,
            public_descriptor,
        })
    }

    fn identity_fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
}

fn derive_role(seed: &[u8], rail: &Rail, index: u32, role: &[u8]) -> Result<[u8; 32], RouterError> {
    let prk = hkdf_extract(KDF_SALT, seed);
    let mut ctx = Vec::with_capacity(BLAKE3_DOMAIN.len() + 1 + 4 + 4 + role.len());
    ctx.extend_from_slice(BLAKE3_DOMAIN);
    ctx.push(rail.tag());
    ctx.extend_from_slice(&rail.custom_id().to_be_bytes());
    ctx.extend_from_slice(&index.to_be_bytes());
    ctx.extend_from_slice(role);
    let blake = blake3(&ctx);
    let okm = hkdf_expand(&prk, &blake, 32)?;
    let mut out = [0u8; 32];
    if okm.len() != 32 {
        return Err(RouterError::DerivationFailed {
            reason: "HKDF produced unexpected length".to_string(),
        });
    }
    out.copy_from_slice(&okm);
    Ok(out)
}

fn public_descriptor(rail: &Rail, index: u32, spend: &[u8; 32], view: &[u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(PUB_DOMAIN.len() + 64 + 1 + 4 + 4);
    pre.extend_from_slice(PUB_DOMAIN);
    pre.extend_from_slice(spend);
    pre.extend_from_slice(view);
    pre.push(rail.tag());
    pre.extend_from_slice(&rail.custom_id().to_be_bytes());
    pre.extend_from_slice(&index.to_be_bytes());
    sha256(&pre)
}

/// One active receive rail on a payment profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileRailEntry {
    pub address: RailAddress,
    pub policy: ReceivePolicy,
    pub descriptor_hex: String,
}

/// Contact card binding one Mastercoin identity to active receive rails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UniversalPaymentProfile {
    pub identity_fingerprint: [u8; 32],
    pub msc1: Option<String>,
    pub trustless_only: bool,
    pub rails: Vec<ProfileRailEntry>,
}

impl UniversalPaymentProfile {
    /// Build a profile, validating every address and rejecting wrapped shortcuts.
    pub fn new(
        identity_fingerprint: [u8; 32],
        msc1: Option<String>,
        trustless_only: bool,
        rails: Vec<ProfileRailEntry>,
    ) -> Result<Self, RouterError> {
        if let Some(ref addr) = msc1 {
            RailAddress::parse(Rail::MastercoinShielded, addr.clone(), trustless_only)?;
        }
        if rails.is_empty() {
            return Err(RouterError::BoundsViolation {
                reason: "profile must list at least one rail".to_string(),
            });
        }
        for entry in &rails {
            entry.address.validate(trustless_only)?;
            entry.policy.validate(trustless_only)?;
        }
        Ok(Self {
            identity_fingerprint,
            msc1,
            trustless_only,
            rails,
        })
    }

    /// Deterministic canonical JSON (sorted keys, no floats).
    pub fn to_canonical_json(&self) -> String {
        let mut rails_sorted = self.rails.clone();
        rails_sorted.sort_by(|a, b| {
            a.address
                .rail
                .cmp(&b.address.rail)
                .then_with(|| a.address.value.cmp(&b.address.value))
        });
        let mut out = String::from("{");
        out.push_str("\"identity_fingerprint\":\"");
        out.push_str(&hex_encode(&self.identity_fingerprint));
        out.push_str("\",\"msc1\":");
        match &self.msc1 {
            Some(m) => {
                out.push('"');
                out.push_str(&json_escape(m));
                out.push('"');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"rails\":[");
        for (i, entry) in rails_sorted.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&entry_json(entry));
        }
        out.push_str("],\"trustless_only\":");
        out.push_str(if self.trustless_only { "true" } else { "false" });
        out.push('}');
        out
    }

    /// Bech32-friendly compact contact card: `mscprofile1` + hex(SHA-256(canonical JSON)).
    pub fn to_contact_card(&self) -> String {
        let json = self.to_canonical_json();
        format!("mscprofile1{}", hex_encode(&sha256(json.as_bytes())))
    }
}

fn entry_json(entry: &ProfileRailEntry) -> String {
    let mut out = String::from("{");
    out.push_str("\"address\":\"");
    out.push_str(&json_escape(&entry.address.value));
    out.push_str("\",\"descriptor\":\"");
    out.push_str(&json_escape(&entry.descriptor_hex));
    out.push_str("\",\"policy\":");
    out.push_str(&entry.policy.to_canonical_json_with_rail_id());
    out.push_str(",\"rail\":\"");
    out.push_str(entry.address.rail.as_str());
    if let Rail::Custom(id) = entry.address.rail {
        out.push_str("\",\"rail_id\":");
        out.push_str(&id.to_string());
        out.push('}');
    } else {
        out.push_str("\"}");
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Receive-address derivation is refused: this crate does not hold the
/// rail-native public-key encoders needed to emit spendable addresses.
/// Callers must supply a checksum-validated [`RailAddress`].
///
/// Placeholder strings are never emitted outside `cfg(test)`.
pub fn descriptor_receive_address(material: &RailKeyMaterial) -> Result<RailAddress, RouterError> {
    let _ = material;
    Err(RouterError::DerivationFailed {
        reason: "rail-native receive address derivation is not available in this crate; supply a checksum-validated address".to_string(),
    })
}

/// Test-only unspendable fixture. Never compiled into production builds.
#[cfg(test)]
pub fn test_placeholder_address(rail: Rail) -> RailAddress {
    let value = match rail {
        Rail::MastercoinShielded => {
            let mut pk = [0u8; 32];
            pk[0] = 1;
            mastercoin_wire::unified_addr::encode_unified_address(
                mastercoin_wire::unified_addr::UnifiedNetwork::Mainnet,
                &mastercoin_wire::unified_addr::UnifiedReceiver::ShieldedStarkV0 { pk_hash: pk },
            )
            .expect("msc1 fixture")
        }
        Rail::BitcoinL1 => "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
        Rail::Monero => crate::addr::encode_monero_address(0x2a, &[0x11; 32], &[0x22; 32]),
        Rail::EthereumErc20 => "0x1111111111111111111111111111111111111111".to_string(),
        Rail::Aleo => crate::addr::encode_bech32m("aleo", &[0x11; 32]),
        Rail::Solana => mastercoin_wire::base58::encode(&[0x11; 32]),
        Rail::BitcoinLightning | Rail::Custom(_) => {
            panic!("no production placeholder; tests must supply a validated address")
        }
    };
    RailAddress::parse(rail, value, true).expect("fixture address")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::ReceivePolicy;

    fn seed() -> [u8; 32] {
        [0x11u8; 32]
    }

    #[test]
    fn derivation_is_deterministic_and_rail_separated() {
        let d = ReferenceKeyDeriver::new(&seed()).unwrap();
        let a = d.derive_rail_material(&Rail::Monero, 0).unwrap();
        let b = d.derive_rail_material(&Rail::Monero, 0).unwrap();
        let c = d.derive_rail_material(&Rail::BitcoinL1, 0).unwrap();
        let e = d.derive_rail_material(&Rail::Monero, 1).unwrap();
        assert_eq!(a, b);
        assert_ne!(a.spend_secret, c.spend_secret);
        assert_ne!(a.public_descriptor, c.public_descriptor);
        assert_ne!(a.spend_secret, e.spend_secret);
        assert_ne!(a.view_secret, a.spend_secret);
    }

    #[test]
    fn public_descriptor_does_not_equal_other_rail_secret() {
        let d = ReferenceKeyDeriver::new(&seed()).unwrap();
        let xmr = d.derive_rail_material(&Rail::Monero, 1).unwrap();
        let btc = d.derive_rail_material(&Rail::BitcoinL1, 0).unwrap();
        assert_ne!(xmr.public_descriptor, btc.spend_secret);
        assert_ne!(xmr.public_descriptor, btc.view_secret);
    }

    #[test]
    fn profile_canonical_json_is_stable() {
        let d = ReferenceKeyDeriver::new(&seed()).unwrap();
        let msc = d
            .derive_rail_material(&Rail::MastercoinShielded, 0)
            .unwrap();
        let xmr = d.derive_rail_material(&Rail::Monero, 1).unwrap();
        assert!(descriptor_receive_address(&msc).is_err());
        let msc_addr = test_placeholder_address(Rail::MastercoinShielded);
        let profile = UniversalPaymentProfile::new(
            d.identity_fingerprint(),
            Some(msc_addr.value.clone()),
            true,
            vec![
                ProfileRailEntry {
                    address: test_placeholder_address(Rail::Monero),
                    policy: ReceivePolicy::HoldNative,
                    descriptor_hex: hex_encode(&xmr.public_descriptor),
                },
                ProfileRailEntry {
                    address: msc_addr,
                    policy: ReceivePolicy::OnDemand,
                    descriptor_hex: hex_encode(&msc.public_descriptor),
                },
            ],
        )
        .unwrap();
        let j1 = profile.to_canonical_json();
        let j2 = profile.to_canonical_json();
        assert_eq!(j1, j2);
        assert!(j1.contains("\"trustless_only\":true"));
        assert!(profile.to_contact_card().starts_with("mscprofile1"));
    }

    #[test]
    fn debug_redacts_spend_and_view_secrets() {
        let d = ReferenceKeyDeriver::new(&seed()).unwrap();
        let m = d.derive_rail_material(&Rail::EthereumErc20, 0).unwrap();
        let dbg = format!("{m:?}");
        assert!(dbg.contains("[redacted]"));
        assert!(!dbg.contains(&hex_encode(&m.spend_secret)));
        assert!(!dbg.contains(&hex_encode(&m.view_secret)));
    }
}
