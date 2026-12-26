//! Opt-in `MSC` (Property ID `1`) ownership badge tiers and validation helpers.
//!
//! Mastercoin (`MSC`) has zero forced tolling and zero protocol burns. Holding `MSC`
//! is purely voluntary; these tiers let a holder opt in to proving they control at least
//! a chosen threshold (e.g. `[1+ MSC]`) without revealing their exact balance.

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

use mastercoin_shielded::secp256k1::AffinePoint;

/// Mastercoin L1 Property ID (`1` = `MSC`).
pub const MSC_PROPERTY_ID: u32 = 1;

/// Willets per whole `MSC` (`10^8`, 8 decimal places).
pub const WILLETS_PER_MSC: u64 = 100_000_000;

/// Conservative upper bound on total `MSC` supply (`619,478.60000000 MSC`).
pub const MAX_MSC_SUPPLY_WILLETS: u64 = 61_947_860_000_000;

/// Maximum length of a badge scope identifier (e.g. forum ID, escrow room, sponsor directory).
pub const MAX_SCOPE_ID_BYTES: usize = 64;

/// Maximum length of an optional display handle bound to a badge.
pub const MAX_HANDLE_BYTES: usize = 32;

/// Opt-in `MSC` ownership tiers.
///
/// Equality, hashing, and total ordering are defined strictly by [`MscTier::min_willets`]
/// so `MscTier::Custom(w)` always orders monotonically with standard tiers (e.g.
/// `Custom(1) < Spark < Holder == Custom(100_000_000) < Whale`).
#[derive(Debug, Clone, Copy)]
pub enum MscTier {
    /// `>= 0.01 MSC` (`1,000,000` willets)
    Spark,
    /// `>= 1 MSC` (`100,000,000` willets)
    Holder,
    /// `>= 10 MSC` (`1,000,000,000` willets)
    Steward,
    /// `>= 100 MSC` (`10,000,000,000` willets)
    Patron,
    /// `>= 1,000 MSC` (`100,000,000,000` willets)
    Whale,
    /// Custom willet threshold in `1..=MAX_MSC_SUPPLY_WILLETS`
    Custom(u64),
}

impl PartialEq for MscTier {
    fn eq(&self, other: &Self) -> bool {
        self.min_willets() == other.min_willets()
    }
}

impl Eq for MscTier {}

impl PartialOrd for MscTier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MscTier {
    fn cmp(&self, other: &Self) -> Ordering {
        self.min_willets().cmp(&other.min_willets())
    }
}

impl Hash for MscTier {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.min_willets().hash(state);
    }
}

impl MscTier {
    /// Threshold in willets (`10^-8 MSC`).
    pub fn min_willets(self) -> u64 {
        match self {
            MscTier::Spark => 1_000_000,
            MscTier::Holder => WILLETS_PER_MSC,
            MscTier::Steward => 10 * WILLETS_PER_MSC,
            MscTier::Patron => 100 * WILLETS_PER_MSC,
            MscTier::Whale => 1_000 * WILLETS_PER_MSC,
            MscTier::Custom(w) => w,
        }
    }

    /// Normalize standard willet thresholds to their canonical named variant.
    pub fn canonical(self) -> Self {
        match self.min_willets() {
            1_000_000 => MscTier::Spark,
            100_000_000 => MscTier::Holder,
            1_000_000_000 => MscTier::Steward,
            10_000_000_000 => MscTier::Patron,
            100_000_000_000 => MscTier::Whale,
            w => MscTier::Custom(w),
        }
    }

    /// Construct a validated canonical [`MscTier`] from a willet threshold (`1..=MAX_MSC_SUPPLY_WILLETS`).
    pub fn from_min_willets(willets: u64) -> Result<Self, String> {
        let tier = MscTier::Custom(willets).canonical();
        tier.validate()?;
        Ok(tier)
    }

    /// Validate that the threshold is strictly positive and within total `MSC` supply.
    pub fn validate(self) -> Result<(), String> {
        let w = self.min_willets();
        if w == 0 || w > MAX_MSC_SUPPLY_WILLETS {
            return Err(format!(
                "MSC tier threshold must be in 1..={MAX_MSC_SUPPLY_WILLETS} willets, got {w}"
            ));
        }
        Ok(())
    }

    /// Human-readable display badge label (e.g. `[1+ MSC]`).
    pub fn label(self) -> String {
        match self.canonical() {
            MscTier::Spark => "[0.01+ MSC]".to_string(),
            MscTier::Holder => "[1+ MSC]".to_string(),
            MscTier::Steward => "[10+ MSC]".to_string(),
            MscTier::Patron => "[100+ MSC]".to_string(),
            MscTier::Whale => "[1,000+ MSC]".to_string(),
            MscTier::Custom(w) => format!("[{}+ MSC]", format_msc_willets(w)),
        }
    }

    /// Highest standard tier satisfied by `balance_willets`, if at least `Spark`.
    pub fn highest_standard_for_balance(balance_willets: u64) -> Option<MscTier> {
        for tier in [
            MscTier::Whale,
            MscTier::Patron,
            MscTier::Steward,
            MscTier::Holder,
            MscTier::Spark,
        ] {
            if balance_willets >= tier.min_willets() {
                return Some(tier);
            }
        }
        None
    }

    /// Parse a CLI tier name (`spark`/`0.01msc`, `holder`/`1msc`, `steward`/`10msc`,
    /// `patron`/`100msc`, `whale`/`1000msc`, or `willets:<u64>`).
    pub fn parse_cli(s: &str) -> Result<Self, String> {
        let low = s.trim().to_ascii_lowercase();
        let tier = match low.as_str() {
            "spark" | "0.01" | "0.01msc" => MscTier::Spark,
            "holder" | "1" | "1msc" => MscTier::Holder,
            "steward" | "10" | "10msc" => MscTier::Steward,
            "patron" | "100" | "100msc" => MscTier::Patron,
            "whale" | "1000" | "1000msc" => MscTier::Whale,
            other => {
                if let Some(rest) = other.strip_prefix("willets:") {
                    let w: u64 = rest
                        .parse()
                        .map_err(|_| format!("invalid custom willet tier '{s}'"))?;
                    MscTier::Custom(w)
                } else {
                    return Err(format!(
                        "unknown tier '{s}' (expected spark|1msc|10msc|100msc|1000msc|willets:<n>)"
                    ));
                }
            }
        };
        tier.validate()?;
        Ok(tier.canonical())
    }
}

/// Format willets cleanly as an `MSC` decimal string (trimming unnecessary trailing zeros).
pub fn format_msc_willets(willets: u64) -> String {
    let whole = willets / WILLETS_PER_MSC;
    let frac = willets % WILLETS_PER_MSC;
    if frac == 0 {
        return whole.to_string();
    }
    let frac_str = format!("{frac:08}");
    let trimmed = frac_str.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

/// Validate a badge scope identifier (e.g. `forum:mastercoin-dev`, `escrow:arbiter`, `sponsor:relay-1`).
pub fn validate_scope_id(scope_id: &str) -> Result<(), String> {
    if scope_id.is_empty() || scope_id.len() > MAX_SCOPE_ID_BYTES {
        return Err(format!(
            "scope_id must be 1..={MAX_SCOPE_ID_BYTES} bytes, got {}",
            scope_id.len()
        ));
    }
    if !scope_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.' | b'/'))
    {
        return Err(
            "scope_id must contain only ASCII alphanumerics or '-', '_', ':', '.', '/'"
                .to_string(),
        );
    }
    Ok(())
}

/// Validate an optional display handle bound inside a badge claim.
pub fn validate_handle(handle: &str) -> Result<(), String> {
    if handle.len() > MAX_HANDLE_BYTES {
        return Err(format!(
            "handle must be <= {MAX_HANDLE_BYTES} bytes, got {}",
            handle.len()
        ));
    }
    if !handle
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("handle must contain only ASCII alphanumerics or '-', '_', '.'".to_string());
    }
    Ok(())
}

/// Validate a 32-byte BIP-340 x-only secp256k1 public key (`x < P` and lift_x on curve).
pub fn validate_xonly_pubkey(pubkey_xonly: &[u8; 32], field_name: &str) -> Result<(), String> {
    if pubkey_xonly == &[0u8; 32] {
        return Err(format!("{field_name} must not be all zeros"));
    }
    let mut compressed = [0u8; 33];
    compressed[0] = 0x02;
    compressed[1..].copy_from_slice(pubkey_xonly);
    let pt = AffinePoint::from_bytes(&compressed)
        .map_err(|e| format!("{field_name} is not a valid BIP-340 x-only secp256k1 key: {e}"))?;
    if pt.infinity || !pt.is_on_curve() {
        return Err(format!(
            "{field_name} is infinity or not on secp256k1 curve"
        ));
    }
    Ok(())
}
