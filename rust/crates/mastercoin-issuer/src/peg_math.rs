//! Pure-`std` protocol-level pegged currency integer math & epoch simulator
//! matching `doc/mastercoin/PEG-DESIGN.md` §§6–8 and `src/omnicore/peg.{h,cpp}` (issue #38).
//!
//! Uses exact 128-bit and 256-bit unsigned integer arithmetic (`#![forbid(unsafe_code)]`)
//! with floor truncation on payouts/coverage and ceil rounding on required collateral.
//! Floating-point arithmetic is never used.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// Minimum Phase B coverage buffer in basis points (100% = 10,000 bps).
pub const PEG_MIN_COVERAGE_BUFFER_BPS: u16 = 10_000;
/// Decided default Phase B coverage buffer in basis points (120% = 12,000 bps, `PEG-DESIGN.md` §2).
pub const PEG_DEFAULT_COVERAGE_BUFFER_BPS: u16 = 12_000;
/// Decided default redemption settlement cadence in blocks (`PEG-DESIGN.md` §2).
pub const PEG_DEFAULT_EPOCH_BLOCKS: u16 = 6;
/// Decided default Phase B oracle heartbeat staleness window in blocks (`PEG-DESIGN.md` §2).
pub const PEG_DEFAULT_STALENESS_BLOCKS: u32 = 144;
/// Escalation multiplier from staleness freeze to unilateral `STALE_EXIT` (`10 * 144 = 1440` blocks).
pub const PEG_STALENESS_ESCALATION_MULT: u32 = 10;
/// Decided default timelocked bond withdrawal delay in blocks (`PEG-DESIGN.md` §2).
pub const PEG_DEFAULT_WITHDRAW_DELAY_BLOCKS: u16 = 144;
/// Price attestation fixed-point scale (`10^8` USD base units per whole bond unit).
pub const PEG_PRICE_SCALE: u64 = 100_000_000;
/// Omni 8-byte signed integer ceiling (`i64::MAX` as `u64`).
pub const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

/// Named Phase B coverage regime (`PEG-DESIGN.md` §7.3 & §8.3, `src/omnicore/peg.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PegRegime {
    /// `coverage_bps >= coverage_buffer_bps`: full issuance, redemption, and buffered withdrawals allowed.
    Open,
    /// `10_000 <= coverage_bps < coverage_buffer_bps`: par redemptions continue; withdrawals frozen;
    /// new issuance allowed only if it satisfies the Curve-LLAMMA-inspired graduated floor.
    Cushion,
    /// `coverage_bps < 10_000`: issuance & withdrawals frozen; redemptions settle pro-rata.
    Recovery,
    /// Oracle heartbeat stale past `10 * staleness_blocks` with no pending promotion:
    /// unilateral redemption settlement proceeds at `min(par(last_price), floor(bond_total * r_i / S))`
    /// without live oracle input, and any increase in excess collateral is sunk into `sunk_windfall_bond`.
    StaleExit,
}

impl PegRegime {
    pub fn as_str(self) -> &'static str {
        match self {
            PegRegime::Open => "OPEN",
            PegRegime::Cushion => "CUSHION",
            PegRegime::Recovery => "RECOVERY",
            PegRegime::StaleExit => "STALE_EXIT",
        }
    }
}

/// Little-endian 256-bit unsigned integer (`limbs[0]` = lowest 64 bits) for overflow-free
/// multiply-before-divide across full `1..=i64::MAX` Omni amounts and `10^8`-scaled prices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);

    fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn mul_u128(a: u128, b: u128) -> Self {
        let a0 = a as u64 as u128;
        let a1 = (a >> 64) as u64 as u128;
        let b0 = b as u64 as u128;
        let b1 = (b >> 64) as u64 as u128;

        let p00 = a0 * b0;
        let p01 = a0 * b1;
        let p10 = a1 * b0;
        let p11 = a1 * b1;

        let w0 = p00 as u64;
        let mut carry = p00 >> 64;

        let mid1 = carry + (p01 as u64 as u128) + (p10 as u64 as u128);
        let w1 = mid1 as u64;
        carry = (mid1 >> 64) + (p01 >> 64) + (p10 >> 64);

        let mid2 = carry + (p11 as u64 as u128);
        let w2 = mid2 as u64;
        let w3 = ((mid2 >> 64) + (p11 >> 64)) as u64;

        Self([w0, w1, w2, w3])
    }

    fn mul_small(self, factor: u64) -> Option<Self> {
        let f = factor as u128;
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, limb) in self.0.iter().copied().enumerate() {
            let prod = (limb as u128) * f + carry;
            out[i] = prod as u64;
            carry = prod >> 64;
        }
        if carry != 0 {
            return None;
        }
        Some(Self(out))
    }

    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }

    fn bit_at(&self, bit: usize) -> u64 {
        let limb = bit / 64;
        let off = bit % 64;
        (self.0[limb] >> off) & 1
    }

    fn set_bit(&mut self, bit: usize) {
        let limb = bit / 64;
        let off = bit % 64;
        self.0[limb] |= 1u64 << off;
    }

    fn shl1_with_lsb(&mut self, lsb: u64) {
        let c0 = self.0[0] >> 63;
        let c1 = self.0[1] >> 63;
        let c2 = self.0[2] >> 63;
        self.0[0] = (self.0[0] << 1) | (lsb & 1);
        self.0[1] = (self.0[1] << 1) | c0;
        self.0[2] = (self.0[2] << 1) | c1;
        self.0[3] = (self.0[3] << 1) | c2;
    }

    fn sub_assign(&mut self, rhs: &Self) {
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            self.0[i] = d2;
            borrow = u64::from(b1) + u64::from(b2);
        }
    }

    /// Exact `(quotient, remainder_nonzero)` for `self / denom`.
    fn div_rem(self, denom: Self) -> Option<(Self, bool)> {
        if denom.is_zero() {
            return None;
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for bit in (0..256).rev() {
            r.shl1_with_lsb(self.bit_at(bit));
            if r.cmp_val(&denom) != std::cmp::Ordering::Less {
                r.sub_assign(&denom);
                q.set_bit(bit);
            }
        }
        Some((q, !r.is_zero()))
    }

    fn to_u64(self) -> Option<u64> {
        if self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0 {
            Some(self.0[0])
        } else {
            None
        }
    }
}

/// Checked `floor(a * b / denom)` bounded to `0..=MAX_INT_8_BYTES`.
pub fn mul_div_floor_i64(a: u64, b: u64, denom: u64) -> Result<u64, String> {
    if a > MAX_INT_8_BYTES || b > MAX_INT_8_BYTES || denom == 0 || denom > MAX_INT_8_BYTES {
        return Err("mul_div_floor_i64 input out of 1..=MAX_INT_8_BYTES bounds".into());
    }
    let q = ((a as u128) * (b as u128)) / (denom as u128);
    if q > MAX_INT_8_BYTES as u128 {
        return Err("mul_div_floor_i64 quotient exceeds MAX_INT_8_BYTES".into());
    }
    Ok(q as u64)
}

/// Deterministic conservative lower-median (`sorted[(n - 1) / 2]`, `PEG-DESIGN.md` §8.2 & §8.5).
pub fn compute_lower_median(values: &[u64]) -> Result<u64, String> {
    if values.is_empty() {
        return Err("cannot compute median of empty slice".into());
    }
    let mut sorted = values.to_vec();
    for &v in &sorted {
        if v > MAX_INT_8_BYTES {
            return Err("median sample exceeds MAX_INT_8_BYTES".into());
        }
    }
    sorted.sort_unstable();
    Ok(sorted[(sorted.len() - 1) / 2])
}

/// Phase A par payout in bond base-units: `floor(amount * ratio_num / ratio_den)`.
pub fn phase_a_par(amount: u64, ratio_num: u64, ratio_den: u64) -> Result<u64, String> {
    if ratio_num == 0 {
        return Err("Phase A ratio_num must be > 0".into());
    }
    mul_div_floor_i64(amount, ratio_num, ratio_den)
}

/// Phase A par payout with `MAX_INT_8_BYTES` (`INT64_MAX`) overflow saturation and exact
/// remainder flag `(par, rem_nonzero)` matching `src/omnicore/peg.cpp:444-449, 536-539`.
pub fn phase_a_par_saturating_with_rem(
    amount: u64,
    ratio_num: u64,
    ratio_den: u64,
) -> Result<(u64, bool), String> {
    if amount > MAX_INT_8_BYTES
        || ratio_num == 0
        || ratio_num > MAX_INT_8_BYTES
        || ratio_den == 0
        || ratio_den > MAX_INT_8_BYTES
    {
        return Err("phase_a_par_saturating input out of 1..=MAX_INT_8_BYTES bounds".into());
    }
    let prod = (amount as u128) * (ratio_num as u128);
    let q = prod / (ratio_den as u128);
    let rem_nonzero = (prod % (ratio_den as u128)) != 0;
    Ok((q.min(MAX_INT_8_BYTES as u128) as u64, rem_nonzero))
}

/// Phase A par payout with `MAX_INT_8_BYTES` (`INT64_MAX`) overflow saturation matching
/// epoch redemption settlement in `src/omnicore/peg.cpp:444-449`.
pub fn phase_a_par_saturating(amount: u64, ratio_num: u64, ratio_den: u64) -> Result<u64, String> {
    phase_a_par_saturating_with_rem(amount, ratio_num, ratio_den).map(|(q, _)| q)
}

/// Phase B par payout in bond base-units (`PEG-DESIGN.md` §7.2, `PegPhaseBPar`):
/// converts `amount` (scaled by `peg_divisible`) at `price_1e8` (`USD * 10^8` per whole bond unit)
/// into bond base-units (scaled by `bond_divisible`), floor-truncated.
pub fn phase_b_par(
    amount: u64,
    peg_divisible: bool,
    price_1e8: u64,
    bond_divisible: bool,
) -> Result<u64, String> {
    if amount > MAX_INT_8_BYTES || price_1e8 == 0 || price_1e8 > MAX_INT_8_BYTES {
        return Err("phase_b_par input out of bounds".into());
    }
    let peg_scale: u128 = if peg_divisible { PEG_PRICE_SCALE as u128 } else { 1 };
    let bond_scale: u128 = if bond_divisible { PEG_PRICE_SCALE as u128 } else { 1 };
    let num = U256::mul_u128(amount as u128, (PEG_PRICE_SCALE as u128) * bond_scale);
    let den = U256::mul_u128(price_1e8 as u128, peg_scale);
    let (q, _) = num.div_rem(den).ok_or("phase_b_par division by zero")?;
    let out = q
        .to_u64()
        .filter(|&v| v <= MAX_INT_8_BYTES)
        .ok_or("phase_b_par quotient exceeds MAX_INT_8_BYTES")?;
    Ok(out)
}

/// Phase B par payout with `MAX_INT_8_BYTES` (`INT64_MAX`) overflow saturation and exact
/// remainder flag `(par, rem_nonzero)` matching `src/omnicore/peg.cpp:451-455, 540-549`.
pub fn phase_b_par_saturating_with_rem(
    amount: u64,
    peg_divisible: bool,
    price_1e8: u64,
    bond_divisible: bool,
) -> Result<(u64, bool), String> {
    if amount > MAX_INT_8_BYTES || price_1e8 == 0 || price_1e8 > MAX_INT_8_BYTES {
        return Err("phase_b_par_saturating input out of bounds".into());
    }
    let peg_scale: u128 = if peg_divisible { PEG_PRICE_SCALE as u128 } else { 1 };
    let bond_scale: u128 = if bond_divisible { PEG_PRICE_SCALE as u128 } else { 1 };
    let num = U256::mul_u128(amount as u128, (PEG_PRICE_SCALE as u128) * bond_scale);
    let den = U256::mul_u128(price_1e8 as u128, peg_scale);
    let (q, rem_nonzero) = num.div_rem(den).ok_or("phase_b_par_saturating division by zero")?;
    let par = q
        .to_u64()
        .map(|v| v.min(MAX_INT_8_BYTES))
        .unwrap_or(MAX_INT_8_BYTES);
    Ok((par, rem_nonzero))
}

/// Phase B par payout with `MAX_INT_8_BYTES` (`INT64_MAX`) overflow saturation matching
/// epoch redemption settlement in `src/omnicore/peg.cpp:451-455` (so tiny prices never burn
/// tokens for 0 payout, instead capping `par` at `MAX_INT_8_BYTES` for `pro_rata_payout`).
pub fn phase_b_par_saturating(
    amount: u64,
    peg_divisible: bool,
    price_1e8: u64,
    bond_divisible: bool,
) -> Result<u64, String> {
    phase_b_par_saturating_with_rem(amount, peg_divisible, price_1e8, bond_divisible).map(|(q, _)| q)
}

/// Pro-rata epoch payout (`PEG-DESIGN.md` §7.2): `min(par, floor(bond_total * amount / supply))`.
pub fn pro_rata_payout(bond_total: u64, amount: u64, supply: u64, par: u64) -> Result<u64, String> {
    if bond_total > MAX_INT_8_BYTES
        || amount > MAX_INT_8_BYTES
        || supply > MAX_INT_8_BYTES
        || par > MAX_INT_8_BYTES
    {
        return Err("pro_rata_payout input exceeds MAX_INT_8_BYTES".into());
    }
    if amount > supply {
        return Err("pro_rata_payout amount exceeds total supply".into());
    }
    if bond_total == 0 || supply == 0 || amount == 0 {
        return Ok(0);
    }
    let share = (((bond_total as u128) * (amount as u128)) / (supply as u128)) as u64;
    Ok(par.min(share))
}

/// Phase B coverage ratio in basis points (`PEG-DESIGN.md` §7.3, `PegCoverageBps`):
/// `floor((price_1e8 * bond_total * 10_000 * peg_scale) / (10^8 * supply * bond_scale))`.
pub fn coverage_bps(
    bond_total: u64,
    bond_divisible: bool,
    price_1e8: u64,
    supply: u64,
    peg_divisible: bool,
) -> Result<u64, String> {
    if bond_total > MAX_INT_8_BYTES
        || price_1e8 == 0
        || price_1e8 > MAX_INT_8_BYTES
        || supply == 0
        || supply > MAX_INT_8_BYTES
    {
        return Err("coverage_bps input out of bounds (supply and price must be > 0)".into());
    }
    let peg_scale: u64 = if peg_divisible { PEG_PRICE_SCALE } else { 1 };
    let bond_scale: u128 = if bond_divisible { PEG_PRICE_SCALE as u128 } else { 1 };

    let base = U256::mul_u128(price_1e8 as u128, bond_total as u128);
    let num = base
        .mul_small(10_000)
        .and_then(|v| v.mul_small(peg_scale))
        .ok_or("coverage_bps numerator overflow")?;
    let den = U256::mul_u128((PEG_PRICE_SCALE as u128) * bond_scale, supply as u128);
    let (q, _) = num.div_rem(den).ok_or("coverage_bps division by zero")?;
    Ok(q.to_u64().unwrap_or(u64::MAX))
}

/// Curve-LLAMMA-inspired graduated issuance floor in basis points (`PEG-DESIGN.md` §7.3):
/// `10_000 + floor((coverage_buffer_bps - 10_000) * delta_supply / (pre_supply + delta_supply))`.
pub fn graduated_floor_bps(
    coverage_buffer_bps: u16,
    pre_supply: u64,
    delta_supply: u64,
) -> Result<u64, String> {
    if coverage_buffer_bps < PEG_MIN_COVERAGE_BUFFER_BPS {
        return Err("coverage_buffer_bps must be >= 10000".into());
    }
    if delta_supply == 0 || pre_supply > MAX_INT_8_BYTES || delta_supply > MAX_INT_8_BYTES {
        return Err("graduated_floor_bps supply out of bounds".into());
    }
    let post = (pre_supply as u128) + (delta_supply as u128);
    if post > MAX_INT_8_BYTES as u128 {
        return Err("post_supply exceeds MAX_INT_8_BYTES".into());
    }
    let extra = (coverage_buffer_bps - PEG_MIN_COVERAGE_BUFFER_BPS) as u128;
    let bump = (extra * (delta_supply as u128)) / post;
    Ok(10_000u64 + (bump as u64))
}

/// Check Phase B graduated issuance (`PEG-DESIGN.md` §7.3):
/// - If `pre_supply > 0` and pre-issuance coverage `< 10_000` (`RECOVERY`), issuance is frozen.
/// - Post-issuance coverage must be `>= graduated_floor_bps(coverage_buffer_bps, pre_supply, delta_supply)`.
pub fn check_phase_b_graduated_issuance(
    bond_total: u64,
    bond_divisible: bool,
    price_1e8: u64,
    pre_supply: u64,
    delta_supply: u64,
    peg_divisible: bool,
    coverage_buffer_bps: u16,
) -> Result<(), String> {
    if pre_supply > 0 {
        let pre_cov = coverage_bps(bond_total, bond_divisible, price_1e8, pre_supply, peg_divisible)?;
        if pre_cov < PEG_MIN_COVERAGE_BUFFER_BPS as u64 {
            return Err(format!(
                "Phase B issuance frozen in RECOVERY regime (pre_coverage={} bps < 10000)",
                pre_cov
            ));
        }
    }
    let post_supply = pre_supply
        .checked_add(delta_supply)
        .filter(|&v| v <= MAX_INT_8_BYTES)
        .ok_or("Phase B post_supply overflow")?;
    let floor_bps = graduated_floor_bps(coverage_buffer_bps, pre_supply, delta_supply)?;
    let post_cov = coverage_bps(bond_total, bond_divisible, price_1e8, post_supply, peg_divisible)?;
    if post_cov < floor_bps {
        return Err(format!(
            "Phase B post-issuance coverage {} bps below graduated floor {} bps",
            post_cov, floor_bps
        ));
    }
    Ok(())
}

/// Compute minimum bond base-units required in Phase B to reach `coverage_buffer_bps` (ceil division).
pub fn compute_phase_b_required_bond(
    supply: u64,
    peg_divisible: bool,
    coverage_buffer_bps: u16,
    price_1e8: u64,
    bond_divisible: bool,
) -> Result<u64, String> {
    if coverage_buffer_bps < PEG_MIN_COVERAGE_BUFFER_BPS
        || supply > MAX_INT_8_BYTES
        || price_1e8 == 0
        || price_1e8 > MAX_INT_8_BYTES
    {
        return Err("compute_phase_b_required_bond input out of bounds".into());
    }
    if supply == 0 {
        return Ok(0);
    }
    let peg_scale: u128 = if peg_divisible { PEG_PRICE_SCALE as u128 } else { 1 };
    let bond_scale: u64 = if bond_divisible { PEG_PRICE_SCALE } else { 1 };

    let base = U256::mul_u128(supply as u128, (coverage_buffer_bps as u128) * (PEG_PRICE_SCALE as u128));
    let num = base
        .mul_small(bond_scale)
        .ok_or("compute_phase_b_required_bond numerator overflow")?;
    let den = U256::mul_u128((price_1e8 as u128) * 10_000u128, peg_scale);
    let (q, rem_nonzero) = num.div_rem(den).ok_or("division by zero")?;
    let raw = q
        .to_u64()
        .ok_or("required bond exceeds u64")?;
    let ceil_val = if rem_nonzero {
        raw.checked_add(1).ok_or("required bond overflow")?
    } else {
        raw
    };
    if ceil_val > MAX_INT_8_BYTES {
        return Err("required bond exceeds MAX_INT_8_BYTES".into());
    }
    Ok(ceil_val)
}

/// 50% single-epoch price circuit breaker (`PEG-DESIGN.md` §8.2): `|new - prev| * 2 > prev`.
pub fn exceeds_breaker_50pct(prev_price: u64, new_price: u64) -> bool {
    if prev_price == 0 {
        return false;
    }
    let diff = new_price.abs_diff(prev_price) as u128;
    diff * 2 > (prev_price as u128)
}

/// 10% two-round shock confirmation band (`PEG-DESIGN.md` §8.2): `|confirm - candidate| * 10 <= candidate`.
pub fn within_confirmation_10pct(candidate_price: u64, confirm_price: u64) -> bool {
    if candidate_price == 0 {
        return false;
    }
    let diff = confirm_price.abs_diff(candidate_price) as u128;
    diff * 10 <= (candidate_price as u128)
}

/// Bridge-bond `backed_supply` dilution tripwire (`PEG-DESIGN.md` §4.2 rule 8 & §8.5,
/// `PegCheckBackedSupplyTripwire` in `src/omnicore/peg.cpp:322-329`).
pub fn check_backed_supply_tripwire(
    total_bond_supply: u64,
    active_backed_supply: u64,
    is_bridge_bond: bool,
) -> bool {
    if total_bond_supply > MAX_INT_8_BYTES {
        return false;
    }
    if !is_bridge_bond {
        return true;
    }
    total_bond_supply <= active_backed_supply
}

/// Conservative Phase B valuation price for collateral-reducing actions (`Type 58` issuance and
/// `Type 60` withdrawal execution, `PEG-DESIGN.md` §8.2): minimum of `last_price` and any queued
/// pending OSM prices so issuers cannot front-run an incoming price drop.
pub fn conservative_price(
    last_price: u64,
    pending_price: u64,
    pending_block: u32,
    next_pending_price: u64,
    next_pending_block: u32,
) -> u64 {
    let mut p = last_price;
    if pending_block > 0 && pending_price > 0 && (p == 0 || pending_price < p) {
        p = pending_price;
    }
    if next_pending_block > 0 && next_pending_price > 0 && (p == 0 || next_pending_price < p) {
        p = next_pending_price;
    }
    p
}

/// Compute named Phase B coverage regime (`PEG-DESIGN.md` §7.3 & §8.3).
pub fn compute_peg_regime(
    cov_bps: u64,
    coverage_buffer_bps: u16,
    current_block: u32,
    last_attestation_block: u32,
    pending_block: u32,
    staleness_blocks: u32,
) -> PegRegime {
    let stale_limit = staleness_blocks.saturating_mul(PEG_STALENESS_ESCALATION_MULT);
    if last_attestation_block > 0
        && current_block.saturating_sub(last_attestation_block) > stale_limit
        && pending_block == 0
    {
        return PegRegime::StaleExit;
    }
    if cov_bps >= coverage_buffer_bps as u64 {
        PegRegime::Open
    } else if cov_bps >= PEG_MIN_COVERAGE_BUFFER_BPS as u64 {
        PegRegime::Cushion
    } else {
        PegRegime::Recovery
    }
}

/// Parameters for computing the property-level `STALE_EXIT` excess-collateral windfall sink
/// (`PEG-DESIGN.md` §11.10, `src/omnicore/peg.cpp:409-419, 563-588`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleExitWindfallParams {
    pub peg_divisible: bool,
    pub coverage_buffer_bps: u16,
    pub last_price_1e8: u64,
    pub bond_divisible: bool,
}

/// Par valuation rule returning `(saturating_par, par_had_remainder)` for multi-epoch deferred
/// queue settlement (`src/omnicore/peg.cpp:441-458, 527-553`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedemptionParRule {
    PhaseA {
        ratio_num: u64,
        ratio_den: u64,
    },
    PhaseB {
        peg_divisible: bool,
        price_1e8: u64,
        bond_divisible: bool,
    },
}

/// Trait abstracting par payout + remainder evaluation for [`settle_deferred_redemption_queue`].
pub trait ParValuation {
    fn par_with_remainder(&self, amount: u64) -> Result<(u64, bool), String>;
}

impl ParValuation for RedemptionParRule {
    fn par_with_remainder(&self, amount: u64) -> Result<(u64, bool), String> {
        match *self {
            RedemptionParRule::PhaseA {
                ratio_num,
                ratio_den,
            } => phase_a_par_saturating_with_rem(amount, ratio_num, ratio_den),
            RedemptionParRule::PhaseB {
                peg_divisible,
                price_1e8,
                bond_divisible,
            } => phase_b_par_saturating_with_rem(amount, peg_divisible, price_1e8, bond_divisible),
        }
    }
}

impl<F> ParValuation for F
where
    F: Fn(u64) -> Result<(u64, bool), String>,
{
    fn par_with_remainder(&self, amount: u64) -> Result<(u64, bool), String> {
        self(amount)
    }
}

/// Result of settling a multi-epoch deferred redemption queue keyed by `(epoch, address)`
/// matching `ProcessPegEpochSettlement` (`src/omnicore/peg.cpp:375-589`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredQueueSettlementOutcome {
    /// Per-`(epoch, address)` bond payouts in deterministic `(epoch, address)` settlement order.
    pub payouts_by_entry: BTreeMap<(u64, String), u64>,
    /// Summed bond payouts per redeemer address across all settled epochs.
    pub payouts_by_address: BTreeMap<String, u64>,
    pub total_burned_pegged: u64,
    pub total_paid_bond: u64,
    pub post_bond_reserve: u64,
    pub post_supply: u64,
    /// Increment to `sp.rounding_dust_bound` (`PEG-DESIGN.md` §6.1 rule 6, `src/omnicore/peg.cpp:527-553`):
    /// incremented by `1` for each settled entry with `pay > 0` whose binding floor division left
    /// a non-zero remainder.
    pub added_rounding_dust_bound: u64,
    /// Increase in excess collateral created by `STALE_EXIT` settlement (`post_excess - pre_excess`),
    /// permanently locked into `sunk_windfall_bond` (`PEG-DESIGN.md` §11.10, `src/omnicore/peg.cpp:563-588`).
    pub added_sunk_windfall_bond: u64,
}

/// Settle a multi-epoch deferred redemption queue keyed by `(epoch, address)` matching
/// `ProcessPegEpochSettlement` (`src/omnicore/peg.cpp:375-589`).
pub fn settle_deferred_redemption_queue(
    bond_reserve: u64,
    supply: u64,
    requests: &BTreeMap<(u64, String), u64>,
    par_rule: impl ParValuation,
    stale_exit_windfall: Option<StaleExitWindfallParams>,
) -> Result<DeferredQueueSettlementOutcome, String> {
    if bond_reserve > MAX_INT_8_BYTES || supply > MAX_INT_8_BYTES {
        return Err(
            "settle_deferred_redemption_queue reserve or supply exceeds MAX_INT_8_BYTES".into(),
        );
    }
    let mut total_burned = 0u64;
    for &amt in requests.values() {
        if amt > MAX_INT_8_BYTES {
            return Err("redemption request amount exceeds MAX_INT_8_BYTES".into());
        }
        total_burned = total_burned
            .checked_add(amt)
            .ok_or("redemption epoch sum overflow")?;
    }
    if total_burned > supply {
        return Err("redemption epoch total exceeds circulating supply".into());
    }

    let pre_excess = match stale_exit_windfall {
        Some(wp) if bond_reserve > 0 => compute_phase_b_required_bond(
            supply,
            wp.peg_divisible,
            wp.coverage_buffer_bps,
            wp.last_price_1e8,
            wp.bond_divisible,
        )
        .ok()
        .map(|req_before| bond_reserve.saturating_sub(req_before))
        .unwrap_or(0),
        _ => 0,
    };

    let mut payouts_by_entry = BTreeMap::new();
    let mut payouts_by_address = BTreeMap::new();
    let mut total_paid = 0u64;
    let mut added_rounding_dust_bound = 0u64;

    for ((epoch, addr), &amt) in requests {
        if amt == 0 {
            continue;
        }
        let (par, par_had_rem) = par_rule.par_with_remainder(amt)?;
        let mut pay = pro_rata_payout(bond_reserve, amt, supply, par)?;
        let max_pay = bond_reserve.saturating_sub(total_paid);
        if pay > max_pay {
            pay = max_pay;
        }
        total_paid = total_paid
            .checked_add(pay)
            .ok_or("epoch total bond payout overflow")?;
        payouts_by_entry.insert((*epoch, addr.clone()), pay);
        let addr_entry = payouts_by_address.entry(addr.clone()).or_insert(0u64);
        *addr_entry = addr_entry
            .checked_add(pay)
            .ok_or("per-address bond payout overflow")?;

        if pay > 0 && supply > 0 {
            let prod = (bond_reserve as u128) * (amt as u128);
            let pro_rata_share = (prod / (supply as u128)) as u64;
            let had_rem = if pay == pro_rata_share {
                (prod % (supply as u128)) != 0
            } else {
                par_had_rem
            };
            if had_rem && added_rounding_dust_bound < MAX_INT_8_BYTES {
                added_rounding_dust_bound += 1;
            }
        }
    }
    if total_paid > bond_reserve {
        return Err("epoch total bond payout exceeded bond_reserve".into());
    }
    let post_bond_reserve = bond_reserve - total_paid;
    let post_supply = supply - total_burned;

    let added_sunk_windfall_bond = match stale_exit_windfall {
        Some(wp) if total_burned > 0 => {
            let post_excess = if post_supply == 0 {
                post_bond_reserve
            } else {
                compute_phase_b_required_bond(
                    post_supply,
                    wp.peg_divisible,
                    wp.coverage_buffer_bps,
                    wp.last_price_1e8,
                    wp.bond_divisible,
                )
                .ok()
                .map(|req_after| post_bond_reserve.saturating_sub(req_after))
                .unwrap_or(0)
            };
            post_excess.saturating_sub(pre_excess).min(MAX_INT_8_BYTES)
        }
        _ => 0,
    };

    Ok(DeferredQueueSettlementOutcome {
        payouts_by_entry,
        payouts_by_address,
        total_burned_pegged: total_burned,
        total_paid_bond: total_paid,
        post_bond_reserve,
        post_supply,
        added_rounding_dust_bound,
        added_sunk_windfall_bond,
    })
}

/// Result of settling one completed redemption epoch (`PEG-DESIGN.md` §7.2 & §11.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochSettlementOutcome {
    pub payouts_by_address: BTreeMap<String, u64>,
    pub total_burned_pegged: u64,
    pub total_paid_bond: u64,
    pub post_bond_reserve: u64,
    pub post_supply: u64,
    /// Increase in excess collateral created by `STALE_EXIT` settlement (`post_excess - pre_excess`),
    /// permanently locked into `sunk_windfall_bond` (`PEG-DESIGN.md` §11.10, `src/omnicore/peg.cpp:563-588`).
    pub added_sunk_windfall_bond: u64,
}

/// Deterministic single-epoch redemption settler matching `ProcessPegEpochSettlement`
/// (`src/omnicore/peg.cpp:403-589`, `PEG-DESIGN.md` §§7.2, 8.3, 11.10), delegating to epoch `0`
/// of [`settle_deferred_redemption_queue`].
pub fn settle_redemption_epoch(
    bond_reserve: u64,
    supply: u64,
    requests: &BTreeMap<String, u64>,
    par_fn: impl Fn(u64) -> Result<u64, String>,
    stale_exit_windfall: Option<StaleExitWindfallParams>,
) -> Result<EpochSettlementOutcome, String> {
    let mut keyed = BTreeMap::new();
    for (addr, &amt) in requests {
        keyed.insert((0u64, addr.clone()), amt);
    }
    let out = settle_deferred_redemption_queue(
        bond_reserve,
        supply,
        &keyed,
        |amt| Ok((par_fn(amt)?, false)),
        stale_exit_windfall,
    )?;
    Ok(EpochSettlementOutcome {
        payouts_by_address: out.payouts_by_address,
        total_burned_pegged: out.total_burned_pegged,
        total_paid_bond: out.total_paid_bond,
        post_bond_reserve: out.post_bond_reserve,
        post_supply: out.post_supply,
        added_sunk_windfall_bond: out.added_sunk_windfall_bond,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_phase_a_and_phase_b_par_and_u256_extremes() {
        // Phase A 1:1 mBTC
        assert_eq!(phase_a_par(150_000_000, 1, 1).unwrap(), 150_000_000);
        // Phase B: $90,000/BTC (9_000_000_000_000), redeem $45,000.00000000 -> 0.5 BTC (50_000_000 sats)
        assert_eq!(
            phase_b_par(4_500_000_000_000, true, 9_000_000_000_000, true).unwrap(),
            50_000_000
        );
        // Tiny price (price_1e8 = 1) overflows MAX_INT_8_BYTES in strict phase_b_par, but saturates
        // cleanly to MAX_INT_8_BYTES in phase_b_par_saturating matching src/omnicore/peg.cpp:451-455!
        assert!(phase_b_par(100_000_000_000, true, 1, true).is_err());
        assert_eq!(
            phase_b_par_saturating(100_000_000_000, true, 1, true).unwrap(),
            MAX_INT_8_BYTES
        );
        assert_eq!(
            phase_a_par_saturating(MAX_INT_8_BYTES, 10, 1).unwrap(),
            MAX_INT_8_BYTES
        );

        // Near-MAX_INT_8_BYTES coverage_bps must never panic or overflow u128!
        let cov = coverage_bps(MAX_INT_8_BYTES, true, MAX_INT_8_BYTES, MAX_INT_8_BYTES, true).unwrap();
        assert_eq!(cov, (MAX_INT_8_BYTES as u128 * 10_000 / PEG_PRICE_SCALE as u128) as u64);

        // Tripwire parity with PegCheckBackedSupplyTripwire (src/omnicore/peg.cpp:322-329)
        assert!(check_backed_supply_tripwire(500_000_000, 0, false));
        assert!(!check_backed_supply_tripwire(MAX_INT_8_BYTES + 1, MAX_INT_8_BYTES + 1, false));
        assert!(check_backed_supply_tripwire(500_000_000, 500_000_000, true));
        assert!(!check_backed_supply_tripwire(500_000_001, 500_000_000, true));
    }

    #[test]
    fn test_graduated_issuance_regimes_and_breakers() {
        // 1.2 BTC bond at $100,000/BTC = $120,000 collateral against $100,000 mUSD -> 12,000 bps (OPEN)
        let cov = coverage_bps(120_000_000, true, 10_000_000_000_000, 10_000_000_000_000, true).unwrap();
        assert_eq!(cov, 12_000);
        assert_eq!(
            compute_peg_regime(cov, 12_000, 200, 195, 0, 144),
            PegRegime::Open
        );

        // BTC drops to $90,000 -> 1.2 BTC = $108,000 against $100,000 mUSD -> 10,800 bps (CUSHION)
        let cov_cushion =
            coverage_bps(120_000_000, true, 9_000_000_000_000, 10_000_000_000_000, true).unwrap();
        assert_eq!(cov_cushion, 10_800);
        assert_eq!(
            compute_peg_regime(cov_cushion, 12_000, 200, 195, 0, 144),
            PegRegime::Cushion
        );
        // Small delta issuance (e.g. $5,000 -> post_supply $105,000 -> post_cov = 10,285 bps >= floor 10,095 bps) succeeds in CUSHION!
        assert!(check_phase_b_graduated_issuance(
            120_000_000,
            true,
            9_000_000_000_000,
            10_000_000_000_000,
            500_000_000_000,
            true,
            12_000,
        )
        .is_ok());
        // Over-issuance pushing post_cov below graduated floor fails!
        assert!(check_phase_b_graduated_issuance(
            120_000_000,
            true,
            9_000_000_000_000,
            10_000_000_000_000,
            900_000_000_000,
            true,
            12_000,
        )
        .is_err());

        // BTC drops to $80,000 -> 1.2 BTC = $96,000 against $100,000 mUSD -> 9,600 bps (RECOVERY): ALL issuance frozen!
        assert!(check_phase_b_graduated_issuance(
            120_000_000,
            true,
            8_000_000_000_000,
            10_000_000_000_000,
            100,
            true,
            12_000,
        )
        .is_err());

        // Staleness > 1440 blocks -> STALE_EXIT
        assert_eq!(
            compute_peg_regime(12_000, 12_000, 2_000, 500, 0, 144),
            PegRegime::StaleExit
        );

        // 50% circuit breaker & 10% confirmation
        assert!(!exceeds_breaker_50pct(100_000, 150_000));
        assert!(exceeds_breaker_50pct(100_000, 150_001));
        assert!(within_confirmation_10pct(50_000, 55_000));
        assert!(!within_confirmation_10pct(50_000, 55_001));
    }

    #[test]
    fn test_pro_rata_epoch_settlement_and_stale_exit_windfall_parity() {
        let mut reqs = BTreeMap::new();
        reqs.insert("alice".to_string(), 6_000_000_000_000u64); // $60k
        reqs.insert("bob".to_string(), 4_000_000_000_000u64); // $40k

        // Undercollateralized RECOVERY: 0.8 BTC bond at $100k/BTC ($80k) for $100k supply -> 80% pro-rata!
        let out = settle_redemption_epoch(
            80_000_000,
            10_000_000_000_000,
            &reqs,
            |amt| phase_b_par_saturating(amt, true, 10_000_000_000_000, true),
            None,
        )
        .unwrap();
        assert_eq!(out.payouts_by_address["alice"], 48_000_000);
        assert_eq!(out.payouts_by_address["bob"], 32_000_000);
        assert_eq!(out.post_bond_reserve, 0);
        assert_eq!(out.post_supply, 0);
        assert_eq!(out.added_sunk_windfall_bond, 0);

        // Exact parity with src/omnicore/test/peg_state_tests.cpp:760-799:
        // bond = 120 COIN, supply = 100 COIN, last_price = $1.00 (1 * COIN), buffer = 12_000 bps,
        // holder redeems 50 COIN during STALE_EXIT -> pays 50 COIN (par-capped), post_bond_reserve = 70 COIN,
        // req_after(50 COIN) = 60 COIN -> post_excess = 10 COIN, pre_excess = 0 -> sunk_windfall_bond += 10 COIN!
        let coin = PEG_PRICE_SCALE;
        let mut half_redeem = BTreeMap::new();
        half_redeem.insert("holder".to_string(), 50 * coin);
        let stale_half = settle_redemption_epoch(
            120 * coin,
            100 * coin,
            &half_redeem,
            |amt| phase_b_par_saturating(amt, true, coin, true),
            Some(StaleExitWindfallParams {
                peg_divisible: true,
                coverage_buffer_bps: 12_000,
                last_price_1e8: coin,
                bond_divisible: true,
            }),
        )
        .unwrap();
        assert_eq!(stale_half.payouts_by_address["holder"], 50 * coin);
        assert_eq!(stale_half.post_bond_reserve, 70 * coin);
        assert_eq!(stale_half.post_supply, 50 * coin);
        assert_eq!(stale_half.added_sunk_windfall_bond, 10 * coin);

        // Pre-existing genuine excess (bond = 150 COIN, req_before = 120 COIN -> pre_excess = 30 COIN)
        // on full 100 COIN STALE_EXIT redemption -> pays 100 COIN, post_bond_reserve = 50 COIN,
        // post_excess = 50 COIN -> only the 20 COIN buffer windfall is sunk (30 COIN pre-excess preserved)!
        let mut full_redeem = BTreeMap::new();
        full_redeem.insert("holder".to_string(), 100 * coin);
        let stale_full = settle_redemption_epoch(
            150 * coin,
            100 * coin,
            &full_redeem,
            |amt| phase_b_par_saturating(amt, true, coin, true),
            Some(StaleExitWindfallParams {
                peg_divisible: true,
                coverage_buffer_bps: 12_000,
                last_price_1e8: coin,
                bond_divisible: true,
            }),
        )
        .unwrap();
        assert_eq!(stale_full.total_paid_bond, 100 * coin);
        assert_eq!(stale_full.post_bond_reserve, 50 * coin);
        assert_eq!(stale_full.post_supply, 0);
        assert_eq!(stale_full.added_sunk_windfall_bond, 20 * coin);
    }

    #[test]
    fn test_multi_epoch_deferred_redemption_queue_and_rounding_dust_bound_parity() {
        // Multi-epoch deferred queue: Alice redeemed in epoch 1 (100) AND epoch 2 (100),
        // Bob redeemed in epoch 1 (100), supply = 300, bond_reserve = 100 (pro-rata RECOVERY:
        // each 100-unit entry gets floor(100 * 100 / 300) = 33 with remainder 100 != 0 -> dust_bound += 3!).
        let mut queue = BTreeMap::new();
        queue.insert((1u64, "alice".to_string()), 100u64);
        queue.insert((1u64, "bob".to_string()), 100u64);
        queue.insert((2u64, "alice".to_string()), 100u64);

        let out = settle_deferred_redemption_queue(
            100,
            300,
            &queue,
            RedemptionParRule::PhaseA {
                ratio_num: 1,
                ratio_den: 1,
            },
            None,
        )
        .unwrap();
        assert_eq!(out.payouts_by_entry[&(1, "alice".to_string())], 33);
        assert_eq!(out.payouts_by_entry[&(1, "bob".to_string())], 33);
        assert_eq!(out.payouts_by_entry[&(2, "alice".to_string())], 33);
        assert_eq!(out.payouts_by_address["alice"], 66);
        assert_eq!(out.payouts_by_address["bob"], 33);
        assert_eq!(out.total_paid_bond, 99);
        assert_eq!(out.post_bond_reserve, 1);
        assert_eq!(out.post_supply, 0);
        assert_eq!(out.added_rounding_dust_bound, 3);

        // Exact-division settlement (no remainder) must accrue ZERO rounding_dust_bound!
        let exact = settle_deferred_redemption_queue(
            300,
            300,
            &queue,
            RedemptionParRule::PhaseA {
                ratio_num: 1,
                ratio_den: 1,
            },
            None,
        )
        .unwrap();
        assert_eq!(exact.total_paid_bond, 300);
        assert_eq!(exact.added_rounding_dust_bound, 0);

        // Par-capped Phase B settlement where par division leaves a remainder (`pay == par < pro_rata_share`)
        // accrues 1 dust bound per remainder entry, whereas zero-payout tiny requests accrue 0 (anti-griefing §6.1 rule 6).
        let mut par_queue = BTreeMap::new();
        par_queue.insert((4u64, "alice".to_string()), 100_000_000u64); // $1.00 at $3.00/bond -> 33_333_333 + rem
        par_queue.insert((5u64, "griefer".to_string()), 1u64); // 1 willet at $3.00/bond -> par = 0 -> pay = 0!
        let par_out = settle_deferred_redemption_queue(
            500_000_000,
            200_000_000,
            &par_queue,
            RedemptionParRule::PhaseB {
                peg_divisible: true,
                price_1e8: 300_000_000,
                bond_divisible: true,
            },
            None,
        )
        .unwrap();
        assert_eq!(par_out.payouts_by_entry[&(4, "alice".to_string())], 33_333_333);
        assert_eq!(par_out.payouts_by_entry[&(5, "griefer".to_string())], 0);
        assert_eq!(par_out.added_rounding_dust_bound, 1);
    }
}
