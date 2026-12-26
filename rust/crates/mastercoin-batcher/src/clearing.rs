//! 1. **Zero-Fee Auto-Split Note Hygiene** (inspired by Aleo's fee-free `split`):
//!    Deterministic planner that keeps `target_ready_notes` spendable notes available
//!    via zero-fee self-splits so back-to-back payments never block waiting for change.
//! 2. **Sealed-Bid Uniform-Price Epoch Batch Clearing** (inspired by Penumbra):
//!    Clears all shielded swaps in an epoch at ONE single uniform clearing price,
//!    eliminating front-running / sandwich MEV and order-size timing correlation.

/// Price scaling factor (1e8 fixed-point: `price_e8 = 100_000_000` means 1.0 quote per base).
pub const PRICE_SCALE_E8: u128 = 100_000_000;

/// Recommendation produced by [`plan_zero_fee_auto_split`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoSplitPlan {
    /// Index of the largest spendable note to split in the caller's slice.
    pub source_note_index: usize,
    /// Two balanced output amounts summing to `spendable_notes[source_note_index]`.
    pub split_outputs: [u64; 2],
}

/// Decide whether the wallet should perform a zero-fee background self-split so the user
/// always has at least `target_ready_notes` (e.g. 2–4) spendable notes ready.
///
/// Returns `None` when the wallet already has enough notes or the largest note is too
/// small to split above `min_note_amount`.
pub fn plan_zero_fee_auto_split(
    spendable_note_amounts: &[u64],
    target_ready_notes: usize,
    min_note_amount: u64,
) -> Option<AutoSplitPlan> {
    if target_ready_notes <= 1 || spendable_note_amounts.len() >= target_ready_notes {
        return None;
    }
    let min_split_total = min_note_amount.max(1).checked_mul(2)?;
    let (idx, &largest) = spendable_note_amounts
        .iter()
        .enumerate()
        .max_by_key(|(_, &amt)| amt)?;
    if largest < min_split_total {
        return None;
    }
    let half = largest / 2;
    let rem = largest - half;
    Some(AutoSplitPlan {
        source_note_index: idx,
        split_outputs: [half, rem],
    })
}

/// Side of a sealed-bid epoch swap order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderSide {
    /// Buy `base_asset` paying `quote_asset` up to `limit_price_e8`.
    Buy,
    /// Sell `base_asset` receiving `quote_asset` at or above `limit_price_e8`.
    Sell,
}

/// Sealed swap intent submitted into an epoch batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedSwapOrder {
    pub order_id: [u8; 32],
    pub side: OrderSide,
    /// Amount of `base_asset` in atomic units (must be > 0).
    pub base_amount: u64,
    /// Limit price in `quote_asset` per `base_asset` scaled by [`PRICE_SCALE_E8`].
    pub limit_price_e8: u64,
}

/// Deterministic fill resulting from uniform-price epoch batch clearing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchOrderFill {
    pub order_id: [u8; 32],
    pub side: OrderSide,
    pub filled_base: u64,
    pub quote_amount: u64,
    pub uniform_price_e8: u64,
}

/// Result of clearing a sealed epoch batch at one uniform price.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochClearingResult {
    pub clearing_price_e8: u64,
    pub total_matched_base: u64,
    pub fills: Vec<BatchOrderFill>,
}

/// Clear a batch of sealed buy/sell orders at **one single uniform clearing price**
/// that maximizes matched volume (zero front-running / sandwich MEV, deterministic
/// canonical `order_id` tie-breaking, exact `u128` overflow-safe math).
///
/// Returns `None` if no buy limit price crosses any sell limit price.
pub fn clear_sealed_epoch_batch(orders: &[SealedSwapOrder]) -> Option<EpochClearingResult> {
    let mut buys: Vec<&SealedSwapOrder> = orders
        .iter()
        .filter(|o| o.side == OrderSide::Buy && o.base_amount > 0 && o.limit_price_e8 > 0)
        .collect();
    let mut sells: Vec<&SealedSwapOrder> = orders
        .iter()
        .filter(|o| o.side == OrderSide::Sell && o.base_amount > 0 && o.limit_price_e8 > 0)
        .collect();

    if buys.is_empty() || sells.is_empty() {
        return None;
    }

    // Candidate prices = all distinct limit prices present in the batch.
    let mut candidates: Vec<u64> = buys
        .iter()
        .chain(sells.iter())
        .map(|o| o.limit_price_e8)
        .collect();
    candidates.sort_unstable();
    candidates.dedup();

    let mut best_price = 0u64;
    let mut best_vol = 0u128;
    for &p in &candidates {
        let buy_vol: u128 = buys
            .iter()
            .filter(|b| b.limit_price_e8 >= p)
            .map(|b| u128::from(b.base_amount))
            .sum();
        let sell_vol: u128 = sells
            .iter()
            .filter(|s| s.limit_price_e8 <= p)
            .map(|s| u128::from(s.base_amount))
            .sum();
        let matched = buy_vol.min(sell_vol);
        if matched > best_vol {
            best_vol = matched;
            best_price = p;
        }
    }

    if best_vol == 0 {
        return None;
    }
    let total_matched_base = u64::try_from(best_vol).ok()?;

    // Sort eligible buys highest-limit-first (tie-break by canonical order_id),
    // and eligible sells lowest-limit-first (tie-break by canonical order_id).
    buys.retain(|b| b.limit_price_e8 >= best_price);
    sells.retain(|s| s.limit_price_e8 <= best_price);
    buys.sort_by(|a, b| {
        b.limit_price_e8
            .cmp(&a.limit_price_e8)
            .then_with(|| a.order_id.cmp(&b.order_id))
    });
    sells.sort_by(|a, b| {
        a.limit_price_e8
            .cmp(&b.limit_price_e8)
            .then_with(|| a.order_id.cmp(&b.order_id))
    });

    let mut fills = Vec::new();

    let mut rem_buy = total_matched_base;
    for b in buys {
        if rem_buy == 0 {
            break;
        }
        let fill = b.base_amount.min(rem_buy);
        let quote = u64::try_from(
            (u128::from(fill) * u128::from(best_price)) / PRICE_SCALE_E8,
        )
        .ok()?;
        fills.push(BatchOrderFill {
            order_id: b.order_id,
            side: OrderSide::Buy,
            filled_base: fill,
            quote_amount: quote,
            uniform_price_e8: best_price,
        });
        rem_buy -= fill;
    }

    let mut rem_sell = total_matched_base;
    for s in sells {
        if rem_sell == 0 {
            break;
        }
        let fill = s.base_amount.min(rem_sell);
        let quote = u64::try_from(
            (u128::from(fill) * u128::from(best_price)) / PRICE_SCALE_E8,
        )
        .ok()?;
        fills.push(BatchOrderFill {
            order_id: s.order_id,
            side: OrderSide::Sell,
            filled_base: fill,
            quote_amount: quote,
            uniform_price_e8: best_price,
        });
        rem_sell -= fill;
    }

    Some(EpochClearingResult {
        clearing_price_e8: best_price,
        total_matched_base,
        fills,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_split_hygiene_splits_single_large_note_and_skips_when_healthy() {
        let plan = plan_zero_fee_auto_split(&[100_000_000], 3, 1_000_000).unwrap();
        assert_eq!(plan.source_note_index, 0);
        assert_eq!(plan.split_outputs, [50_000_000, 50_000_000]);

        // Already has 3 spendable notes -> no split needed
        assert!(plan_zero_fee_auto_split(&[10_000_000, 20_000_000, 30_000_000], 3, 1_000_000).is_none());
        // Too small to split above min_note_amount -> no split
        assert!(plan_zero_fee_auto_split(&[1_500_000], 3, 1_000_000).is_none());
    }

    #[test]
    fn sealed_epoch_auction_clears_at_uniform_price_with_zero_mev() {
        let orders = vec![
            SealedSwapOrder {
                order_id: [1u8; 32],
                side: OrderSide::Buy,
                base_amount: 100,
                limit_price_e8: 250_000_000, // 2.50
            },
            SealedSwapOrder {
                order_id: [2u8; 32],
                side: OrderSide::Buy,
                base_amount: 100,
                limit_price_e8: 200_000_000, // 2.00
            },
            SealedSwapOrder {
                order_id: [3u8; 32],
                side: OrderSide::Sell,
                base_amount: 150,
                limit_price_e8: 180_000_000, // 1.80
            },
        ];
        let res = clear_sealed_epoch_batch(&orders).expect("clearing match");
        // Max matched volume is 150 at uniform price 1.80 or 2.00; every fill gets ONE uniform price!
        assert_eq!(res.total_matched_base, 150);
        assert!(res.clearing_price_e8 >= 180_000_000 && res.clearing_price_e8 <= 200_000_000);
        let buy_sum: u64 = res
            .fills
            .iter()
            .filter(|f| f.side == OrderSide::Buy)
            .map(|f| f.filled_base)
            .sum();
        let sell_sum: u64 = res
            .fills
            .iter()
            .filter(|f| f.side == OrderSide::Sell)
            .map(|f| f.filled_base)
            .sum();
        assert_eq!(buy_sum, 150);
        assert_eq!(sell_sum, 150);
        assert!(res
            .fills
            .iter()
            .all(|f| f.uniform_price_e8 == res.clearing_price_e8));
    }
}
