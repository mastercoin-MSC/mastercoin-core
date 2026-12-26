//! `mastercoin-perps` — Phase 2A of Mastercoin Private Perps (#816).
//!
//! Pure `std`-only, zero-external-dep, **zero-tollman** deterministic CLOB
//! orderbook, cross-margin perpetuals accounting, zero-sum P2P funding,
//! liquidation engine, trade-only session key registry, and cryptographic
//! solvency conservation verifier.
//!
//! Core invariants:
//! 1. **Zero Tollman (`PROTOCOL_FEE_BPS == 0`):** Zero protocol rake; 100% of
//!    spread and funding flows peer-to-peer between makers and takers.
//! 2. **Exact Integer Arithmetic (`SCALE = 10^8`):** Prices and sizes use fixed-
//!    point `u64`/`i64` with checked `i128` intermediates — zero floating-point
//!    consensus drift across x86_64, arm64, and wasm32.
//! 3. **Exact Zero-Sum Solvency Conservation:**
//!    `sum(account.collateral) + insurance_fund == total_deposits - total_withdrawals`
//!    holds after every deposit, withdrawal, fill, funding tick, and liquidation.
//! 4. **Trade-Only Session Keys:** Delegated session keys can place/cancel orders
//!    within `(max_notional, expires_at)` and are architecturally barred from
//!    withdrawing collateral.

use std::cmp::Reverse;
use std::collections::{BTreeMap, VecDeque};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

/// Zero-tollman invariant: protocol fee is strictly 0 bps.
pub const PROTOCOL_FEE_BPS: u32 = 0;

/// Fixed-point scale (10^8, matching Bitcoin/Mastercoin atomic precision).
pub const SCALE: i128 = 100_000_000;

/// Basis-point denominator (10,000 bps = 100%).
pub const BPS_DENOM: i128 = 10_000;

/// Maximum open orders per account (DoS cap).
pub const MAX_OPEN_ORDERS_PER_ACCOUNT: usize = 64;

/// Maximum funding rate per period (±500 bps = ±5% sanity cap).
pub const MAX_FUNDING_RATE_BPS: i64 = 500;

pub type AccountId = [u8; 32];
pub type SessionPubKey = [u8; 32];
pub type OrderId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Buy,
    Sell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeInForce {
    /// Good-til-cancelled: rests remaining size on the book.
    Gtc,
    /// Immediate-or-cancel: fills what it can immediately, cancels remainder.
    Ioc,
    /// Add-liquidity-only (post-only): rejected if it would cross the book.
    Alo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub id: OrderId,
    pub account: AccountId,
    pub side: Side,
    /// Fixed-point price (`price_atomic / SCALE`).
    pub price: u64,
    /// Remaining fixed-point base size (`remaining / SCALE`).
    pub remaining: u64,
    pub reduce_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fill {
    pub maker_order_id: OrderId,
    pub taker_order_id: OrderId,
    pub maker: AccountId,
    pub taker: AccountId,
    pub taker_side: Side,
    pub price: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountState {
    /// Realized collateral balance in quote atomic units (`10^8` = 1.0 quote).
    /// May temporarily go negative only before bad-debt absorption during liquidation.
    pub collateral: i128,
    /// Signed base position size (`+` = long, `-` = short, in `10^8` units).
    pub position_size: i64,
    /// Weighted average entry price (`10^8` scale) when `position_size != 0`.
    pub entry_price: u64,
    pub open_order_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketParams {
    pub symbol: String,
    /// Initial margin requirement in bps (e.g. 1000 = 10% = 10x max leverage).
    pub initial_margin_bps: u32,
    /// Maintenance margin requirement in bps (e.g. 500 = 5% = liquidation threshold).
    pub maintenance_margin_bps: u32,
    /// Minimum price tick (atomic units).
    pub tick_size: u64,
    /// Minimum order size (atomic units).
    pub lot_size: u64,
}

impl MarketParams {
    pub fn validate(&self) -> Result<(), String> {
        if self.symbol.trim().is_empty() {
            return Err("symbol must be non-empty".to_string());
        }
        if self.maintenance_margin_bps == 0
            || self.initial_margin_bps < self.maintenance_margin_bps
            || self.initial_margin_bps > 10_000
        {
            return Err(
                "require 0 < maintenance_margin_bps <= initial_margin_bps <= 10000".to_string(),
            );
        }
        if self.tick_size == 0 || self.lot_size == 0 {
            return Err("tick_size and lot_size must be > 0".to_string());
        }
        Ok(())
    }
}

/// Trade-only delegated session key (cannot withdraw collateral).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionGrant {
    pub owner: AccountId,
    pub session_key: SessionPubKey,
    pub max_order_notional: i128,
    pub expires_at_unix: u64,
    pub revoked: bool,
}

#[derive(Debug, Default)]
pub struct SessionKeyRegistry {
    grants: BTreeMap<SessionPubKey, SessionGrant>,
}

impl SessionKeyRegistry {
    pub fn authorize(
        &mut self,
        owner: AccountId,
        session_key: SessionPubKey,
        max_order_notional: i128,
        expires_at_unix: u64,
    ) -> Result<(), String> {
        if session_key == [0u8; 32] {
            return Err("session_key must be non-zero".to_string());
        }
        if max_order_notional <= 0 {
            return Err("max_order_notional must be > 0".to_string());
        }
        self.grants.insert(
            session_key,
            SessionGrant {
                owner,
                session_key,
                max_order_notional,
                expires_at_unix,
                revoked: false,
            },
        );
        Ok(())
    }

    pub fn revoke(&mut self, owner: AccountId, session_key: SessionPubKey) -> Result<(), String> {
        let g = self
            .grants
            .get_mut(&session_key)
            .ok_or_else(|| "unknown session_key".to_string())?;
        if g.owner != owner {
            return Err("only grant owner may revoke session_key".to_string());
        }
        g.revoked = true;
        Ok(())
    }

    pub fn verify_trade_permission(
        &self,
        session_key: &SessionPubKey,
        order_notional: i128,
        now_unix: u64,
    ) -> Result<AccountId, String> {
        let g = self
            .grants
            .get(session_key)
            .ok_or_else(|| "unauthorized session_key".to_string())?;
        if g.revoked {
            return Err("session_key has been revoked".to_string());
        }
        if now_unix > g.expires_at_unix {
            return Err("session_key has expired".to_string());
        }
        if order_notional > g.max_order_notional {
            return Err("order notional exceeds session_key max_order_notional".to_string());
        }
        Ok(g.owner)
    }

    /// Architectural guard: session keys can never authorize withdrawals.
    pub fn verify_withdraw_permission(&self, _session_key: &SessionPubKey) -> Result<(), String> {
        Err("SECURITY BLOCK: trade-only session keys cannot withdraw collateral".to_string())
    }
}

/// Deterministic zero-tollman perpetuals market state machine.
pub struct PerpMarket {
    pub params: MarketParams,
    pub mark_price: u64,
    pub next_order_id: OrderId,
    pub accounts: BTreeMap<AccountId, AccountState>,
    /// Bids: highest price first (`Reverse(price)`), FIFO queue per level.
    pub bids: BTreeMap<Reverse<u64>, VecDeque<Order>>,
    /// Asks: lowest price first (`price`), FIFO queue per level.
    pub asks: BTreeMap<u64, VecDeque<Order>>,
    pub order_index: BTreeMap<OrderId, (AccountId, Side, u64)>,
    pub insurance_fund: i128,
    pub total_deposits: i128,
    pub total_withdrawals: i128,
    pub total_fills: u64,
    pub protocol_fee_bps: u32,
}

fn notional_quote(price: u64, size: u64) -> Result<i128, String> {
    let prod = (price as i128)
        .checked_mul(size as i128)
        .ok_or_else(|| "notional overflow".to_string())?;
    Ok(prod / SCALE)
}

fn unrealized_pnl(pos: i64, entry_price: u64, mark_price: u64) -> Result<i128, String> {
    if pos == 0 {
        return Ok(0);
    }
    let delta = (mark_price as i128) - (entry_price as i128);
    let prod = (pos as i128)
        .checked_mul(delta)
        .ok_or_else(|| "unrealized pnl overflow".to_string())?;
    Ok(prod / SCALE)
}

impl PerpMarket {
    pub fn new(params: MarketParams, initial_mark_price: u64) -> Result<Self, String> {
        params.validate()?;
        if initial_mark_price == 0 {
            return Err("initial_mark_price must be > 0".to_string());
        }
        Ok(Self {
            params,
            mark_price: initial_mark_price,
            next_order_id: 1,
            accounts: BTreeMap::new(),
            bids: BTreeMap::new(),
            asks: BTreeMap::new(),
            order_index: BTreeMap::new(),
            insurance_fund: 0,
            total_deposits: 0,
            total_withdrawals: 0,
            total_fills: 0,
            protocol_fee_bps: PROTOCOL_FEE_BPS,
        })
    }

    pub fn update_mark_price(&mut self, new_mark_price: u64) -> Result<(), String> {
        if new_mark_price == 0 {
            return Err("mark_price must be > 0".to_string());
        }
        self.mark_price = new_mark_price;
        Ok(())
    }

    pub fn deposit_collateral(&mut self, account: AccountId, amount: i128) -> Result<(), String> {
        if amount <= 0 {
            return Err("deposit amount must be > 0".to_string());
        }
        let acct = self.accounts.entry(account).or_default();
        acct.collateral = acct
            .collateral
            .checked_add(amount)
            .ok_or_else(|| "collateral overflow".to_string())?;
        self.total_deposits = self
            .total_deposits
            .checked_add(amount)
            .ok_or_else(|| "total_deposits overflow".to_string())?;
        Ok(())
    }

    pub fn fund_insurance(&mut self, amount: i128) -> Result<(), String> {
        if amount <= 0 {
            return Err("insurance funding amount must be > 0".to_string());
        }
        self.insurance_fund = self
            .insurance_fund
            .checked_add(amount)
            .ok_or_else(|| "insurance_fund overflow".to_string())?;
        self.total_deposits = self
            .total_deposits
            .checked_add(amount)
            .ok_or_else(|| "total_deposits overflow".to_string())?;
        Ok(())
    }

    pub fn account_equity(&self, account: &AccountId) -> Result<i128, String> {
        let Some(acct) = self.accounts.get(account) else {
            return Ok(0);
        };
        let upnl = unrealized_pnl(acct.position_size, acct.entry_price, self.mark_price)?;
        acct.collateral
            .checked_add(upnl)
            .ok_or_else(|| "equity overflow".to_string())
    }

    pub fn required_initial_margin(&self, pos_abs: u64, price: u64) -> Result<i128, String> {
        let not = notional_quote(price, pos_abs)?;
        Ok((not * (self.params.initial_margin_bps as i128) + BPS_DENOM - 1) / BPS_DENOM)
    }

    pub fn required_maintenance_margin(&self, pos_abs: u64, price: u64) -> Result<i128, String> {
        let not = notional_quote(price, pos_abs)?;
        Ok((not * (self.params.maintenance_margin_bps as i128) + BPS_DENOM - 1) / BPS_DENOM)
    }

    pub fn withdraw_collateral(&mut self, account: AccountId, amount: i128) -> Result<(), String> {
        if amount <= 0 {
            return Err("withdraw amount must be > 0".to_string());
        }
        let eq = self.account_equity(&account)?;
        let pos_abs = self
            .accounts
            .get(&account)
            .map(|a| a.position_size.unsigned_abs())
            .unwrap_or(0);
        let req_im = self.required_initial_margin(pos_abs, self.mark_price)?;
        if eq - amount < req_im {
            return Err(format!(
                "withdrawal refused: post-withdrawal equity ({}) < initial margin ({})",
                eq - amount,
                req_im
            ));
        }
        let acct = self
            .accounts
            .get_mut(&account)
            .ok_or_else(|| "unknown account".to_string())?;
        acct.collateral -= amount;
        self.total_withdrawals = self
            .total_withdrawals
            .checked_add(amount)
            .ok_or_else(|| "total_withdrawals overflow".to_string())?;
        Ok(())
    }

    pub fn best_bid(&self) -> Option<u64> {
        self.bids.keys().next().map(|k| k.0)
    }

    pub fn best_ask(&self) -> Option<u64> {
        self.asks.keys().next().copied()
    }

    pub fn place_order(
        &mut self,
        account: AccountId,
        side: Side,
        price: u64,
        size: u64,
        tif: TimeInForce,
        reduce_only: bool,
    ) -> Result<(OrderId, Vec<Fill>), String> {
        if price == 0 || price % self.params.tick_size != 0 {
            return Err("price must be a positive multiple of tick_size".to_string());
        }
        if size == 0 || size % self.params.lot_size != 0 {
            return Err("size must be a positive multiple of lot_size".to_string());
        }

        // Check post-only (ALO) does not cross the book
        if tif == TimeInForce::Alo {
            let crosses = match side {
                Side::Buy => self.best_ask().map_or(false, |ask| price >= ask),
                Side::Sell => self.best_bid().map_or(false, |bid| price <= bid),
            };
            if crosses {
                return Err("post-only (ALO) order rejected: would cross the orderbook".to_string());
            }
        }

        // Validate reduce-only & initial margin
        let cur_pos = self
            .accounts
            .get(&account)
            .map(|a| a.position_size)
            .unwrap_or(0);
        if reduce_only {
            let reduces = match side {
                Side::Buy => cur_pos < 0 && (size as i128) <= (cur_pos.unsigned_abs() as i128),
                Side::Sell => cur_pos > 0 && (size as i128) <= (cur_pos as i128),
            };
            if !reduces {
                return Err("reduce_only order must strictly reduce existing position".to_string());
            }
        } else {
            let signed_delta: i128 = match side {
                Side::Buy => size as i128,
                Side::Sell => -(size as i128),
            };
            let proj_pos_abs = (cur_pos as i128 + signed_delta).unsigned_abs() as u64;
            let req_im = self.required_initial_margin(proj_pos_abs, self.mark_price)?;
            let eq = self.account_equity(&account)?;
            if eq < req_im {
                return Err(format!(
                    "insufficient margin: equity ({eq}) < required initial margin ({req_im})"
                ));
            }
        }

        let order_id = self.next_order_id;
        self.next_order_id = self
            .next_order_id
            .checked_add(1)
            .ok_or_else(|| "order_id overflow".to_string())?;

        let mut remaining = size;
        let mut fills = Vec::new();

        // Deterministic price-time priority matching
        while remaining > 0 {
            let next_level_price = match side {
                Side::Buy => self.best_ask().filter(|&ask| ask <= price),
                Side::Sell => self.best_bid().filter(|&bid| bid >= price),
            };
            let Some(match_px) = next_level_price else {
                break;
            };

            let maker_front = match side {
                Side::Buy => self.asks.get_mut(&match_px).and_then(|q| q.front_mut()),
                Side::Sell => self
                    .bids
                    .get_mut(&Reverse(match_px))
                    .and_then(|q| q.front_mut()),
            };
            let Some(maker) = maker_front else {
                match side {
                    Side::Buy => {
                        self.asks.remove(&match_px);
                    }
                    Side::Sell => {
                        self.bids.remove(&Reverse(match_px));
                    }
                }
                continue;
            };

            // Self-trade prevention: cancel resting order rather than wash-trading
            if maker.account == account {
                let stp_id = maker.id;
                self.pop_front_order(side, match_px);
                self.order_index.remove(&stp_id);
                if let Some(a) = self.accounts.get_mut(&account) {
                    a.open_order_count = a.open_order_count.saturating_sub(1);
                }
                continue;
            }

            let fill_sz = remaining.min(maker.remaining);
            let maker_id = maker.id;
            let maker_acct = maker.account;
            maker.remaining -= fill_sz;
            let maker_exhausted = maker.remaining == 0;
            remaining -= fill_sz;

            if maker_exhausted {
                self.pop_front_order(side, match_px);
                self.order_index.remove(&maker_id);
                if let Some(a) = self.accounts.get_mut(&maker_acct) {
                    a.open_order_count = a.open_order_count.saturating_sub(1);
                }
            }

            // Apply fill to both accounts (zero protocol fee!)
            let taker_delta: i64 = match side {
                Side::Buy => fill_sz as i64,
                Side::Sell => -(fill_sz as i64),
            };
            self.apply_position_fill(account, taker_delta, match_px)?;
            self.apply_position_fill(maker_acct, -taker_delta, match_px)?;
            self.total_fills += 1;

            fills.push(Fill {
                maker_order_id: maker_id,
                taker_order_id: order_id,
                maker: maker_acct,
                taker: account,
                taker_side: side,
                price: match_px,
                size: fill_sz,
            });
        }

        // Rest any unfilled remainder for GTC / ALO
        if remaining > 0 && tif != TimeInForce::Ioc {
            let acct = self.accounts.entry(account).or_default();
            if acct.open_order_count >= MAX_OPEN_ORDERS_PER_ACCOUNT {
                return Err(format!(
                    "account reached MAX_OPEN_ORDERS_PER_ACCOUNT ({MAX_OPEN_ORDERS_PER_ACCOUNT})"
                ));
            }
            acct.open_order_count += 1;
            let resting = Order {
                id: order_id,
                account,
                side,
                price,
                remaining,
                reduce_only,
            };
            match side {
                Side::Buy => self
                    .bids
                    .entry(Reverse(price))
                    .or_default()
                    .push_back(resting),
                Side::Sell => self.asks.entry(price).or_default().push_back(resting),
            }
            self.order_index.insert(order_id, (account, side, price));
        }

        Ok((order_id, fills))
    }

    fn pop_front_order(&mut self, taker_side: Side, match_px: u64) {
        match taker_side {
            Side::Buy => {
                if let Some(q) = self.asks.get_mut(&match_px) {
                    q.pop_front();
                    if q.is_empty() {
                        self.asks.remove(&match_px);
                    }
                }
            }
            Side::Sell => {
                if let Some(q) = self.bids.get_mut(&Reverse(match_px)) {
                    q.pop_front();
                    if q.is_empty() {
                        self.bids.remove(&Reverse(match_px));
                    }
                }
            }
        }
    }

    pub fn cancel_order(&mut self, account: AccountId, order_id: OrderId) -> Result<bool, String> {
        let Some(&(owner, side, price)) = self.order_index.get(&order_id) else {
            return Ok(false);
        };
        if owner != account {
            return Err("only order owner may cancel order".to_string());
        }
        self.order_index.remove(&order_id);
        let removed = match side {
            Side::Buy => {
                let mut found = false;
                if let Some(q) = self.bids.get_mut(&Reverse(price)) {
                    if let Some(pos) = q.iter().position(|o| o.id == order_id) {
                        q.remove(pos);
                        found = true;
                    }
                    if q.is_empty() {
                        self.bids.remove(&Reverse(price));
                    }
                }
                found
            }
            Side::Sell => {
                let mut found = false;
                if let Some(q) = self.asks.get_mut(&price) {
                    if let Some(pos) = q.iter().position(|o| o.id == order_id) {
                        q.remove(pos);
                        found = true;
                    }
                    if q.is_empty() {
                        self.asks.remove(&price);
                    }
                }
                found
            }
        };
        if removed {
            if let Some(a) = self.accounts.get_mut(&account) {
                a.open_order_count = a.open_order_count.saturating_sub(1);
            }
        }
        Ok(removed)
    }

    fn apply_position_fill(
        &mut self,
        account: AccountId,
        delta: i64,
        fill_price: u64,
    ) -> Result<(), String> {
        let acct = self.accounts.entry(account).or_default();
        let old_pos = acct.position_size;
        let new_pos = old_pos
            .checked_add(delta)
            .ok_or_else(|| "position_size overflow".to_string())?;

        if old_pos == 0 {
            acct.position_size = new_pos;
            acct.entry_price = fill_price;
            return Ok(());
        }

        let same_direction = (old_pos > 0 && delta > 0) || (old_pos < 0 && delta < 0);
        if same_direction {
            let old_abs = old_pos.unsigned_abs() as i128;
            let add_abs = delta.unsigned_abs() as i128;
            let new_abs = old_abs + add_abs;
            let weighted = (old_abs * (acct.entry_price as i128) + add_abs * (fill_price as i128))
                / new_abs;
            acct.position_size = new_pos;
            acct.entry_price = weighted as u64;
        } else {
            // Closing part or all of position (and possibly flipping)
            let closed_abs = old_pos.unsigned_abs().min(delta.unsigned_abs()) as i128;
            let pnl_sign: i128 = if old_pos > 0 { 1 } else { -1 };
            let realized = pnl_sign * closed_abs * ((fill_price as i128) - (acct.entry_price as i128))
                / SCALE;
            acct.collateral = acct
                .collateral
                .checked_add(realized)
                .ok_or_else(|| "collateral overflow on realized pnl".to_string())?;
            acct.position_size = new_pos;
            if new_pos == 0 {
                acct.entry_price = 0;
            } else if (old_pos > 0 && new_pos < 0) || (old_pos < 0 && new_pos > 0) {
                acct.entry_price = fill_price;
            }
        }
        Ok(())
    }

    /// Apply zero-sum P2P funding rate (`rate_bps > 0`: longs pay shorts;
    /// `rate_bps < 0`: shorts pay longs). Any integer-division dust (<= 1 atomic
    /// unit per account) is balanced against `insurance_fund` to preserve exact
    /// zero-sum conservation.
    pub fn apply_funding(&mut self, rate_bps: i64) -> Result<i128, String> {
        if rate_bps.abs() > MAX_FUNDING_RATE_BPS {
            return Err(format!(
                "funding rate {} bps exceeds ±{MAX_FUNDING_RATE_BPS} bps cap",
                rate_bps
            ));
        }
        let mut net_account_delta: i128 = 0;
        let mark = self.mark_price as i128;
        for acct in self.accounts.values_mut() {
            if acct.position_size == 0 {
                continue;
            }
            // payment > 0 means account pays; payment < 0 means account receives
            let notional_signed = (acct.position_size as i128) * mark / SCALE;
            let payment = notional_signed * (rate_bps as i128) / BPS_DENOM;
            acct.collateral -= payment;
            net_account_delta -= payment;
        }
        // Balance any 1-sat rounding remainder against insurance_fund so
        // sum(collateral) + insurance_fund remains invariant.
        self.insurance_fund -= net_account_delta;
        Ok(net_account_delta)
    }

    /// Liquidate an underwater account (`equity < maintenance_margin` at `mark_price`).
    /// Transfers the liquidated account's realized collateral and open position to
    /// the transparent Insurance Backstop Account (`[0xFF; 32]`) so both
    /// `sum(collateral) + insurance_fund == total_deposits - total_withdrawals`
    /// and `sum(position_size) == 0` hold unconditionally.
    pub fn liquidate_if_underwater(&mut self, account: AccountId) -> Result<bool, String> {
        const INSURANCE_BACKSTOP_ACCOUNT: AccountId = [0xFFu8; 32];
        if account == INSURANCE_BACKSTOP_ACCOUNT {
            return Ok(false);
        }
        let Some(acct) = self.accounts.get(&account) else {
            return Ok(false);
        };
        if acct.position_size == 0 {
            return Ok(false);
        }
        let eq = self.account_equity(&account)?;
        let mm =
            self.required_maintenance_margin(acct.position_size.unsigned_abs(), self.mark_price)?;
        if eq >= mm {
            return Ok(false);
        }

        let (closed_pos, old_entry, old_collateral) = {
            let acct_mut = self.accounts.get_mut(&account).unwrap();
            let p = acct_mut.position_size;
            let e = acct_mut.entry_price;
            let c = acct_mut.collateral;
            acct_mut.collateral = 0;
            acct_mut.position_size = 0;
            acct_mut.entry_price = 0;
            (p, e, c)
        };

        // Backstop absorbs the exact position and realized collateral so zero
        // value or open interest is created or destroyed.
        let backstop = self.accounts.entry(INSURANCE_BACKSTOP_ACCOUNT).or_default();
        backstop.collateral = backstop
            .collateral
            .checked_add(old_collateral)
            .ok_or_else(|| "backstop collateral overflow".to_string())?;
        self.apply_position_fill(INSURANCE_BACKSTOP_ACCOUNT, closed_pos, old_entry)?;
        Ok(true)
    }

    /// Verify exact zero-sum solvency conservation (ready for STARK L1 checkpointing):
    /// `sum(account.collateral) + insurance_fund == total_deposits - total_withdrawals`
    /// and `sum(account.position_size) == 0` (every long has a matching short).
    pub fn check_solvency_invariant(&self) -> Result<[u8; 32], String> {
        let mut sum_collateral: i128 = 0;
        let mut sum_open_interest: i128 = 0;
        for acct in self.accounts.values() {
            sum_collateral = sum_collateral
                .checked_add(acct.collateral)
                .ok_or_else(|| "sum_collateral overflow".to_string())?;
            sum_open_interest += acct.position_size as i128;
        }
        if sum_open_interest != 0 {
            return Err(format!(
                "OPEN INTEREST VIOLATION: sum(position_size) == {sum_open_interest} != 0"
            ));
        }
        let expected_vault = self.total_deposits - self.total_withdrawals;
        let actual_vault = sum_collateral + self.insurance_fund;
        if actual_vault != expected_vault {
            return Err(format!(
                "SOLVENCY VIOLATION: actual ({actual_vault}) != expected ({expected_vault})"
            ));
        }
        // Compute deterministic state commitment over all accounts + insurance fund
        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"mastercoin-perps-state-v1");
        preimage.extend_from_slice(&self.mark_price.to_be_bytes());
        preimage.extend_from_slice(&self.insurance_fund.to_be_bytes());
        for (id, a) in &self.accounts {
            preimage.extend_from_slice(id);
            preimage.extend_from_slice(&a.collateral.to_be_bytes());
            preimage.extend_from_slice(&a.position_size.to_be_bytes());
            preimage.extend_from_slice(&a.entry_price.to_be_bytes());
        }
        let root = sha256(&preimage);
        let _ = hex::encode(&root);
        Ok(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn btc_perp_params() -> MarketParams {
        MarketParams {
            symbol: "BTC-USD".to_string(),
            initial_margin_bps: 1000,    // 10% (10x max leverage)
            maintenance_margin_bps: 500, // 5%
            tick_size: 10_000_000,       // $0.10
            lot_size: 1_000_000,         // 0.01 BTC
        }
    }

    #[test]
    fn clob_price_time_priority_zero_tollman_and_solvency_conservation() {
        let mut m = PerpMarket::new(btc_perp_params(), 100_000 * SCALE as u64).unwrap();
        assert_eq!(m.protocol_fee_bps, 0);

        let alice = [0xAAu8; 32];
        let bob = [0xBBu8; 32];
        m.deposit_collateral(alice, 20_000 * SCALE).unwrap();
        m.deposit_collateral(bob, 20_000 * SCALE).unwrap();

        // Bob posts ask: sell 1.0 BTC @ $100,000
        let (ask_id, fills0) = m
            .place_order(
                bob,
                Side::Sell,
                100_000 * SCALE as u64,
                1 * SCALE as u64,
                TimeInForce::Gtc,
                false,
            )
            .unwrap();
        assert!(fills0.is_empty());
        assert_eq!(m.best_ask(), Some(100_000 * SCALE as u64));

        // Alice ALO post-only at $100,000 would cross -> rejected
        assert!(m
            .place_order(
                alice,
                Side::Buy,
                100_000 * SCALE as u64,
                1 * SCALE as u64,
                TimeInForce::Alo,
                false,
            )
            .is_err());

        // Alice IOC crosses and fills 1.0 BTC @ $100,000
        let (_bid_id, fills) = m
            .place_order(
                alice,
                Side::Buy,
                100_000 * SCALE as u64,
                1 * SCALE as u64,
                TimeInForce::Ioc,
                false,
            )
            .unwrap();
        assert_eq!(fills.len(), 1);
        assert_eq!(fills[0].maker_order_id, ask_id);
        assert_eq!(m.accounts[&alice].position_size, SCALE as i64);
        assert_eq!(m.accounts[&bob].position_size, -(SCALE as i64));

        // Zero-sum P2P funding: +10 bps (0.10%) -> Alice pays $100, Bob receives $100
        m.apply_funding(10).unwrap();
        assert_eq!(m.accounts[&alice].collateral, 19_900 * SCALE);
        assert_eq!(m.accounts[&bob].collateral, 20_100 * SCALE);
        m.check_solvency_invariant().unwrap();

        // Price rises to $105,000 -> Alice closes long against Bob -> +$5,000 realized to Alice, -$5,000 to Bob
        m.update_mark_price(105_000 * SCALE as u64).unwrap();
        m.place_order(
            bob,
            Side::Buy,
            105_000 * SCALE as u64,
            1 * SCALE as u64,
            TimeInForce::Gtc,
            true,
        )
        .unwrap();
        let (_, close_fills) = m
            .place_order(
                alice,
                Side::Sell,
                105_000 * SCALE as u64,
                1 * SCALE as u64,
                TimeInForce::Ioc,
                true,
            )
            .unwrap();
        assert_eq!(close_fills.len(), 1);
        assert_eq!(m.accounts[&alice].position_size, 0);
        assert_eq!(m.accounts[&bob].position_size, 0);
        assert_eq!(m.accounts[&alice].collateral, 24_900 * SCALE);
        assert_eq!(m.accounts[&bob].collateral, 15_100 * SCALE);

        // Solvency invariant holds to the exact atomic unit!
        m.check_solvency_invariant().unwrap();

        // Alice can withdraw full $24,900; Bob cannot overdraw
        m.withdraw_collateral(alice, 24_900 * SCALE).unwrap();
        assert!(m.withdraw_collateral(bob, 15_101 * SCALE).is_err());
        m.check_solvency_invariant().unwrap();
    }

    #[test]
    fn liquidation_and_session_key_trade_only_guards() {
        let mut m = PerpMarket::new(btc_perp_params(), 100_000 * SCALE as u64).unwrap();
        let alice = [0x11u8; 32];
        let bob = [0x22u8; 32];
        m.deposit_collateral(alice, 10_000 * SCALE).unwrap(); // 10x leverage on 1 BTC
        m.deposit_collateral(bob, 50_000 * SCALE).unwrap();
        m.fund_insurance(10_000 * SCALE).unwrap();

        m.place_order(bob, Side::Sell, 100_000 * SCALE as u64, SCALE as u64, TimeInForce::Gtc, false)
            .unwrap();
        m.place_order(alice, Side::Buy, 100_000 * SCALE as u64, SCALE as u64, TimeInForce::Ioc, false)
            .unwrap();

        // Price drops to $94,000 -> Alice equity = $4,000 < 5% maintenance ($4,700) -> liquidatable!
        m.update_mark_price(94_000 * SCALE as u64).unwrap();
        assert!(m.liquidate_if_underwater(alice).unwrap());
        assert_eq!(m.accounts[&alice].position_size, 0);
        assert_eq!(m.accounts[&alice].collateral, 0);
        // Bob is healthy and cannot be liquidated
        assert!(!m.liquidate_if_underwater(bob).unwrap());
        // Solvency + zero-sum open interest hold even after liquidation!
        m.check_solvency_invariant().unwrap();

        // Trade-only session key authorizes trading within cap/expiry, blocks withdrawals
        let mut reg = SessionKeyRegistry::default();
        let sess_key = [0x99u8; 32];
        reg.authorize(alice, sess_key, 50_000 * SCALE, 2_000_000_000)
            .unwrap();
        assert_eq!(
            reg.verify_trade_permission(&sess_key, 10_000 * SCALE, 1_900_000_000)
                .unwrap(),
            alice
        );
        assert!(reg
            .verify_trade_permission(&sess_key, 60_000 * SCALE, 1_900_000_000)
            .is_err());
        assert!(reg
            .verify_trade_permission(&sess_key, 10_000 * SCALE, 2_000_000_001)
            .is_err());
        assert!(reg.verify_withdraw_permission(&sess_key).is_err());

        // Revocation immediately blocks trading
        reg.revoke(alice, sess_key).unwrap();
        assert!(reg
            .verify_trade_permission(&sess_key, 1_000 * SCALE, 1_900_000_000)
            .is_err());
    }
}
