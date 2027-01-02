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
//! 2. **Exact Integer Arithmetic (`SCALE = 10^8`):** Prices, sizes, and exact
//!    signed quote cost-basis (`open_notional`) use checked `i128` arithmetic —
//!    zero floating-point consensus drift and zero entry-price truncation drift.
//! 3. **Exact Zero-Sum Solvency Conservation:**
//!    `sum(account.collateral - account.open_notional) + insurance_fund == total_deposits - total_withdrawals`
//!    and `sum(account.position_size) == 0` hold unconditionally after every
//!    deposit, withdrawal, multi-price partial fill, flip, funding tick, and
//!    liquidation. When all positions are flat (`open_notional == 0`), this
//!    reduces to `sum(account.collateral) + insurance_fund == total_deposits - total_withdrawals`.
//! 4. **Open-Order Margin & Backstop Guards:** Resting open orders reserve
//!    initial margin + worst-case adverse price loss for both order placement
//!    and collateral withdrawals; `INSURANCE_BACKSTOP_ACCOUNT` (`[0xFF; 32]`)
//!    is barred from external deposits, withdrawals, and orders.
//! 5. **Trade-Only Session Keys:** Delegated session keys can place/cancel orders
//!    within `(max_notional, expires_at)` with monotonic revocation and owner
//!    exclusivity, and are architecturally barred from withdrawing collateral.

pub mod oracle;
pub mod server;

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

/// Reserved protocol backstop account that absorbs liquidated positions/collateral.
/// External callers are barred from depositing, withdrawing, or placing orders as this ID.
pub const INSURANCE_BACKSTOP_ACCOUNT: AccountId = [0xFFu8; 32];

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
    pub collateral: i128,
    /// Signed base position size (`+` = long, `-` = short, in `10^8` units).
    pub position_size: i64,
    /// Exact signed quote cost basis of the open position (`+` for longs, `-` for shorts).
    /// Always `0` when `position_size == 0`.
    pub open_notional: i128,
    /// Derived average entry price (`10^8` scale) for display when `position_size != 0`.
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
        if owner == INSURANCE_BACKSTOP_ACCOUNT {
            return Err("cannot authorize session key for reserved backstop account".to_string());
        }
        if session_key == [0u8; 32] {
            return Err("session_key must be non-zero".to_string());
        }
        if max_order_notional <= 0 {
            return Err("max_order_notional must be > 0".to_string());
        }
        if let Some(existing) = self.grants.get(&session_key) {
            if existing.owner != owner {
                return Err("session_key is already owned by another account".to_string());
            }
            if existing.revoked {
                return Err("revoked session_key cannot be re-authorized".to_string());
            }
        } else {
            const MAX_ACTIVE_GRANTS_PER_OWNER: usize = 16;
            const MAX_TOTAL_GRANTS_PER_OWNER: usize = 64;
            const MAX_TOTAL_SESSION_GRANTS: usize = 100_000;
            if self.grants.len() >= MAX_TOTAL_SESSION_GRANTS {
                return Err("session key registry full".to_string());
            }
            let owner_total_count = self
                .grants
                .values()
                .filter(|g| g.owner == owner)
                .count();
            if owner_total_count >= MAX_TOTAL_GRANTS_PER_OWNER {
                return Err(format!(
                    "account reached maximum {MAX_TOTAL_GRANTS_PER_OWNER} lifetime session keys"
                ));
            }
            let owner_active_count = self
                .grants
                .values()
                .filter(|g| g.owner == owner && !g.revoked)
                .count();
            if owner_active_count >= MAX_ACTIVE_GRANTS_PER_OWNER {
                return Err(format!(
                    "account already has maximum {MAX_ACTIVE_GRANTS_PER_OWNER} active session keys"
                ));
            }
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

    pub fn has_grant_for_owner(&self, owner: &AccountId, session_key: &SessionPubKey) -> bool {
        self.grants
            .get(session_key)
            .map_or(false, |g| g.owner == *owner)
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
        if order_notional <= 0 {
            return Err("order_notional must be > 0".to_string());
        }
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

fn derived_entry_price(pos_size: i64, open_notional: i128) -> u64 {
    if pos_size == 0 {
        return 0;
    }
    let pos_abs = pos_size.unsigned_abs() as u128;
    let not_abs = open_notional.unsigned_abs();
    match not_abs.checked_mul(SCALE as u128) {
        Some(num) => u64::try_from(num / pos_abs).unwrap_or(u64::MAX),
        None => u64::MAX,
    }
}

fn unrealized_pnl(pos: i64, open_notional: i128, mark_price: u64) -> Result<i128, String> {
    if pos == 0 {
        return Ok(0);
    }
    let mark_notional = (pos as i128)
        .checked_mul(mark_price as i128)
        .ok_or_else(|| "unrealized pnl overflow".to_string())?
        / SCALE;
    mark_notional
        .checked_sub(open_notional)
        .ok_or_else(|| "unrealized pnl underflow".to_string())
}

fn adverse_order_loss(side: Side, order_price: u64, size: u64, mark_price: u64) -> Result<i128, String> {
    let diff: u64 = match side {
        Side::Buy => order_price.saturating_sub(mark_price),
        Side::Sell => mark_price.saturating_sub(order_price),
    };
    if diff == 0 {
        return Ok(0);
    }
    let prod = (diff as i128)
        .checked_mul(size as i128)
        .ok_or_else(|| "adverse price loss overflow".to_string())?;
    // Round up so adverse loss is never underestimated by 1 atomic unit.
    let ceil_div = prod
        .checked_add(SCALE - 1)
        .ok_or_else(|| "adverse price loss overflow".to_string())?
        / SCALE;
    Ok(ceil_div)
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
        if account == INSURANCE_BACKSTOP_ACCOUNT {
            return Err("cannot deposit directly to reserved backstop account; use fund_insurance".to_string());
        }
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
        let upnl = unrealized_pnl(acct.position_size, acct.open_notional, self.mark_price)?;
        acct.collateral
            .checked_add(upnl)
            .ok_or_else(|| "equity overflow".to_string())
    }

    pub fn required_initial_margin(&self, pos_abs: u64, price: u64) -> Result<i128, String> {
        let not = notional_quote(price, pos_abs)?;
        let num = not
            .checked_mul(self.params.initial_margin_bps as i128)
            .and_then(|v| v.checked_add(BPS_DENOM - 1))
            .ok_or_else(|| "initial margin overflow".to_string())?;
        Ok(num / BPS_DENOM)
    }

    pub fn required_maintenance_margin(&self, pos_abs: u64, price: u64) -> Result<i128, String> {
        let not = notional_quote(price, pos_abs)?;
        let num = not
            .checked_mul(self.params.maintenance_margin_bps as i128)
            .and_then(|v| v.checked_add(BPS_DENOM - 1))
            .ok_or_else(|| "maintenance margin overflow".to_string())?;
        Ok(num / BPS_DENOM)
    }

    /// Aggregate resting open orders for `account`:
    /// returns `(open_buy_size, open_sell_size, reduce_buy_size, reduce_sell_size, buy_adverse_loss, sell_adverse_loss)`.
    fn open_order_exposure(
        &self,
        account: &AccountId,
    ) -> Result<(i128, i128, u64, u64, i128, i128), String> {
        let mut open_buy: i128 = 0;
        let mut open_sell: i128 = 0;
        let mut reduce_buy: u64 = 0;
        let mut reduce_sell: u64 = 0;
        let mut buy_loss: i128 = 0;
        let mut sell_loss: i128 = 0;

        for q in self.bids.values() {
            for o in q {
                if &o.account == account {
                    open_buy = open_buy
                        .checked_add(o.remaining as i128)
                        .ok_or_else(|| "open buy size overflow".to_string())?;
                    if o.reduce_only {
                        reduce_buy = reduce_buy
                            .checked_add(o.remaining)
                            .ok_or_else(|| "reduce_only buy size overflow".to_string())?;
                    }
                    let loss = adverse_order_loss(Side::Buy, o.price, o.remaining, self.mark_price)?;
                    buy_loss = buy_loss
                        .checked_add(loss)
                        .ok_or_else(|| "open buy adverse loss overflow".to_string())?;
                }
            }
        }
        for q in self.asks.values() {
            for o in q {
                if &o.account == account {
                    open_sell = open_sell
                        .checked_add(o.remaining as i128)
                        .ok_or_else(|| "open sell size overflow".to_string())?;
                    if o.reduce_only {
                        reduce_sell = reduce_sell
                            .checked_add(o.remaining)
                            .ok_or_else(|| "reduce_only sell size overflow".to_string())?;
                    }
                    let loss = adverse_order_loss(Side::Sell, o.price, o.remaining, self.mark_price)?;
                    sell_loss = sell_loss
                        .checked_add(loss)
                        .ok_or_else(|| "open sell adverse loss overflow".to_string())?;
                }
            }
        }

        Ok((open_buy, open_sell, reduce_buy, reduce_sell, buy_loss, sell_loss))
    }

    /// Required initial margin including both current position AND all resting open orders
    /// (plus an optional candidate new order `(side, price, size)`).
    pub fn required_initial_margin_with_orders(
        &self,
        account: &AccountId,
        extra_order: Option<(Side, u64, u64)>,
    ) -> Result<i128, String> {
        let cur_pos = self
            .accounts
            .get(account)
            .map(|a| a.position_size as i128)
            .unwrap_or(0);
        let (mut open_buy, mut open_sell, _, _, mut buy_loss, mut sell_loss) =
            self.open_order_exposure(account)?;

        if let Some((side, price, size)) = extra_order {
            let loss = adverse_order_loss(side, price, size, self.mark_price)?;
            match side {
                Side::Buy => {
                    open_buy = open_buy
                        .checked_add(size as i128)
                        .ok_or_else(|| "projected buy size overflow".to_string())?;
                    buy_loss = buy_loss
                        .checked_add(loss)
                        .ok_or_else(|| "projected buy adverse loss overflow".to_string())?;
                }
                Side::Sell => {
                    open_sell = open_sell
                        .checked_add(size as i128)
                        .ok_or_else(|| "projected sell size overflow".to_string())?;
                    sell_loss = sell_loss
                        .checked_add(loss)
                        .ok_or_else(|| "projected sell adverse loss overflow".to_string())?;
                }
            }
        }

        let long_proj = cur_pos
            .checked_add(open_buy)
            .ok_or_else(|| "projected long position overflow".to_string())?;
        let short_proj = cur_pos
            .checked_sub(open_sell)
            .ok_or_else(|| "projected short position overflow".to_string())?;

        let max_pos_u128 = cur_pos
            .unsigned_abs()
            .max(long_proj.unsigned_abs())
            .max(short_proj.unsigned_abs());
        if max_pos_u128 > i64::MAX as u128 {
            return Err("projected position exceeds i64::MAX".to_string());
        }
        let max_pos_u64 = u64::try_from(max_pos_u128)
            .map_err(|_| "projected position overflow".to_string())?;

        let base_im = self.required_initial_margin(max_pos_u64, self.mark_price)?;
        let worst_adverse = buy_loss.max(sell_loss);
        base_im
            .checked_add(worst_adverse)
            .ok_or_else(|| "required initial margin overflow".to_string())
    }

    pub fn withdraw_collateral(&mut self, account: AccountId, amount: i128) -> Result<(), String> {
        if account == INSURANCE_BACKSTOP_ACCOUNT {
            return Err("SECURITY BLOCK: cannot withdraw from reserved backstop account".to_string());
        }
        if amount <= 0 {
            return Err("withdraw amount must be > 0".to_string());
        }
        if !self.accounts.contains_key(&account) {
            return Err("unknown account".to_string());
        }
        let eq = self.account_equity(&account)?;
        let post_eq = eq
            .checked_sub(amount)
            .ok_or_else(|| "withdrawal equity underflow".to_string())?;
        let req_im = self.required_initial_margin_with_orders(&account, None)?;
        if post_eq < req_im {
            return Err(format!(
                "withdrawal refused: post-withdrawal equity ({post_eq}) < initial margin with open orders ({req_im})"
            ));
        }
        let acct_col = self
            .accounts
            .get(&account)
            .ok_or_else(|| "unknown account".to_string())?
            .collateral;
        // CRITICAL #2: Cap withdrawals at realized free collateral (never allow withdrawing
        // unbacked unrealized PnL or driving vault reserves negative).
        if amount > acct_col {
            return Err(format!(
                "withdrawal refused: amount ({amount}) exceeds realized collateral ({acct_col})"
            ));
        }
        let vault_available = self
            .total_deposits
            .checked_sub(self.total_withdrawals)
            .ok_or_else(|| "vault reserve accounting overflow".to_string())?;
        if amount > vault_available {
            return Err(format!(
                "withdrawal refused: amount ({amount}) exceeds vault reserves ({vault_available})"
            ));
        }
        let acct = self
            .accounts
            .get_mut(&account)
            .ok_or_else(|| "unknown account".to_string())?;
        let new_col = acct
            .collateral
            .checked_sub(amount)
            .ok_or_else(|| "collateral underflow".to_string())?;
        let new_total_w = self
            .total_withdrawals
            .checked_add(amount)
            .ok_or_else(|| "total_withdrawals overflow".to_string())?;
        acct.collateral = new_col;
        self.total_withdrawals = new_total_w;
        Ok(())
    }

    pub fn best_bid(&self) -> Option<u64> {
        self.bids.keys().next().map(|k| k.0)
    }

    pub fn best_ask(&self) -> Option<u64> {
        self.asks.keys().next().copied()
    }

    /// Check whether a resting maker can safely absorb `delta` at `match_px`
    /// without violating initial margin (for position-increasing/flipping fills).
    fn maker_can_afford_fill(
        &self,
        maker: AccountId,
        delta: i64,
        match_px: u64,
    ) -> Result<bool, String> {
        let Some(acct) = self.accounts.get(&maker) else {
            return Ok(false);
        };
        let Some(new_pos) = acct.position_size.checked_add(delta) else {
            return Ok(false);
        };
        let fill_sz = delta.unsigned_abs();
        let fill_notional = notional_quote(match_px, fill_sz)?;

        // Compute exact post-fill (collateral, open_notional) without mutating state.
        let (post_col, post_open_notional) =
            simulate_position_fill(acct.collateral, acct.position_size, acct.open_notional, delta, match_px, fill_notional)?;
        let post_upnl = unrealized_pnl(new_pos, post_open_notional, self.mark_price)?;
        let post_eq = post_col
            .checked_add(post_upnl)
            .ok_or_else(|| "maker post-fill equity overflow".to_string())?;

        let new_abs = new_pos.unsigned_abs();
        let old_abs = acct.position_size.unsigned_abs();
        let strictly_reduces = (acct.position_size > 0 && new_pos >= 0 && new_abs < old_abs)
            || (acct.position_size < 0 && new_pos <= 0 && new_abs < old_abs);

        if strictly_reduces {
            // Reducing fills are only allowed if post-fill equity remains non-negative (`post_eq >= 0`).
            // Bankrupt accounts (`post_eq < 0`) MUST be resolved via `liquidate_if_underwater`
            // (insurance fund / backstop) rather than P2P matching, which would otherwise leave
            // unliquidatable flat negative collateral (ghost bad debt) and realize unbacked gains
            // for the counterparty.
            return Ok(post_eq >= 0);
        }

        let req_im = self.required_initial_margin(new_abs, self.mark_price)?;
        Ok(post_eq >= req_im)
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
        if account == INSURANCE_BACKSTOP_ACCOUNT {
            return Err("SECURITY BLOCK: cannot place orders on reserved backstop account".to_string());
        }
        if price == 0 || price % self.params.tick_size != 0 {
            return Err("price must be a positive multiple of tick_size".to_string());
        }
        if size == 0 || size % self.params.lot_size != 0 {
            return Err("size must be a positive multiple of lot_size".to_string());
        }
        if size > i64::MAX as u64 {
            return Err("size exceeds i64::MAX".to_string());
        }

        // Pre-check MAX_OPEN_ORDERS_PER_ACCOUNT before any matching mutations so
        // an error can never leave partial fills applied.
        if tif != TimeInForce::Ioc {
            let open_cnt = self
                .accounts
                .get(&account)
                .map(|a| a.open_order_count)
                .unwrap_or(0);
            if open_cnt >= MAX_OPEN_ORDERS_PER_ACCOUNT {
                return Err(format!(
                    "account reached MAX_OPEN_ORDERS_PER_ACCOUNT ({MAX_OPEN_ORDERS_PER_ACCOUNT})"
                ));
            }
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

        // Validate reduce-only (including aggregate resting reduce-only orders) & initial margin
        let cur_pos = self
            .accounts
            .get(&account)
            .map(|a| a.position_size)
            .unwrap_or(0);
        if reduce_only {
            let (_, _, reduce_buy, reduce_sell, _, _) = self.open_order_exposure(&account)?;
            let agg_reduce = match side {
                Side::Buy => reduce_buy
                    .checked_add(size)
                    .ok_or_else(|| "aggregate reduce_only size overflow".to_string())?,
                Side::Sell => reduce_sell
                    .checked_add(size)
                    .ok_or_else(|| "aggregate reduce_only size overflow".to_string())?,
            };
            let reduces = match side {
                Side::Buy => cur_pos < 0 && agg_reduce <= cur_pos.unsigned_abs(),
                Side::Sell => cur_pos > 0 && agg_reduce <= cur_pos.unsigned_abs(),
            };
            if !reduces {
                return Err(
                    "reduce_only order (including resting reduce_only orders) must strictly reduce existing position"
                        .to_string(),
                );
            }
        } else {
            let req_im = self.required_initial_margin_with_orders(
                &account,
                Some((side, price, size)),
            )?;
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

            let maker_snapshot = match side {
                Side::Buy => self.asks.get(&match_px).and_then(|q| q.front()).cloned(),
                Side::Sell => self
                    .bids
                    .get(&Reverse(match_px))
                    .and_then(|q| q.front())
                    .cloned(),
            };
            let Some(maker) = maker_snapshot else {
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
                self.evict_front_order(side, match_px, maker.id, maker.account);
                continue;
            }

            // Determine executable fill size, honoring maker's reduce_only constraint.
            let mut fill_sz = remaining.min(maker.remaining);
            let mut maker_reduce_exhausted = false;
            if maker.reduce_only {
                let maker_pos = self
                    .accounts
                    .get(&maker.account)
                    .map(|a| a.position_size)
                    .unwrap_or(0);
                let max_reducible = match maker.side {
                    Side::Buy if maker_pos < 0 => maker_pos.unsigned_abs(),
                    Side::Sell if maker_pos > 0 => maker_pos.unsigned_abs(),
                    _ => 0,
                };
                if max_reducible == 0 {
                    self.evict_front_order(side, match_px, maker.id, maker.account);
                    continue;
                }
                if fill_sz >= max_reducible {
                    fill_sz = max_reducible;
                    maker_reduce_exhausted = true;
                }
            }

            let fill_i64 = i64::try_from(fill_sz)
                .map_err(|_| "fill size exceeds i64::MAX".to_string())?;
            let taker_delta: i64 = match side {
                Side::Buy => fill_i64,
                Side::Sell => fill_i64
                    .checked_neg()
                    .ok_or_else(|| "taker delta overflow".to_string())?,
            };
            let maker_delta: i64 = taker_delta
                .checked_neg()
                .ok_or_else(|| "maker delta overflow".to_string())?;

            // Re-verify maker margin at fill time; evict under-margined maker cleanly.
            if !self.maker_can_afford_fill(maker.account, maker_delta, match_px)? {
                self.evict_front_order(side, match_px, maker.id, maker.account);
                continue;
            }

            // Re-verify taker affordability at match_px for ALL orders including reduce_only
            // (CRITICAL #1: defeats colluding adverse-price reduce_only vault drain & ghost bad debt).
            if !self.maker_can_afford_fill(account, taker_delta, match_px)? {
                break;
            }

            let fill_notional = notional_quote(match_px, fill_sz)?;

            // Commit book decrement and apply exact zero-sum fills atomically.
            let maker_exhausted = {
                let front = match side {
                    Side::Buy => self.asks.get_mut(&match_px).and_then(|q| q.front_mut()),
                    Side::Sell => self
                        .bids
                        .get_mut(&Reverse(match_px))
                        .and_then(|q| q.front_mut()),
                }
                .expect("maker order present");
                front.remaining -= fill_sz;
                front.remaining == 0 || maker_reduce_exhausted
            };
            remaining -= fill_sz;

            if maker_exhausted {
                self.evict_front_order(side, match_px, maker.id, maker.account);
            }

            self.apply_position_fill(account, taker_delta, match_px, fill_notional)?;
            self.apply_position_fill(maker.account, maker_delta, match_px, fill_notional)?;
            self.total_fills = self
                .total_fills
                .checked_add(1)
                .ok_or_else(|| "total_fills overflow".to_string())?;

            fills.push(Fill {
                maker_order_id: maker.id,
                taker_order_id: order_id,
                maker: maker.account,
                taker: account,
                taker_side: side,
                price: match_px,
                size: fill_sz,
            });
        }

        // Rest any unfilled remainder for GTC / ALO
        if remaining > 0 && tif != TimeInForce::Ioc {
            let acct = self.accounts.entry(account).or_default();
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

    fn evict_front_order(
        &mut self,
        taker_side: Side,
        match_px: u64,
        maker_id: OrderId,
        maker_acct: AccountId,
    ) {
        self.pop_front_order(taker_side, match_px);
        self.order_index.remove(&maker_id);
        if let Some(a) = self.accounts.get_mut(&maker_acct) {
            a.open_order_count = a.open_order_count.saturating_sub(1);
        }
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
        if account == INSURANCE_BACKSTOP_ACCOUNT {
            return Err("SECURITY BLOCK: cannot cancel orders on reserved backstop account".to_string());
        }
        let Some(&(owner, side, price)) = self.order_index.get(&order_id) else {
            return Ok(false);
        };
        if owner != account {
            return Err("only order owner may cancel order".to_string());
        }
        self.order_index.remove(&order_id);
        let removed = self.remove_order_from_book(side, price, order_id);
        if removed {
            if let Some(a) = self.accounts.get_mut(&account) {
                a.open_order_count = a.open_order_count.saturating_sub(1);
            }
        }
        Ok(removed)
    }

    fn remove_order_from_book(&mut self, side: Side, price: u64, order_id: OrderId) -> bool {
        match side {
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
        }
    }

    fn cancel_all_orders_for_account(&mut self, account: AccountId) {
        let to_cancel: Vec<(OrderId, Side, u64)> = self
            .order_index
            .iter()
            .filter_map(|(&id, &(owner, side, price))| {
                if owner == account {
                    Some((id, side, price))
                } else {
                    None
                }
            })
            .collect();
        for (id, side, price) in to_cancel {
            self.order_index.remove(&id);
            self.remove_order_from_book(side, price, id);
        }
        if let Some(acct) = self.accounts.get_mut(&account) {
            acct.open_order_count = 0;
        }
    }

    fn apply_position_fill(
        &mut self,
        account: AccountId,
        delta: i64,
        fill_price: u64,
        fill_notional: i128,
    ) -> Result<(), String> {
        let acct = self.accounts.entry(account).or_default();
        let new_pos = acct
            .position_size
            .checked_add(delta)
            .ok_or_else(|| "position_size overflow".to_string())?;
        let (new_col, new_open_notional) = simulate_position_fill(
            acct.collateral,
            acct.position_size,
            acct.open_notional,
            delta,
            fill_price,
            fill_notional,
        )?;
        acct.collateral = new_col;
        acct.position_size = new_pos;
        acct.open_notional = new_open_notional;
        acct.entry_price = derived_entry_price(new_pos, new_open_notional);
        Ok(())
    }

    /// Apply zero-sum P2P funding rate (`rate_bps > 0`: longs pay shorts;
    /// `rate_bps < 0`: shorts pay longs). Any integer-division dust (<= 1 atomic
    /// unit per account) is balanced against `insurance_fund` to preserve exact
    /// zero-sum conservation.
    pub fn apply_funding(&mut self, rate_bps: i64) -> Result<i128, String> {
        if rate_bps.checked_abs().map_or(true, |a| a > MAX_FUNDING_RATE_BPS) {
            return Err(format!(
                "funding rate {} bps exceeds ±{MAX_FUNDING_RATE_BPS} bps cap",
                rate_bps
            ));
        }
        let mut net_account_delta: i128 = 0;
        let mark = self.mark_price as i128;
        let rate = rate_bps as i128;
        let denom = SCALE
            .checked_mul(BPS_DENOM)
            .ok_or_else(|| "funding denominator overflow".to_string())?;

        // Pre-compute all deltas with checked arithmetic before mutating state.
        // Round against traders (payers round UP toward +inf; receivers round toward 0)
        // so sybil-splitting can NEVER drain insurance_fund (HIGH #7).
        let mut updates: Vec<(AccountId, i128)> = Vec::new();
        for (&id, acct) in &self.accounts {
            if acct.position_size == 0 {
                continue;
            }
            let num = (acct.position_size as i128)
                .checked_mul(mark)
                .and_then(|v| v.checked_mul(rate))
                .ok_or_else(|| "funding numerator overflow".to_string())?;
            let payment = if num > 0 {
                // Payer debit: ceil(num / denom)
                num.checked_add(denom - 1)
                    .ok_or_else(|| "funding ceil overflow".to_string())?
                    / denom
            } else {
                // Receiver credit (num <= 0): truncate toward 0 (floor of |num| / denom)
                num / denom
            };
            let new_col = acct
                .collateral
                .checked_sub(payment)
                .ok_or_else(|| "funding collateral overflow".to_string())?;
            net_account_delta = net_account_delta
                .checked_sub(payment)
                .ok_or_else(|| "funding net delta overflow".to_string())?;
            updates.push((id, new_col));
        }

        let new_insurance = self
            .insurance_fund
            .checked_sub(net_account_delta)
            .ok_or_else(|| "insurance_fund funding balance overflow".to_string())?;
        if new_insurance < 0 {
            return Err(format!(
                "funding refused: insurance_fund would become negative ({new_insurance})"
            ));
        }

        for (id, new_col) in updates {
            if let Some(acct) = self.accounts.get_mut(&id) {
                acct.collateral = new_col;
            }
        }
        self.insurance_fund = new_insurance;
        Ok(net_account_delta)
    }

    /// Liquidate an underwater account (`equity < maintenance_margin` at `mark_price`).
    /// Cancels all resting open orders of the account and transfers its exact realized
    /// collateral, open position, and exact `open_notional` cost basis to
    /// `INSURANCE_BACKSTOP_ACCOUNT` (`[0xFF; 32]`), drawing from `insurance_fund` if
    /// needed to absorb negative backstop collateral. Preserves both solvency and
    /// open-interest conservation unconditionally with zero rounding drift.
    pub fn liquidate_if_underwater(&mut self, account: AccountId) -> Result<bool, String> {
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

        // Pre-compute ALL backstop transitions BEFORE mutating either account (MEDIUM #8).
        let closed_pos = acct.position_size;
        let old_open_notional = acct.open_notional;
        let old_collateral = acct.collateral;

        let (bs_pos, bs_col, bs_notional) = self
            .accounts
            .get(&INSURANCE_BACKSTOP_ACCOUNT)
            .map(|b| (b.position_size, b.collateral, b.open_notional))
            .unwrap_or((0, 0, 0));

        let new_bs_pos = bs_pos
            .checked_add(closed_pos)
            .ok_or_else(|| "backstop position overflow".to_string())?;
        let base_bs_col = bs_col
            .checked_add(old_collateral)
            .ok_or_else(|| "backstop collateral overflow".to_string())?;

        let (final_bs_col, final_bs_notional) = merge_cost_basis_exact(
            base_bs_col,
            bs_pos,
            bs_notional,
            closed_pos,
            old_open_notional,
        )?;

        // Cancel all resting open orders and commit atomically now that all math succeeded.
        self.cancel_all_orders_for_account(account);

        {
            let acct_mut = self.accounts.get_mut(&account).unwrap();
            acct_mut.collateral = 0;
            acct_mut.position_size = 0;
            acct_mut.open_notional = 0;
            acct_mut.entry_price = 0;
        }

        let backstop = self.accounts.entry(INSURANCE_BACKSTOP_ACCOUNT).or_default();
        backstop.collateral = final_bs_col;
        backstop.position_size = new_bs_pos;
        backstop.open_notional = final_bs_notional;
        backstop.entry_price = derived_entry_price(new_bs_pos, final_bs_notional);

        // If backstop collateral is negative and insurance_fund has reserves, absorb bad debt.
        if backstop.collateral < 0 && self.insurance_fund > 0 {
            let deficit = backstop
                .collateral
                .checked_neg()
                .ok_or_else(|| "backstop deficit overflow".to_string())?;
            let cover = self.insurance_fund.min(deficit);
            self.insurance_fund -= cover;
            backstop.collateral += cover;
        }

        Ok(true)
    }

    /// Verify exact zero-sum solvency conservation (ready for STARK L1 checkpointing):
    /// - `sum(account.collateral - account.open_notional) + insurance_fund == total_deposits - total_withdrawals`
    /// - `sum(account.position_size) == 0` (every long has a matching short)
    /// - `position_size == 0 ==> open_notional == 0` for every account
    /// - No flat non-backstop account may carry negative bad-debt collateral; `expected_vault >= 0`, `insurance_fund >= 0`.
    pub fn check_solvency_invariant(&self) -> Result<[u8; 32], String> {
        let mut sum_net_cashflow: i128 = 0;
        let mut sum_open_interest: i128 = 0;
        for (id, acct) in &self.accounts {
            if acct.position_size == 0 && acct.open_notional != 0 {
                return Err(format!(
                    "OPEN NOTIONAL VIOLATION: flat account {} has non-zero open_notional {}",
                    hex::encode(id),
                    acct.open_notional
                ));
            }
            if *id != INSURANCE_BACKSTOP_ACCOUNT && acct.position_size == 0 && acct.collateral < 0 {
                return Err(format!(
                    "BAD DEBT VIOLATION: flat non-backstop account {} has negative collateral {}",
                    hex::encode(id),
                    acct.collateral
                ));
            }
            let net_acct = acct
                .collateral
                .checked_sub(acct.open_notional)
                .ok_or_else(|| "account net cashflow overflow".to_string())?;
            sum_net_cashflow = sum_net_cashflow
                .checked_add(net_acct)
                .ok_or_else(|| "sum_net_cashflow overflow".to_string())?;
            sum_open_interest = sum_open_interest
                .checked_add(acct.position_size as i128)
                .ok_or_else(|| "sum_open_interest overflow".to_string())?;
        }
        if sum_open_interest != 0 {
            return Err(format!(
                "OPEN INTEREST VIOLATION: sum(position_size) == {sum_open_interest} != 0"
            ));
        }
        let expected_vault = self
            .total_deposits
            .checked_sub(self.total_withdrawals)
            .ok_or_else(|| "expected_vault overflow".to_string())?;
        if expected_vault < 0 {
            return Err(format!(
                "SOLVENCY VIOLATION: expected_vault is negative ({expected_vault})"
            ));
        }
        if self.insurance_fund < 0 {
            return Err(format!(
                "SOLVENCY VIOLATION: insurance_fund is negative ({})",
                self.insurance_fund
            ));
        }
        let actual_vault = sum_net_cashflow
            .checked_add(self.insurance_fund)
            .ok_or_else(|| "actual_vault overflow".to_string())?;
        if actual_vault != expected_vault {
            return Err(format!(
                "SOLVENCY VIOLATION: actual ({actual_vault}) != expected ({expected_vault})"
            ));
        }
        // Compute deterministic state commitment over all accounts + insurance fund
        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"mastercoin-perps-state-v2");
        preimage.extend_from_slice(&self.mark_price.to_be_bytes());
        preimage.extend_from_slice(&self.insurance_fund.to_be_bytes());
        for (id, a) in &self.accounts {
            preimage.extend_from_slice(id);
            preimage.extend_from_slice(&a.collateral.to_be_bytes());
            preimage.extend_from_slice(&a.position_size.to_be_bytes());
            preimage.extend_from_slice(&a.open_notional.to_be_bytes());
        }
        let root = sha256(&preimage);
        let _ = hex::encode(&root);
        Ok(root)
    }
}

/// Pure exact-conservation fill transition: guarantees `(new_col - new_open_notional)`
/// changes by EXACTLY `-fill_notional` for buys (`delta > 0`) and `+fill_notional` for sells (`delta < 0`).
fn simulate_position_fill(
    old_collateral: i128,
    old_pos: i64,
    old_open_notional: i128,
    delta: i64,
    fill_price: u64,
    fill_notional: i128,
) -> Result<(i128, i128), String> {
    let signed_fill_notional = if delta > 0 {
        fill_notional
    } else {
        fill_notional
            .checked_neg()
            .ok_or_else(|| "fill_notional negation overflow".to_string())?
    };

    if old_pos == 0 {
        return Ok((old_collateral, signed_fill_notional));
    }

    let same_direction = (old_pos > 0 && delta > 0) || (old_pos < 0 && delta < 0);
    if same_direction {
        let new_notional = old_open_notional
            .checked_add(signed_fill_notional)
            .ok_or_else(|| "open_notional overflow".to_string())?;
        return Ok((old_collateral, new_notional));
    }

    let old_abs = old_pos.unsigned_abs();
    let delta_abs = delta.unsigned_abs();
    let closed_abs = old_abs.min(delta_abs);

    // Exact cost basis slice for the closed portion (full slice when closing all).
    let closed_cost = if closed_abs == old_abs {
        old_open_notional
    } else {
        old_open_notional
            .checked_mul(closed_abs as i128)
            .ok_or_else(|| "closed cost overflow".to_string())?
            / (old_abs as i128)
    };
    let rem_old_notional = old_open_notional
        .checked_sub(closed_cost)
        .ok_or_else(|| "remaining open_notional underflow".to_string())?;

    // Split fill_notional cleanly into close_notional + flip_notional == fill_notional.
    let (close_notional, flip_notional) = if delta_abs <= old_abs {
        (fill_notional, 0i128)
    } else {
        let cn = notional_quote(fill_price, closed_abs)?;
        let fn_ = fill_notional
            .checked_sub(cn)
            .ok_or_else(|| "flip notional underflow".to_string())?;
        (cn, fn_)
    };

    // Realized PnL:
    // - Closing a long (old_pos > 0, delta < 0): received close_notional, paid closed_cost -> close_notional - closed_cost
    // - Closing a short (old_pos < 0, delta > 0): received -closed_cost, paid close_notional -> -closed_cost - close_notional
    let realized = if old_pos > 0 {
        close_notional
            .checked_sub(closed_cost)
            .ok_or_else(|| "realized pnl overflow".to_string())?
    } else {
        closed_cost
            .checked_neg()
            .and_then(|v| v.checked_sub(close_notional))
            .ok_or_else(|| "realized pnl overflow".to_string())?
    };

    let new_col = old_collateral
        .checked_add(realized)
        .ok_or_else(|| "collateral overflow on realized pnl".to_string())?;

    let new_open_notional = if delta_abs < old_abs {
        rem_old_notional
    } else if delta_abs == old_abs {
        0
    } else if delta > 0 {
        // Flipped from short to long
        flip_notional
    } else {
        // Flipped from long to short
        flip_notional
            .checked_neg()
            .ok_or_else(|| "flip notional negation overflow".to_string())?
    };

    Ok((new_col, new_open_notional))
}

/// Merge an incoming `(add_pos, add_open_notional)` into a backstop account's
/// `(base_col, old_pos, old_open_notional)` with exact `(collateral - open_notional)` conservation.
fn merge_cost_basis_exact(
    base_col: i128,
    old_pos: i64,
    old_open_notional: i128,
    add_pos: i64,
    add_open_notional: i128,
) -> Result<(i128, i128), String> {
    if old_pos == 0 {
        return Ok((base_col, add_open_notional));
    }
    let same_dir = (old_pos > 0 && add_pos > 0) || (old_pos < 0 && add_pos < 0);
    if same_dir {
        let merged_notional = old_open_notional
            .checked_add(add_open_notional)
            .ok_or_else(|| "backstop merged notional overflow".to_string())?;
        return Ok((base_col, merged_notional));
    }

    let old_abs = old_pos.unsigned_abs();
    let add_abs = add_pos.unsigned_abs();
    let netted_abs = old_abs.min(add_abs);

    let old_slice = if netted_abs == old_abs {
        old_open_notional
    } else {
        old_open_notional
            .checked_mul(netted_abs as i128)
            .ok_or_else(|| "backstop old slice overflow".to_string())?
            / (old_abs as i128)
    };
    let add_slice = if netted_abs == add_abs {
        add_open_notional
    } else {
        add_open_notional
            .checked_mul(netted_abs as i128)
            .ok_or_else(|| "backstop add slice overflow".to_string())?
            / (add_abs as i128)
    };

    // Netting opposite positions realizes -(old_slice + add_slice):
    // e.g. long (+100) + short (-105) => realized = -(100 - 105) = +5.
    // Check invariance: (col - (old_slice + add_slice)) - ((old_not - old_slice) + (add_not - add_slice))
    //                 == col - (old_not + add_not) identically!
    let realized = old_slice
        .checked_add(add_slice)
        .and_then(|s| s.checked_neg())
        .ok_or_else(|| "backstop netted pnl overflow".to_string())?;
    let new_col = base_col
        .checked_add(realized)
        .ok_or_else(|| "backstop collateral overflow".to_string())?;
    let rem_old = old_open_notional
        .checked_sub(old_slice)
        .ok_or_else(|| "backstop rem old overflow".to_string())?;
    let rem_add = add_open_notional
        .checked_sub(add_slice)
        .ok_or_else(|| "backstop rem add overflow".to_string())?;
    let new_notional = rem_old
        .checked_add(rem_add)
        .ok_or_else(|| "backstop rem notional overflow".to_string())?;
    Ok((new_col, new_notional))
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
    fn regression_multi_price_add_close_exact_solvency_no_rounding_mint() {
        // Reproduces QA Finding 1: +100 @ $100.00 + +200 @ $100.10 closed @ $100.10.
        // Previously minted +200 atomic units out of thin air due to truncated entry_price.
        let mut m = PerpMarket::new(btc_perp_params(), 100 * SCALE as u64).unwrap();
        let alice = [0xA1u8; 32];
        let bob = [0xB1u8; 32];
        let carol = [0xC1u8; 32];
        m.deposit_collateral(alice, 100_000 * SCALE).unwrap();
        m.deposit_collateral(bob, 100_000 * SCALE).unwrap();
        m.deposit_collateral(carol, 100_000 * SCALE).unwrap();

        let p100 = 100 * SCALE as u64;
        let p100_10 = 100 * SCALE as u64 + 10_000_000;

        // Alice buys 100 @ $100.00 from Bob
        m.place_order(bob, Side::Sell, p100, 100 * SCALE as u64, TimeInForce::Gtc, false)
            .unwrap();
        m.place_order(alice, Side::Buy, p100, 100 * SCALE as u64, TimeInForce::Ioc, false)
            .unwrap();
        m.check_solvency_invariant().unwrap();

        // Alice adds 200 @ $100.10 from Carol
        m.update_mark_price(p100_10).unwrap();
        m.place_order(carol, Side::Sell, p100_10, 200 * SCALE as u64, TimeInForce::Gtc, false)
            .unwrap();
        m.place_order(alice, Side::Buy, p100_10, 200 * SCALE as u64, TimeInForce::Ioc, false)
            .unwrap();
        m.check_solvency_invariant().unwrap();

        // Alice closes all 300 @ $100.10 against Bob (100) and Carol (200)
        m.place_order(bob, Side::Buy, p100_10, 100 * SCALE as u64, TimeInForce::Gtc, true)
            .unwrap();
        m.place_order(carol, Side::Buy, p100_10, 200 * SCALE as u64, TimeInForce::Gtc, true)
            .unwrap();
        m.place_order(alice, Side::Sell, p100_10, 300 * SCALE as u64, TimeInForce::Ioc, true)
            .unwrap();

        assert_eq!(m.accounts[&alice].position_size, 0);
        assert_eq!(m.accounts[&bob].position_size, 0);
        assert_eq!(m.accounts[&carol].position_size, 0);
        // Exact conservation: Alice +$10, Bob -$10, Carol $0 -> sum == $300,000 exact.
        assert_eq!(m.accounts[&alice].collateral, 100_010 * SCALE);
        assert_eq!(m.accounts[&bob].collateral, 99_990 * SCALE);
        assert_eq!(m.accounts[&carol].collateral, 100_000 * SCALE);
        m.check_solvency_invariant().unwrap();
    }

    #[test]
    fn resting_orders_reserve_margin_and_block_withdraw_and_off_mark_exploit() {
        let mut m = PerpMarket::new(btc_perp_params(), 100_000 * SCALE as u64).unwrap();
        let alice = [0x10u8; 32];
        let bob = [0x20u8; 32];
        m.deposit_collateral(alice, 10_000 * SCALE).unwrap(); // 10x IM for 1.0 BTC at $100k
        m.deposit_collateral(bob, 500_000 * SCALE).unwrap();

        // Alice posts 1.0 BTC bid @ $100k (uses 100% of her initial margin)
        let (bid1, _) = m
            .place_order(
                alice,
                Side::Buy,
                100_000 * SCALE as u64,
                1 * SCALE as u64,
                TimeInForce::Gtc,
                false,
            )
            .unwrap();

        // Second 1.0 BTC bid must be REJECTED (no 64x resting-order leverage bypass!)
        assert!(m
            .place_order(
                alice,
                Side::Buy,
                100_000 * SCALE as u64,
                1 * SCALE as u64,
                TimeInForce::Gtc,
                false,
            )
            .is_err());

        // Withdrawing even 1 atomic unit while resting bid reserves full $10k must be REJECTED!
        assert!(m.withdraw_collateral(alice, 1).is_err());
        assert!(m.withdraw_collateral(alice, 10_000 * SCALE).is_err());

        // After cancelling resting bid, Alice can withdraw cleanly
        assert!(m.cancel_order(alice, bid1).unwrap());
        m.withdraw_collateral(alice, 1_000 * SCALE).unwrap();
        m.deposit_collateral(alice, 1_000 * SCALE).unwrap();

        // Off-mark fill exploit: Bob posts ask @ $200,000 while mark = $100,000.
        // Alice ($10k equity) tries to buy 1 BTC @ $200k -> would lose $100k instantly -> REJECTED!
        m.place_order(
            bob,
            Side::Sell,
            200_000 * SCALE as u64,
            1 * SCALE as u64,
            TimeInForce::Gtc,
            false,
        )
        .unwrap();
        assert!(m
            .place_order(
                alice,
                Side::Buy,
                200_000 * SCALE as u64,
                1 * SCALE as u64,
                TimeInForce::Ioc,
                false,
            )
            .is_err());
        m.check_solvency_invariant().unwrap();
    }

    #[test]
    fn reduce_only_aggregate_cap_and_max_open_orders_atomic_rejection() {
        let mut m = PerpMarket::new(btc_perp_params(), 100 * SCALE as u64).unwrap();
        let alice = [0x31u8; 32];
        let bob = [0x32u8; 32];
        m.deposit_collateral(alice, 100_000 * SCALE).unwrap();
        m.deposit_collateral(bob, 100_000 * SCALE).unwrap();

        let p = 100 * SCALE as u64;
        // Alice opens +1.0 BTC long
        m.place_order(bob, Side::Sell, p, 1 * SCALE as u64, TimeInForce::Gtc, false)
            .unwrap();
        m.place_order(alice, Side::Buy, p, 1 * SCALE as u64, TimeInForce::Ioc, false)
            .unwrap();

        // Alice rests 0.6 BTC reduce_only Sell -> OK; another 0.4 BTC -> OK; +0.01 BTC -> REJECTED!
        m.place_order(alice, Side::Sell, p + 10_000_000, 60_000_000, TimeInForce::Gtc, true)
            .unwrap();
        m.place_order(alice, Side::Sell, p + 20_000_000, 40_000_000, TimeInForce::Gtc, true)
            .unwrap();
        assert!(m
            .place_order(alice, Side::Sell, p + 30_000_000, 1_000_000, TimeInForce::Gtc, true)
            .is_err());

        // Fill up Bob's open order slots to MAX_OPEN_ORDERS_PER_ACCOUNT = 64
        for i in 0..MAX_OPEN_ORDERS_PER_ACCOUNT {
            m.place_order(
                bob,
                Side::Sell,
                p + ((i as u64 + 1) * 10_000_000),
                1_000_000,
                TimeInForce::Gtc,
                false,
            )
            .unwrap();
        }
        let fills_before = m.total_fills;
        // A 65th GTC order that WOULD cross Alice's ask/bid must fail atomically with zero fills!
        m.place_order(alice, Side::Buy, p - 10_000_000, 1_000_000, TimeInForce::Gtc, false)
            .unwrap();
        assert!(m
            .place_order(bob, Side::Sell, p - 10_000_000, 2_000_000, TimeInForce::Gtc, false)
            .is_err());
        assert_eq!(m.total_fills, fills_before);
        m.check_solvency_invariant().unwrap();
    }

    #[test]
    fn liquidation_cancels_resting_orders_and_protects_backstop_account() {
        let mut m = PerpMarket::new(btc_perp_params(), 100_000 * SCALE as u64).unwrap();
        let alice = [0x11u8; 32];
        let bob = [0x22u8; 32];
        m.deposit_collateral(alice, 10_000 * SCALE).unwrap();
        m.deposit_collateral(bob, 50_000 * SCALE).unwrap();
        m.fund_insurance(10_000 * SCALE).unwrap();

        // External calls on INSURANCE_BACKSTOP_ACCOUNT must be rejected
        assert!(m.deposit_collateral(INSURANCE_BACKSTOP_ACCOUNT, 100).is_err());
        assert!(m.withdraw_collateral(INSURANCE_BACKSTOP_ACCOUNT, 1).is_err());
        assert!(m
            .place_order(
                INSURANCE_BACKSTOP_ACCOUNT,
                Side::Buy,
                100_000 * SCALE as u64,
                1_000_000,
                TimeInForce::Gtc,
                false
            )
            .is_err());

        m.place_order(bob, Side::Sell, 100_000 * SCALE as u64, SCALE as u64, TimeInForce::Gtc, false)
            .unwrap();
        m.place_order(alice, Side::Buy, 100_000 * SCALE as u64, SCALE as u64, TimeInForce::Ioc, false)
            .unwrap();
        // Alice rests a reduce-only exit ask while open
        m.place_order(alice, Side::Sell, 110_000 * SCALE as u64, SCALE as u64, TimeInForce::Gtc, true)
            .unwrap();
        assert_eq!(m.accounts[&alice].open_order_count, 1);

        // Price drops to $94,000 -> Alice equity = $4,000 < 5% maintenance ($4,700) -> liquidatable!
        m.update_mark_price(94_000 * SCALE as u64).unwrap();
        assert!(m.liquidate_if_underwater(alice).unwrap());
        assert_eq!(m.accounts[&alice].position_size, 0);
        assert_eq!(m.accounts[&alice].collateral, 0);
        // Resting orders of liquidated account MUST be cancelled!
        assert_eq!(m.accounts[&alice].open_order_count, 0);
        assert!(m.best_ask().is_none());
        // External withdrawal from backstop remains blocked even after collateral transfer
        assert!(m.withdraw_collateral(INSURANCE_BACKSTOP_ACCOUNT, 1).is_err());
        // Bob is healthy and cannot be liquidated
        assert!(!m.liquidate_if_underwater(bob).unwrap());
        m.check_solvency_invariant().unwrap();
    }

    #[test]
    fn under_margined_maker_order_is_evicted_at_fill_time() {
        let mut m = PerpMarket::new(btc_perp_params(), 100_000 * SCALE as u64).unwrap();
        let maker = [0x41u8; 32];
        let taker = [0x42u8; 32];
        m.deposit_collateral(maker, 10_000 * SCALE).unwrap();
        m.deposit_collateral(taker, 100_000 * SCALE).unwrap();

        // Maker rests 1.0 BTC bid @ $100k
        m.place_order(maker, Side::Buy, 100_000 * SCALE as u64, SCALE as u64, TimeInForce::Gtc, false)
            .unwrap();
        // Mark crashes to $80k -> filling @ $100k would put maker at -$10k equity!
        m.update_mark_price(80_000 * SCALE as u64).unwrap();
        let (_, fills) = m
            .place_order(taker, Side::Sell, 80_000 * SCALE as u64, SCALE as u64, TimeInForce::Ioc, false)
            .unwrap();
        assert!(fills.is_empty());
        assert_eq!(m.accounts[&maker].open_order_count, 0);
        assert!(m.best_bid().is_none());
        m.check_solvency_invariant().unwrap();
    }

    #[test]
    fn overflow_and_session_key_security_guards() {
        let mut m = PerpMarket::new(btc_perp_params(), 100 * SCALE as u64).unwrap();
        let alice = [0x51u8; 32];
        let mallory = [0x52u8; 32];
        m.deposit_collateral(alice, 1_000 * SCALE).unwrap();

        // Oversized order (> i64::MAX) rejected without truncation/wrap
        assert!(m
            .place_order(alice, Side::Buy, 100 * SCALE as u64, u64::MAX, TimeInForce::Ioc, false)
            .is_err());
        // Extreme withdrawal amount rejected without underflow wrap
        assert!(m.withdraw_collateral(alice, i128::MAX).is_err());
        // Extreme funding rate rejected (including i64::MIN!)
        assert!(m.apply_funding(i64::MIN).is_err());
        assert!(m.apply_funding(MAX_FUNDING_RATE_BPS + 1).is_err());

        // Session key guards: owner exclusivity, monotonic revocation, notional > 0, no backstop
        let mut reg = SessionKeyRegistry::default();
        let sess_key = [0x99u8; 32];
        assert!(reg.authorize(INSURANCE_BACKSTOP_ACCOUNT, sess_key, 100, 2_000).is_err());
        reg.authorize(alice, sess_key, 50_000 * SCALE, 2_000_000_000)
            .unwrap();
        // Zero / negative notional rejected
        assert!(reg.verify_trade_permission(&sess_key, 0, 1_900_000_000).is_err());
        assert!(reg.verify_trade_permission(&sess_key, -1, 1_900_000_000).is_err());
        // Mallory cannot overwrite Alice's session key
        assert!(reg
            .authorize(mallory, sess_key, 50_000 * SCALE, 2_000_000_000)
            .is_err());
        // Revocation is monotonic: even Alice cannot un-revoke a revoked key
        reg.revoke(alice, sess_key).unwrap();
        assert!(reg
            .authorize(alice, sess_key, 50_000 * SCALE, 2_000_000_000)
            .is_err());
        assert!(reg
            .verify_trade_permission(&sess_key, 10_000 * SCALE, 1_900_000_000)
            .is_err());
        assert!(reg.verify_withdraw_permission(&sess_key).is_err());
    }

    #[test]
    fn deterministic_fuzz_multi_trader_fills_flips_funding_and_liquidations_conserve_solvency() {
        let mut m = PerpMarket::new(btc_perp_params(), 1_000 * SCALE as u64).unwrap();
        let traders = [[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32], [5u8; 32]];
        m.fund_insurance(50_000 * SCALE).unwrap();
        for &t in &traders {
            m.deposit_collateral(t, 20_000 * SCALE).unwrap();
        }

        // Deterministic PRNG (xorshift64*) over 400 random market actions:
        // GTC/IOC orders across varied tick prices, flips, partial closes,
        // mark moves, funding ticks, cancellations, and liquidations.
        let mut rng: u64 = 0x5EED_CAFE_BABE_1234;
        let mut next = || {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };

        for step in 0..400u64 {
            let who = traders[(next() as usize) % traders.len()];
            let action = next() % 10;
            match action {
                0..=5 => {
                    let side = if next() % 2 == 0 { Side::Buy } else { Side::Sell };
                    let offset_ticks = (next() % 21) as i64 - 10; // ±$1.00 around mark
                    let px = ((m.mark_price as i64) + offset_ticks * 10_000_000)
                        .max(100 * SCALE as i64) as u64;
                    let sz = ((next() % 15) + 1) * 10_000_000; // 0.1 .. 1.5 BTC
                    let tif = if next() % 3 == 0 {
                        TimeInForce::Ioc
                    } else {
                        TimeInForce::Gtc
                    };
                    let _ = m.place_order(who, side, px, sz, tif, false);
                }
                6 => {
                    // Move mark price ±3%
                    let bps = ((next() % 61) as i64) - 30;
                    let new_mark = ((m.mark_price as i128 * (1000 + bps as i128)) / 1000)
                        .max(100 * SCALE) as u64;
                    let snapped = (new_mark / 10_000_000) * 10_000_000;
                    if snapped > 0 {
                        m.update_mark_price(snapped).unwrap();
                    }
                }
                7 => {
                    let rate = ((next() % 41) as i64) - 20;
                    m.apply_funding(rate).unwrap();
                }
                8 => {
                    for &t in &traders {
                        let _ = m.liquidate_if_underwater(t).unwrap();
                    }
                }
                _ => {
                    let _ = m.withdraw_collateral(who, 500 * SCALE);
                }
            }
            // Solvency + zero-sum open interest MUST hold after EVERY single step!
            m.check_solvency_invariant()
                .unwrap_or_else(|e| panic!("solvency broke at step {step}: {e}"));
        }
        assert!(m.total_fills > 10, "expected active matching in fuzz test");
        // Verify open_order_count matches live orderbook and order_index exactly.
        let book_orders: usize = m.bids.values().map(|q| q.len()).sum::<usize>()
            + m.asks.values().map(|q| q.len()).sum::<usize>();
        assert_eq!(book_orders, m.order_index.len());
        let sum_counts: usize = m.accounts.values().map(|a| a.open_order_count).sum();
        assert_eq!(sum_counts, book_orders);
    }
}
