//! Exodus crowdsale, Dev MSC vesting, and the classic BTC DEx (Types 20/22).
//!
//! Mirrors `src/omnicore/omnicore.cpp` (`HandleExodusPurchase`,
//! `calculate_and_update_devmsc`) and `src/omnicore/dex.cpp`.

use mastercoin_wire::Network;

use crate::state::OmniState;

pub const PROPERTY_MSC: u32 = 1;
pub const PROPERTY_TMSC: u32 = 2;
pub const FEATURE_CLASS_C: u16 = 1;
pub const FEATURE_METADEX: u16 = 2;
pub const FEATURE_GRANTEFFECTS: u16 = 4;
pub const FEATURE_DEXMATH: u16 = 5;
pub const FEATURE_TRADEALLPAIRS: u16 = 8;
pub const FEATURE_FREEDEX: u16 = 15;
pub const FEATURE_AMOUNTBOUNDS: u16 = 21;
pub const FEATURE_SAVINGS: u16 = 23;
pub const FEATURE_RATELIMIT: u16 = 24;

const EXODUS_END_SECS: u64 = 1_377_993_874;
const SECONDS_IN_ONE_YEAR: f64 = 31_556_926.0;
const ALL_DEV_MSC: f64 = 5_631_623_576_222.0;
const EXODUS_REWARD: f64 = 100.0;
const EXODUS_DEADLINE: i64 = 1_377_993_600;
const MAINNET_GENESIS: u32 = 249_498;
const MAINNET_LAST_EXODUS: u32 = 255_365;
const MAINNET_DEX_BLOCK: u32 = 290_630;
const TESTNET_GENESIS: u32 = 263_000;
const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

const EXODUS_MAINNET: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const EXODUS_TESTNET: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
const CROWDSALE_MONEYMAN: &str = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP";
const MONEYMAN_REGTEST: u32 = 101;
const MONEYMAN_TESTNET: u32 = 270_775;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexOffer {
    pub seller: String,
    pub property_id: u32,
    pub block_height: u32,
    pub amount_original: u64,
    pub btc_desired_original: u64,
    pub min_fee: u64,
    pub payment_window: u8,
    pub txid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexAccept {
    pub seller: String,
    pub buyer: String,
    pub property_id: u32,
    pub remaining: u64,
    pub accept_block: u32,
    pub payment_window: u8,
    pub offer_amount_original: u64,
    pub btc_desired_original: u64,
    pub offer_txid: String,
}

pub fn exodus_address(network: Network) -> &'static str {
    match network {
        Network::Mainnet => EXODUS_MAINNET,
        Network::Testnet | Network::Regtest => EXODUS_TESTNET,
    }
}

pub fn crowdsale_address(network: Network, height: u32) -> &'static str {
    match network {
        Network::Mainnet => EXODUS_MAINNET,
        Network::Regtest if height >= MONEYMAN_REGTEST => CROWDSALE_MONEYMAN,
        Network::Testnet if height >= MONEYMAN_TESTNET => CROWDSALE_MONEYMAN,
        Network::Testnet | Network::Regtest => EXODUS_TESTNET,
    }
}

fn default_feature_height(network: Network, feature_id: u16) -> Option<u32> {
    match network {
        Network::Mainnet => match feature_id {
            1 | 5 | 6 | 7 => Some(395_000),
            2 => Some(400_000),
            4 => Some(394_500),
            8 => Some(438_500),
            _ => None,
        },
        Network::Testnet => match feature_id {
            1 | 2 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 14 | 15 | 16 | 17 | 18 | 19 | 21 => Some(0),
            _ => None,
        },
        Network::Regtest => match feature_id {
            1 | 2 | 6 | 16 | 17 | 19 | 20 | 26 => Some(0),
            _ => None,
        },
    }
}

pub fn is_test_ecosystem_property(property_id: u32) -> bool {
    property_id == PROPERTY_TMSC || property_id >= 2_147_483_648
}

pub fn dex_allowed(network: Network, height: u32, property_id: u32) -> bool {
    // `IsTransactionTypeAllowed` exempts the test ecosystem (`rules.cpp`).
    if is_test_ecosystem_property(property_id) {
        return true;
    }
    match network {
        Network::Mainnet => height >= MAINNET_DEX_BLOCK,
        Network::Testnet | Network::Regtest => true,
    }
}

fn round_u64(v: f64) -> u64 {
    v.abs().round() as u64
}

pub fn calculate_devmsc(n_time: u64) -> u64 {
    if n_time < EXODUS_END_SECS {
        return 0;
    }
    let seconds_passed = (n_time - EXODUS_END_SECS) as f64;
    let years = seconds_passed / SECONDS_IN_ONE_YEAR;
    let part_available = 1.0 - 0.5f64.powf(years);
    round_u64(ALL_DEV_MSC * part_available)
}

fn exodus_window_open(network: Network, height: u32) -> bool {
    match network {
        Network::Mainnet => height >= MAINNET_GENESIS && height <= MAINNET_LAST_EXODUS,
        Network::Testnet => height >= TESTNET_GENESIS,
        Network::Regtest => height >= MONEYMAN_REGTEST,
    }
}

fn exodus_bonus(network: Network, block_time: u64) -> f64 {
    let bonus_per_week = if network == Network::Mainnet { 0.10 } else { 0.0 };
    let deadline_left = EXODUS_DEADLINE - block_time as i64;
    let seconds_per_week = 60.0 * 60.0 * 24.0 * 7.0;
    let bonus_pct = bonus_per_week * (deadline_left as f64) / seconds_per_week;
    1.0 + bonus_pct.max(0.0)
}

impl OmniState {
    pub fn feature_active(&self, feature_id: u16, height: u32) -> bool {
        if self.deactivated_features.contains(&feature_id) {
            return false;
        }
        if self.activated_features.contains(&feature_id) {
            return true;
        }
        default_feature_height(self.network, feature_id).is_some_and(|h| height >= h)
    }

    pub fn apply_pending_activations(&mut self, height: u32) {
        let due: Vec<u16> = self
            .pending_activations
            .iter()
            .filter_map(|(&feat, &act_h)| if act_h <= height { Some(feat) } else { None })
            .collect();
        for feat in due {
            self.pending_activations.remove(&feat);
            self.deactivated_features.remove(&feat);
            self.activated_features.insert(feat);
        }
    }

    pub fn credit_exodus_purchase(
        &mut self,
        sender: &str,
        invested_sats: u64,
        height: u32,
        block_time: u64,
    ) {
        if invested_sats == 0 || !exodus_window_open(self.network, height) {
            return;
        }
        let bonus = exodus_bonus(self.network, block_time);
        let generated = (EXODUS_REWARD * invested_sats as f64 * bonus).round() as u64;
        if generated == 0 {
            return;
        }
        self.credit_balance(sender, PROPERTY_MSC, generated);
        self.credit_balance(sender, PROPERTY_TMSC, generated);
        if let Some(p) = self.properties.get_mut(&PROPERTY_MSC) {
            p.total_tokens = p.total_tokens.saturating_add(generated);
        }
        if let Some(p) = self.properties.get_mut(&PROPERTY_TMSC) {
            p.total_tokens = p.total_tokens.saturating_add(generated);
        }
    }

    pub fn update_devmsc(&mut self, block_time: u64) {
        if block_time < EXODUS_END_SECS {
            return;
        }
        let devmsc = calculate_devmsc(block_time);
        if devmsc < self.exodus_prev {
            return;
        }
        let delta = devmsc - self.exodus_prev;
        if delta == 0 {
            return;
        }
        let exo = exodus_address(self.network).to_string();
        self.credit_balance(&exo, PROPERTY_MSC, delta);
        if let Some(p) = self.properties.get_mut(&PROPERTY_MSC) {
            p.total_tokens = p.total_tokens.saturating_add(delta);
        }
        self.exodus_prev = devmsc;
    }

    pub fn expire_dex_accepts(&mut self, height: u32) {
        let expired: Vec<(String, String, u32)> = self
            .dex_accepts
            .values()
            .filter(|a| height.saturating_sub(a.accept_block) >= a.payment_window as u32)
            .map(|a| (a.buyer.clone(), a.seller.clone(), a.property_id))
            .collect();
        for (buyer, seller, pid) in expired {
            self.destroy_dex_accept(&buyer, &seller, pid);
        }
    }

    fn credit_balance(&mut self, address: &str, property_id: u32, amount: u64) {
        if amount == 0 {
            return;
        }
        let key = (address.to_string(), property_id);
        let cur = self.balances.get(&key).copied().unwrap_or(0);
        self.balances.insert(key, cur.saturating_add(amount));
    }

    fn debit_balance(&mut self, address: &str, property_id: u32, amount: u64) -> Result<(), String> {
        let key = (address.to_string(), property_id);
        let cur = self.balances.get(&key).copied().unwrap_or(0);
        if cur < amount {
            return Err("insufficient balance".to_string());
        }
        let next = cur - amount;
        if next == 0 {
            self.balances.remove(&key);
        } else {
            self.balances.insert(key, next);
        }
        Ok(())
    }

    fn add_reserved(&mut self, address: &str, property_id: u32, amount: u64) {
        if amount == 0 {
            return;
        }
        let key = (address.to_string(), property_id);
        let cur = self.reserved.get(&key).copied().unwrap_or(0);
        self.reserved.insert(key, cur.saturating_add(amount));
    }

    fn sub_reserved(&mut self, address: &str, property_id: u32, amount: u64) -> Result<(), String> {
        let key = (address.to_string(), property_id);
        let cur = self.reserved.get(&key).copied().unwrap_or(0);
        if cur < amount {
            return Err("reserved underflow".to_string());
        }
        let next = cur - amount;
        if next == 0 {
            self.reserved.remove(&key);
        } else {
            self.reserved.insert(key, next);
        }
        Ok(())
    }

    fn offer_key(seller: &str, property_id: u32) -> (String, u32) {
        (seller.to_string(), property_id)
    }

    fn accept_key(seller: &str, buyer: &str, property_id: u32) -> (String, String, u32) {
        (seller.to_string(), buyer.to_string(), property_id)
    }

    fn seller_has_any_offer(&self, seller: &str) -> bool {
        self.dex_offers.keys().any(|(s, _)| s == seller)
    }

    fn reserved_for_offer(&self, seller: &str, property_id: u32) -> u64 {
        self.dex_sell_reserve
            .get(&(seller.to_string(), property_id))
            .copied()
            .unwrap_or(0)
    }

    fn add_sell_reserve(&mut self, seller: &str, property_id: u32, amount: u64) {
        if amount == 0 {
            return;
        }
        let key = (seller.to_string(), property_id);
        let cur = self.dex_sell_reserve.get(&key).copied().unwrap_or(0);
        self.dex_sell_reserve.insert(key, cur.saturating_add(amount));
        self.add_reserved(seller, property_id, amount);
    }

    fn sub_sell_reserve(&mut self, seller: &str, property_id: u32, amount: u64) -> Result<(), String> {
        let key = (seller.to_string(), property_id);
        let cur = self.dex_sell_reserve.get(&key).copied().unwrap_or(0);
        if cur < amount {
            return Err("sell reserve underflow".to_string());
        }
        let next = cur - amount;
        if next == 0 {
            self.dex_sell_reserve.remove(&key);
        } else {
            self.dex_sell_reserve.insert(key, next);
        }
        self.sub_reserved(seller, property_id, amount)
    }

    fn add_accept_reserve(&mut self, seller: &str, property_id: u32, amount: u64) {
        if amount == 0 {
            return;
        }
        let key = (seller.to_string(), property_id);
        let cur = self.dex_accept_reserve.get(&key).copied().unwrap_or(0);
        self.dex_accept_reserve
            .insert(key, cur.saturating_add(amount));
        self.add_reserved(seller, property_id, amount);
    }

    fn sub_accept_reserve(
        &mut self,
        seller: &str,
        property_id: u32,
        amount: u64,
    ) -> Result<(), String> {
        let key = (seller.to_string(), property_id);
        let cur = self.dex_accept_reserve.get(&key).copied().unwrap_or(0);
        if cur < amount {
            return Err("accept reserve underflow".to_string());
        }
        let next = cur - amount;
        if next == 0 {
            self.dex_accept_reserve.remove(&key);
        } else {
            self.dex_accept_reserve.insert(key, next);
        }
        self.sub_reserved(seller, property_id, amount)
    }

    pub fn apply_dex_sell(
        &mut self,
        txid: &str,
        sender: &str,
        height: u32,
        property_id: u32,
        amount_for_sale: u64,
        amount_desired: u64,
        time_limit: u8,
        min_fee: u64,
        sub_action: u8,
        version: u16,
    ) -> Result<(), String> {
        if !dex_allowed(self.network, height, property_id) {
            return Err("DEx not active at this height".to_string());
        }
        if amount_for_sale > MAX_INT_8_BYTES {
            return Err("DEx sell amount out of range".to_string());
        }
        if self.is_frozen(sender, property_id) {
            return Err("DEx seller is frozen".to_string());
        }
        if !self.properties.contains_key(&property_id) {
            return Err("DEx property does not exist".to_string());
        }
        if self
            .properties
            .get(&property_id)
            .map(|p| p.property_type == crate::state::PROPERTY_TYPE_NONFUNGIBLE)
            .unwrap_or(false)
        {
            return Err("DEx invalid for non-fungible properties".to_string());
        }
        if !self.feature_active(FEATURE_FREEDEX, height)
            && property_id != PROPERTY_MSC
            && property_id != PROPERTY_TMSC
        {
            return Err("DEx property must be MSC or TMSC before FreeDEx".to_string());
        }
        let creates_or_updates = if version == 0 {
            amount_for_sale != 0
        } else {
            sub_action == 1 || sub_action == 2
        };
        if creates_or_updates {
            self.check_savings_outbound_allowed(sender, height, "DexSell")?;
        }
        if creates_or_updates
            && self.feature_active(FEATURE_AMOUNTBOUNDS, height)
            && (amount_desired > MAX_INT_8_BYTES || min_fee > MAX_INT_8_BYTES)
        {
            return Err("DEx amount desired or minimum fee out of range".to_string());
        }

        let exists = self
            .dex_offers
            .contains_key(&Self::offer_key(sender, property_id));
        if version == 0 {
            if amount_for_sale != 0 {
                let update_delta = if exists {
                    let delta = self.dex_update_rate_limit_delta(
                        sender,
                        property_id,
                        amount_for_sale,
                        height,
                    );
                    if delta > 0 {
                        self.check_rate_limit(sender, property_id, delta, height)?;
                    }
                    self.destroy_dex_offer(sender, property_id)?;
                    Some(delta)
                } else {
                    None
                };
                self.create_dex_offer(
                    txid,
                    sender,
                    height,
                    property_id,
                    amount_for_sale,
                    amount_desired,
                    time_limit,
                    min_fee,
                    update_delta,
                )
            } else if exists {
                self.destroy_dex_offer(sender, property_id)
            } else {
                Err("no active sell offer to cancel".to_string())
            }
        } else if version == 1 {
            match sub_action {
                1 => {
                    if exists {
                        return Err("sell offer already exists".to_string());
                    }
                    self.create_dex_offer(
                        txid,
                        sender,
                        height,
                        property_id,
                        amount_for_sale,
                        amount_desired,
                        time_limit,
                        min_fee,
                        None,
                    )
                }
                2 => {
                    if !exists {
                        return Err("no active sell offer to update".to_string());
                    }
                    let delta = self.dex_update_rate_limit_delta(
                        sender,
                        property_id,
                        amount_for_sale,
                        height,
                    );
                    if delta > 0 {
                        self.check_rate_limit(sender, property_id, delta, height)?;
                    }
                    self.destroy_dex_offer(sender, property_id)?;
                    self.create_dex_offer(
                        txid,
                        sender,
                        height,
                        property_id,
                        amount_for_sale,
                        amount_desired,
                        time_limit,
                        min_fee,
                        Some(delta),
                    )
                }
                3 => {
                    if !exists {
                        return Err("no active sell offer to cancel".to_string());
                    }
                    self.destroy_dex_offer(sender, property_id)
                }
                _ => Err("invalid DEx sub-action".to_string()),
            }
        } else {
            Err("unsupported DEx version".to_string())
        }
    }

    fn dex_update_rate_limit_delta(
        &self,
        seller: &str,
        property_id: u32,
        amount_offered: u64,
        height: u32,
    ) -> u64 {
        let old_reserved = self.reserved_for_offer(seller, property_id);
        let avail_after_destroy = self
            .balance_of(seller, property_id)
            .saturating_add(old_reserved);
        let effective_new = if self.feature_active(FEATURE_DEXMATH, height) {
            amount_offered
        } else {
            amount_offered.min(avail_after_destroy)
        };
        effective_new.saturating_sub(old_reserved)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_dex_offer(
        &mut self,
        txid: &str,
        seller: &str,
        height: u32,
        property_id: u32,
        mut amount_offered: u64,
        mut amount_desired: u64,
        payment_window: u8,
        min_fee: u64,
        update_delta: Option<u64>,
    ) -> Result<(), String> {
        if payment_window == 0 || amount_desired == 0 {
            return Err("DEx offer missing payment window or desired amount".to_string());
        }
        if self
            .dex_offers
            .contains_key(&Self::offer_key(seller, property_id))
        {
            return Err("sell offer already exists".to_string());
        }
        if self.feature_active(FEATURE_FREEDEX, height) && self.seller_has_any_offer(seller) {
            return Err("seller already has an active DEx offer".to_string());
        }
        let available = self.balance_of(seller, property_id);
        let dexmath = self.feature_active(FEATURE_DEXMATH, height);
        if dexmath && amount_offered > available {
            return Err("insufficient balance for DEx offer".to_string());
        }
        if amount_offered > available {
            if amount_offered == 0 {
                return Err("DEx offer amount is zero".to_string());
            }
            let btc = amount_desired as f64 * available as f64 / amount_offered as f64;
            amount_desired = round_u64(btc);
            amount_offered = available;
        }
        if amount_offered == 0 {
            return Err("DEx offer amount is zero".to_string());
        }
        let rate_limit_debit = match update_delta {
            Some(delta) => delta,
            None => {
                self.check_rate_limit(seller, property_id, amount_offered, height)?;
                amount_offered
            }
        };
        self.debit_balance(seller, property_id, amount_offered)?;
        self.add_sell_reserve(seller, property_id, amount_offered);
        self.dex_offers.insert(
            Self::offer_key(seller, property_id),
            DexOffer {
                seller: seller.to_string(),
                property_id,
                block_height: height,
                amount_original: amount_offered,
                btc_desired_original: amount_desired,
                min_fee,
                payment_window,
                txid: txid.to_string(),
            },
        );
        self.record_rate_limit_spend(seller, property_id, rate_limit_debit, height);
        Ok(())
    }

    fn destroy_dex_offer(&mut self, seller: &str, property_id: u32) -> Result<(), String> {
        let key = Self::offer_key(seller, property_id);
        if !self.dex_offers.contains_key(&key) {
            return Err("sell offer does not exist".to_string());
        }
        let remaining = self.reserved_for_offer(seller, property_id);
        if remaining > 0 {
            self.sub_sell_reserve(seller, property_id, remaining)?;
            self.credit_balance(seller, property_id, remaining);
        }
        self.dex_offers.remove(&key);
        Ok(())
    }

    pub fn apply_dex_accept(
        &mut self,
        buyer: &str,
        seller: &str,
        height: u32,
        property_id: u32,
        amount: u64,
        fee_paid: u64,
    ) -> Result<(), String> {
        if !dex_allowed(self.network, height, property_id) {
            return Err("DEx not active at this height".to_string());
        }
        if seller.is_empty() {
            return Err("DEx accept missing seller reference".to_string());
        }
        if self.is_frozen(buyer, property_id) {
            return Err("DEx buyer is frozen".to_string());
        }
        if amount == 0 || amount > MAX_INT_8_BYTES {
            return Err("DEx accept amount is zero or out of range".to_string());
        }
        let offer = self
            .dex_offers
            .get(&Self::offer_key(seller, property_id))
            .cloned()
            .ok_or_else(|| "no matching sell offer".to_string())?;
        if self
            .dex_accepts
            .contains_key(&Self::accept_key(seller, buyer, property_id))
        {
            return Err("accept from this buyer already exists".to_string());
        }
        if fee_paid < offer.min_fee {
            return Err("DEx accept fee below offer minimum".to_string());
        }
        let remaining_for_sale = self.reserved_for_offer(seller, property_id);
        let reserved_amt = amount.min(remaining_for_sale);
        if reserved_amt == 0 {
            return Err("nothing left for sale".to_string());
        }
        self.sub_sell_reserve(seller, property_id, reserved_amt)?;
        self.add_accept_reserve(seller, property_id, reserved_amt);
        self.dex_accepts.insert(
            Self::accept_key(seller, buyer, property_id),
            DexAccept {
                seller: seller.to_string(),
                buyer: buyer.to_string(),
                property_id,
                remaining: reserved_amt,
                accept_block: height,
                payment_window: offer.payment_window,
                offer_amount_original: offer.amount_original,
                btc_desired_original: offer.btc_desired_original,
                offer_txid: offer.txid,
            },
        );
        Ok(())
    }

    fn destroy_dex_accept(&mut self, buyer: &str, seller: &str, property_id: u32) {
        let key = Self::accept_key(seller, buyer, property_id);
        let Some(accept) = self.dex_accepts.remove(&key) else {
            return;
        };
        if accept.remaining == 0 {
            return;
        }
        let offer_still_same = self
            .dex_offers
            .get(&Self::offer_key(seller, property_id))
            .map(|o| o.txid == accept.offer_txid)
            .unwrap_or(false);
        let _ = self.sub_accept_reserve(seller, property_id, accept.remaining);
        if offer_still_same {
            self.add_sell_reserve(seller, property_id, accept.remaining);
        } else {
            self.credit_balance(seller, property_id, accept.remaining);
        }
    }

    pub fn apply_dex_payment(
        &mut self,
        buyer: &str,
        seller: &str,
        amount_paid: u64,
        height: u32,
    ) -> Option<(u32, u64)> {
        if amount_paid == 0 {
            return None;
        }
        let property_id = if !self.feature_active(FEATURE_FREEDEX, height) {
            if self
                .dex_accepts
                .contains_key(&Self::accept_key(seller, buyer, PROPERTY_MSC))
            {
                PROPERTY_MSC
            } else if self
                .dex_accepts
                .contains_key(&Self::accept_key(seller, buyer, PROPERTY_TMSC))
            {
                PROPERTY_TMSC
            } else {
                return None;
            }
        } else {
            match self.dex_offers.keys().find(|(s, _)| s == seller) {
                Some((_, pid)) => *pid,
                None => return None,
            }
        };
        let key = Self::accept_key(seller, buyer, property_id);
        let Some(accept) = self.dex_accepts.get(&key).cloned() else {
            return None;
        };
        if accept.btc_desired_original == 0 {
            return None;
        }
        let mut purchased = if self.feature_active(FEATURE_DEXMATH, height) {
            let num = (amount_paid as u128) * (accept.offer_amount_original as u128);
            let den = accept.btc_desired_original as u128;
            let raw = num.div_ceil(den);
            if raw > MAX_INT_8_BYTES as u128 {
                return None;
            }
            raw as u64
        } else {
            let perc = amount_paid as f64 / accept.btc_desired_original as f64;
            round_u64(accept.offer_amount_original as f64 * perc)
        };
        if purchased > accept.remaining {
            purchased = accept.remaining;
        }
        if purchased == 0 {
            return None;
        }
        if self.sub_accept_reserve(seller, property_id, purchased).is_err() {
            return None;
        }
        self.credit_balance(buyer, property_id, purchased);
        if let Some(a) = self.dex_accepts.get_mut(&key) {
            a.remaining = a.remaining.saturating_sub(purchased);
            if a.remaining == 0 {
                self.dex_accepts.remove(&key);
                let sell_left = self.reserved_for_offer(seller, property_id);
                let accept_left: u64 = self
                    .dex_accepts
                    .values()
                    .filter(|x| x.seller == seller && x.property_id == property_id)
                    .map(|x| x.remaining)
                    .sum();
                if sell_left == 0 && accept_left == 0 {
                    self.dex_offers
                        .remove(&Self::offer_key(seller, property_id));
                }
            }
        }
        Some((property_id, purchased))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::Network;

    #[test]
    fn crowdsale_address_switches_on_regtest_101() {
        assert_eq!(
            crowdsale_address(Network::Regtest, 100),
            EXODUS_TESTNET
        );
        assert_eq!(
            crowdsale_address(Network::Regtest, 101),
            CROWDSALE_MONEYMAN
        );
    }

    #[test]
    fn one_btc_purchase_credits_100_msc_and_tmsc() {
        let mut st = OmniState::new(Network::Regtest);
        st.credit_exodus_purchase("buyer", 100_000_000, 111, 1_700_000_000);
        assert_eq!(st.balance_of("buyer", PROPERTY_MSC), 10_000_000_000);
        assert_eq!(st.balance_of("buyer", PROPERTY_TMSC), 10_000_000_000);
    }

    #[test]
    fn version_zero_dex_sell_creates_updates_and_cancels() {
        let mut st = OmniState::new(Network::Regtest);
        st.credit_exodus_purchase("seller", 100_000_000, 111, 1_700_000_000);
        st.apply_dex_sell("t1", "seller", 120, PROPERTY_MSC, 1_000_000_000, 50_000_000, 25, 1_000, 0, 0)
            .expect("v0 create");
        assert!(st.dex_offers.contains_key(&("seller".to_string(), PROPERTY_MSC)));
        st.apply_dex_sell("t2", "seller", 121, PROPERTY_MSC, 500_000_000, 25_000_000, 20, 1_000, 0, 0)
            .expect("v0 update");
        assert_eq!(
            st.dex_offers[&("seller".to_string(), PROPERTY_MSC)].amount_original,
            500_000_000
        );
        st.apply_dex_sell("t3", "seller", 122, PROPERTY_MSC, 0, 0, 0, 0, 0, 0)
            .expect("v0 cancel");
        assert!(!st.dex_offers.contains_key(&("seller".to_string(), PROPERTY_MSC)));
        assert_eq!(st.balance_of("seller", PROPERTY_MSC), 10_000_000_000);
    }

    #[test]
    fn failed_v1_update_leaves_offer_destroyed() {
        let mut st = OmniState::new(Network::Regtest);
        st.credit_exodus_purchase("seller", 100_000_000, 111, 1_700_000_000);
        st.apply_dex_sell("t1", "seller", 120, PROPERTY_MSC, 1_000_000_000, 50_000_000, 25, 1_000, 1, 1)
            .expect("v1 create");
        let err = st
            .apply_dex_sell("t2", "seller", 121, PROPERTY_MSC, 500_000_000, 0, 20, 1_000, 2, 1)
            .expect_err("update with zero desired must fail");
        assert!(err.contains("payment window") || err.contains("desired"));
        assert!(!st.dex_offers.contains_key(&("seller".to_string(), PROPERTY_MSC)));
        assert_eq!(st.balance_of("seller", PROPERTY_MSC), 10_000_000_000);
    }

    #[test]
    fn testnet_dexmath_and_freedex_default_on() {
        let st = OmniState::new(Network::Testnet);
        assert!(st.feature_active(FEATURE_DEXMATH, 0));
        assert!(st.feature_active(FEATURE_FREEDEX, 0));
        let main = OmniState::new(Network::Mainnet);
        assert!(!main.feature_active(FEATURE_DEXMATH, 394_999));
        assert!(main.feature_active(FEATURE_DEXMATH, 395_000));
        let reg = OmniState::new(Network::Regtest);
        assert!(reg.feature_active(FEATURE_METADEX, 0));
        assert!(!reg.feature_active(FEATURE_TRADEALLPAIRS, 0));
        assert!(main.feature_active(FEATURE_METADEX, 400_000));
        assert!(!main.feature_active(FEATURE_METADEX, 399_999));
        assert!(!reg.feature_active(18, 0));
        assert!(reg.feature_active(26, 0));
        assert!(!reg.feature_active(23, 0));
    }

    #[test]
    fn snapshot_reload_accepts_zero_desired_btc_offer() {
        let mut st = OmniState::new(Network::Regtest);
        st.credit_exodus_purchase("seller", 1, 111, 1_700_000_000);
        // 1 satoshi of MSC cannot buy a non-zero BTC amount after the pre-DEXMATH clamp.
        let tiny = st.balance_of("seller", PROPERTY_MSC);
        assert!(tiny > 0);
        st.apply_dex_sell(
            "t1",
            "seller",
            120,
            PROPERTY_MSC,
            tiny.saturating_mul(10),
            1,
            25,
            1_000,
            1,
            1,
        )
        .expect("clamped offer");
        let offer = &st.dex_offers[&("seller".to_string(), PROPERTY_MSC)];
        let snap = st.to_snapshot_bytes();
        let restored = OmniState::from_snapshot_bytes(&snap).expect("reload clamped offer");
        assert_eq!(
            restored.dex_offers[&("seller".to_string(), PROPERTY_MSC)].amount_original,
            offer.amount_original
        );
    }

    #[test]
    fn accept_rejects_amount_above_max_int() {
        let mut st = OmniState::new(Network::Regtest);
        st.credit_exodus_purchase("seller", 100_000_000, 111, 1_700_000_000);
        st.apply_dex_sell("t1", "seller", 120, PROPERTY_MSC, 1_000_000_000, 50_000_000, 25, 1_000, 1, 1)
            .unwrap();
        let err = st
            .apply_dex_accept("buyer", "seller", 121, PROPERTY_MSC, (i64::MAX as u64) + 1, 10_000)
            .expect_err("oversized accept");
        assert!(err.contains("out of range"));
    }
}
