//! t-of-n BIP-340 Schnorr mark-price oracle quorum verifier for Mastercoin Private Perps.
//!
//! Zero external dependencies: reuses `mastercoin-tx`'s BIP-340 Schnorr verification and
//! tagged hashing so oracle keys and signatures are directly compatible with Bitcoin
//! Taproot / DLC oracle keypairs (`mastercoin-escrow`).

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_tx::crypto::{
    tagged_hash, validate_compressed_pubkey, verify_bip340_schnorr, SecretKey,
};

use crate::BPS_DENOM;

/// BIP-340 tagged-hash domain separator for mark-price oracle attestations.
pub const ORACLE_ATTESTATION_TAG: &str = "mastercoin-perps-mark-v1";

/// Maximum authorized oracle pubkeys in a quorum configuration (DoS bound).
pub const MAX_ORACLE_QUORUM_SIZE: usize = 32;

/// Maximum timestamp spread (`max_ts - min_ts`) allowed across valid attestations in a single
/// oracle quorum batch (HIGH #3: defeats stale-attestation mix-and-match price yo-yo).
pub const MAX_ORACLE_BATCH_TS_SKEW_SECS: u64 = 30;

/// Maximum symbol length accepted in an attestation.
pub const MAX_MARKET_SYMBOL_LEN: usize = 64;

/// Maximum network tag length accepted for cross-network domain separation.
pub const MAX_NETWORK_TAG_LEN: usize = 32;

/// Default network tag when not overridden.
pub const DEFAULT_NETWORK_TAG: &str = "mainnet";

/// Default maximum age of an oracle attestation in seconds.
pub const DEFAULT_MAX_STALENESS_SECS: u64 = 120;

/// Default maximum allowed clock skew ahead of `now_unix` in seconds.
pub const DEFAULT_MAX_FUTURE_DRIFT_SECS: u64 = 15;

/// Default maximum spread across quorum prices in basis points (500 bps = 5.00%).
pub const DEFAULT_MAX_PRICE_SPREAD_BPS: u32 = 500;

/// Validate that a 32-byte BIP-340 x-only public key is non-zero, canonical (`< P`),
/// and lifts to a valid secp256k1 point on-curve (`[0x02 || pk]`).
pub fn validate_xonly_pubkey(pk: &[u8; 32]) -> Result<(), String> {
    if *pk == [0u8; 32] {
        return Err("x-only pubkey cannot be all-zero".to_string());
    }
    let mut comp = [0u8; 33];
    comp[0] = 0x02;
    comp[1..].copy_from_slice(pk);
    validate_compressed_pubkey(&comp)
        .map_err(|e| format!("invalid x-only secp256k1 pubkey: {e}"))
}

/// Validate a network/chain domain tag (`1..=32` visible ASCII bytes).
pub fn validate_network_tag(network_tag: &str) -> Result<(), String> {
    if network_tag.is_empty()
        || network_tag.len() > MAX_NETWORK_TAG_LEN
        || !network_tag.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("network_tag must be 1..=32 visible ASCII bytes".to_string());
    }
    Ok(())
}

/// Configuration for a `threshold`-of-`n` BIP-340 Schnorr oracle quorum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleQuorumConfig {
    pub network_tag: String,
    pub market_symbol: String,
    pub threshold: usize,
    /// Authorized 32-byte x-only BIP-340 public keys (must be unique and on-curve).
    pub authorized_pubkeys: Vec<[u8; 32]>,
    pub max_staleness_secs: u64,
    pub max_future_drift_secs: u64,
    pub max_price_spread_bps: u32,
}

impl OracleQuorumConfig {
    pub fn new(
        market_symbol: impl Into<String>,
        threshold: usize,
        authorized_pubkeys: Vec<[u8; 32]>,
    ) -> Result<Self, String> {
        Self::new_for_network(DEFAULT_NETWORK_TAG, market_symbol, threshold, authorized_pubkeys)
    }

    pub fn new_for_network(
        network_tag: impl Into<String>,
        market_symbol: impl Into<String>,
        threshold: usize,
        authorized_pubkeys: Vec<[u8; 32]>,
    ) -> Result<Self, String> {
        let cfg = Self {
            network_tag: network_tag.into(),
            market_symbol: market_symbol.into(),
            threshold,
            authorized_pubkeys,
            max_staleness_secs: DEFAULT_MAX_STALENESS_SECS,
            max_future_drift_secs: DEFAULT_MAX_FUTURE_DRIFT_SECS,
            max_price_spread_bps: DEFAULT_MAX_PRICE_SPREAD_BPS,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_network_tag(&self.network_tag)?;
        if self.market_symbol.is_empty() || self.market_symbol.len() > MAX_MARKET_SYMBOL_LEN {
            return Err("oracle market_symbol must be 1..=64 bytes".to_string());
        }
        if self.authorized_pubkeys.is_empty() {
            return Err("oracle quorum must have at least 1 authorized pubkey".to_string());
        }
        if self.authorized_pubkeys.len() > MAX_ORACLE_QUORUM_SIZE {
            return Err(format!(
                "oracle quorum exceeds max size ({MAX_ORACLE_QUORUM_SIZE})"
            ));
        }
        if self.threshold == 0 || self.threshold > self.authorized_pubkeys.len() {
            return Err("oracle threshold must be in 1..=authorized_pubkeys.len()".to_string());
        }
        if self.max_price_spread_bps > 10_000 {
            return Err("max_price_spread_bps must be <= 10000".to_string());
        }
        let mut seen = BTreeSet::new();
        for pk in &self.authorized_pubkeys {
            validate_xonly_pubkey(pk)?;
            if !seen.insert(*pk) {
                return Err("duplicate pubkey in oracle quorum config".to_string());
            }
        }
        Ok(())
    }
}

/// A single oracle's signed mark-price attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OraclePriceAttestation {
    /// 32-byte x-only BIP-340 public key of the attesting oracle.
    pub oracle_pubkey: [u8; 32],
    /// Market symbol (must match `OracleQuorumConfig::market_symbol`).
    pub market_symbol: String,
    /// Mark price in 1e8 fixed-point quote units (`SCALE`). Must be > 0.
    pub mark_price: u64,
    /// Unix timestamp (seconds) when the price was observed.
    pub timestamp_unix: u64,
    /// 64-byte BIP-340 Schnorr signature over `oracle_attestation_digest(...)`.
    pub signature: [u8; 64],
}

/// Canonical domain-separated 32-byte digest signed by each oracle:
/// `tagged_hash("mastercoin-perps-mark-v1", net_len_u32_be || net_bytes || symbol_len_u32_be || symbol_bytes || mark_price_u64_be || timestamp_unix_u64_be)`.
pub fn oracle_attestation_digest(
    network_tag: &str,
    market_symbol: &str,
    mark_price: u64,
    timestamp_unix: u64,
) -> [u8; 32] {
    let net = network_tag.as_bytes();
    let sym = market_symbol.as_bytes();
    let mut pre = Vec::with_capacity(4 + net.len() + 4 + sym.len() + 16);
    pre.extend_from_slice(&(net.len() as u32).to_be_bytes());
    pre.extend_from_slice(net);
    pre.extend_from_slice(&(sym.len() as u32).to_be_bytes());
    pre.extend_from_slice(sym);
    pre.extend_from_slice(&mark_price.to_be_bytes());
    pre.extend_from_slice(&timestamp_unix.to_be_bytes());
    tagged_hash(ORACLE_ATTESTATION_TAG, &pre)
}

/// Sign a mark-price attestation using a secp256k1 `SecretKey` (BIP-340 Schnorr).
pub fn sign_oracle_attestation(
    sk: &SecretKey,
    network_tag: &str,
    market_symbol: &str,
    mark_price: u64,
    timestamp_unix: u64,
) -> Result<OraclePriceAttestation, String> {
    validate_network_tag(network_tag)?;
    if market_symbol.is_empty() || market_symbol.len() > MAX_MARKET_SYMBOL_LEN {
        return Err("market_symbol must be 1..=64 bytes".to_string());
    }
    if mark_price == 0 {
        return Err("mark_price must be > 0".to_string());
    }
    if timestamp_unix == 0 {
        return Err("timestamp_unix must be > 0".to_string());
    }
    let digest = oracle_attestation_digest(network_tag, market_symbol, mark_price, timestamp_unix);
    let signature = sk.sign_bip340(&digest)?;
    Ok(OraclePriceAttestation {
        oracle_pubkey: sk.xonly_pubkey(),
        market_symbol: market_symbol.to_string(),
        mark_price,
        timestamp_unix,
        signature,
    })
}

/// Result of a verified t-of-n oracle quorum update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOracleUpdate {
    pub median_mark_price: u64,
    pub quorum_timestamp_unix: u64,
    pub valid_signers: Vec<[u8; 32]>,
}

/// Stateful t-of-n Schnorr oracle quorum verifier with monotonic timestamp replay protection.
#[derive(Debug, Clone)]
pub struct OracleQuorumVerifier {
    pub config: OracleQuorumConfig,
    pub last_accepted_timestamp: u64,
    /// Per-oracle highest accepted attestation timestamp (HIGH #3: defeats cross-batch
    /// stale-attestation replay and mix-and-match price yo-yo attacks).
    pub last_signer_timestamps: BTreeMap<[u8; 32], u64>,
}

impl OracleQuorumVerifier {
    pub fn new(config: OracleQuorumConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            config,
            last_accepted_timestamp: 0,
            last_signer_timestamps: BTreeMap::new(),
        })
    }

    /// Verify a batch of oracle attestations against the t-of-n quorum rules and return
    /// the aggregated median mark price if valid.
    ///
    /// Security invariants enforced:
    /// 1. Batch length bounded to `MAX_ORACLE_QUORUM_SIZE`.
    /// 2. Duplicate oracle pubkeys within a batch are rejected (no single-oracle replay amplification).
    /// 3. Every valid attestation must be from an authorized pubkey, match `market_symbol`,
    ///    have `mark_price > 0`, lie within `[now - max_staleness, now + max_future_drift]`,
    ///    be strictly newer than that signer's last accepted attestation (`ts > last_signer_ts`),
    ///    and pass strict BIP-340 Schnorr verification.
    /// 4. At least `threshold` valid distinct oracle signatures are required.
    /// 5. Price spread `(max - min) / min` across valid attestations must be `<= max_price_spread_bps`.
    /// 6. Batch timestamp skew `max_ts - min_ts` must be `<= MAX_ORACLE_BATCH_TS_SKEW_SECS`,
    ///    and median quorum timestamp must strictly advance (`> last_accepted_timestamp`).
    pub fn verify_and_aggregate(
        &mut self,
        attestations: &[OraclePriceAttestation],
        now_unix: u64,
    ) -> Result<VerifiedOracleUpdate, String> {
        self.config.validate()?;
        if attestations.is_empty() {
            return Err("attestations batch cannot be empty".to_string());
        }
        if attestations.len() > MAX_ORACLE_QUORUM_SIZE {
            return Err(format!(
                "attestations batch exceeds maximum bound ({MAX_ORACLE_QUORUM_SIZE})"
            ));
        }

        let auth_set: BTreeSet<[u8; 32]> = self.config.authorized_pubkeys.iter().copied().collect();
        let mut seen_signers = BTreeSet::new();
        let mut valid_prices: Vec<u64> = Vec::new();
        let mut valid_timestamps: Vec<u64> = Vec::new();
        let mut valid_signer_ts: Vec<([u8; 32], u64)> = Vec::new();
        let mut replay_rejected = 0usize;

        for att in attestations {
            if !seen_signers.insert(att.oracle_pubkey) {
                return Err("duplicate oracle_pubkey in attestation batch".to_string());
            }
            if !auth_set.contains(&att.oracle_pubkey) {
                continue;
            }
            if att.market_symbol != self.config.market_symbol {
                continue;
            }
            if att.mark_price == 0 || att.timestamp_unix == 0 {
                continue;
            }
            // Per-oracle monotonic timestamp check: prevents replaying an old attestation
            // paired with fresher signers to yo-yo mark price across batches.
            if let Some(&prev_ts) = self.last_signer_timestamps.get(&att.oracle_pubkey) {
                if att.timestamp_unix <= prev_ts {
                    replay_rejected += 1;
                    continue;
                }
            }
            let min_ts = now_unix.saturating_sub(self.config.max_staleness_secs);
            let max_ts = now_unix.saturating_add(self.config.max_future_drift_secs);
            if att.timestamp_unix < min_ts || att.timestamp_unix > max_ts {
                continue;
            }
            let digest = oracle_attestation_digest(
                &self.config.network_tag,
                &att.market_symbol,
                att.mark_price,
                att.timestamp_unix,
            );
            let ok = verify_bip340_schnorr(&att.oracle_pubkey, &digest, &att.signature)
                .unwrap_or(false);
            if !ok {
                continue;
            }
            valid_prices.push(att.mark_price);
            valid_timestamps.push(att.timestamp_unix);
            valid_signer_ts.push((att.oracle_pubkey, att.timestamp_unix));
        }

        if valid_prices.len() < self.config.threshold {
            if replay_rejected > 0 {
                return Err(format!(
                    "oracle quorum not met (per-signer rollback/replay rejected {replay_rejected}): got {} valid attestations, need {}",
                    valid_prices.len(),
                    self.config.threshold
                ));
            }
            return Err(format!(
                "oracle quorum not met: got {} valid attestations, need {}",
                valid_prices.len(),
                self.config.threshold
            ));
        }

        valid_prices.sort_unstable();
        valid_timestamps.sort_unstable();

        let min_batch_ts = *valid_timestamps.first().unwrap();
        let max_batch_ts = *valid_timestamps.last().unwrap();
        if max_batch_ts.saturating_sub(min_batch_ts) > MAX_ORACLE_BATCH_TS_SKEW_SECS {
            return Err(format!(
                "oracle batch timestamp skew ({}s) exceeds max ({MAX_ORACLE_BATCH_TS_SKEW_SECS}s)",
                max_batch_ts.saturating_sub(min_batch_ts)
            ));
        }

        let min_p = *valid_prices.first().unwrap();
        let max_p = *valid_prices.last().unwrap();
        let spread_num = (max_p as u128)
            .checked_sub(min_p as u128)
            .unwrap()
            .checked_mul(BPS_DENOM as u128)
            .ok_or_else(|| "oracle spread overflow".to_string())?;
        let spread_limit = (min_p as u128)
            .checked_mul(self.config.max_price_spread_bps as u128)
            .ok_or_else(|| "oracle spread limit overflow".to_string())?;
        if spread_num > spread_limit {
            return Err(format!(
                "oracle price spread exceeds max_price_spread_bps ({})",
                self.config.max_price_spread_bps
            ));
        }

        let median_mark_price = median_u64(&valid_prices);
        let quorum_timestamp_unix = median_u64(&valid_timestamps);

        if self.last_accepted_timestamp > 0
            && quorum_timestamp_unix <= self.last_accepted_timestamp
        {
            return Err(format!(
                "oracle quorum timestamp rollback/replay rejected ({quorum_timestamp_unix} <= {})",
                self.last_accepted_timestamp
            ));
        }

        self.last_accepted_timestamp = quorum_timestamp_unix;
        let mut valid_signers = Vec::with_capacity(valid_signer_ts.len());
        for (pk, ts) in valid_signer_ts {
            self.last_signer_timestamps.insert(pk, ts);
            valid_signers.push(pk);
        }
        Ok(VerifiedOracleUpdate {
            median_mark_price,
            quorum_timestamp_unix,
            valid_signers,
        })
    }
}

fn median_u64(sorted: &[u64]) -> u64 {
    let n = sorted.len();
    debug_assert!(n > 0);
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        let lo = sorted[n / 2 - 1] as u128;
        let hi = sorted[n / 2] as u128;
        ((lo + hi) / 2) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::Network;

    fn test_oracle_key(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        bytes[0] = 0x42;
        SecretKey::from_bytes(bytes, Network::Mainnet).expect("valid test key")
    }

    #[test]
    fn oracle_quorum_verifies_2_of_3_and_blocks_adversarial_inputs() {
        let k1 = test_oracle_key(1);
        let k2 = test_oracle_key(2);
        let k3 = test_oracle_key(3);
        let rogue = test_oracle_key(99);

        let cfg = OracleQuorumConfig::new(
            "BTC-USD-PERP",
            2,
            vec![k1.xonly_pubkey(), k2.xonly_pubkey(), k3.xonly_pubkey()],
        )
        .expect("valid quorum");
        let mut verifier = OracleQuorumVerifier::new(cfg).expect("verifier");

        let now = 1_766_800_000u64;
        let a1 = sign_oracle_attestation(
            &k1,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            100_000 * 100_000_000,
            now - 5,
        )
        .expect("sign 1");
        let a2 = sign_oracle_attestation(
            &k2,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            100_200 * 100_000_000,
            now - 2,
        )
        .expect("sign 2");
        let a3 = sign_oracle_attestation(
            &k3,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            100_400 * 100_000_000,
            now - 1,
        )
        .expect("sign 3");

        // 1. Valid 3-of-3 quorum -> exact median 100_200 * 1e8.
        let upd = verifier
            .verify_and_aggregate(&[a1.clone(), a2.clone(), a3.clone()], now)
            .expect("3-of-3 should pass");
        assert_eq!(upd.median_mark_price, 100_200 * 100_000_000);
        assert_eq!(upd.quorum_timestamp_unix, now - 2);
        assert_eq!(upd.valid_signers.len(), 3);

        // 2. Duplicate signer replay in same batch MUST be rejected.
        let dup_err = verifier
            .verify_and_aggregate(&[a1.clone(), a1.clone()], now)
            .unwrap_err();
        assert!(dup_err.contains("duplicate"), "got: {dup_err}");

        // 3. Unauthorized rogue signer + 1 valid signer < threshold 2 MUST fail.
        let a_rogue = sign_oracle_attestation(
            &rogue,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            100_100 * 100_000_000,
            now,
        )
        .expect("sign rogue");
        let rogue_err = verifier
            .verify_and_aggregate(&[a1.clone(), a_rogue], now)
            .unwrap_err();
        assert!(rogue_err.contains("quorum not met"), "got: {rogue_err}");

        // 4. Tampered price on a valid signature MUST fail verification.
        let mut tampered = a2.clone();
        tampered.mark_price += 1;
        let tamper_err = verifier
            .verify_and_aggregate(&[a1.clone(), tampered], now)
            .unwrap_err();
        assert!(tamper_err.contains("quorum not met"), "got: {tamper_err}");

        // 5. Stale attestations beyond max_staleness_secs MUST fail.
        let stale_err = verifier
            .verify_and_aggregate(&[a1.clone(), a2.clone()], now + 500)
            .unwrap_err();
        assert!(stale_err.contains("quorum not met"), "got: {stale_err}");

        // 6. Excessive price spread (> 500 bps) MUST be rejected.
        let now2 = now + 10;
        let b1 = sign_oracle_attestation(
            &k1,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            100_000 * 100_000_000,
            now2,
        )
        .expect("b1");
        let b2 = sign_oracle_attestation(
            &k2,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            110_000 * 100_000_000,
            now2,
        )
        .expect("b2");
        let spread_err = verifier
            .verify_and_aggregate(&[b1, b2], now2)
            .unwrap_err();
        assert!(spread_err.contains("spread"), "got: {spread_err}");

        // 7. Monotonic timestamp rollback AND same-timestamp oscillation MUST be rejected (B3).
        let old1 = sign_oracle_attestation(
            &k1,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            100_100 * 100_000_000,
            now - 10,
        )
        .expect("old1");
        let old2 = sign_oracle_attestation(
            &k2,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            100_150 * 100_000_000,
            now - 10,
        )
        .expect("old2");
        let rollback_err = verifier
            .verify_and_aggregate(&[old1, old2], now)
            .unwrap_err();
        assert!(rollback_err.contains("rollback"), "got: {rollback_err}");

        // Same-timestamp subset replay ({a1, a3} has median ts == now - 3? Pick exact ts == now - 2):
        let same1 = sign_oracle_attestation(
            &k1,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            100_000 * 100_000_000,
            now - 2,
        )
        .unwrap();
        let same2 = sign_oracle_attestation(
            &k2,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            100_500 * 100_000_000,
            now - 2,
        )
        .unwrap();
        let same_err = verifier
            .verify_and_aggregate(&[same1, same2], now)
            .unwrap_err();
        assert!(same_err.contains("rollback/replay"), "B3 same-ts: {same_err}");

        // 8. Even-count (2-of-3) valid quorum advances timestamp strictly.
        let c1 = sign_oracle_attestation(
            &k1,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            101_000 * 100_000_000,
            now2,
        )
        .expect("c1");
        let c2 = sign_oracle_attestation(
            &k2,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            101_200 * 100_000_000,
            now2,
        )
        .expect("c2");
        let upd2 = verifier
            .verify_and_aggregate(&[c1, c2], now2)
            .expect("2-of-3 should pass");
        assert_eq!(upd2.median_mark_price, 101_100 * 100_000_000);
        assert_eq!(upd2.quorum_timestamp_unix, now2);

        // 9. B3: Cross-network attestation replay (testnet sigs on mainnet verifier) MUST fail.
        let tn1 = sign_oracle_attestation(
            &k1,
            "testnet",
            "BTC-USD-PERP",
            101_000 * 100_000_000,
            now2 + 5,
        )
        .unwrap();
        let tn2 = sign_oracle_attestation(
            &k2,
            "testnet",
            "BTC-USD-PERP",
            101_000 * 100_000_000,
            now2 + 5,
        )
        .unwrap();
        assert!(verifier
            .verify_and_aggregate(&[tn1, tn2], now2 + 5)
            .is_err());

        // 10. B3: Off-curve / non-canonical x-only pubkey rejected by OracleQuorumConfig::validate.
        let off_curve = [0xFFu8; 32]; // >= P
        assert!(OracleQuorumConfig::new("BTC-USD-PERP", 1, vec![off_curve]).is_err());

        // 11. B3: Mutated verifier.config (threshold=0) is re-validated and rejected.
        verifier.config.threshold = 0;
        let d1 = sign_oracle_attestation(
            &k1,
            DEFAULT_NETWORK_TAG,
            "BTC-USD-PERP",
            101_000 * 100_000_000,
            now2 + 10,
        )
        .unwrap();
        assert!(verifier.verify_and_aggregate(&[d1], now2 + 10).is_err());
    }
}
