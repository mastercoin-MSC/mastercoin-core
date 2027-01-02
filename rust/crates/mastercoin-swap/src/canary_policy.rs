//! Tiered mainnet safety gates and canary amount caps for Mastercoin atomic swaps.
//!
//! Ensures un-audited or journal-less rails remain physically blocked on
//! mainnet (`Tier3*`) while Tier 1 (`BTC/Omni/Shielded <-> XMR`) and Tier 2
//! (`BTC/XMR <-> EVM`) swaps can enforce strict per-swap canary caps,
//! confirmation floors, disk-journal persistence, active watchtower coverage,
//! pinned non-empty EVM bytecode hashes, single-hop routing, and zero protocol
//! fees (`protocol_fee_bps == 0`).

use crate::clearinghouse::{AtomicRoute, RailKind};
use crate::ln_leg::LightningNetwork;
use crate::swap_leg::SwapError;
use crate::utxo_htlc_leg::LegacyUtxoChain;
use crate::utxo_leg::UtxoChainParams;

/// `keccak256("")` — empty / EOA / undeployed EVM runtime bytecode hash.
pub const KECCAK256_EMPTY_CODE_HASH: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03,
    0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85,
    0xa4, 0x70,
];

// Hard upper safety ceilings that even custom operator configs cannot exceed.
pub const HARD_CEILING_BTC_SATS: u64 = 10_000_000; // 0.10 BTC
pub const HARD_CEILING_XMR_PICONERO: u64 = 50_000_000_000_000; // 50 XMR
pub const HARD_CEILING_EVM_STABLECOIN_6DEC: u128 = 10_000_000_000; // 10,000 USDT/USDC
pub const HARD_CEILING_EVM_ETH_WEI: u128 = 5_000_000_000_000_000_000; // 5 ETH
pub const HARD_CEILING_OMNI_UNITS: u64 = 1_000_000_000_000; // 10,000 8-dec units

/// Graduated mainnet launch tier for each swap rail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapRailTier {
    /// BTC / Omni / Shielded Pool <-> Monero (first rail eligible after audit + soak).
    Tier1BtcOmniShieldedXmr,
    /// BTC / XMR <-> Arbitrum / Base / Ethereum / Polygon (requires pinned escrow + EVM journal/watchtower).
    Tier2EvmStablecoinEth,
    /// Solana Anchor escrow (blocked on mainnet until audited program + wire signer + Token-2022 checks).
    Tier3Solana,
    /// Litecoin / non-BTC UTXO Taproot (blocked on mainnet until disk journal + watchtower + soak).
    Tier3LitecoinTaproot,
    /// Legacy P2SH HTLC: DOGE / BCH / DASH / ZEC-t (blocked on mainnet until disk journal + watchtower).
    Tier3LegacyUtxoHtlc,
    /// Lightning (blocked on mainnet until full BOLT-11 signature verification + durable journal/watchtower).
    Tier3Lightning,
    /// Multi-hop clearinghouse routes (blocked on mainnet until crash-recoverable 2-hop watchtower exists).
    Tier3TwoHopClearinghouse,
}

impl SwapRailTier {
    pub fn is_tier3_blocked_on_mainnet(&self) -> bool {
        matches!(
            self,
            Self::Tier3Solana
                | Self::Tier3LitecoinTaproot
                | Self::Tier3LegacyUtxoHtlc
                | Self::Tier3Lightning
                | Self::Tier3TwoHopClearinghouse
        )
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Tier1BtcOmniShieldedXmr => "tier1-btc-omni-shielded-xmr",
            Self::Tier2EvmStablecoinEth => "tier2-evm-stablecoin-eth",
            Self::Tier3Solana => "tier3-solana",
            Self::Tier3LitecoinTaproot => "tier3-litecoin-taproot",
            Self::Tier3LegacyUtxoHtlc => "tier3-legacy-utxo-htlc",
            Self::Tier3Lightning => "tier3-lightning",
            Self::Tier3TwoHopClearinghouse => "tier3-two-hop-clearinghouse",
        }
    }
}

/// Configurable per-swap mainnet canary caps and safety requirements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MainnetCanaryCaps {
    pub max_btc_sats: u64,
    pub max_xmr_piconero: u64,
    pub max_evm_stablecoin_atomic_6dec: u128,
    pub max_evm_eth_wei: u128,
    pub max_omni_property_units: u64,
    pub min_btc_confs: u64,
    pub min_xmr_confs: u64,
    pub require_disk_journal: bool,
    pub require_watchtower_ready: bool,
    pub require_pinned_evm_bytecode: bool,
}

impl Default for MainnetCanaryCaps {
    fn default() -> Self {
        Self {
            max_btc_sats: 1_000_000,                        // 0.01 BTC
            max_xmr_piconero: 5_000_000_000_000,            // 5 XMR
            max_evm_stablecoin_atomic_6dec: 1_000_000_000,  // 1,000 USDT/USDC
            max_evm_eth_wei: 500_000_000_000_000_000,       // 0.5 ETH
            max_omni_property_units: 100_000_000_000,       // 1,000 8-dec units
            min_btc_confs: 6,
            min_xmr_confs: 10,
            require_disk_journal: true,
            require_watchtower_ready: true,
            require_pinned_evm_bytecode: true,
        }
    }
}

impl MainnetCanaryCaps {
    /// Reject weakened caps or settings that violate hard safety ceilings.
    pub fn validate(&self) -> Result<(), SwapError> {
        if self.max_btc_sats == 0 || self.max_btc_sats > HARD_CEILING_BTC_SATS {
            return Err(SwapError::InvalidState(format!(
                "max_btc_sats {} outside (0, {HARD_CEILING_BTC_SATS}]",
                self.max_btc_sats
            )));
        }
        if self.max_xmr_piconero == 0 || self.max_xmr_piconero > HARD_CEILING_XMR_PICONERO {
            return Err(SwapError::InvalidState(format!(
                "max_xmr_piconero {} outside (0, {HARD_CEILING_XMR_PICONERO}]",
                self.max_xmr_piconero
            )));
        }
        if self.max_evm_stablecoin_atomic_6dec == 0
            || self.max_evm_stablecoin_atomic_6dec > HARD_CEILING_EVM_STABLECOIN_6DEC
        {
            return Err(SwapError::InvalidState(format!(
                "max_evm_stablecoin_atomic_6dec {} outside (0, {HARD_CEILING_EVM_STABLECOIN_6DEC}]",
                self.max_evm_stablecoin_atomic_6dec
            )));
        }
        if self.max_evm_eth_wei == 0 || self.max_evm_eth_wei > HARD_CEILING_EVM_ETH_WEI {
            return Err(SwapError::InvalidState(format!(
                "max_evm_eth_wei {} outside (0, {HARD_CEILING_EVM_ETH_WEI}]",
                self.max_evm_eth_wei
            )));
        }
        if self.max_omni_property_units == 0 || self.max_omni_property_units > HARD_CEILING_OMNI_UNITS
        {
            return Err(SwapError::InvalidState(format!(
                "max_omni_property_units {} outside (0, {HARD_CEILING_OMNI_UNITS}]",
                self.max_omni_property_units
            )));
        }
        if self.min_btc_confs < 6 {
            return Err(SwapError::InvalidState(format!(
                "mainnet min_btc_confs {} must be >= 6",
                self.min_btc_confs
            )));
        }
        if self.min_xmr_confs < 10 {
            return Err(SwapError::InvalidState(format!(
                "mainnet min_xmr_confs {} must be >= 10",
                self.min_xmr_confs
            )));
        }
        Ok(())
    }
}

/// Parameters evaluated by [`evaluate_mainnet_swap_safety`] before any live swap begins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MainnetSwapGateRequest {
    pub tier: SwapRailTier,
    pub is_mainnet: bool,
    pub hop_count: usize,
    pub protocol_fee_bps: u16,
    pub has_disk_journal: bool,
    pub watchtower_active: bool,
    pub escrow_code_hash: Option<[u8; 32]>,
    pub btc_amount_sats: Option<u64>,
    pub xmr_amount_piconero: Option<u64>,
    pub evm_stablecoin_atomic_6dec: Option<u128>,
    pub evm_eth_wei: Option<u128>,
    pub omni_property_units: Option<u64>,
    pub btc_confs: Option<u64>,
    pub xmr_confs: Option<u64>,
}

/// Enforce fail-closed Tier 3 blocks, zero-toll rule, crash-recovery prerequisites,
/// pinned bytecode checks, confirmation floors, and canary amount caps.
pub fn evaluate_mainnet_swap_safety(
    req: &MainnetSwapGateRequest,
    caps: &MainnetCanaryCaps,
) -> Result<(), SwapError> {
    if req.protocol_fee_bps != 0 {
        return Err(SwapError::InvalidState(format!(
            "Mastercoin zero-protocol-fee invariant violated: protocol_fee_bps={}",
            req.protocol_fee_bps
        )));
    }
    if req.hop_count == 0 {
        return Err(SwapError::InvalidState(
            "swap hop_count must be >= 1".into(),
        ));
    }

    // Reject zero amounts on every network.
    if req.btc_amount_sats == Some(0)
        || req.xmr_amount_piconero == Some(0)
        || req.evm_stablecoin_atomic_6dec == Some(0)
        || req.evm_eth_wei == Some(0)
        || req.omni_property_units == Some(0)
    {
        return Err(SwapError::InvalidState(
            "swap leg amounts must be strictly > 0".into(),
        ));
    }

    if !req.is_mainnet {
        return Ok(());
    }

    caps.validate()?;

    if req.tier.is_tier3_blocked_on_mainnet() {
        return Err(SwapError::InvalidState(format!(
            "rail {} is hard-blocked on mainnet until audited escrow, durable disk journal, watchtower, and live testnet soak drills complete",
            req.tier.label()
        )));
    }
    if req.hop_count != 1 {
        return Err(SwapError::InvalidState(format!(
            "multi-hop clearinghouse routes (hop_count={}) are hard-blocked on mainnet until crash-recoverable multi-hop watchtower exists",
            req.hop_count
        )));
    }
    if caps.require_disk_journal && !req.has_disk_journal {
        return Err(SwapError::InvalidState(
            "mainnet swap refused: durable disk journal is mandatory".into(),
        ));
    }
    if caps.require_watchtower_ready && !req.watchtower_active {
        return Err(SwapError::InvalidState(
            "mainnet swap refused: active watchtower monitoring is mandatory".into(),
        ));
    }
    if req.tier == SwapRailTier::Tier2EvmStablecoinEth && caps.require_pinned_evm_bytecode {
        let Some(hash) = req.escrow_code_hash else {
            return Err(SwapError::InvalidState(
                "mainnet EVM swap refused: pinned escrow runtime bytecode hash is mandatory".into(),
            ));
        };
        if hash == [0u8; 32] || hash == KECCAK256_EMPTY_CODE_HASH {
            return Err(SwapError::InvalidState(
                "mainnet EVM swap refused: escrow bytecode pin is zero or keccak256(\"\")".into(),
            ));
        }
    }

    if let Some(confs) = req.btc_confs {
        if confs < caps.min_btc_confs {
            return Err(SwapError::InvalidState(format!(
                "mainnet btc_confs {confs} below required floor {}",
                caps.min_btc_confs
            )));
        }
    }
    if let Some(confs) = req.xmr_confs {
        if confs < caps.min_xmr_confs {
            return Err(SwapError::InvalidState(format!(
                "mainnet xmr_confs {confs} below required floor {}",
                caps.min_xmr_confs
            )));
        }
    }

    if let Some(v) = req.btc_amount_sats {
        if v > caps.max_btc_sats {
            return Err(SwapError::InvalidState(format!(
                "mainnet canary cap exceeded: btc_amount_sats={v} > max {}",
                caps.max_btc_sats
            )));
        }
    }
    if let Some(v) = req.xmr_amount_piconero {
        if v > caps.max_xmr_piconero {
            return Err(SwapError::InvalidState(format!(
                "mainnet canary cap exceeded: xmr_amount_piconero={v} > max {}",
                caps.max_xmr_piconero
            )));
        }
    }
    if let Some(v) = req.evm_stablecoin_atomic_6dec {
        if v > caps.max_evm_stablecoin_atomic_6dec {
            return Err(SwapError::InvalidState(format!(
                "mainnet canary cap exceeded: evm_stablecoin_atomic_6dec={v} > max {}",
                caps.max_evm_stablecoin_atomic_6dec
            )));
        }
    }
    if let Some(v) = req.evm_eth_wei {
        if v > caps.max_evm_eth_wei {
            return Err(SwapError::InvalidState(format!(
                "mainnet canary cap exceeded: evm_eth_wei={v} > max {}",
                caps.max_evm_eth_wei
            )));
        }
    }
    if let Some(v) = req.omni_property_units {
        if v > caps.max_omni_property_units {
            return Err(SwapError::InvalidState(format!(
                "mainnet canary cap exceeded: omni_property_units={v} > max {}",
                caps.max_omni_property_units
            )));
        }
    }

    Ok(())
}

/// Hard-block Tier 3 UTXO Taproot mainnets (Litecoin/Bitcoin standalone UTXO leg)
/// until durable disk journals, watchtowers, and live testnet soak drills complete.
pub fn check_utxo_chain_allowed_for_live_swap(chain: &UtxoChainParams) -> Result<(), SwapError> {
    if chain.bech32m_hrp == "ltc" || chain.bech32m_hrp == "bc" {
        return Err(SwapError::InvalidState(format!(
            "UTXO Taproot rail '{}' ({}) is hard-blocked on mainnet (Tier 3: no durable disk journal/watchtower yet)",
            chain.leg_id, chain.bech32m_hrp
        )));
    }
    Ok(())
}

/// Hard-block Tier 3 legacy P2SH HTLC mainnets (DOGE/BCH/DASH/ZEC-t).
pub fn check_legacy_htlc_chain_allowed_for_live_swap(
    chain: LegacyUtxoChain,
) -> Result<(), SwapError> {
    let blocked = matches!(
        chain,
        LegacyUtxoChain::DogecoinMainnet
            | LegacyUtxoChain::BitcoinCashMainnet
            | LegacyUtxoChain::DashMainnet
            | LegacyUtxoChain::ZcashTransparentMainnet
    );
    if blocked {
        return Err(SwapError::InvalidState(format!(
            "legacy P2SH HTLC rail '{}' ({}) is hard-blocked on mainnet (Tier 3: no durable disk journal/watchtower yet)",
            chain.leg_id(),
            chain.asset_symbol()
        )));
    }
    Ok(())
}

/// Hard-block Tier 3 Lightning mainnet until full BOLT-11 signature verification
/// and durable crash-recovery journal/watchtower support exist.
pub fn check_lightning_network_allowed_for_live_swap(
    net: LightningNetwork,
) -> Result<(), SwapError> {
    if net == LightningNetwork::Mainnet {
        return Err(SwapError::InvalidState(
            "Lightning swap rail is hard-blocked on mainnet (Tier 3: BOLT-11 signatures not verified and no durable disk journal/watchtower yet)"
                .into(),
        ));
    }
    Ok(())
}

/// Hard-block multi-hop clearinghouse routes (`hops.len() != 1`) and any hop
/// touching a Tier 3 rail on mainnet.
pub fn check_clearinghouse_route_allowed_for_live_swap(
    route: &AtomicRoute,
    is_mainnet: bool,
) -> Result<(), SwapError> {
    if route.hops.is_empty() {
        return Err(SwapError::InvalidState(
            "clearinghouse route has zero hops".into(),
        ));
    }
    if !is_mainnet {
        return Ok(());
    }
    if route.hops.len() != 1 {
        return Err(SwapError::InvalidState(format!(
            "clearinghouse route with {} hops is hard-blocked on mainnet (Tier 3: no crash-recoverable multi-hop watchtower yet)",
            route.hops.len()
        )));
    }
    for hop in &route.hops {
        if hop.quote.protocol_fee_bps != 0 {
            return Err(SwapError::InvalidState(
                "clearinghouse route violates zero-protocol-fee invariant".into(),
            ));
        }
        for rail in [&hop.quote.from_asset.rail, &hop.quote.to_asset.rail] {
            if matches!(
                rail,
                RailKind::Solana
                    | RailKind::UtxoTaproot
                    | RailKind::LegacyUtxoHtlc
                    | RailKind::Lightning
            ) {
                return Err(SwapError::InvalidState(format!(
                    "clearinghouse route touches Tier 3 rail {rail:?}, which is hard-blocked on mainnet"
                )));
            }
        }
    }
    Ok(())
}
