//! Native `.mclisting` bundle verification, cross-language `MC-XXXXXXXX` verify
//! code parity, and fail-closed wallet transaction cut-offs for `mastercoin-desktop`
//! and `mastercoin-qt`.
//!
//! Keeps exact policy parity with `sdk/mastercoin-commerce-js/src/listing_media.mjs`:
//! - `PwaWallet`: public clearnet only, `BuyItNow` / `AtomicDigitalDownload`, <= 2,500,000 sats (0.025 BTC).
//! - `BrowserExtension`: public clearnet only, `BuyItNow` / `Escrow2of3` / `AtomicDigitalDownload`, <= 10,000,000 sats (0.1 BTC).
//! - `MobileWallet`: native Tor + `FBP1` + `MSCM1`, all 5 settlement modes, <= 50,000,000 sats (0.5 BTC); cuts off Mixnet/I2P & L1 DCAN anchoring.
//! - `MastercoinDesktop` & `MastercoinQt`: full sovereign protocol (all privacy tiers, all transports including Mixnet/I2P/Tor/Air-Gapped, all 5 settlement modes, direct L1 DCAN v1 anchoring, uncapped up to `i64::MAX`).
//!
//! Zero external crates.io dependencies.

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

pub const MCLISTING_SCHEMA: &str = "mastercoin.mclisting.v1";
pub const MAX_LISTING_MEDIA_HASHES: usize = 12;
pub const MAX_ATOMIC: u64 = i64::MAX as u64;
pub const PWA_MAX_ATOMIC_SPEND: u64 = 2_500_000; // 0.025 BTC
pub const EXTENSION_MAX_ATOMIC_SPEND: u64 = 10_000_000; // 0.1 BTC
pub const MOBILE_MAX_ATOMIC_SPEND: u64 = 50_000_000; // 0.5 BTC

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletSurface {
    MastercoinQt,
    MastercoinDesktop,
    MobileWallet,
    BrowserExtension,
    PwaWallet,
}

impl WalletSurface {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MastercoinQt => "mastercoin_qt",
            Self::MastercoinDesktop => "mastercoin_desktop",
            Self::MobileWallet => "mobile_wallet",
            Self::BrowserExtension => "browser_extension",
            Self::PwaWallet => "pwa_wallet",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "mastercoin_qt" => Ok(Self::MastercoinQt),
            "mastercoin_desktop" => Ok(Self::MastercoinDesktop),
            "mobile_wallet" => Ok(Self::MobileWallet),
            "browser_extension" => Ok(Self::BrowserExtension),
            "pwa_wallet" => Ok(Self::PwaWallet),
            other => Err(format!("unknown wallet surface: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyTier {
    PublicClearnet,
    PublicTor,
    CircleSealedFbp1,
    DirectMscm1,
}

impl PrivacyTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PublicClearnet => "public_clearnet",
            Self::PublicTor => "public_tor",
            Self::CircleSealedFbp1 => "circle_sealed_fbp1",
            Self::DirectMscm1 => "direct_mscm1",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "public_clearnet" => Ok(Self::PublicClearnet),
            "public_tor" => Ok(Self::PublicTor),
            "circle_sealed_fbp1" => Ok(Self::CircleSealedFbp1),
            "direct_mscm1" => Ok(Self::DirectMscm1),
            other => Err(format!("unsupported privacyTier: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    ClearnetHttps,
    TorOnion,
    I2p,
    MixnetSphinx,
    AirgappedBundle,
}

impl TransportMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ClearnetHttps => "clearnet_https",
            Self::TorOnion => "tor_onion",
            Self::I2p => "i2p",
            Self::MixnetSphinx => "mixnet_sphinx",
            Self::AirgappedBundle => "airgapped_bundle",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "clearnet_https" => Ok(Self::ClearnetHttps),
            "tor_onion" => Ok(Self::TorOnion),
            "i2p" => Ok(Self::I2p),
            "mixnet_sphinx" => Ok(Self::MixnetSphinx),
            "airgapped_bundle" => Ok(Self::AirgappedBundle),
            other => Err(format!("unsupported transport: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementMode {
    BuyItNow,
    Escrow2of3,
    AtomicDigitalDownload,
    MilestoneService,
    EnglishAuction,
}

impl SettlementMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BuyItNow => "buy_it_now",
            Self::Escrow2of3 => "escrow_2of3",
            Self::AtomicDigitalDownload => "atomic_digital_download",
            Self::MilestoneService => "milestone_service",
            Self::EnglishAuction => "english_auction",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "buy_it_now" => Ok(Self::BuyItNow),
            "escrow_2of3" => Ok(Self::Escrow2of3),
            "atomic_digital_download" => Ok(Self::AtomicDigitalDownload),
            "milestone_service" => Ok(Self::MilestoneService),
            "english_auction" => Ok(Self::EnglishAuction),
            other => Err(format!("unsupported settlementMode: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletCapabilities {
    pub surface: WalletSurface,
    pub is_native: bool,
    pub max_atomic_spend: u64,
    pub can_broadcast_dcan_anchor: bool,
    pub allowed_settlements: &'static [SettlementMode],
    pub allowed_privacy_tiers: &'static [PrivacyTier],
    pub allowed_transports: &'static [TransportMode],
}

const ALL_SETTLEMENTS: &[SettlementMode] = &[
    SettlementMode::BuyItNow,
    SettlementMode::Escrow2of3,
    SettlementMode::AtomicDigitalDownload,
    SettlementMode::MilestoneService,
    SettlementMode::EnglishAuction,
];
const EXT_SETTLEMENTS: &[SettlementMode] = &[
    SettlementMode::BuyItNow,
    SettlementMode::Escrow2of3,
    SettlementMode::AtomicDigitalDownload,
];
const PWA_SETTLEMENTS: &[SettlementMode] = &[
    SettlementMode::BuyItNow,
    SettlementMode::AtomicDigitalDownload,
];

const ALL_PRIVACY: &[PrivacyTier] = &[
    PrivacyTier::PublicClearnet,
    PrivacyTier::PublicTor,
    PrivacyTier::CircleSealedFbp1,
    PrivacyTier::DirectMscm1,
];
const PUBLIC_ONLY_PRIVACY: &[PrivacyTier] = &[PrivacyTier::PublicClearnet];

const ALL_TRANSPORTS: &[TransportMode] = &[
    TransportMode::ClearnetHttps,
    TransportMode::TorOnion,
    TransportMode::I2p,
    TransportMode::MixnetSphinx,
    TransportMode::AirgappedBundle,
];
const MOBILE_TRANSPORTS: &[TransportMode] = &[
    TransportMode::ClearnetHttps,
    TransportMode::TorOnion,
    TransportMode::AirgappedBundle,
];
const WEB_TRANSPORTS: &[TransportMode] = &[
    TransportMode::ClearnetHttps,
    TransportMode::AirgappedBundle,
];

pub fn evaluate_wallet_capabilities(surface: WalletSurface) -> WalletCapabilities {
    match surface {
        WalletSurface::MastercoinQt | WalletSurface::MastercoinDesktop => WalletCapabilities {
            surface,
            is_native: true,
            max_atomic_spend: MAX_ATOMIC,
            can_broadcast_dcan_anchor: true,
            allowed_settlements: ALL_SETTLEMENTS,
            allowed_privacy_tiers: ALL_PRIVACY,
            allowed_transports: ALL_TRANSPORTS,
        },
        WalletSurface::MobileWallet => WalletCapabilities {
            surface,
            is_native: true,
            max_atomic_spend: MOBILE_MAX_ATOMIC_SPEND,
            can_broadcast_dcan_anchor: false,
            allowed_settlements: ALL_SETTLEMENTS,
            allowed_privacy_tiers: ALL_PRIVACY,
            allowed_transports: MOBILE_TRANSPORTS,
        },
        WalletSurface::BrowserExtension => WalletCapabilities {
            surface,
            is_native: false,
            max_atomic_spend: EXTENSION_MAX_ATOMIC_SPEND,
            can_broadcast_dcan_anchor: false,
            allowed_settlements: EXT_SETTLEMENTS,
            allowed_privacy_tiers: PUBLIC_ONLY_PRIVACY,
            allowed_transports: WEB_TRANSPORTS,
        },
        WalletSurface::PwaWallet => WalletCapabilities {
            surface,
            is_native: false,
            max_atomic_spend: PWA_MAX_ATOMIC_SPEND,
            can_broadcast_dcan_anchor: false,
            allowed_settlements: PWA_SETTLEMENTS,
            allowed_privacy_tiers: PUBLIC_ONLY_PRIVACY,
            allowed_transports: WEB_TRANSPORTS,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McListingSummary {
    pub title: String,
    pub price_atomic: u64,
    pub asset_symbol: String,
    pub settlement_mode: SettlementMode,
    pub privacy_tier: PrivacyTier,
    pub transport: TransportMode,
    pub dcan_record_ref: Option<String>,
    pub bundle_sha256: String,
    pub media_sha256s: Vec<String>,
    pub verify_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletPolicyDecision {
    pub allowed: bool,
    pub surface: WalletSurface,
    pub blocked_reasons: Vec<String>,
    pub handoff_target: Option<WalletSurface>,
    pub draft_uri: String,
    pub verify_code: String,
}

/// Exact cross-language parity with `sdk/mastercoin-commerce-js/src/listing_media.mjs`
/// and `src/qt/commercedialog.cpp`.
pub fn compute_verify_code(
    bundle_sha256: &str,
    price_atomic: u64,
    settlement_mode: SettlementMode,
) -> String {
    let preimage = format!(
        "Mastercoin:ChatVerify:v1|{}|{}|{}",
        bundle_sha256,
        price_atomic,
        settlement_mode.as_str()
    );
    let digest = sha256(preimage.as_bytes());
    let hex_str = hex::encode(&digest);
    format!("MC-{}", hex_str[..8].to_ascii_uppercase())
}

pub fn is_valid_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Enforce fail-closed wallet transaction cut-offs for a verified `.mclisting` summary.
pub fn enforce_wallet_transaction_policy(
    surface: WalletSurface,
    summary: &McListingSummary,
    require_dcan_anchor_broadcast: bool,
) -> WalletPolicyDecision {
    let caps = evaluate_wallet_capabilities(surface);
    let mut blocked = Vec::new();

    if !caps.allowed_settlements.contains(&summary.settlement_mode) {
        blocked.push(format!(
            "settlementMode '{}' is cut off on '{}' (unsafe contract class for this wallet)",
            summary.settlement_mode.as_str(),
            surface.as_str()
        ));
    }
    if !caps.allowed_privacy_tiers.contains(&summary.privacy_tier) {
        blocked.push(format!(
            "privacyTier '{}' is cut off on '{}' (would compromise privacy guarantees)",
            summary.privacy_tier.as_str(),
            surface.as_str()
        ));
    }
    if !caps.allowed_transports.contains(&summary.transport) {
        blocked.push(format!(
            "transport '{}' is cut off on '{}' (no native anonymity daemon)",
            summary.transport.as_str(),
            surface.as_str()
        ));
    }
    if summary.price_atomic > caps.max_atomic_spend {
        blocked.push(format!(
            "amount {} exceeds '{}' safety cap ({} atomic units)",
            summary.price_atomic,
            surface.as_str(),
            caps.max_atomic_spend
        ));
    }
    if (require_dcan_anchor_broadcast || summary.dcan_record_ref.is_some())
        && !caps.can_broadcast_dcan_anchor
    {
        blocked.push(format!(
            "L1 DCAN v1 anchor broadcast is cut off on '{}' (requires mastercoin-qt or mastercoin-desktop)",
            surface.as_str()
        ));
    }

    let media_csv = summary.media_sha256s.join(",");
    let media_commit = hex::encode(&sha256(media_csv.as_bytes()));
    let mut draft_uri = format!(
        "mastercoin-draft://checkout?v=1&mode={}&amount={}&asset={}&bundle={}&media={}&verify={}&privacy={}",
        summary.settlement_mode.as_str(),
        summary.price_atomic,
        summary.asset_symbol,
        summary.bundle_sha256,
        &media_commit[..32],
        summary.verify_code,
        summary.privacy_tier.as_str()
    );
    if let Some(dcan) = &summary.dcan_record_ref {
        draft_uri.push_str("&dcan=");
        draft_uri.push_str(dcan);
    }

    let allowed = blocked.is_empty();
    WalletPolicyDecision {
        allowed,
        surface,
        blocked_reasons: blocked,
        handoff_target: if allowed {
            None
        } else {
            Some(WalletSurface::MastercoinQt)
        },
        draft_uri,
        verify_code: summary.verify_code.clone(),
    }
}

/// Validate a `.mclisting` summary struct's invariants (fail-closed).
pub fn validate_mclisting_summary(summary: &McListingSummary) -> Result<(), String> {
    if summary.title.trim().is_empty() || summary.title.chars().count() > 120 || summary.title.contains('\n') || summary.title.contains('\r') {
        return Err("title must be single-line and 1..=120 chars".to_string());
    }
    if summary.price_atomic == 0 || summary.price_atomic > MAX_ATOMIC {
        return Err(format!("price_atomic must be in 1..={MAX_ATOMIC}"));
    }
    if !is_valid_lower_hex_64(&summary.bundle_sha256) {
        return Err("bundle_sha256 must be 64 lowercase hex chars".to_string());
    }
    if summary.media_sha256s.len() > MAX_LISTING_MEDIA_HASHES {
        return Err(format!(
            "media_sha256s count ({}) exceeds MAX_LISTING_MEDIA_HASHES ({MAX_LISTING_MEDIA_HASHES})",
            summary.media_sha256s.len()
        ));
    }
    for (idx, h) in summary.media_sha256s.iter().enumerate() {
        if !is_valid_lower_hex_64(h) {
            return Err(format!("media_sha256s[{idx}] must be 64 lowercase hex chars"));
        }
    }
    let expected = compute_verify_code(
        &summary.bundle_sha256,
        summary.price_atomic,
        summary.settlement_mode,
    );
    if summary.verify_code != expected {
        return Err(format!(
            "verify_code mismatch (got '{}', expected '{}')",
            summary.verify_code, expected
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_summary(
        price_atomic: u64,
        settlement_mode: SettlementMode,
        privacy_tier: PrivacyTier,
        transport: TransportMode,
        dcan_record_ref: Option<&str>,
    ) -> McListingSummary {
        let bundle_sha256 = "a".repeat(64);
        let verify_code = compute_verify_code(&bundle_sha256, price_atomic, settlement_mode);
        McListingSummary {
            title: "Coldcard Q Hardware Signer".to_string(),
            price_atomic,
            asset_symbol: "BTC".to_string(),
            settlement_mode,
            privacy_tier,
            transport,
            dcan_record_ref: dcan_record_ref.map(|s| s.to_string()),
            bundle_sha256,
            media_sha256s: vec!["b".repeat(64)],
            verify_code,
        }
    }

    #[test]
    fn small_public_buy_it_now_allowed_on_all_wallet_surfaces() {
        let s = sample_summary(
            1_000_000,
            SettlementMode::BuyItNow,
            PrivacyTier::PublicClearnet,
            TransportMode::ClearnetHttps,
            None,
        );
        validate_mclisting_summary(&s).expect("valid summary");

        for surface in [
            WalletSurface::MastercoinQt,
            WalletSurface::MastercoinDesktop,
            WalletSurface::MobileWallet,
            WalletSurface::BrowserExtension,
            WalletSurface::PwaWallet,
        ] {
            let dec = enforce_wallet_transaction_policy(surface, &s, false);
            assert!(dec.allowed, "should be allowed on {:?}", surface);
            assert!(dec.blocked_reasons.is_empty());
            assert!(dec.draft_uri.starts_with("mastercoin-draft://checkout?"));
        }
    }

    #[test]
    fn pwa_and_extension_cut_off_unsafe_escrow_caps_and_private_tiers() {
        let med_escrow = sample_summary(
            5_000_000,
            SettlementMode::Escrow2of3,
            PrivacyTier::PublicClearnet,
            TransportMode::ClearnetHttps,
            None,
        );
        let pwa = enforce_wallet_transaction_policy(WalletSurface::PwaWallet, &med_escrow, false);
        assert!(!pwa.allowed);
        assert_eq!(pwa.handoff_target, Some(WalletSurface::MastercoinQt));
        assert!(pwa.blocked_reasons.iter().any(|r| r.contains("escrow_2of3")));
        assert!(pwa.blocked_reasons.iter().any(|r| r.contains("safety cap")));

        let ext = enforce_wallet_transaction_policy(WalletSurface::BrowserExtension, &med_escrow, false);
        assert!(ext.allowed);

        // High-value Mixnet + Circle-Sealed FBP1 + DCAN v1 -> cut off on PWA, Extension, Mobile; allowed on Desktop & Qt
        let high_priv = sample_summary(
            75_000_000,
            SettlementMode::Escrow2of3,
            PrivacyTier::CircleSealedFbp1,
            TransportMode::MixnetSphinx,
            Some("dcan1:epoch1:abc123"),
        );
        for restricted in [
            WalletSurface::PwaWallet,
            WalletSurface::BrowserExtension,
            WalletSurface::MobileWallet,
        ] {
            let dec = enforce_wallet_transaction_policy(restricted, &high_priv, false);
            assert!(!dec.allowed, "{:?} must be cut off", restricted);
            assert_eq!(dec.handoff_target, Some(WalletSurface::MastercoinQt));
            assert!(dec.blocked_reasons.len() >= 2);
        }

        for native in [WalletSurface::MastercoinDesktop, WalletSurface::MastercoinQt] {
            let dec = enforce_wallet_transaction_policy(native, &high_priv, true);
            assert!(dec.allowed, "{:?} must allow full sovereign checkout", native);
            assert_eq!(dec.handoff_target, None);
        }
    }

    #[test]
    fn validate_mclisting_summary_rejects_bad_bounds_and_tampered_verify_code() {
        let mut s = sample_summary(
            25_000_000,
            SettlementMode::Escrow2of3,
            PrivacyTier::PublicClearnet,
            TransportMode::ClearnetHttps,
            None,
        );
        assert_eq!(s.verify_code, "MC-8C91F5CF");
        s.verify_code = "MC-00000000".to_string();
        assert!(validate_mclisting_summary(&s).is_err());

        let mut too_many = sample_summary(
            25_000_000,
            SettlementMode::BuyItNow,
            PrivacyTier::PublicClearnet,
            TransportMode::ClearnetHttps,
            None,
        );
        too_many.media_sha256s = vec!["c".repeat(64); MAX_LISTING_MEDIA_HASHES + 1];
        assert!(validate_mclisting_summary(&too_many).is_err());
    }
}
