//! Universal 3-Adapter settlement boundary (MULTICHAIN-XMR-SWAP-SPEC §1).
//!
//! Separates the shared, chain-independent Monero + cross-curve DLEQ engine
//! (`dleq`, `monero_leg`, `journal`) from chain-specific counterparty
//! settlement. Slice 1 lands this trait boundary plus the `EvmAdapter`
//! scaffold; the existing Bitcoin Taproot code paths are untouched and keep
//! working through `swap_leg::SwapLeg` until `BitcoinAdapter` wraps them.

pub mod evm;
pub mod evm_rpc;
pub mod solana;

use crate::swap_leg::SwapError;

/// Curve coupling between the counterparty chain and Monero's Ed25519 curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterpartyCurve {
    /// Bitcoin/EVM: 128-round `Mastercoin:CrossCurveDLEQ:v2` binds
    /// `S_secp = s * G_secp` and `S_ed = s * G_ed` for both shares.
    Secp256k1CrossCurveDleq,
    /// Solana: same Ed25519 group on both legs; cross-curve DLEQ elided.
    Ed25519NativeSameCurve,
}

/// Value-flow direction from the local participant's perspective.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapDirection {
    /// Hero flow (Arbitrum USDT -> XMR): local locks counterparty asset
    /// with `s_a`; peer locks XMR and claims with `s_b`.
    CounterpartyToXmr,
    /// Maker/reverse flow: local locks XMR (`s_b`); peer deposits (`s_a`).
    XmrToCounterparty,
}

/// Purpose bound into a [`VerifiedLock`]. Claim-path tokens cannot refund,
/// and refund-path tokens cannot signal ready or claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockPurpose {
    Claim,
    Refund,
    /// Funded escrow that may call `setReady`, but may not claim or refund.
    Ready,
}

/// Capability token proving the counterparty lock was verified on-chain at
/// the required finality depth with sufficient time remaining before `t0`.
/// Fields are private: only a rail constructor (`verify_lock_finalized` /
/// `verify_refund_ready`) can mint one, and every path that signals ready,
/// claims, or refunds must present that token.
///
/// Intentionally not `Clone`: this is a capability for one verified
/// observation. Replaying the same proof requires a fresh rail verification.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedLock {
    adapter_id: &'static str,
    chain_domain_id: String,
    lock_tx_id: String,
    asset_id: String,
    amount_atomic: u128,
    finalized_at_height_or_slot: u64,
    t0_unix_or_height: u64,
    t1_unix_or_height: u64,
    swap_id: [u8; 32],
    purpose: LockPurpose,
}

/// Historical name retained for call sites that already speak in
/// "verified counterparty lock" terms.
pub type VerifiedCounterpartyLock = VerifiedLock;

impl VerifiedLock {
    /// Mint a verified lock. Crate-private so external callers cannot
    /// fabricate a token from raw RPC observations.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mint(
        adapter_id: &'static str,
        chain_domain_id: String,
        lock_tx_id: String,
        asset_id: String,
        amount_atomic: u128,
        finalized_at_height_or_slot: u64,
        t0_unix_or_height: u64,
        t1_unix_or_height: u64,
        swap_id: [u8; 32],
        purpose: LockPurpose,
    ) -> Self {
        Self {
            adapter_id,
            chain_domain_id,
            lock_tx_id,
            asset_id,
            amount_atomic,
            finalized_at_height_or_slot,
            t0_unix_or_height,
            t1_unix_or_height,
            swap_id,
            purpose,
        }
    }

    pub fn adapter_id(&self) -> &'static str {
        self.adapter_id
    }
    pub fn chain_domain_id(&self) -> &str {
        &self.chain_domain_id
    }
    pub fn lock_tx_id(&self) -> &str {
        &self.lock_tx_id
    }
    pub fn asset_id(&self) -> &str {
        &self.asset_id
    }
    pub fn amount_atomic(&self) -> u128 {
        self.amount_atomic
    }
    pub fn finalized_at_height_or_slot(&self) -> u64 {
        self.finalized_at_height_or_slot
    }
    pub fn t0_unix_or_height(&self) -> u64 {
        self.t0_unix_or_height
    }
    pub fn t1_unix_or_height(&self) -> u64 {
        self.t1_unix_or_height
    }
    pub fn swap_id(&self) -> &[u8; 32] {
        &self.swap_id
    }
    pub fn purpose(&self) -> LockPurpose {
        self.purpose
    }

    pub(crate) fn require_adapter(&self, expected: &'static str) -> Result<(), SwapError> {
        if self.adapter_id != expected {
            return Err(SwapError::InvalidState(format!(
                "VerifiedLock adapter '{}' != expected '{expected}'",
                self.adapter_id
            )));
        }
        Ok(())
    }

    pub(crate) fn require_purpose(&self, expected: LockPurpose) -> Result<(), SwapError> {
        if self.purpose != expected {
            return Err(SwapError::InvalidProof(format!(
                "VerifiedLock purpose {:?} cannot be used for {:?}",
                self.purpose, expected
            )));
        }
        Ok(())
    }
}

/// Observed state of the counterparty escrow leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CounterpartySettlementStatus {
    LockedPending { confirmations: u64 },
    ClaimWindowOpen { confirmations: u64 },
    /// Claim finalized, revealing `s_b`: depositor sweeps XMR with `s_a + s_b`.
    Claimed { claim_tx_id: String, revealed_s_b_be: [u8; 32] },
    /// Refund finalized, revealing `s_a`: XMR locker recovers XMR with `s_b + s_a`.
    Refunded { refund_tx_id: String, revealed_s_a_be: [u8; 32] },
}

/// Chain-specific persisted state for crash recovery. Slice 1 defines the
/// EVM payload; Bitcoin/Solana payloads land with their adapters and ride
/// as opaque bytes until then. (`SwapJournal` v2 envelope: spec §1.3.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CounterpartyJournalEnvelope {
    Evm(evm::EvmJournalState),
    Opaque { adapter_id: String, payload: Vec<u8> },
}

/// Universal counterparty settlement adapter: `BitcoinAdapter`,
/// `EvmAdapter`, `SolanaAdapter` (spec §1.2).
pub trait CounterpartySettlementAdapter: Send + Sync {
    type LockParams: Clone + std::fmt::Debug;
    type LockHandle: Clone + std::fmt::Debug;

    /// Canonical slug: `"bitcoin-utxo"`, `"evm-escrow-v1"`, `"solana-anchor-v1"`.
    fn adapter_id(&self) -> &'static str;
    fn curve_mode(&self) -> CounterpartyCurve;
    /// Domain-separated transcript bytes bound into the DLEQ context
    /// (chain + escrow + asset + counterparty amount + Monero network +
    /// XMR amount + participants + timelocks + quote nonce + role tag).
    fn dleq_domain_context(&self, params: &Self::LockParams, role_tag: &[u8]) -> Vec<u8>;
    /// Minimum seconds/blocks that must remain before `t0` to lock XMR.
    fn min_xmr_lock_lead_time(&self) -> u64;
    fn verify_lock_finalized(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
        expected_s_a_secp: Option<&[u8; 33]>,
        expected_s_a_ed: &[u8; 32],
        expected_s_b_secp: Option<&[u8; 33]>,
        expected_s_b_ed: &[u8; 32],
    ) -> Result<VerifiedLock, SwapError>;
    /// Mint a refund-path token after re-checking escrow identity and the
    /// refund window. Claim-path tokens are refused by refund; refund-path
    /// tokens are refused by signal-ready and claim.
    fn verify_refund_ready(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
    ) -> Result<VerifiedLock, SwapError>;
    /// Alice: lock the counterparty asset under `(S_b, S_a, t0, t1)`.
    fn fund_counterparty_lock(
        &self,
        params: &Self::LockParams,
    ) -> Result<(Self::LockHandle, CounterpartyJournalEnvelope), SwapError>;
    /// Alice fast-path after >=10 XMR confs; `Ok(None)` where not applicable.
    fn signal_xmr_locked_ready(
        &self,
        lock: &VerifiedLock,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
    ) -> Result<Option<String>, SwapError>;
    /// Bob: claim by revealing `s_b`. `payout_override` rescues funds if the
    /// recipient was blacklisted mid-swap by a centralized token issuer.
    fn claim_with_secret_s_b(
        &self,
        lock: &VerifiedLock,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
        s_b_be: &[u8; 32],
        payout_override: Option<&str>,
    ) -> Result<String, SwapError>;
    /// Alice: refund by revealing `s_a`, so locked XMR is never stranded.
    fn refund_with_secret_s_a(
        &self,
        lock: &VerifiedLock,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
        s_a_be: &[u8; 32],
        payout_override: Option<&str>,
    ) -> Result<String, SwapError>;
    fn inspect_settlement(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
    ) -> Result<CounterpartySettlementStatus, SwapError>;
    fn rebuild_from_journal(
        &self,
        envelope: &CounterpartyJournalEnvelope,
    ) -> Result<(Self::LockParams, Self::LockHandle), SwapError>;
}
