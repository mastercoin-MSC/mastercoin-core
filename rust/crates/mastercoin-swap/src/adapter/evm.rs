//! `EvmAdapter` scaffold (MULTICHAIN-XMR-SWAP-SPEC §1.3, Slice 1).
//!
//! Pure, chain-independent pieces are live now: chain registry, finality
//! policy, dual-timelock policy, DLEQ domain context, and `ecrecover`
//! commitment derivation (`AffinePoint::eth_address`). The zero-dependency
//! JSON-RPC / EIP-1559 transaction plumbing lands in Slice 3; chain I/O
//! methods return an explicit not-yet-implemented error until then.

use super::{
    CounterpartyCurve, CounterpartyJournalEnvelope, CounterpartySettlementAdapter,
    CounterpartySettlementStatus, VerifiedCounterpartyLock,
};
use crate::secp340::AffinePoint;
use crate::swap_leg::SwapError;

pub const EVM_ADAPTER_ID: &str = "evm-escrow-v1";
/// 35 min: 10 Monero confirmations (~20 min) + safety margin (spec §2.3).
pub const MIN_XMR_LOCK_LEAD_SECS: u64 = 2_100;
/// Hero-flow timelocks (spec §3): t0 = lock + 45 min; mainnet claim window
/// 26 h (> Arbitrum's 24 h L1 force-inclusion delay); testnet 60 min.
pub const T0_OFFSET_SECS: u64 = 2_700;
pub const MAINNET_CLAIM_WINDOW_SECS: u64 = 93_600;
pub const TESTNET_CLAIM_WINDOW_SECS: u64 = 3_600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmFinalityTag {
    /// L1 batch-posted block (Arbitrum/Base/Optimism; Ethereum safe head).
    Safe,
    /// Finalized checkpoint (Polygon PoS; Ethereum finalized).
    Finalized,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmChain {
    pub chain_id: u64,
    pub name: &'static str,
    pub finality: EvmFinalityTag,
    pub mainnet: bool,
}

pub const SUPPORTED_CHAINS: &[EvmChain] = &[
    EvmChain { chain_id: 42161, name: "arbitrum-one", finality: EvmFinalityTag::Safe, mainnet: true },
    EvmChain { chain_id: 421614, name: "arbitrum-sepolia", finality: EvmFinalityTag::Safe, mainnet: false },
    EvmChain { chain_id: 8453, name: "base", finality: EvmFinalityTag::Safe, mainnet: true },
    EvmChain { chain_id: 10, name: "optimism", finality: EvmFinalityTag::Safe, mainnet: true },
    EvmChain { chain_id: 137, name: "polygon-pos", finality: EvmFinalityTag::Finalized, mainnet: true },
    EvmChain { chain_id: 1, name: "ethereum", finality: EvmFinalityTag::Safe, mainnet: true },
    EvmChain { chain_id: 11155111, name: "ethereum-sepolia", finality: EvmFinalityTag::Safe, mainnet: false },
];

pub fn chain_by_id(chain_id: u64) -> Option<EvmChain> {
    SUPPORTED_CHAINS.iter().copied().find(|c| c.chain_id == chain_id)
}

/// `(t0, t1)` for a lock broadcast at `lock_unix` on `chain` (spec §3).
pub fn timelocks_for(chain: EvmChain, lock_unix: u64) -> (u64, u64) {
    let t0 = lock_unix + T0_OFFSET_SECS;
    let window = if chain.mainnet { MAINNET_CLAIM_WINDOW_SECS } else { TESTNET_CLAIM_WINDOW_SECS };
    (t0, t0 + window)
}

/// `claimCommitment`/`refundCommitment`: ethAddr of the DLEQ-verified
/// secp256k1 share point, for the contract's `ecrecover` reveal check.
pub fn commitment_from_secp_point(pt: AffinePoint) -> Result<[u8; 20], SwapError> {
    pt.eth_address()
        .ok_or_else(|| SwapError::Crypto("secp256k1 share point at infinity".into()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmLockParams {
    pub chain_id: u64,
    pub escrow: [u8; 20],
    /// `[0; 20]` = native ETH, else the ERC-20 token address.
    pub asset: [u8; 20],
    pub amount_atomic: u128,
    pub depositor: [u8; 20],
    pub recipient: [u8; 20],
    pub claim_commitment: [u8; 20],
    pub refund_commitment: [u8; 20],
    pub t0: u64,
    pub t1: u64,
    pub quote_nonce: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmLockHandle {
    pub swap_id: [u8; 32],
    pub nonce: u64,
    pub lock_tx_hash: String,
    pub lock_block: u64,
}

/// Persisted EVM state inside the journal envelope (spec §1.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmJournalState {
    pub params: EvmLockParams,
    pub handle: Option<EvmLockHandle>,
}

#[derive(Clone, Debug)]
pub struct EvmAdapter {
    pub chain: EvmChain,
    pub rpc_url: String,
    pub escrow: [u8; 20],
}

impl EvmAdapter {
    pub fn new(chain_id: u64, rpc_url: String, escrow: [u8; 20]) -> Result<Self, SwapError> {
        let chain = chain_by_id(chain_id)
            .ok_or_else(|| SwapError::InvalidState(format!("unsupported EVM chain_id {chain_id}")))?;
        Ok(Self { chain, rpc_url, escrow })
    }
}

fn slice3<T>(what: &str) -> Result<T, SwapError> {
    Err(SwapError::InvalidState(format!(
        "EvmAdapter::{what}: chain I/O lands in Slice 3 (JSON-RPC/EIP-1559); Slice 1 is the trait boundary + escrow contract"
    )))
}

impl CounterpartySettlementAdapter for EvmAdapter {
    type LockParams = EvmLockParams;
    type LockHandle = EvmLockHandle;

    fn adapter_id(&self) -> &'static str {
        EVM_ADAPTER_ID
    }
    fn curve_mode(&self) -> CounterpartyCurve {
        CounterpartyCurve::Secp256k1CrossCurveDleq
    }
    fn dleq_domain_context(&self, p: &EvmLockParams, role_tag: &[u8]) -> Vec<u8> {
        let mut ctx = Vec::with_capacity(160);
        ctx.extend_from_slice(b"Mastercoin:XmrEvmSwap:DLEQ:v1:");
        ctx.extend_from_slice(role_tag);
        ctx.extend_from_slice(&p.chain_id.to_be_bytes());
        ctx.extend_from_slice(&p.escrow);
        ctx.extend_from_slice(&p.asset);
        ctx.extend_from_slice(&p.amount_atomic.to_be_bytes());
        ctx.extend_from_slice(&p.t0.to_be_bytes());
        ctx.extend_from_slice(&p.t1.to_be_bytes());
        ctx.extend_from_slice(&p.quote_nonce);
        ctx
    }
    fn min_xmr_lock_lead_time(&self) -> u64 {
        MIN_XMR_LOCK_LEAD_SECS
    }
    fn verify_lock_finalized(
        &self,
        _p: &EvmLockParams,
        _h: &EvmLockHandle,
        _sa_secp: Option<&[u8; 33]>,
        _sa_ed: &[u8; 32],
        _sb_secp: Option<&[u8; 33]>,
        _sb_ed: &[u8; 32],
    ) -> Result<VerifiedCounterpartyLock, SwapError> {
        slice3("verify_lock_finalized")
    }
    fn fund_counterparty_lock(
        &self,
        _p: &EvmLockParams,
    ) -> Result<(EvmLockHandle, CounterpartyJournalEnvelope), SwapError> {
        slice3("fund_counterparty_lock")
    }
    fn signal_xmr_locked_ready(
        &self,
        _p: &EvmLockParams,
        _h: &EvmLockHandle,
    ) -> Result<Option<String>, SwapError> {
        slice3("signal_xmr_locked_ready")
    }
    fn claim_with_secret_s_b(
        &self,
        _p: &EvmLockParams,
        _h: &EvmLockHandle,
        _s_b: &[u8; 32],
        _to: Option<&str>,
    ) -> Result<String, SwapError> {
        slice3("claim_with_secret_s_b")
    }
    fn refund_with_secret_s_a(
        &self,
        _p: &EvmLockParams,
        _h: &EvmLockHandle,
        _s_a: &[u8; 32],
        _to: Option<&str>,
    ) -> Result<String, SwapError> {
        slice3("refund_with_secret_s_a")
    }
    fn inspect_settlement(
        &self,
        _p: &EvmLockParams,
        _h: &EvmLockHandle,
    ) -> Result<CounterpartySettlementStatus, SwapError> {
        slice3("inspect_settlement")
    }
    fn rebuild_from_journal(
        &self,
        envelope: &CounterpartyJournalEnvelope,
    ) -> Result<(EvmLockParams, EvmLockHandle), SwapError> {
        match envelope {
            CounterpartyJournalEnvelope::Evm(st) => {
                let handle = st.handle.clone().ok_or_else(|| {
                    SwapError::InvalidState("EVM journal state has no lock handle yet".into())
                })?;
                Ok((st.params.clone(), handle))
            }
            CounterpartyJournalEnvelope::Opaque { adapter_id, .. } => Err(SwapError::InvalidState(
                format!("EvmAdapter cannot rebuild journal envelope for '{adapter_id}'"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp340::{mul_g_ct, Scalar};
    use mastercoin_wire::hex;

    fn params(chain_id: u64) -> EvmLockParams {
        EvmLockParams {
            chain_id,
            escrow: [0xEE; 20],
            asset: [0xAA; 20],
            amount_atomic: 1_000_000_000,
            depositor: [0x11; 20],
            recipient: [0x22; 20],
            claim_commitment: [0x33; 20],
            refund_commitment: [0x44; 20],
            t0: 1_000,
            t1: 2_000,
            quote_nonce: [7u8; 32],
        }
    }

    #[test]
    fn eth_commitment_matches_known_vectors() {
        // Private keys 1 and 2 -> well-known Ethereum addresses; these are
        // the same vectors the Foundry suite uses for s_b=1, s_a=2.
        let one = mul_g_ct(Scalar::ONE);
        assert_eq!(
            hex::encode(&commitment_from_secp_point(one).unwrap()),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
        let two = mul_g_ct(Scalar::from_be_bytes_mod_n(&{
            let mut b = [0u8; 32];
            b[31] = 2;
            b
        }));
        assert_eq!(
            hex::encode(&commitment_from_secp_point(two).unwrap()),
            "2b5ad5c4795c026514f8317c7a215e218dccd6cf"
        );
        assert!(commitment_from_secp_point(AffinePoint::INFINITY).is_err());
    }

    #[test]
    fn timelock_and_context_policy() {
        let arb = chain_by_id(42161).unwrap();
        let (t0, t1) = timelocks_for(arb, 10_000);
        assert_eq!(t0 - 10_000, T0_OFFSET_SECS);
        assert_eq!(t1 - t0, MAINNET_CLAIM_WINDOW_SECS);
        assert!(t1 - t0 > 24 * 3600, "mainnet window must exceed 24h force-inclusion");
        let sep = chain_by_id(421614).unwrap();
        let (t0s, t1s) = timelocks_for(sep, 10_000);
        assert_eq!(t1s - t0s, TESTNET_CLAIM_WINDOW_SECS);
        assert!(chain_by_id(999_999).is_none());

        let a = EvmAdapter::new(42161, "http://localhost".into(), [0xEE; 20]).unwrap();
        let ctx_a = a.dleq_domain_context(&params(42161), b"depositor");
        let ctx_b = a.dleq_domain_context(&params(8453), b"depositor");
        let ctx_r = a.dleq_domain_context(&params(42161), b"recipient");
        assert_ne!(ctx_a, ctx_b, "context must bind chain_id (attack 06)");
        assert_ne!(ctx_a, ctx_r, "context must bind role");
        assert_eq!(a.min_xmr_lock_lead_time(), 2_100);
        assert_eq!(a.adapter_id(), "evm-escrow-v1");
    }

    #[test]
    fn journal_rebuild_roundtrip_and_chain_io_is_slice3() {
        let a = EvmAdapter::new(421614, "http://localhost".into(), [0xEE; 20]).unwrap();
        let p = params(421614);
        let h = EvmLockHandle { swap_id: [9u8; 32], nonce: 0, lock_tx_hash: "0xabc".into(), lock_block: 5 };
        let env = CounterpartyJournalEnvelope::Evm(EvmJournalState {
            params: p.clone(),
            handle: Some(h.clone()),
        });
        let (p2, h2) = a.rebuild_from_journal(&env).unwrap();
        assert_eq!((p2, h2), (p.clone(), h.clone()));
        assert!(a.fund_counterparty_lock(&p).is_err(), "chain I/O must not silently succeed in Slice 1");
    }
}
