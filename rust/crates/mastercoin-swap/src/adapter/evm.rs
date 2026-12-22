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
use crate::monero_leg::MoneroNetwork;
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
    /// Monero leg network (spec §3 Step 0 `xmr_net`), bound into the DLEQ
    /// context as its 1-byte standard address prefix.
    pub monero_network: MoneroNetwork,
    /// Monero leg amount in piconero (spec §3 Step 0 `xmr_piconero`),
    /// bound into the DLEQ context as 16-byte big-endian. The escrow
    /// contract never sees the Monero leg, so this binding lives only in
    /// the off-chain DLEQ handshake: a proof made for another network or
    /// another XMR amount must not verify for these params.
    pub xmr_amount_piconero: u128,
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

    /// Reject lock params that do not match this adapter or carry zero /
    /// degenerate fields, before any DLEQ proof or lock is built on them.
    pub fn validate_params(&self, p: &EvmLockParams) -> Result<(), SwapError> {
        if p.chain_id != self.chain.chain_id {
            return Err(SwapError::InvalidState(format!(
                "EVM chain_id mismatch: params {} != adapter {}",
                p.chain_id, self.chain.chain_id
            )));
        }
        if p.escrow != self.escrow {
            return Err(SwapError::InvalidState("EVM escrow mismatch".into()));
        }
        if p.amount_atomic == 0 {
            return Err(SwapError::InvalidState("EVM amount_atomic must be > 0".into()));
        }
        if p.xmr_amount_piconero == 0 {
            return Err(SwapError::InvalidState(
                "EVM xmr_amount_piconero must be > 0".into(),
            ));
        }
        if p.depositor == [0u8; 20] {
            return Err(SwapError::InvalidState("EVM depositor must be non-zero".into()));
        }
        if p.recipient == [0u8; 20] {
            return Err(SwapError::InvalidState("EVM recipient must be non-zero".into()));
        }
        if p.claim_commitment == [0u8; 20] {
            return Err(SwapError::InvalidState("EVM claim_commitment must be non-zero".into()));
        }
        if p.refund_commitment == [0u8; 20] {
            return Err(SwapError::InvalidState("EVM refund_commitment must be non-zero".into()));
        }
        if p.t1 < p.t0.saturating_add(300) {
            return Err(SwapError::InvalidState(
                "EVM t1 must be >= t0 + 300 seconds".into(),
            ));
        }
        Ok(())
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
        // Length-prefix the variable-length role tag and bind depositor +
        // recipient, so a relay cannot replay a DLEQ proof under substituted
        // participant addresses or a shifted role/chain boundary (T2-H1).
        // The Monero network (1-byte standard prefix) and XMR amount
        // (16-byte BE piconero) follow the EVM amount in spec §3 Step 0
        // order, so a proof quoted for another Monero network or another
        // XMR amount does not verify against these params.
        let mut ctx = Vec::with_capacity(221 + role_tag.len());
        ctx.extend_from_slice(b"Mastercoin:XmrEvmSwap:DLEQ:v1:");
        ctx.extend_from_slice(&(role_tag.len() as u32).to_be_bytes());
        ctx.extend_from_slice(role_tag);
        ctx.extend_from_slice(&p.chain_id.to_be_bytes());
        ctx.extend_from_slice(&p.escrow);
        ctx.extend_from_slice(&p.asset);
        ctx.extend_from_slice(&p.amount_atomic.to_be_bytes());
        ctx.push(p.monero_network.standard_prefix());
        ctx.extend_from_slice(&p.xmr_amount_piconero.to_be_bytes());
        ctx.extend_from_slice(&p.depositor);
        ctx.extend_from_slice(&p.recipient);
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
            monero_network: MoneroNetwork::Mainnet,
            xmr_amount_piconero: 150_000_000_000,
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

    #[test]
    fn dleq_context_binds_depositor_recipient_and_length_prefixed_role() {
        let a = EvmAdapter::new(42161, "http://localhost".into(), [0xEE; 20]).unwrap();
        let base = params(42161);
        let ctx = a.dleq_domain_context(&base, b"depositor");

        // Attack T2-H1: a relay substitutes depositor or recipient and
        // replays Bob's DLEQ proof. The context must change, so verifying
        // the replayed proof against the substituted params fails.
        let mut evil_depositor = base.clone();
        evil_depositor.depositor = [0x99; 20];
        assert_ne!(
            ctx,
            a.dleq_domain_context(&evil_depositor, b"depositor"),
            "context must bind depositor (MITM replay)"
        );
        let mut evil_recipient = base.clone();
        evil_recipient.recipient = [0x99; 20];
        assert_ne!(
            ctx,
            a.dleq_domain_context(&evil_recipient, b"depositor"),
            "context must bind recipient (MITM replay)"
        );

        // The variable-length role tag is length-prefixed, so tags can't
        // be shifted into the fixed-width fields that follow them.
        let dom = b"Mastercoin:XmrEvmSwap:DLEQ:v1:";
        assert!(ctx.starts_with(dom));
        assert_eq!(
            &ctx[dom.len()..dom.len() + 4],
            &(b"depositor".len() as u32).to_be_bytes()
        );
        let ctx_short = a.dleq_domain_context(&base, b"a");
        let ctx_long = a.dleq_domain_context(&base, b"ab");
        assert_ne!(ctx_short, ctx_long);
        assert_eq!(ctx_long.len(), ctx_short.len() + 1);
        assert_ne!(
            &ctx_short[dom.len()..dom.len() + 4],
            &ctx_long[dom.len()..dom.len() + 4],
            "length prefix must change when role_tag length changes"
        );
    }

    #[test]
    fn validate_params_rejects_mismatched_and_zero_fields() {
        let a = EvmAdapter::new(42161, "http://localhost".into(), [0xEE; 20]).unwrap();
        let ok = params(42161);
        assert!(a.validate_params(&ok).is_ok());

        let mut bad = ok.clone();
        bad.chain_id = 8453;
        assert!(a.validate_params(&bad).is_err(), "chain_id mismatch must be rejected");

        let mut bad = ok.clone();
        bad.escrow = [0xDD; 20];
        assert!(a.validate_params(&bad).is_err(), "escrow mismatch must be rejected");

        let mut bad = ok.clone();
        bad.amount_atomic = 0;
        assert!(a.validate_params(&bad).is_err(), "zero amount must be rejected");

        let mut bad = ok.clone();
        bad.xmr_amount_piconero = 0;
        assert!(a.validate_params(&bad).is_err(), "zero XMR amount must be rejected");

        let mut bad = ok.clone();
        bad.depositor = [0u8; 20];
        assert!(a.validate_params(&bad).is_err(), "zero depositor must be rejected");

        let mut bad = ok.clone();
        bad.recipient = [0u8; 20];
        assert!(a.validate_params(&bad).is_err(), "zero recipient must be rejected");

        let mut bad = ok.clone();
        bad.claim_commitment = [0u8; 20];
        assert!(a.validate_params(&bad).is_err(), "zero claim_commitment must be rejected");

        let mut bad = ok.clone();
        bad.refund_commitment = [0u8; 20];
        assert!(a.validate_params(&bad).is_err(), "zero refund_commitment must be rejected");

        let mut bad = ok.clone();
        bad.t1 = bad.t0 + 299;
        assert!(a.validate_params(&bad).is_err(), "t1 < t0 + 300 must be rejected");

        let mut edge = ok.clone();
        edge.t1 = edge.t0 + 300;
        assert!(a.validate_params(&edge).is_ok(), "t1 == t0 + 300 is the minimum allowed");
    }

    #[test]
    fn dleq_proof_bound_to_other_xmr_network_or_amount_is_refused() {
        use crate::dleq::{
            generate_adaptor_secret, prove_cross_curve_dleq, verify_cross_curve_dleq,
            REQUIRED_DLEQ_ROUNDS,
        };

        let a = EvmAdapter::new(42161, "http://localhost".into(), [0xEE; 20]).unwrap();
        let honest = params(42161); // MoneroNetwork::Mainnet, 150_000_000_000 piconero
        let (secret, _secp, _ed) = generate_adaptor_secret();
        let ctx = a.dleq_domain_context(&honest, b"recipient");
        let (t_secp, t_ed, proof) =
            prove_cross_curve_dleq(&secret, &ctx, REQUIRED_DLEQ_ROUNDS).unwrap();
        assert!(
            verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &ctx),
            "honest-context proof must verify"
        );

        // Attack: replay the same proof for a swap quoted on another
        // Monero network (e.g. stagenet XMR for mainnet-priced USDT).
        let mut evil_net = honest.clone();
        evil_net.monero_network = MoneroNetwork::Stagenet;
        let evil_net_ctx = a.dleq_domain_context(&evil_net, b"recipient");
        assert_ne!(ctx, evil_net_ctx, "context must bind Monero network");
        assert!(
            !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &evil_net_ctx),
            "proof bound to mainnet must be refused for stagenet params"
        );

        // Attack: replay the same proof for a different XMR amount
        // (e.g. lock less XMR than the EVM leg was priced against).
        let mut evil_amt = honest.clone();
        evil_amt.xmr_amount_piconero = honest.xmr_amount_piconero - 1;
        let evil_amt_ctx = a.dleq_domain_context(&evil_amt, b"recipient");
        assert_ne!(ctx, evil_amt_ctx, "context must bind XMR amount");
        assert!(
            !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &evil_amt_ctx),
            "proof bound to the quoted XMR amount must be refused for another amount"
        );

        let mut evil_testnet = honest.clone();
        evil_testnet.monero_network = MoneroNetwork::Testnet;
        assert!(
            !verify_cross_curve_dleq(
                &t_secp,
                &t_ed,
                &proof,
                &a.dleq_domain_context(&evil_testnet, b"recipient")
            ),
            "proof bound to mainnet must be refused for testnet params"
        );
    }
}
