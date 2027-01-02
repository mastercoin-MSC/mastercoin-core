//! Durable crash-safe disk persistence for EVM counterparty atomic swaps
//! (`BTC/XMR <-> Arbitrum/Base/Ethereum/Polygon`).
//!
//! Persists per-swap state in `<journal_dir>/<swap_id_hex>.json` using atomic
//! `create_new` (`0600` on Unix) + `write_all` + `sync_all` + `rename` +
//! directory fsync, with strict integrity verification on both `save` and
//! `load`, monotonic phase transitions, cross-swap commitment-reuse guards,
//! secret redaction in `Debug`, and volatile zeroization on `Drop` / scrub.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mastercoin_wire::hex;

use crate::adapter::evm::{chain_by_id, commitment_from_secp_point, EvmJournalState, EvmLockHandle, EvmLockParams};
use crate::adapter::evm_rpc::{compute_evm_swap_id, EvmSwapTuple};
use crate::journal::zeroize_slice;
use crate::monero_leg::MoneroNetwork;
use crate::secp340::{mul_g_ct, Scalar};
use crate::swap_leg::SwapError;

/// Current on-disk schema version for [`EvmSwapJournalRecord`].
pub const EVM_JOURNAL_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted EVM journal file size (`128 KiB`); legitimate records are < 4 KiB.
pub const MAX_EVM_JOURNAL_FILE_BYTES: u64 = 128 * 1024;

/// Maximum nesting depth for the zero-dependency JSON parser.
const MAX_JSON_DEPTH: usize = 16;

fn zeroize_opt_32(opt: &mut Option<[u8; 32]>) {
    if let Some(arr) = opt.as_mut() {
        zeroize_slice(arr);
    }
    *opt = None;
}

/// Local participant role in an EVM atomic swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmSwapRole {
    /// Locks ETH/ERC-20 on EVM with `refund_commitment = ethAddr(s_a * G)`;
    /// learns `s_b` from EVM claim to sweep counterparty leg.
    EvmDepositor,
    /// Locks counterparty leg (BTC Taproot / XMR); claims EVM by revealing `s_b`
    /// (`claim_commitment = ethAddr(s_b * G)`) or learns `s_a` from EVM refund.
    CounterpartyLocker,
}

impl EvmSwapRole {
    fn as_str(&self) -> &'static str {
        match self {
            Self::EvmDepositor => "evm_depositor",
            Self::CounterpartyLocker => "counterparty_locker",
        }
    }

    fn from_str(s: &str) -> Result<Self, SwapError> {
        match s {
            "evm_depositor" => Ok(Self::EvmDepositor),
            "counterparty_locker" => Ok(Self::CounterpartyLocker),
            other => Err(SwapError::InvalidState(format!(
                "unknown EVM journal role '{other}'"
            ))),
        }
    }
}

/// Counterparty leg rail paired with the EVM escrow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmSwapRail {
    BtcTaprootToEvm,
    XmrToEvm,
}

impl EvmSwapRail {
    fn as_str(&self) -> &'static str {
        match self {
            Self::BtcTaprootToEvm => "btc_taproot_to_evm",
            Self::XmrToEvm => "xmr_to_evm",
        }
    }

    fn from_str(s: &str) -> Result<Self, SwapError> {
        match s {
            "btc_taproot_to_evm" => Ok(Self::BtcTaprootToEvm),
            "xmr_to_evm" => Ok(Self::XmrToEvm),
            other => Err(SwapError::InvalidState(format!(
                "unknown EVM journal rail '{other}'"
            ))),
        }
    }
}

/// Monotonic crash-recovery phase for an EVM atomic swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmSwapPhase {
    Planned,
    EvmLocked,
    CounterpartyLocked,
    ReadySignaled,
    EvmClaimBroadcast,
    EvmRefundBroadcast,
    EvmClaimed,
    EvmRefunded,
    Completed,
    RefundedComplete,
}

impl EvmSwapPhase {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed | Self::RefundedComplete)
    }

    /// Monotonic lifecycle ordering preventing backward phase regressions.
    /// Claim and refund broadcast/finalized share ranks so a losing race can
    /// still transition to the winning on-chain outcome before terminal state.
    pub fn rank(&self) -> u8 {
        match self {
            Self::Planned => 0,
            Self::EvmLocked => 1,
            Self::CounterpartyLocked => 2,
            Self::ReadySignaled => 3,
            Self::EvmClaimBroadcast | Self::EvmRefundBroadcast => 4,
            Self::EvmClaimed | Self::EvmRefunded => 5,
            Self::Completed | Self::RefundedComplete => 6,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::EvmLocked => "evm_locked",
            Self::CounterpartyLocked => "counterparty_locked",
            Self::ReadySignaled => "ready_signaled",
            Self::EvmClaimBroadcast => "evm_claim_broadcast",
            Self::EvmRefundBroadcast => "evm_refund_broadcast",
            Self::EvmClaimed => "evm_claimed",
            Self::EvmRefunded => "evm_refunded",
            Self::Completed => "completed",
            Self::RefundedComplete => "refunded_complete",
        }
    }

    fn from_str(s: &str) -> Result<Self, SwapError> {
        match s {
            "planned" => Ok(Self::Planned),
            "evm_locked" => Ok(Self::EvmLocked),
            "counterparty_locked" => Ok(Self::CounterpartyLocked),
            "ready_signaled" => Ok(Self::ReadySignaled),
            "evm_claim_broadcast" => Ok(Self::EvmClaimBroadcast),
            "evm_refund_broadcast" => Ok(Self::EvmRefundBroadcast),
            "evm_claimed" => Ok(Self::EvmClaimed),
            "evm_refunded" => Ok(Self::EvmRefunded),
            "completed" => Ok(Self::Completed),
            "refunded_complete" => Ok(Self::RefundedComplete),
            other => Err(SwapError::InvalidState(format!(
                "unknown EVM journal phase '{other}'"
            ))),
        }
    }
}

/// Sensitive scalars persisted for crash recovery. Redacted in `Debug` and
/// volatile-zeroized on `Drop`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EvmSwapSecrets {
    /// Local secret matching `refund_commitment` (`EvmDepositor`: `s_a`) or
    /// `claim_commitment` (`CounterpartyLocker`: `s_b`), 32-byte big-endian.
    pub local_secret_be: Option<[u8; 32]>,
    /// Verified peer secret learned on-chain (`EvmDepositor`: `s_b` from claim;
    /// `CounterpartyLocker`: `s_a` from refund), 32-byte big-endian.
    pub extracted_peer_secret_be: Option<[u8; 32]>,
    /// Optional Monero lock view secret key (little-endian scalar mod `ED_L`).
    pub xmr_view_sk_le: Option<[u8; 32]>,
    /// Optional Bitcoin Taproot refund secret key (big-endian scalar mod `N`).
    pub btc_refund_sk_be: Option<[u8; 32]>,
}

impl EvmSwapSecrets {
    pub fn zeroize(&mut self) {
        zeroize_opt_32(&mut self.local_secret_be);
        zeroize_opt_32(&mut self.extracted_peer_secret_be);
        zeroize_opt_32(&mut self.xmr_view_sk_le);
        zeroize_opt_32(&mut self.btc_refund_sk_be);
    }

    pub fn is_empty(&self) -> bool {
        self.local_secret_be.is_none()
            && self.extracted_peer_secret_be.is_none()
            && self.xmr_view_sk_le.is_none()
            && self.btc_refund_sk_be.is_none()
    }
}

impl fmt::Debug for EvmSwapSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvmSwapSecrets")
            .field(
                "local_secret_be",
                &self.local_secret_be.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "extracted_peer_secret_be",
                &self.extracted_peer_secret_be.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "xmr_view_sk_le",
                &self.xmr_view_sk_le.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "btc_refund_sk_be",
                &self.btc_refund_sk_be.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

impl Drop for EvmSwapSecrets {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Complete crash-recoverable state record for an EVM atomic swap.
#[derive(Clone, Debug)]
pub struct EvmSwapJournalRecord {
    pub version: u32,
    pub swap_id: [u8; 32],
    pub role: EvmSwapRole,
    pub rail: EvmSwapRail,
    pub phase: EvmSwapPhase,
    pub evm: EvmJournalState,
    // Counterparty lock metadata (BTC Taproot or Monero)
    pub counterparty_lock_txid: Option<String>,
    pub counterparty_lock_vout: Option<u32>,
    pub counterparty_csv_blocks: Option<u32>,
    pub counterparty_lock_height: Option<u64>,
    pub xmr_lock_address: Option<String>,
    pub xmr_lock_spend_pk: Option<[u8; 32]>,
    pub xmr_lock_view_pk: Option<[u8; 32]>,
    pub xmr_restore_height: Option<u64>,
    // Settlement & recovery metadata
    pub evm_claim_tx_hash: Option<String>,
    pub evm_refund_tx_hash: Option<String>,
    pub counterparty_claim_txid: Option<String>,
    pub counterparty_refund_txid: Option<String>,
    pub payout_override_address: Option<[u8; 20]>,
    pub sweep_dest_address: Option<String>,
    pub secrets: EvmSwapSecrets,
}

fn verify_secp_secret_matches_eth_commitment(
    label: &str,
    secret_be: &[u8; 32],
    expected_commitment: &[u8; 20],
) -> Result<(), SwapError> {
    let mut sk = Scalar::from_be_bytes_exact(secret_be).ok_or_else(|| {
        SwapError::InvalidProof(format!("{label} is not a canonical secp256k1 scalar"))
    })?;
    if sk.is_zero() {
        return Err(SwapError::InvalidProof(format!("{label} must be non-zero")));
    }
    let derived = commitment_from_secp_point(mul_g_ct(sk));
    sk.zeroize();
    let derived = derived?;
    if derived != *expected_commitment {
        return Err(SwapError::InvalidProof(format!(
            "{label} does not match expected Ethereum commitment 0x{}",
            hex::encode(expected_commitment)
        )));
    }
    Ok(())
}

impl EvmSwapJournalRecord {
    /// Fail-closed structural and cryptographic integrity verification run on
    /// both `save` and `load`.
    pub fn validate_integrity(&self) -> Result<(), SwapError> {
        if self.version != EVM_JOURNAL_SCHEMA_VERSION {
            return Err(SwapError::InvalidState(format!(
                "unsupported EVM journal schema version {} (expected {EVM_JOURNAL_SCHEMA_VERSION})",
                self.version
            )));
        }
        if self.swap_id == [0u8; 32] {
            return Err(SwapError::InvalidState(
                "EVM journal swap_id must be non-zero".into(),
            ));
        }
        let p = &self.evm.params;
        if chain_by_id(p.chain_id).is_none() {
            return Err(SwapError::InvalidState(format!(
                "unsupported EVM chain_id {} in journal",
                p.chain_id
            )));
        }
        for (name, addr) in [
            ("escrow", p.escrow),
            ("depositor", p.depositor),
            ("recipient", p.recipient),
            ("claim_commitment", p.claim_commitment),
            ("refund_commitment", p.refund_commitment),
        ] {
            if addr == [0u8; 20] {
                return Err(SwapError::InvalidState(format!(
                    "EVM journal {name} address must be non-zero"
                )));
            }
        }
        if p.depositor == p.recipient {
            return Err(SwapError::InvalidState(
                "EVM journal depositor and recipient must be distinct".into(),
            ));
        }
        if p.claim_commitment == p.refund_commitment {
            return Err(SwapError::InvalidState(
                "EVM journal claim_commitment and refund_commitment must be distinct".into(),
            ));
        }
        if p.amount_atomic == 0 {
            return Err(SwapError::InvalidState(
                "EVM journal amount_atomic must be > 0".into(),
            ));
        }
        if p.t0 == 0 || p.t0 >= p.t1 {
            return Err(SwapError::InvalidState(format!(
                "EVM journal invalid timelocks t0={} t1={} (require 0 < t0 < t1)",
                p.t0, p.t1
            )));
        }
        if self.payout_override_address == Some([0u8; 20]) {
            return Err(SwapError::InvalidState(
                "EVM journal payout_override_address must be non-zero when present".into(),
            ));
        }

        if let Some(ref h) = self.evm.handle {
            let tuple = EvmSwapTuple {
                depositor: p.depositor,
                recipient: p.recipient,
                asset: p.asset,
                amount: p.amount_atomic,
                claim_commitment: p.claim_commitment,
                refund_commitment: p.refund_commitment,
                t0: p.t0,
                t1: p.t1,
                nonce: h.nonce,
            };
            let recomputed = compute_evm_swap_id(p.chain_id, &p.escrow, &tuple);
            if h.swap_id != recomputed {
                return Err(SwapError::InvalidProof(
                    "EVM journal handle.swap_id does not match recomputed compute_evm_swap_id"
                        .into(),
                ));
            }
            if self.swap_id != h.swap_id {
                return Err(SwapError::InvalidProof(
                    "EVM journal record swap_id does not match handle.swap_id".into(),
                ));
            }
        }

        if let Some(ref sec) = self.secrets.local_secret_be {
            let (label, expected) = match self.role {
                EvmSwapRole::EvmDepositor => ("local_secret_be (s_a)", &p.refund_commitment),
                EvmSwapRole::CounterpartyLocker => ("local_secret_be (s_b)", &p.claim_commitment),
            };
            verify_secp_secret_matches_eth_commitment(label, sec, expected)?;
        }
        if let Some(ref peer_sec) = self.secrets.extracted_peer_secret_be {
            let (label, expected) = match self.role {
                EvmSwapRole::EvmDepositor => {
                    ("extracted_peer_secret_be (s_b)", &p.claim_commitment)
                }
                EvmSwapRole::CounterpartyLocker => {
                    ("extracted_peer_secret_be (s_a)", &p.refund_commitment)
                }
            };
            verify_secp_secret_matches_eth_commitment(label, peer_sec, expected)?;
        }
        Ok(())
    }

    /// Volatile-zeroize all persisted secrets ONLY once the record is in a
    /// terminal phase AND EVM finality confirmations meet `min_evm_confs >= 1`.
    pub fn scrub_secrets_after_confirmed_terminal(
        &mut self,
        confirmed_evm_confs: u64,
        min_evm_confs: u64,
    ) -> Result<(), SwapError> {
        if !self.phase.is_terminal() {
            return Err(SwapError::InvalidState(format!(
                "refusing to scrub EVM journal secrets in non-terminal phase {:?}",
                self.phase
            )));
        }
        if min_evm_confs == 0 || confirmed_evm_confs < min_evm_confs {
            return Err(SwapError::InvalidState(format!(
                "refusing to scrub EVM journal secrets at {confirmed_evm_confs} confirmations (floor {min_evm_confs})"
            )));
        }
        self.secrets.zeroize();
        Ok(())
    }

    fn to_json(&self) -> String {
        let mut s = String::with_capacity(1024);
        s.push('{');
        push_u64(&mut s, "version", self.version as u64, true);
        push_hex(&mut s, "swap_id", &self.swap_id);
        push_str(&mut s, "role", self.role.as_str());
        push_str(&mut s, "rail", self.rail.as_str());
        push_str(&mut s, "phase", self.phase.as_str());

        let p = &self.evm.params;
        s.push_str(r#","evm_params":{"#);
        push_u64(&mut s, "chain_id", p.chain_id, true);
        push_hex(&mut s, "escrow", &p.escrow);
        push_hex(&mut s, "asset", &p.asset);
        push_str(&mut s, "amount_atomic", &p.amount_atomic.to_string());
        push_str(&mut s, "monero_network", monero_net_str(p.monero_network));
        push_str(
            &mut s,
            "xmr_amount_piconero",
            &p.xmr_amount_piconero.to_string(),
        );
        push_hex(&mut s, "depositor", &p.depositor);
        push_hex(&mut s, "recipient", &p.recipient);
        push_hex(&mut s, "claim_commitment", &p.claim_commitment);
        push_hex(&mut s, "refund_commitment", &p.refund_commitment);
        push_u64(&mut s, "t0", p.t0, false);
        push_u64(&mut s, "t1", p.t1, false);
        push_hex(&mut s, "quote_nonce", &p.quote_nonce);
        s.push('}');

        s.push_str(r#","evm_handle":"#);
        match &self.evm.handle {
            None => s.push_str("null"),
            Some(h) => {
                s.push('{');
                push_hex_first(&mut s, "swap_id", &h.swap_id);
                push_u64(&mut s, "nonce", h.nonce, false);
                push_str(&mut s, "lock_tx_hash", &h.lock_tx_hash);
                push_u64(&mut s, "lock_block", h.lock_block, false);
                s.push('}');
            }
        }

        push_opt_str(&mut s, "counterparty_lock_txid", self.counterparty_lock_txid.as_deref());
        push_opt_u64(
            &mut s,
            "counterparty_lock_vout",
            self.counterparty_lock_vout.map(|v| v as u64),
        );
        push_opt_u64(
            &mut s,
            "counterparty_csv_blocks",
            self.counterparty_csv_blocks.map(|v| v as u64),
        );
        push_opt_u64(&mut s, "counterparty_lock_height", self.counterparty_lock_height);
        push_opt_str(&mut s, "xmr_lock_address", self.xmr_lock_address.as_deref());
        push_opt_hex(&mut s, "xmr_lock_spend_pk", self.xmr_lock_spend_pk.as_ref());
        push_opt_hex(&mut s, "xmr_lock_view_pk", self.xmr_lock_view_pk.as_ref());
        push_opt_u64(&mut s, "xmr_restore_height", self.xmr_restore_height);
        push_opt_str(&mut s, "evm_claim_tx_hash", self.evm_claim_tx_hash.as_deref());
        push_opt_str(&mut s, "evm_refund_tx_hash", self.evm_refund_tx_hash.as_deref());
        push_opt_str(
            &mut s,
            "counterparty_claim_txid",
            self.counterparty_claim_txid.as_deref(),
        );
        push_opt_str(
            &mut s,
            "counterparty_refund_txid",
            self.counterparty_refund_txid.as_deref(),
        );
        push_opt_hex(
            &mut s,
            "payout_override_address",
            self.payout_override_address.as_ref(),
        );
        push_opt_str(&mut s, "sweep_dest_address", self.sweep_dest_address.as_deref());

        s.push_str(r#","secrets":{"#);
        push_opt_hex_first(&mut s, "local_secret_be", self.secrets.local_secret_be.as_ref());
        push_opt_hex(
            &mut s,
            "extracted_peer_secret_be",
            self.secrets.extracted_peer_secret_be.as_ref(),
        );
        push_opt_hex(&mut s, "xmr_view_sk_le", self.secrets.xmr_view_sk_le.as_ref());
        push_opt_hex(
            &mut s,
            "btc_refund_sk_be",
            self.secrets.btc_refund_sk_be.as_ref(),
        );
        s.push_str("}}");
        s
    }

    fn from_json(input: &str) -> Result<Self, SwapError> {
        let root = JsonParser::new(input).parse_object()?;
        let version_u64 = req_u64(&root, "version")?;
        let version = u32::try_from(version_u64)
            .map_err(|_| SwapError::InvalidState("EVM journal version overflow".into()))?;
        let swap_id = req_hex::<32>(&root, "swap_id")?;
        let role = EvmSwapRole::from_str(req_str(&root, "role")?)?;
        let rail = EvmSwapRail::from_str(req_str(&root, "rail")?)?;
        let phase = EvmSwapPhase::from_str(req_str(&root, "phase")?)?;

        let ep = req_obj(&root, "evm_params")?;
        let params = EvmLockParams {
            chain_id: req_u64(ep, "chain_id")?,
            escrow: req_hex::<20>(ep, "escrow")?,
            asset: req_hex::<20>(ep, "asset")?,
            amount_atomic: req_u128_str(ep, "amount_atomic")?,
            monero_network: parse_monero_net(req_str(ep, "monero_network")?)?,
            xmr_amount_piconero: req_u128_str(ep, "xmr_amount_piconero")?,
            depositor: req_hex::<20>(ep, "depositor")?,
            recipient: req_hex::<20>(ep, "recipient")?,
            claim_commitment: req_hex::<20>(ep, "claim_commitment")?,
            refund_commitment: req_hex::<20>(ep, "refund_commitment")?,
            t0: req_u64(ep, "t0")?,
            t1: req_u64(ep, "t1")?,
            quote_nonce: req_hex::<32>(ep, "quote_nonce")?,
        };

        let handle = match opt_field(&root, "evm_handle") {
            None | Some(JsonVal::Null) => None,
            Some(JsonVal::Obj(ho)) => Some(EvmLockHandle {
                swap_id: req_hex::<32>(ho, "swap_id")?,
                nonce: req_u64(ho, "nonce")?,
                lock_tx_hash: req_str(ho, "lock_tx_hash")?.to_string(),
                lock_block: req_u64(ho, "lock_block")?,
            }),
            Some(_) => {
                return Err(SwapError::InvalidState(
                    "EVM journal evm_handle must be object or null".into(),
                ))
            }
        };

        let sec = req_obj(&root, "secrets")?;
        let secrets = EvmSwapSecrets {
            local_secret_be: opt_hex::<32>(sec, "local_secret_be")?,
            extracted_peer_secret_be: opt_hex::<32>(sec, "extracted_peer_secret_be")?,
            xmr_view_sk_le: opt_hex::<32>(sec, "xmr_view_sk_le")?,
            btc_refund_sk_be: opt_hex::<32>(sec, "btc_refund_sk_be")?,
        };

        let vout = match opt_u64(&root, "counterparty_lock_vout")? {
            Some(v) => Some(u32::try_from(v).map_err(|_| {
                SwapError::InvalidState("counterparty_lock_vout overflow".into())
            })?),
            None => None,
        };
        let csv_blocks = match opt_u64(&root, "counterparty_csv_blocks")? {
            Some(v) => Some(u32::try_from(v).map_err(|_| {
                SwapError::InvalidState("counterparty_csv_blocks overflow".into())
            })?),
            None => None,
        };

        Ok(Self {
            version,
            swap_id,
            role,
            rail,
            phase,
            evm: EvmJournalState { params, handle },
            counterparty_lock_txid: opt_str(&root, "counterparty_lock_txid")?,
            counterparty_lock_vout: vout,
            counterparty_csv_blocks: csv_blocks,
            counterparty_lock_height: opt_u64(&root, "counterparty_lock_height")?,
            xmr_lock_address: opt_str(&root, "xmr_lock_address")?,
            xmr_lock_spend_pk: opt_hex::<32>(&root, "xmr_lock_spend_pk")?,
            xmr_lock_view_pk: opt_hex::<32>(&root, "xmr_lock_view_pk")?,
            xmr_restore_height: opt_u64(&root, "xmr_restore_height")?,
            evm_claim_tx_hash: opt_str(&root, "evm_claim_tx_hash")?,
            evm_refund_tx_hash: opt_str(&root, "evm_refund_tx_hash")?,
            counterparty_claim_txid: opt_str(&root, "counterparty_claim_txid")?,
            counterparty_refund_txid: opt_str(&root, "counterparty_refund_txid")?,
            payout_override_address: opt_hex::<20>(&root, "payout_override_address")?,
            sweep_dest_address: opt_str(&root, "sweep_dest_address")?,
            secrets,
        })
    }
}

/// Atomic crash-safe directory journal for EVM swaps (`0700` dir, `0600` files).
#[derive(Clone, Debug)]
pub struct EvmSwapJournal {
    dir: PathBuf,
}

impl EvmSwapJournal {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, SwapError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| {
            SwapError::InvalidState(format!("create EVM journal dir {}: {e}", dir.display()))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                SwapError::InvalidState(format!("chmod 0700 EVM journal dir: {e}"))
            })?;
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn record_path(&self, swap_id: &[u8; 32]) -> PathBuf {
        self.dir.join(format!("{}.json", hex::encode(swap_id)))
    }

    /// Validate integrity, enforce monotonic phase ordering and cross-swap
    /// commitment uniqueness, and atomically persist with `0600` + fsync.
    pub fn save(&self, record: &EvmSwapJournalRecord) -> Result<PathBuf, SwapError> {
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        record.validate_integrity()?;

        let final_path = self.record_path(&record.swap_id);
        if final_path.exists() {
            let existing = self.load(&record.swap_id)?;
            if record.phase.rank() < existing.phase.rank() {
                return Err(SwapError::InvalidState(format!(
                    "EVM journal phase regression rejected: {:?} (rank {}) -> {:?} (rank {})",
                    existing.phase,
                    existing.phase.rank(),
                    record.phase,
                    record.phase.rank()
                )));
            }
            if existing.role != record.role {
                return Err(SwapError::InvalidState(
                    "EVM journal role cannot change for an existing swap_id".into(),
                ));
            }
        }

        // Cross-swap commitment uniqueness guard (prevents secret reuse across swaps).
        for other in self.list()? {
            if other.swap_id == record.swap_id {
                continue;
            }
            let p = &record.evm.params;
            let op = &other.evm.params;
            if p.claim_commitment == op.claim_commitment
                || p.claim_commitment == op.refund_commitment
                || p.refund_commitment == op.claim_commitment
                || p.refund_commitment == op.refund_commitment
            {
                return Err(SwapError::InvalidState(format!(
                    "EVM journal refuses commitment reuse between swap {} and existing swap {}",
                    hex::encode(&record.swap_id),
                    hex::encode(&other.swap_id)
                )));
            }
        }

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self.dir.join(format!(
            ".{}.json.tmp.{}.{}",
            hex::encode(&record.swap_id),
            std::process::id(),
            seq
        ));

        let mut payload = record.to_json().into_bytes();
        let write_res: Result<(), SwapError> = (|| {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path).map_err(|e| {
                SwapError::InvalidState(format!(
                    "open tmp EVM journal {}: {e}",
                    tmp_path.display()
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(fs::Permissions::from_mode(0o600)).map_err(|e| {
                    SwapError::InvalidState(format!("chmod 0600 EVM journal: {e}"))
                })?;
            }
            f.write_all(&payload)
                .map_err(|e| SwapError::InvalidState(format!("write tmp EVM journal: {e}")))?;
            f.sync_all()
                .map_err(|e| SwapError::InvalidState(format!("fsync tmp EVM journal: {e}")))?;
            drop(f);

            fs::rename(&tmp_path, &final_path).map_err(|e| {
                SwapError::InvalidState(format!("atomic rename EVM journal: {e}"))
            })?;
            #[cfg(unix)]
            {
                if let Ok(dir_f) = fs::File::open(&self.dir) {
                    let _ = dir_f.sync_all();
                }
            }
            Ok(())
        })();

        zeroize_slice(&mut payload);
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res?;
        Ok(final_path)
    }

    /// Load and integrity-check a single EVM swap record from disk.
    pub fn load(&self, swap_id: &[u8; 32]) -> Result<EvmSwapJournalRecord, SwapError> {
        let path = self.record_path(swap_id);
        let f = fs::File::open(&path).map_err(|e| {
            SwapError::InvalidState(format!("open EVM journal {}: {e}", path.display()))
        })?;
        let mut raw_bytes = Vec::new();
        f.take(MAX_EVM_JOURNAL_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut raw_bytes)
            .map_err(|e| SwapError::InvalidState(format!("read EVM journal: {e}")))?;
        if raw_bytes.len() as u64 > MAX_EVM_JOURNAL_FILE_BYTES {
            zeroize_slice(&mut raw_bytes);
            return Err(SwapError::InvalidState(format!(
                "EVM journal exceeds {MAX_EVM_JOURNAL_FILE_BYTES}-byte limit"
            )));
        }
        let text = match std::str::from_utf8(&raw_bytes) {
            Ok(s) => s,
            Err(e) => {
                zeroize_slice(&mut raw_bytes);
                return Err(SwapError::InvalidState(format!(
                    "EVM journal is not valid UTF-8: {e}"
                )));
            }
        };
        let parsed = EvmSwapJournalRecord::from_json(text);
        zeroize_slice(&mut raw_bytes);
        let rec = parsed?;
        if rec.swap_id != *swap_id {
            return Err(SwapError::InvalidProof(format!(
                "EVM journal filename swap_id {} != payload swap_id {}",
                hex::encode(swap_id),
                hex::encode(&rec.swap_id)
            )));
        }
        rec.validate_integrity()?;
        Ok(rec)
    }

    /// List all valid EVM swap records in deterministic `swap_id` order.
    pub fn list(&self) -> Result<Vec<EvmSwapJournalRecord>, SwapError> {
        let mut out = Vec::new();
        let entries = fs::read_dir(&self.dir).map_err(|e| {
            SwapError::InvalidState(format!("read EVM journal dir {}: {e}", self.dir.display()))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                SwapError::InvalidState(format!("iterate EVM journal dir: {e}"))
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            let stem = &name[..name.len() - 5];
            let Ok(id_bytes) = hex::decode(stem) else {
                continue;
            };
            if id_bytes.len() != 32 {
                continue;
            }
            let swap_id: [u8; 32] = id_bytes.try_into().unwrap();
            out.push(self.load(&swap_id)?);
        }
        out.sort_by_key(|r| r.swap_id);
        Ok(out)
    }
}

fn monero_net_str(net: MoneroNetwork) -> &'static str {
    match net {
        MoneroNetwork::Mainnet => "mainnet",
        MoneroNetwork::Stagenet => "stagenet",
        MoneroNetwork::Testnet => "testnet",
    }
}

fn parse_monero_net(s: &str) -> Result<MoneroNetwork, SwapError> {
    match s {
        "mainnet" => Ok(MoneroNetwork::Mainnet),
        "stagenet" => Ok(MoneroNetwork::Stagenet),
        "testnet" => Ok(MoneroNetwork::Testnet),
        other => Err(SwapError::InvalidState(format!(
            "unknown monero_network '{other}' in EVM journal"
        ))),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r#"\\"#),
            '\n' => out.push_str(r#"\n"#),
            '\r' => out.push_str(r#"\r"#),
            '\t' => out.push_str(r#"\t"#),
            c if (c as u32) < 0x20 => out.push_str(&format!(r#"\u{:04x}"#, c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn push_u64(out: &mut String, k: &str, v: u64, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(k);
    out.push_str(r#"":"#);
    out.push_str(&v.to_string());
}

fn push_str(out: &mut String, k: &str, v: &str) {
    out.push_str(r#",""#);
    out.push_str(k);
    out.push_str(r#"":""#);
    out.push_str(&json_escape(v));
    out.push('"');
}

fn push_hex(out: &mut String, k: &str, v: &[u8]) {
    push_str(out, k, &hex::encode(v));
}

fn push_hex_first(out: &mut String, k: &str, v: &[u8]) {
    out.push('"');
    out.push_str(k);
    out.push_str(r#"":""#);
    out.push_str(&hex::encode(v));
    out.push('"');
}

fn push_opt_str(out: &mut String, k: &str, v: Option<&str>) {
    out.push_str(r#",""#);
    out.push_str(k);
    out.push_str(r#"":"#);
    match v {
        None => out.push_str("null"),
        Some(s) => {
            out.push('"');
            out.push_str(&json_escape(s));
            out.push('"');
        }
    }
}

fn push_opt_u64(out: &mut String, k: &str, v: Option<u64>) {
    out.push_str(r#",""#);
    out.push_str(k);
    out.push_str(r#"":"#);
    match v {
        None => out.push_str("null"),
        Some(n) => out.push_str(&n.to_string()),
    }
}

fn push_opt_hex<const N: usize>(out: &mut String, k: &str, v: Option<&[u8; N]>) {
    out.push_str(r#",""#);
    out.push_str(k);
    out.push_str(r#"":"#);
    match v {
        None => out.push_str("null"),
        Some(arr) => {
            out.push('"');
            out.push_str(&hex::encode(arr));
            out.push('"');
        }
    }
}

fn push_opt_hex_first<const N: usize>(out: &mut String, k: &str, v: Option<&[u8; N]>) {
    out.push('"');
    out.push_str(k);
    out.push_str(r#"":"#);
    match v {
        None => out.push_str("null"),
        Some(arr) => {
            out.push('"');
            out.push_str(&hex::encode(arr));
            out.push('"');
        }
    }
}

// Minimal strict JSON parser (rejects duplicate keys, trailing garbage, deep nesting).
enum JsonVal {
    Null,
    Str(String),
    Num(u64),
    Obj(Vec<(String, JsonVal)>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.pos += 1;
        }
    }

    fn parse_object(&mut self) -> Result<Vec<(String, JsonVal)>, SwapError> {
        let obj = self.parse_obj_inner()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(SwapError::InvalidState(
                "trailing bytes after EVM journal JSON".into(),
            ));
        }
        Ok(obj)
    }

    fn parse_obj_inner(&mut self) -> Result<Vec<(String, JsonVal)>, SwapError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(SwapError::InvalidState(
                "EVM journal JSON nesting depth exceeded".into(),
            ));
        }
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'{') {
            return Err(SwapError::InvalidState("expected '{' in EVM journal".into()));
        }
        self.pos += 1;
        let mut fields = Vec::new();
        let mut seen = HashSet::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(fields);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(SwapError::InvalidState(format!(
                    "duplicate key '{key}' in EVM journal"
                )));
            }
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(SwapError::InvalidState("expected ':' in EVM journal".into()));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value()?;
            fields.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(fields);
                }
                _ => {
                    return Err(SwapError::InvalidState(
                        "expected ',' or '}' in EVM journal".into(),
                    ))
                }
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonVal, SwapError> {
        match self.bytes.get(self.pos) {
            Some(&b'"') => Ok(JsonVal::Str(self.parse_string()?)),
            Some(&b'{') => Ok(JsonVal::Obj(self.parse_obj_inner()?)),
            Some(&b'n') => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err(SwapError::InvalidState("invalid literal in EVM journal".into()))
                }
            }
            Some(c) if c.is_ascii_digit() => {
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| SwapError::InvalidState("invalid number".into()))?;
                let n = s
                    .parse::<u64>()
                    .map_err(|_| SwapError::InvalidState(format!("invalid u64 '{s}'")))?;
                Ok(JsonVal::Num(n))
            }
            _ => Err(SwapError::InvalidState(
                "unexpected value token in EVM journal".into(),
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, SwapError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(SwapError::InvalidState("expected '\"' in EVM journal".into()));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(SwapError::InvalidState("unterminated escape".into()));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let Some(hex_slice) = self.bytes.get(self.pos..self.pos + 4) else {
                                return Err(SwapError::InvalidState("short \\u escape".into()));
                            };
                            let hs = std::str::from_utf8(hex_slice)
                                .map_err(|_| SwapError::InvalidState("invalid \\u escape".into()))?;
                            let code = u32::from_str_radix(hs, 16)
                                .map_err(|_| SwapError::InvalidState("invalid \\u hex".into()))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| SwapError::InvalidState("invalid unicode scalar".into()))?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        _ => {
                            return Err(SwapError::InvalidState("unsupported escape in EVM journal".into()));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(SwapError::InvalidState(
                        "unescaped control character in EVM journal".into(),
                    ));
                }
                c if c < 0x80 => out.push(c as char),
                _ => {
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while end < self.bytes.len() && (self.bytes[end] & 0xC0) == 0x80 {
                        end += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| SwapError::InvalidState("invalid UTF-8 char".into()))?;
                    out.push_str(slice);
                    self.pos = end;
                }
            }
        }
        Err(SwapError::InvalidState("unterminated string in EVM journal".into()))
    }
}

fn opt_field<'a>(obj: &'a [(String, JsonVal)], key: &str) -> Option<&'a JsonVal> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn req_obj<'a>(obj: &'a [(String, JsonVal)], key: &str) -> Result<&'a [(String, JsonVal)], SwapError> {
    match opt_field(obj, key) {
        Some(JsonVal::Obj(inner)) => Ok(inner),
        _ => Err(SwapError::InvalidState(format!(
            "missing or non-object field '{key}' in EVM journal"
        ))),
    }
}

fn req_str<'a>(obj: &'a [(String, JsonVal)], key: &str) -> Result<&'a str, SwapError> {
    match opt_field(obj, key) {
        Some(JsonVal::Str(s)) => Ok(s.as_str()),
        _ => Err(SwapError::InvalidState(format!(
            "missing or non-string field '{key}' in EVM journal"
        ))),
    }
}

fn opt_str(obj: &[(String, JsonVal)], key: &str) -> Result<Option<String>, SwapError> {
    match opt_field(obj, key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(s)) => Ok(Some(s.clone())),
        _ => Err(SwapError::InvalidState(format!(
            "invalid field '{key}' in EVM journal (expected string or null)"
        ))),
    }
}

fn req_u64(obj: &[(String, JsonVal)], key: &str) -> Result<u64, SwapError> {
    match opt_field(obj, key) {
        Some(JsonVal::Num(n)) => Ok(*n),
        _ => Err(SwapError::InvalidState(format!(
            "missing or non-integer field '{key}' in EVM journal"
        ))),
    }
}

fn opt_u64(obj: &[(String, JsonVal)], key: &str) -> Result<Option<u64>, SwapError> {
    match opt_field(obj, key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Num(n)) => Ok(Some(*n)),
        _ => Err(SwapError::InvalidState(format!(
            "invalid field '{key}' in EVM journal (expected u64 or null)"
        ))),
    }
}

fn req_u128_str(obj: &[(String, JsonVal)], key: &str) -> Result<u128, SwapError> {
    let s = req_str(obj, key)?;
    s.parse::<u128>()
        .map_err(|_| SwapError::InvalidState(format!("invalid u128 '{s}' for field '{key}'")))
}

fn req_hex<const N: usize>(obj: &[(String, JsonVal)], key: &str) -> Result<[u8; N], SwapError> {
    let s = req_str(obj, key)?;
    let bytes = hex::decode(s)
        .map_err(|e| SwapError::InvalidState(format!("invalid hex for '{key}': {e}")))?;
    bytes.try_into().map_err(|_| {
        SwapError::InvalidState(format!("field '{key}' must be {N} bytes hex"))
    })
}

fn opt_hex<const N: usize>(obj: &[(String, JsonVal)], key: &str) -> Result<Option<[u8; N]>, SwapError> {
    match opt_field(obj, key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(s)) => {
            let bytes = hex::decode(s)
                .map_err(|e| SwapError::InvalidState(format!("invalid hex for '{key}': {e}")))?;
            let arr: [u8; N] = bytes.try_into().map_err(|_| {
                SwapError::InvalidState(format!("field '{key}' must be {N} bytes hex"))
            })?;
            Ok(Some(arr))
        }
        _ => Err(SwapError::InvalidState(format!(
            "invalid field '{key}' in EVM journal (expected hex string or null)"
        ))),
    }
}
