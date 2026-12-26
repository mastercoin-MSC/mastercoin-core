//! C ABI over `mastercoin-ledger-core` + `mastercoin-stark` for
//! Mastercoin consensus private transfers (issue #751, slice 1).
//!
//! The C++ node hands each witness-carried `PrivateTransfer` to
//! `mcpt_apply_private_transfer`; the Plonky3 proof is verified by
//! the frozen `mastercoin-stark` verifier and the shielded pool
//! moves through the ledger's single `apply_transition_with_private`
//! boundary. Snapshot/restore is the ledger WAL, so a reorg rolls
//! the pool back by replaying a shorter WAL.
//!
//! Shield funding: Omni tallies live in C++. For a Shield the C++
//! caller checks the sender's tally first, then this function
//! credits the same amount inside the ledger under the carrier
//! input's outpoint as a replay-protected deposit id and shields in
//! the same call; any refusal restores the pre-call WAL, so the two
//! steps are atomic from the caller's point of view.

pub mod wire;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, OnceLock};

use mastercoin_ledger_core::wal::WalRecord;
use mastercoin_ledger_core::{
    AccountId, DepositProof, DepositVerifier, L1ExitProof, L1ExitVerifier, LedgerError,
    LedgerNetwork, LedgerState, PrivateDeltaMode, Signature, SignatureVerifier, Transition,
    WalSink, MIN_L1_CONFIRMATIONS,
};
use mastercoin_stark::sha256::sha256;
use mastercoin_stark::Plonky3PrivateVerifier;

pub const MCPT_OK: i32 = 0;
const ERR_NOT_INITIALIZED: i32 = 1;
const ERR_DECODE: i32 = 2;
const ERR_NETWORK_MISMATCH: i32 = 3;
const ERR_INTERNAL: i32 = 19;

fn map_error(e: &LedgerError) -> i32 {
    match e {
        LedgerError::InvalidStarkProof => 4,
        LedgerError::ProofTooLarge => 5,
        LedgerError::NonCanonicalFieldEncoding => 6,
        LedgerError::UnknownMerkleRoot => 7,
        LedgerError::NullifierAlreadySpent => 8,
        LedgerError::DuplicateNullifierInTx => 9,
        LedgerError::InvalidNoteCommitment => 10,
        LedgerError::DuplicateNoteCommitment => 11,
        LedgerError::ShieldedTurnstileExceeded => 12,
        LedgerError::InvalidPrivateStatement => 13,
        LedgerError::BadSignature => 14,
        LedgerError::InsufficientBalance => 15,
        LedgerError::ZeroAmount => 16,
        LedgerError::NonceReplay { .. }
        | LedgerError::NonceGap { .. }
        | LedgerError::NonceExhausted => 17,
        LedgerError::AmountOverflow => 18,
        _ => ERR_INTERNAL,
    }
}

/// Real secp256k1 ECDSA over `SHA256(message)`. Ledger `Signature`
/// is compact `r || s`; it is re-encoded DER and checked with the
/// workspace's strict low-S verifier (`mastercoin-tx`).
struct EcdsaVerifier;
impl SignatureVerifier for EcdsaVerifier {
    fn verify(&self, account: &AccountId, message: &[u8], signature: &Signature) -> bool {
        fn der_int(x: &[u8; 32], out: &mut Vec<u8>) {
            let mut i = 0;
            while i < 31 && x[i] == 0 && x[i + 1] < 0x80 {
                i += 1;
            }
            let body = &x[i..];
            let pad = body[0] >= 0x80;
            out.push(0x02);
            out.push((body.len() + usize::from(pad)) as u8);
            if pad {
                out.push(0);
            }
            out.extend_from_slice(body);
        }
        let (r, s): (&[u8; 32], &[u8; 32]) = (
            signature[..32].try_into().unwrap(),
            signature[32..].try_into().unwrap(),
        );
        let mut inner = Vec::with_capacity(72);
        der_int(r, &mut inner);
        der_int(s, &mut inner);
        let mut der = vec![0x30, inner.len() as u8];
        der.extend_from_slice(&inner);
        let hash = sha256(message);
        mastercoin_tx::verify_ecdsa_der(account, &hash, &der).unwrap_or(false)
    }
}

/// Accepts only the one deposit constructed inside
/// `apply_private_transfer` for Shield funding (the L1 evidence is
/// the carrier transaction itself, already tally-checked by C++).
struct ShieldFundingDeposits {
    expected: Option<DepositProof>,
}
impl DepositVerifier for ShieldFundingDeposits {
    fn verify_deposit(&self, proof: &DepositProof) -> Result<(), LedgerError> {
        if self.expected.as_ref() == Some(proof) {
            Ok(())
        } else {
            Err(LedgerError::DepositUnconfirmed)
        }
    }
}

struct RejectL1Exits;
impl L1ExitVerifier for RejectL1Exits {
    fn verify_l1_exit(&self, _proof: &L1ExitProof) -> Result<(), LedgerError> {
        Err(LedgerError::L1ExitUnconfirmed)
    }
}

#[derive(Default)]
struct VecWalSink {
    bytes: Vec<u8>,
}
impl WalSink for VecWalSink {
    fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
        self.bytes.extend_from_slice(&record.encode()?);
        Ok(())
    }
}

pub struct Pool {
    state: LedgerState,
    wal: VecWalSink,
}

impl Pool {
    pub fn new(network: LedgerNetwork) -> Self {
        Pool { state: LedgerState::with_network(network), wal: VecWalSink::default() }
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.wal.bytes.clone()
    }

    pub fn restore(&mut self, snapshot: &[u8]) -> Result<(), LedgerError> {
        let state = LedgerState::replay_for_network_with_private(
            snapshot,
            self.state.network(),
            &Plonky3PrivateVerifier,
        )?;
        self.state = state;
        self.wal.bytes = snapshot.to_vec();
        Ok(())
    }

    /// Decode + apply one transfer. Pure Rust twin of the C entry
    /// point so tests need no FFI. Refusals change nothing.
    pub fn apply_wire(
        &mut self,
        wire_bytes: &[u8],
        funding_deposit_id: Option<[u8; 36]>,
    ) -> i32 {
        let pre = self.wal.bytes.clone();
        let code = self.apply_wire_inner(wire_bytes, funding_deposit_id);
        if code != MCPT_OK && self.wal.bytes != pre {
            // Shield funding landed but the transfer refused: roll back.
            let _ = self.restore(&pre);
        }
        code
    }

    fn apply_wire_inner(
        &mut self,
        wire_bytes: &[u8],
        funding_deposit_id: Option<[u8; 36]>,
    ) -> i32 {
        let (network, pt) = match wire::decode(wire_bytes) {
            Ok(v) => v,
            Err(_) => return ERR_DECODE,
        };
        if network != self.state.network() {
            return ERR_NETWORK_MISMATCH;
        }
        let deposits = ShieldFundingDeposits {
            expected: match (pt.statement.mode, funding_deposit_id) {
                (PrivateDeltaMode::Shield, Some(id)) => {
                    let from = match &pt.shield_auth {
                        Some(a) => a.from,
                        None => return map_error(&LedgerError::InvalidPrivateStatement),
                    };
                    Some(DepositProof {
                        deposit_id: id,
                        account: from,
                        asset: pt.statement.asset,
                        amount: pt.statement.delta_amount,
                        l1_height: 0,
                        l1_confirmations: MIN_L1_CONFIRMATIONS,
                    })
                }
                (PrivateDeltaMode::Shield, None) => {
                    return map_error(&LedgerError::InvalidPrivateStatement)
                }
                _ => None,
            },
        };
        if let Some(proof) = &deposits.expected {
            let credit = Transition::PegInCredit {
                proof: proof.clone(),
                exit_precommitment: None,
            };
            if let Err(e) = self.state.apply_transition_with_private(
                &credit,
                &EcdsaVerifier,
                &deposits,
                &RejectL1Exits,
                &Plonky3PrivateVerifier,
                &mut self.wal,
            ) {
                // A replayed carrier outpoint re-funding is fine only
                // if this exact deposit already funded a shield whose
                // balance is still there; the shield below will then
                // refuse on nonce/nullifier grounds. Anything else is
                // a hard refusal.
                if e != LedgerError::DepositAlreadyCredited {
                    return map_error(&e);
                }
            }
        }
        match self.state.apply_transition_with_private(
            &Transition::PrivateTransfer(pt),
            &EcdsaVerifier,
            &deposits,
            &RejectL1Exits,
            &Plonky3PrivateVerifier,
            &mut self.wal,
        ) {
            Ok(_) => MCPT_OK,
            Err(e) => map_error(&e),
        }
    }
}

fn pool() -> &'static Mutex<Option<Pool>> {
    static POOL: OnceLock<Mutex<Option<Pool>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(None))
}

fn ffi_or<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

#[no_mangle]
pub extern "C" fn mcpt_init(network_tag: u8) -> i32 {
    ffi_or(ERR_INTERNAL, || {
        let Some(network) = LedgerNetwork::from_tag_byte(network_tag) else {
            return ERR_DECODE;
        };
        *pool().lock().unwrap_or_else(|p| p.into_inner()) = Some(Pool::new(network));
        MCPT_OK
    })
}

#[no_mangle]
pub extern "C" fn mcpt_apply_private_transfer(
    wire_ptr: *const u8,
    wire_len: usize,
    funding_deposit_id: *const u8,
) -> i32 {
    ffi_or(ERR_INTERNAL, || {
        if wire_ptr.is_null() || wire_len == 0 {
            return ERR_DECODE;
        }
        // SAFETY: caller guarantees wire_ptr..+wire_len is readable.
        let wire_bytes = unsafe { std::slice::from_raw_parts(wire_ptr, wire_len) };
        let funding = if funding_deposit_id.is_null() {
            None
        } else {
            // SAFETY: caller guarantees 36 readable bytes when non-null.
            let s = unsafe { std::slice::from_raw_parts(funding_deposit_id, 36) };
            Some(<[u8; 36]>::try_from(s).unwrap())
        };
        let mut guard = pool().lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_mut() {
            Some(p) => p.apply_wire(wire_bytes, funding),
            None => ERR_NOT_INITIALIZED,
        }
    })
}

#[no_mangle]
pub extern "C" fn mcpt_snapshot(out: *mut u8, out_cap: usize) -> i64 {
    ffi_or(-1, || {
        let guard = pool().lock().unwrap_or_else(|p| p.into_inner());
        let Some(p) = guard.as_ref() else { return -1 };
        let snap = p.snapshot();
        if snap.len() > out_cap {
            return snap.len() as i64;
        }
        if !snap.is_empty() {
            if out.is_null() {
                return -1;
            }
            // SAFETY: caller guarantees out_cap writable bytes at out.
            unsafe { std::ptr::copy_nonoverlapping(snap.as_ptr(), out, snap.len()) };
        }
        snap.len() as i64
    })
}

#[no_mangle]
pub extern "C" fn mcpt_restore(snapshot: *const u8, snapshot_len: usize) -> i32 {
    ffi_or(ERR_INTERNAL, || {
        if snapshot_len > 0 && snapshot.is_null() {
            return ERR_DECODE;
        }
        let bytes: &[u8] = if snapshot_len == 0 {
            &[]
        } else {
            // SAFETY: caller guarantees snapshot_len readable bytes.
            unsafe { std::slice::from_raw_parts(snapshot, snapshot_len) }
        };
        let mut guard = pool().lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_mut() {
            Some(p) => match p.restore(bytes) {
                Ok(()) => MCPT_OK,
                Err(e) => map_error(&e),
            },
            None => ERR_NOT_INITIALIZED,
        }
    })
}

#[no_mangle]
pub extern "C" fn mcpt_pool_supply(asset: u32) -> u64 {
    ffi_or(0, || {
        let guard = pool().lock().unwrap_or_else(|p| p.into_inner());
        guard.as_ref().map_or(0, |p| p.state.shielded_supply(asset))
    })
}

#[no_mangle]
pub extern "C" fn mcpt_nullifier_spent(nullifier: *const u8) -> i32 {
    ffi_or(0, || {
        if nullifier.is_null() {
            return 0;
        }
        // SAFETY: caller guarantees 32 readable bytes.
        let s = unsafe { std::slice::from_raw_parts(nullifier, 32) };
        let nf: [u8; 32] = s.try_into().unwrap();
        let guard = pool().lock().unwrap_or_else(|p| p.into_inner());
        i32::from(guard.as_ref().map_or(false, |p| p.state.nullifier_spent(&nf)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_or_returns_error_fallback_on_panic() {
        // A panic inside the FFI boundary must fail closed: the old
        // unwrap_or_default() returned MCPT_OK (0) for i32 results,
        // crediting an unverified transfer as applied.
        let rc = ffi_or(ERR_INTERNAL, || -> i32 { panic!("simulated FFI panic") });
        assert_eq!(rc, ERR_INTERNAL);
        assert_ne!(rc, MCPT_OK);
    }

    #[test]
    fn ffi_or_snapshot_fallback_is_minus_one() {
        let n = ffi_or(-1i64, || -> i64 { panic!("simulated FFI panic") });
        assert_eq!(n, -1);
    }

    #[test]
    fn ffi_or_passes_through_value() {
        assert_eq!(ffi_or(ERR_INTERNAL, || 42), 42);
    }
}
