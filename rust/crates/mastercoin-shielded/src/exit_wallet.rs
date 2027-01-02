//! Holder-side production wallet for the #306 force-exit.
//!
//! `force_exit` proves a holder *can* exit alone and [`crate::exit_l1`]
//! serializes+signs an [`ExitTx`] descriptor in one step. What a real
//! wallet still needed — and what this module adds, without touching
//! the settlement/validation path (`ExitLedger`, rotation, binding
//! registry) or any activation parameter — is the holder flow around
//! that serializer:
//!
//! 1. **Position + current vault state in, exact unsigned L1 bytes
//!    out** ([`build_unsigned_exit`]). An [`ExitPosition`] is the
//!    holder's mirrored [`ExitPackage`] plus the holder's own L1
//!    payout and CPFP-anchor [`Address`]es; a [`VaultUtxoState`] is
//!    the vault UTXO as currently observed on L1. The builder refuses
//!    unless the observed UTXO *is* the position's vault — same
//!    outpoint, same value (the pegged amount, i.e. the vault
//!    denomination), same P2WSH scriptPubKey, unspent — so a stale
//!    package whose backing was rotated or spent can never produce a
//!    spend against the wrong UTXO. The output is deterministic:
//!    identical (position, vault state, fee rate, height) always
//!    yields identical unsigned bytes and an identical BIP143
//!    sighash, which is what an air-gapped / hardware signer signs.
//! 2. **Strict raw-byte parsing** ([`parse_unsigned_exit_raw`],
//!    [`parse_signed_exit_raw`]). Bytes are accepted only if they
//!    deserialize *and* re-serialize to exactly themselves (canonical
//!    CompactSizes, no trailing bytes, no truncation) *and* match the
//!    strict exit shape. Malformed input is refused, never repaired:
//!    no field is defaulted, clamped, or guessed.
//! 3. **Finalize + pre-broadcast audit** ([`finalize_exit`],
//!    [`audit_signed_exit`]). Finalizing re-parses the unsigned bytes,
//!    pins every field against the position, signs through
//!    `exit_l1`'s serializer, and proves the signed transaction
//!    stripped of its witness is byte-identical to the unsigned bytes
//!    the holder reviewed — the reviewed bytes are the spent bytes.
//!
//! Exit transaction shape (pinned from `force_exit`, unchanged):
//! version 2, a single input spending the vault outpoint with
//! `nSequence = EXIT_SEQUENCE` (0xFFFF_FFFD, BIP-125 opt-in RBF +
//! BIP-65 `nLockTime`, `force_exit.rs` `EXIT_SEQUENCE`), `nLockTime = cltv_height` — an **absolute
//! block-height CLTV** (`OP_CHECKLOCKTIMEVERIFY` in the vault witness
//! script); there is no CSV / relative timelock anywhere in the vault
//! script or the exit. Three outputs in order: the holder payout,
//! a zero-value `OP_RETURN "MCEX" || nullifier`, and the
//! holder-controlled CPFP anchor of `CPFP_ANCHOR_SATS`. The fee is
//! paid from the vault itself: `payout + anchor + fee == pegged
//! amount` exactly, with `fee = EXIT_TX_MAX_VSIZE_VB * fee_rate` as
//! computed by `force_exit::build_unilateral_exit` (the single
//! source of fee accounting). The bound covers the signed
//! transaction's true vsize for every standard destination, so
//! `fee_sats >= true_vsize * fee_rate` holds for the bytes that
//! relay (540-F4); [`audit_signed_exit`] re-checks it against the
//! parsed transaction's measured vsize.
//!
//! **Payout floor (wallet policy, documented here):** the payout
//! output may never fall below [`MIN_PAYOUT_SATS`] = 5_460 sats
//! (10x the conservative 546-sat dust bound `exit_l1` applies). If
//! the requested fee would eat the pegged amount below that floor
//! the build is refused with [`ExitWalletError::FeeEatsPayoutFloor`]
//! — the fee is never silently clamped (a clamped fee strands the
//! exit in the mempool) and the payout is never silently shrunk
//! (that would burn the holder's peg). The holder's remedies are a
//! lower fee rate, waiting out the fee market, or CPFP from external
//! funds via the anchor after broadcast. [`max_fee_sats`] exposes
//! the exact fee budget the floor leaves for a given pegged amount.

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_tx::{bip143_p2wsh_sighash, validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::address::Address;
use mastercoin_wire::pq_hash::{
    ct_eq_32, zeroize_bytes, HashMerkleKeypair, HashMerkleSignature,
};
use mastercoin_wire::tx::{OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

use crate::exit_l1::{
    is_standard_spendable_script, nullifier_opreturn_script, parse_exit_transaction,
    parse_mcex_opreturn, serialize_exit_tx, validate_exit_tx, ExitL1Error, ParsedExit,
    SerializedExit, DUST_LIMIT_SATS, SIGHASH_ALL,
};
use crate::force_exit::{
    build_unilateral_exit, derive_nullifier, qsb_escape_digest, verify_qsb_escape_l1_stack,
    ExitPackage, ExitTx, ForceExitError, HybridQsbVaultDescriptor, Outpoint, VaultDescriptor,
    VaultOuterForm, CPFP_ANCHOR_SATS, DENOMINATIONS_SATS, EXIT_MARKER, EXIT_PREIMAGE_LEN,
    EXIT_SEQUENCE, QSB_ESCAPE_WITNESS_STACK_LEN,
};
use crate::secp256k1::{mul_g_ct, AffinePoint, Scalar};
use crate::sha256::{sha256, Sha256};

/// Payout floor: no wallet-built (or wallet-audited) exit may pay the
/// holder less than this. See the module docs for the policy.
pub const MIN_PAYOUT_SATS: u64 = 10 * DUST_LIMIT_SATS; // 5_460
/// `nLockTime` values from this value up are timestamps, not block
/// heights (BIP65). An exit locktime must be a height.
pub const LOCKTIME_HEIGHT_THRESHOLD: u32 = 500_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitWalletError {
    ForceExit(ForceExitError),
    L1(ExitL1Error),
    /// Fee rate of zero: refused rather than silently raised to 1.
    ZeroFeeRate,
    /// The requested fee would push the payout below `MIN_PAYOUT_SATS`.
    FeeEatsPayoutFloor {
        payout_sats: u64,
        floor_sats: u64,
        /// Largest fee the floor permits for this pegged amount.
        max_fee_sats: u64,
    },
    /// The pegged amount cannot fund anchor + floor at all.
    PegTooSmallForFloor { pegged_sats: u64 },
    /// Observed vault UTXO is already spent.
    VaultSpent,
    /// Observed vault UTXO outpoint is not the position's vault.
    VaultOutpointMismatch,
    /// Observed vault UTXO value is not the pegged amount.
    VaultValueMismatch { expected: u64, actual: u64 },
    /// Observed vault UTXO scriptPubKey is not the position's vault script.
    VaultScriptMismatch,
    /// Raw bytes do not deserialize (truncated, trailing, bad counts).
    MalformedSerialization(String),
    /// Bytes deserialize but are not the canonical serialization of
    /// the transaction they decode to.
    NonCanonicalSerialization,
    /// Bytes decode to a transaction that is not the strict exit shape.
    NotAnExitTx(&'static str),
    /// A field disagrees with the position it was audited against.
    PositionMismatch(&'static str),
    /// A payout/anchor address is not on the position's expected
    /// network (540-F2). P2WPKH scriptPubKeys are byte-identical
    /// across networks, so this is checked on the `Address`, never
    /// inferred from the script.
    NetworkMismatch(&'static str),
    /// A holder/operator pubkey is not a valid compressed
    /// secp256k1 point (540-F3).
    InvalidPubkey(&'static str),
    /// The witness signature does not verify as strict DER, low-S
    /// ECDSA by the holder over the BIP-143 SIGHASH_ALL digest of
    /// exactly these bytes (540-F1).
    InvalidSignature,
    /// `fee_sats` does not cover the signed transaction's true
    /// vsize at the audited fee rate (540-F4).
    FeeBelowTrueVsize {
        fee_sats: u64,
        vsize: u64,
        fee_rate_sat_per_vb: u64,
        required_sats: u64,
    },
}

impl std::fmt::Display for ExitWalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForceExit(e) => write!(f, "force-exit check failed: {e}"),
            Self::L1(e) => write!(f, "L1 serialization failed: {e}"),
            Self::FeeEatsPayoutFloor {
                payout_sats,
                floor_sats,
                max_fee_sats,
            } => write!(
                f,
                "fee would leave payout {payout_sats} below floor {floor_sats}; \
                 max fee for this peg is {max_fee_sats} sats"
            ),
            other => write!(f, "{other:?}"),
        }
    }
}
impl std::error::Error for ExitWalletError {}
impl From<ForceExitError> for ExitWalletError {
    fn from(e: ForceExitError) -> Self {
        Self::ForceExit(e)
    }
}
impl From<ExitL1Error> for ExitWalletError {
    fn from(e: ExitL1Error) -> Self {
        Self::L1(e)
    }
}

pub type ExitWalletResult<T> = Result<T, ExitWalletError>;

/// Largest fee a wallet exit may pay from a peg of `pegged_sats`
/// while keeping `payout >= MIN_PAYOUT_SATS` and the full CPFP
/// anchor. `None` when the peg cannot fund anchor + floor at all.
pub fn max_fee_sats(pegged_sats: u64) -> Option<u64> {
    pegged_sats
        .checked_sub(CPFP_ANCHOR_SATS)?
        .checked_sub(MIN_PAYOUT_SATS)
}

/// 540-F3 curve-membership gate for one vault pubkey slot.
///
/// The key must decode as a compressed secp256k1 point and that
/// point must satisfy `is_on_curve()` (`y^2 == x^3 + 7 (mod p)`,
/// not the point at infinity). `validate_compressed_pubkey`
/// (the signing crate's decoder) and `AffinePoint::from_bytes`
/// (this crate's decoder) must agree: a `0x04` prefix in a
/// 33-byte slot, an `x >= p`, the all-zero/infinity encoding, or
/// an `x` whose `x^3 + 7` is a quadratic non-residue is refused
/// with [`ExitWalletError::InvalidPubkey`]. Removing this check
/// lets a mirrored package carrying such a key build an
/// `UnsignedExit` that SegWit `STRICTENC` can never accept.
fn require_on_curve_pubkey(
    pubkey: &[u8; 33],
    label: &'static str,
) -> ExitWalletResult<()> {
    validate_compressed_pubkey(pubkey)
        .map_err(|_| ExitWalletError::InvalidPubkey(label))?;
    let point = AffinePoint::from_bytes(pubkey)
        .map_err(|_| ExitWalletError::InvalidPubkey(label))?;
    if point.infinity || !point.is_on_curve() {
        return Err(ExitWalletError::InvalidPubkey(label));
    }
    Ok(())
}

/// The vault UTXO as currently observed on L1 (node / indexer view).
/// Deliberately a plain observation: the builder, not the caller,
/// decides whether it matches the position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultUtxoState {
    pub outpoint: Outpoint,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub spent: bool,
}

/// A holder's exitable position: the mirrored exit package plus the
/// holder's own L1 destinations. The pegged amount is the vault
/// denomination — fixed-denomination vaults mean there is no other
/// amount a position could claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitPosition {
    pub package: ExitPackage,
    pub payout_address: Address,
    pub anchor_address: Address,
    /// The network this position exits on, bound independently of
    /// the addresses (540-F2): both destinations must be addresses
    /// on exactly this network. It is never derived from a
    /// destination, or swapping both destinations to another
    /// network would move the expectation with them.
    pub expected_network: Network,
}

impl ExitPosition {
    pub fn new(
        package: ExitPackage,
        payout_address: Address,
        anchor_address: Address,
        expected_network: Network,
    ) -> ExitWalletResult<Self> {
        let pos = Self {
            package,
            payout_address,
            anchor_address,
            expected_network,
        };
        pos.validate()?;
        Ok(pos)
    }

    /// The position's pegged amount (vault denomination), in sats.
    pub fn pegged_amount_sats(&self) -> u64 {
        self.package.vault.denomination_sats()
    }
    pub fn payout_script_pubkey(&self) -> Vec<u8> {
        self.payout_address.script_pubkey()
    }
    pub fn anchor_script_pubkey(&self) -> Vec<u8> {
        self.anchor_address.script_pubkey()
    }

    /// Re-verify the mirrored package end to end (vault descriptor,
    /// preimage hash, (note, vault) nullifier pair), that the
    /// holder and operator pubkeys are valid compressed secp256k1
    /// points (540-F3), that both destinations sit on the bound
    /// `expected_network` (540-F2), and that both destinations are
    /// standard spendable scripts. Package fields are
    /// holder-mirrored *data*; a package corrupted in storage is
    /// refused here, before any transaction is built.
    pub fn validate(&self) -> ExitWalletResult<()> {
        let pkg = &self.package;
        pkg.vault.validate()?;
        // 540-F3: a 33-byte slot with a 0x04 prefix, an x >= p, or
        // an x with no curve point can never be spent from; refuse
        // it here instead of building an exit no signature can
        // ever satisfy. `require_on_curve_pubkey` checks curve
        // membership directly (`is_on_curve`) on the holder key
        // and on every operator key, so an off-curve key in any
        // slot refuses before any `UnsignedExit` is emitted.
        require_on_curve_pubkey(pkg.vault.holder_pubkey(), "holder pubkey")?;
        for op in pkg.vault.operator_pubkeys() {
            require_on_curve_pubkey(op, "operator pubkey")?;
        }
        if sha256(&pkg.preimage) != *pkg.vault.exit_preimage_hash() {
            return Err(ForceExitError::BadPreimage.into());
        }
        if pkg.nullifier != derive_nullifier(&pkg.note_commitment, &pkg.vault_outpoint) {
            return Err(ForceExitError::BindingMismatch.into());
        }
        // 540-F2: network is compared on the Address values. The
        // scriptPubKeys alone cannot distinguish networks.
        if self.payout_address.network != self.expected_network {
            return Err(ExitWalletError::NetworkMismatch("payout address network"));
        }
        if self.anchor_address.network != self.expected_network {
            return Err(ExitWalletError::NetworkMismatch("anchor address network"));
        }
        if !is_standard_spendable_script(&self.payout_script_pubkey()) {
            return Err(ExitL1Error::NonStandardScript("payout address").into());
        }
        if !is_standard_spendable_script(&self.anchor_script_pubkey()) {
            return Err(ExitL1Error::NonStandardScript("anchor address").into());
        }
        Ok(())
    }

    /// Pin an observed vault UTXO to this position: unspent, same
    /// outpoint, value exactly the pegged amount, script exactly the
    /// vault's P2WSH scriptPubKey.
    pub fn verify_vault_state(&self, state: &VaultUtxoState) -> ExitWalletResult<()> {
        if state.spent {
            return Err(ExitWalletError::VaultSpent);
        }
        if state.outpoint != self.package.vault_outpoint {
            return Err(ExitWalletError::VaultOutpointMismatch);
        }
        if state.value_sats != self.pegged_amount_sats() {
            return Err(ExitWalletError::VaultValueMismatch {
                expected: self.pegged_amount_sats(),
                actual: state.value_sats,
            });
        }
        if state.script_pubkey != self.package.vault.script_pubkey()? {
            return Err(ExitWalletError::VaultScriptMismatch);
        }
        Ok(())
    }
}

/// A deterministic, unsigned force-exit transaction: the exact L1
/// bytes the holder reviews, plus the BIP143 sighash a signer signs.
/// `raw` is the legacy (witness-free) serialization; signing only
/// adds the witness, it never changes a reviewed byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedExit {
    pub exit: ExitTx,
    pub tx: Transaction,
    pub raw: Vec<u8>,
    pub sighash: [u8; 32],
    pub pegged_sats: u64,
    pub payout_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
}

/// Build the exact unsigned L1 exit transaction for `position`
/// against the currently observed `vault_state`, deterministically.
///
/// Refuses (never repairs) when: the package or vault state does not
/// verify against the position, the CLTV height has not matured at
/// `at_height`, the fee rate is zero, or the resulting fee would eat
/// the payout below [`MIN_PAYOUT_SATS`].
pub fn build_unsigned_exit(
    position: &ExitPosition,
    vault_state: &VaultUtxoState,
    fee_rate_sat_per_vb: u64,
    at_height: u32,
) -> ExitWalletResult<UnsignedExit> {
    position.validate()?;
    position.verify_vault_state(vault_state)?;
    if fee_rate_sat_per_vb == 0 {
        return Err(ExitWalletError::ZeroFeeRate);
    }
    let pegged = position.pegged_amount_sats();
    let max_fee = max_fee_sats(pegged)
        .ok_or(ExitWalletError::PegTooSmallForFloor { pegged_sats: pegged })?;
    // Single source of accounting: force_exit's descriptor builder
    // (CLTV maturity, pair re-verification, fee sized on the
    // true-vsize bound `EXIT_TX_MAX_VSIZE_VB * rate`, payout = peg
    // - fee - anchor). The wallet adds only the floor.
    let exit = build_unilateral_exit(&position.package, fee_rate_sat_per_vb, at_height)?;
    validate_exit_tx(&exit, &position.package)?;
    if exit.payout_sats < MIN_PAYOUT_SATS {
        return Err(ExitWalletError::FeeEatsPayoutFloor {
            payout_sats: exit.payout_sats,
            floor_sats: MIN_PAYOUT_SATS,
            max_fee_sats: max_fee,
        });
    }
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: WireOutPoint {
                txid: exit.vault_outpoint.tx_hash,
                vout: exit.vault_outpoint.vout,
            },
            script_sig: Vec::new(),
            // Written verbatim from the descriptor (M5): 0xFFFFFFFF
            // here would disable the CLTV locktime.
            sequence: exit.sequence,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: exit.payout_sats,
                script_pubkey: position.payout_script_pubkey(),
            },
            TxOut {
                value: 0,
                script_pubkey: nullifier_opreturn_script(&exit.nullifier),
            },
            TxOut {
                value: exit.anchor_sats,
                script_pubkey: position.anchor_script_pubkey(),
            },
        ],
        // Absolute block-height CLTV, never a relative (CSV) lock.
        lock_time: exit.locktime,
    };
    let sighash = bip143_p2wsh_sighash(
        &tx,
        0,
        &position.package.vault.witness_script(),
        pegged,
    )
    .map_err(|e| ExitWalletError::L1(ExitL1Error::Wire(e.to_string())))?;
    let raw = tx.serialize();
    let unsigned = UnsignedExit {
        payout_sats: exit.payout_sats,
        anchor_sats: exit.anchor_sats,
        fee_sats: exit.fee_sats,
        exit,
        tx,
        raw,
        sighash,
        pegged_sats: pegged,
    };
    // Round-trip self-audit: our own bytes must strict-parse back to
    // the exact descriptor we claim to have built.
    let parsed = parse_unsigned_exit_raw(&unsigned.raw)?;
    if parsed.to_exit_tx(pegged)? != unsigned.exit
        || parsed.payout_script_pubkey != position.payout_script_pubkey()
        || parsed.anchor_script_pubkey != position.anchor_script_pubkey()
    {
        return Err(ExitWalletError::NonCanonicalSerialization);
    }
    Ok(unsigned)
}

/// Fields recovered from strict-parsed unsigned exit bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUnsignedExit {
    pub vault_outpoint: Outpoint,
    pub locktime: u32,
    pub sequence: u32,
    pub payout_sats: u64,
    pub payout_script_pubkey: Vec<u8>,
    pub anchor_sats: u64,
    pub anchor_script_pubkey: Vec<u8>,
    pub nullifier: [u8; 32],
    pub nullifier_opreturn: Vec<u8>,
}

impl ParsedUnsignedExit {
    /// Recover the descriptor given the spent vault's pegged amount
    /// (`fee = peg - payout - anchor`, as in `exit_l1`).
    pub fn to_exit_tx(&self, pegged_sats: u64) -> ExitWalletResult<ExitTx> {
        let fee = pegged_sats
            .checked_sub(self.payout_sats)
            .and_then(|v| v.checked_sub(self.anchor_sats))
            .ok_or(ExitWalletError::PositionMismatch("outputs exceed pegged amount"))?;
        if fee == 0 {
            return Err(ExitL1Error::ZeroFee.into());
        }
        Ok(ExitTx {
            vault_outpoint: self.vault_outpoint,
            locktime: self.locktime,
            sequence: self.sequence,
            payout_sats: self.payout_sats,
            anchor_sats: self.anchor_sats,
            fee_sats: fee,
            nullifier: self.nullifier,
            nullifier_opreturn: self.nullifier_opreturn.clone(),
        })
    }
}

/// Deserialize raw bytes and require them to be the *canonical*
/// serialization of the transaction they decode to. Truncation,
/// trailing bytes, and non-canonical CompactSizes are all refused
/// by the wire codec; the re-serialization equality additionally
/// refuses any form that decodes but is not byte-canonical (e.g. a
/// segwit marker around a witness-free transaction).
fn deserialize_canonical(raw: &[u8]) -> ExitWalletResult<Transaction> {
    let tx = Transaction::deserialize(raw)
        .map_err(|e| ExitWalletError::MalformedSerialization(e.to_string()))?;
    if tx.serialize().as_slice() != raw {
        return Err(ExitWalletError::NonCanonicalSerialization);
    }
    Ok(tx)
}

/// Strictly parse raw bytes as an *unsigned* wallet exit: canonical
/// bytes, version 2, exactly 1 input / 3 outputs, empty scriptSig
/// and empty witness, `EXIT_SEQUENCE`, a block-height locktime,
/// payout at or above the floor to a standard script, canonical
/// zero-value `MCEX` OP_RETURN, and the standard CPFP anchor.
/// Anything else is refused, never repaired.
pub fn parse_unsigned_exit_raw(raw: &[u8]) -> ExitWalletResult<ParsedUnsignedExit> {
    let tx = deserialize_canonical(raw)?;
    let bad = ExitWalletError::NotAnExitTx;
    if tx.version != 2 {
        return Err(bad("nVersion must be 2"));
    }
    if tx.inputs.len() != 1 || tx.outputs.len() != 3 {
        return Err(bad("exit must have exactly 1 input and 3 outputs"));
    }
    if tx.lock_time == 0 || tx.lock_time >= LOCKTIME_HEIGHT_THRESHOLD {
        return Err(bad("nLockTime must be an absolute CLTV block height"));
    }
    let inp = &tx.inputs[0];
    if !inp.script_sig.is_empty() {
        return Err(bad("scriptSig must be empty (segwit)"));
    }
    if !inp.witness.is_empty() {
        return Err(bad("unsigned exit must carry no witness"));
    }
    if inp.sequence != EXIT_SEQUENCE {
        return Err(bad("nSequence must be EXIT_SEQUENCE"));
    }
    let (payout, opret, anchor) = (&tx.outputs[0], &tx.outputs[1], &tx.outputs[2]);
    if payout.value < MIN_PAYOUT_SATS || !is_standard_spendable_script(&payout.script_pubkey) {
        return Err(bad("payout output is below the floor or non-standard"));
    }
    if opret.value != 0 {
        return Err(bad("OP_RETURN output must be zero-value"));
    }
    let nullifier = parse_mcex_opreturn(&opret.script_pubkey)
        .ok_or(bad("missing canonical MCEX OP_RETURN"))?;
    if anchor.value != CPFP_ANCHOR_SATS || !is_standard_spendable_script(&anchor.script_pubkey) {
        return Err(bad("anchor output must be the standard CPFP anchor"));
    }
    let mut payload = Vec::with_capacity(EXIT_MARKER.len() + 32);
    payload.extend_from_slice(EXIT_MARKER);
    payload.extend_from_slice(&nullifier);
    Ok(ParsedUnsignedExit {
        vault_outpoint: Outpoint {
            tx_hash: inp.previous_output.txid,
            vout: inp.previous_output.vout,
        },
        locktime: tx.lock_time,
        sequence: inp.sequence,
        payout_sats: payout.value,
        payout_script_pubkey: payout.script_pubkey.clone(),
        anchor_sats: anchor.value,
        anchor_script_pubkey: anchor.script_pubkey.clone(),
        nullifier,
        nullifier_opreturn: payload,
    })
}

/// Strictly parse raw bytes as a *signed* wallet exit (canonical
/// bytes + `exit_l1`'s strict signed-shape parser).
pub fn parse_signed_exit_raw(raw: &[u8]) -> ExitWalletResult<ParsedExit> {
    let tx = deserialize_canonical(raw)?;
    Ok(parse_exit_transaction(&tx)?)
}

/// Pin parsed exit fields against a position: vault, locktime,
/// nullifier, destinations, and exact peg accounting.
fn verify_parsed_against_position(
    position: &ExitPosition,
    vault_outpoint: &Outpoint,
    locktime: u32,
    nullifier: &[u8; 32],
    payout_sats: u64,
    payout_script_pubkey: &[u8],
    anchor_sats: u64,
    anchor_script_pubkey: &[u8],
) -> ExitWalletResult<()> {
    let bad = ExitWalletError::PositionMismatch;
    if *vault_outpoint != position.package.vault_outpoint {
        return Err(bad("vault outpoint"));
    }
    if locktime != position.package.vault.cltv_height() {
        return Err(bad("locktime is not the vault CLTV height"));
    }
    if *nullifier != position.package.nullifier {
        return Err(bad("nullifier"));
    }
    if payout_script_pubkey != position.payout_script_pubkey().as_slice() {
        return Err(bad("payout destination is not the holder address"));
    }
    if anchor_script_pubkey != position.anchor_script_pubkey().as_slice() {
        return Err(bad("anchor destination is not the holder anchor address"));
    }
    if anchor_sats != CPFP_ANCHOR_SATS {
        return Err(bad("anchor amount"));
    }
    if payout_sats < MIN_PAYOUT_SATS {
        return Err(bad("payout below the wallet floor"));
    }
    let spent = payout_sats
        .checked_add(anchor_sats)
        .ok_or(bad("amount overflow"))?;
    if spent >= position.pegged_amount_sats() {
        return Err(bad("outputs leave no fee from the pegged amount"));
    }
    Ok(())
}

/// Sign an unsigned exit previously built (and reviewed) for this
/// exact position. The unsigned *bytes* are re-parsed and pinned
/// field-by-field — a tampered in-memory copy cannot be signed —
/// and the resulting signed transaction, stripped of its witness,
/// must re-serialize to exactly those reviewed bytes.
pub fn finalize_exit(
    unsigned: &UnsignedExit,
    position: &ExitPosition,
    holder_secret: &[u8; 32],
) -> ExitWalletResult<SerializedExit> {
    position.validate()?;
    let parsed = parse_unsigned_exit_raw(&unsigned.raw)?;
    verify_parsed_against_position(
        position,
        &parsed.vault_outpoint,
        parsed.locktime,
        &parsed.nullifier,
        parsed.payout_sats,
        &parsed.payout_script_pubkey,
        parsed.anchor_sats,
        &parsed.anchor_script_pubkey,
    )?;
    let exit = parsed.to_exit_tx(position.pegged_amount_sats())?;
    if exit != unsigned.exit {
        return Err(ExitWalletError::PositionMismatch(
            "descriptor disagrees with unsigned bytes",
        ));
    }
    let signed = serialize_exit_tx(
        &exit,
        &position.package,
        holder_secret,
        &position.payout_script_pubkey(),
        &position.anchor_script_pubkey(),
    )?;
    // Reviewed bytes == spent bytes: witness is the only addition.
    let mut stripped = signed.tx.clone();
    for inp in &mut stripped.inputs {
        inp.witness.clear();
    }
    if stripped.serialize().as_slice() != unsigned.raw.as_slice() {
        return Err(ExitWalletError::PositionMismatch(
            "signed transaction differs from reviewed unsigned bytes",
        ));
    }
    Ok(signed)
}

/// The full holder wallet path in one call: position + current
/// vault state -> deterministic unsigned bytes -> signed exit.
pub fn build_signed_exit(
    position: &ExitPosition,
    vault_state: &VaultUtxoState,
    holder_secret: &[u8; 32],
    fee_rate_sat_per_vb: u64,
    at_height: u32,
) -> ExitWalletResult<SerializedExit> {
    let unsigned = build_unsigned_exit(position, vault_state, fee_rate_sat_per_vb, at_height)?;
    finalize_exit(&unsigned, position, holder_secret)
}

/// Pre-broadcast audit: strict-parse signed raw bytes and pin every
/// field against the position — including that the witness reveals
/// this vault's script and this package's preimage, that the
/// payout respects the floor, that the fee covers the signed
/// transaction's true vsize at `fee_rate_sat_per_vb` (540-F4), and
/// that the witness signature verifies as strict DER, low-S ECDSA
/// by the holder over the BIP-143 SIGHASH_ALL digest of exactly
/// these bytes (540-F1). A signed exit paying anyone else, burning
/// the peg in fees, underpaying its own vsize, or carrying a
/// garbage, high-S, wrong-key or wrong-digest signature is refused
/// here even if it would relay.
pub fn audit_signed_exit_with_fee_rate(
    position: &ExitPosition,
    raw: &[u8],
    fee_rate_sat_per_vb: u64,
) -> ExitWalletResult<ParsedExit> {
    if fee_rate_sat_per_vb == 0 {
        return Err(ExitWalletError::ZeroFeeRate);
    }
    position.validate()?;
    let tx = deserialize_canonical(raw)?;
    let parsed = parse_exit_transaction(&tx)?;
    verify_parsed_against_position(
        position,
        &parsed.vault_outpoint,
        parsed.locktime,
        &parsed.nullifier,
        parsed.payout_sats,
        &parsed.payout_script_pubkey,
        parsed.anchor_sats,
        &parsed.anchor_script_pubkey,
    )?;
    let exit = parsed
        .to_exit_tx(position.pegged_amount_sats())
        .map_err(ExitWalletError::L1)?;
    validate_exit_tx(&exit, &position.package)?;
    if parsed.witness_script != position.package.vault.witness_script() {
        return Err(ExitWalletError::PositionMismatch("witness script"));
    }
    if parsed.preimage != position.package.preimage {
        return Err(ExitWalletError::PositionMismatch("witness preimage"));
    }
    // 540-F4: the fee left in the peg must cover the *measured*
    // vsize of these signed bytes at the audited rate. Checked on
    // the parsed transaction, so a hand-built descriptor that
    // underpays (e.g. sized on the old 180 vB estimate) is refused
    // even though its accounting sums to the peg.
    let vsize = tx.vsize() as u64;
    let required_sats = vsize
        .checked_mul(fee_rate_sat_per_vb)
        .ok_or(ExitWalletError::PositionMismatch("fee requirement overflow"))?;
    if exit.fee_sats < required_sats {
        return Err(ExitWalletError::FeeBelowTrueVsize {
            fee_sats: exit.fee_sats,
            vsize,
            fee_rate_sat_per_vb,
            required_sats,
        });
    }
    // 540-F1: verify the signature itself. The digest is the
    // BIP-143 SIGHASH_ALL sighash of exactly the audited bytes,
    // spending the pegged amount under this vault's witness
    // script; the signature must be strict DER + low-S under the
    // holder pubkey. Any decode failure or `false` verdict is a
    // refusal — never a pass.
    let sighash = bip143_p2wsh_sighash(
        &tx,
        0,
        &position.package.vault.witness_script(),
        position.pegged_amount_sats(),
    )
    .map_err(|e| ExitWalletError::L1(ExitL1Error::Wire(e.to_string())))?;
    let sig = &parsed.signature;
    if sig.len() < 9 || sig.last() != Some(&SIGHASH_ALL) {
        return Err(ExitWalletError::InvalidSignature);
    }
    let der = &sig[..sig.len() - 1];
    match verify_ecdsa_der(position.package.vault.holder_pubkey(), &sighash, der) {
        Ok(true) => {}
        _ => return Err(ExitWalletError::InvalidSignature),
    }
    Ok(parsed)
}

/// Pre-broadcast audit at the minimum relay rate of 1 sat/vB: the
/// fee must at least cover the signed transaction's true vsize.
/// Callers who built the exit at a higher target rate should use
/// [`audit_signed_exit_with_fee_rate`] so an exit that underpays
/// *that* rate is refused too.
pub fn audit_signed_exit(
    position: &ExitPosition,
    raw: &[u8],
) -> ExitWalletResult<ParsedExit> {
    audit_signed_exit_with_fee_rate(position, raw, 1)
}

// --- Seed-only vault recovery for the Quorum-Death Exit Problem (#306) ---

/// Number of CLTV height grid steps scanned per `(index, funding_height)`:
/// `cltv_k = funding_height + 26_208 - k * 1_008` for `k in 0..25`
/// (from initial delay `26_208` down to floor delay `2_016`).
pub const CLTV_GRID_STEPS: u32 = 25;

/// Hard upper bound on `max_index` accepted by [`recover_vaults_from_seed`]
/// to prevent unbounded CPU DoS on untrusted inputs.
pub const MAX_SEED_SCAN_INDEX: u32 = 100_000;

fn domain_hash_index(domain: &[u8], seed: &[u8; 32], index: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(seed);
    h.update(&index.to_be_bytes());
    h.finalize()
}

fn scalar_bytes_from_domain(domain: &[u8], seed: &[u8; 32], index: u32) -> [u8; 32] {
    let digest = domain_hash_index(domain, seed, index);
    let mut s = Scalar::from_be_bytes_mod_n(&digest);
    if s.is_zero() {
        s = Scalar::from_u64(1);
    }
    s.to_be_bytes()
}

/// Deterministically derive the 32-byte secp256k1 holder secret key for
/// vault derivation index `index` from a 32-byte master seed.
pub fn derive_holder_secret(seed: &[u8; 32], index: u32) -> [u8; 32] {
    scalar_bytes_from_domain(
        b"Mastercoin:ForceExit:SeedRecovery:HolderSecret:v1",
        seed,
        index,
    )
}

/// Deterministically derive the 33-byte compressed secp256k1 holder public key
/// for vault derivation index `index` from a 32-byte master seed.
pub fn derive_holder_pubkey(seed: &[u8; 32], index: u32) -> [u8; 33] {
    let secret = derive_holder_secret(seed, index);
    mul_g_ct(Scalar::from_be_bytes_mod_n(&secret)).to_bytes()
}

/// Deterministically derive the 32-byte exit preimage for vault derivation
/// index `index` from a 32-byte master seed.
pub fn derive_exit_preimage(seed: &[u8; 32], index: u32) -> [u8; 32] {
    domain_hash_index(
        b"Mastercoin:ForceExit:SeedRecovery:ExitPreimage:v1",
        seed,
        index,
    )
}

/// Deterministically derive the 33-byte note commitment for vault derivation
/// index `index` from a 32-byte master seed.
pub fn derive_note_commitment(seed: &[u8; 32], index: u32) -> [u8; 33] {
    let secret = scalar_bytes_from_domain(
        b"Mastercoin:ForceExit:SeedRecovery:NoteCommitment:v1",
        seed,
        index,
    );
    mul_g_ct(Scalar::from_be_bytes_mod_n(&secret)).to_bytes()
}

/// Deterministically derive a P2WPKH payout address for vault derivation
/// index `index` from a 32-byte master seed.
pub fn derive_payout_address(seed: &[u8; 32], index: u32, network: Network) -> Address {
    let secret = scalar_bytes_from_domain(
        b"Mastercoin:ForceExit:SeedRecovery:PayoutKey:v1",
        seed,
        index,
    );
    let pk = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret)).to_bytes();
    Address::p2wpkh_from_pubkey(&pk, network)
}

/// Deterministically derive a P2WPKH CPFP-anchor address for vault derivation
/// index `index` from a 32-byte master seed.
pub fn derive_anchor_address(seed: &[u8; 32], index: u32, network: Network) -> Address {
    let secret = scalar_bytes_from_domain(
        b"Mastercoin:ForceExit:SeedRecovery:AnchorKey:v1",
        seed,
        index,
    );
    let pk = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret)).to_bytes();
    Address::p2wpkh_from_pubkey(&pk, network)
}

/// A candidate L1 P2WSH UTXO observed on-chain for seed-only vault recovery.
///
/// The holder obtains these from any L1 UTXO set or block scanner — no local
/// `ExitWallet` files or operator cooperation are required.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateVaultUtxo {
    pub outpoint: Outpoint,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub funding_height: u32,
}

/// A vault recovered purely from a 32-byte seed and L1 UTXOs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredVault {
    /// Derivation index `i` in `0..=max_index` that matched this UTXO.
    pub index: u32,
    /// CLTV grid step `k` in `0..25` (`cltv_height = funding_height + 26_208 - k * 1_008`).
    pub cltv_step: u32,
    /// Reconstructed canonical P2WSH `witness_script` (219 bytes for 3-byte block heights).
    pub witness_script: Vec<u8>,
    /// Fully validated, ready-to-exit holder position.
    pub position: ExitPosition,
}

impl RecoveredVault {
    /// Derive the matching 32-byte holder secret key needed to sign the
    /// unilateral exit transaction for this recovered vault.
    pub fn holder_secret(&self, seed: &[u8; 32]) -> [u8; 32] {
        derive_holder_secret(seed, self.index)
    }
}

/// Scan candidate L1 P2WSH UTXOs using only a 32-byte master `seed` and the
/// 3-of-3 operator `quorum_pks` across derivation indices `0..=max_index` and
/// the 25-step CLTV height grid (`funding_height + 26_208 - k * 1_008`,
/// `k in 0..25`), reconstructing the exact `witness_script`, `cltv_height`,
/// deterministic `nullifier`, and ready-to-exit [`ExitPosition`]s.
///
/// Uses [`Network::Mainnet`] for derived payout/anchor addresses; see
/// [`recover_vaults_from_seed_on_network`] to target Regtest/Signet/Testnet.
pub fn recover_vaults_from_seed(
    seed: &[u8; 32],
    quorum_pks: &[[u8; 33]; 3],
    utxos: &[CandidateVaultUtxo],
    max_index: u32,
) -> ExitWalletResult<Vec<RecoveredVault>> {
    recover_vaults_from_seed_on_network(seed, quorum_pks, utxos, max_index, Network::Mainnet)
}

/// Network-parameterized variant of [`recover_vaults_from_seed`].
pub fn recover_vaults_from_seed_on_network(
    seed: &[u8; 32],
    quorum_pks: &[[u8; 33]; 3],
    utxos: &[CandidateVaultUtxo],
    max_index: u32,
    network: Network,
) -> ExitWalletResult<Vec<RecoveredVault>> {
    if max_index > MAX_SEED_SCAN_INDEX {
        return Err(ForceExitError::CountTooLarge.into());
    }
    let distinct = quorum_pks[0] != quorum_pks[1]
        && quorum_pks[0] != quorum_pks[2]
        && quorum_pks[1] != quorum_pks[2];
    if !distinct {
        return Err(ForceExitError::DegenerateQuorum.into());
    }
    for op in quorum_pks {
        require_on_curve_pubkey(op, "operator pubkey")?;
    }

    // Index valid P2WSH, fixed-denomination candidate UTXOs by
    // (32-byte witness program, funding_height) for O(1) lookup.
    let mut by_wsh_height: BTreeMap<([u8; 32], u32), Vec<&CandidateVaultUtxo>> = BTreeMap::new();
    let mut funding_heights: BTreeSet<u32> = BTreeSet::new();
    for u in utxos {
        if u.script_pubkey.len() != 34
            || u.script_pubkey[0] != 0x00
            || u.script_pubkey[1] != 0x20
        {
            continue;
        }
        if !DENOMINATIONS_SATS.contains(&u.value_sats) {
            continue;
        }
        let mut wsh = [0u8; 32];
        wsh.copy_from_slice(&u.script_pubkey[2..34]);
        by_wsh_height
            .entry((wsh, u.funding_height))
            .or_default()
            .push(u);
        funding_heights.insert(u.funding_height);
    }

    if by_wsh_height.is_empty() {
        return Ok(Vec::new());
    }

    let mut recovered = Vec::new();
    for index in 0..=max_index {
        let holder_pk = derive_holder_pubkey(seed, index);
        if quorum_pks.contains(&holder_pk) {
            continue;
        }
        let preimage = derive_exit_preimage(seed, index);
        let preimage_hash = sha256(&preimage);

        for &funding_height in &funding_heights {
            for k in 0..CLTV_GRID_STEPS {
                let probe_vault = match VaultDescriptor::from_cltv_step(
                    VaultOuterForm::P2wsh,
                    DENOMINATIONS_SATS[0],
                    holder_pk,
                    *quorum_pks,
                    funding_height,
                    k,
                    preimage_hash,
                ) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let witness_script = probe_vault.witness_script();
                let wsh = sha256(&witness_script);
                if let Some(matches) = by_wsh_height.get(&(wsh, funding_height)) {
                    let note_commitment = derive_note_commitment(seed, index);
                    let payout_addr = derive_payout_address(seed, index, network);
                    let anchor_addr = derive_anchor_address(seed, index, network);
                    for u in matches {
                        let vault = VaultDescriptor::from_cltv_step(
                            VaultOuterForm::P2wsh,
                            u.value_sats,
                            holder_pk,
                            *quorum_pks,
                            funding_height,
                            k,
                            preimage_hash,
                        )?;
                        let nullifier = derive_nullifier(&note_commitment, &u.outpoint);
                        let pkg = ExitPackage::new(
                            u.outpoint,
                            vault,
                            preimage,
                            nullifier,
                            note_commitment,
                        )?;
                        let position = ExitPosition::new(
                            pkg,
                            payout_addr.clone(),
                            anchor_addr.clone(),
                            network,
                        )?;
                        recovered.push(RecoveredVault {
                            index,
                            cltv_step: k,
                            witness_script: witness_script.clone(),
                            position,
                        });
                    }
                }
            }
        }
    }

    Ok(recovered)
}

// --- Opt-in Hybrid QSB Post-Quantum Escape wallet path (#306, #751) ---

/// Worst-case vsize bound (in vbytes) for a signed 6-item P2WSH QSB
/// escape exit transaction with two 34-byte P2WSH/P2TR outputs, a
/// 73-byte max strict-DER + sighash signature, and a 4-byte CLTV
/// height (290-byte `witness_script`, weight `184*3 + 654 = 1206` WU,
/// `ceil(1206 / 4) = 302` vB). Keeps `fee_sats >= true_vsize * rate`.
pub const QSB_EXIT_TX_MAX_VSIZE_VB: u64 = 302;

/// Holder-mirrored exit package for an opt-in
/// [`HybridQsbVaultDescriptor`]. Secret preimages are zeroized on
/// [`Drop`] and redacted in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct QsbEscapePackage {
    pub vault_outpoint: Outpoint,
    pub hybrid_vault: HybridQsbVaultDescriptor,
    exit_preimage: [u8; EXIT_PREIMAGE_LEN],
    escape_preimage: [u8; EXIT_PREIMAGE_LEN],
    pub nullifier: [u8; 32],
    pub note_commitment: [u8; 33],
}

impl Drop for QsbEscapePackage {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.exit_preimage);
        zeroize_bytes(&mut self.escape_preimage);
    }
}

impl std::fmt::Debug for QsbEscapePackage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QsbEscapePackage")
            .field("vault_outpoint", &self.vault_outpoint)
            .field("hybrid_vault", &self.hybrid_vault)
            .field("exit_preimage", &"[redacted]")
            .field("escape_preimage", &"[redacted]")
            .field("nullifier", &self.nullifier)
            .field("note_commitment", &self.note_commitment)
            .finish()
    }
}

impl QsbEscapePackage {
    pub fn new(
        vault_outpoint: Outpoint,
        hybrid_vault: HybridQsbVaultDescriptor,
        exit_preimage: [u8; EXIT_PREIMAGE_LEN],
        escape_preimage: [u8; EXIT_PREIMAGE_LEN],
        nullifier: [u8; 32],
        note_commitment: [u8; 33],
    ) -> ExitWalletResult<Self> {
        let pkg = Self {
            vault_outpoint,
            hybrid_vault,
            exit_preimage,
            escape_preimage,
            nullifier,
            note_commitment,
        };
        pkg.validate()?;
        Ok(pkg)
    }

    pub fn exit_preimage(&self) -> &[u8; EXIT_PREIMAGE_LEN] {
        &self.exit_preimage
    }
    pub fn escape_preimage(&self) -> &[u8; EXIT_PREIMAGE_LEN] {
        &self.escape_preimage
    }

    pub fn validate(&self) -> ExitWalletResult<()> {
        self.hybrid_vault.validate()?;
        if !ct_eq_32(
            &sha256(&self.exit_preimage),
            self.hybrid_vault.vault().exit_preimage_hash(),
        ) {
            return Err(ForceExitError::BadPreimage.into());
        }
        if !ct_eq_32(
            &sha256(&self.escape_preimage),
            self.hybrid_vault.qsb_escape().escape_preimage_hash(),
        ) {
            return Err(ForceExitError::BadQsbEscapePreimage.into());
        }
        if self.nullifier != derive_nullifier(&self.note_commitment, &self.vault_outpoint) {
            return Err(ForceExitError::BindingMismatch.into());
        }
        Ok(())
    }
}

/// Holder exit position bound to an opt-in hybrid QSB vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QsbEscapeExitPosition {
    pub package: QsbEscapePackage,
    pub payout_address: Address,
    pub anchor_address: Address,
    pub expected_network: Network,
}

impl QsbEscapeExitPosition {
    pub fn new(
        package: QsbEscapePackage,
        payout_address: Address,
        anchor_address: Address,
        expected_network: Network,
    ) -> ExitWalletResult<Self> {
        let pos = Self {
            package,
            payout_address,
            anchor_address,
            expected_network,
        };
        pos.validate()?;
        Ok(pos)
    }

    pub fn pegged_amount_sats(&self) -> u64 {
        self.package.hybrid_vault.vault().denomination_sats()
    }
    pub fn payout_script_pubkey(&self) -> Vec<u8> {
        self.payout_address.script_pubkey()
    }
    pub fn anchor_script_pubkey(&self) -> Vec<u8> {
        self.anchor_address.script_pubkey()
    }

    pub fn validate(&self) -> ExitWalletResult<()> {
        self.package.validate()?;
        let vault = self.package.hybrid_vault.vault();
        require_on_curve_pubkey(vault.holder_pubkey(), "holder pubkey")?;
        for op in vault.operator_pubkeys() {
            require_on_curve_pubkey(op, "operator pubkey")?;
        }
        if self.payout_address.network != self.expected_network {
            return Err(ExitWalletError::NetworkMismatch("payout address network"));
        }
        if self.anchor_address.network != self.expected_network {
            return Err(ExitWalletError::NetworkMismatch("anchor address network"));
        }
        if !is_standard_spendable_script(&self.payout_script_pubkey()) {
            return Err(ExitL1Error::NonStandardScript("payout address").into());
        }
        if !is_standard_spendable_script(&self.anchor_script_pubkey()) {
            return Err(ExitL1Error::NonStandardScript("anchor address").into());
        }
        Ok(())
    }

    pub fn verify_vault_state(&self, state: &VaultUtxoState) -> ExitWalletResult<()> {
        if state.spent {
            return Err(ExitWalletError::VaultSpent);
        }
        if state.outpoint != self.package.vault_outpoint {
            return Err(ExitWalletError::VaultOutpointMismatch);
        }
        if state.value_sats != self.pegged_amount_sats() {
            return Err(ExitWalletError::VaultValueMismatch {
                expected: self.pegged_amount_sats(),
                actual: state.value_sats,
            });
        }
        if state.script_pubkey != self.package.hybrid_vault.script_pubkey()? {
            return Err(ExitWalletError::VaultScriptMismatch);
        }
        Ok(())
    }
}

/// Deterministic unsigned hybrid QSB escape exit transaction plus both
/// signing digests (`sighash` for holder ECDSA, `escape_digest` for
/// the paired `WOTS+-SHA256` `HashMerkleKeypair`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedQsbEscapeExit {
    pub tx: Transaction,
    pub raw: Vec<u8>,
    pub sighash: [u8; 32],
    pub escape_digest: [u8; 32],
    pub pegged_sats: u64,
    pub payout_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
}

/// Fully signed hybrid QSB escape exit transaction and paired
/// `HashMerkleSignature` over `escape_digest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerializedQsbEscapeExit {
    pub tx: Transaction,
    pub raw: Vec<u8>,
    pub txid_hex: String,
    pub pq_signature: HashMerkleSignature,
    pub escape_digest: [u8; 32],
    pub payout_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
    pub vsize: u64,
}

/// Parsed and fully verified hybrid QSB escape exit transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedQsbEscapeExit {
    pub vault_outpoint: Outpoint,
    pub locktime: u32,
    pub sequence: u32,
    pub payout_sats: u64,
    pub payout_script_pubkey: Vec<u8>,
    pub anchor_sats: u64,
    pub anchor_script_pubkey: Vec<u8>,
    pub fee_sats: u64,
    pub nullifier: [u8; 32],
    pub qsb_root: [u8; 32],
    pub vsize: u64,
    pub sighash: [u8; 32],
    pub escape_digest: [u8; 32],
}

/// Build the deterministic unsigned hybrid QSB escape transaction.
pub fn build_unsigned_qsb_escape_exit(
    position: &QsbEscapeExitPosition,
    vault_state: &VaultUtxoState,
    fee_rate_sat_per_vb: u64,
    at_height: u32,
) -> ExitWalletResult<UnsignedQsbEscapeExit> {
    position.validate()?;
    position.verify_vault_state(vault_state)?;
    if fee_rate_sat_per_vb == 0 {
        return Err(ExitWalletError::ZeroFeeRate);
    }
    let vault = position.package.hybrid_vault.vault();
    let cltv = vault.cltv_height();
    if at_height < cltv || at_height >= LOCKTIME_HEIGHT_THRESHOLD {
        return Err(ForceExitError::CltvNotMature.into());
    }
    let pegged = position.pegged_amount_sats();
    let max_fee = max_fee_sats(pegged)
        .ok_or(ExitWalletError::PegTooSmallForFloor { pegged_sats: pegged })?;
    let fee_sats = QSB_EXIT_TX_MAX_VSIZE_VB
        .checked_mul(fee_rate_sat_per_vb)
        .ok_or(ForceExitError::Overflow)?;
    let payout_sats = pegged
        .checked_sub(fee_sats)
        .and_then(|v| v.checked_sub(CPFP_ANCHOR_SATS))
        .ok_or(ExitWalletError::FeeEatsPayoutFloor {
            payout_sats: 0,
            floor_sats: MIN_PAYOUT_SATS,
            max_fee_sats: max_fee,
        })?;
    if payout_sats < MIN_PAYOUT_SATS {
        return Err(ExitWalletError::FeeEatsPayoutFloor {
            payout_sats,
            floor_sats: MIN_PAYOUT_SATS,
            max_fee_sats: max_fee,
        });
    }
    let payout_spk = position.payout_script_pubkey();
    let anchor_spk = position.anchor_script_pubkey();
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: WireOutPoint {
                txid: position.package.vault_outpoint.tx_hash,
                vout: position.package.vault_outpoint.vout,
            },
            script_sig: Vec::new(),
            sequence: EXIT_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: payout_sats,
                script_pubkey: payout_spk.clone(),
            },
            TxOut {
                value: 0,
                script_pubkey: nullifier_opreturn_script(&position.package.nullifier),
            },
            TxOut {
                value: CPFP_ANCHOR_SATS,
                script_pubkey: anchor_spk.clone(),
            },
        ],
        lock_time: cltv,
    };
    let witness_script = position.package.hybrid_vault.witness_script();
    let sighash = bip143_p2wsh_sighash(&tx, 0, &witness_script, pegged)
        .map_err(|e| ExitWalletError::L1(ExitL1Error::Wire(e.to_string())))?;
    let escape_digest = qsb_escape_digest(
        position.expected_network,
        &position.package.vault_outpoint,
        &position.package.hybrid_vault.script_hash(),
        pegged,
        cltv,
        tx.lock_time,
        EXIT_SEQUENCE,
        &position.package.nullifier,
        &payout_spk,
        payout_sats,
        &anchor_spk,
        CPFP_ANCHOR_SATS,
        fee_sats,
        &sighash,
    );
    let raw = tx.serialize();
    let parsed = parse_unsigned_exit_raw(&raw)?;
    if parsed.vault_outpoint != position.package.vault_outpoint
        || parsed.locktime != cltv
        || parsed.sequence != EXIT_SEQUENCE
        || parsed.payout_sats != payout_sats
        || parsed.payout_script_pubkey != payout_spk
        || parsed.anchor_sats != CPFP_ANCHOR_SATS
        || parsed.anchor_script_pubkey != anchor_spk
        || parsed.nullifier != position.package.nullifier
    {
        return Err(ExitWalletError::NonCanonicalSerialization);
    }
    Ok(UnsignedQsbEscapeExit {
        tx,
        raw,
        sighash,
        escape_digest,
        pegged_sats: pegged,
        payout_sats,
        anchor_sats: CPFP_ANCHOR_SATS,
        fee_sats,
    })
}

/// Finalize a reviewed unsigned hybrid QSB escape exit with the
/// holder's ECDSA secret and a paired `HashMerkleSignature` (e.g. from
/// an air-gapped `HashMerkleKeypair`). Proves the signed transaction
/// stripped of its witness is byte-identical to `unsigned.raw` and
/// runs full pre-broadcast verification before returning.
pub fn finalize_qsb_escape_exit(
    unsigned: &UnsignedQsbEscapeExit,
    position: &QsbEscapeExitPosition,
    holder_secret: &[u8; 32],
    pq_signature: &HashMerkleSignature,
) -> ExitWalletResult<SerializedQsbEscapeExit> {
    position.validate()?;
    let parsed = parse_unsigned_exit_raw(&unsigned.raw)?;
    let vault = position.package.hybrid_vault.vault();
    if parsed.vault_outpoint != position.package.vault_outpoint
        || parsed.locktime != vault.cltv_height()
        || parsed.nullifier != position.package.nullifier
        || parsed.payout_script_pubkey != position.payout_script_pubkey()
        || parsed.anchor_script_pubkey != position.anchor_script_pubkey()
        || parsed.anchor_sats != CPFP_ANCHOR_SATS
        || parsed.payout_sats != unsigned.payout_sats
    {
        return Err(ExitWalletError::PositionMismatch(
            "unsigned QSB escape bytes disagree with position",
        ));
    }
    let pegged = position.pegged_amount_sats();
    let fee_sats = pegged
        .checked_sub(parsed.payout_sats)
        .and_then(|v| v.checked_sub(parsed.anchor_sats))
        .ok_or(ExitWalletError::PositionMismatch("outputs exceed pegged amount"))?;
    if fee_sats != unsigned.fee_sats || fee_sats == 0 {
        return Err(ExitWalletError::PositionMismatch(
            "fee disagrees with unsigned QSB escape descriptor",
        ));
    }
    let holder = SecretKey::from_bytes(*holder_secret, position.expected_network)
        .map_err(|_| ExitWalletError::InvalidSignature)?;
    if holder.compressed_pubkey() != *vault.holder_pubkey() {
        return Err(ExitWalletError::InvalidSignature);
    }
    let mut tx = deserialize_canonical(&unsigned.raw)?;
    let witness_script = position.package.hybrid_vault.witness_script();
    let sighash = bip143_p2wsh_sighash(&tx, 0, &witness_script, pegged)
        .map_err(|e| ExitWalletError::L1(ExitL1Error::Wire(e.to_string())))?;
    let escape_digest = qsb_escape_digest(
        position.expected_network,
        &parsed.vault_outpoint,
        &position.package.hybrid_vault.script_hash(),
        pegged,
        vault.cltv_height(),
        parsed.locktime,
        parsed.sequence,
        &parsed.nullifier,
        &parsed.payout_script_pubkey,
        parsed.payout_sats,
        &parsed.anchor_script_pubkey,
        parsed.anchor_sats,
        fee_sats,
        &sighash,
    );
    if sighash != unsigned.sighash || escape_digest != unsigned.escape_digest {
        return Err(ExitWalletError::PositionMismatch(
            "digests disagree with reviewed unsigned QSB escape bytes",
        ));
    }
    let mut sig = holder.sign_ecdsa_der(&sighash);
    sig.push(SIGHASH_ALL);
    tx.inputs[0].witness = vec![
        sig,
        position.package.hybrid_vault.qsb_escape().qsb_root().to_vec(),
        position.package.escape_preimage().to_vec(),
        position.package.exit_preimage().to_vec(),
        Vec::new(), // MINIMALIF false -> OP_ELSE
        witness_script,
    ];
    let mut stripped = tx.clone();
    for inp in &mut stripped.inputs {
        inp.witness.clear();
    }
    if stripped.serialize().as_slice() != unsigned.raw.as_slice() {
        return Err(ExitWalletError::PositionMismatch(
            "signed QSB escape differs from reviewed unsigned bytes",
        ));
    }
    let raw = tx.serialize();
    let audited = audit_signed_qsb_escape_exit_with_fee_rate(position, &raw, pq_signature, 1)?;
    Ok(SerializedQsbEscapeExit {
        txid_hex: tx.txid_hex(),
        pq_signature: pq_signature.clone(),
        escape_digest: audited.escape_digest,
        payout_sats: audited.payout_sats,
        anchor_sats: audited.anchor_sats,
        fee_sats: audited.fee_sats,
        vsize: audited.vsize,
        raw,
        tx,
    })
}

/// Convenience helper: sign the unsigned QSB escape digest with a live
/// `HashMerkleKeypair` and finalize in one step.
pub fn build_signed_qsb_escape_exit(
    position: &QsbEscapeExitPosition,
    vault_state: &VaultUtxoState,
    holder_secret: &[u8; 32],
    qsb_keypair: &mut HashMerkleKeypair,
    fee_rate_sat_per_vb: u64,
    at_height: u32,
) -> ExitWalletResult<SerializedQsbEscapeExit> {
    let unsigned =
        build_unsigned_qsb_escape_exit(position, vault_state, fee_rate_sat_per_vb, at_height)?;
    let pq_sig = qsb_keypair
        .sign_next(&unsigned.escape_digest)
        .map_err(|e| ExitWalletError::L1(ExitL1Error::Wire(e.to_string())))?;
    finalize_qsb_escape_exit(&unsigned, position, holder_secret, &pq_sig)
}

/// Pre-broadcast audit for a signed hybrid QSB escape exit: enforces
/// canonical serialization, exact 1-input/3-output exit shape, payout
/// floor, measured vsize fee coverage, exact 6-item `MINIMALIF` witness
/// stack, strict-DER low-S holder ECDSA signature over the BIP-143
/// sighash, and full `WOTS+-SHA256` (`HashMerkle`) signature
/// verification over the recomputed escape digest.
pub fn audit_signed_qsb_escape_exit_with_fee_rate(
    position: &QsbEscapeExitPosition,
    raw: &[u8],
    pq_signature: &HashMerkleSignature,
    fee_rate_sat_per_vb: u64,
) -> ExitWalletResult<ParsedQsbEscapeExit> {
    if fee_rate_sat_per_vb == 0 {
        return Err(ExitWalletError::ZeroFeeRate);
    }
    position.validate()?;
    let tx = deserialize_canonical(raw)?;
    let bad = ExitWalletError::NotAnExitTx;
    if tx.version != 2 {
        return Err(bad("nVersion must be 2"));
    }
    if tx.inputs.len() != 1 || tx.outputs.len() != 3 {
        return Err(bad("QSB escape exit must have exactly 1 input and 3 outputs"));
    }
    let vault = position.package.hybrid_vault.vault();
    if tx.lock_time == 0 || tx.lock_time >= LOCKTIME_HEIGHT_THRESHOLD {
        return Err(bad("nLockTime must be an absolute CLTV block height"));
    }
    let inp = &tx.inputs[0];
    if !inp.script_sig.is_empty() {
        return Err(bad("scriptSig must be empty (segwit)"));
    }
    if inp.sequence != EXIT_SEQUENCE {
        return Err(bad("nSequence must be EXIT_SEQUENCE"));
    }
    if inp.witness.len() != QSB_ESCAPE_WITNESS_STACK_LEN {
        return Err(bad("QSB escape witness must have exactly 6 stack items"));
    }
    if !inp.witness[4].is_empty() {
        return Err(bad("OP_ELSE selector must be empty (MINIMALIF)"));
    }
    let vault_outpoint = Outpoint {
        tx_hash: inp.previous_output.txid,
        vout: inp.previous_output.vout,
    };
    let (payout, opret, anchor) = (&tx.outputs[0], &tx.outputs[1], &tx.outputs[2]);
    if payout.value < MIN_PAYOUT_SATS || !is_standard_spendable_script(&payout.script_pubkey) {
        return Err(bad("payout output is below the floor or non-standard"));
    }
    if opret.value != 0 {
        return Err(bad("OP_RETURN output must be zero-value"));
    }
    let nullifier = parse_mcex_opreturn(&opret.script_pubkey)
        .ok_or(bad("missing canonical MCEX OP_RETURN"))?;
    if anchor.value != CPFP_ANCHOR_SATS || !is_standard_spendable_script(&anchor.script_pubkey) {
        return Err(bad("anchor output must be the standard CPFP anchor"));
    }
    if vault_outpoint != position.package.vault_outpoint {
        return Err(ExitWalletError::PositionMismatch("vault outpoint"));
    }
    if tx.lock_time != vault.cltv_height() {
        return Err(ExitWalletError::PositionMismatch("locktime is not the vault CLTV height"));
    }
    if nullifier != position.package.nullifier {
        return Err(ExitWalletError::PositionMismatch("nullifier"));
    }
    if payout.script_pubkey != position.payout_script_pubkey() {
        return Err(ExitWalletError::PositionMismatch("payout destination is not the holder address"));
    }
    if anchor.script_pubkey != position.anchor_script_pubkey() {
        return Err(ExitWalletError::PositionMismatch("anchor destination is not the holder anchor address"));
    }
    let pegged = position.pegged_amount_sats();
    let fee_sats = pegged
        .checked_sub(payout.value)
        .and_then(|v| v.checked_sub(anchor.value))
        .ok_or(ExitWalletError::PositionMismatch("outputs exceed pegged amount"))?;
    if fee_sats == 0 {
        return Err(ExitL1Error::ZeroFee.into());
    }
    let vsize = tx.vsize() as u64;
    let required_sats = vsize
        .checked_mul(fee_rate_sat_per_vb)
        .ok_or(ExitWalletError::PositionMismatch("fee requirement overflow"))?;
    if fee_sats < required_sats {
        return Err(ExitWalletError::FeeBelowTrueVsize {
            fee_sats,
            vsize,
            fee_rate_sat_per_vb,
            required_sats,
        });
    }
    let witness_script = position.package.hybrid_vault.witness_script();
    let sighash = bip143_p2wsh_sighash(&tx, 0, &witness_script, pegged)
        .map_err(|e| ExitWalletError::L1(ExitL1Error::Wire(e.to_string())))?;
    let escape_digest = qsb_escape_digest(
        position.expected_network,
        &vault_outpoint,
        &position.package.hybrid_vault.script_hash(),
        pegged,
        vault.cltv_height(),
        tx.lock_time,
        inp.sequence,
        &nullifier,
        &payout.script_pubkey,
        payout.value,
        &anchor.script_pubkey,
        anchor.value,
        fee_sats,
        &sighash,
    );
    match verify_qsb_escape_l1_stack(
        &position.package.hybrid_vault,
        &inp.witness,
        tx.lock_time,
        inp.sequence,
        &sighash,
        &escape_digest,
        pq_signature,
    ) {
        Ok(()) => {}
        Err(ForceExitError::MissingHolderSig) => return Err(ExitWalletError::InvalidSignature),
        Err(e) => return Err(ExitWalletError::ForceExit(e)),
    }
    let mut qsb_root = [0u8; 32];
    qsb_root.copy_from_slice(&inp.witness[1]);
    Ok(ParsedQsbEscapeExit {
        vault_outpoint,
        locktime: tx.lock_time,
        sequence: inp.sequence,
        payout_sats: payout.value,
        payout_script_pubkey: payout.script_pubkey.clone(),
        anchor_sats: anchor.value,
        anchor_script_pubkey: anchor.script_pubkey.clone(),
        fee_sats,
        nullifier,
        qsb_root,
        vsize,
        sighash,
        escape_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::force_exit::{
        synthetic_pubkey, QsbEscapeLeaf, VaultDescriptor, VaultOuterForm,
    };
    use mastercoin_wire::address::AddressKind;

    fn qsb_wallet_fixture(
        funding_height: u32,
        denomination_sats: u64,
        payout_addr: Address,
        anchor_addr: Address,
    ) -> (
        QsbEscapeExitPosition,
        VaultUtxoState,
        [u8; 32],
        HashMerkleKeypair,
    ) {
        let holder_sk_bytes = [0x29u8; 32];
        let holder_sk = SecretKey::from_bytes(holder_sk_bytes, Network::Regtest).unwrap();
        let holder_pk = holder_sk.compressed_pubkey();
        let ops = [
            synthetic_pubkey(b"qsb-w-op1"),
            synthetic_pubkey(b"qsb-w-op2"),
            synthetic_pubkey(b"qsb-w-op3"),
        ];
        let exit_preimage = [0x44u8; 32];
        let escape_preimage = [0x66u8; 32];
        let vault = VaultDescriptor::new(
            VaultOuterForm::P2wsh,
            denomination_sats,
            holder_pk,
            ops,
            funding_height,
            sha256(&exit_preimage),
        )
        .unwrap();
        let kp = HashMerkleKeypair::from_seed([0x51u8; 32], 2).unwrap();
        let leaf = QsbEscapeLeaf::new(kp.root(), kp.height(), sha256(&escape_preimage)).unwrap();
        let hybrid = HybridQsbVaultDescriptor::new(vault, leaf).unwrap();
        let op = Outpoint {
            tx_hash: [0xABu8; 32],
            vout: 0,
        };
        let mut note = [0u8; 33];
        note[0] = 0x02;
        note[1..].copy_from_slice(&[0xCDu8; 32]);
        let nullifier = derive_nullifier(&note, &op);
        let pkg = QsbEscapePackage::new(
            op,
            hybrid.clone(),
            exit_preimage,
            escape_preimage,
            nullifier,
            note,
        )
        .unwrap();
        let pos = QsbEscapeExitPosition::new(pkg, payout_addr, anchor_addr, Network::Regtest)
            .unwrap();
        let state = VaultUtxoState {
            outpoint: op,
            value_sats: denomination_sats,
            script_pubkey: hybrid.script_pubkey().unwrap(),
            spent: false,
        };
        (pos, state, holder_sk_bytes, kp)
    }

    #[test]
    fn qsb_escape_wallet_roundtrip_and_vsize_bound() {
        let p2wsh_payout = Address {
            network: Network::Regtest,
            kind: AddressKind::P2wsh([0x11u8; 32]),
        };
        let p2tr_anchor = Address {
            network: Network::Regtest,
            kind: AddressKind::P2tr([0x22u8; 32]),
        };
        // Worst-case 4-byte CScriptNum CLTV height (499_999_999 -> 290-byte script)
        // and two 34-byte outputs.
        let funding_height = LOCKTIME_HEIGHT_THRESHOLD - 1 - 26_208;
        let (pos, state, sk_bytes, mut kp) =
            qsb_wallet_fixture(funding_height, 100_000, p2wsh_payout.clone(), p2tr_anchor);
        let cltv = pos.package.hybrid_vault.vault().cltv_height();
        assert_eq!(cltv, LOCKTIME_HEIGHT_THRESHOLD - 1);
        assert_eq!(pos.package.hybrid_vault.witness_script().len(), 290);

        let u1 = build_unsigned_qsb_escape_exit(&pos, &state, 5, cltv).unwrap();
        let u2 = build_unsigned_qsb_escape_exit(&pos, &state, 5, cltv).unwrap();
        assert_eq!(u1, u2);

        let signed = build_signed_qsb_escape_exit(&pos, &state, &sk_bytes, &mut kp, 5, cltv).unwrap();
        assert!(
            signed.vsize <= QSB_EXIT_TX_MAX_VSIZE_VB,
            "measured vsize {} exceeded bound {}",
            signed.vsize,
            QSB_EXIT_TX_MAX_VSIZE_VB
        );
        let mut stripped = signed.tx.clone();
        stripped.inputs[0].witness.clear();
        assert_eq!(stripped.serialize(), u1.raw);

        let audited =
            audit_signed_qsb_escape_exit_with_fee_rate(&pos, &signed.raw, &signed.pq_signature, 5)
                .unwrap();
        assert_eq!(audited.payout_sats, signed.payout_sats);
        assert_eq!(audited.anchor_sats, CPFP_ANCHOR_SATS);
        assert_eq!(audited.fee_sats, signed.fee_sats);
        assert_eq!(audited.qsb_root, kp.root());
        assert_eq!(audited.escape_digest, u1.escape_digest);

        // Zero fee rate and payout-floor breach fail closed.
        assert_eq!(
            build_unsigned_qsb_escape_exit(&pos, &state, 0, cltv),
            Err(ExitWalletError::ZeroFeeRate)
        );
        let (small_pos, small_state, _, _) = qsb_wallet_fixture(
            800_000,
            10_000,
            p2wsh_payout,
            Address {
                network: Network::Regtest,
                kind: AddressKind::P2wpkh([0x33u8; 20]),
            },
        );
        let small_cltv = small_pos.package.hybrid_vault.vault().cltv_height();
        assert!(matches!(
            build_unsigned_qsb_escape_exit(&small_pos, &small_state, 12, small_cltv),
            Err(ExitWalletError::FeeEatsPayoutFloor { .. })
        ));
    }

    #[test]
    fn qsb_escape_wallet_tamper_rejection() {
        let payout = Address {
            network: Network::Regtest,
            kind: AddressKind::P2wpkh([0x12u8; 20]),
        };
        let anchor = Address {
            network: Network::Regtest,
            kind: AddressKind::P2wpkh([0x34u8; 20]),
        };
        let (pos, state, sk_bytes, mut kp) = qsb_wallet_fixture(800_000, 100_000, payout.clone(), anchor.clone());
        let cltv = pos.package.hybrid_vault.vault().cltv_height();

        // Pre-CLTV, spent vault, mismatched script, and mismatched value fail closed.
        assert_eq!(
            build_unsigned_qsb_escape_exit(&pos, &state, 2, cltv - 1),
            Err(ExitWalletError::ForceExit(ForceExitError::CltvNotMature))
        );
        let mut spent = state.clone();
        spent.spent = true;
        assert_eq!(
            build_unsigned_qsb_escape_exit(&pos, &spent, 2, cltv),
            Err(ExitWalletError::VaultSpent)
        );
        let mut bad_spk = state.clone();
        bad_spk.script_pubkey[2] ^= 0x01;
        assert_eq!(
            build_unsigned_qsb_escape_exit(&pos, &bad_spk, 2, cltv),
            Err(ExitWalletError::VaultScriptMismatch)
        );
        let mut bad_val = state.clone();
        bad_val.value_sats = 10_000;
        assert!(matches!(
            build_unsigned_qsb_escape_exit(&pos, &bad_val, 2, cltv),
            Err(ExitWalletError::VaultValueMismatch { .. })
        ));

        // Wrong network address rejected.
        let mainnet_payout = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2wpkh([0x12u8; 20]),
        };
        assert!(matches!(
            QsbEscapeExitPosition::new(
                pos.package.clone(),
                mainnet_payout,
                anchor.clone(),
                Network::Regtest
            ),
            Err(ExitWalletError::NetworkMismatch(_))
        ));

        let signed = build_signed_qsb_escape_exit(&pos, &state, &sk_bytes, &mut kp, 2, cltv).unwrap();

        // Underpaid fee rate rejected on audit.
        assert!(matches!(
            audit_signed_qsb_escape_exit_with_fee_rate(&pos, &signed.raw, &signed.pq_signature, 100),
            Err(ExitWalletError::FeeBelowTrueVsize { .. })
        ));

        // Altered payout destination (even validly re-signed by ECDSA!) fails PQ verification.
        let attacker_payout = Address {
            network: Network::Regtest,
            kind: AddressKind::P2wpkh([0xEEu8; 20]),
        };
        let attacker_pos = QsbEscapeExitPosition::new(
            pos.package.clone(),
            attacker_payout,
            anchor.clone(),
            Network::Regtest,
        )
        .unwrap();
        let attacker_signed = finalize_qsb_escape_exit(
            &build_unsigned_qsb_escape_exit(&attacker_pos, &state, 2, cltv).unwrap(),
            &attacker_pos,
            &sk_bytes,
            &signed.pq_signature,
        );
        assert_eq!(
            attacker_signed,
            Err(ExitWalletError::ForceExit(ForceExitError::BadQsbSignature))
        );

        // Tampered PQ signature, witness preimages, root, selector, and ECDSA signature.
        let mut bad_pq = signed.pq_signature.clone();
        bad_pq.wots_sig.chains[1][0] ^= 0x01;
        assert_eq!(
            audit_signed_qsb_escape_exit_with_fee_rate(&pos, &signed.raw, &bad_pq, 2),
            Err(ExitWalletError::ForceExit(ForceExitError::BadQsbSignature))
        );

        let mut bad_root_tx = signed.tx.clone();
        bad_root_tx.inputs[0].witness[1][0] ^= 0x01;
        assert_eq!(
            audit_signed_qsb_escape_exit_with_fee_rate(&pos, &bad_root_tx.serialize(), &signed.pq_signature, 2),
            Err(ExitWalletError::ForceExit(ForceExitError::BadQsbSignature))
        );

        let mut bad_esc_tx = signed.tx.clone();
        bad_esc_tx.inputs[0].witness[2][0] ^= 0x01;
        assert_eq!(
            audit_signed_qsb_escape_exit_with_fee_rate(&pos, &bad_esc_tx.serialize(), &signed.pq_signature, 2),
            Err(ExitWalletError::ForceExit(ForceExitError::BadQsbEscapePreimage))
        );

        let mut bad_exit_tx = signed.tx.clone();
        bad_exit_tx.inputs[0].witness[3][0] ^= 0x01;
        assert_eq!(
            audit_signed_qsb_escape_exit_with_fee_rate(&pos, &bad_exit_tx.serialize(), &signed.pq_signature, 2),
            Err(ExitWalletError::ForceExit(ForceExitError::BadPreimage))
        );

        let mut bad_sel_tx = signed.tx.clone();
        bad_sel_tx.inputs[0].witness[4] = vec![0x00];
        assert!(matches!(
            audit_signed_qsb_escape_exit_with_fee_rate(&pos, &bad_sel_tx.serialize(), &signed.pq_signature, 2),
            Err(ExitWalletError::NotAnExitTx(_))
        ));

        let mut bad_ecdsa_tx = signed.tx.clone();
        bad_ecdsa_tx.inputs[0].witness[0][4] ^= 0x01;
        assert_eq!(
            audit_signed_qsb_escape_exit_with_fee_rate(&pos, &bad_ecdsa_tx.serialize(), &signed.pq_signature, 2),
            Err(ExitWalletError::InvalidSignature)
        );
    }
}
