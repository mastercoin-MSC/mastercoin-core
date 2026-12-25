//! Guarded mainnet enable for the `spend-class-c` and `spend-btc` CLI paths
//! (issue #65, owner-approved 2026-12-21; see
//! `doc/mastercoin/PQSB-SIGNET-REHEARSAL-65.md` section 4).
//!
//! Mainnet stays refused by default. A mainnet spend may proceed only
//! when *every* check in [`validate_mainnet_spend`] (Omni Class C) or
//! [`validate_mainnet_btc_spend`] (pure BTC, zero `OP_RETURN`) passes:
//!
//! * an explicit `--enable-mainnet` opt-in flag (CLI side), mapped to
//!   `MainnetSpendRequest::enable_mainnet`;
//! * a typed confirmation exactly matching [`MAINNET_CONFIRMATION_PHRASE`]
//!   (friction against muscle-memory flag reuse, not a secret);
//! * a production profile of `bits80` or stronger — the rehearsal
//!   schedule (`ThresholdSchedule::rehearsal_56`, ~56-bit) is always
//!   refused on mainnet (the library already refuses it in
//!   `segwit_v0.rs`; this guard refuses it *before* the lock burns);
//! * an existing one-time lock registry (checked again at the spend
//!   call site via [`validate_existing_lock_registry`] just before
//!   `open_lock_registry`/`burn_lock_once`, because the registry is
//!   keyed by the co-signer pubkey derived from the seed);
//! * for `spend-class-c`, classical P2PKH/P2SH recipient and change
//!   scripts only (`template::validate_recipient_script`); for
//!   `spend-btc`, standard Bitcoin outputs (`P2PKH`/`P2SH`/`P2WPKH`/
//!   `P2WSH`/`P2TR`) with empty scripts, zero hashes, and the
//!   unspendable Exodus burn script refused
//!   (`template::validate_btc_recipient_script`);
//! * neither recipient nor change pays the lock's own retiring
//!   P2SH script (`lock_script_pubkey`), which would strand value
//!   in the one-time lock being retired;
//! * recipient (and change, when present) at or above the
//!   546-sat dust bound ([`MAINNET_DUST_SATS`]);
//! * a decodable Omni Class C payload of at least 4 bytes that
//!   `mastercoin_wire::payload::OmniPayload::decode` recognizes
//!   (never `Unknown`); a Simple Send payload must be exactly
//!   16 bytes with a non-zero property id and an amount in
//!   `1..=i64::MAX` (see [`validate_mainnet_omni_payload`]);
//! * change, when present, is not the recipient script itself
//!   (omitting change remains allowed);
//! * `--max-trials` at or above 20x the schedule's expected owner
//!   trials (`doc/mastercoin/PQSB-SIGNET-REHEARSAL-65.md` section
//!   4.4), unless the caller explicitly accepts the undersized
//!   value (`accept_undersized_max_trials`), and the grind nonce
//!   space from `--mtp` can cover `max_trials` — that nonce-space
//!   bound is never overridden (see
//!   [`validate_mainnet_grind_nonce_space`]);
//! * no phantom change: `change_sats` must be zero when no change
//!   output (`change_script_pubkey`) is present, so the fee below
//!   cannot be understated by value that no output actually pays;
//! * amounts inside the Bitcoin money range: `prev_sats`,
//!   `recipient_sats`, `change_sats`, and the recipient+change
//!   output sum must each be at or below `MAX_MONEY_SATS`
//!   (2,100,000,000,000,000 sats), or every node would reject the
//!   transaction after the lock had already burned;
//! * a sane fee: `fee_floor <= fee <= MAINNET_MAX_FEE_SATS`
//!   where `fee = prev_sats - recipient_sats - change_sats` and
//!   `fee_floor` is the larger of [`MAINNET_MIN_FEE_SATS`] and the
//!   minimum relay fee computed from the actual serialized spend
//!   (real Class C payload, real output scripts, worst-case witness
//!   item sizes for the schedule) at 1 sat/vB — see
//!   [`serialized_spend_vsize_upper_bound`]. A request that does not
//!   supply the payload (`omni_payload: None`) cannot be sized and
//!   is refused on mainnet.
//!
//! Every refusal here is raised before any lock state is touched, so
//! a refused mainnet attempt never burns the one-time lock. Nothing
//! in this module broadcasts anything; the CLI only ever builds hex.

use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::omni_class_c_script;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, MAX_MONEY_SATS};
use mastercoin_wire::Network;

use crate::error::PqsbError;
use crate::grinder::nonce_at;
use crate::nonce::LOCKTIME_TIMESTAMP_MIN;
use crate::params::{SecurityProfile, PINS_C, POSITIONS_H, WITNESS_ITEMS, WITNESS_SCRIPT_LEN};
use crate::segwit_v0::ThresholdSchedule;
use crate::template::{validate_btc_recipient_script, validate_recipient_script};

/// Exact typed confirmation required for a mainnet spend, in addition
/// to the `--enable-mainnet` opt-in flag. Case-sensitive.
pub const MAINNET_CONFIRMATION_PHRASE: &str = "I-UNDERSTAND-MAINNET-PQSB-ONE-ATTEMPT";

/// Minimum in-flight forgery resistance (bits) a mainnet lock's
/// profile must claim. Every production [`SecurityProfile`] meets
/// this today; the bound exists so a future weaker profile cannot
/// quietly become mainnet-spendable.
pub const MAINNET_MIN_IN_FLIGHT_BITS: u32 = 80;

/// Hard fee ceiling for a mainnet ceremonial spend, in satoshis.
/// At the recorded Gate 1 spend size (1,243 vB with change) this is
/// ~80 sat/vB — far above the 1-10 sat/vB planning rates in the
/// rehearsal doc section 2 — so its only job is catching
/// missing-change and decimal-place typos before they burn value as
/// miner fee. Raising it requires a reviewed code change.
pub const MAINNET_MAX_FEE_SATS: u64 = 100_000;

/// Absolute minimum relay-fee floor for a mainnet ceremonial spend,
/// in satoshis. The recorded Gate 1 spend is ~1,243 vB with change
/// (~1,217 vB without), and `omnicored` (Bitcoin Core 24.1) enforces
/// `DEFAULT_MIN_RELAY_TX_FEE = 1000 sat/kvB` (1 sat/vB), so a spend
/// paying less than its serialized vsize in sats is refused by
/// standard relay with `min relay fee not met`. Letting one through
/// would burn the one-time lock and then strand, exactly like a
/// sub-dust output. 1,250 sats covers the Gate 1 (16-byte payload)
/// with-change size at 1 sat/vB with a small margin, but it does
/// *not* cover larger Class C payloads: the effective floor is
/// `max(MAINNET_MIN_FEE_SATS, serialized_spend_vsize_upper_bound)`
/// computed from the actual payload and output scripts, so a
/// maximum-payload spend (~83-byte OP_RETURN script, ~1,304 vB in
/// the largest output shape) must pay correspondingly more.
/// Lowering this constant requires a reviewed code change.
pub const MAINNET_MIN_FEE_SATS: u64 = 1_250;

/// Minimum relay fee rate enforced by `omnicored` (Bitcoin Core
/// 24.1 `DEFAULT_MIN_RELAY_TX_FEE`), in satoshis per kvB.
pub const MAINNET_MIN_RELAY_FEE_RATE_SATS_PER_KVB: u64 = 1_000;

/// Dust bound for mainnet recipient/change outputs, in satoshis.
/// Sub-dust outputs are refused by node relay policy, so letting
/// one through would burn the one-time lock and then strand.
pub const MAINNET_DUST_SATS: u64 = 546;

/// Mainnet `--max-trials` floor as a multiple of the schedule's
/// expected owner trials (`doc/mastercoin/PQSB-SIGNET-REHEARSAL-65.md`
/// section 4.4: failure odds at 20x expected are about `e^-20`).
/// `--accept-undersized-max-trials` is the only explicit override
/// for this floor; it never overrides the nonce-space bound.
pub const MAINNET_MAX_TRIALS_EXPECTED_MULTIPLE: f64 = 20.0;

/// Everything the mainnet guard needs to decide one spend request.
/// Amounts are explicit satoshi values from the CLI; scripts are the
/// already network-validated `scriptPubKey` bytes (re-validated here
/// as defence in depth).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainnetSpendRequest<'a> {
    pub network: Network,
    pub schedule: ThresholdSchedule,
    /// The explicit `--enable-mainnet` opt-in flag was present.
    pub enable_mainnet: bool,
    /// Value of `--mainnet-confirmation`, if supplied.
    pub confirmation: Option<&'a str>,
    pub recipient_script_pubkey: &'a [u8],
    pub change_script_pubkey: Option<&'a [u8]>,
    /// The lock's own retiring P2SH `scriptPubKey` (public material
    /// from `keys.public_lock(schedule)`). `Some` enables the
    /// lock-self refusal; `None` defers it to a later pre-burn call
    /// that supplies it, mirroring the deferred registry check.
    pub lock_script_pubkey: Option<&'a [u8]>,
    /// The Omni Class C payload bytes *without* the `omni` marker
    /// (the CLI's `--omni-payload-hex` value), used to size the
    /// serialized OP_RETURN output for the minimum relay-fee floor.
    /// `Some` is required on mainnet: a request that does not supply
    /// the real payload cannot be fee-sized and is refused, so no
    /// caller can validate against a smaller fixture payload and
    /// then spend with a larger one.
    pub omni_payload: Option<&'a [u8]>,
    pub prev_sats: u64,
    pub recipient_sats: u64,
    pub change_sats: u64,
    /// `--max-trials` for the grind. `Some` enables the undersized
    /// check; `None` defers/skips it.
    pub max_trials: Option<u64>,
    /// Explicit override for an undersized `max_trials`.
    pub accept_undersized_max_trials: bool,
    /// `--mtp` (median-time-past) for the grind. `Some` enables the
    /// nonce-space check against `max_trials`; `None` defers it to
    /// a later pre-burn call that supplies it, mirroring the
    /// deferred registry and lock-script checks. The CLI supplies
    /// it in Phase 1, strictly before the burn.
    pub mtp: Option<u32>,
}

fn refused(msg: impl Into<String>) -> PqsbError {
    PqsbError::MainnetRefused(msg.into())
}

/// Validate the Omni Class C payload of a mainnet spend, pre-burn.
///
/// `payload` is the raw payload *without* the `omni` marker (the
/// CLI's `--omni-payload-hex` value). A payload `omnicored` would
/// ignore or reject (too short to hold a version/type header,
/// undecodable, an unrecognized `Unknown` type, or a malformed
/// Simple Send) must refuse here: letting it through would burn
/// the one-time lock on a transaction that moves no property.
/// The standard OP_RETURN relay-framing bound (an 83-byte script
/// at most) stays enforced separately by `omni_class_c_script`.
pub fn validate_mainnet_omni_payload(payload: &[u8]) -> Result<(), PqsbError> {
    if payload.len() < 4 {
        return Err(refused(format!(
            "Omni payload is {} byte(s), below the 4-byte minimum for a version/type \
             header; refusing before the lock burns",
            payload.len()
        )));
    }
    match OmniPayload::decode(payload) {
        Err(e) => Err(refused(format!(
            "Omni payload ({} bytes) does not decode as a recognized Omni payload: {e}; \
             refusing before the lock burns",
            payload.len()
        ))),
        Ok(OmniPayload::Unknown {
            version, tx_type, ..
        }) => Err(refused(format!(
            "Omni payload decodes as Unknown (version {version}, type {tx_type}), which \
             is refused on mainnet; refusing before the lock burns"
        ))),
        Ok(OmniPayload::SimpleSend {
            property_id,
            amount,
        }) => {
            if payload.len() != 16 {
                return Err(refused(format!(
                    "Simple Send Omni payload must be exactly 16 bytes, got {}; \
                     refusing before the lock burns",
                    payload.len()
                )));
            }
            if property_id == 0 {
                return Err(refused(
                    "Simple Send Omni payload has property_id 0, which is refused on \
                     mainnet; refusing before the lock burns",
                ));
            }
            if amount == 0 {
                return Err(refused(
                    "Simple Send Omni payload has amount 0, which is refused on \
                     mainnet; refusing before the lock burns",
                ));
            }
            if amount > i64::MAX as u64 {
                return Err(refused(format!(
                    "Simple Send Omni payload amount {amount} exceeds i64::MAX ({}); \
                     refusing before the lock burns",
                    i64::MAX
                )));
            }
            Ok(())
        }
        Ok(_) => Ok(()),
    }
}

/// Refuse, pre-burn, when the grind nonce space reachable from
/// `mtp` cannot enumerate `max_trials` candidates.
///
/// The available space is
/// `(mtp - LOCKTIME_TIMESTAMP_MIN) << 31` candidates (each
/// timestamp-form locktime below `mtp` pairs with 2^31 BIP 68-
/// disabled sequences); this validates the last candidate
/// directly with the grinder's own enumeration, `nonce_at`. A
/// budget the space cannot cover would always exhaust without a
/// hit, so grinding it would burn the one-time lock and strand.
/// `--accept-undersized-max-trials` never overrides this bound.
/// A zero budget needs no candidate and is left to the
/// undersized floor (and the grind itself) to refuse.
pub fn validate_mainnet_grind_nonce_space(
    mtp: u32,
    max_trials: u64,
) -> Result<(), PqsbError> {
    if max_trials == 0 {
        return Ok(());
    }
    let available = u128::from(mtp.saturating_sub(LOCKTIME_TIMESTAMP_MIN)) << 31;
    nonce_at(mtp, max_trials - 1).map_err(|e| {
        refused(format!(
            "grind nonce space from --mtp {mtp} cannot cover --max-trials {max_trials} \
             (available nonce space is {available} candidate(s)): {e}; refusing before \
             the lock burns (the nonce-space bound is never overridden)"
        ))
    })?;
    Ok(())
}

/// Worst-case serialized lengths of the 44 witness items that
/// precede the witness script, in the exact stack order assembled
/// by `SegwitProver::prove_and_assemble_with_lock`. Realized items
/// can only be shorter (DER integers are minimal), never longer:
///
/// * co-signer signature: a DER ECDSA signature is at most 72 bytes
///   (the BIP 66 decoder bound), plus the 1-byte sighash flag = 73;
/// * per position: the `T` signature is *exactly* the schedule's
///   DER-length threshold `D_l` (58/59, sighash byte included,
///   enforced at assembly), the two ephemeral pubkeys are 33 bytes
///   each, and a pool opening `Σ` is a fixed-`r` signature of at
///   most 60 bytes (its decoder bound, sighash byte included);
/// * each pin tag is a 32-byte SHA-256 digest;
/// * each live depth `j` lies in `0..=104`, so its minimal
///   script-number encoding is at most 1 byte (0 encodes empty).
fn worst_case_witness_item_lens(schedule: &ThresholdSchedule) -> Vec<usize> {
    let mut lens = Vec::with_capacity(WITNESS_ITEMS);
    lens.push(73); // sig_cosig
    for &d_len in schedule.der_lengths().iter().rev() {
        lens.push(d_len as usize); // T_blk
        lens.push(33); // B_blk
        lens.push(33); // A_blk
        lens.push(60); // Sigma_blk
    }
    for _ in 0..PINS_C {
        lens.push(32); // pin tags
    }
    for _ in 0..POSITIONS_H {
        lens.push(1); // live depths j
    }
    debug_assert_eq!(lens.len(), WITNESS_ITEMS);
    lens
}

/// Virtual size (vB) upper bound of the actual serialized spend for
/// `req`, built by serializing a transaction with this request's
/// real Class C OP_RETURN script, real recipient/change scripts and
/// values, the fixed 35-byte P2SH-P2WSH scriptSig shape, and a
/// witness stack of worst-case item lengths (see
/// [`worst_case_witness_item_lens`]) plus the published
/// [`WITNESS_SCRIPT_LEN`]-byte witness script. Because every
/// variable-length witness item is taken at its maximum, no
/// realized spend of this shape can serialize larger, so a fee at
/// or above this vsize at 1 sat/vB always clears the standard
/// minimum relay fee. Returns the framing error when the payload
/// does not fit one standard OP_RETURN output.
pub fn serialized_spend_vsize_upper_bound(
    req: &MainnetSpendRequest<'_>,
) -> Result<usize, PqsbError> {
    let payload = req.omni_payload.ok_or_else(|| {
        refused(
            "mainnet spend does not supply its Omni payload, so its serialized size \
             and minimum relay fee cannot be computed; refusing before the lock burns",
        )
    })?;
    let op_return_script = omni_class_c_script(payload, true).map_err(|e| {
        refused(format!(
            "Omni payload ({} bytes) does not fit one standard Class C OP_RETURN output: {e}",
            payload.len()
        ))
    })?;

    let mut outputs = Vec::with_capacity(3);
    outputs.push(TxOut {
        value: 0,
        script_pubkey: op_return_script,
    });
    if let Some(change_script) = req.change_script_pubkey {
        outputs.push(TxOut {
            value: req.change_sats,
            script_pubkey: change_script.to_vec(),
        });
    }
    outputs.push(TxOut {
        value: req.recipient_sats,
        script_pubkey: req.recipient_script_pubkey.to_vec(),
    });

    let mut witness: Vec<Vec<u8>> = worst_case_witness_item_lens(&req.schedule)
        .into_iter()
        .map(|len| vec![0u8; len])
        .collect();
    witness.push(vec![0u8; WITNESS_SCRIPT_LEN]);

    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: [0u8; 32],
                vout: 0,
            },
            // P2SH-P2WSH scriptSig: one push of the 34-byte
            // redeemScript (see `P2shP2wshWrapper::script_sig`).
            script_sig: vec![0u8; 35],
            sequence: 0xffff_ffff,
            witness,
        }],
        outputs,
        lock_time: 0,
    };
    Ok(tx.vsize())
}

/// Virtual size (vB) upper bound of a pure BTC-only PQSB spend (zero OP_RETURN).
pub fn serialized_btc_spend_vsize_upper_bound(
    req: &MainnetSpendRequest<'_>,
) -> Result<usize, PqsbError> {
    if req.omni_payload.is_some() {
        return Err(refused(
            "pure BTC mainnet spend must not supply an Omni payload; use spend-class-c instead",
        ));
    }
    let mut outputs = Vec::with_capacity(2);
    if let Some(change_script) = req.change_script_pubkey {
        outputs.push(TxOut {
            value: req.change_sats,
            script_pubkey: change_script.to_vec(),
        });
    }
    outputs.push(TxOut {
        value: req.recipient_sats,
        script_pubkey: req.recipient_script_pubkey.to_vec(),
    });

    let mut witness: Vec<Vec<u8>> = worst_case_witness_item_lens(&req.schedule)
        .into_iter()
        .map(|len| vec![0u8; len])
        .collect();
    witness.push(vec![0u8; WITNESS_SCRIPT_LEN]);

    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: [0u8; 32],
                vout: 0,
            },
            script_sig: vec![0u8; 35],
            sequence: 0xffff_ffff,
            witness,
        }],
        outputs,
        lock_time: 0,
    };
    Ok(tx.vsize())
}

/// Effective minimum relay-fee floor for a pure BTC-only mainnet PQSB spend.
pub fn mainnet_btc_min_fee_floor_sats(req: &MainnetSpendRequest<'_>) -> Result<u64, PqsbError> {
    let vsize = serialized_btc_spend_vsize_upper_bound(req)? as u64;
    let relay_fee = vsize
        .checked_mul(MAINNET_MIN_RELAY_FEE_RATE_SATS_PER_KVB)
        .map(|fee_x1000| fee_x1000.div_ceil(1_000))
        .ok_or_else(|| refused("minimum relay fee computation overflow"))?;
    Ok(relay_fee.max(MAINNET_MIN_FEE_SATS))
}

/// Validate one pure BTC-only PQSB spend request against the mainnet guard.
///
/// Applies every mainnet safety invariant from [`validate_mainnet_spend`]
/// (explicit opt-in, exact confirmation phrase, `bits80+` non-rehearsal
/// profile, dust floor, lock-self refusal, nonce-space and max-trials bounds,
/// serialized vsize relay-fee floor, and existing lock registry), while
/// permitting standard Bitcoin recipient/change scripts (`P2PKH`, `P2SH`,
/// `P2WPKH`, `P2WSH`, `P2TR`) and requiring zero Omni Class C payload.
pub fn validate_mainnet_btc_spend(
    req: &MainnetSpendRequest<'_>,
    registry_exists: Option<bool>,
) -> Result<(), PqsbError> {
    if req.network != Network::Mainnet {
        if req.enable_mainnet || req.confirmation.is_some() || req.accept_undersized_max_trials {
            return Err(refused(
                "--enable-mainnet/--mainnet-confirmation supplied for a non-mainnet spend; \
                 refusing (check --network)",
            ));
        }
        return Ok(());
    }
    if req.omni_payload.is_some() {
        return Err(refused(
            "pure BTC mainnet spend must not supply an Omni payload; use spend-class-c instead",
        ));
    }
    if !req.enable_mainnet {
        return Err(refused(
            "mainnet spending is refused by default; pass --enable-mainnet to opt in \
             (Config A QSB remains the treasury line)",
        ));
    }
    match req.confirmation {
        Some(phrase) if phrase == MAINNET_CONFIRMATION_PHRASE => {}
        Some(_) => {
            return Err(refused(format!(
                "--mainnet-confirmation does not match the required phrase \
                 '{MAINNET_CONFIRMATION_PHRASE}'"
            )))
        }
        None => {
            return Err(refused(format!(
                "mainnet spend requires --mainnet-confirmation '{MAINNET_CONFIRMATION_PHRASE}'"
            )))
        }
    }
    match req.schedule.security_profile() {
        Some(profile) if profile.in_flight_bits() >= MAINNET_MIN_IN_FLIGHT_BITS => {}
        Some(profile) => {
            return Err(refused(format!(
                "profile {profile:?} claims {} in-flight bits, below the mainnet minimum of {MAINNET_MIN_IN_FLIGHT_BITS}",
                profile.in_flight_bits()
            )))
        }
        None => {
            return Err(refused(
                "rehearsal profile (rehearsal56, ~56-bit) is always refused on mainnet; \
                 use bits80 or stronger",
            ))
        }
    }
    if req.schedule.is_rehearsal()
        || req.schedule.nominal_in_flight_bits() < MAINNET_MIN_IN_FLIGHT_BITS
    {
        return Err(refused(format!(
            "schedule claims {} nominal in-flight bits, below the mainnet minimum of {MAINNET_MIN_IN_FLIGHT_BITS}",
            req.schedule.nominal_in_flight_bits()
        )));
    }
    if req.change_script_pubkey.is_none() && req.change_sats != 0 {
        return Err(refused(format!(
            "change_sats {} supplied without a change output (phantom change refused)",
            req.change_sats
        )));
    }
    let total_out = req
        .recipient_sats
        .checked_add(req.change_sats)
        .ok_or_else(|| refused("output value overflow"))?;
    for (label, sats) in [
        ("prev_sats", req.prev_sats),
        ("recipient_sats", req.recipient_sats),
        ("change_sats", req.change_sats),
    ] {
        if sats > MAX_MONEY_SATS {
            return Err(refused(format!(
                "{label} ({sats} sats) exceeds Bitcoin MAX_MONEY ({MAX_MONEY_SATS} sats)"
            )));
        }
    }
    if total_out > MAX_MONEY_SATS {
        return Err(refused(format!(
            "total outputs ({total_out} sats) exceed Bitcoin MAX_MONEY ({MAX_MONEY_SATS} sats)"
        )));
    }
    validate_btc_recipient_script(req.recipient_script_pubkey)
        .map_err(|e| refused(format!("mainnet recipient refused: {e}")))?;
    if req.recipient_sats < MAINNET_DUST_SATS {
        return Err(refused(format!(
            "recipient_sats ({}) is below the mainnet dust bound ({MAINNET_DUST_SATS} sats)",
            req.recipient_sats
        )));
    }
    if let Some(lock_spk) = req.lock_script_pubkey {
        if req.recipient_script_pubkey == lock_spk {
            return Err(refused(
                "recipient pays back into the retiring one-time PQSB lock itself",
            ));
        }
    }
    if let Some(change_spk) = req.change_script_pubkey {
        validate_btc_recipient_script(change_spk)
            .map_err(|e| refused(format!("mainnet change script refused: {e}")))?;
        if req.change_sats < MAINNET_DUST_SATS {
            return Err(refused(format!(
                "change_sats ({}) is below the mainnet dust bound ({MAINNET_DUST_SATS} sats)",
                req.change_sats
            )));
        }
        if change_spk == req.recipient_script_pubkey {
            return Err(refused(
                "change script matches recipient script; fold into recipient or omit change",
            ));
        }
        if let Some(lock_spk) = req.lock_script_pubkey {
            if change_spk == lock_spk {
                return Err(refused(
                    "change output pays back into the retiring one-time PQSB lock itself",
                ));
            }
        }
    }
    if total_out >= req.prev_sats {
        return Err(refused(format!(
            "outputs ({total_out} sats) must be strictly less than prev_sats ({} sats)",
            req.prev_sats
        )));
    }
    let fee = req.prev_sats - total_out;
    let fee_floor = mainnet_btc_min_fee_floor_sats(req)?;
    if fee < fee_floor {
        return Err(refused(format!(
            "fee ({fee} sats) is below the mainnet minimum relay-fee floor ({fee_floor} sats)"
        )));
    }
    if fee > MAINNET_MAX_FEE_SATS {
        return Err(refused(format!(
            "fee ({fee} sats) exceeds the mainnet safety cap ({MAINNET_MAX_FEE_SATS} sats)"
        )));
    }
    if let Some(max_trials) = req.max_trials {
        if let Some(mtp) = req.mtp {
            validate_mainnet_grind_nonce_space(mtp, max_trials)?;
        }
        let min_recommended = (req.schedule.expected_owner_trials()
            * MAINNET_MAX_TRIALS_EXPECTED_MULTIPLE)
            .ceil() as u64;
        if max_trials < min_recommended && !req.accept_undersized_max_trials {
            return Err(refused(format!(
                "--max-trials {max_trials} is below 20x expected owner trials ({min_recommended}) for this profile; \
                 raise --max-trials or pass --accept-undersized-max-trials"
            )));
        }
    }
    if let Some(exists) = registry_exists {
        validate_existing_lock_registry(exists)?;
    }
    Ok(())
}

/// The effective minimum relay-fee floor for `req`, in satoshis:
/// the serialized-vsize upper bound at the 1,000 sat/kvB minimum
/// relay rate (1 sat/vB, so the bound in sats is its vsize), never
/// below the absolute [`MAINNET_MIN_FEE_SATS`] floor.
pub fn mainnet_min_fee_floor_sats(req: &MainnetSpendRequest<'_>) -> Result<u64, PqsbError> {
    let vsize = serialized_spend_vsize_upper_bound(req)? as u64;
    let relay_fee = vsize
        .checked_mul(MAINNET_MIN_RELAY_FEE_RATE_SATS_PER_KVB)
        .map(|fee_x1000| fee_x1000.div_ceil(1_000))
        .ok_or_else(|| refused("minimum relay fee computation overflow"))?;
    Ok(relay_fee.max(MAINNET_MIN_FEE_SATS))
}

/// Validate one spend request against the mainnet guard.
///
/// * Non-mainnet networks pass unchanged, *unless* mainnet opt-in
///   material was supplied with them (operator confusion fails closed).
/// * Mainnet must clear every check listed in the module docs.
/// * `registry_exists`: `Some(false)` refuses, `Some(true)` passes
///   that check, `None` defers it to [`validate_existing_lock_registry`]
///   at the point where the caller has derived the lock's co-signer
///   pubkey (still strictly before the burn).
pub fn validate_mainnet_spend(
    req: &MainnetSpendRequest<'_>,
    registry_exists: Option<bool>,
) -> Result<(), PqsbError> {
    if req.network != Network::Mainnet {
        if req.enable_mainnet || req.confirmation.is_some() || req.accept_undersized_max_trials {
            return Err(refused(
                "--enable-mainnet/--mainnet-confirmation supplied for a non-mainnet spend; \
                 refusing (check --network)",
            ));
        }
        return Ok(());
    }

    if !req.enable_mainnet {
        return Err(refused(
            "mainnet spending is refused by default; pass --enable-mainnet to opt in \
             (Config A QSB remains the treasury line)",
        ));
    }
    match req.confirmation {
        Some(phrase) if phrase == MAINNET_CONFIRMATION_PHRASE => {}
        Some(_) => {
            return Err(refused(format!(
                "--mainnet-confirmation does not match the required phrase \
                 '{MAINNET_CONFIRMATION_PHRASE}'"
            )))
        }
        None => {
            return Err(refused(format!(
                "mainnet spend requires --mainnet-confirmation '{MAINNET_CONFIRMATION_PHRASE}'"
            )))
        }
    }

    match req.schedule.security_profile() {
        Some(profile) if profile.in_flight_bits() >= MAINNET_MIN_IN_FLIGHT_BITS => {}
        Some(profile) => {
            return Err(refused(format!(
                "profile {profile:?} claims {} in-flight bits, below the mainnet minimum of {MAINNET_MIN_IN_FLIGHT_BITS}",
                profile.in_flight_bits()
            )))
        }
        None => {
            return Err(refused(
                "rehearsal profile (rehearsal56, ~56-bit) is always refused on mainnet; \
                 use bits80 or stronger",
            ))
        }
    }
    // Defence in depth: never let a schedule that merely *says* it is
    // a production profile through at rehearsal strength.
    if req.schedule.is_rehearsal()
        || req.schedule.nominal_in_flight_bits() < MAINNET_MIN_IN_FLIGHT_BITS
    {
        return Err(refused(format!(
            "schedule claims {} nominal in-flight bits, below the mainnet minimum of {MAINNET_MIN_IN_FLIGHT_BITS}",
            req.schedule.nominal_in_flight_bits()
        )));
    }

    // Phantom change: `change_sats` with no change output would be
    // subtracted from the fee below even though no output pays it,
    // so the real miner fee (everything not paid to an output)
    // could silently exceed MAINNET_MAX_FEE_SATS. Refuse before any
    // fee arithmetic so the invalid pairing can never validate.
    if req.change_script_pubkey.is_none() && req.change_sats != 0 {
        return Err(refused(format!(
            "change_sats {} supplied without a change output (phantom change refused); \
             set change_sats to 0 or supply a change script",
            req.change_sats
        )));
    }

    // Money range: Core's CheckTransaction rejects any output (and
    // any output sum) above MAX_MONEY, so an over-range amount that
    // passed here would burn the one-time lock and produce a
    // transaction every node rejects. Bound every amount, and the
    // output sum, before any fee arithmetic. The checked_add runs
    // first so a wrapping pair still refuses as overflow.
    let total_out = req
        .recipient_sats
        .checked_add(req.change_sats)
        .ok_or_else(|| refused("output value overflow"))?;
    for (label, sats) in [
        ("prev_sats", req.prev_sats),
        ("recipient_sats", req.recipient_sats),
        ("change_sats", req.change_sats),
    ] {
        if sats > MAX_MONEY_SATS {
            return Err(refused(format!(
                "mainnet {label} {sats} sats exceeds Bitcoin MAX_MONEY_SATS ({MAX_MONEY_SATS}); \
                 refusing before the lock burns"
            )));
        }
    }
    if total_out > MAX_MONEY_SATS {
        return Err(refused(format!(
            "mainnet output sum {total_out} sats exceeds Bitcoin MAX_MONEY_SATS ({MAX_MONEY_SATS}); \
             refusing before the lock burns"
        )));
    }

    validate_existing_lock_registry(registry_exists.unwrap_or(true))?;

    // Payload: a payload `omnicored` would ignore or reject must
    // refuse here, before the lock burns on a spend that moves no
    // property. A missing payload keeps refusing below, at the
    // fee-sizing call that cannot size it.
    if let Some(payload) = req.omni_payload {
        validate_mainnet_omni_payload(payload)?;
    }

    validate_recipient_script(req.recipient_script_pubkey).map_err(|e| {
        refused(format!(
            "mainnet recipient must be classical P2PKH/P2SH (bech32/Taproot/Exodus refused): {e}"
        ))
    })?;
    if let Some(change_script) = req.change_script_pubkey {
        validate_recipient_script(change_script).map_err(|e| {
            refused(format!(
                "mainnet change must be classical P2PKH/P2SH (bech32/Taproot/Exodus refused): {e}"
            ))
        })?;
    }

    // Change == recipient: two spendable outputs paying the same
    // script leave no distinct Class C reference output for the
    // recipient (the reference is selected among the spendable
    // outputs), and the split between recipient value and change
    // value becomes meaningless. Refuse pre-burn; omitting change
    // remains allowed.
    if req.change_script_pubkey == Some(req.recipient_script_pubkey) {
        return Err(refused(
            "mainnet change cannot equal the recipient (change == recipient refused); \
             use a distinct change script or omit change",
        ));
    }

    // Lock-self: paying the retiring one-time lock itself would
    // strand value in a lock that can never be spent again. This
    // is checked here (pre-burn) as well as in the template builder
    // (defence in depth).
    if let Some(lock_script) = req.lock_script_pubkey {
        if req.recipient_script_pubkey == lock_script {
            return Err(refused(
                "mainnet recipient cannot be the retiring one-time PQSB lock itself (lock-self refused)",
            ));
        }
        if req.change_script_pubkey == Some(lock_script) {
            return Err(refused(
                "mainnet change cannot be the retiring one-time PQSB lock itself (lock-self refused)",
            ));
        }
    }

    // Dust: sub-dust outputs fail node relay policy after the burn.
    if req.recipient_sats < MAINNET_DUST_SATS {
        return Err(refused(format!(
            "mainnet recipient output {} sats is below the dust bound of {MAINNET_DUST_SATS} sats",
            req.recipient_sats
        )));
    }
    if req.change_script_pubkey.is_some() && req.change_sats < MAINNET_DUST_SATS {
        return Err(refused(format!(
            "mainnet change output {} sats is below the dust bound of {MAINNET_DUST_SATS} sats",
            req.change_sats
        )));
    }

    // Grind budget: the nonce space from --mtp must be able to
    // cover max_trials at all (never overridden), and the budget
    // must clear the 20x-expected floor unless explicitly
    // accepted. Either failure is a certain or near-certain
    // burn-and-strand.
    if let Some(max_trials) = req.max_trials {
        if let Some(mtp) = req.mtp {
            validate_mainnet_grind_nonce_space(mtp, max_trials)?;
        }
        if !req.accept_undersized_max_trials {
            let expected = req.schedule.expected_owner_trials();
            let floor = (MAINNET_MAX_TRIALS_EXPECTED_MULTIPLE * expected).ceil();
            if (max_trials as f64) < floor {
                return Err(refused(format!(
                    "--max-trials {max_trials} is undersized for this schedule (expected owner trials \
                     ~{expected:.0}; mainnet floor is {MAINNET_MAX_TRIALS_EXPECTED_MULTIPLE:.0}x expected, \
                     ~{floor:.0}); refusing before the lock burns (pass \
                     --accept-undersized-max-trials to override explicitly)"
                )));
            }
        }
    }

    let fee_sats = req
        .prev_sats
        .checked_sub(total_out)
        .filter(|fee| *fee > 0)
        .ok_or_else(|| {
            refused(format!(
                "outputs ({total_out} sats) must be strictly less than prevout ({} sats) to pay miner fee",
                req.prev_sats
            ))
        })?;
    let fee_floor_sats = mainnet_min_fee_floor_sats(req)?;
    if fee_sats < fee_floor_sats {
        let vsize = serialized_spend_vsize_upper_bound(req)?;
        return Err(refused(format!(
            "fee {fee_sats} sats is below the mainnet minimum relay fee floor of \
             {fee_floor_sats} sats (1 sat/vB for this spend's actual serialized size \
             of {vsize} vB with a {}-byte Omni payload, and never below the absolute \
             {MAINNET_MIN_FEE_SATS}-sat floor); a sub-relay-fee spend would burn the \
             one-time lock and then strand on 'min relay fee not met'",
            req.omni_payload.map_or(0, |p| p.len())
        )));
    }
    if fee_sats > MAINNET_MAX_FEE_SATS {
        return Err(refused(format!(
            "fee {fee_sats} sats exceeds the mainnet sanity bound of {MAINNET_MAX_FEE_SATS} sats \
             (~80 sat/vB at 1,243 vB); check --change/--change-sats"
        )));
    }
    Ok(())
}

/// The pre-burn existing-registry check, split out because the CLI
/// can only locate the registry after deriving the lock's co-signer
/// pubkey from the seed. A missing registry must refuse the spend;
/// it must never be recreated on the spend path.
pub fn validate_existing_lock_registry(registry_exists: bool) -> Result<(), PqsbError> {
    if !registry_exists {
        return Err(refused(
            "one-time lock registry does not exist for this lock; a mainnet spend requires \
             the registry created by lock-info --create-lock-registry at lock creation",
        ));
    }
    Ok(())
}

/// Convenience for callers that only have a [`SecurityProfile`]:
/// production profiles are exactly the non-rehearsal schedules.
pub fn profile_is_mainnet_eligible(profile: SecurityProfile) -> bool {
    profile.in_flight_bits() >= MAINNET_MIN_IN_FLIGHT_BITS
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::script::{p2pkh_script_pubkey, p2sh_script_pubkey};

    const EXODUS_MAINNET_HASH160: [u8; 20] = [
        0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb,
        0x2b, 0x23, 0x39, 0xd2, 0x42,
    ];

    fn p2wpkh_script() -> Vec<u8> {
        let mut s = vec![0x00, 0x14];
        s.extend_from_slice(&[0x11u8; 20]);
        s
    }

    fn p2tr_script() -> Vec<u8> {
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(&[0x22u8; 32]);
        s
    }

    /// A decodable, recognized payload of exactly `len` bytes:
    /// version 0, type 200 (AnyData), then filler. Fee-size tests
    /// use it so payload validation passes and only the size
    /// accounting they pin can refuse.
    fn any_data_payload(len: usize) -> Vec<u8> {
        assert!(len >= 4);
        let mut p = vec![0xabu8; len];
        p[..4].copy_from_slice(&[0, 0, 0, 200]);
        p
    }

    struct Fixture {
        recipient: Vec<u8>,
        change: Vec<u8>,
        lock_script: Vec<u8>,
        /// The 16-byte Simple Send payload of the Gate 1 fixture
        /// (`00000000000000020000000098968000`).
        payload: Vec<u8>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                recipient: p2pkh_script_pubkey(&[0x33u8; 20]),
                change: p2sh_script_pubkey(&[0x44u8; 20]),
                lock_script: p2sh_script_pubkey(&[0x55u8; 20]),
                payload: vec![
                    0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0x98, 0x96, 0x80, 0,
                ],
            }
        }
        fn valid(&self) -> MainnetSpendRequest<'_> {
            MainnetSpendRequest {
                network: Network::Mainnet,
                schedule: ThresholdSchedule::from_profile(SecurityProfile::Bits80),
                enable_mainnet: true,
                confirmation: Some(MAINNET_CONFIRMATION_PHRASE),
                recipient_script_pubkey: &self.recipient,
                change_script_pubkey: Some(&self.change),
                lock_script_pubkey: Some(&self.lock_script),
                omni_payload: Some(&self.payload),
                prev_sats: 100_000,
                recipient_sats: 546,
                change_sats: 95_000, // fee = 4_454 sats
                max_trials: Some(u64::MAX),
                accept_undersized_max_trials: false,
                mtp: None,
            }
        }
    }

    fn assert_refused(res: Result<(), PqsbError>, needle: &str) {
        match res {
            Err(PqsbError::MainnetRefused(m)) => {
                assert!(m.contains(needle), "refusal '{m}' should mention '{needle}'")
            }
            other => panic!("expected MainnetRefused mentioning '{needle}', got {other:?}"),
        }
    }

    #[test]
    fn fully_guarded_mainnet_request_passes() {
        let f = Fixture::new();
        assert!(validate_mainnet_spend(&f.valid(), Some(true)).is_ok());
        // Deferred registry check form (checked pre-burn at call site).
        assert!(validate_mainnet_spend(&f.valid(), None).is_ok());
        for profile in [
            SecurityProfile::Bits80,
            SecurityProfile::Bits88,
            SecurityProfile::Bits95,
            SecurityProfile::Bits96,
        ] {
            let mut req = f.valid();
            req.schedule = ThresholdSchedule::from_profile(profile);
            assert!(validate_mainnet_spend(&req, Some(true)).is_ok(), "{profile:?}");
            assert!(profile_is_mainnet_eligible(profile));
        }
        // No-change form passes while the fee stays inside the bound.
        let mut req = f.valid();
        req.change_script_pubkey = None;
        req.change_sats = 0;
        req.prev_sats = 10_000; // fee = 9_454 sats
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());
        // Fee exactly at the bound passes; one sat over refuses (below).
        // Literal 100000 pins the bound: raising MAINNET_MAX_FEE_SATS
        // must redden this suite.
        let mut req = f.valid();
        req.prev_sats = req.recipient_sats + req.change_sats + 100_000;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());
    }

    #[test]
    fn mainnet_refused_by_default_and_on_bad_confirmation() {
        let f = Fixture::new();
        let mut req = f.valid();
        req.enable_mainnet = false;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "refused by default");

        let mut req = f.valid();
        req.confirmation = None;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "--mainnet-confirmation");

        let mut req = f.valid();
        req.confirmation = Some("I-UNDERSTAND-MAINNET-PQSB-ONE-ATTEMP"); // truncated
        assert_refused(validate_mainnet_spend(&req, Some(true)), "does not match");

        let mut req = f.valid();
        req.confirmation = Some("i-understand-mainnet-pqsb-one-attempt"); // case differs
        assert_refused(validate_mainnet_spend(&req, Some(true)), "does not match");

        let mut req = f.valid();
        req.confirmation = Some("");
        assert_refused(validate_mainnet_spend(&req, Some(true)), "does not match");
    }

    #[test]
    fn rehearsal_profile_always_refused_on_mainnet() {
        let f = Fixture::new();
        let mut req = f.valid();
        req.schedule = ThresholdSchedule::rehearsal_56();
        assert_refused(validate_mainnet_spend(&req, Some(true)), "rehearsal");
    }

    #[test]
    fn missing_lock_registry_refused() {
        let f = Fixture::new();
        assert_refused(validate_mainnet_spend(&f.valid(), Some(false)), "registry");
        assert_refused(validate_existing_lock_registry(false), "registry");
        assert!(validate_existing_lock_registry(true).is_ok());
    }

    #[test]
    fn non_classical_recipient_and_change_refused() {
        let f = Fixture::new();
        let wpkh = p2wpkh_script();
        let tr = p2tr_script();
        let exodus = p2pkh_script_pubkey(&EXODUS_MAINNET_HASH160);
        let empty: Vec<u8> = vec![];
        let zero_hash = p2pkh_script_pubkey(&[0u8; 20]);
        for (bad, label) in [
            (&wpkh, "bech32 P2WPKH"),
            (&tr, "Taproot P2TR"),
            (&exodus, "Exodus"),
            (&empty, "empty"),
            (&zero_hash, "zero hash"),
        ] {
            let mut req = f.valid();
            req.recipient_script_pubkey = bad;
            assert_refused(validate_mainnet_spend(&req, Some(true)), "recipient");
            let mut req = f.valid();
            req.change_script_pubkey = Some(bad);
            assert_refused(validate_mainnet_spend(&req, Some(true)), "change");
            let _ = label;
        }
    }

    #[test]
    fn insane_fee_refused() {
        let f = Fixture::new();
        // One sat over the bound (literal pins the bound).
        let mut req = f.valid();
        req.prev_sats = req.recipient_sats + req.change_sats + 100_001;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "sanity bound");
        // Classic missing-change typo: almost the whole prevout as fee.
        let mut req = f.valid();
        req.change_script_pubkey = None;
        req.change_sats = 0;
        req.prev_sats = 10_000_000;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "sanity bound");
        // Zero / negative fee (outputs >= prevout).
        let mut req = f.valid();
        req.prev_sats = req.recipient_sats + req.change_sats;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "miner fee");
        let mut req = f.valid();
        req.prev_sats = 1;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "miner fee");
        // Output overflow cannot wrap into a small fee.
        let mut req = f.valid();
        req.recipient_sats = u64::MAX;
        req.change_sats = 1_000;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "overflow");
    }

    #[test]
    fn over_max_money_amounts_refused() {
        let f = Fixture::new();
        // Literal pins the bound: changing MAX_MONEY_SATS must
        // redden this suite, mirroring the 545/546 dust pinning.
        const MAX_MONEY: u64 = 2_100_000_000_000_000;
        assert_eq!(MAX_MONEY_SATS, MAX_MONEY);

        // Boundary: a prevout of exactly MAX_MONEY is inside the
        // money range and passes with an in-bound fee.
        let mut req = f.valid();
        req.prev_sats = MAX_MONEY;
        req.recipient_sats = MAX_MONEY - 95_000 - 5_000; // fee = 5_000
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());

        // Boundary: a recipient of exactly MAX_MONEY is inside the
        // money range, so it is refused only for paying no fee,
        // not as over-range.
        let mut req = f.valid();
        req.change_script_pubkey = None;
        req.change_sats = 0;
        req.recipient_sats = MAX_MONEY;
        req.prev_sats = MAX_MONEY;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "miner fee");

        // QA F1 repro: a 3,000,000,000,000,000-sat recipient with a
        // matching prevout and an in-bound fee used to pass every
        // guard check, burn the lock, and strand on a transaction
        // every node rejects. It must refuse as over-range.
        let mut req = f.valid();
        req.recipient_sats = 3_000_000_000_000_000;
        req.prev_sats = req.recipient_sats + req.change_sats + 5_000;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "MAX_MONEY");

        // One sat over the bound in each slot refuses.
        let mut req = f.valid();
        req.prev_sats = 2_100_000_000_000_001;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "MAX_MONEY");

        let mut req = f.valid();
        req.change_script_pubkey = None;
        req.change_sats = 0;
        req.recipient_sats = 2_100_000_000_000_001;
        req.prev_sats = MAX_MONEY;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "MAX_MONEY");

        let mut req = f.valid();
        req.change_sats = 2_100_000_000_000_001;
        req.prev_sats = MAX_MONEY;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "MAX_MONEY");

        // Output sum over the bound refuses even when each amount
        // (and the prevout) is individually inside the range.
        let mut req = f.valid();
        req.prev_sats = MAX_MONEY;
        req.recipient_sats = MAX_MONEY - 1_000;
        req.change_sats = 2_000; // sum = MAX_MONEY + 1_000
        assert_refused(validate_mainnet_spend(&req, Some(true)), "MAX_MONEY");
    }

    #[test]
    fn non_mainnet_unchanged_unless_mainnet_flags_supplied() {
        let f = Fixture::new();
        for network in [Network::Regtest, Network::Testnet] {
            let mut req = f.valid();
            req.network = network;
            req.enable_mainnet = false;
            req.confirmation = None;
            req.schedule = ThresholdSchedule::rehearsal_56();
            // Even a fee far over the mainnet bound is not this guard's
            // business off mainnet (rehearsal/e2e amounts are fixtures).
            req.prev_sats = 10_000_000;
            assert!(validate_mainnet_spend(&req, Some(false)).is_ok(), "{network:?}");
            // Mainnet opt-in material on the wrong network fails closed.
            req.enable_mainnet = true;
            assert_refused(validate_mainnet_spend(&req, Some(true)), "non-mainnet");
            req.enable_mainnet = false;
            req.confirmation = Some(MAINNET_CONFIRMATION_PHRASE);
            assert_refused(validate_mainnet_spend(&req, Some(true)), "non-mainnet");
        }
    }

    #[test]
    fn lock_self_recipient_and_change_refused() {
        let f = Fixture::new();
        let mut req = f.valid();
        req.recipient_script_pubkey = &f.lock_script;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "lock itself");

        let mut req = f.valid();
        req.change_script_pubkey = Some(&f.lock_script);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "lock itself");

        // Distinct lock script passes (fixture default).
        assert!(validate_mainnet_spend(&f.valid(), Some(true)).is_ok());
    }

    #[test]
    fn dust_outputs_refused() {
        let f = Fixture::new();
        let mut req = f.valid();
        req.recipient_sats = 545;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "dust");

        let mut req = f.valid();
        req.recipient_sats = 546;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());

        let mut req = f.valid();
        req.change_sats = 545;
        // Keep fee inside bound so dust is the refusal reason.
        req.prev_sats = req.recipient_sats + req.change_sats + 5_000;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "dust");

        // Absent (zero) change is not a dust output.
        let mut req = f.valid();
        req.change_script_pubkey = None;
        req.change_sats = 0;
        req.prev_sats = 10_000;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());
    }

    #[test]
    fn undersized_max_trials_refused_unless_explicitly_accepted() {
        let f = Fixture::new();
        let mut req = f.valid();
        req.max_trials = Some(100_000);
        req.accept_undersized_max_trials = false;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "undersized");

        let mut req = f.valid();
        req.max_trials = Some(0);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "undersized");

        let mut req = f.valid();
        req.max_trials = Some(100_000);
        req.accept_undersized_max_trials = true;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());

        // The mainnet floor is 20x the expected owner trials
        // (PQSB-SIGNET-REHEARSAL-65.md section 4.4): a budget at
        // the bare expected value, or one below the 20x floor,
        // refuses without the override; exactly at the floor it
        // passes. The literal 20 pins the multiple.
        assert_eq!(MAINNET_MAX_TRIALS_EXPECTED_MULTIPLE, 20.0);
        let expected = f.valid().schedule.expected_owner_trials();
        let floor = (20.0 * expected).ceil() as u64;
        let mut req = f.valid();
        req.max_trials = Some(expected.ceil() as u64);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "undersized");
        let mut req = f.valid();
        req.max_trials = Some(floor - 1);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "undersized");
        let mut req = f.valid();
        req.max_trials = Some(floor);
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());
        // Below the floor with the explicit override still passes
        // the trial floor (the override's only job).
        let mut req = f.valid();
        req.max_trials = Some(floor - 1);
        req.accept_undersized_max_trials = true;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());
    }

    #[test]
    fn phantom_change_sats_without_change_output_refused() {
        let f = Fixture::new();
        // Attack: no change output, but 9_900_000 sats claimed as
        // change. Naive fee arithmetic would report 99_454 sats
        // (inside the cap) while the real miner fee would be
        // 9_999_454 sats. Must refuse, not validate.
        let mut req = f.valid();
        req.change_script_pubkey = None;
        req.change_sats = 9_900_000;
        req.prev_sats = 10_000_000;
        req.recipient_sats = 546;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "phantom change");
        // Even a sub-dust phantom amount is refused: the pairing
        // itself is invalid, whatever its size.
        let mut req = f.valid();
        req.change_script_pubkey = None;
        req.change_sats = 100;
        req.prev_sats = 10_000;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "phantom change");
        // Zero change with no change output remains the valid form.
        let mut req = f.valid();
        req.change_script_pubkey = None;
        req.change_sats = 0;
        req.prev_sats = 10_000; // fee = 9_454 sats
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());
    }

    #[test]
    fn sub_minimum_relay_fee_refused() {
        let f = Fixture::new();
        // Attack: a 1-sat fee passes a bare `fee > 0` check but is
        // refused by every standard node for a ~1,243 vB spend, so
        // it would burn the lock and strand. Must refuse pre-burn.
        let mut req = f.valid();
        req.prev_sats = req.recipient_sats + req.change_sats + 1; // fee = 1
        assert_refused(validate_mainnet_spend(&req, Some(true)), "minimum relay fee");
        // One sat below the floor refuses; exactly at it passes.
        // Literal 1249/1250 pins the floor: lowering
        // MAINNET_MIN_FEE_SATS must redden this suite.
        let mut req = f.valid();
        req.prev_sats = req.recipient_sats + req.change_sats + 1_249;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "minimum relay fee");
        let mut req = f.valid();
        req.prev_sats = req.recipient_sats + req.change_sats + 1_250;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());
        // A standard-wallet-sized fee budget also refuses.
        let mut req = f.valid();
        req.prev_sats = req.recipient_sats + req.change_sats + 500;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "minimum relay fee");
    }

    #[test]
    fn max_payload_spend_at_old_fee_floor_refused() {
        let f = Fixture::new();
        // Largest payload that fits one standard Class C OP_RETURN:
        // a 76-byte payload frames to the full 83-byte script
        // (OP_RETURN + PUSHDATA1 header + "omni" marker + payload),
        // 61 base bytes larger than the 16-byte Gate 1 fixture.
        let max_payload = any_data_payload(76);
        assert_eq!(omni_class_c_script(&max_payload, true).unwrap().len(), 83);

        // Serialized-size accounting for this fixture shape
        // (P2PKH recipient, P2SH change, bits80 schedule),
        // hand-checked against BIP 141 weight: the 16-byte fixture
        // bounds at 1,241 vB (so the absolute 1,250-sat floor governs
        // it), the maximum payload at 1,302 vB. Literals pin the
        // computation: shrinking the witness/script allowances in
        // serialized_spend_vsize_upper_bound must redden this suite.
        assert_eq!(serialized_spend_vsize_upper_bound(&f.valid()).unwrap(), 1_241);
        let mut req = f.valid();
        req.omni_payload = Some(&max_payload);
        assert_eq!(serialized_spend_vsize_upper_bound(&req).unwrap(), 1_302);
        assert_eq!(mainnet_min_fee_floor_sats(&req).unwrap(), 1_302);

        // Regression (QA B-1): a max-payload spend at the old
        // 1,250-sat floor used to pass every guard check, burn the
        // one-time lock, and strand on 'min relay fee not met'.
        // It must refuse pre-burn, as must one sat below the
        // size-derived floor; exactly at the floor it passes.
        let mut req = f.valid();
        req.omni_payload = Some(&max_payload);
        req.prev_sats = req.recipient_sats + req.change_sats + 1_250;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "minimum relay fee");
        let mut req = f.valid();
        req.omni_payload = Some(&max_payload);
        req.prev_sats = req.recipient_sats + req.change_sats + 1_301;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "minimum relay fee");
        let mut req = f.valid();
        req.omni_payload = Some(&max_payload);
        req.prev_sats = req.recipient_sats + req.change_sats + 1_302;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());

        // The largest output shape (both outputs P2PKH) bounds at
        // 1,304 vB with a maximum payload, matching the QA figure.
        let change_p2pkh = p2pkh_script_pubkey(&[0x44u8; 20]);
        let mut req = f.valid();
        req.omni_payload = Some(&max_payload);
        req.change_script_pubkey = Some(&change_p2pkh);
        assert_eq!(serialized_spend_vsize_upper_bound(&req).unwrap(), 1_304);
        req.prev_sats = req.recipient_sats + req.change_sats + 1_303;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "minimum relay fee");
        req.prev_sats = req.recipient_sats + req.change_sats + 1_304;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());

        // No-change form: a maximum payload still exceeds the old
        // floor (1,270 vB bound), so 1,250 sats refuses there too.
        let mut req = f.valid();
        req.omni_payload = Some(&max_payload);
        req.change_script_pubkey = None;
        req.change_sats = 0;
        assert_eq!(serialized_spend_vsize_upper_bound(&req).unwrap(), 1_270);
        req.prev_sats = req.recipient_sats + 1_250;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "minimum relay fee");
        req.prev_sats = req.recipient_sats + 1_270;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());

        // A request that hides its payload cannot be fee-sized and
        // refuses on mainnet instead of validating against the
        // 16-byte fixture size.
        let mut req = f.valid();
        req.omni_payload = None;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "does not supply");

        // One byte over the relay-framing maximum refuses as a
        // payload error, never as a spendable request.
        let oversize_payload = any_data_payload(77);
        let mut req = f.valid();
        req.omni_payload = Some(&oversize_payload);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "OP_RETURN");
    }

    #[test]
    fn invalid_mainnet_payloads_refused() {
        let f = Fixture::new();
        // Empty payload: no version/type header at all.
        let empty: Vec<u8> = Vec::new();
        let mut req = f.valid();
        req.omni_payload = Some(&empty);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "4-byte minimum");

        // 1-byte payload `00`.
        let one = vec![0u8];
        let mut req = f.valid();
        req.omni_payload = Some(&one);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "4-byte minimum");

        // 15-byte truncated Simple Send (valid fixture minus its
        // last amount byte): decoding runs out of bytes.
        let truncated = f.payload[..15].to_vec();
        let mut req = f.valid();
        req.omni_payload = Some(&truncated);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "does not decode");

        // 17-byte Simple Send: decodes, but is not exactly 16 bytes.
        let mut long = f.payload.clone();
        long.push(0);
        let mut req = f.valid();
        req.omni_payload = Some(&long);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "exactly 16 bytes");

        // Zero-property Simple Send.
        let mut zero_prop = f.payload.clone();
        zero_prop[4..8].copy_from_slice(&0u32.to_be_bytes());
        let mut req = f.valid();
        req.omni_payload = Some(&zero_prop);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "property_id 0");

        // Zero-amount Simple Send.
        let mut zero_amt = f.payload.clone();
        zero_amt[8..16].copy_from_slice(&0u64.to_be_bytes());
        let mut req = f.valid();
        req.omni_payload = Some(&zero_amt);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "amount 0");

        // Simple Send amount above i64::MAX.
        let mut big_amt = f.payload.clone();
        big_amt[8..16].copy_from_slice(&(i64::MAX as u64 + 1).to_be_bytes());
        let mut req = f.valid();
        req.omni_payload = Some(&big_amt);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "i64::MAX");

        // Unrecognized version/type decodes as Unknown.
        let unknown = vec![0u8, 0, 0x27, 0x0f, 1, 2, 3, 4];
        let mut req = f.valid();
        req.omni_payload = Some(&unknown);
        assert_refused(validate_mainnet_spend(&req, Some(true)), "Unknown");

        // The valid fixture, and a recognized non-Simple-Send
        // payload, still pass payload validation.
        assert!(validate_mainnet_spend(&f.valid(), Some(true)).is_ok());
        let any = any_data_payload(20);
        let mut req = f.valid();
        req.omni_payload = Some(&any);
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());
    }

    #[test]
    fn change_equals_recipient_refused() {
        let f = Fixture::new();
        let mut req = f.valid();
        req.change_script_pubkey = Some(&f.recipient);
        assert_refused(
            validate_mainnet_spend(&req, Some(true)),
            "change == recipient",
        );

        // Omitting change remains allowed, as does distinct change.
        let mut req = f.valid();
        req.change_script_pubkey = None;
        req.change_sats = 0;
        req.prev_sats = 10_000; // fee = 9_454 sats
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());
        assert!(validate_mainnet_spend(&f.valid(), Some(true)).is_ok());
    }

    #[test]
    fn grind_nonce_space_too_small_refused_and_never_overridden() {
        let f = Fixture::new();
        // MTP 500_000_001 leaves exactly one timestamp-form
        // locktime below it, so the space holds exactly 2^31
        // candidates. One trial beyond it refuses on a bits88
        // schedule even with the undersized override set: the
        // nonce-space bound is never overridden.
        let mut req = f.valid();
        req.schedule = ThresholdSchedule::from_profile(SecurityProfile::Bits88);
        req.mtp = Some(500_000_001);
        req.max_trials = Some((1u64 << 31) + 1);
        req.accept_undersized_max_trials = true;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "nonce space");

        // A realistic bits88 budget against that MTP also refuses.
        let mut req = f.valid();
        req.schedule = ThresholdSchedule::from_profile(SecurityProfile::Bits88);
        req.mtp = Some(500_000_001);
        req.max_trials = Some(100_000_000_000);
        req.accept_undersized_max_trials = true;
        assert_refused(validate_mainnet_spend(&req, Some(true)), "never overridden");

        // Exactly the available space is coverable (with the
        // undersized override for the separate trial floor).
        let mut req = f.valid();
        req.schedule = ThresholdSchedule::from_profile(SecurityProfile::Bits88);
        req.mtp = Some(500_000_001);
        req.max_trials = Some(1u64 << 31);
        req.accept_undersized_max_trials = true;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());

        // A present-day MTP covers a 20x-expected bits88 budget.
        let mut req = f.valid();
        req.schedule = ThresholdSchedule::from_profile(SecurityProfile::Bits88);
        req.mtp = Some(1_796_000_000);
        req.max_trials = Some((20.0 * req.schedule.expected_owner_trials()).ceil() as u64);
        req.accept_undersized_max_trials = false;
        assert!(validate_mainnet_spend(&req, Some(true)).is_ok());

        // The helper itself: zero trials need no candidate.
        assert!(validate_mainnet_grind_nonce_space(500_000_001, 0).is_ok());
        assert!(validate_mainnet_grind_nonce_space(500_000_001, 1).is_ok());
    }
}
