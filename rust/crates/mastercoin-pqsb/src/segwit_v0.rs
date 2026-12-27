//! Clean-room on-chain `PQSB-SegWit` (`P2SH-P2WSH`, 2,526-byte, 201-op,
//! 44-witness-item, 33-ECDSA-check) construction for Mastercoin (issue #65).
//!
//! ## SECURITY LEVEL, UP FRONT (`doc/mastercoin/PQSB-SEGWIT-DESIGN.md` §0)
//!
//! - **In-flight window (spend broadcast, unconfirmed in mempool):**
//!   **80–96 bits of classical forgery resistance** depending on the chosen
//!   [`SecurityProfile`] (`Bits80`, `Bits88`, `Bits95`, `Bits96`).
//! - **At rest (funded `P2SH-P2WSH` UTXO, nothing revealed):**
//!   **~150-bit classical security** (`160 - log2(105) ≈ 153.3` bits against
//!   105 `HASH160(Σ_j)` commitments, with the witness script and hybrid
//!   co-signer public key also hidden behind `HASH160(OP_0 <SHA256(script)>)`).
//! - **Role vs. Config A:** This is Mastercoin's standard-relay **operational
//!   spend** vehicle. **Config A QSB remains Mastercoin's high-assurance
//!   treasury line** and is neither superseded nor demoted here.
//! - **Rehearsal schedule warning:** [`ThresholdSchedule::rehearsal_56`] uses
//!   the *exact same* 2,526-byte, 201-op, 105-commitment, 3-pin, `mu = 1`,
//!   33-ECDSA-check witness script with all eight `OP_SIZE` thresholds set to
//!   `59` (~27 expected owner trials on CPU for sub-second regtest/CI E2E
//!   verification). Its ~56-bit in-flight bound is **test/rehearsal only** and
//!   must never be quoted as a production security figure.
//!
//! ## Clean-room provenance (Gate 3 hard rule)
//!
//! Licence: MIT. Zero external `crates.io` dependencies (`std` + workspace
//! `mastercoin-wire` and `mastercoin-tx` only). Upstream `EspressoSystems/PQSB`
//! source code (which carries no licence) was **never opened, read, searched,
//! translated, copied, or paraphrased**. Every constant, stack depth, pin
//! formula, bucketed Low-S keygen rule, and paired-`OP_CHECKSIGVERIFY` equation
//! in this module was derived from first principles from the published
//! specifications cited in `doc/mastercoin/PQSB-SEGWIT-DESIGN.md` §6:
//!
//! 1. gets, B. Fisch, B. Bünz, *Practical Quantum Safe Bitcoin*, Delving
//!    Bitcoin topic 3228 (2026-12-05).
//! 2. Decentralized Thoughts, *Post-Quantum Bitcoin Without a Soft Fork:
//!    Introspection Signatures and the Distance Puzzle* (2026-12-07).
//! 3. BIPs 62, 66, 68, 125, 141, 143, 146.

use mastercoin_tx::crypto::{encode_der_sig, SecretKey};
use mastercoin_wire::address::{Address, AddressKind};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::tx::{Transaction, MAX_MONEY_SATS};
use mastercoin_wire::Network;

use crate::distance::{challenge_d, short_difference, DigestPair, Scalar};
use crate::error::PqsbError;
use crate::grinder::{nonce_at, stamp_nonce};
use crate::keygen::{intervals_disjoint, SecretPool, SolverTable};
use crate::lock::OneTimeLock;
use crate::nonce::GrindNonce;
use crate::params::{
    PqsbParams, SecurityProfile, PINS_C, POOL_SIZE_N, POSITIONS_H, WITNESS_ITEMS,
    WITNESS_SCRIPT_LEN, WITNESS_SCRIPT_OPS,
};
use crate::prover::SpendWitness;
use crate::script::{
    count_ops, wrap_p2sh_p2wsh, Commitment, CommitmentPool, P2shP2wshWrapper, Tag,
    MAX_STANDARD_WITNESS_ITEM_SIZE, OP_2DROP, OP_3, OP_3DUP, OP_4, OP_ABS, OP_ADD, OP_CHECKSIG,
    OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_EQUALVERIFY, OP_HASH160, OP_PICK, OP_RIPEMD160,
    OP_ROLL, OP_ROT, OP_SIZE, OP_SUB,
};
use crate::script_eval::{
    decode_minimal_scriptnum, encode_minimal_scriptnum, eval_segwit_witness_script,
};
use crate::sighash::{chained_bip143_digests, PreparedBip143Chain};
use crate::template::{count_op_return_outputs, validate_recipient_script, witness_stack};
use crate::u256::U256;

/// `x(R)` where `R = kappa * G` and `kappa = (q + 1) / 2 = 2^-1 mod q` on secp256k1.
/// `x(R) = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63` (21 bytes, MSB `0x3b < 0x80`).
pub const FIXED_R_BE32: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3b, 0x78, 0xce, 0x56, 0x3f,
    0x89, 0xa0, 0xed, 0x94, 0x14, 0xf5, 0xaa, 0x28, 0xad, 0x0d, 0x96, 0xd6, 0x79, 0x5f, 0x9c, 0x63,
];

/// `r^-1 mod q` for `r = FIXED_R_BE32`.
pub const FIXED_R_INV_MOD_Q_BE32: [u8; 32] = [
    0x8e, 0xb3, 0xea, 0xf1, 0x83, 0x36, 0x6f, 0x8d, 0xec, 0x87, 0x5d, 0x3d, 0x1a, 0x86, 0xc3, 0x67,
    0xb7, 0x5c, 0xa8, 0x4a, 0x06, 0xfe, 0xbf, 0xc7, 0xbd, 0x1b, 0x54, 0x29, 0x81, 0x39, 0x9a, 0x44,
];

/// `kappa = (q + 1) / 2 = 2^-1 mod q`.
pub const KAPPA_MOD_Q_BE32: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa1,
];

/// `floor(((q - 1) / 2) / 105)`: bucket width across the BIP 62 Low-S hemisphere `[1, (q-1)/2]`.
pub const BUCKET_WIDTH_105_BE32: [u8; 32] = [
    0x01, 0x38, 0x13, 0x81, 0x38, 0x13, 0x81, 0x38, 0x13, 0x81, 0x38, 0x13, 0x81, 0x38, 0x13, 0x81,
    0x36, 0x86, 0xed, 0x8c, 0x11, 0xe6, 0xbe, 0xef, 0x37, 0xc5, 0x44, 0xb7, 0x87, 0x16, 0x33, 0x82,
];

/// Safe interior width `BUCKET_WIDTH_105 - 2 * (L_59 + 1)` (> 2^245 scalars per bucket),
/// guaranteeing all `2 * 105 = 210` intervals `W_{L_59} +/- s_j` are pairwise disjoint.
pub const BUCKET_INTERIOR_L59_BE32: [u8; 32] = [
    0x00, 0x38, 0x13, 0x81, 0x38, 0x13, 0x81, 0x38, 0x13, 0x81, 0x38, 0x13, 0x81, 0x38, 0x13, 0x81,
    0x36, 0x86, 0xed, 0x8c, 0x11, 0xe6, 0xbe, 0xef, 0x37, 0xc5, 0x44, 0xb7, 0x87, 0x16, 0x33, 0x82,
];

const SEGWIT_BUCKET_DOMAIN: &[u8] = b"mastercoin-pqsb/segwit-v0-bucket/v1";
const SEGWIT_SHUFFLE_DOMAIN: &[u8] = b"mastercoin-pqsb/segwit-v0-shuffle/v1";
const SEGWIT_COSIGNER_DOMAIN: &[u8] = b"mastercoin-pqsb/segwit-v0-cosigner/v1";

/// Number of `OP_2DROP` instructions clearing the `105 - 8 - 3 = 94` unopened pool entries.
pub const POOL_CLEANUP_2DROPS: usize = (POOL_SIZE_N - POSITIONS_H - PINS_C) / 2;

/// Pin 1 constant offset (`p_1 = j_2 - j_1 + 51`).
pub const PIN1_OFFSET: i64 = 51;

/// Per-position `OP_SIZE` signature-length thresholds `D_1..D_8` (`|DER(r, t_l) || 0x01| == D_l`)
/// and permutation multiplicity bound `max_mu`.
///
/// Kept distinct from [`SecurityProfile`] so the test-only [`Self::rehearsal_56`]
/// schedule can exercise the byte-for-byte identical 2,526-byte, 201-op script on
/// regtest/CI without ever being representable as an 80–96-bit `SecurityProfile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThresholdSchedule {
    der_lengths: [u8; POSITIONS_H],
    max_mu: u32,
    profile: Option<SecurityProfile>,
}

impl ThresholdSchedule {
    /// Published Per-Position Threshold (PPT) schedule for one of the four
    /// 80–96-bit in-flight [`SecurityProfile`] targets (`D_l in {59, 58}`):
    ///
    /// - `Bits80` (`mu = 1`): `5 x 59 + 3 x 58` -> `5*7 + 3*15 = 80` bits
    /// - `Bits88` (`mu = 1`): `4 x 59 + 4 x 58` -> `4*7 + 4*15 = 88` bits
    /// - `Bits95` (`mu <= 2`): `3 x 59 + 5 x 58` -> `3*7 + 5*15 - 1 = 95` bits
    /// - `Bits96` (`mu = 1`): `3 x 59 + 5 x 58` -> `3*7 + 5*15 = 96` bits
    pub fn from_profile(profile: SecurityProfile) -> Self {
        let der_lengths = match profile {
            SecurityProfile::Bits80 => [59, 59, 59, 59, 59, 58, 58, 58],
            SecurityProfile::Bits88 => [59, 59, 59, 59, 58, 58, 58, 58],
            SecurityProfile::Bits95 | SecurityProfile::Bits96 => [59, 59, 59, 58, 58, 58, 58, 58],
        };
        Self {
            der_lengths,
            max_mu: profile.mu(),
            profile: Some(profile),
        }
    }

    /// Rehearsal-only schedule (`[59; 8]`, `mu = 1`, ~56-bit in-flight, ~27
    /// expected owner grind trials = <10 ms on a single CPU thread).
    ///
    /// Emits the **exact same 2,526-byte, 201-counted-op, 44-witness-item,
    /// 33-ECDSA-check `P2SH-P2WSH` script structure** as the 80–96-bit profiles
    /// for live `omnicored` regtest/Signet rehearsal. Refused on `Network::Mainnet`.
    pub fn rehearsal_56() -> Self {
        Self {
            der_lengths: [59; POSITIONS_H],
            max_mu: 1,
            profile: None,
        }
    }

    pub fn der_lengths(&self) -> &[u8; POSITIONS_H] {
        &self.der_lengths
    }

    pub fn max_mu(&self) -> u32 {
        self.max_mu
    }

    pub fn security_profile(&self) -> Option<SecurityProfile> {
        self.profile
    }

    pub fn is_rehearsal(&self) -> bool {
        self.profile.is_none()
    }

    /// Nominal classical in-flight forgery bits (`56` for rehearsal, `80/88/95/96` for production).
    pub fn nominal_in_flight_bits(&self) -> u32 {
        match self.profile {
            Some(p) => p.in_flight_bits(),
            None => 56,
        }
    }

    /// log2 of the owner's expected grind trials for this schedule,
    /// `1 / ((N)_h * prod_l p_l * p_tot)` — the same accounting as
    /// [`SecurityProfile::log2_expected_owner_trials`] and
    /// `contrib/mastercoin/tools/pqsb_gate2_math.py`, but derived from
    /// this schedule's actual DER-length bands so the rehearsal
    /// schedule is covered too. Each position contributes
    /// `p_l = 4 * W_l / q` with band width `W_l ~= 2^(8k-1)`,
    /// `k = D_l - 28`: `D = 59` gives `p = 2^-7`, `D = 58` gives
    /// `p = 2^-15` (the 7/15-bit split documented on
    /// [`Self::from_profile`]). `p_tot` is the published pin-filter
    /// pass fraction for this schedule's `max_mu`.
    pub fn log2_expected_owner_trials(&self) -> f64 {
        let log_falling: f64 = (0..POSITIONS_H)
            .map(|i| ((POOL_SIZE_N - i) as f64).log2())
            .sum();
        let sum_log_p: f64 = self
            .der_lengths
            .iter()
            .map(|&d| -f64::from(255u32.saturating_sub(8 * (u32::from(d).saturating_sub(28)))))
            .sum();
        let p_tot = match self.max_mu {
            2 => 0.3719_f64,
            _ => 0.2490_f64,
        };
        -(log_falling + sum_log_p + p_tot.log2())
    }

    /// Expected owner grind trials (`2^log2_expected_owner_trials`).
    pub fn expected_owner_trials(&self) -> f64 {
        self.log2_expected_owner_trials().exp2()
    }
}

/// Exact positive low-`S` scalar band `[l_min, l_max]` whose canonical DER
/// signature `DER(FIXED_R, t) || 0x01` has total byte length `der_total_len` (`D_l`).
///
/// Since `|DER_int(FIXED_R)| = 23` bytes, `|DER(FIXED_R, t) || 0x01| = 28 + k`,
/// where `k = der_total_len - 28` is the minimal signed DER integer byte length of `t`:
/// - `k == 1` (`D = 29`): `[1, 127]`
/// - `2 <= k <= 31` (`30 <= D <= 59`): `[2^(8k - 9), 2^(8k - 1) - 1]`
/// - `k == 32` (`D = 60`): `[2^247, (q - 1) / 2]`
pub fn exact_der_len_scalar_band(der_total_len: u8) -> Result<(U256, U256), PqsbError> {
    if !(29..=60).contains(&der_total_len) {
        return Err(PqsbError::InvalidParams(format!(
            "DER total length threshold D={der_total_len} outside valid low-S range 29..=60"
        )));
    }
    let k = (der_total_len - 28) as usize;
    let lo = if k == 1 {
        U256::ONE
    } else {
        U256::pow2(8 * k - 9)
    };
    let hi = if k == 32 {
        U256::half_q()
    } else {
        U256::pow2(8 * k - 1).sub_wrapping(U256::ONE).0
    };
    Ok((lo, hi))
}

/// Encode `DER(FIXED_R, y) || 0x01` (`SIGHASH_ALL`), enforcing `1 <= y <= (q - 1) / 2` (BIP 62 Low-S).
pub fn encode_fixed_r_sig_sighash_all(y_be32: &Scalar) -> Result<Vec<u8>, PqsbError> {
    let y = U256::from_be_bytes(y_be32);
    if y.is_zero() || y > U256::half_q() {
        return Err(PqsbError::InvalidParams(
            "ECDSA scalar y must satisfy 1 <= y <= (q - 1)/2 for BIP 62 Low-S".into(),
        ));
    }
    let mut sig = encode_der_sig(&FIXED_R_BE32, y_be32);
    sig.push(0x01); // SIGHASH_ALL
    Ok(sig)
}

/// Strict BIP 66 + BIP 62 Low-S decoder for a `DER(FIXED_R, y) || 0x01` signature item:
/// verifies `hashtype == 0x01`, strict minimal DER framing, `r == FIXED_R`, and
/// `1 <= y <= (q - 1) / 2`, returning `y` as 32-byte big-endian [`Scalar`].
pub fn decode_fixed_r_sig_sighash_all(sig_with_hashtype: &[u8]) -> Option<Scalar> {
    if sig_with_hashtype.len() < 29 || sig_with_hashtype.len() > 60 {
        return None;
    }
    let (&hashtype, der) = sig_with_hashtype.split_last()?;
    if hashtype != 0x01 {
        return None;
    }
    if der.len() < 28 || der[0] != 0x30 || (der[1] as usize) + 2 != der.len() {
        return None;
    }
    // Fixed r encoding: 0x02 0x15 <21-byte FIXED_R_BE32[11..32]>
    if der[2] != 0x02 || der[3] != 21 || der[4..25] != FIXED_R_BE32[11..32] {
        return None;
    }
    if der[25] != 0x02 {
        return None;
    }
    let s_len = der[26] as usize;
    if s_len == 0 || 27 + s_len != der.len() {
        return None;
    }
    let s_slice = &der[27..27 + s_len];
    if (s_slice[0] & 0x80) != 0 {
        return None;
    }
    if s_slice[0] == 0x00 && (s_slice.len() == 1 || (s_slice[1] & 0x80) == 0) {
        return None;
    }
    let trimmed = if s_slice[0] == 0x00 {
        &s_slice[1..]
    } else {
        s_slice
    };
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    let mut y_be = [0u8; 32];
    y_be[32 - trimmed.len()..].copy_from_slice(trimmed);
    let y = U256::from_be_bytes(&y_be);
    if y.is_zero() || y > U256::half_q() {
        return None;
    }
    Some(y_be)
}

/// Push a minimal 2-byte `CScriptNum` constant in `17..=127` (`0x01 <val>`, 0 counted ops).
fn push_scriptnum_17_to_127(script: &mut Vec<u8>, val: usize) -> Result<(), PqsbError> {
    if !(17..=127).contains(&val) {
        return Err(PqsbError::InvalidParams(format!(
            "expected 2-byte minimal script constant in 17..=127, got {val}"
        )));
    }
    script.push(0x01);
    script.push(val as u8);
    Ok(())
}

/// Build the published **2,526-byte, 201-counted-op** `PQSB-SegWit` witness script:
///
/// 1. `105` pool commitments `HASH160(Σ_0) .. HASH160(Σ_104)` (`2,205 B`, `0 ops`).
/// 2. `8` position selections + `3` asymmetric multi-position pins (`119 B`, `65 ops`,
///    `26` fixed stack depths in `95..=126`, pigeonhole-sound tag depths):
///    - `Pos 1, Pos 2 -> Pin 1 (p_1 = j_2 - j_1 + 51)`
///    - `Pos 3, Pos 4 -> Pin 2 (p_2 = |j_4 - j_3|)`
///    - `Pos 5, Pos 6, Pos 7 -> Pin 3 (p_3 = j_5 + j_6 - j_7)`
///    - `Pos 8`
/// 3. `47 x OP_2DROP` clearing the `94` unopened pool entries (`47 B`, `47 ops`).
/// 4. `8` chained ECDSA distance blocks (`120 B` = `8 x 15 B`, `88 ops` = `8 x 11 ops`),
///    each checking `|T_l| == D_l` and 4 paired `OP_CHECKSIGVERIFY`s across 1 `OP_CODESEPARATOR`.
/// 5. `<33-byte cosigner_pubkey> OP_CHECKSIG` (`35 B`, `1 op`).
pub fn build_published_witness_script(
    pool: &CommitmentPool,
    schedule: &ThresholdSchedule,
    cosigner_pubkey: &[u8; 33],
) -> Result<Vec<u8>, PqsbError> {
    if pool.commitments.len() != POOL_SIZE_N {
        return Err(PqsbError::InvalidParams(format!(
            "published witness script requires {POOL_SIZE_N} commitments, got {}",
            pool.commitments.len()
        )));
    }
    mastercoin_tx::crypto::validate_compressed_pubkey(cosigner_pubkey)
        .map_err(|e| PqsbError::InvalidParams(format!("invalid co-signer compressed pubkey: {e}")))?;
    for &d_len in schedule.der_lengths() {
        let _ = exact_der_len_scalar_band(d_len)?;
    }

    let mut script = Vec::with_capacity(WITNESS_SCRIPT_LEN);

    // 1. Push N = 105 20-byte commitments (2,205 B, 0 counted ops).
    for c in &pool.commitments {
        script.push(20);
        script.extend_from_slice(c);
    }

    // Symbolic stack tracker (bottom..top) verifying every fixed depth and pigeonhole tag bound.
    let mut sym: Vec<String> = Vec::with_capacity(WITNESS_ITEMS + POOL_SIZE_N + 4);
    sym.push("cosig".into());
    for blk in (1..=POSITIONS_H).rev() {
        sym.push(format!("T{blk}"));
        sym.push(format!("B{blk}"));
        sym.push(format!("A{blk}"));
        sym.push(format!("S{blk}"));
    }
    sym.extend(["tag3".into(), "tag2".into(), "tag1".into()]);
    for blk in (1..=POSITIONS_H).rev() {
        sym.push(format!("j{blk}"));
    }
    debug_assert_eq!(sym.len(), WITNESS_ITEMS);
    for i in 0..POOL_SIZE_N {
        sym.push(format!("P{i}"));
    }

    let mut fixed_depths_emitted = 0usize;

    let find_depth = |sym: &[String], label: &str| -> Result<usize, PqsbError> {
        let idx = sym
            .iter()
            .position(|x| x == label)
            .ok_or_else(|| PqsbError::InvalidParams(format!("internal schedule missing {label}")))?;
        Ok(sym.len() - 1 - idx)
    };

    let emit_pick = |script: &mut Vec<u8>,
                     sym: &mut Vec<String>,
                     fixed_depths_emitted: &mut usize,
                     label: &str|
     -> Result<(), PqsbError> {
        let d = find_depth(sym, label)?;
        push_scriptnum_17_to_127(script, d)?;
        script.push(OP_PICK);
        *fixed_depths_emitted += 1;
        let v = sym[sym.len() - 1 - d].clone();
        sym.push(v);
        Ok(())
    };

    let emit_roll_fixed = |script: &mut Vec<u8>,
                           sym: &mut Vec<String>,
                           fixed_depths_emitted: &mut usize,
                           label: &str|
     -> Result<(), PqsbError> {
        let d = find_depth(sym, label)?;
        push_scriptnum_17_to_127(script, d)?;
        script.push(OP_ROLL);
        *fixed_depths_emitted += 1;
        let idx = sym.len() - 1 - d;
        let v = sym.remove(idx);
        sym.push(v);
        Ok(())
    };

    let emit_pool_roll = |script: &mut Vec<u8>, sym: &mut Vec<String>| -> Result<(), PqsbError> {
        // Pops top index and rolls one P item out of the pool to top.
        let _ = sym.pop();
        script.push(OP_ROLL);
        let p_pos = sym
            .iter()
            .rposition(|x| x.starts_with('P'))
            .ok_or_else(|| PqsbError::InvalidParams("pool exhausted in schedule".into()))?;
        let p = sym.remove(p_pos);
        sym.push(p);
        Ok(())
    };

    let emit_pos = |script: &mut Vec<u8>,
                    sym: &mut Vec<String>,
                    fixed_depths_emitted: &mut usize,
                    pos_1based: usize,
                    pinned: bool|
     -> Result<(), PqsbError> {
        let j_lbl = format!("j{pos_1based}");
        let s_lbl = format!("S{pos_1based}");
        if pinned {
            emit_pick(script, sym, fixed_depths_emitted, &j_lbl)?;
        } else {
            emit_roll_fixed(script, sym, fixed_depths_emitted, &j_lbl)?;
        }
        emit_pool_roll(script, sym)?;
        emit_pick(script, sym, fixed_depths_emitted, &s_lbl)?;
        script.push(OP_HASH160);
        script.push(OP_EQUALVERIFY);
        let _ = sym.pop();
        let _ = sym.pop();
        Ok(())
    };

    // Group 1: Pos 1, Pos 2, Pin 1 (p_1 = j_2 - j_1 + 51)
    emit_pos(&mut script, &mut sym, &mut fixed_depths_emitted, 1, true)?;
    emit_pos(&mut script, &mut sym, &mut fixed_depths_emitted, 2, true)?;
    {
        emit_roll_fixed(&mut script, &mut sym, &mut fixed_depths_emitted, "j2")?;
        emit_roll_fixed(&mut script, &mut sym, &mut fixed_depths_emitted, "j1")?;
        script.push(OP_SUB);
        let _ = sym.pop();
        push_scriptnum_17_to_127(&mut script, PIN1_OFFSET as usize)?;
        script.push(OP_ADD);
        let pool_rem = sym.iter().filter(|x| x.starts_with('P')).count();
        emit_pool_roll(&mut script, &mut sym)?;
        let d_tag1 = find_depth(&sym, "tag1")?;
        debug_assert!(d_tag1 >= pool_rem + 1, "pigeonhole tag1 depth invariant");
        emit_roll_fixed(&mut script, &mut sym, &mut fixed_depths_emitted, "tag1")?;
        script.push(OP_RIPEMD160);
        script.push(OP_EQUALVERIFY);
        let _ = sym.pop();
        let _ = sym.pop();
    }

    // Group 2: Pos 3, Pos 4, Pin 2 (p_2 = |j_4 - j_3|)
    emit_pos(&mut script, &mut sym, &mut fixed_depths_emitted, 3, true)?;
    emit_pos(&mut script, &mut sym, &mut fixed_depths_emitted, 4, true)?;
    {
        emit_roll_fixed(&mut script, &mut sym, &mut fixed_depths_emitted, "j4")?;
        emit_roll_fixed(&mut script, &mut sym, &mut fixed_depths_emitted, "j3")?;
        script.push(OP_SUB);
        let _ = sym.pop();
        script.push(OP_ABS);
        let pool_rem = sym.iter().filter(|x| x.starts_with('P')).count();
        emit_pool_roll(&mut script, &mut sym)?;
        let d_tag2 = find_depth(&sym, "tag2")?;
        debug_assert!(d_tag2 >= pool_rem + 1, "pigeonhole tag2 depth invariant");
        emit_roll_fixed(&mut script, &mut sym, &mut fixed_depths_emitted, "tag2")?;
        script.push(OP_RIPEMD160);
        script.push(OP_EQUALVERIFY);
        let _ = sym.pop();
        let _ = sym.pop();
    }

    // Group 3: Pos 5, Pos 6, Pos 7, Pin 3 (p_3 = j_5 + j_6 - j_7)
    emit_pos(&mut script, &mut sym, &mut fixed_depths_emitted, 5, true)?;
    emit_pos(&mut script, &mut sym, &mut fixed_depths_emitted, 6, true)?;
    emit_pos(&mut script, &mut sym, &mut fixed_depths_emitted, 7, true)?;
    {
        emit_roll_fixed(&mut script, &mut sym, &mut fixed_depths_emitted, "j5")?;
        emit_roll_fixed(&mut script, &mut sym, &mut fixed_depths_emitted, "j6")?;
        script.push(OP_ADD);
        let _ = sym.pop();
        emit_roll_fixed(&mut script, &mut sym, &mut fixed_depths_emitted, "j7")?;
        script.push(OP_SUB);
        let _ = sym.pop();
        let pool_rem = sym.iter().filter(|x| x.starts_with('P')).count();
        emit_pool_roll(&mut script, &mut sym)?;
        let d_tag3 = find_depth(&sym, "tag3")?;
        debug_assert!(d_tag3 >= pool_rem + 1, "pigeonhole tag3 depth invariant");
        emit_roll_fixed(&mut script, &mut sym, &mut fixed_depths_emitted, "tag3")?;
        script.push(OP_RIPEMD160);
        script.push(OP_EQUALVERIFY);
        let _ = sym.pop();
        let _ = sym.pop();
    }

    // Unpinned Pos 8
    emit_pos(&mut script, &mut sym, &mut fixed_depths_emitted, 8, false)?;
    debug_assert_eq!(fixed_depths_emitted, 26);

    // 3. 47 x OP_2DROP clearing the remaining 94 pool commitments (47 B, 47 ops).
    for _ in 0..POOL_CLEANUP_2DROPS {
        script.push(OP_2DROP);
        let _ = sym.pop();
        let _ = sym.pop();
    }
    debug_assert_eq!(sym.len(), 1 + 4 * POSITIONS_H);

    // 4. 8 chained ECDSA distance blocks (8 x 15 = 120 B, 8 x 11 = 88 ops).
    // Stack slice consumed per block (bottom..top): [T_l, B_l, A_l, S_l].
    for &d_len in schedule.der_lengths() {
        script.push(OP_3DUP);
        script.push(OP_ROT);
        script.push(OP_CHECKSIGVERIFY); // ECDSA(S_l, B_l, z_{l-1})
        script.push(OP_4);
        script.push(OP_PICK);
        script.push(OP_SIZE);
        push_scriptnum_17_to_127(&mut script, d_len as usize)?;
        script.push(OP_EQUALVERIFY); // |T_l| == D_l
        script.push(OP_3);
        script.push(OP_ROLL);
        script.push(OP_CHECKSIGVERIFY); // ECDSA(T_l, A_l, z_{l-1})
        script.push(OP_CODESEPARATOR);
        script.push(OP_CHECKSIGVERIFY); // ECDSA(S_l, A_l, z_l)
        script.push(OP_CHECKSIGVERIFY); // ECDSA(T_l, B_l, z_l)
    }

    // 5. Hybrid classical co-signer check at z_8 (35 B, 1 op), leaving 1 truthy item (CLEANSTACK).
    script.push(33);
    script.extend_from_slice(cosigner_pubkey);
    script.push(OP_CHECKSIG);

    if script.len() != WITNESS_SCRIPT_LEN {
        return Err(PqsbError::ScriptPolicy(format!(
            "built script is {} bytes, expected {WITNESS_SCRIPT_LEN}",
            script.len()
        )));
    }
    if count_ops(&script) != Some(WITNESS_SCRIPT_OPS) {
        return Err(PqsbError::ScriptPolicy(format!(
            "built script has {:?} ops, expected Some({WITNESS_SCRIPT_OPS})",
            count_ops(&script)
        )));
    }
    Ok(script)
}

/// Live stack-depth resolution for an ordered 8-tuple of distinct pool indices `u_1..u_8` (`0..105`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinResolution {
    /// Live stack depths `j_1..j_8` passed on the witness stack (`0` = top of remaining pool).
    pub live_j: [u8; POSITIONS_H],
    /// Live stack depths `p_1, p_2, p_3` removed by the three multi-position pins.
    pub pin_live_depths: [u8; PINS_C],
    /// Original pool indices (`0..105`) of the three entries removed by `Pin 1..3`.
    pub pin_pool_indices: [usize; PINS_C],
}

/// Resolve live `OP_ROLL` depths `j_1..j_8` and `p_1..p_3` for an ordered 8-tuple
/// `ordered_pool_indices` (`u_1..u_8`), returning `None` if any derived pin falls
/// out of the remaining pool or collides with a pool entry still needed by a later position.
///
/// Reproduces the published pin-validity fraction `P_VAL ≈ 0.4351`.
pub fn resolve_live_depths_and_pins(
    ordered_pool_indices: &[usize; POSITIONS_H],
) -> Option<PinResolution> {
    for i in 0..POSITIONS_H {
        if ordered_pool_indices[i] >= POOL_SIZE_N
            || ordered_pool_indices[..i].contains(&ordered_pool_indices[i])
        {
            return None;
        }
    }
    // Commitment 0 is pushed first (depth 104), commitment 104 last (depth 0).
    let mut live_pool: Vec<usize> = (0..POOL_SIZE_N).rev().collect();
    let mut live_j = [0u8; POSITIONS_H];

    let pop_target = |pool: &mut Vec<usize>, target_orig: usize| -> Option<u8> {
        let d = pool.iter().position(|&orig| orig == target_orig)?;
        pool.remove(d);
        Some(d as u8)
    };
    let is_reserved = |orig: usize| ordered_pool_indices.contains(&orig);

    // Group 1: Pos 1, Pos 2 -> Pin 1 (p_1 = j_2 - j_1 + 51)
    live_j[0] = pop_target(&mut live_pool, ordered_pool_indices[0])?;
    live_j[1] = pop_target(&mut live_pool, ordered_pool_indices[1])?;
    let p1_i64 = (live_j[1] as i64) - (live_j[0] as i64) + PIN1_OFFSET;
    if p1_i64 < 0 || (p1_i64 as usize) >= live_pool.len() {
        return None;
    }
    let pin1_orig = live_pool.remove(p1_i64 as usize);
    if is_reserved(pin1_orig) {
        return None;
    }

    // Group 2: Pos 3, Pos 4 -> Pin 2 (p_2 = |j_4 - j_3|)
    live_j[2] = pop_target(&mut live_pool, ordered_pool_indices[2])?;
    live_j[3] = pop_target(&mut live_pool, ordered_pool_indices[3])?;
    let p2_i64 = ((live_j[3] as i64) - (live_j[2] as i64)).abs();
    if p2_i64 < 0 || (p2_i64 as usize) >= live_pool.len() {
        return None;
    }
    let pin2_orig = live_pool.remove(p2_i64 as usize);
    if is_reserved(pin2_orig) {
        return None;
    }

    // Group 3: Pos 5, Pos 6, Pos 7 -> Pin 3 (p_3 = j_5 + j_6 - j_7)
    live_j[4] = pop_target(&mut live_pool, ordered_pool_indices[4])?;
    live_j[5] = pop_target(&mut live_pool, ordered_pool_indices[5])?;
    live_j[6] = pop_target(&mut live_pool, ordered_pool_indices[6])?;
    let p3_i64 = (live_j[4] as i64) + (live_j[5] as i64) - (live_j[6] as i64);
    if p3_i64 < 0 || (p3_i64 as usize) >= live_pool.len() {
        return None;
    }
    let pin3_orig = live_pool.remove(p3_i64 as usize);
    if is_reserved(pin3_orig) {
        return None;
    }

    // Unpinned Pos 8
    live_j[7] = pop_target(&mut live_pool, ordered_pool_indices[7])?;
    debug_assert_eq!(live_pool.len(), POOL_CLEANUP_2DROPS * 2);

    Some(PinResolution {
        live_j,
        pin_live_depths: [p1_i64 as u8, p2_i64 as u8, p3_i64 as u8],
        pin_pool_indices: [pin1_orig, pin2_orig, pin3_orig],
    })
}

/// Exact in-flight forger permutation multiplicity `mu` over the 8 disclosed
/// openings `u = ordered_pool_indices` and 3 disclosed pin tags `known_pins = pin_pool_indices`:
/// counts how many bijections `u'` of `{u_1..u_8}` are pin-valid *and* map all
/// three derived pins onto `{pin_1, pin_2, pin_3}`.
///
/// Reproduces the published fractions `F_MU1 ≈ 0.5722`, `P_TOT(mu=1) ≈ 0.2490`,
/// and `P_TOT(mu<=2) ≈ 0.3719`.
pub fn count_pin_permutation_mu(
    ordered_pool_indices: &[usize; POSITIONS_H],
    pin_pool_indices: &[usize; PINS_C],
) -> u32 {
    let u = ordered_pool_indices;
    let kp = pin_pool_indices;
    for i in 0..POSITIONS_H {
        if u[i] >= POOL_SIZE_N || u[..i].contains(&u[i]) {
            return 0;
        }
    }
    for k in 0..PINS_C {
        if kp[k] >= POOL_SIZE_N || kp[..k].contains(&kp[k]) || u.contains(&kp[k]) {
            return 0;
        }
    }
    let pool0: Vec<usize> = (0..POOL_SIZE_N).rev().collect();
    let mut total = 0u32;

    for &a in u {
        let Some(j1) = pool0.iter().position(|&x| x == a) else {
            continue;
        };
        let mut pool1 = pool0.clone();
        pool1.remove(j1);
        for &b in u {
            if b == a {
                continue;
            }
            let Some(j2) = pool1.iter().position(|&x| x == b) else {
                continue;
            };
            let mut pool2 = pool1.clone();
            pool2.remove(j2);
            let p1 = (j2 as i64) - (j1 as i64) + PIN1_OFFSET;
            if p1 < 0 || (p1 as usize) >= pool2.len() {
                continue;
            }
            let pin1 = pool2[p1 as usize];
            if !kp.contains(&pin1) {
                continue;
            }
            pool2.remove(p1 as usize);

            for &c in u {
                if c == a || c == b {
                    continue;
                }
                let Some(j3) = pool2.iter().position(|&x| x == c) else {
                    continue;
                };
                let mut pool3 = pool2.clone();
                pool3.remove(j3);
                for &d in u {
                    if d == a || d == b || d == c {
                        continue;
                    }
                    let Some(j4) = pool3.iter().position(|&x| x == d) else {
                        continue;
                    };
                    let mut pool4 = pool3.clone();
                    pool4.remove(j4);
                    let p2 = ((j4 as i64) - (j3 as i64)).abs();
                    if p2 < 0 || (p2 as usize) >= pool4.len() {
                        continue;
                    }
                    let pin2 = pool4[p2 as usize];
                    if pin2 == pin1 || !kp.contains(&pin2) {
                        continue;
                    }
                    pool4.remove(p2 as usize);

                    for &e in u {
                        if e == a || e == b || e == c || e == d {
                            continue;
                        }
                        let Some(j5) = pool4.iter().position(|&x| x == e) else {
                            continue;
                        };
                        let mut pool5 = pool4.clone();
                        pool5.remove(j5);
                        for &f in u {
                            if f == a || f == b || f == c || f == d || f == e {
                                continue;
                            }
                            let Some(j6) = pool5.iter().position(|&x| x == f) else {
                                continue;
                            };
                            let mut pool6 = pool5.clone();
                            pool6.remove(j6);
                            for &g in u {
                                if g == a || g == b || g == c || g == d || g == e || g == f {
                                    continue;
                                }
                                let Some(j7) = pool6.iter().position(|&x| x == g) else {
                                    continue;
                                };
                                let mut pool7 = pool6.clone();
                                pool7.remove(j7);
                                let p3 = (j5 as i64) + (j6 as i64) - (j7 as i64);
                                if p3 < 0 || (p3 as usize) >= pool7.len() {
                                    continue;
                                }
                                let pin3 = pool7[p3 as usize];
                                if pin3 != pin1 && pin3 != pin2 && kp.contains(&pin3) {
                                    total = total.saturating_add(1);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    total
}

/// Public lock artifact for one `PQSB-SegWit` `P2SH-P2WSH` one-time address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegwitPublicLock {
    pub network: Network,
    pub schedule: ThresholdSchedule,
    pub commitment_pool: CommitmentPool,
    pub cosigner_pubkey: [u8; 33],
    pub witness_script: Vec<u8>,
    pub wrapper: P2shP2wshWrapper,
    pub p2sh_address: String,
}

/// Secret key material for one `N = 105` `PQSB-SegWit` one-time lock (redacted `Debug`, zeroized on `Drop`).
#[derive(Clone)]
pub struct SegwitKeyMaterial {
    network: Network,
    scalars: Vec<Scalar>,
    sigmas: Vec<Vec<u8>>,
    commitments: Vec<Commitment>,
    tags: Vec<Tag>,
    cosigner_sk: SecretKey,
    cosigner_pubkey: [u8; 33],
}

impl std::fmt::Debug for SegwitKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegwitKeyMaterial")
            .field("network", &self.network)
            .field("pool_size", &self.scalars.len())
            .field("cosigner_pubkey", &self.cosigner_pubkey)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl Drop for SegwitKeyMaterial {
    fn drop(&mut self) {
        for s in &mut self.scalars {
            for b in s {
                // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
        for sig in &mut self.sigmas {
            for b in sig {
                // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
        for tag in &mut self.tags {
            for b in tag {
                // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl SegwitKeyMaterial {
    /// Deterministic `N = 105` bucketed Low-S key generation from a 32-byte seed:
    ///
    /// 1. Partitions the BIP 62 Low-S hemisphere `[1, (q - 1) / 2]` into `105` equal
    ///    buckets of width `W = floor(((q - 1) / 2) / 105) ≈ 2^248.29`.
    /// 2. Rejection-samples one scalar uniformly inside each bucket's safe interior
    ///    `[m * W + L_59 + 1, (m + 1) * W - L_59 - 1]` (> 2^245 values/bucket), where
    ///    `L_59 = 2^247 - 1` is the widest per-position half-width across all schedules.
    /// 3. Keyed Fisher-Yates shuffles the 105 scalars so pool order leaks no bucket index,
    ///    and asserts `intervals_disjoint(&scalars, L_59)`.
    /// 4. Precomputes `Σ_j = DER(FIXED_R, s_j) || 0x01`, `HASH160(Σ_j)`, `SHA256(Σ_j)`,
    ///    and the hybrid 33-byte compressed co-signer key.
    pub fn from_seed_105(seed: &[u8; 32], network: Network) -> Result<Self, PqsbError> {
        let bucket_w = U256::from_be_bytes(&BUCKET_WIDTH_105_BE32);
        let interior_w = U256::from_be_bytes(&BUCKET_INTERIOR_L59_BE32);
        let l59 = exact_der_len_scalar_band(59)?.1;
        let pad = l59.add_wrapping(U256::ONE).0;

        let mut scalars: Vec<Scalar> = Vec::with_capacity(POOL_SIZE_N);
        let mut bucket_base = U256::ZERO;
        let zero_buf = |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
                unsafe { std::ptr::write_volatile(b, 0) };
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        };

        for bucket in 0..(POOL_SIZE_N as u32) {
            let mut counter = 0u32;
            let offset = loop {
                let mut msg = [0u8; 37 + 32 + 4 + 4];
                let dlen = SEGWIT_BUCKET_DOMAIN.len();
                msg[..dlen].copy_from_slice(SEGWIT_BUCKET_DOMAIN);
                msg[dlen..dlen + 32].copy_from_slice(seed);
                msg[dlen + 32..dlen + 36].copy_from_slice(&bucket.to_be_bytes());
                msg[dlen + 36..dlen + 40].copy_from_slice(&counter.to_be_bytes());
                let mut digest = sha256(&msg[..dlen + 40]);
                zero_buf(&mut msg);
                // Mask to 246 bits (interior_w is ~0x0038.. * 2^240 < 2^246 -> ~87.6% acceptance).
                digest[0] = 0x00;
                digest[1] &= 0x3f;
                let cand = U256::from_be_bytes(&digest);
                zero_buf(&mut digest);
                if cand < interior_w {
                    break cand;
                }
                counter = counter.checked_add(1).ok_or_else(|| {
                    PqsbError::InvalidParams("bucket rejection sampler overflowed".into())
                })?;
            };
            let s = bucket_base
                .add_wrapping(pad)
                .0
                .add_wrapping(offset)
                .0;
            scalars.push(s.to_be_bytes());
            bucket_base = bucket_base.add_wrapping(bucket_w).0;
        }

        // Keyed Fisher-Yates shuffle so pool index j carries zero bucket-order information.
        for i in (1..POOL_SIZE_N).rev() {
            let bound = (i + 1) as u64;
            let limit = u64::MAX - (u64::MAX % bound);
            let mut counter = 0u32;
            let j = loop {
                let mut pre = Vec::with_capacity(SEGWIT_SHUFFLE_DOMAIN.len() + 40);
                pre.extend_from_slice(SEGWIT_SHUFFLE_DOMAIN);
                pre.extend_from_slice(seed);
                pre.extend_from_slice(&(i as u32).to_be_bytes());
                pre.extend_from_slice(&counter.to_be_bytes());
                let mut h = sha256(&pre);
                zero_buf(&mut pre);
                let r = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
                zero_buf(&mut h);
                if r < limit {
                    break (r % bound) as usize;
                }
                counter += 1;
            };
            scalars.swap(i, j);
        }

        if !intervals_disjoint(&scalars, l59) {
            return Err(PqsbError::InvalidParams(
                "internal invariant violated: bucketed scalars failed L_59 disjointness".into(),
            ));
        }

        // Derive hybrid co-signer SecretKey.
        let cosigner_sk = {
            let mut counter = 0u32;
            loop {
                let mut pre = Vec::with_capacity(SEGWIT_COSIGNER_DOMAIN.len() + 36);
                pre.extend_from_slice(SEGWIT_COSIGNER_DOMAIN);
                pre.extend_from_slice(seed);
                pre.extend_from_slice(&counter.to_be_bytes());
                let mut sk_bytes = sha256(&pre);
                zero_buf(&mut pre);
                let res = SecretKey::from_bytes(sk_bytes, network);
                zero_buf(&mut sk_bytes);
                if let Ok(sk) = res {
                    break sk;
                }
                counter += 1;
            }
        };
        let cosigner_pubkey = cosigner_sk.compressed_pubkey();

        let mut sigmas = Vec::with_capacity(POOL_SIZE_N);
        let mut commitments = Vec::with_capacity(POOL_SIZE_N);
        let mut tags = Vec::with_capacity(POOL_SIZE_N);
        for s in &scalars {
            let sig = encode_fixed_r_sig_sighash_all(s)?;
            commitments.push(hash160(&sig));
            tags.push(sha256(&sig));
            sigmas.push(sig);
        }

        Ok(Self {
            network,
            scalars,
            sigmas,
            commitments,
            tags,
            cosigner_sk,
            cosigner_pubkey,
        })
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn cosigner_pubkey(&self) -> &[u8; 33] {
        &self.cosigner_pubkey
    }

    pub fn commitment_pool(&self) -> Result<CommitmentPool, PqsbError> {
        CommitmentPool::new(self.commitments.clone())
    }

    /// Derive the public `P2SH-P2WSH` lock artifact and classical `3...`/`2...` P2SH address.
    pub fn public_lock(&self, schedule: ThresholdSchedule) -> Result<SegwitPublicLock, PqsbError> {
        if schedule.is_rehearsal() && self.network == Network::Mainnet {
            return Err(PqsbError::InvalidParams(
                "rehearsal_56 schedule is forbidden on Mainnet; choose an 80-96-bit SecurityProfile".into(),
            ));
        }
        let commitment_pool = self.commitment_pool()?;
        let witness_script =
            build_published_witness_script(&commitment_pool, &schedule, &self.cosigner_pubkey)?;
        let wrapper = wrap_p2sh_p2wsh(&witness_script)?;
        let p2sh_address = Address {
            network: self.network,
            kind: AddressKind::P2sh(wrapper.script_hash),
        }
        .encode();
        Ok(SegwitPublicLock {
            network: self.network,
            schedule,
            commitment_pool,
            cosigner_pubkey: self.cosigner_pubkey,
            witness_script,
            wrapper,
            p2sh_address,
        })
    }
}

/// One position's catch in the full on-chain `PQSB-SegWit` construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegwitPositionCatch {
    pub pool_index: usize,
    pub positive_s: bool,
    pub t: Scalar,
    pub expected_der_len: u8,
}

/// Complete pin-valid and `mu`-audited selection across all 8 positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegwitSelection {
    pub catches: [SegwitPositionCatch; POSITIONS_H],
    pub pins: PinResolution,
    pub mu: u32,
}

/// Compute the ephemeral ECDSA pubkeys `(A_l, B_l)` (33-byte compressed SEC1) for
/// one distance block `(z0, z1, s_j, positive_s)` with zero discrete-log solving:
///
/// - `sk_A = r^-1 * (-e * s_j * kappa - z1) mod q`, `A_l = sk_A * G`
/// - `sk_B = r^-1 * (+e * s_j * kappa - z0) mod q`, `B_l = sk_B * G`
///
/// Returns `None` only on the `2^-255` event `sk_A == 0` or `sk_B == 0`.
pub fn derive_ephemeral_block_pubkeys(
    pair: &DigestPair,
    s_be32: &Scalar,
    positive_s: bool,
    network: Network,
) -> Option<([u8; 33], [u8; 33])> {
    let r_inv = U256::from_be_bytes(&FIXED_R_INV_MOD_Q_BE32);
    let kappa = U256::from_be_bytes(&KAPPA_MOD_Q_BE32);
    let z0 = U256::from_be_bytes(&pair.z0).reduce_mod_q();
    let z1 = U256::from_be_bytes(&pair.z1).reduce_mod_q();
    let mut s = U256::from_be_bytes(s_be32).reduce_mod_q();
    let mut es = if positive_s { s } else { s.neg_mod_q() };
    let mut es_kappa = es.mul_mod_q(kappa);

    let mut sk_a = r_inv.mul_mod_q(es_kappa.neg_mod_q().sub_mod_q(z1));
    let mut sk_b = r_inv.mul_mod_q(es_kappa.sub_mod_q(z0));
    let zero_u256 = |v: &mut U256| {
        for limb in &mut v.0 {
            // SAFETY: `limb` is a valid, aligned mutable reference to `u64`.
            unsafe { std::ptr::write_volatile(limb, 0) };
        }
    };
    zero_u256(&mut s);
    zero_u256(&mut es);
    zero_u256(&mut es_kappa);

    if sk_a.is_zero() || sk_b.is_zero() {
        zero_u256(&mut sk_a);
        zero_u256(&mut sk_b);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        return None;
    }
    let mut sk_a_bytes = sk_a.to_be_bytes();
    let mut sk_b_bytes = sk_b.to_be_bytes();
    zero_u256(&mut sk_a);
    zero_u256(&mut sk_b);

    let res = (|| {
        let pk_a = SecretKey::from_bytes(sk_a_bytes, network)
            .ok()?
            .compressed_pubkey();
        let pk_b = SecretKey::from_bytes(sk_b_bytes, network)
            .ok()?
            .compressed_pubkey();
        Some((pk_a, pk_b))
    })();

    for b in &mut sk_a_bytes {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    for b in &mut sk_b_bytes {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    res
}

/// Pure-hash sorted-table prover + post-grind ECDSA witness assembler for `PQSB-SegWit`.
pub struct SegwitProver {
    keys: SegwitKeyMaterial,
    secret_pool: SecretPool,
    solver_table: SolverTable,
    schedule: ThresholdSchedule,
}

impl std::fmt::Debug for SegwitProver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegwitProver")
            .field("network", &self.keys.network())
            .field("schedule", &self.schedule)
            .field("cosigner_pubkey", &self.keys.cosigner_pubkey())
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl SegwitProver {
    pub fn new(keys: SegwitKeyMaterial, schedule: ThresholdSchedule) -> Result<Self, PqsbError> {
        if schedule.is_rehearsal() && keys.network() == Network::Mainnet {
            return Err(PqsbError::InvalidParams(
                "rehearsal_56 schedule is forbidden on Mainnet".into(),
            ));
        }
        let secret_pool = SecretPool::from_scalars(keys.scalars.clone())?;
        let solver_table = SolverTable::new(&secret_pool);
        Ok(Self {
            keys,
            secret_pool,
            solver_table,
            schedule,
        })
    }

    pub fn schedule(&self) -> ThresholdSchedule {
        self.schedule
    }

    pub fn network(&self) -> Network {
        self.keys.network()
    }

    pub fn public_lock(&self) -> Result<SegwitPublicLock, PqsbError> {
        self.keys.public_lock(self.schedule)
    }

    /// Pure-integer candidate check for one 9-digest chain `z_0..z_8`:
    /// searches the sorted 210-target table per position, enforces exact DER
    /// byte-length bands `t_l in [L_min(D_l), L_max(D_l)]`, distinct pool openings,
    /// multi-position pin validity, and `mu <= schedule.max_mu()`.
    ///
    /// Zero elliptic-curve operations are executed in this loop.
    pub fn select_for_digests(
        &self,
        digests: &[[u8; 32]; POSITIONS_H + 1],
    ) -> Result<Option<SegwitSelection>, PqsbError> {
        let mut per_pos: Vec<Vec<SegwitPositionCatch>> = Vec::with_capacity(POSITIONS_H);
        let der_lens = self.schedule.der_lengths();

        for pos in 0..POSITIONS_H {
            let pair = DigestPair {
                z0: digests[pos],
                z1: digests[pos + 1],
            };
            let d = challenge_d(&pair);
            let d_len = der_lens[pos];
            let (l_min, l_max) = exact_der_len_scalar_band(d_len)?;
            let raw = self
                .solver_table
                .candidates_for(&self.secret_pool, d, l_max);
            if raw.is_empty() {
                return Ok(None);
            }
            let mut filtered = Vec::with_capacity(raw.len());
            for c in raw {
                let t_u256 = U256::from_be_bytes(&c.t);
                if t_u256 >= l_min && t_u256 <= l_max {
                    filtered.push(SegwitPositionCatch {
                        pool_index: c.pool_index,
                        positive_s: c.positive,
                        t: c.t,
                        expected_der_len: d_len,
                    });
                }
            }
            if filtered.is_empty() {
                return Ok(None);
            }
            per_pos.push(filtered);
        }

        // Backtrack over distinct assignments (at most 1 per position under disjoint intervals)
        // and check pin validity + pin permutation multiplicity `mu <= max_mu`.
        fn search(
            pos: usize,
            per_pos: &[Vec<SegwitPositionCatch>],
            used: &mut [bool; POOL_SIZE_N],
            chosen: &mut [SegwitPositionCatch; POSITIONS_H],
            max_mu: u32,
        ) -> Option<SegwitSelection> {
            if pos == POSITIONS_H {
                let mut indices = [0usize; POSITIONS_H];
                for i in 0..POSITIONS_H {
                    indices[i] = chosen[i].pool_index;
                }
                let pins = resolve_live_depths_and_pins(&indices)?;
                let mu = count_pin_permutation_mu(&indices, &pins.pin_pool_indices);
                if mu >= 1 && mu <= max_mu {
                    return Some(SegwitSelection {
                        catches: *chosen,
                        pins,
                        mu,
                    });
                }
                return None;
            }
            for cand in &per_pos[pos] {
                if !used[cand.pool_index] {
                    used[cand.pool_index] = true;
                    chosen[pos] = *cand;
                    if let Some(sel) = search(pos + 1, per_pos, used, chosen, max_mu) {
                        return Some(sel);
                    }
                    used[cand.pool_index] = false;
                }
            }
            None
        }

        let mut used = [false; POOL_SIZE_N];
        let dummy = SegwitPositionCatch {
            pool_index: 0,
            positive_s: true,
            t: [0u8; 32],
            expected_der_len: 59,
        };
        let mut chosen = [dummy; POSITIONS_H];
        Ok(search(
            0,
            &per_pos,
            &mut used,
            &mut chosen,
            self.schedule.max_mu(),
        ))
    }

    /// Burn-first release path (checklist items 4, 7, 9):
    ///
    /// 1. Burns `lock` via `lock.begin_spend()` **first** (so any subsequent error
    ///    still retires the one-time key material permanently).
    /// 2. Verifies network binding (`lock_params.require_network(self.network())`)
    ///    and profile matching (when `schedule` is a production `SecurityProfile`).
    /// 3. Re-verifies selection, pin resolution, and `mu <= schedule.max_mu()`.
    /// 4. Computes the 16 ephemeral compressed pubkeys `(A_1, B_1)..(A_8, B_8)`,
    ///    short signatures `T_1..T_8`, pool openings `Σ_{u_1}..Σ_{u_8}`, pin tags
    ///    `tag_1..tag_3`, minimal `CScriptNum` depths `j_1..j_8`, and the co-signer
    ///    ECDSA signature over `z_8`, returning the 44-item [`SpendWitness`].
    pub fn prove_and_assemble_with_lock(
        &self,
        lock: &mut OneTimeLock,
        digests: &[[u8; 32]; POSITIONS_H + 1],
    ) -> Result<SpendWitness, PqsbError> {
        let lock_params: PqsbParams = lock.begin_spend()?; // burn FIRST, unconditionally
        lock_params.require_network(self.keys.network())?;
        if let Some(sched_profile) = self.schedule.security_profile() {
            if sched_profile != lock_params.profile {
                return Err(PqsbError::InvalidParams(format!(
                    "lock profile {:?} does not match prover schedule {:?} (lock remains burned)",
                    lock_params.profile, sched_profile
                )));
            }
        }

        let sel = self.select_for_digests(digests)?.ok_or_else(|| {
            PqsbError::InvalidWitness(
                "supplied digests do not satisfy all 8 distance + pin + mu bounds (lock remains burned)".into(),
            )
        })?;
        if sel.mu == 0 || sel.mu > self.schedule.max_mu() {
            return Err(PqsbError::InvalidWitness(format!(
                "pin permutation mu={} outside 1..={} (lock remains burned)",
                sel.mu,
                self.schedule.max_mu()
            )));
        }

        // Assemble the 44 witness items in exact bottom..top stack order:
        //   [0]:      sig_cosig (signs z_8)
        //   [1..32]:  for blk = 8 down to 1: T_blk, B_blk, A_blk, Sigma_blk
        //   [33..35]: tag_3, tag_2, tag_1
        //   [36..43]: j_8, j_7, j_6, j_5, j_4, j_3, j_2, j_1
        let mut items: Vec<Vec<u8>> = Vec::with_capacity(WITNESS_ITEMS);

        let mut sig_cosig = self.keys.cosigner_sk.sign_ecdsa_der(&digests[POSITIONS_H]);
        sig_cosig.push(0x01); // SIGHASH_ALL
        items.push(sig_cosig);

        for pos in (0..POSITIONS_H).rev() {
            let catch = sel.catches[pos];
            let pair = DigestPair {
                z0: digests[pos],
                z1: digests[pos + 1],
            };
            let s_be = &self.keys.scalars[catch.pool_index];
            let (pk_a, pk_b) =
                derive_ephemeral_block_pubkeys(&pair, s_be, catch.positive_s, self.keys.network())
                    .ok_or_else(|| {
                        PqsbError::InvalidWitness(
                            "degenerate zero ephemeral key scalar (lock remains burned)".into(),
                        )
                    })?;
            let sig_t = encode_fixed_r_sig_sighash_all(&catch.t)?;
            if sig_t.len() != catch.expected_der_len as usize {
                return Err(PqsbError::InvalidWitness(format!(
                    "encoded T_{} length {} != threshold {}",
                    pos + 1,
                    sig_t.len(),
                    catch.expected_der_len
                )));
            }
            let sig_s = self.keys.sigmas[catch.pool_index].clone();
            items.push(sig_t);
            items.push(pk_b.to_vec());
            items.push(pk_a.to_vec());
            items.push(sig_s);
        }

        // tag_3, tag_2, tag_1
        for k in (0..PINS_C).rev() {
            let pin_orig = sel.pins.pin_pool_indices[k];
            items.push(self.keys.tags[pin_orig].to_vec());
        }

        // j_8 .. j_1 as minimal CScriptNum (0 -> empty vec![])
        for pos in (0..POSITIONS_H).rev() {
            items.push(encode_minimal_scriptnum(sel.pins.live_j[pos] as i64));
        }

        if items.len() != WITNESS_ITEMS {
            return Err(PqsbError::InvalidWitness(format!(
                "internal error: assembled {} witness items, expected {WITNESS_ITEMS}",
                items.len()
            )));
        }
        if items.iter().any(|it| it.len() > MAX_STANDARD_WITNESS_ITEM_SIZE) {
            return Err(PqsbError::ScriptPolicy(
                "assembled witness item exceeds 80-byte standard P2WSH policy".into(),
            ));
        }

        Ok(SpendWitness { items })
    }
    /// Precompute the exact `(l_min, l_max)` scalar bands for all 8 positions
    /// once before entering a grind loop.
    pub fn precompute_bands(&self) -> Result<[(U256, U256); POSITIONS_H], PqsbError> {
        let der_lens = self.schedule.der_lengths();
        let mut bands = [(U256::ZERO, U256::ZERO); POSITIONS_H];
        for pos in 0..POSITIONS_H {
            bands[pos] = exact_der_len_scalar_band(der_lens[pos])?;
        }
        Ok(bands)
    }

    /// Zero-allocation tail-first fast candidate probe for one `GrindNonce`:
    ///
    /// 1. Evaluates `z_8` (`38 B` suffix) and `z_7` (`81 B` suffix) first from
    ///    the shared block-0 SHA-256 midstate and checks position 7 (`D = 58` on
    ///    all production profiles, rejecting 99.68% of candidates after 11
    ///    SHA-256 block compressions and 0 heap allocations).
    /// 2. Walks leftward `pos = 6..=0`, computing only one new digest `z_pos`
    ///    per surviving position (`z_0`'s 2,526-byte preimage is touched on
    ///    fewer than 1 in `10^7` production trials).
    /// 3. Invokes full [`Self::select_for_digests`] (distinct assignment + 3-pin
    ///    validity + `mu <= max_mu` audit) iff all 8 positions catch.
    #[inline]
    pub fn probe_trial_fast(
        &self,
        prepared_chain: &PreparedBip143Chain,
        bands: &[(U256, U256); POSITIONS_H],
        nonce: GrindNonce,
    ) -> Result<Option<([[u8; 32]; POSITIONS_H + 1], SegwitSelection)>, PqsbError> {
        let ctx = prepared_chain.begin_trial(nonce);
        let mut digests = [[0u8; 32]; POSITIONS_H + 1];
        digests[POSITIONS_H] = ctx.digest(POSITIONS_H);
        for pos in (0..POSITIONS_H).rev() {
            digests[pos] = ctx.digest(pos);
            let pair = DigestPair {
                z0: digests[pos],
                z1: digests[pos + 1],
            };
            let d = challenge_d(&pair);
            let (l_min, l_max) = bands[pos];
            if !self
                .solver_table
                .has_catch_in_band(&self.secret_pool, d, l_min, l_max)
            {
                return Ok(None);
            }
        }
        Ok(self
            .select_for_digests(&digests)?
            .map(|sel| (digests, sel)))
    }
}

/// Grind outcome for the full 2,526-byte on-chain `PQSB-SegWit` construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegwitGrindHit {
    pub nonce: GrindNonce,
    pub digests: [[u8; 32]; POSITIONS_H + 1],
    pub selection: SegwitSelection,
    pub trials: u64,
    pub candidate: Transaction,
}

/// Default worker thread count (`std::thread::available_parallelism`, fallback `1`).
pub fn default_grind_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1)
}

/// Execution controls for [`grind_segwit_transaction_with_options`].
#[derive(Debug, Clone, Copy)]
pub struct SegwitGrindOptions {
    /// Worker thread count (`0` selects [`default_grind_threads`]).
    /// Result is 100% deterministic (lowest winning `trial` index) across all thread counts.
    pub threads: usize,
    /// Optional interval for `stderr` `[pqsb-grind]` progress lines on multi-second grinds.
    pub stderr_progress_interval: Option<std::time::Duration>,
}

impl Default for SegwitGrindOptions {
    fn default() -> Self {
        Self {
            threads: 0,
            stderr_progress_interval: None,
        }
    }
}

/// Deterministic multi-core CPU grinder over `(nLockTime, vin[0].nSequence)` for
/// the full 2,526-byte `PQSB-SegWit` witness script.
///
/// Combines precomputed BIP 143 block-0 SHA-256 midstates, tail-first `D=58`
/// early-exit (`z_8, z_7` probed first, zero heap allocations per trial), and
/// lock-free `std::thread::scope` chunk scheduling that always selects the
/// **minimum** winning `trial` index in `0..max_trials` (bit-for-bit identical
/// output regardless of thread count), then cross-verifies the winning nonce
/// through the reference [`chained_bip143_digests`] path before returning.
pub fn grind_segwit_transaction_with_options(
    template: &Transaction,
    input_index: usize,
    witness_script: &[u8],
    amount_sats: u64,
    prover: &SegwitProver,
    median_time_past: u32,
    max_trials: u64,
    options: SegwitGrindOptions,
) -> Result<SegwitGrindHit, PqsbError> {
    use std::sync::atomic::{AtomicU64, Ordering};

    if input_index >= template.inputs.len() {
        return Err(PqsbError::InvalidTemplate(format!(
            "input_index {input_index} out of bounds ({} inputs)",
            template.inputs.len()
        )));
    }
    if witness_script.len() != WITNESS_SCRIPT_LEN {
        return Err(PqsbError::InvalidTemplate(format!(
            "expected {WITNESS_SCRIPT_LEN}-byte witness script, got {}",
            witness_script.len()
        )));
    }
    let prepared_chain = PreparedBip143Chain::new(
        template,
        input_index,
        witness_script,
        amount_sats,
        POSITIONS_H,
    )?;
    let bands = prover.precompute_bands()?;
    if max_trials == 0 {
        return Err(PqsbError::GrindExhausted { trials: 0 });
    }

    const CHUNK_SIZE: u64 = 4_096;
    let requested_threads = if options.threads == 0 {
        default_grind_threads()
    } else {
        options.threads
    };
    let max_useful_threads = ((max_trials.saturating_add(CHUNK_SIZE - 1)) / CHUNK_SIZE)
        .max(1)
        .min(256) as usize;
    let num_threads = requested_threads.min(max_useful_threads).max(1);

    let next_trial = AtomicU64::new(0);
    let best_hit_trial = AtomicU64::new(u64::MAX);
    let first_err_trial = AtomicU64::new(u64::MAX);
    let completed_trials = AtomicU64::new(0);
    let progress_step_ns: u64 = options
        .stderr_progress_interval
        .map(|d| (d.as_nanos().min(u128::from(u64::MAX / 2)) as u64).max(1_000_000))
        .unwrap_or(0);
    let next_report_ns = AtomicU64::new(progress_step_ns);
    let started = std::time::Instant::now();
    let expected_trials = prover.schedule().expected_owner_trials();

    let worker_fn = || {
        loop {
            let stop_at = best_hit_trial
                .load(Ordering::Acquire)
                .min(first_err_trial.load(Ordering::Acquire))
                .min(max_trials);
            let start = next_trial.fetch_add(CHUNK_SIZE, Ordering::Relaxed);
            if start >= stop_at {
                break;
            }
            let end = start.saturating_add(CHUNK_SIZE).min(max_trials);
            let mut processed_in_chunk: u64 = 0;

            for trial in start..end {
                let cur_stop = best_hit_trial
                    .load(Ordering::Relaxed)
                    .min(first_err_trial.load(Ordering::Relaxed));
                if trial >= cur_stop {
                    break;
                }
                processed_in_chunk += 1;
                let nonce = match nonce_at(median_time_past, trial) {
                    Ok(n) => n,
                    Err(_) => {
                        first_err_trial.fetch_min(trial, Ordering::AcqRel);
                        break;
                    }
                };
                match prover.probe_trial_fast(&prepared_chain, &bands, nonce) {
                    Ok(Some(_)) => {
                        best_hit_trial.fetch_min(trial, Ordering::AcqRel);
                        break;
                    }
                    Ok(None) => {}
                    Err(_) => {
                        first_err_trial.fetch_min(trial, Ordering::AcqRel);
                        break;
                    }
                }
            }

            let done = completed_trials
                .fetch_add(processed_in_chunk, Ordering::Relaxed)
                .saturating_add(processed_in_chunk);
            if progress_step_ns > 0 {
                let elapsed = started.elapsed();
                let elapsed_ns = elapsed.as_nanos().min(u128::from(u64::MAX)) as u64;
                let target_ns = next_report_ns.load(Ordering::Relaxed);
                if elapsed_ns >= target_ns
                    && next_report_ns
                        .compare_exchange(
                            target_ns,
                            elapsed_ns.saturating_add(progress_step_ns),
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                {
                    let secs = elapsed.as_secs_f64().max(1e-9);
                    let rate = done as f64 / secs;
                    let pct_expected = if expected_trials > 0.0 {
                        100.0 * (done as f64) / expected_trials
                    } else {
                        0.0
                    };
                    eprintln!(
                        "[pqsb-grind] trials={done}/{max_trials} ({pct_expected:.2}% of expected {expected_trials:.2e}) rate={rate:.0} trials/s threads={num_threads} elapsed={secs:.1}s"
                    );
                }
            }
        }
    };

    if num_threads == 1 {
        worker_fn();
    } else {
        std::thread::scope(|s| {
            for _ in 0..num_threads {
                s.spawn(worker_fn);
            }
        });
    }

    let best_t = best_hit_trial.load(Ordering::Acquire);
    let err_t = first_err_trial.load(Ordering::Acquire);
    if best_t < err_t && best_t < max_trials {
        // Re-derive and cross-verify the winning candidate through the reference
        // BIP 143 chain so no fast-path midstate bug can ever emit a bad hit.
        let nonce = nonce_at(median_time_past, best_t)?;
        let candidate = stamp_nonce(template, nonce)?;
        let digest_vec = chained_bip143_digests(
            &candidate,
            input_index,
            witness_script,
            amount_sats,
            POSITIONS_H,
        )?;
        let mut digests = [[0u8; 32]; POSITIONS_H + 1];
        digests.copy_from_slice(&digest_vec);
        let selection = prover.select_for_digests(&digests)?.ok_or_else(|| {
            PqsbError::InvalidWitness(
                "internal error: fast-path grind hit rejected by reference BIP 143 verifier".into(),
            )
        })?;
        return Ok(SegwitGrindHit {
            nonce,
            digests,
            selection,
            trials: best_t + 1,
            candidate,
        });
    }
    if err_t < max_trials {
        let nonce = nonce_at(median_time_past, err_t)?;
        let _ = prover.probe_trial_fast(&prepared_chain, &bands, nonce)?;
    }
    Err(PqsbError::GrindExhausted { trials: max_trials })
}

/// CPU grinder over `(nLockTime, vin[0].nSequence)` for the full 2,526-byte
/// `PQSB-SegWit` witness script using [`SegwitGrindOptions::default`] (all
/// available CPU cores, deterministic lowest-trial selection).
pub fn grind_segwit_transaction(
    template: &Transaction,
    input_index: usize,
    witness_script: &[u8],
    amount_sats: u64,
    prover: &SegwitProver,
    median_time_past: u32,
    max_trials: u64,
) -> Result<SegwitGrindHit, PqsbError> {
    grind_segwit_transaction_with_options(
        template,
        input_index,
        witness_script,
        amount_sats,
        prover,
        median_time_past,
        max_trials,
        SegwitGrindOptions::default(),
    )
}

/// Finalize a [`SegwitGrindHit`] and 44-item [`SpendWitness`] into a complete
/// BIP 141 `P2SH-P2WSH` Omni Class C spend transaction, re-validating single-input,
/// single-`OP_RETURN`, highest-`vout` classical recipient, and standard witness policy.
pub fn finalize_segwit_spend(
    hit: &SegwitGrindHit,
    witness: &SpendWitness,
    witness_script: &[u8],
) -> Result<Transaction, PqsbError> {
    let mut tx = hit.candidate.clone();
    if tx.inputs.len() != 1 {
        return Err(PqsbError::InvalidTemplate(format!(
            "PQSB-SegWit Class C spend must be single-input, got {}",
            tx.inputs.len()
        )));
    }
    if witness.items.len() != WITNESS_ITEMS {
        return Err(PqsbError::ScriptPolicy(format!(
            "expected {WITNESS_ITEMS} witness items before witnessScript, got {}",
            witness.items.len()
        )));
    }
    if witness
        .items
        .iter()
        .any(|i| i.len() > MAX_STANDARD_WITNESS_ITEM_SIZE)
    {
        return Err(PqsbError::ScriptPolicy(format!(
            "a witness item exceeds {MAX_STANDARD_WITNESS_ITEM_SIZE}-byte standard policy"
        )));
    }
    if witness_script.len() != WITNESS_SCRIPT_LEN || count_ops(witness_script) != Some(WITNESS_SCRIPT_OPS) {
        return Err(PqsbError::ScriptPolicy(
            "witnessScript does not match published 2,526-byte / 201-op policy".into(),
        ));
    }

    tx.lock_time = hit.nonce.locktime;
    tx.inputs[0].sequence = hit.nonce.sequence_vin0;
    tx.inputs[0].witness = witness_stack(witness, witness_script);

    if count_op_return_outputs(&tx) != 1 {
        return Err(PqsbError::InvalidTemplate(format!(
            "final transaction has {} OP_RETURN outputs, expected exactly 1 Omni Class C output",
            count_op_return_outputs(&tx)
        )));
    }
    let last = tx
        .outputs
        .last()
        .ok_or_else(|| PqsbError::InvalidTemplate("final transaction has no outputs".into()))?;
    validate_recipient_script(&last.script_pubkey).map_err(|_| {
        PqsbError::InvalidTemplate(
            "highest-vout output of final transaction is not a classical recipient".into(),
        )
    })?;
    Ok(tx)
}

/// Finalize a pure BTC-only PQSB-SegWit spend (zero `OP_RETURN` outputs)
/// with the exact same 2,526-byte / 201-op / 44-witness-item policy checks.
pub fn finalize_segwit_btc_spend(
    hit: &SegwitGrindHit,
    witness: &SpendWitness,
    witness_script: &[u8],
) -> Result<Transaction, PqsbError> {
    let mut tx = hit.candidate.clone();
    if tx.inputs.len() != 1 {
        return Err(PqsbError::InvalidTemplate(format!(
            "PQSB-SegWit BTC spend must be single-input, got {}",
            tx.inputs.len()
        )));
    }
    if witness.items.len() != WITNESS_ITEMS {
        return Err(PqsbError::ScriptPolicy(format!(
            "expected {WITNESS_ITEMS} witness items before witnessScript, got {}",
            witness.items.len()
        )));
    }
    if witness
        .items
        .iter()
        .any(|i| i.len() > MAX_STANDARD_WITNESS_ITEM_SIZE)
    {
        return Err(PqsbError::ScriptPolicy(format!(
            "a witness item exceeds {MAX_STANDARD_WITNESS_ITEM_SIZE}-byte standard policy"
        )));
    }
    if witness_script.len() != WITNESS_SCRIPT_LEN
        || count_ops(witness_script) != Some(WITNESS_SCRIPT_OPS)
    {
        return Err(PqsbError::ScriptPolicy(
            "witnessScript does not match published 2,526-byte / 201-op policy".into(),
        ));
    }

    tx.lock_time = hit.nonce.locktime;
    tx.inputs[0].sequence = hit.nonce.sequence_vin0;
    tx.inputs[0].witness = witness_stack(witness, witness_script);

    if count_op_return_outputs(&tx) != 0 {
        return Err(PqsbError::InvalidTemplate(format!(
            "pure BTC PQSB spend must have 0 OP_RETURN outputs, got {}",
            count_op_return_outputs(&tx)
        )));
    }
    if tx.outputs.is_empty() || tx.outputs.len() > 2 {
        return Err(PqsbError::InvalidTemplate(format!(
            "pure BTC PQSB spend must have 1 or 2 outputs ([change?, recipient]), got {}",
            tx.outputs.len()
        )));
    }
    let lock_spk = wrap_p2sh_p2wsh(witness_script)?.script_pubkey;
    let mut total_out: u64 = 0;
    for out in &tx.outputs {
        crate::template::validate_btc_recipient_script(&out.script_pubkey)?;
        if out.script_pubkey == lock_spk {
            return Err(PqsbError::InvalidTemplate(
                "output cannot pay back into the retiring one-time PQSB lock".into(),
            ));
        }
        if out.value == 0 || out.value > MAX_MONEY_SATS {
            return Err(PqsbError::InvalidTemplate(format!(
                "output value ({}) outside valid 1..={MAX_MONEY_SATS} satoshi range",
                out.value
            )));
        }
        total_out = total_out
            .checked_add(out.value)
            .ok_or_else(|| PqsbError::InvalidTemplate("output value overflow".into()))?;
        if total_out > MAX_MONEY_SATS {
            return Err(PqsbError::InvalidTemplate(format!(
                "total outputs ({total_out}) exceed Bitcoin MAX_MONEY ({MAX_MONEY_SATS} sats)"
            )));
        }
    }
    Ok(tx)
}

/// Independent off-chain verifier mirror for the full 2,526-byte, 201-op `PQSB-SegWit`
/// spend (uses only public lock commitments, schedule, co-signer pubkey, digests, and witness):
///
/// 1. Validates witness item count (`44`), per-item standard size ceiling (`<= 80 B`),
///    and exact witnessScript match against `public_lock`.
/// 2. Executes the full 2,526-byte witness script under `eval_segwit_witness_script`
///    (verifying all 33 real secp256k1 ECDSA signatures across 8 `OP_CODESEPARATOR`s,
///    all 8 `OP_HASH160` pool commitments, all 3 `OP_RIPEMD160` pin tags, all 8
///    `OP_SIZE` checks, `MINIMALDATA`, `LOW_S`, `NULLFAIL`, `WITNESS_PUBKEYTYPE`,
///    and `CLEANSTACK`).
/// 3. Independently decodes `(FIXED_R, s_l)` and `(FIXED_R, t_l)` from `Σ_l` and `T_l`,
///    reconstructs the 8 opened pool indices and 3 pin indices from live stack depths,
///    verifies 11-way distinctness, checks every algebraic Distance Puzzle equation
///    `d_l - e_l * s_l == +/- t_l (mod q)` with `t_l in [L_min(D_l), L_max(D_l)]`,
///    and audits `count_pin_permutation_mu(&u, &pins) <= schedule.max_mu()`.
pub fn verify_segwit_spend(
    public_lock: &SegwitPublicLock,
    digests: &[[u8; 32]; POSITIONS_H + 1],
    witness: &SpendWitness,
) -> Result<bool, PqsbError> {
    if public_lock.witness_script.len() != WITNESS_SCRIPT_LEN
        || count_ops(&public_lock.witness_script) != Some(WITNESS_SCRIPT_OPS)
    {
        return Err(PqsbError::InvalidParams(
            "public_lock carries malformed witness_script".into(),
        ));
    }
    let expected_script = build_published_witness_script(
        &public_lock.commitment_pool,
        &public_lock.schedule,
        &public_lock.cosigner_pubkey,
    )?;
    if public_lock.witness_script != expected_script {
        return Err(PqsbError::InvalidParams(
            "public_lock witness_script does not match commitment_pool/schedule/cosigner_pubkey"
                .into(),
        ));
    }
    let expected_wrapper = wrap_p2sh_p2wsh(&expected_script)?;
    if public_lock.wrapper != expected_wrapper {
        return Err(PqsbError::InvalidParams(
            "public_lock wrapper does not match witness_script".into(),
        ));
    }
    if witness.items.len() != WITNESS_ITEMS {
        return Ok(false);
    }
    if witness
        .items
        .iter()
        .any(|i| i.len() > MAX_STANDARD_WITNESS_ITEM_SIZE)
    {
        return Ok(false);
    }

    // 1. Full SegWit v0 script execution + 33 secp256k1 ECDSA verifications.
    match eval_segwit_witness_script(&public_lock.witness_script, &witness.items, digests) {
        Ok(true) => {}
        Ok(false) | Err(_) => return Ok(false),
    }

    // 2. Reconstruct live depths j_1..j_8 from witness[36..44] (j_8 at [36], j_1 at [43]).
    let mut claimed_live_j = [0u8; POSITIONS_H];
    for pos in 0..POSITIONS_H {
        let item = &witness.items[43 - pos];
        let Ok(v) = decode_minimal_scriptnum(item) else {
            return Ok(false);
        };
        if !(0..=(POOL_SIZE_N as i64 - 1)).contains(&v) {
            return Ok(false);
        }
        claimed_live_j[pos] = v as u8;
    }

    // Check 32-byte tag length discipline on tag_3, tag_2, tag_1 at witness[33..36].
    for idx in 33..36 {
        if witness.items[idx].len() != 32 {
            return Ok(false);
        }
    }

    // 3. Extract opened pool indices u_1..u_8 via HASH160(Sigma_l) and verify live depths + pins.
    let mut opened_u = [0usize; POSITIONS_H];
    for pos in 0..POSITIONS_H {
        // Block `pos` (0-based, blk = pos + 1) lives at witness[1 + 4*(7 - pos) .. 5 + 4*(7 - pos)]:
        // [T, B, A, Sigma]
        let base = 1 + 4 * (POSITIONS_H - 1 - pos);
        let sig_t = &witness.items[base];
        let sig_s = &witness.items[base + 3];
        let Some(u_idx) = public_lock.commitment_pool.index_of_opening(sig_s) else {
            return Ok(false);
        };
        if opened_u[..pos].contains(&u_idx) {
            return Ok(false);
        }
        opened_u[pos] = u_idx;

        // Decode canonical fixed-R DER scalars s_l and t_l and check exact distance predicate.
        let Some(s_be) = decode_fixed_r_sig_sighash_all(sig_s) else {
            return Ok(false);
        };
        let Some(t_be) = decode_fixed_r_sig_sighash_all(sig_t) else {
            return Ok(false);
        };
        let d_len = public_lock.schedule.der_lengths()[pos];
        if sig_t.len() != d_len as usize {
            return Ok(false);
        }
        let (l_min, l_max) = exact_der_len_scalar_band(d_len)?;
        let s_u = U256::from_be_bytes(&s_be);
        let t_u = U256::from_be_bytes(&t_be);
        if t_u < l_min || t_u > l_max {
            return Ok(false);
        }
        let pair = DigestPair {
            z0: digests[pos],
            z1: digests[pos + 1],
        };
        let d = challenge_d(&pair);
        let catches_pos = short_difference(d, s_u, l_max) == Some(t_u);
        let catches_neg = short_difference(d, s_u.neg_mod_q(), l_max) == Some(t_u);
        if !catches_pos && !catches_neg {
            return Ok(false);
        }
    }

    let Some(pins) = resolve_live_depths_and_pins(&opened_u) else {
        return Ok(false);
    };
    if pins.live_j != claimed_live_j {
        return Ok(false);
    }

    // 4. Audit in-flight pin permutation multiplicity `mu <= max_mu`.
    let mu = count_pin_permutation_mu(&opened_u, &pins.pin_pool_indices);
    if mu == 0 || mu > public_lock.schedule.max_mu() {
        return Ok(false);
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::codeseparator_suffix_starts;
    use crate::template::{build_class_c_template, ClassCTemplateArgs};
    use mastercoin_wire::script::p2pkh_script_pubkey;
    use mastercoin_wire::tx::OutPoint;

    const TEST_MTP: u32 = 1_796_000_000;

    #[test]
    fn fixed_curve_constants_are_algebraically_exact() {
        let r = U256::from_be_bytes(&FIXED_R_BE32);
        let r_inv = U256::from_be_bytes(&FIXED_R_INV_MOD_Q_BE32);
        let kappa = U256::from_be_bytes(&KAPPA_MOD_Q_BE32);
        assert_eq!(r.mul_mod_q(r_inv), U256::ONE);
        assert_eq!(kappa.double_mod_q(), U256::ONE);
        assert_eq!(
            U256::half_q().double_mod_q().add_mod_q(U256::ONE),
            U256::ZERO
        );
        // Verify R = kappa * G has x-coordinate FIXED_R_BE32 via SecretKey(kappa).
        let r_pt = SecretKey::from_bytes(KAPPA_MOD_Q_BE32, Network::Regtest)
            .unwrap()
            .compressed_pubkey();
        assert_eq!(r_pt[0], 0x02); // even y
        assert_eq!(&r_pt[1..33], FIXED_R_BE32.as_slice());
    }

    #[test]
    fn der_length_bands_match_encoded_lengths_at_all_boundaries() {
        for d in [29u8, 30, 57, 58, 59, 60] {
            let (lo, hi) = exact_der_len_scalar_band(d).unwrap();
            let sig_lo = encode_fixed_r_sig_sighash_all(&lo.to_be_bytes()).unwrap();
            let sig_hi = encode_fixed_r_sig_sighash_all(&hi.to_be_bytes()).unwrap();
            assert_eq!(sig_lo.len(), d as usize, "D={d} lo boundary");
            assert_eq!(sig_hi.len(), d as usize, "D={d} hi boundary");
            assert_eq!(
                decode_fixed_r_sig_sighash_all(&sig_lo),
                Some(lo.to_be_bytes())
            );
            assert_eq!(
                decode_fixed_r_sig_sighash_all(&sig_hi),
                Some(hi.to_be_bytes())
            );
            if lo > U256::ONE {
                let below = lo.sub_wrapping(U256::ONE).0;
                let sig_below = encode_fixed_r_sig_sighash_all(&below.to_be_bytes()).unwrap();
                assert_eq!(sig_below.len(), (d - 1) as usize);
            }
            if d < 60 {
                let above = hi.add_wrapping(U256::ONE).0;
                let sig_above = encode_fixed_r_sig_sighash_all(&above.to_be_bytes()).unwrap();
                assert_eq!(sig_above.len(), (d + 1) as usize);
            }
        }
    }

    #[test]
    fn schedule_expected_trials_match_gate2_and_profile_accounting() {
        // Published exponents (Gate 2 script assertion targets).
        let published = [
            (SecurityProfile::Bits80, 28.73),
            (SecurityProfile::Bits88, 36.73),
            (SecurityProfile::Bits95, 44.15),
            (SecurityProfile::Bits96, 44.73),
        ];
        for (profile, want) in published {
            let schedule = ThresholdSchedule::from_profile(profile);
            let got = schedule.log2_expected_owner_trials();
            assert!(
                (got - want).abs() < 0.25,
                "{profile:?}: schedule-derived 2^{got:.2} trials, published 2^{want}"
            );
            // And it agrees with the profile-level accounting in params.rs.
            let via_profile = profile.log2_expected_owner_trials();
            assert!(
                (got - via_profile).abs() < 0.25,
                "{profile:?}: schedule 2^{got:.2} vs profile 2^{via_profile:.2}"
            );
            assert_eq!(schedule.expected_owner_trials(), got.exp2());
            // Nominal in-flight bits are the per-position sum net of mu.
            assert_eq!(schedule.nominal_in_flight_bits(), profile.in_flight_bits());
        }
        // Rehearsal: ~26 expected trials from the same formula (the
        // code comments quote ~27 including the paper's Delta term).
        let rehearsal = ThresholdSchedule::rehearsal_56();
        let log2_trials = rehearsal.log2_expected_owner_trials();
        assert!(
            (4.0..5.5).contains(&log2_trials),
            "rehearsal expected ~2^4.7 trials, got 2^{log2_trials:.2}"
        );
        assert!((16.0..45.0).contains(&rehearsal.expected_owner_trials()));
    }

    #[test]
    fn published_witness_script_is_exact_2526_bytes_and_201_ops_across_all_profiles() {
        let keys = SegwitKeyMaterial::from_seed_105(&[0x42; 32], Network::Regtest).unwrap();
        for schedule in [
            ThresholdSchedule::from_profile(SecurityProfile::Bits80),
            ThresholdSchedule::from_profile(SecurityProfile::Bits88),
            ThresholdSchedule::from_profile(SecurityProfile::Bits95),
            ThresholdSchedule::from_profile(SecurityProfile::Bits96),
            ThresholdSchedule::rehearsal_56(),
        ] {
            let pub_lock = keys.public_lock(schedule).unwrap();
            assert_eq!(pub_lock.witness_script.len(), WITNESS_SCRIPT_LEN); // 2,526 B
            assert_eq!(
                count_ops(&pub_lock.witness_script),
                Some(WITNESS_SCRIPT_OPS)
            ); // 201 ops
            let starts = codeseparator_suffix_starts(&pub_lock.witness_script).unwrap();
            assert_eq!(starts.len(), POSITIONS_H); // 8 OP_CODESEPARATORs -> 9 digests
            assert!(
                pub_lock.p2sh_address.starts_with('2'),
                "regtest P2SH-P2WSH address must start with '2', got {}",
                pub_lock.p2sh_address
            );
        }
        // Rehearsal schedule is refused on Mainnet.
        let main_keys = SegwitKeyMaterial::from_seed_105(&[0x42; 32], Network::Mainnet).unwrap();
        assert!(main_keys
            .public_lock(ThresholdSchedule::rehearsal_56())
            .is_err());
        assert!(main_keys
            .public_lock(ThresholdSchedule::from_profile(SecurityProfile::Bits88))
            .is_ok());
    }

    #[test]
    fn full_2526_byte_segwit_grind_prove_execute_and_adversarial_tamper_suite() {
        let keys = SegwitKeyMaterial::from_seed_105(&[0x77; 32], Network::Regtest).unwrap();
        let schedule = ThresholdSchedule::rehearsal_56();
        let prover = SegwitProver::new(keys, schedule).unwrap();
        let pub_lock = prover.public_lock().unwrap();

        // Simple Send Class C payload: version=0, type=0, property_id=3 (test token), amount=1.00000000
        let omni_payload = vec![
            0x00, 0x00, 0x00, 0x00, // version 0, tx type 0
            0x00, 0x00, 0x00, 0x03, // property 3
            0x00, 0x00, 0x00, 0x00, 0x05, 0xf5, 0xe1, 0x00, // 100_000_000
        ];
        let tmpl = build_class_c_template(
            &ClassCTemplateArgs {
                lock_prevout: OutPoint {
                    txid: [0xaa; 32],
                    vout: 0,
                },
                wrapper: pub_lock.wrapper.clone(),
                recipient_script_pubkey: p2pkh_script_pubkey(&[0xbb; 20]),
                recipient_value_sats: 546,
                omni_payload,
                change: Some((p2pkh_script_pubkey(&[0xcc; 20]), 10_000)),
            },
            TEST_MTP,
        )
        .unwrap();

        let prevout_sats = 15_000u64;
        let hit = grind_segwit_transaction(
            &tmpl,
            0,
            &pub_lock.witness_script,
            prevout_sats,
            &prover,
            TEST_MTP,
            10_000,
        )
        .expect("rehearsal_56 (~27 expected trials) must hit well under 10,000 trials");
        assert_eq!(hit.selection.mu, 1);

        let mut one_time_lock =
            OneTimeLock::new(PqsbParams::new(SecurityProfile::Bits88, Network::Regtest).unwrap());
        let witness = prover
            .prove_and_assemble_with_lock(&mut one_time_lock, &hit.digests)
            .unwrap();
        assert_eq!(witness.items.len(), WITNESS_ITEMS); // 44 items

        // Burn-first single-use check: second call on the same OneTimeLock is refused!
        assert_eq!(
            prover.prove_and_assemble_with_lock(&mut one_time_lock, &hit.digests),
            Err(PqsbError::LockAlreadyUsed)
        );

        // Full verification (33 real ECDSA checks + 11 hash commitments + mu=1 audit):
        assert!(verify_segwit_spend(&pub_lock, &hit.digests, &witness).unwrap());

        let final_tx =
            finalize_segwit_spend(&hit, &witness, &pub_lock.witness_script).unwrap();
        assert_eq!(final_tx.inputs[0].witness.len(), WITNESS_ITEMS + 1); // 45 with witnessScript
        let vsize = final_tx.vsize();
        assert!(
            (1150..=1280).contains(&vsize),
            "expected ~1.2 kvB P2SH-P2WSH Class C spend, got {vsize} vB"
        );

        // --- Adversarial negative cases ---
        // (1) Redirect recipient by 1 byte -> changes BIP 143 digests -> rejected!
        let mut redirected_tx = final_tx.clone();
        redirected_tx.outputs.last_mut().unwrap().script_pubkey[10] ^= 0x01;
        let redir_digests_vec = chained_bip143_digests(
            &redirected_tx,
            0,
            &pub_lock.witness_script,
            prevout_sats,
            POSITIONS_H,
        )
        .unwrap();
        let mut redir_digests = [[0u8; 32]; POSITIONS_H + 1];
        redir_digests.copy_from_slice(&redir_digests_vec);
        assert!(!verify_segwit_spend(&pub_lock, &redir_digests, &witness).unwrap());

        // (2) Non-minimal CScriptNum padding on j_1 (e.g. trailing 0x00) -> rejected by MINIMALDATA!
        let mut non_minimal = witness.clone();
        non_minimal.items[43].push(0x00);
        assert!(!verify_segwit_spend(&pub_lock, &hit.digests, &non_minimal).unwrap());

        // (3) Corrupt 1 bit in pin tag_1 -> rejected by OP_RIPEMD160 OP_EQUALVERIFY!
        let mut bad_tag = witness.clone();
        bad_tag.items[35][0] ^= 0x01;
        assert!(!verify_segwit_spend(&pub_lock, &hit.digests, &bad_tag).unwrap());

        // (4) Extra junk item at bottom of witness stack -> rejected by CLEANSTACK / item count!
        let mut dirty_stack = witness.clone();
        dirty_stack.items.insert(0, vec![1]);
        assert!(!verify_segwit_spend(&pub_lock, &hit.digests, &dirty_stack).unwrap());

        // (5) Out-of-pool depth on j_1 (e.g. j_1 = 104 >= remaining pool or 105) -> rejected!
        let mut oob_j = witness.clone();
        oob_j.items[43] = encode_minimal_scriptnum(105);
        assert!(!verify_segwit_spend(&pub_lock, &hit.digests, &oob_j).unwrap());
    }

    #[test]
    fn minimal_scriptnum_zero_and_boundary_encodings() {
        assert_eq!(encode_minimal_scriptnum(0), Vec::<u8>::new());
        assert_eq!(decode_minimal_scriptnum(&[]), Ok(0));
        // Non-minimal zero [0x00] and negative zero [0x80] MUST fail MINIMALDATA!
        assert!(decode_minimal_scriptnum(&[0x00]).is_err());
        assert!(decode_minimal_scriptnum(&[0x80]).is_err());
        assert_eq!(encode_minimal_scriptnum(127), vec![0x7f]);
        assert_eq!(decode_minimal_scriptnum(&[0x7f]), Ok(127));
        assert_eq!(encode_minimal_scriptnum(128), vec![0x80, 0x00]);
        assert_eq!(decode_minimal_scriptnum(&[0x80, 0x00]), Ok(128));
        assert!(decode_minimal_scriptnum(&[0x7f, 0x00]).is_err()); // unnecessary sign pad
        assert!(decode_minimal_scriptnum(&[1, 2, 3, 4, 5]).is_err()); // > 4 bytes
    }

    #[test]
    fn pin_validity_and_mu_fractions_match_published_gate2_constants() {
        // Deterministic SHA-256 PRNG sampling 4,000 random 8-tuples from 0..105
        // to cross-check P_VAL (~0.4351), F_MU1 (~0.5722), P_TOT_MU1 (~0.2490), P_TOT_MU2 (~0.3719).
        let n_samples = 4_000usize;
        let mut pin_ok = 0usize;
        let mut mu1_ok = 0usize;
        let mut mu2_ok = 0usize;

        for s in 0..n_samples {
            let mut pool: Vec<usize> = (0..POOL_SIZE_N).collect();
            let mut tuple = [0usize; POSITIONS_H];
            let h = sha256(&(s as u64).to_be_bytes());
            for k in 0..POSITIONS_H {
                let word = u32::from_be_bytes([
                    h[(k * 4) % 32],
                    h[(k * 4 + 1) % 32],
                    h[(k * 4 + 2) % 32],
                    h[(k * 4 + 3) % 32],
                ]) as usize;
                let pick = word % pool.len();
                tuple[k] = pool.swap_remove(pick);
            }
            if let Some(res) = resolve_live_depths_and_pins(&tuple) {
                pin_ok += 1;
                let mu = count_pin_permutation_mu(&tuple, &res.pin_pool_indices);
                if mu == 1 {
                    mu1_ok += 1;
                }
                if mu <= 2 {
                    mu2_ok += 1;
                }
            }
        }
        let p_val = pin_ok as f64 / n_samples as f64;
        let f_mu1 = mu1_ok as f64 / pin_ok as f64;
        let p_tot1 = mu1_ok as f64 / n_samples as f64;
        let p_tot2 = mu2_ok as f64 / n_samples as f64;
        assert!((p_val - 0.4351).abs() < 0.03, "P_VAL drifted: {p_val}");
        assert!((f_mu1 - 0.5722).abs() < 0.03, "F_MU1 drifted: {f_mu1}");
        assert!((p_tot1 - 0.2490).abs() < 0.025, "P_TOT(mu=1) drifted: {p_tot1}");
        assert!((p_tot2 - 0.3719).abs() < 0.03, "P_TOT(mu<=2) drifted: {p_tot2}");
    }

    #[test]
    fn burn_lock_once_enforces_exclusive_single_use_on_disk() {
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("mastercoin-pqsb-burn-test-{uniq}"));
        let keys = SegwitKeyMaterial::from_seed_105(&[0x77; 32], Network::Regtest).unwrap();
        let pk = *keys.cosigner_pubkey();
        let store = crate::lock::create_lock_registry_in(&dir, pk).unwrap();

        crate::lock::burn_lock_once(&store, &pk).unwrap();
        // Second attempt MUST fail closed with LockAlreadyUsed.
        assert_eq!(
            crate::lock::burn_lock_once(&store, &pk),
            Err(PqsbError::LockAlreadyUsed)
        );
        drop(store);
        // Deleting the registry must not resurrect the lock: the spend-side
        // open refuses and does not recreate it.
        let path = crate::lock::lock_registry_path_in(&dir, &pk);
        std::fs::remove_file(&path).unwrap();
        assert!(crate::lock::open_lock_registry_in(&dir, pk).is_err());
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secret_holders_redact_debug_output_and_pin_mu_guards_malformed_inputs() {
        let marker_scalar = {
            let mut s = [0u8; 32];
            s[28..32].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            s
        };
        let pool = SecretPool::from_scalars(vec![marker_scalar]).unwrap();
        let table = SolverTable::new(&pool);
        let pool_dbg = format!("{pool:?}");
        let table_dbg = format!("{table:?}");
        assert!(pool_dbg.contains("<redacted>"), "{pool_dbg}");
        assert!(table_dbg.contains("<redacted>"), "{table_dbg}");
        assert!(!pool_dbg.contains("222") && !pool_dbg.to_lowercase().contains("deadbeef"));
        assert!(!table_dbg.contains("3735928559") && !table_dbg.to_lowercase().contains("deadbeef"));

        let keys = SegwitKeyMaterial::from_seed_105(&[0x91; 32], Network::Regtest).unwrap();
        let first_scalar = keys.scalars[0];
        let keys_dbg = format!("{keys:?}");
        let prover = SegwitProver::new(keys, ThresholdSchedule::rehearsal_56()).unwrap();
        let prover_dbg = format!("{prover:?}");
        assert!(keys_dbg.contains("<redacted>"), "{keys_dbg}");
        assert!(prover_dbg.contains("<redacted>"), "{prover_dbg}");
        let first_limb_dec = u64::from_be_bytes([
            first_scalar[24],
            first_scalar[25],
            first_scalar[26],
            first_scalar[27],
            first_scalar[28],
            first_scalar[29],
            first_scalar[30],
            first_scalar[31],
        ])
        .to_string();
        assert!(!keys_dbg.contains(&first_limb_dec));
        assert!(!prover_dbg.contains(&first_limb_dec));

        // Defensive guards on count_pin_permutation_mu:
        assert_eq!(count_pin_permutation_mu(&[0, 0, 2, 3, 4, 5, 6, 7], &[8, 9, 10]), 0);
        assert_eq!(count_pin_permutation_mu(&[0, 1, 2, 3, 4, 5, 6, 105], &[8, 9, 10]), 0);
        assert_eq!(count_pin_permutation_mu(&[0, 1, 2, 3, 4, 5, 6, 7], &[7, 9, 10]), 0);
    }

    #[test]
    fn multithreaded_grinder_is_bit_for_bit_deterministic_and_matches_sequential() {
        use crate::template::{build_btc_template, BtcTemplateArgs};
        use mastercoin_wire::script::p2pkh_script_pubkey;
        use mastercoin_wire::tx::OutPoint;

        let seed = [0x6Bu8; 32];
        let keys = SegwitKeyMaterial::from_seed_105(&seed, Network::Regtest).unwrap();
        let prover = SegwitProver::new(keys, ThresholdSchedule::rehearsal_56()).unwrap();
        let pub_lock = prover.public_lock().unwrap();
        let mtp = 1_796_000_000u32;

        let template = build_btc_template(
            &BtcTemplateArgs {
                lock_prevout: OutPoint {
                    txid: [0x5A; 32],
                    vout: 0,
                },
                wrapper: pub_lock.wrapper.clone(),
                recipient_script_pubkey: p2pkh_script_pubkey(&[0x33; 20]),
                recipient_value_sats: 40_000,
                change: None,
            },
            mtp,
        )
        .unwrap();

        let hit_1 = grind_segwit_transaction_with_options(
            &template,
            0,
            &pub_lock.witness_script,
            50_000,
            &prover,
            mtp,
            100_000,
            SegwitGrindOptions {
                threads: 1,
                stderr_progress_interval: None,
            },
        )
        .unwrap();

        for threads in [2usize, 4, 8] {
            let hit_n = grind_segwit_transaction_with_options(
                &template,
                0,
                &pub_lock.witness_script,
                50_000,
                &prover,
                mtp,
                100_000,
                SegwitGrindOptions {
                    threads,
                    stderr_progress_interval: None,
                },
            )
            .unwrap();
            assert_eq!(hit_n.trials, hit_1.trials, "threads={threads} drifted trial index");
            assert_eq!(hit_n.nonce, hit_1.nonce, "threads={threads} drifted winning nonce");
            assert_eq!(hit_n.digests, hit_1.digests, "threads={threads} drifted digests");
            assert_eq!(hit_n.selection, hit_1.selection, "threads={threads} drifted selection");
        }

        // Prove hit_1.trials is strictly the FIRST winning trial under reference BIP 143 digests.
        for t in 0..(hit_1.trials - 1) {
            let nonce = nonce_at(mtp, t).unwrap();
            let mut cand = template.clone();
            cand.lock_time = nonce.locktime;
            cand.inputs[0].sequence = nonce.sequence_vin0;
            let list =
                chained_bip143_digests(&cand, 0, &pub_lock.witness_script, 50_000, POSITIONS_H)
                    .unwrap();
            let mut arr = [[0u8; 32]; POSITIONS_H + 1];
            arr.copy_from_slice(&list);
            assert!(
                prover.select_for_digests(&arr).unwrap().is_none(),
                "earlier trial {t} unexpectedly satisfied reference selection before hit at {}",
                hit_1.trials - 1
            );
        }

        // Budget one short of the first hit MUST return GrindExhausted across all thread counts.
        if hit_1.trials > 1 {
            for threads in [1usize, 4] {
                let exhausted = grind_segwit_transaction_with_options(
                    &template,
                    0,
                    &pub_lock.witness_script,
                    50_000,
                    &prover,
                    mtp,
                    hit_1.trials - 1,
                    SegwitGrindOptions {
                        threads,
                        stderr_progress_interval: None,
                    },
                );
                assert_eq!(
                    exhausted,
                    Err(PqsbError::GrindExhausted {
                        trials: hit_1.trials - 1
                    })
                );
            }
        }
    }
}


