//! Plonky3 prover for the unified transfer AIR (spec §2): builds
//! the 128-row trace natively, runs `p3-uni-stark::prove` under
//! the hiding PCS, and serializes with bincode. Refuses witnesses
//! `statement_for_witness` rejects, and refuses to emit a proof
//! over `MAX_STARK_PROOF_BYTES` (262144 = 256 KiB; raised from
//! 131072 per Antony approval t794s2755, 9:15 AM ET 22 Dec 2026).

use crate::air::*;
use crate::config::{prover_config, Val};
use crate::digest::StarkDigest;
use crate::params::*;
use crate::poseidon2::{absorb, digest_lanes, permute, sponge_init, Poseidon2State};
use crate::public_inputs::build_public_inputs;
use crate::witness::{statement_for_witness, TransferWitness};
use bincode::Options;
use mastercoin_ledger_core::{
    AccountId, Amount, AssetId, LedgerError, LedgerNetwork, PrivateDeltaMode,
    PrivateTransferStatement, BABY_BEAR_P, MAX_STARK_PROOF_BYTES, NOTE_TREE_DEPTH,
};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::generate_trace_rows;

fn limbs_lsb(amount: u64) -> [u32; 4] {
    core::array::from_fn(|k| ((amount >> (16 * k)) & 0xFFFF) as u32)
}

fn f(v: u32) -> Val {
    Val::new(v)
}

fn place_digest(side: &mut [Val], off: usize, d: &StarkDigest) {
    for j in 0..8 {
        side[off + j] = f(d.0[j]);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn prove_private_transfer(
    network: LedgerNetwork,
    asset: AssetId,
    mode: PrivateDeltaMode,
    delta_amount: Amount,
    bound_account: Option<AccountId>,
    merkle_root: [u8; 32],
    witness: &TransferWitness,
) -> Result<(PrivateTransferStatement, Vec<u8>), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let statement = statement_for_witness(
        network,
        asset,
        mode,
        delta_amount,
        bound_account,
        merkle_root,
        witness,
    )?;
    let pi_u32 = build_public_inputs(network, &statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| f(x)).collect();

    let amounts = [
        witness.inputs[0].amount,
        witness.inputs[1].amount,
        witness.outputs[0].amount,
        witness.outputs[1].amount,
    ];
    let limbs: [[u32; 4]; 4] = core::array::from_fn(|n| limbs_lsb(amounts[n]));
    // Signed carries for the ripple (mirrors the AIR equations and
    // balance.rs `check_conservation_limbs`; spec §2.2.5, Antony
    // approval t794s2755, 9:15 AM ET 22 Dec 2026). Computed as i64
    // so a borrow yields a negative carry, encoded as the field
    // element p + c. Refuses (never wraps) any carry outside
    // {-2, -1, 0, 1, 2} or a nonzero top carry.
    let delta_limbs = limbs_lsb(delta_amount);
    let (sh, un) = match mode {
        PrivateDeltaMode::Shield => (1i64, 0i64),
        PrivateDeltaMode::Unshield => (0, 1),
        PrivateDeltaMode::Transfer => (0, 0),
    };
    let mut carries = [0u32; 3];
    let mut carry_in: i64 = 0;
    for k in 0..4 {
        let lhs = i64::from(limbs[0][k])
            + i64::from(limbs[1][k])
            + sh * i64::from(delta_limbs[k])
            + carry_in;
        let base =
            i64::from(limbs[2][k]) + i64::from(limbs[3][k]) + un * i64::from(delta_limbs[k]);
        let diff = lhs - base;
        if diff % 65_536 != 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let c = diff / 65_536;
        if !(-2..=2).contains(&c) {
            return Err(LedgerError::InvalidStarkProof);
        }
        if k == 3 && c != 0 {
            // Top carry c_3 is forced zero.
            return Err(LedgerError::InvalidStarkProof);
        }
        if k < 3 {
            carries[k] = if c >= 0 {
                c as u32
            } else {
                // Negative carry as field element p + c (p-1 or p-2).
                (i64::from(BABY_BEAR_P) + c) as u32
            };
        }
        carry_in = c;
    }

    let values = build_trace_values(network, asset, witness, limbs, carries);
    let bytes = prove_trace_values(values, TRACE_HEIGHT, &pi)?;
    Ok((statement, bytes))
}

/// Assemble the full `TRACE_HEIGHT x WIDTH` trace values for a
/// witness with the given amount limbs and conservation carries.
/// Poseidon2 rows are generated honestly from the witness amounts
/// and keys; `limbs`/`carries` fill the side columns verbatim, so
/// the honest prover passes the values it validated above while
/// the B-3 attack regressions can pass malicious ones through
/// `build_raw_trace_for_test` without `statement_for_witness`
/// short-circuiting them.
fn build_trace_values(
    network: LedgerNetwork,
    asset: AssetId,
    witness: &TransferWitness,
    limbs: [[u32; 4]; 4],
    carries: [u32; 3],
) -> Vec<Val> {
    let pk_in: [StarkDigest; 2] = core::array::from_fn(|i| witness.inputs[i].pk_hash(network));
    let cm_in: [StarkDigest; 2] =
        core::array::from_fn(|i| witness.inputs[i].commitment(network, asset));

    // Permutation inputs per row, mirroring the AIR bindings.
    let mut inputs: Vec<Poseidon2State> = vec![[Val::ZERO; 24]; TRACE_HEIGHT];
    let mut pb = [false; TRACE_HEIGHT];
    let mut sib: [[Val; 8]; TRACE_HEIGHT] = [[Val::ZERO; 8]; TRACE_HEIGHT];
    let mut cur: [[Val; 8]; TRACE_HEIGHT] = [[Val::ZERO; 8]; TRACE_HEIGHT];
    let set_hash =
        |row: usize, op: u32, meta: u32, rate: &[Val], inputs: &mut Vec<Poseidon2State>| {
            let mut st = sponge_init(network, op, meta);
            absorb(&mut st, rate);
            inputs[row] = st;
        };
    for i in 0..2 {
        let b = in_base(i);
        let w = &witness.inputs[i];
        set_hash(b, OP_TAG_PK, 8, &digest_lanes(&w.secret_key), &mut inputs);
        // Note rate lanes come from the caller's `limbs`, not
        // from `w.amount` re-split: identical for the honest
        // prover (it passes `limbs_lsb(amount)`), and it lets
        // the raw-trace attack regressions build traces whose
        // `H_note` lanes agree with malicious limb columns, so
        // the specific AIR block under test is the only thing
        // that can refuse them (B-4, PR #757).
        let be_limbs = [limbs[i][3], limbs[i][2], limbs[i][1], limbs[i][0]];
        let rate_full =
            crate::poseidon2::note_rate_inputs_from_limbs(asset, be_limbs, &pk_in[i], &w.salt);
        set_hash(b + 1, OP_TAG_NOTE, 22, &rate_full[0..16], &mut inputs);
        let mid = permute(&inputs[b + 1]);
        let mut second = mid;
        absorb(&mut second, &rate_full[16..22]);
        inputs[b + 2] = second;
        let mut nf_rate = [Val::ZERO; 16];
        nf_rate[0..8].copy_from_slice(&digest_lanes(&w.secret_key));
        nf_rate[8..16].copy_from_slice(&digest_lanes(&cm_in[i]));
        set_hash(b + 3, OP_TAG_NULLIFIER, 16, &nf_rate, &mut inputs);
        let mut running = digest_lanes(&cm_in[i]);
        for lvl in 0..NOTE_TREE_DEPTH {
            let row = b + 4 + lvl;
            pb[row] = w.path_bits[lvl];
            sib[row] = digest_lanes(&w.siblings[lvl]);
            cur[row] = running;
            let (left, right) = if w.path_bits[lvl] {
                (sib[row], running)
            } else {
                (running, sib[row])
            };
            let mut rate = [Val::ZERO; 16];
            rate[0..8].copy_from_slice(&left);
            rate[8..16].copy_from_slice(&right);
            set_hash(
                row,
                OP_TAG_MERKLE_NODE,
                (16u32 << 8) | lvl as u32,
                &rate,
                &mut inputs,
            );
            let out_state = permute(&inputs[row]);
            running = core::array::from_fn(|j| out_state[j]);
        }
    }
    for j in 0..2 {
        let b = out_base(j);
        let w = &witness.outputs[j];
        let limbs_be = [limbs[2 + j][3], limbs[2 + j][2], limbs[2 + j][1], limbs[2 + j][0]];
        let rate_full = crate::poseidon2::note_rate_inputs_from_limbs(
            asset,
            limbs_be,
            &w.pk_hash,
            &w.salt,
        );
        set_hash(b, OP_TAG_NOTE, 22, &rate_full[0..16], &mut inputs);
        let mut second = permute(&inputs[b]);
        absorb(&mut second, &rate_full[16..22]);
        inputs[b + 1] = second;
    }

    let poseidon = generate_trace_rows::<Val, LinearLayers, W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>(
        inputs,
        &round_constants(),
        0,
    );

    // Assemble the full trace: Poseidon2 columns then side columns.
    let mut values = vec![Val::ZERO; TRACE_HEIGHT * WIDTH];
    for r in 0..TRACE_HEIGHT {
        let row = &mut values[r * WIDTH..(r + 1) * WIDTH];
        row[..P_COLS].copy_from_slice(&poseidon.values[r * P_COLS..(r + 1) * P_COLS]);
        row[C_STEP] = f(r as u32);
        for k in 0..7 {
            row[C_BITS + k] = f(((r >> k) & 1) as u32);
        }
        for i in 0..2 {
            row[C_DUMMY + i] = f(witness.inputs[i].is_dummy as u32);
            place_digest(row, C_PKIN + 8 * i, &pk_in[i]);
            place_digest(row, C_CMIN + 8 * i, &cm_in[i]);
            place_digest(row, C_SK + 8 * i, &witness.inputs[i].secret_key);
            place_digest(row, C_SALTIN + 8 * i, &witness.inputs[i].salt);
            place_digest(row, C_PKOUT + 8 * i, &witness.outputs[i].pk_hash);
            place_digest(row, C_SALTOUT + 8 * i, &witness.outputs[i].salt);
        }
        for n in 0..4 {
            for k in 0..4 {
                row[C_LIMBS + 4 * n + k] = f(limbs[n][k]);
            }
        }
        for k in 0..3 {
            row[C_CARRY + k] = f(carries[k]);
        }
        row[C_PB] = f(pb[r] as u32);
        for j in 0..8 {
            row[C_SIB + j] = sib[r][j];
            row[C_CUR + j] = cur[r][j];
        }
        if (RANGE_BASE..RANGE_BASE + 16).contains(&r) {
            let idx = r - RANGE_BASE;
            let limb = limbs[idx / 4][idx % 4];
            for j in 0..16 {
                row[C_RBITS + j] = f((limb >> j) & 1);
            }
        }
    }
    values
}

/// Run `p3_uni_stark::prove` over the first `height` rows of
/// `values` and serialize the proof, enforcing the 256 KiB cap.
fn prove_trace_values(
    mut values: Vec<Val>,
    height: usize,
    pi: &[Val],
) -> Result<Vec<u8>, LedgerError> {
    if values.len() < height * WIDTH {
        values.fill(Val::ZERO);
        std::hint::black_box(&values);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        return Err(LedgerError::InvalidStarkProof);
    }
    let trace = RowMajorMatrix::new(values[..height * WIDTH].to_vec(), WIDTH);
    // Scrub caller-side trace buffer containing 128 copies of sk/salt.
    values.fill(Val::ZERO);
    std::hint::black_box(&values);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);

    let config = prover_config();
    let air = TransferAir::new();
    let proof = p3_uni_stark::prove(&config, &air, trace, pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    // Pin the same bincode flavor the verifier reads (verifier.rs):
    // bincode 1.3's bare `serialize` is fixint while `options()`
    // defaults to varint, so state fixint explicitly on both sides.
    let bytes = bincode::options()
        .with_fixint_encoding()
        .serialize(&proof)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    if bytes.len() > MAX_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    Ok(bytes)
}

/// Raw trace handed to the B-2/B-3 attack regressions (Gemini
/// red-team, PR #757 Round 9): public inputs plus the full
/// 128-row trace values, built WITHOUT `statement_for_witness`
/// or the prover's carry refusals, so a test can mutate side
/// columns and then run the real `p3_uni_stark::prove` +
/// `verify_stark_proof` against a malicious trace. Test support
/// only; not part of the proving API.
#[doc(hidden)]
pub struct RawTraceForTest {
    pub public_inputs: Vec<Val>,
    pub values: Vec<Val>,
}

/// Build a raw trace for `statement`/`witness` with caller-chosen
/// `limbs` and `carries`, bypassing every witness-level refusal
/// (see `RawTraceForTest`). The only refusals left are the
/// public-input canonicalization inside `build_public_inputs`.
#[doc(hidden)]
pub fn build_raw_trace_for_test(
    network: LedgerNetwork,
    asset: AssetId,
    statement: &PrivateTransferStatement,
    witness: &TransferWitness,
    limbs: [[u32; 4]; 4],
    carries: [u32; 3],
) -> Result<RawTraceForTest, LedgerError> {
    let pi_u32 = build_public_inputs(network, statement)?;
    let public_inputs: Vec<Val> = pi_u32.iter().map(|&x| f(x)).collect();
    let values = build_trace_values(network, asset, witness, limbs, carries);
    Ok(RawTraceForTest { public_inputs, values })
}

/// How a raw-trace proving attempt ended (see
/// `prove_raw_trace_for_test`). The variants are kept distinct
/// on purpose: an earlier revision folded every outcome into
/// `Err(InvalidStarkProof)`, which let the attack regressions
/// pass on *any* panic — an unrelated index panic or config
/// bug looked exactly like an AIR refusal, and in debug builds
/// (where Plonky3's `check_constraints` panics inside `prove`)
/// `verify_stark_proof` was never exercised at all (Gemini
/// red-team B-4, PR #757). Callers must now say which endings
/// they accept and why.
#[doc(hidden)]
pub enum RawProveOutcome {
    /// The prover emitted proof bytes; the caller must still
    /// run them through the real verifier.
    Proved(Vec<u8>),
    /// The prover returned an error (no panic).
    Refused(LedgerError),
    /// The prover panicked; payload rendered for inspection.
    Panicked(String),
}

/// Prove the first `height` rows of a raw trace with the real
/// prover config (see `RawTraceForTest`), reporting *how* it
/// ended instead of masking panics as refusals. In debug
/// builds Plonky3 runs `check_constraints` under
/// `debug_assertions`, so a constraint-violating trace panics
/// there; in release builds the same trace proves and the
/// verifier must reject it. Both endings can be evidence of a
/// refusal — an unrelated panic cannot.
#[doc(hidden)]
pub fn prove_raw_trace_for_test(
    values: &[Val],
    height: usize,
    pi: &[Val],
) -> RawProveOutcome {
    let owned = values.to_vec();
    let pi_owned = pi.to_vec();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        prove_trace_values(owned, height, &pi_owned)
    }));
    match result {
        Ok(Ok(bytes)) => RawProveOutcome::Proved(bytes),
        Ok(Err(e)) => RawProveOutcome::Refused(e),
        Err(payload) => {
            let message = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                String::from("<non-string panic payload>")
            };
            RawProveOutcome::Panicked(message)
        }
    }
}

/// Does this panic payload read as Plonky3's debug constraint
/// check refusing an unsatisfiable trace, rather than an
/// unrelated bug? The attack regressions accept a panic as a
/// refusal only when this holds (B-4); anything else fails the
/// test loudly with the payload in the message.
#[doc(hidden)]
pub fn is_constraint_check_panic(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("constraint") || lower.contains("constraints were not satisfied")
}
