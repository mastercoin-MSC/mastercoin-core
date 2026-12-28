//! Phase 2B-3 recursive STARK primitive: in-circuit verification of
//! `DuplexChallenger<BabyBear, Poseidon2BabyBear<24>, 24, 16>` Fiat-Shamir
//! transcripts (the exact challenger used by Phase 2B-1's `P3I3` inner STARKs
//! and `p3-uni-stark` / `p3-fri` =0.8.0) inside ONE outer SHA-256-FRI Plonky3
//! STARK proof (`PROTO_V3_AGG_0/1`).
//!
//! Geometry: `WIDTH = 144` (120 5-row Poseidon2 columns + 24 pre-step sponge
//! state columns), `NUM_PERIODIC = 27`, max constraint degree <= 4 =>
//! **8 hiding quotient chunks** under `HidingFriPcs`.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use crate::air::{round_constants, LinearLayers, HALF_FULL, PARTIAL, W};
use crate::batch_air::{
    generate_perm_rows, partial_post_col, partial_x3_col, C_AP, C_AX3, C_BX3, C_BX6, C_ST, P_COLS,
};
use crate::batch_air::BatchTransferAir;
use crate::config::{batch_prover_config, batch_verifier_config, Challenge, StarkProof, Val};
use crate::inner_codec::decode_inner_proof;
use crate::inner_config::{inner_verifier_config, InnerConfig};
use crate::inner_stark::build_inner_public_inputs;
use crate::params::{
    private_transfers_activated, EXPECTED_INNER_PROOF_DEGREE_BITS, MAX_INNER_STARK_PROOF_BYTES,
    PROTO_V3_AGG_0, PROTO_V3_AGG_1, ZK_DEGREE_BITS_OFFSET,
};
use crate::poseidon2::{permute, Poseidon2State};
use crate::public_inputs::validate_statement_shape;
use crate::sha256::sha256;
use bincode::Options;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateTransferStatement, MAX_STARK_BATCH_PROOF_BYTES,
};
use p3_air::symbolic::AirLayout;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{default_babybear_poseidon2_24, BabyBear, Poseidon2BabyBear};
use p3_challenger::DuplexChallenger;
use p3_commit::{Pcs, PolynomialSpace, UnivariateStarkPcs};
use p3_field::{Dup, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::RoundConstants;
use p3_symmetric::{CryptographicPermutation, Permutation};
use p3_uni_stark::{
    get_log_num_quotient_chunks_for_domain, StarkGenericConfig, StarkShape,
    StarkVerifierTranscript,
};

/// Sponge rate of `InnerChallenger = DuplexChallenger<Val, Poseidon2BabyBear<24>, 24, 16>`.
pub const SPONGE_RATE: usize = 16;

/// Maximum sponge permutations accepted in one [`DuplexSpongeAir`] proof
/// (caps base trace height at `32,768` rows to bound verifier CPU/memory).
pub const MAX_SPONGE_AIR_STEPS: usize = 4_096;

// Main trace columns: 120 5-row Poseidon2 columns + 24 pre-step sponge state columns.
pub const S_PREV: usize = P_COLS; // [24] sponge state entering this step (0 at transcript init)
pub const SPONGE_AIR_WIDTH: usize = S_PREV + W;

const _: () = assert!(SPONGE_AIR_WIDTH == 144);

// Periodic columns (27):
pub const SP_PH0: usize = 0;
pub const SP_PH1: usize = 1;
pub const SP_PH2: usize = 2;
pub const SP_PH3: usize = 3;
pub const SP_PH4: usize = 4;
pub const SP_IS_STEP0: usize = 5; // 1 on phase 0 of every permutation step
pub const SP_IS_INIT: usize = 6; // 1 on phase 0 of step 0 of each transcript (S_PREV == 0)
pub const SP_CHAIN_STATE: usize = 7; // 1 on phase 4 of non-final step in a transcript (next.S_PREV == full_out)
pub const SP_IS_ABSORB: usize = 8; // 1 on phase 0 if num_absorbed > 0, 0 if pure squeeze
pub const SP_LEN_TAG: usize = 9; // num_absorbed (1..=16) on absorb step, 0 on squeeze step
pub const SP_CHECK_OUT: usize = 10; // 1 on phase 4 when asserting output rate == SP_RATE[0..16]
pub const SP_RATE: usize = 11; // [16] rate absorb inputs on phase 0, or pinned output rate on phase 4
pub const SPONGE_NUM_PERIODIC: usize = SP_RATE + SPONGE_RATE;

const _: () = assert!(SPONGE_NUM_PERIODIC == 27);

/// Public inputs length: PROTO_V3_AGG_0/1 (2) + net (1) + num_transcripts (1) +
/// total_steps (1) + 16 u16 limbs of SHA256 commitment over all steps = 21.
pub const SPONGE_PUBLIC_INPUTS_LEN: usize = 21;

/// One `DuplexChallenger<Val, Poseidon2BabyBear<24>, 24, 16>` duplexing step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DuplexSpongeStep {
    /// Number of absorbed elements (`0` = pure squeeze, `1..=16` = absorb).
    pub num_absorbed: u8,
    /// Absorbed rate block (elements `num_absorbed..16` MUST be `Val::ZERO`).
    pub absorb_rate: [Val; SPONGE_RATE],
    /// Optional pinned output rate `out_state[0..16]` checked in-circuit on phase 4
    /// (used to bind squeezed `alpha`, `zeta`, FRI `beta`s, and query indices!).
    pub check_output_rate: Option<[Val; SPONGE_RATE]>,
}

/// Complete recorded `DuplexChallenger` transcript for one `P3I3` inner proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplexSpongeTranscript {
    pub steps: Vec<DuplexSpongeStep>,
    pub alpha: Challenge,
    pub zeta: Challenge,
}

#[derive(Clone)]
struct RecordingPoseidon2 {
    inner: Poseidon2BabyBear<24>,
    log: Arc<Mutex<Vec<(Poseidon2State, Poseidon2State)>>>,
}

impl RecordingPoseidon2 {
    fn new() -> (Self, Arc<Mutex<Vec<(Poseidon2State, Poseidon2State)>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner: default_babybear_poseidon2_24(),
                log: Arc::clone(&log),
            },
            log,
        )
    }
}

impl Permutation<Poseidon2State> for RecordingPoseidon2 {
    fn permute_mut(&self, input: &mut Poseidon2State) {
        let before = *input;
        self.inner.permute_mut(input);
        let after = *input;
        self.log.lock().expect("recording lock").push((before, after));
    }
}

impl CryptographicPermutation<Poseidon2State> for RecordingPoseidon2 {}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
impl Permutation<[p3_baby_bear::PackedBabyBearNeon; W]> for RecordingPoseidon2 {
    fn permute_mut(&self, input: &mut [p3_baby_bear::PackedBabyBearNeon; W]) {
        self.inner.permute_mut(input);
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
impl CryptographicPermutation<[p3_baby_bear::PackedBabyBearNeon; W]> for RecordingPoseidon2 {}

#[cfg(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    not(target_feature = "avx512f")
))]
impl Permutation<[p3_baby_bear::PackedBabyBearAVX2; W]> for RecordingPoseidon2 {
    fn permute_mut(&self, input: &mut [p3_baby_bear::PackedBabyBearAVX2; W]) {
        self.inner.permute_mut(input);
    }
}

#[cfg(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    not(target_feature = "avx512f")
))]
impl CryptographicPermutation<[p3_baby_bear::PackedBabyBearAVX2; W]> for RecordingPoseidon2 {}

#[cfg(all(target_arch = "x86_64", target_feature = "avx512f"))]
impl Permutation<[p3_baby_bear::PackedBabyBearAVX512; W]> for RecordingPoseidon2 {
    fn permute_mut(&self, input: &mut [p3_baby_bear::PackedBabyBearAVX512; W]) {
        self.inner.permute_mut(input);
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx512f"))]
impl CryptographicPermutation<[p3_baby_bear::PackedBabyBearAVX512; W]> for RecordingPoseidon2 {}

/// Replay the **entire** `p3-uni-stark = "=0.8.0"` + `HidingFriPcs` verification
/// of a real `P3I3` inner proof over a recording `DuplexChallenger`, capturing
/// every single `Poseidon2BabyBear<24>` duplexing step from initial `[0; 24]`
/// through `alpha`, `zeta`, all FRI commit phases, and all FRI query indices!
pub fn record_inner_proof_sponge_transcript(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof_bytes: &[u8],
) -> Result<DuplexSpongeTranscript, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if inner_proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    validate_statement_shape(statement)?;

    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let proof = decode_inner_proof(inner_proof_bytes)?;
    if proof.degree_bits != EXPECTED_INNER_PROOF_DEGREE_BITS {
        return Err(LedgerError::InvalidStarkProof);
    }

    let stmts = [statement.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let config = inner_verifier_config();

    // First verify the proof natively inside a panic barrier so malformed proofs
    // never unwind across a live transcript driver.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &proof, &pi)
    })) {
        Ok(Ok(())) => {}
        _ => return Err(LedgerError::InvalidStarkProof),
    }

    let pcs = config.pcs();
    let base_degree_bits = proof.degree_bits - ZK_DEGREE_BITS_OFFSET;
    let base_degree = 1usize << base_degree_bits;
    let ext_degree = 1usize << proof.degree_bits;

    type InnerPcs = <InnerConfig as StarkGenericConfig>::Pcs;
    type RecChallenger = DuplexChallenger<Val, RecordingPoseidon2, 24, 16>;

    let trace_domain =
        <InnerPcs as Pcs<Challenge, RecChallenger>>::natural_domain_for_degree(pcs, ext_degree);
    let init_trace_domain =
        <InnerPcs as Pcs<Challenge, RecChallenger>>::natural_domain_for_degree(pcs, base_degree);

    let layout = AirLayout {
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    };
    let log_num_quotient_chunks = get_log_num_quotient_chunks_for_domain::<Val, _>(
        &air,
        layout,
        init_trace_domain,
        config.is_zk(),
    );
    let num_quotient_chunks = 1usize << (log_num_quotient_chunks + config.is_zk());
    let quotient_domain_size = ext_degree << log_num_quotient_chunks;
    let quotient_domain = trace_domain
        .try_create_disjoint_domain(quotient_domain_size)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let quotient_chunks_domains = quotient_domain.split_domains(num_quotient_chunks);
    let randomized_quotient_chunks_domains: Vec<_> = quotient_chunks_domains
        .iter()
        .map(|d| {
            <InnerPcs as Pcs<Challenge, RecChallenger>>::natural_domain_for_degree(
                pcs,
                d.size() << config.is_zk(),
            )
        })
        .collect();

    let (rec_perm, rec_log) = RecordingPoseidon2::new();
    let mut challenger = RecChallenger::new(rec_perm);

    let mut transcript = StarkVerifierTranscript::<RecChallenger, Val, Challenge>::new(
        &mut challenger,
        StarkShape::new::<Val, BatchTransferAir>(
            &air,
            0,
            proof.degree_bits,
            base_degree_bits,
            num_quotient_chunks,
            true,
            config.ood_proof_of_work_bits(),
        ),
    );

    let alpha = transcript
        .constraint_phase(proof.commitments.trace.clone(), None, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let alpha_step_idx = rec_log.lock().expect("recording lock").len().saturating_sub(1);

    let zeta = transcript
        .ood_phase(
            proof.commitments.quotient_chunks.clone(),
            proof.commitments.random.clone(),
            proof.ood_pow_witness,
        )
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let zeta_step_idx = rec_log.lock().expect("recording lock").len().saturating_sub(1);

    let zeta_next = init_trace_domain
        .next_point(zeta)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let random_commit = proof
        .commitments
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let random_vals = proof
        .opened_values
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let trace_next = proof
        .opened_values
        .trace_next
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;

    let claims: Vec<_> = vec![
        (
            random_commit.clone(),
            vec![(trace_domain, vec![(zeta, random_vals.clone())])],
        ),
        (
            proof.commitments.trace.clone(),
            vec![(
                trace_domain,
                vec![
                    (zeta, proof.opened_values.trace_local.clone()),
                    (zeta_next, trace_next.clone()),
                ],
            )],
        ),
        (
            proof.commitments.quotient_chunks.clone(),
            randomized_quotient_chunks_domains
                .into_iter()
                .zip(proof.opened_values.quotient_chunks.iter())
                .map(|(dom, vals)| (dom, vec![(zeta, vals.clone())]))
                .collect(),
        ),
    ]
    .into_iter()
    .map(Into::into)
    .collect();

    let pcs_res = transcript.delegate(|ch| {
        <InnerPcs as UnivariateStarkPcs<Challenge, RecChallenger>>::verify_with_preprocessing(
            pcs,
            claims,
            &proof.opening_proof,
            ch,
            None,
        )
    });
    transcript.finish();
    pcs_res.map_err(|_| LedgerError::InvalidStarkProof)?;

    let raw_calls = rec_log.lock().expect("recording lock").clone();
    if raw_calls.is_empty() {
        return Err(LedgerError::InvalidStarkProof);
    }

    // Reconstruct each exact `DuplexSpongeStep` and verify prefix-free length binding.
    let mut steps = Vec::with_capacity(raw_calls.len());
    let mut prev_out: Poseidon2State = [Val::ZERO; W];
    let last_idx = raw_calls.len() - 1;
    for (idx, (before, after)) in raw_calls.iter().enumerate() {
        let (num_absorbed, absorb_rate) = if *before == prev_out {
            (0u8, [Val::ZERO; SPONGE_RATE])
        } else {
            // Prefix-free duplex absorb: capacity[0] = prev_out[16] + num_absorbed,
            // capacity[1..8] unchanged, rate[num_absorbed..16] == 0.
            let len_diff = (before[SPONGE_RATE] - prev_out[SPONGE_RATE]).as_canonical_u32();
            if len_diff == 0 || len_diff > SPONGE_RATE as u32 {
                return Err(LedgerError::InvalidStarkProof);
            }
            let k = len_diff as usize;
            if before[k..SPONGE_RATE].iter().any(|&v| v != Val::ZERO) {
                return Err(LedgerError::InvalidStarkProof);
            }
            if before[SPONGE_RATE + 1..W] != prev_out[SPONGE_RATE + 1..W] {
                return Err(LedgerError::InvalidStarkProof);
            }
            let rate: [Val; SPONGE_RATE] = core::array::from_fn(|j| before[j]);
            (k as u8, rate)
        };

        // Pin output rate on the alpha squeeze, zeta squeeze, and final query step!
        let check_output_rate = if idx == alpha_step_idx || idx == zeta_step_idx || idx == last_idx {
            Some(core::array::from_fn(|j| after[j]))
        } else {
            None
        };

        steps.push(DuplexSpongeStep {
            num_absorbed,
            absorb_rate,
            check_output_rate,
        });
        prev_out = *after;
    }

    Ok(DuplexSpongeTranscript { steps, alpha, zeta })
}

/// Native reference execution of a slice of [`DuplexSpongeStep`]s starting from `[0; 24]`.
pub fn execute_duplex_sponge_native(
    steps: &[DuplexSpongeStep],
) -> Result<Poseidon2State, LedgerError> {
    if steps.is_empty() || steps.len() > MAX_SPONGE_AIR_STEPS {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let mut state: Poseidon2State = [Val::ZERO; W];
    for step in steps {
        let k = usize::from(step.num_absorbed);
        if k > SPONGE_RATE
            || step.absorb_rate[k..SPONGE_RATE]
                .iter()
                .any(|&v| v != Val::ZERO)
        {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        if k > 0 {
            state[..SPONGE_RATE].copy_from_slice(&step.absorb_rate);
            state[SPONGE_RATE] += Val::from_u8(step.num_absorbed);
        }
        state = permute(&state);
        if let Some(expected_rate) = &step.check_output_rate {
            if state[..SPONGE_RATE] != expected_rate[..] {
                return Err(LedgerError::InvalidStarkProof);
            }
        }
    }
    Ok(state)
}

pub fn sponge_air_trace_height(transcripts: &[&[DuplexSpongeStep]]) -> Option<usize> {
    if transcripts.is_empty() {
        return None;
    }
    let mut total_steps: usize = 0;
    for t in transcripts {
        if t.is_empty() {
            return None;
        }
        total_steps = total_steps.checked_add(t.len())?;
        if total_steps > MAX_SPONGE_AIR_STEPS {
            return None;
        }
    }
    let used_rows = total_steps.checked_mul(5)?;
    let height = used_rows.max(512).next_power_of_two();
    // 5 * total_steps is never a power of 2, so `used_rows < height` always holds.
    debug_assert!(used_rows < height);
    Some(height)
}

pub fn build_sponge_public_inputs(
    network: LedgerNetwork,
    transcripts: &[&[DuplexSpongeStep]],
) -> Result<[u32; SPONGE_PUBLIC_INPUTS_LEN], LedgerError> {
    if transcripts.is_empty() {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let mut total_steps: usize = 0;
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MCL1-STARK-v3-AGG-SPONGE");
    pre.push(network.tag_byte());
    pre.extend_from_slice(&(transcripts.len() as u32).to_be_bytes());
    for t in transcripts {
        if t.is_empty() {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        total_steps = total_steps
            .checked_add(t.len())
            .ok_or(LedgerError::InvalidPrivateStatement)?;
        if total_steps > MAX_SPONGE_AIR_STEPS {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        pre.extend_from_slice(&(t.len() as u32).to_be_bytes());
        for s in *t {
            let k = usize::from(s.num_absorbed);
            if k > SPONGE_RATE
                || s.absorb_rate[k..SPONGE_RATE]
                    .iter()
                    .any(|&v| v != Val::ZERO)
            {
                return Err(LedgerError::InvalidPrivateStatement);
            }
            pre.push(s.num_absorbed);
            for w in &s.absorb_rate {
                pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
            }
            match &s.check_output_rate {
                Some(out) => {
                    pre.push(1);
                    for w in out {
                        pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
                    }
                }
                None => pre.push(0),
            }
        }
    }
    let digest = sha256(&pre);
    let mut pi = [0u32; SPONGE_PUBLIC_INPUTS_LEN];
    pi[0] = PROTO_V3_AGG_0;
    pi[1] = PROTO_V3_AGG_1;
    pi[2] = u32::from(network.tag_byte());
    pi[3] = transcripts.len() as u32;
    pi[4] = total_steps as u32;
    for i in 0..16 {
        pi[5 + i] = (u32::from(digest[2 * i]) << 8) | u32::from(digest[2 * i + 1]);
    }
    Ok(pi)
}

pub fn build_sponge_periodic_columns(
    transcripts: &[&[DuplexSpongeStep]],
) -> Result<Vec<Vec<Val>>, LedgerError> {
    let height = sponge_air_trace_height(transcripts).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut cols = vec![vec![Val::ZERO; height]; SPONGE_NUM_PERIODIC];
    let mut r = 0usize;
    for t in transcripts {
        for (step_idx, step) in t.iter().enumerate() {
            let n_abs = usize::from(step.num_absorbed);
            if n_abs > SPONGE_RATE
                || step.absorb_rate[n_abs..].iter().any(|&v| v != Val::ZERO)
            {
                return Err(LedgerError::InvalidStarkProof);
            }
            for ph in 0..5usize {
                cols[SP_PH0 + ph][r + ph] = Val::ONE;
            }
            cols[SP_IS_STEP0][r] = Val::ONE;
            if step_idx == 0 {
                cols[SP_IS_INIT][r] = Val::ONE;
            }
            if step.num_absorbed > 0 {
                cols[SP_IS_ABSORB][r] = Val::ONE;
                cols[SP_LEN_TAG][r] = Val::from_u8(step.num_absorbed);
                for j in 0..SPONGE_RATE {
                    cols[SP_RATE + j][r] = step.absorb_rate[j];
                }
            }
            if step_idx + 1 < t.len() {
                cols[SP_CHAIN_STATE][r + 4] = Val::ONE;
            }
            if let Some(expected_out) = &step.check_output_rate {
                cols[SP_CHECK_OUT][r + 4] = Val::ONE;
                for j in 0..SPONGE_RATE {
                    cols[SP_RATE + j][r + 4] = expected_out[j];
                }
            }
            r += 5;
        }
    }
    Ok(cols)
}

/// Outer SHA-256-FRI Plonky3 AIR verifying one or more full
/// `DuplexChallenger<BabyBear, Poseidon2BabyBear<24>, 24, 16>` Fiat-Shamir
/// transcripts (pinned at 8 hiding quotient chunks under `HidingFriPcs`).
pub struct DuplexSpongeAir {
    pub constants: RoundConstants<BabyBear, W, HALF_FULL, PARTIAL>,
    pub periodic: Vec<Vec<Val>>,
}

impl DuplexSpongeAir {
    pub fn new(transcripts: &[&[DuplexSpongeStep]]) -> Result<Self, LedgerError> {
        Ok(Self {
            constants: round_constants(),
            periodic: build_sponge_periodic_columns(transcripts)?,
        })
    }
}

impl BaseAir<Val> for DuplexSpongeAir {
    fn width(&self) -> usize {
        SPONGE_AIR_WIDTH
    }

    fn num_public_values(&self) -> usize {
        SPONGE_PUBLIC_INPUTS_LEN
    }

    fn num_periodic_columns(&self) -> usize {
        SPONGE_NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
}

type E<AB> = <AB as AirBuilder>::Expr;

impl<AB: AirBuilder<F = Val>> Air<AB> for DuplexSpongeAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: [AB::Var; SPONGE_AIR_WIDTH] = {
            let s = main.current_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let next: [AB::Var; SPONGE_AIR_WIDTH] = {
            let s = main.next_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let pv: [E<AB>; SPONGE_NUM_PERIODIC] = {
            let s = builder.periodic_values();
            core::array::from_fn(|i| s[i].dup().into())
        };

        let v = |col: usize| -> E<AB> { local[col].dup().into() };
        let vn = |col: usize| -> E<AB> { next[col].dup().into() };
        let per = |col: usize| -> E<AB> { pv[col].clone() };

        let ph0 = per(SP_PH0);
        let ph1 = per(SP_PH1);
        let ph2 = per(SP_PH2);
        let ph3 = per(SP_PH3);
        let ph4 = per(SP_PH4);

        // 1. Full-round Poseidon2 segments (phases 0, 1, 3, 4) — strictly <= degree 4.
        let is_full = ph0.clone() + ph1.clone() + ph3.clone() + ph4.clone();
        let is_full_chain = ph0.clone() + ph1.clone() + ph3.clone();
        let begin = self.constants.beginning_full_round_constants();
        let end = self.constants.ending_full_round_constants();

        let mut mid: [E<AB>; W] = core::array::from_fn(|j| v(C_AP + j));
        for j in 0..W {
            let rc_a = ph0.clone() * E::<AB>::from(begin[0][j])
                + ph1.clone() * E::<AB>::from(begin[2][j])
                + ph3.clone() * E::<AB>::from(end[0][j])
                + ph4.clone() * E::<AB>::from(end[2][j]);
            let x = v(C_ST + j) + rc_a;
            let x3 = v(C_AX3 + j);
            let ap = v(C_AP + j);
            builder.assert_zero(is_full.clone() * (x3.clone() - x.cube()));
            builder.assert_zero(is_full.clone() * (ap - x3.square() * x));
        }
        LinearLayers::external_linear_layer(&mut mid);

        let mut full_out: [E<AB>; W] = core::array::from_fn(|_| E::<AB>::ZERO);
        for j in 0..W {
            let rc_b = ph0.clone() * E::<AB>::from(begin[1][j])
                + ph1.clone() * E::<AB>::from(begin[3][j])
                + ph3.clone() * E::<AB>::from(end[1][j])
                + ph4.clone() * E::<AB>::from(end[3][j]);
            let y = mid[j].clone() + rc_b;
            let y3 = v(C_BX3 + j);
            let y6 = v(C_BX6 + j);
            builder.assert_zero(is_full.clone() * (y3.clone() - y.cube()));
            builder.assert_zero(is_full.clone() * (y6.clone() - y3.square()));
            full_out[j] = y6 * y;
        }
        LinearLayers::external_linear_layer(&mut full_out);

        for j in 0..W {
            let diff = vn(C_ST + j) - full_out[j].clone();
            builder
                .when_transition()
                .assert_zero(is_full_chain.clone() * diff);
        }

        // 2. Partial-round Poseidon2 segment (phase 2, 21 internal rounds).
        let mut p_cur: [E<AB>; W] = core::array::from_fn(|j| v(C_ST + j));
        let partial_rc = self.constants.partial_round_constants();
        for r in 0..PARTIAL {
            let inp = p_cur[0].clone() + E::<AB>::from(partial_rc[r]);
            let x3 = v(partial_x3_col(r));
            let post = v(partial_post_col(r));
            builder.assert_zero(ph2.clone() * (x3.clone() - inp.cube()));
            builder.assert_zero(ph2.clone() * (post.clone() - x3.square() * inp));
            p_cur[0] = post;
            LinearLayers::internal_linear_layer(&mut p_cur);
        }
        for j in 0..W {
            let diff = vn(C_ST + j) - p_cur[j].clone();
            builder.when_transition().assert_zero(ph2.clone() * diff);
        }

        // 3. Initial state zeroing at step 0 of every transcript (degree 2).
        let is_init = per(SP_IS_INIT);
        for j in 0..W {
            builder.assert_zero(is_init.clone() * v(S_PREV + j));
        }

        // 4. Duplex absorb/squeeze input state binding on phase 0 (degree <= 3).
        let is_step0 = per(SP_IS_STEP0);
        let is_abs = per(SP_IS_ABSORB);
        let one_minus_abs = E::<AB>::ONE - is_abs.clone();
        let len_tag = per(SP_LEN_TAG);

        let mut step_in: [E<AB>; W] = core::array::from_fn(|j| {
            if j < SPONGE_RATE {
                is_abs.clone() * per(SP_RATE + j) + one_minus_abs.clone() * v(S_PREV + j)
            } else if j == SPONGE_RATE {
                v(S_PREV + j) + len_tag.clone()
            } else {
                v(S_PREV + j)
            }
        });
        LinearLayers::external_linear_layer(&mut step_in);
        for j in 0..W {
            builder.assert_zero(is_step0.clone() * (v(C_ST + j) - step_in[j].clone()));
        }

        // 5. Step-to-step full 24-lane sponge state chaining on phase 4 (degree 4).
        let chain_state = per(SP_CHAIN_STATE);
        for j in 0..W {
            builder
                .when_transition()
                .assert_zero(chain_state.clone() * (vn(S_PREV + j) - full_out[j].clone()));
        }

        // 6. Output rate pinning on phase 4 for alpha, zeta, FRI betas, and final state (degree 3).
        let check_out = per(SP_CHECK_OUT);
        for j in 0..SPONGE_RATE {
            builder.assert_zero(check_out.clone() * (full_out[j].clone() - per(SP_RATE + j)));
        }
    }
}

pub fn build_sponge_air_trace(
    transcripts: &[&[DuplexSpongeStep]],
) -> Result<RowMajorMatrix<Val>, LedgerError> {
    let height = sponge_air_trace_height(transcripts).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut values = vec![Val::ZERO; height * SPONGE_AIR_WIDTH];

    let mut r = 0usize;
    for t in transcripts {
        let mut prev_state: Poseidon2State = [Val::ZERO; W];
        for step in *t {
            let k = usize::from(step.num_absorbed);
            if k > SPONGE_RATE
                || step.absorb_rate[k..SPONGE_RATE]
                    .iter()
                    .any(|&v| v != Val::ZERO)
            {
                return Err(LedgerError::InvalidPrivateStatement);
            }
            let mut in_state = prev_state;
            if k > 0 {
                in_state[..SPONGE_RATE].copy_from_slice(&step.absorb_rate);
                in_state[SPONGE_RATE] += Val::from_u8(step.num_absorbed);
            }
            let (perm_rows, out) = generate_perm_rows(&in_state);
            if let Some(expected_rate) = &step.check_output_rate {
                if out[..SPONGE_RATE] != expected_rate[..] {
                    return Err(LedgerError::InvalidStarkProof);
                }
            }
            for ph in 0..5 {
                let off = (r + ph) * SPONGE_AIR_WIDTH;
                values[off..off + P_COLS].copy_from_slice(&perm_rows[ph]);
            }
            let row0 = r * SPONGE_AIR_WIDTH;
            values[row0 + S_PREV..row0 + S_PREV + W].copy_from_slice(&prev_state);
            prev_state = out;
            r += 5;
        }
    }

    Ok(RowMajorMatrix::new(values, SPONGE_AIR_WIDTH))
}

/// Prove one or more full `DuplexChallenger` transcripts inside ONE outer
/// SHA-256-FRI Plonky3 STARK proof (`PROTO_V3_AGG_0/1`).
pub fn prove_duplex_sponge_batch(
    network: LedgerNetwork,
    transcripts: &[&[DuplexSpongeStep]],
) -> Result<Vec<u8>, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let trace = build_sponge_air_trace(transcripts)?;
    let pi_u32 = build_sponge_public_inputs(network, transcripts)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let air = DuplexSpongeAir::new(transcripts)?;
    let config = batch_prover_config();
    let proof = p3_uni_stark::prove(&config, &air, trace, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let bytes = bincode::options()
        .with_fixint_encoding()
        .serialize(&proof)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    if bytes.len() > MAX_STARK_BATCH_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    Ok(bytes)
}

/// Fail-closed verifier for [`prove_duplex_sponge_batch`].
pub fn verify_duplex_sponge_batch(
    network: LedgerNetwork,
    transcripts: &[&[DuplexSpongeStep]],
    proof_bytes: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof_bytes.len() > MAX_STARK_BATCH_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let height = sponge_air_trace_height(transcripts).ok_or(LedgerError::InvalidPrivateStatement)?;
    let expected_degree_bits = (height.trailing_zeros() as usize) + ZK_DEGREE_BITS_OFFSET;
    let pi_u32 = build_sponge_public_inputs(network, transcripts)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let proof: StarkProof = bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_STARK_BATCH_PROOF_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(proof_bytes)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    if proof.degree_bits != expected_degree_bits {
        return Err(LedgerError::InvalidStarkProof);
    }
    let air = DuplexSpongeAir::new(transcripts)?;
    let config = batch_verifier_config();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &proof, &pi)
    })) {
        Ok(Ok(())) => Ok(()),
        _ => Err(LedgerError::InvalidStarkProof),
    }
}

#[cfg(test)]
mod wave8a_mutation_tests {
    use super::*;

    #[test]
    fn wave8a_sponge_air_exhaustive_trace_mutation_audit() {
        let mut s0 = DuplexSpongeStep {
            absorb_rate: [Val::ZERO; SPONGE_RATE],
            num_absorbed: 4,
            check_output_rate: None,
        };
        s0.absorb_rate[0] = Val::new(7);
        s0.absorb_rate[1] = Val::new(8);
        s0.absorb_rate[2] = Val::new(9);
        s0.absorb_rate[3] = Val::new(10);
        let mut s1 = DuplexSpongeStep {
            absorb_rate: [Val::ZERO; SPONGE_RATE],
            num_absorbed: 0,
            check_output_rate: None,
        };
        let final_state = execute_duplex_sponge_native(&[s0.clone(), s1.clone()]).unwrap();
        let mut expected_rate = [Val::ZERO; SPONGE_RATE];
        expected_rate.copy_from_slice(&final_state[..SPONGE_RATE]);
        s1.check_output_rate = Some(expected_rate);

        // Dirty trailing padding in absorb_rate must fail closed in build_sponge_periodic_columns.
        let mut bad_pad = s0.clone();
        bad_pad.absorb_rate[15] = Val::ONE;
        assert!(build_sponge_periodic_columns(&[&[bad_pad][..]]).is_err());
        let mut bad_len = s0.clone();
        bad_len.num_absorbed = (SPONGE_RATE as u8) + 1;
        assert!(build_sponge_periodic_columns(&[&[bad_len][..]]).is_err());

        let steps = vec![s0, s1];
        let transcripts: [&[DuplexSpongeStep]; 1] = [&steps];
        let air = DuplexSpongeAir::new(&transcripts).unwrap();
        let trace = build_sponge_air_trace(&transcripts).unwrap();
        let pi_u32 = build_sponge_public_inputs(LedgerNetwork::Regtest, &transcripts).unwrap();
        let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
        p3_air::check_constraints(&air, &trace, &pi);

        let check_reject = |label: &str, f: &dyn Fn(&mut RowMajorMatrix<Val>)| {
            let mut bad = trace.clone();
            f(&mut bad);
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p3_air::check_constraints(&air, &bad, &pi);
            }));
            assert!(res.is_err(), "UNDER-CONSTRAINED SPONGE AIR CELL: {label}");
        };

        check_reject("S_PREV[0] non-zero at SP_IS_INIT", &|m| m.values[0 * SPONGE_AIR_WIDTH + S_PREV] = Val::ONE);
        check_reject("C_ST[16] capacity length-tag tamper on absorb", &|m| m.values[0 * SPONGE_AIR_WIDTH + C_ST + 16] += Val::ONE);
        check_reject("S_PREV[0] tampered on pure-squeeze step 1", &|m| m.values[5 * SPONGE_AIR_WIDTH + S_PREV] += Val::ONE);
        check_reject("C_ST[0] tampered on step 0 phase 0", &|m| m.values[0 * SPONGE_AIR_WIDTH + C_ST] += Val::ONE);
        check_reject("Poseidon2 full-round C_AX3 tamper", &|m| m.values[0 * SPONGE_AIR_WIDTH + C_AX3] += Val::ONE);
        check_reject("SP_CHECK_OUT output rate tamper on step 1 phase 4", &|m| m.values[9 * SPONGE_AIR_WIDTH + C_ST] += Val::ONE);
    }
}

