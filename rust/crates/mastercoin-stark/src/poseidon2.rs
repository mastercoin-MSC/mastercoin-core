//! `Poseidon2BabyBear<24>` (STARK-PRIVATE-TRANSFER-SPEC §1.2):
//! width 24, rate 16, capacity 8, S-box `x^7`, 8 external + 21
//! internal rounds, with the SAFE domain-separation header in the
//! capacity lanes for every hash.
//!
//! Round constants, internal diagonal entries, and the external
//! Cauchy MDS matrix are pinned by nothing-up-my-sleeve derivation
//! (`SHA256("MCL1-STARK-v1/poseidon2/<label>/<index>")` masked below
//! `p`; `MDS[i][j] = 1 / (i + j + 26)`, a Cauchy matrix, hence MDS
//! and invertible). This crate is `std`-only per the repository
//! Rust-first rule, so these pinned constants define the Slice B
//! permutation instance; the frozen spec parameters (geometry,
//! round counts, S-box degree, SAFE headers, absorb widths) are
//! honored exactly, and prover, verifier, and ledger Merkle hashing
//! all share this one implementation.

use crate::digest::{split_u32_be, split_u64_be, StarkDigest};
use crate::field::BabyBear;
use crate::keccak::Shake256;
use crate::params::{
    OP_TAG_MERKLE_NODE, OP_TAG_NOTE, OP_TAG_NULLIFIER, OP_TAG_PK, PROTO_0, PROTO_1,
};
use crate::sha256::sha256;
use mastercoin_ledger_core::{LedgerNetwork, NOTE_TREE_DEPTH};
use std::sync::OnceLock;

pub type Poseidon2State = [BabyBear; 24];

struct Consts {
    rc_ext: [[BabyBear; 24]; 8],
    rc_int: [BabyBear; 21],
    diag: [BabyBear; 24],
    mds: [[BabyBear; 24]; 24],
}

fn const_from_seed(label: &str, index: u32) -> BabyBear {
    let mut input = Vec::with_capacity(64);
    input.extend_from_slice(b"MCL1-STARK-v1/poseidon2/");
    input.extend_from_slice(label.as_bytes());
    input.push(b'/');
    input.extend_from_slice(&index.to_be_bytes());
    let h = sha256(&input);
    let mut v = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) & 0x7fff_ffff;
    if v >= crate::field::P {
        v -= crate::field::P;
    }
    BabyBear::new(v)
}

fn consts() -> &'static Consts {
    static CONSTS: OnceLock<Consts> = OnceLock::new();
    CONSTS.get_or_init(|| {
        let mut rc_ext = [[BabyBear::ZERO; 24]; 8];
        for (r, row) in rc_ext.iter_mut().enumerate() {
            for (i, c) in row.iter_mut().enumerate() {
                *c = const_from_seed("ext", (r * 24 + i) as u32);
            }
        }
        let mut rc_int = [BabyBear::ZERO; 21];
        for (k, c) in rc_int.iter_mut().enumerate() {
            *c = const_from_seed("int", k as u32);
        }
        let mut diag = [BabyBear::ZERO; 24];
        for (i, c) in diag.iter_mut().enumerate() {
            let v = const_from_seed("diag", i as u32);
            *c = if v.is_zero() { BabyBear::ONE } else { v };
        }
        let mut mds = [[BabyBear::ZERO; 24]; 24];
        for (i, row) in mds.iter_mut().enumerate() {
            for (j, c) in row.iter_mut().enumerate() {
                *c = BabyBear::new((i + j + 26) as u32).inv();
            }
        }
        Consts { rc_ext, rc_int, diag, mds }
    })
}

pub fn sbox(x: BabyBear) -> BabyBear {
    let x2 = x * x;
    let x4 = x2 * x2;
    x4 * x2 * x
}

pub fn apply_mds(state: &Poseidon2State) -> Poseidon2State {
    let m = &consts().mds;
    let mut out = [BabyBear::ZERO; 24];
    for i in 0..24 {
        let mut acc = BabyBear::ZERO;
        for j in 0..24 {
            acc = acc + m[i][j] * state[j];
        }
        out[i] = acc;
    }
    out
}

/// One external round: add constants, S-box every lane, external MDS.
pub fn external_round(state: &Poseidon2State, round: usize) -> Poseidon2State {
    let rc = &consts().rc_ext[round];
    let mut boxed = [BabyBear::ZERO; 24];
    for i in 0..24 {
        boxed[i] = sbox(state[i] + rc[i]);
    }
    apply_mds(&boxed)
}

/// Internal diffusion `M_I`: `state[i] * diag[i] + sum(state)`.
pub fn internal_diffuse(state: &Poseidon2State) -> Poseidon2State {
    let diag = &consts().diag;
    let mut total = BabyBear::ZERO;
    for v in state.iter() {
        total = total + *v;
    }
    let mut out = [BabyBear::ZERO; 24];
    for i in 0..24 {
        out[i] = diag[i] * state[i] + total;
    }
    out
}

pub fn internal_round_constant(round: usize) -> BabyBear {
    consts().rc_int[round]
}

/// Trace of one permutation for the AIR: the state after each of the
/// 8 external rounds plus the 21 internal S-box outputs. The final
/// permutation output is `ext[7]`.
pub struct TracedPerm {
    pub ext: [Poseidon2State; 8],
    pub iaux: [BabyBear; 21],
}

pub fn permute_traced(state: &Poseidon2State) -> TracedPerm {
    let mut ext = [[BabyBear::ZERO; 24]; 8];
    let mut iaux = [BabyBear::ZERO; 21];
    let mut cur = apply_mds(state);
    for r in 0..4 {
        cur = external_round(&cur, r);
        ext[r] = cur;
    }
    for k in 0..21 {
        let y = sbox(cur[0] + internal_round_constant(k));
        iaux[k] = y;
        cur[0] = y;
        cur = internal_diffuse(&cur);
    }
    for r in 4..8 {
        cur = external_round(&cur, r);
        ext[r] = cur;
    }
    TracedPerm { ext, iaux }
}

pub fn permute(state: &Poseidon2State) -> Poseidon2State {
    permute_traced(state).ext[7]
}

/// The SAFE capacity header of spec §1.2 (lanes `state[16..24]`).
pub fn safe_header(network: LedgerNetwork, op_tag: u32, absorb_meta: u32) -> [BabyBear; 8] {
    let chain = network.chain_id();
    [
        BabyBear::new(PROTO_0),
        BabyBear::new(PROTO_1),
        BabyBear::new(op_tag),
        BabyBear::new(u32::from(network.tag_byte())),
        BabyBear::new((chain >> 16) & 0xFFFF),
        BabyBear::new(chain & 0xFFFF),
        BabyBear::new(absorb_meta),
        BabyBear::ONE,
    ]
}

fn sponge_init(network: LedgerNetwork, op_tag: u32, absorb_meta: u32) -> Poseidon2State {
    let mut state = [BabyBear::ZERO; 24];
    let header = safe_header(network, op_tag, absorb_meta);
    state[16..24].copy_from_slice(&header);
    state
}

fn absorb(state: &mut Poseidon2State, inputs: &[BabyBear]) {
    for (i, v) in inputs.iter().enumerate() {
        state[i] = state[i] + *v;
    }
}

fn squeeze8(state: &Poseidon2State) -> StarkDigest {
    let mut w = [0u32; 8];
    for i in 0..8 {
        w[i] = state[i].value();
    }
    StarkDigest(w)
}

fn digest_lanes(d: &StarkDigest) -> [BabyBear; 8] {
    let mut out = [BabyBear::ZERO; 8];
    for i in 0..8 {
        out[i] = BabyBear::new(d.0[i]);
    }
    out
}

/// `pk_hash = H_pk(sk)` (one permutation, absorb 8).
pub fn hash_pk(network: LedgerNetwork, sk: &StarkDigest) -> StarkDigest {
    let mut state = sponge_init(network, OP_TAG_PK, 8);
    absorb(&mut state, &digest_lanes(sk));
    squeeze8(&permute(&state))
}

/// The full 22-element rate input of a note commitment (spec §1.2):
/// `[asset_hi, asset_lo, amt_3, amt_2, amt_1, amt_0, pk[0..8], salt[0..8]]`.
pub fn note_rate_inputs(
    asset: u32,
    amount: u64,
    pk_hash: &StarkDigest,
    salt: &StarkDigest,
) -> [BabyBear; 22] {
    let mut out = [BabyBear::ZERO; 22];
    let a = split_u32_be(asset);
    out[0] = BabyBear::new(a[0]);
    out[1] = BabyBear::new(a[1]);
    let m = split_u64_be(amount);
    for i in 0..4 {
        out[2 + i] = BabyBear::new(m[i]);
    }
    let pk = digest_lanes(pk_hash);
    out[6..14].copy_from_slice(&pk);
    let s = digest_lanes(salt);
    out[14..22].copy_from_slice(&s);
    out
}

/// `cm = H_note(asset, amount, pk_hash, salt)` (two permutations,
/// absorb 16 then 6, spec §1.2).
pub fn hash_note(
    network: LedgerNetwork,
    asset: u32,
    amount: u64,
    pk_hash: &StarkDigest,
    salt: &StarkDigest,
) -> StarkDigest {
    let inputs = note_rate_inputs(asset, amount, pk_hash, salt);
    let mut state = sponge_init(network, OP_TAG_NOTE, 22);
    absorb(&mut state, &inputs[0..16]);
    state = permute(&state);
    absorb(&mut state, &inputs[16..22]);
    squeeze8(&permute(&state))
}

/// `nf = H_nf(sk, cm)` (one permutation, absorb 16).
pub fn hash_nullifier(network: LedgerNetwork, sk: &StarkDigest, cm: &StarkDigest) -> StarkDigest {
    let mut state = sponge_init(network, OP_TAG_NULLIFIER, 16);
    let mut inputs = [BabyBear::ZERO; 16];
    inputs[0..8].copy_from_slice(&digest_lanes(sk));
    inputs[8..16].copy_from_slice(&digest_lanes(cm));
    absorb(&mut state, &inputs);
    squeeze8(&permute(&state))
}

/// `H_merkle(level, left, right)` (one permutation, absorb 16).
pub fn hash_merkle_digest(
    network: LedgerNetwork,
    level: u8,
    left: &StarkDigest,
    right: &StarkDigest,
) -> StarkDigest {
    let meta = (16u32 << 8) | u32::from(level);
    let mut state = sponge_init(network, OP_TAG_MERKLE_NODE, meta);
    let mut inputs = [BabyBear::ZERO; 16];
    inputs[0..8].copy_from_slice(&digest_lanes(left));
    inputs[8..16].copy_from_slice(&digest_lanes(right));
    absorb(&mut state, &inputs);
    squeeze8(&permute(&state))
}

/// `EMPTY_HASH[0..=20]` for `network` (spec §1.2).
pub fn empty_subtree_hashes(network: LedgerNetwork) -> [StarkDigest; NOTE_TREE_DEPTH + 1] {
    let mut out = [StarkDigest::zero(); NOTE_TREE_DEPTH + 1];
    for lvl in 0..NOTE_TREE_DEPTH {
        let prev = out[lvl];
        out[lvl + 1] = hash_merkle_digest(network, lvl as u8, &prev, &prev);
    }
    out
}

/// Root of the empty depth-20 note tree for `network`.
pub fn empty_root(network: LedgerNetwork) -> StarkDigest {
    empty_subtree_hashes(network)[NOTE_TREE_DEPTH]
}

/// Derive an 8-lane secret key from a 32-byte seed (spec §1.2):
/// `SHAKE256("MCL1-STARK-v1/sk" || net || chain_id(BE) || seed32)`,
/// big-endian `u32` words rejection-sampled below `p`.
pub fn derive_secret_key(network: LedgerNetwork, seed: &[u8; 32]) -> StarkDigest {
    let mut input = Vec::with_capacity(16 + 1 + 4 + 32);
    input.extend_from_slice(b"MCL1-STARK-v1/sk");
    input.push(network.tag_byte());
    input.extend_from_slice(&network.chain_id().to_be_bytes());
    input.extend_from_slice(seed);
    let mut reader = Shake256::new(&input);
    let mut words = [0u32; 8];
    for w in words.iter_mut() {
        loop {
            let v = reader.next_u32_be();
            if v < crate::field::P {
                *w = v;
                break;
            }
        }
    }
    StarkDigest(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permute_traced_matches_constraint_recompute() {
        let mut state = [BabyBear::ZERO; 24];
        for i in 0..24 {
            state[i] = BabyBear::new((i as u32 * 7 + 3) % crate::field::P);
        }
        let traced = permute_traced(&state);
        // Independent recompute from stored columns only (mirrors the
        // AIR constraint evaluation in `air::eval_constraints`).
        let mut prev = apply_mds(&state);
        for r in 0..4 {
            assert_eq!(external_round(&prev, r), traced.ext[r], "ext round {r}");
            prev = traced.ext[r];
        }
        let mut cur = traced.ext[3];
        for k in 0..21 {
            assert_eq!(sbox(cur[0] + internal_round_constant(k)), traced.iaux[k]);
            cur[0] = traced.iaux[k];
            cur = internal_diffuse(&cur);
        }
        prev = cur;
        for r in 4..8 {
            assert_eq!(external_round(&prev, r), traced.ext[r], "ext round {r}");
            prev = traced.ext[r];
        }
        assert_eq!(permute(&state), traced.ext[7]);
    }

    #[test]
    fn internal_diffusion_matrix_is_invertible_sherman_morrison() {
        // M_I = D + 1*1^T with D = diag(diag); by Sherman-Morrison it
        // is invertible iff every diag entry is nonzero and
        // 1 + sum_i diag[i].inv() != 0.
        let diag = &consts().diag;
        let mut sherman_morrison = BabyBear::ONE;
        for d in diag.iter() {
            assert!(!d.is_zero(), "internal diag entries must be nonzero");
            sherman_morrison = sherman_morrison + d.inv();
        }
        assert!(
            !sherman_morrison.is_zero(),
            "1 + sum diag[i].inv() must be nonzero for internal_diffuse to be invertible"
        );
    }

    #[test]
    fn hashes_are_domain_separated() {
        let sk = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
        let pk_signet = hash_pk(LedgerNetwork::Signet, &sk);
        let pk_regtest = hash_pk(LedgerNetwork::Regtest, &sk);
        assert_ne!(pk_signet, pk_regtest, "network must separate hashes");
        let cm = hash_note(LedgerNetwork::Signet, 31, 100, &pk_signet, &StarkDigest([9; 8]));
        let nf = hash_nullifier(LedgerNetwork::Signet, &sk, &cm);
        assert_ne!(cm, nf);
        assert_ne!(empty_root(LedgerNetwork::Signet), empty_root(LedgerNetwork::Regtest));
        // Empty hashes fold exactly like the ledger expects.
        let empties = empty_subtree_hashes(LedgerNetwork::Signet);
        for lvl in 0..NOTE_TREE_DEPTH {
            assert_eq!(
                empties[lvl + 1],
                hash_merkle_digest(LedgerNetwork::Signet, lvl as u8, &empties[lvl], &empties[lvl])
            );
        }
        let sk2 = derive_secret_key(LedgerNetwork::Signet, &[7u8; 32]);
        assert_eq!(sk2, derive_secret_key(LedgerNetwork::Signet, &[7u8; 32]));
        assert_ne!(sk2, derive_secret_key(LedgerNetwork::Regtest, &[7u8; 32]));
    }
}
