//! `Poseidon2BabyBear<24>` SAFE-sponge hashes (spec §1.2), now on
//! Plonky3's canonical permutation (`p3-baby-bear`
//! `default_babybear_poseidon2_24`, width 24, rate 16, capacity 8,
//! S-box `x^7`, 4+4 external and 21 internal rounds) so the native
//! hashes used by the ledger's Merkle tree and by witness code are
//! exactly the permutation the AIR constrains. Slice P1 replaces
//! the hand-rolled permutation of the superseded prover; the SAFE
//! headers, absorb widths, and function signatures are unchanged.

use crate::digest::{split_u32_be, split_u64_be, StarkDigest};
use crate::keccak::Shake256;
use crate::params::{
    OP_TAG_MERKLE_NODE, OP_TAG_NOTE, OP_TAG_NULLIFIER, OP_TAG_PK, PROTO_0, PROTO_1,
};
use mastercoin_ledger_core::{LedgerNetwork, BABY_BEAR_P, NOTE_TREE_DEPTH};
use p3_baby_bear::default_babybear_poseidon2_24;
use p3_field::PrimeField32;
use p3_symmetric::Permutation;

pub type F = p3_baby_bear::BabyBear;
pub type Poseidon2State = [F; 24];

pub fn permute(state: &Poseidon2State) -> Poseidon2State {
    let perm = default_babybear_poseidon2_24();
    let mut out = *state;
    perm.permute_mut(&mut out);
    out
}

fn f(v: u32) -> F {
    F::new(v)
}

pub fn digest_lanes(d: &StarkDigest) -> [F; 8] {
    let mut out = [F::default(); 8];
    for i in 0..8 {
        out[i] = f(d.0[i]);
    }
    out
}

pub fn lanes_digest(lanes: &[F; 8]) -> StarkDigest {
    let mut w = [0u32; 8];
    for i in 0..8 {
        w[i] = lanes[i].as_canonical_u32();
    }
    StarkDigest(w)
}

/// The SAFE capacity header of spec §1.2 (lanes `state[16..24]`).
pub fn safe_header(network: LedgerNetwork, op_tag: u32, absorb_meta: u32) -> [F; 8] {
    let chain = network.chain_id();
    [
        f(PROTO_0),
        f(PROTO_1),
        f(op_tag),
        f(u32::from(network.tag_byte())),
        f((chain >> 16) & 0xFFFF),
        f(chain & 0xFFFF),
        f(absorb_meta),
        f(1),
    ]
}

pub fn sponge_init(network: LedgerNetwork, op_tag: u32, absorb_meta: u32) -> Poseidon2State {
    let mut state = [F::default(); 24];
    let header = safe_header(network, op_tag, absorb_meta);
    state[16..24].copy_from_slice(&header);
    state
}

pub fn absorb(state: &mut Poseidon2State, inputs: &[F]) {
    for (i, v) in inputs.iter().enumerate() {
        state[i] += *v;
    }
}

fn squeeze8(state: &Poseidon2State) -> StarkDigest {
    let mut w = [0u32; 8];
    for i in 0..8 {
        w[i] = state[i].as_canonical_u32();
    }
    StarkDigest(w)
}

/// `pk_hash = H_pk(sk)` (one permutation, absorb 8).
pub fn hash_pk(network: LedgerNetwork, sk: &StarkDigest) -> StarkDigest {
    let mut state = sponge_init(network, OP_TAG_PK, 8);
    absorb(&mut state, &digest_lanes(sk));
    squeeze8(&permute(&state))
}

/// The full 22-element rate input of a note commitment (§1.2).
pub fn note_rate_inputs(
    asset: u32,
    amount: u64,
    pk_hash: &StarkDigest,
    salt: &StarkDigest,
) -> [F; 22] {
    note_rate_inputs_from_limbs(asset, split_u64_be(amount), pk_hash, salt)
}

/// The note rate input built from caller-supplied amount limbs
/// (big-endian `u16`-lane values, as field words). Identical to
/// `note_rate_inputs` when the limbs are an honest amount's;
/// the B-4 out-of-range-limb attack regression uses it to build
/// a commitment whose amount lanes are *not* 16-bit limbs, so
/// only the AIR's limb range checks can refuse the resulting
/// trace. Honest callers use `note_rate_inputs`/`hash_note`.
pub fn note_rate_inputs_from_limbs(
    asset: u32,
    amount_limbs_be: [u32; 4],
    pk_hash: &StarkDigest,
    salt: &StarkDigest,
) -> [F; 22] {
    let mut out = [F::default(); 22];
    let a = split_u32_be(asset);
    out[0] = f(a[0]);
    out[1] = f(a[1]);
    for i in 0..4 {
        out[2 + i] = f(amount_limbs_be[i]);
    }
    out[6..14].copy_from_slice(&digest_lanes(pk_hash));
    out[14..22].copy_from_slice(&digest_lanes(salt));
    out
}

/// `cm = H_note(asset, amount, pk_hash, salt)` (two permutations).
pub fn hash_note(
    network: LedgerNetwork,
    asset: u32,
    amount: u64,
    pk_hash: &StarkDigest,
    salt: &StarkDigest,
) -> StarkDigest {
    hash_note_from_limbs(network, asset, split_u64_be(amount), pk_hash, salt)
}

/// `H_note` over caller-supplied amount limbs; see
/// `note_rate_inputs_from_limbs`.
pub fn hash_note_from_limbs(
    network: LedgerNetwork,
    asset: u32,
    amount_limbs_be: [u32; 4],
    pk_hash: &StarkDigest,
    salt: &StarkDigest,
) -> StarkDigest {
    let inputs = note_rate_inputs_from_limbs(asset, amount_limbs_be, pk_hash, salt);
    let mut state = sponge_init(network, OP_TAG_NOTE, 22);
    absorb(&mut state, &inputs[0..16]);
    state = permute(&state);
    absorb(&mut state, &inputs[16..22]);
    squeeze8(&permute(&state))
}

/// `nf = H_nf(sk, cm)` (one permutation, absorb 16).
pub fn hash_nullifier(network: LedgerNetwork, sk: &StarkDigest, cm: &StarkDigest) -> StarkDigest {
    let mut state = sponge_init(network, OP_TAG_NULLIFIER, 16);
    let mut inputs = [F::default(); 16];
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
    let mut inputs = [F::default(); 16];
    inputs[0..8].copy_from_slice(&digest_lanes(left));
    inputs[8..16].copy_from_slice(&digest_lanes(right));
    absorb(&mut state, &inputs);
    squeeze8(&permute(&state))
}

/// `EMPTY_HASH[0..=20]` for `network` (§1.2).
pub fn empty_subtree_hashes(network: LedgerNetwork) -> [StarkDigest; NOTE_TREE_DEPTH + 1] {
    let mut out = [StarkDigest::zero(); NOTE_TREE_DEPTH + 1];
    for lvl in 0..NOTE_TREE_DEPTH {
        out[lvl + 1] = hash_merkle_digest(network, lvl as u8, &out[lvl], &out[lvl]);
    }
    out
}

/// Root of the empty depth-20 note tree for `network`.
pub fn empty_root(network: LedgerNetwork) -> StarkDigest {
    empty_subtree_hashes(network)[NOTE_TREE_DEPTH]
}

/// Derive an 8-lane secret key from a 32-byte seed (§1.2).
pub fn derive_secret_key(network: LedgerNetwork, seed: &[u8; 32]) -> StarkDigest {
    let mut input = Vec::with_capacity(16 + 1 + 4 + 32);
    input.extend_from_slice(b"MCL1-STARK-v1/sk");
    input.push(network.tag_byte());
    input.extend_from_slice(&network.chain_id().to_be_bytes());
    input.extend_from_slice(seed);
    let mut reader = Shake256::new(&input);
    input.fill(0);
    std::hint::black_box(&input);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    let mut words = [0u32; 8];
    for w in words.iter_mut() {
        loop {
            let v = reader.next_u32_be();
            if v < BABY_BEAR_P {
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
    fn hashes_are_domain_separated() {
        let sk = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
        let pk_signet = hash_pk(LedgerNetwork::Signet, &sk);
        let pk_regtest = hash_pk(LedgerNetwork::Regtest, &sk);
        assert_ne!(pk_signet, pk_regtest, "network must separate hashes");
        let cm = hash_note(LedgerNetwork::Signet, 31, 100, &pk_signet, &StarkDigest([9; 8]));
        let nf = hash_nullifier(LedgerNetwork::Signet, &sk, &cm);
        assert_ne!(cm, nf);
        assert_ne!(empty_root(LedgerNetwork::Signet), empty_root(LedgerNetwork::Regtest));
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
