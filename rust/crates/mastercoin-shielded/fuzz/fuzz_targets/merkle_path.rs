#![no_main]
//! Merkle path verification on untrusted path/leaf/root bytes (depth 32).
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use mastercoin_shielded::merkle::{
    hash_note_leaf, verify_merkle_proof, IncrementalMerkleTree, MerkleProof, MERKLE_DEPTH,
};

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let leaf: [u8; 32] = u.arbitrary().unwrap_or([0u8; 32]);
    let root: [u8; 32] = u.arbitrary().unwrap_or([0u8; 32]);
    let index: u64 = u.arbitrary().unwrap_or(0);
    let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
    for s in &mut siblings {
        *s = u.arbitrary().unwrap_or([0u8; 32]);
    }
    let proof = MerkleProof { index, siblings };
    let _ = verify_merkle_proof(leaf, &proof, &root);
    // Leaf hashing + incremental tree round-trip on a bounded leaf count.
    if data.len() >= 66 {
        let mut c = [0u8; 33];
        let mut p = [0u8; 33];
        c.copy_from_slice(&data[..33]);
        p.copy_from_slice(&data[33..66]);
        let _ = hash_note_leaf(&c, &p);
    }
    let mut tree = IncrementalMerkleTree::new();
    let n = (index % 8) as usize;
    for i in 0..n {
        let mut l = leaf;
        l[0] = l[0].wrapping_add(i as u8);
        tree.append(l);
    }
    let _ = tree.root();
    if n > 0 {
        if let Some(pr) = tree.prove(0) {
            let _ = verify_merkle_proof(tree.leaves[0], &pr, &tree.root());
        }
    }
});
