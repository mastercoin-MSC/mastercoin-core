//! SHA-256 Merkle trees for STARK commitments (outer hash is
//! SHA-256 per spec §2.3). Internal nodes are domain-separated per
//! tree via a caller-supplied tag; leaf hashing (including hiding
//! salts for the trace tree) is the caller's job.

use crate::sha256::sha256;

pub fn hash_node(tag: &[u8], left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(tag.len() + 64);
    input.extend_from_slice(tag);
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    sha256(&input)
}

pub struct MerkleTree {
    layers: Vec<Vec<[u8; 32]>>,
}

impl MerkleTree {
    /// Build over pre-hashed leaves; count must be a power of two.
    pub fn build(tag: &[u8], leaves: Vec<[u8; 32]>) -> MerkleTree {
        assert!(!leaves.is_empty() && leaves.len().is_power_of_two());
        let mut layers = vec![leaves];
        while layers.last().expect("nonempty").len() > 1 {
            let prev = layers.last().expect("nonempty");
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(hash_node(tag, &pair[0], &pair[1]));
            }
            layers.push(next);
        }
        MerkleTree { layers }
    }

    pub fn root(&self) -> [u8; 32] {
        self.layers.last().expect("nonempty")[0]
    }

    pub fn depth(&self) -> usize {
        self.layers.len() - 1
    }

    /// Sibling path for leaf `index`, bottom level first.
    pub fn open(&self, mut index: usize) -> Vec<[u8; 32]> {
        let mut path = Vec::with_capacity(self.depth());
        for layer in self.layers.iter().take(self.depth()) {
            path.push(layer[index ^ 1]);
            index >>= 1;
        }
        path
    }
}

/// Verify `leaf` at `index` against `root` with a bottom-first path.
pub fn verify_path(tag: &[u8], root: &[u8; 32], leaf: &[u8; 32], mut index: usize, path: &[[u8; 32]]) -> bool {
    let mut cur = *leaf;
    for sibling in path {
        cur = if index & 1 == 0 {
            hash_node(tag, &cur, sibling)
        } else {
            hash_node(tag, sibling, &cur)
        };
        index >>= 1;
    }
    &cur == root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_open_verify() {
        let tag = b"test-node";
        let leaves: Vec<[u8; 32]> = (0u8..16).map(|i| sha256(&[i])).collect();
        let tree = MerkleTree::build(tag, leaves.clone());
        assert_eq!(tree.depth(), 4);
        for i in 0..16 {
            let path = tree.open(i);
            assert!(verify_path(tag, &tree.root(), &leaves[i], i, &path));
            let mut bad = leaves[i];
            bad[0] ^= 1;
            assert!(!verify_path(tag, &tree.root(), &bad, i, &path));
            assert!(!verify_path(b"other-tag", &tree.root(), &leaves[i], i, &path));
        }
    }
}
