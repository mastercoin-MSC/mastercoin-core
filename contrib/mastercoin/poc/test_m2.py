"""Unit tests for Milestone 2: Incremental Merkle Note Tree & Multi-Asset L1 Peg-Out Decorrelation."""

from __future__ import annotations

import unittest

from . import crypto
from .m2 import (
    IncrementalMerkleTree,
    MultiAssetPegoutBatcher,
    PendingPegout,
    hash_note_leaf,
    verify_merkle_proof,
)


class TestMilestone2(unittest.TestCase):
    def test_incremental_merkle_tree_and_inclusion_proofs(self) -> None:
        tree = IncrementalMerkleTree()
        leaves = []
        for i in range(40):
            c = crypto.point_to_bytes(crypto.pedersen_commit(1000 + i, i + 1))
            p = crypto.point_to_bytes(crypto.mul_G(i + 77))
            leaf = hash_note_leaf(c, p)
            idx = tree.append(leaf)
            self.assertEqual(idx, i)
            leaves.append(leaf)

        root = tree.root()
        for check_idx in (0, 1, 7, 19, 39):
            proof = tree.prove(check_idx)
            self.assertTrue(verify_merkle_proof(leaves[check_idx], proof, root))
            # Tampered leaf fails verification
            bad = bytes([leaves[check_idx][0] ^ 0xFF]) + leaves[check_idx][1:]
            self.assertFalse(verify_merkle_proof(bad, proof, root))

    def test_multi_asset_pegout_decorrelation_and_no_address_reuse(self) -> None:
        batcher = MultiAssetPegoutBatcher(min_batch_size=3, enforce_no_address_reuse=True)

        # Non-standard amount rejected
        with self.assertRaises(ValueError):
            batcher.enqueue(PendingPegout(asset_id=1, denomination=12_345, exit_address="1AddrA", nullifier_hex="aa"))

        # Enqueue 2 exits in (asset=1, denom=100_000): below min_batch_size -> nothing flushed
        batcher.enqueue(PendingPegout(asset_id=1, denomination=100_000, exit_address="1Addr1", nullifier_hex="n1"))
        batcher.enqueue(PendingPegout(asset_id=1, denomination=100_000, exit_address="1Addr2", nullifier_hex="n2"))
        self.assertEqual(batcher.flush_ready_rounds(), [])

        # Reusing an L1 exit address is rejected (privacy + PQ key-reuse hygiene)
        with self.assertRaises(ValueError):
            batcher.enqueue(PendingPegout(asset_id=1, denomination=100_000, exit_address="1Addr1", nullifier_hex="n_dup"))

        # 3rd exit reaches anonymity batch threshold -> flushes a shuffled round
        batcher.enqueue(PendingPegout(asset_id=1, denomination=100_000, exit_address="1Addr3", nullifier_hex="n3"))
        rounds = batcher.flush_ready_rounds()
        self.assertEqual(len(rounds), 1)
        self.assertEqual(rounds[0].asset_id, 1)
        self.assertEqual(rounds[0].denomination, 100_000)
        self.assertEqual(len(rounds[0].payouts), 3)
        self.assertEqual({addr for addr, _ in rounds[0].payouts}, {"1Addr1", "1Addr2", "1Addr3"})


if __name__ == "__main__":
    unittest.main()
