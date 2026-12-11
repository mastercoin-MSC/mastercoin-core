"""M4.1 doc-vs-code wiring tests.

Group 1 (Python side): Merkle-tree state roots in the v2 pool and the
minimal M2 pool consumer (`ShieldedPoolM2`). Rust-side Triptych wiring is
covered by the poc-rs unit tests (test_v2_triptych_wired_for_power_of_two_rings,
test_v2_linear_ring_fallback_for_non_power_of_two,
test_m2_triptych_wired_for_power_of_two_decoy_ring).
"""

from __future__ import annotations

import hashlib
import unittest

from . import crypto, pq_kem
from .m2 import IncrementalMerkleTree, hash_note_leaf, verify_merkle_proof
from .m2_pool import ShieldedPoolM2
from .v2 import HybridShieldedAddress, MultiAssetShieldedPool
from .wallet import ShieldedWallet


def _make_pq_wallet(name: str, seed: bytes):
    w = ShieldedWallet(name, seed)
    pq_sk = pq_kem.derive_hybrid_pq_keypair(seed)
    pq_addr = HybridShieldedAddress(spend_pk=w.address.spend_pk, pq_view_pk=pq_sk.public_key())
    return w, pq_sk, pq_addr


class TestM41MerkleStateRoot(unittest.TestCase):
    def test_pool_state_root_uses_merkle_note_tree(self) -> None:
        operators = []
        pool = MultiAssetShieldedPool(
            pool_id=b"\x41" * 32, allowed_assets=[1], operators=operators, quorum=1
        )
        alice, _sk, _addr = _make_pq_wallet("Alice", b"m41-merkle-alice")
        for i in range(5):
            pool.mint_pegin(1, alice.address, 10_000 + i, source=f"test:{i}")

        # Independent recomputation of the documented construction
        tree = IncrementalMerkleTree()
        for n in pool.notes:
            tree.append(hash_note_leaf(n.commitment, n.note_pk))
        nf_tree = IncrementalMerkleTree()
        h = hashlib.sha256()
        h.update(b"Mastercoin:PoolRoot:v2")
        h.update(pool.pool_id)
        import struct

        for aid in sorted(pool.allowed_assets):
            h.update(
                struct.pack(
                    ">IQQ",
                    aid,
                    pool.pegged_in_by_asset.get(aid, 0),
                    pool.pegged_out_by_asset.get(aid, 0),
                )
            )
        h.update(tree.root())
        h.update(nf_tree.root())
        self.assertEqual(pool.compute_state_root(), h.digest())
        self.assertEqual(pool.note_tree_root(), tree.root())

        # Inclusion proof for a note verifies against the pool's tree root
        proof = pool.prove_note_inclusion(3)
        leaf = hash_note_leaf(pool.notes[3].commitment, pool.notes[3].note_pk)
        self.assertTrue(verify_merkle_proof(leaf, proof, pool.note_tree_root()))


class TestM41M2PoolConsumer(unittest.TestCase):
    def test_mint_scan_spend_chain(self) -> None:
        pool_id = b"\x42" * 32
        pool = ShieldedPoolM2(pool_id, [1, 31], decoy_ring_size=8)
        alice, alice_pq_sk, alice_addr = _make_pq_wallet("Alice", b"m41-m2-alice")
        bob, bob_pq_sk, bob_addr = _make_pq_wallet("Bob", b"m41-m2-bob")

        root0 = pool.compute_state_root()
        alice_note = None
        for i in range(8):
            if i == 3:
                alice_note = pool.mint_pegin(alice_addr, 1_000_000, 1, b"m41:alice")
            else:
                pool.mint_pegin(bob_addr, 500 + i, 1, b"m41:dummy")
        self.assertNotEqual(pool.compute_state_root(), root0)
        assert alice_note is not None

        owned = pool.scan_owned_notes(alice_pq_sk, alice.spend_sk, alice.spend_pk_pt)
        self.assertEqual(len(owned), 1)
        idx, amount, asset_id, _bl, _sk = owned[0]
        self.assertEqual((idx, amount, asset_id), (alice_note.index, 1_000_000, 1))

        tx_bytes = pool.build_transfer(
            inputs=owned,
            outputs=[
                (bob_addr, 400_000, 1, b"m41:pay"),
                (alice_addr, 600_000, 1, b"m41:chg"),
            ],
        )
        new_indices = pool.submit_transfer(tx_bytes)
        self.assertEqual(len(new_indices), 2)

        bob_owned = pool.scan_owned_notes(bob_pq_sk, bob.spend_sk, bob.spend_pk_pt)
        bob_amounts = sorted(a for _i, a, _aid, _b, _s in bob_owned)
        self.assertIn(400_000, bob_amounts)
        alice_owned2 = pool.scan_owned_notes(alice_pq_sk, alice.spend_sk, alice.spend_pk_pt)
        self.assertEqual([a for _i, a, _aid, _b, _s in alice_owned2], [600_000])

        # Replay of the same transfer must be rejected (nullifier spent)
        with self.assertRaises(ValueError):
            pool.submit_transfer(tx_bytes)


if __name__ == "__main__":
    unittest.main()
