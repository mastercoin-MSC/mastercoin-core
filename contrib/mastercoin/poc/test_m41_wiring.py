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


class TestM41PQEnvelopes(unittest.TestCase):
    def test_long_memo_block_padding_and_roundtrip(self) -> None:
        from .v2 import (
            PQ_ENVELOPE_TOTAL_BYTES,
            HybridPQEnvelope,
            derive_stealth_output_pq,
            try_decrypt_envelope_pq,
        )

        _w, pq_sk, pq_addr = _make_pq_wallet("PQ", b"m41-pq-long-memo")
        # Short memo: legacy one-block size is preserved exactly
        c1, p1, _b1, env1 = derive_stealth_output_pq(pq_addr, 123_456, 1, b"short")
        self.assertEqual(len(env1.serialize()), PQ_ENVELOPE_TOTAL_BYTES)
        # 200-byte memo: no ValueError; envelope grows by whole 80 B blocks
        long_memo = bytes(range(200))
        c2, p2, _b2, env2 = derive_stealth_output_pq(pq_addr, 654_321, 1, long_memo)
        raw = env2.serialize()
        self.assertGreater(len(raw), PQ_ENVELOPE_TOTAL_BYTES)
        self.assertEqual((len(raw) - PQ_ENVELOPE_TOTAL_BYTES) % 80, 0)
        env2_rt = HybridPQEnvelope.deserialize(raw)
        self.assertEqual(env2_rt.serialize(), raw)
        w = _w
        dec = try_decrypt_envelope_pq(pq_sk, w.spend_pk_pt, c2, p2, env2_rt)
        self.assertIsNotNone(dec)
        assert dec is not None
        self.assertEqual((dec[0], dec[1], dec[3]), (654_321, 1, long_memo))
        dec1 = try_decrypt_envelope_pq(pq_sk, w.spend_pk_pt, c1, p1, env1)
        self.assertIsNotNone(dec1)

    def test_mint_pegin_pq_path_and_wal_replay(self) -> None:
        import os
        import tempfile

        from .v2 import HybridPQEnvelope, try_decrypt_envelope_pq

        w, pq_sk, pq_addr = _make_pq_wallet("Peg", b"m41-pq-pegin")
        with tempfile.TemporaryDirectory() as td:
            wal = os.path.join(td, "wal.jsonl")
            pool = MultiAssetShieldedPool(
                pool_id=b"\x43" * 32, allowed_assets=[1], operators=[], quorum=1, wal_path=wal
            )
            rec = pool.mint_pegin(1, pq_addr, 777_000, source="pegin-pq-test")
            self.assertIsInstance(rec.envelope, HybridPQEnvelope)
            dec = try_decrypt_envelope_pq(
                pq_sk,
                w.spend_pk_pt,
                crypto.bytes_to_point(rec.commitment),
                crypto.bytes_to_point(rec.note_pk),
                rec.envelope,
            )
            self.assertIsNotNone(dec)
            assert dec is not None
            self.assertEqual(dec[0], 777_000)
            root = pool.compute_state_root()

            replayed = MultiAssetShieldedPool.replay_from_wal(
                wal, pool_id=b"\x43" * 32, allowed_assets=[1], operators=[], quorum=1
            )
            self.assertEqual(len(replayed.notes), 1)
            self.assertIsInstance(replayed.notes[0].envelope, HybridPQEnvelope)
            self.assertEqual(replayed.compute_state_root(), root)

    def test_audit_key_returns_usable_mlkem_dk(self) -> None:
        from .qt_proxy import MastercoinQtProxy, QtProxyClient
        from .v2 import derive_stealth_output_pq, try_decrypt_envelope_pq

        proxy = MastercoinQtProxy(
            "M41-Audit", b"m41-audit-seed", auth_token="<redacted>", initial_epoch=1
        )
        try:
            proxy.start()
            client = QtProxyClient(proxy.base_url, auth_token="<redacted>")
            audit = client.request("GET", "/wallet/audit-key")
            self.assertEqual(audit["mlkem768_dk_bytes"], 2400)
            self.assertEqual(len(bytes.fromhex(audit["mlkem768_dk"])), 2400)
            self.assertNotIn("spend_sk", audit)
            # Reconstruct an auditor secret key purely from the response
            auditor_sk = pq_kem.HybridPQSecretKey(
                x25519_sk=bytes.fromhex(audit["x25519_view_sk"]),
                x25519_pk=proxy.pq_addr.pq_view_pk.x25519_pk,
                mlkem768_dk=bytes.fromhex(audit["mlkem768_dk"]),
                mlkem768_ek=proxy.pq_addr.pq_view_pk.mlkem768_ek,
            )
            c, p, _b, env = derive_stealth_output_pq(proxy.pq_addr, 42_000, 1, b"audit-me")
            dec = try_decrypt_envelope_pq(
                auditor_sk, proxy.wallet.spend_pk_pt, c, p, env
            )
            self.assertIsNotNone(dec)
            assert dec is not None
            self.assertEqual(dec[0], 42_000)
        finally:
            proxy.stop()


if __name__ == "__main__":
    unittest.main()
