"""End-to-end tests for Milestone 5:
- Rust <-> Python Depth-32 Incremental Merkle Root parity (`merkle-root` CLI == Python `IncrementalMerkleTree`)
- Off-chain Shielded DEX Intent/RFQ Relay settling an atomic OMNI <-> USDT swap with:
    * O(1) decoy rings (`prove-m2` / `verify-m2`)
    * Blinded Confidential Asset tags + 1-of-4 Asset Surjection Proofs (hiding asset IDs AND amounts)
    * 1,229-byte FIPS 203 ML-KEM-768 + X25519 Hybrid PQ Envelopes
    * Spendability of received Blinded M2 notes in a subsequent hop (proving `total_blinding` chaining)
"""

from __future__ import annotations

import hashlib
import unittest

from . import crypto, pq_kem
from .dex_relay import (
    DecoyInputWitnessM2,
    ShieldedDEXRelay,
    SwapIntent,
    derive_blinded_pq_output,
    parse_transfer_m2,
    rust_merkle_root,
    rust_prove_m2,
    rust_verify_m2,
    select_decoy_ring,
)
from .m2 import IncrementalMerkleTree, hash_note_leaf, verify_merkle_proof
from .v2 import (
    HybridShieldedAddress,
    asset_generator,
    derive_stealth_output_pq,
    try_decrypt_envelope_pq,
)
from .wallet import ShieldedWallet


def _make_pq_wallet(name: str, seed: bytes):
    w = ShieldedWallet(name, seed)
    pq_sk = pq_kem.derive_hybrid_pq_keypair(seed)
    pq_addr = HybridShieldedAddress(spend_pk=w.address.spend_pk, pq_view_pk=pq_sk.public_key())
    return w, pq_sk, pq_addr


class TestMilestone5BlindedDEXRelay(unittest.TestCase):
    def test_merkle_root_parity_python_matches_rust(self) -> None:
        tree = IncrementalMerkleTree()
        pool_notes = []
        for i in range(25):
            c = crypto.point_to_bytes(crypto.pedersen_commit(10_000 + i, i + 17))
            p = crypto.point_to_bytes(crypto.mul_G(i + 203))
            pool_notes.append((c, p))
            tree.append(hash_note_leaf(c, p))

        py_root = tree.root()
        rs_root = rust_merkle_root(pool_notes)
        self.assertEqual(py_root, rs_root, "Python and Rust depth-32 Merkle roots must match byte-for-byte")

        # Verify light-client inclusion proof against the shared root
        proof = tree.prove(17)
        self.assertTrue(verify_merkle_proof(hash_note_leaf(*pool_notes[17]), proof, rs_root))

    def test_shielded_dex_relay_blinded_m2_atomic_swap_and_chained_spend(self) -> None:
        pool_id = b"\x55" * 32
        allowed_assets = [1, 31, 2, 3]  # OMNI, USDT, TestMSC, CustomSP

        alice, alice_pq_sk, alice_addr = _make_pq_wallet("Alice", b"m5-dex-alice")
        bob, bob_pq_sk, bob_addr = _make_pq_wallet("Bob", b"m5-dex-bob")
        carol, carol_pq_sk, carol_addr = _make_pq_wallet("Carol", b"m5-dex-carol")

        # Seed a 32-note pool with Alice's 500k OMNI (> 2^40!) at index 5 and Bob's 1.2M USDT at index 19
        pool_notes = []
        alice_c, alice_p, alice_bl, alice_env = derive_stealth_output_pq(
            alice_addr, 50_000_000_000_000, 1, b"pegin:omni"
        )
        bob_c, bob_p, bob_bl, bob_env = derive_stealth_output_pq(
            bob_addr, 120_000_000_000_000, 31, b"pegin:usdt"
        )
        for i in range(32):
            if i == 5:
                pool_notes.append((crypto.point_to_bytes(alice_c), crypto.point_to_bytes(alice_p)))
            elif i == 19:
                pool_notes.append((crypto.point_to_bytes(bob_c), crypto.point_to_bytes(bob_p)))
            else:
                dc = crypto.point_to_bytes(crypto.pedersen_commit(1000 + i, i + 5))
                dp = crypto.point_to_bytes(crypto.mul_G(i + 41))
                pool_notes.append((dc, dp))

        dec_a = try_decrypt_envelope_pq(alice_pq_sk, alice.spend_pk_pt, alice_c, alice_p, alice_env)
        dec_b = try_decrypt_envelope_pq(bob_pq_sk, bob.spend_pk_pt, bob_c, bob_p, bob_env)
        assert dec_a and dec_b

        # 1. Alice and Bob post complementary swap intents to the off-chain ShieldedDEXRelay:
        #    Alice sells 300k OMNI for 900k USDT (200k OMNI change)
        #    Bob sells 900k USDT for 300k OMNI (300k USDT change)
        relay = ShieldedDEXRelay(decoy_ring_size=8)
        relay.post_intent(
            SwapIntent(
                intent_id=hashlib.sha256(b"intent-alice").digest(),
                party_name="Alice",
                sell_asset=1,
                sell_amount=30_000_000_000_000,
                buy_asset=31,
                buy_amount=90_000_000_000_000,
                receive_address=alice_addr,
                change_address=alice_addr,
                note_index=5,
                note_amount=dec_a[0],
                note_blinding=dec_a[2],
                note_sk=(alice.spend_sk + dec_a[4]) % crypto.N,
            )
        )
        relay.post_intent(
            SwapIntent(
                intent_id=hashlib.sha256(b"intent-bob").digest(),
                party_name="Bob",
                sell_asset=31,
                sell_amount=90_000_000_000_000,
                buy_asset=1,
                buy_amount=30_000_000_000_000,
                receive_address=bob_addr,
                change_address=bob_addr,
                note_index=19,
                note_amount=dec_b[0],
                note_blinding=dec_b[2],
                note_sk=(bob.spend_sk + dec_b[4]) % crypto.N,
            )
        )

        matched = relay.match_and_build_blinded_swap(pool_id, allowed_assets, pool_notes)
        self.assertIsNotNone(matched)
        assert matched
        self.assertEqual(len(relay.open_intents), 0)

        # 2. Verify Blinded M2 atomic swap via Rust `verify-m2`
        ok, detail = rust_verify_m2(pool_id, allowed_assets, pool_notes, matched.tx_bytes)
        self.assertTrue(ok, detail)
        self.assertEqual(len(matched.parsed.nullifiers), 2)
        self.assertEqual(len(matched.parsed.outputs), 4)

        # 3. Verify EVERY output hides its asset ID (blinded_asset_tag != H_1 and != H_31)
        h_omni = crypto.point_to_bytes(asset_generator(1))
        h_usdt = crypto.point_to_bytes(asset_generator(31))
        for c_b, a_tag, p_b, env in matched.parsed.outputs:
            self.assertNotEqual(a_tag, h_omni)
            self.assertNotEqual(a_tag, h_usdt)

        # 4. Alice decrypts her 900k USDT settlement output and 200k OMNI change output
        out0_c, _, out0_p, out0_env = matched.parsed.outputs[0]
        dec_alice_usdt = try_decrypt_envelope_pq(
            alice_pq_sk, alice.spend_pk_pt,
            crypto.bytes_to_point(out0_c),
            crypto.bytes_to_point(out0_p),
            out0_env,
        )
        assert dec_alice_usdt
        self.assertEqual((dec_alice_usdt[0], dec_alice_usdt[1], dec_alice_usdt[3]), (90_000_000_000_000, 31, b"dex-fill:maker"))

        out1_c, _, out1_p, out1_env = matched.parsed.outputs[1]
        dec_bob_omni = try_decrypt_envelope_pq(
            bob_pq_sk, bob.spend_pk_pt,
            crypto.bytes_to_point(out1_c),
            crypto.bytes_to_point(out1_p),
            out1_env,
        )
        assert dec_bob_omni
        self.assertEqual((dec_bob_omni[0], dec_bob_omni[1], dec_bob_omni[3]), (30_000_000_000_000, 1, b"dex-fill:taker"))

        # 5. Append outputs to pool and prove Alice can IMMEDIATELY spend her newly received
        #    Blinded M2 900k USDT note to Carol in a follow-up M2 transfer!
        alice_usdt_idx = len(pool_notes)
        for c_b, _, p_b, _ in matched.parsed.outputs:
            pool_notes.append((c_b, p_b))

        ring_idx, sec_pos = select_decoy_ring(len(pool_notes), alice_usdt_idx, 8)
        _, _, carol_spec = derive_blinded_pq_output(carol_addr, 90_000_000_000_000, 31, b"chained-hop")
        hop2_tx = rust_prove_m2(
            pool_id=pool_id,
            allowed_assets=allowed_assets,
            pool_notes=pool_notes,
            inputs=[
                DecoyInputWitnessM2(
                    ring_indices=ring_idx,
                    secret_pos_in_ring=sec_pos,
                    amount=dec_alice_usdt[0],
                    asset_id=31,
                    blinding=dec_alice_usdt[2],  # total_blinding = v*r_a + r_v!
                    note_sk=(alice.spend_sk + dec_alice_usdt[4]) % crypto.N,
                )
            ],
            outputs=[carol_spec],
        )
        ok2, detail2 = rust_verify_m2(pool_id, allowed_assets, pool_notes, hop2_tx)
        self.assertTrue(ok2, detail2)

        parsed_hop2 = parse_transfer_m2(hop2_tx)
        c2, _, p2, env2 = parsed_hop2.outputs[0]
        dec_carol = try_decrypt_envelope_pq(
            carol_pq_sk, carol.spend_pk_pt,
            crypto.bytes_to_point(c2),
            crypto.bytes_to_point(p2),
            env2,
        )
        assert dec_carol
        self.assertEqual((dec_carol[0], dec_carol[1], dec_carol[3]), (90_000_000_000_000, 31, b"chained-hop"))


if __name__ == "__main__":
    unittest.main()
