"""Milestone 7 integration test: unified MastercoinQtProxy + full-stack M1-M6 runner + Rust merkle-prove."""

from __future__ import annotations

import unittest

from . import crypto, pq_kem
from .m2 import MerkleProof, verify_merkle_proof
from .qt_proxy import MastercoinQtProxy, QtProxyClient
from .run_full_stack import run_full_stack_demo
from .v2 import HybridShieldedAddress, MultiAssetShieldedPool, try_decrypt_envelope_pq
from .wallet import ShieldedWallet

PROXY_TOKEN = "<redacted>"


def _pq_address(name: str, seed: bytes):
    wallet = ShieldedWallet(name, seed)
    pq_sk = pq_kem.derive_hybrid_pq_keypair(seed)
    addr = HybridShieldedAddress(wallet.address.spend_pk, pq_sk.public_key())
    return wallet, pq_sk, addr


class TestMilestone7FullStack(unittest.TestCase):
    def test_unified_full_stack_end_to_end(self) -> None:
        report = run_full_stack_demo()
        self.assertTrue(report["ok"])
        self.assertEqual(report["qt_proxy_mlkem768_ek_bytes"], 1184)
        self.assertEqual(report["smart_property_musd_supply"], 50_000_000_000)
        self.assertTrue(report["grant_note_decrypts_for_recipient"])
        self.assertTrue(report["issuer_freeze_blocks_target"])
        self.assertTrue(report["merkle_root_rust_eq_python"])
        self.assertTrue(report["merkle_proof_verified_via_proxy"])
        self.assertEqual(report["vault_withdrawal_reason"], "withdrawal")
        self.assertEqual(report["vault_pool_nullifiers_consumed"], 2)
        self.assertEqual(report["vault_guardian_clawback_recovered"], 20_000_000_000)
        self.assertEqual(report["cfd_payout_long_short"], [12_000_000_000, 8_000_000_000])
        self.assertEqual(report["operators_halted"], 1)
        self.assertGreaterEqual(report["checkpoint_scan_anchors_found"], 1)
        self.assertTrue(report["quorum_checkpoint_verified"])
        self.assertTrue(report["equivocation_detected"])
        self.assertEqual(report["l1_opreturn_bytes"], 48)


class TestMilestone7PropertyRoutes(unittest.TestCase):
    """P2 coverage: the M7 property / Merkle proxy routes, the fixed-supply
    creation branch, recipient grants, revoke, and the bridge-reserve
    freeze guard."""

    def setUp(self) -> None:
        self.proxy = MastercoinQtProxy(
            "M7-Routes", b"m7-routes-seed", auth_token=PROXY_TOKEN, initial_epoch=1
        )
        self.proxy.start()
        self.client = QtProxyClient(self.proxy.base_url, PROXY_TOKEN)

    def tearDown(self) -> None:
        self.proxy.stop()

    def _create_managed(self) -> None:
        res = self.client.request(
            "POST",
            "/wallet/property/create",
            {"property_id": 202, "name": "MasterUSD", "ticker": "MUSD", "managed": True, "max_supply": 1_000_000},
        )
        self.assertTrue(res["ok"])
        self.assertIsNone(res["merkle_index"])

    def test_properties_listing_and_merkle_routes(self) -> None:
        self._create_managed()
        grant = self.client.request(
            "POST", "/wallet/property/grant", {"property_id": 202, "amount": 400_000}
        )
        self.assertTrue(grant["ok"])
        self.assertEqual(grant["merkle_index"], 0)
        # Grant responses carry everything a holder/auditor needs
        self.assertEqual(len(bytes.fromhex(grant["note_pk"])), 33)
        self.assertTrue(grant["envelope"])

        listing = self.client.request("GET", "/wallet/properties")
        self.assertEqual(len(listing["properties"]), 1)
        prop = listing["properties"][0]
        self.assertEqual(prop["property_id"], 202)
        self.assertEqual(prop["ticker"], "MUSD")
        self.assertTrue(prop["managed"])
        self.assertEqual(prop["circulating_supply"], 400_000)

        root = self.client.request("GET", "/wallet/merkle/root")
        self.assertEqual(root["source"], "local")
        self.assertEqual(root["count"], 1)
        self.assertEqual(root["root"], grant["merkle_root"])

        proof = self.client.request("GET", "/wallet/merkle/proof?index=0")
        self.assertEqual(proof["index"], 0)
        proof_obj = MerkleProof(
            index=proof["index"],
            siblings=[bytes.fromhex(s) for s in proof["siblings"]],
        )
        self.assertTrue(
            verify_merkle_proof(
                bytes.fromhex(proof["leaf"]), proof_obj, bytes.fromhex(root["root"])
            )
        )

    def test_fixed_supply_create_and_recipient_grant_and_revoke(self) -> None:
        # Fixed-supply branch of /wallet/property/create
        fixed = self.client.request(
            "POST",
            "/wallet/property/create",
            {
                "property_id": 203,
                "name": "FixedCoin",
                "ticker": "FIX",
                "managed": False,
                "total_supply": 777,
            },
        )
        self.assertTrue(fixed["ok"])
        self.assertEqual(fixed["circulating_supply"], 777)
        self.assertEqual(fixed["merkle_index"], 0)
        self.assertEqual(len(bytes.fromhex(fixed["note_pk"])), 33)
        self.assertTrue(fixed["envelope"])

        # Recipient grant: the note must decrypt for the recipient, not
        # just for the issuer.
        self._create_managed()
        _w, bob_pq, bob_addr = _pq_address("Bob", b"m7-bob")
        grant = self.client.request(
            "POST",
            "/wallet/property/grant",
            {
                "property_id": 202,
                "amount": 250_000,
                "recipient_spend_pk": bob_addr.spend_pk.hex(),
                "recipient_x25519_pk": bob_addr.pq_view_pk.x25519_pk.hex(),
                "recipient_mlkem768_ek": bob_addr.pq_view_pk.mlkem768_ek.hex(),
            },
        )
        self.assertTrue(grant["ok"])
        from .v2 import HybridPQEnvelope

        dec = try_decrypt_envelope_pq(
            bob_pq,
            _w.spend_pk_pt,
            crypto.bytes_to_point(bytes.fromhex(grant["commitment"])),
            crypto.bytes_to_point(bytes.fromhex(grant["note_pk"])),
            HybridPQEnvelope.deserialize(bytes.fromhex(grant["envelope"])),
        )
        self.assertIsNotNone(dec)
        assert dec is not None
        self.assertEqual((dec[0], dec[1]), (250_000, 202))

        # Revoke burns back down
        revoked = self.client.request(
            "POST", "/wallet/property/revoke", {"property_id": 202, "amount": 100_000}
        )
        self.assertTrue(revoked["ok"])
        self.assertEqual(revoked["circulating_supply"], 150_000)

        # Unknown property ids get a descriptive 404, not an opaque code
        with self.assertRaises(RuntimeError) as ctx:
            self.client.request(
                "POST", "/wallet/property/grant", {"property_id": 999, "amount": 1}
            )
        self.assertIn("404", str(ctx.exception))
        self.assertIn("unknown property_id 999", str(ctx.exception))

    def test_freeze_bridge_reserve_address_is_forbidden(self) -> None:
        self._create_managed()
        with self.assertRaises(RuntimeError) as ctx:
            self.client.request(
                "POST",
                "/wallet/property/freeze",
                {
                    "property_id": 202,
                    "target_address": "2NMastercoinBridge",
                    "frozen": True,
                },
            )
        self.assertIn("403", str(ctx.exception))


class TestMilestone7PoolBackedMerkle(unittest.TestCase):
    """With a pool attached, issued notes land in the pool and the Merkle
    routes serve the pool's note tree (P1 unification)."""

    def test_grant_inserts_into_pool_and_routes_serve_pool_tree(self) -> None:
        pool = MultiAssetShieldedPool(
            pool_id=b"\xBB" * 32, allowed_assets=[1, 202], operators=[], quorum=2
        )
        proxy = MastercoinQtProxy(
            "M7-Pool", b"m7-pool-seed", auth_token=PROXY_TOKEN, initial_epoch=1, pool=pool
        )
        try:
            proxy.start()
            client = QtProxyClient(proxy.base_url, PROXY_TOKEN)
            client.request(
                "POST",
                "/wallet/property/create",
                {"property_id": 202, "name": "MasterUSD", "ticker": "MUSD", "managed": True, "max_supply": 1_000_000},
            )
            grant = client.request(
                "POST", "/wallet/property/grant", {"property_id": 202, "amount": 123_456}
            )
            self.assertTrue(grant["ok"])
            self.assertEqual(grant["merkle_index"], 0)
            self.assertEqual(len(pool.notes), 1)
            self.assertEqual(pool.notes[0].commitment, bytes.fromhex(grant["commitment"]))

            root = client.request("GET", "/wallet/merkle/root")
            self.assertEqual(root["source"], "pool")
            self.assertEqual(root["count"], 1)
            self.assertEqual(root["root"], pool.note_tree_root().hex())
            self.assertEqual(root["root"], grant["merkle_root"])

            proof = client.request("GET", "/wallet/merkle/proof?index=0")
            pool_proof = pool.prove_note_inclusion(0)
            self.assertEqual(
                proof["siblings"], [s.hex() for s in pool_proof.siblings]
            )
            proof_obj = MerkleProof(
                index=proof["index"],
                siblings=[bytes.fromhex(s) for s in proof["siblings"]],
            )
            self.assertTrue(
                verify_merkle_proof(
                    bytes.fromhex(proof["leaf"]),
                    proof_obj,
                    bytes.fromhex(root["root"]),
                )
            )
        finally:
            proxy.stop()


if __name__ == "__main__":
    unittest.main()
