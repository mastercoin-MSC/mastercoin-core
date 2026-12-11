"""Integration test for the HTTP federation daemon with live Rust verification."""

from __future__ import annotations

import time
import unittest

from . import crypto
from .bridge import FederationPool, NoteRecord, Operator
from .server import FederationHTTPServer, RemotePoolClient
from .wallet import AuditorScanner, ShieldedWallet


class TestFederationHTTPDaemon(unittest.TestCase):
    def test_remote_wallets_and_rust_live_verifier(self) -> None:
        operators = []
        for i in range(1, 4):
            sk = crypto.random_scalar()
            operators.append(
                Operator(
                    operator_id=f"op{i}",
                    pubkey_hex="02" + "00" * 32,
                    privkey_wif="",
                    attest_sk=sk,
                    attest_pk=crypto.point_to_bytes(crypto.mul_G(sk)),
                    online=True,
                )
            )
        pool = FederationPool(
            rpc=None,  # type: ignore[arg-type]
            property_id=3,
            divisible=True,
            bridge_address="2NTestBridge",
            redeem_script="",
            script_pubkey="",
            operators=operators,
            quorum=2,
        )
        alice = ShieldedWallet("Alice", b"http-alice-seed")
        bob = ShieldedWallet("Bob", b"http-bob-seed")
        auditor = AuditorScanner(*bob.export_incoming_view_key())

        # Seed initial note for Alice in the pool
        c0, p0, _, env0 = crypto.derive_stealth_output(alice.address, 50_000, 3, b"genesis")
        pool.notes.append(
            NoteRecord(
                index=0,
                commitment=crypto.point_to_bytes(c0),
                note_pk=crypto.point_to_bytes(p0),
                envelope=env0,
                created_at=time.time(),
                source="pegin:test",
            )
        )
        pool.total_pegged_in = 50_000

        token = "test-bearer-secret-token"
        srv = FederationHTTPServer(pool, auth_token=token)
        srv.start()
        try:
            # Unauthorized client must get 401
            unauth = RemotePoolClient(srv.base_url, auth_token="wrong")
            with self.assertRaises(RuntimeError) as cm:
                unauth.sync()
            self.assertIn("401", str(cm.exception))

            # Authorized Alice syncs over HTTP and sends 12,500 to Bob
            client_a = RemotePoolClient(srv.base_url, auth_token=token)
            status = client_a.sync()
            self.assertTrue(status["rust_verifier_active"])
            alice.scan(client_a)  # type: ignore[arg-type]
            self.assertEqual(alice.balance(), 50_000)

            tx, _ = alice.build_transfer(client_a, bob.address, 12_500, memo=b"http-pay")  # type: ignore[arg-type]
            resp = client_a.submit_transfer(tx)
            self.assertTrue(resp["ok"])
            # Rust live verification should be well under 300ms (typically ~55ms)
            self.assertLess(resp["verify_and_accept_ms"], 500.0)

            # Bob syncs over HTTP and sees 12,500
            client_b = RemotePoolClient(srv.base_url, auth_token=token)
            client_b.sync()
            bob.scan(client_b)  # type: ignore[arg-type]
            self.assertEqual(bob.balance(), 12_500)

            # Auditor syncs over HTTP and decrypts Bob's note without spend key
            audited = auditor.audit_pool(client_b)  # type: ignore[arg-type]
            self.assertEqual(len(audited), 1)
            self.assertEqual(audited[0].amount, 12_500)
            self.assertEqual(audited[0].memo, b"http-pay")

            # Test shuffled epoch batching + fixed 2-output sweep padding + intra-epoch double-spend
            client_a.sync()
            alice.scan(client_a)  # type: ignore[arg-type]
            # Alice sweeps her entire remaining 37,500 note (0 change -> dummy padded to 2 outputs!)
            tx_sweep, _ = alice.build_transfer(client_a, bob.address, 37_500, memo=b"sweep")  # type: ignore[arg-type]
            self.assertEqual(len(tx_sweep.outputs), 2)
            # Bob sends 2,500 back to Alice in the same epoch
            tx_b2a, _ = bob.build_transfer(client_b, alice.address, 2_500, memo=b"b2a")  # type: ignore[arg-type]
            self.assertEqual(len(tx_b2a.outputs), 2)

            r1 = client_a.stage_transfer(tx_sweep)
            self.assertEqual(r1["staged_count"], 1)
            # Intra-epoch double-spend must be rejected before flush
            with self.assertRaises(RuntimeError) as ds_cm:
                client_a.stage_transfer(tx_sweep)
            self.assertIn("400", str(ds_cm.exception))

            r2 = client_b.stage_transfer(tx_b2a)
            self.assertEqual(r2["staged_count"], 2)

            flushed = client_a.flush_epoch()
            self.assertEqual(flushed["committed_transfers"], 2)
            self.assertEqual(flushed["new_notes"], 4)  # 2 transfers x fixed 2 outputs, shuffled

            client_a.sync()
            client_b.sync()
            alice.scan(client_a)  # type: ignore[arg-type]
            bob.scan(client_b)  # type: ignore[arg-type]
            self.assertEqual(alice.balance(), 2_500)
            self.assertEqual(bob.balance(), 47_500)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
