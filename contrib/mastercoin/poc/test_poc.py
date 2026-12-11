"""Unit tests for the Mastercoin Shielded Layer PoC cryptography and wallet logic."""

from __future__ import annotations

import unittest

from . import crypto
from .wallet import AuditorScanner, ShieldedWallet


class TestShieldedCrypto(unittest.TestCase):
    def setUp(self) -> None:
        self.alice = ShieldedWallet("Alice", b"test-seed-alice")
        self.bob = ShieldedWallet("Bob", b"test-seed-bob")

    def test_range_proof_valid_and_tamper(self) -> None:
        r = crypto.random_scalar()
        val = 123_456_789
        c = crypto.pedersen_commit(val, r)
        ctx = b"range-test"
        rp = crypto.prove_range(val, r, ctx)
        self.assertTrue(crypto.verify_range(c, rp, ctx))
        # Wrong commitment must fail
        c_bad = crypto.pedersen_commit(val + 1, r)
        self.assertFalse(crypto.verify_range(c_bad, rp, ctx))
        # Wrong context must fail
        self.assertFalse(crypto.verify_range(c, rp, b"other-ctx"))

    def test_shielded_transfer_soundness_and_tamper(self) -> None:
        c0, p0, r0, env0 = crypto.derive_stealth_output(self.alice.address, 5000, 1, b"in")
        c1, p1, _, _ = crypto.derive_stealth_output(self.bob.address, 2000, 1, b"decoy1")
        c2, p2, _, _ = crypto.derive_stealth_output(self.bob.address, 3000, 1, b"decoy2")
        ring = [(c0, p0), (c1, p1), (c2, p2)]

        dec = crypto.try_decrypt_envelope(
            self.alice.view_sk, self.alice.spend_pk_pt, c0, p0, env0
        )
        self.assertIsNotNone(dec)
        amt, aid, blind, memo, tweak = dec
        self.assertEqual((amt, aid, memo), (5000, 1, b"in"))
        note_sk = (self.alice.spend_sk + tweak) % crypto.N

        tx = crypto.build_shielded_transfer(
            ring=ring,
            secret_index=0,
            input_amount=amt,
            input_blinding=blind,
            note_sk=note_sk,
            recipients=[(self.bob.address, 1500, b"pay"), (self.alice.address, 3500, b"chg")],
            asset_id=1,
        )
        ok, reason = crypto.verify_shielded_transfer(ring, tx)
        self.assertTrue(ok, reason)

        # Deterministic nullifier: rebuilding a spend of the same note yields identical nullifier
        tx_dup = crypto.build_shielded_transfer(
            ring=ring,
            secret_index=0,
            input_amount=amt,
            input_blinding=blind,
            note_sk=note_sk,
            recipients=[(self.bob.address, 5000, b"double")],
            asset_id=1,
        )
        self.assertEqual(tx.nullifier, tx_dup.nullifier)

        # Forging exit amount breaks balance/ring proof
        tx.exit_amount = 10
        tx.exit_address = "mFakeAddr"
        ok_bad, _ = crypto.verify_shielded_transfer(ring, tx)
        self.assertFalse(ok_bad)

    def test_auditor_view_key_decrypts_without_spend_key(self) -> None:
        c, p, _, env = crypto.derive_stealth_output(self.bob.address, 4200, 7, b"invoice-42")
        spend_pk, view_sk = self.bob.export_incoming_view_key()
        auditor = AuditorScanner(spend_pk, view_sk)
        # Auditor decrypts Bob's note using only (spend_pk, view_sk)
        dec = crypto.try_decrypt_envelope(
            auditor.view_sk, auditor.spend_pk_pt, c, p, env
        )
        self.assertIsNotNone(dec)
        self.assertEqual(dec[0], 4200)
        self.assertEqual(dec[1], 7)
        self.assertEqual(dec[3], b"invoice-42")

        # Alice's view key cannot decrypt Bob's note
        dec_alice = crypto.try_decrypt_envelope(
            self.alice.view_sk, self.alice.spend_pk_pt, c, p, env
        )
        self.assertIsNone(dec_alice)


if __name__ == "__main__":
    unittest.main()
