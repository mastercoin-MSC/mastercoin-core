"""End-to-end tests for Milestone 6:
- Fixed-supply Smart Properties (genesis Hybrid PQ mint + immutable supply lock)
- Managed Smart Properties (issuer Schnorr-signed Grant/Revoke, max_supply cap, replay protection)
- Issuer Freeze/Unfreeze at peg-out without freezing the bridge reserve address
- Read-only Hybrid PQ Auditor selective disclosure (zero spend_sk)
"""

from __future__ import annotations

import unittest

from . import crypto, pq_kem
from .smart_property import SmartPropertyRegistry, SmartPropertySpec
from .v2 import HybridShieldedAddress, try_decrypt_envelope_pq
from .wallet import ShieldedWallet


def _make_pq_wallet(name: str, seed: bytes):
    w = ShieldedWallet(name, seed)
    pq_sk = pq_kem.derive_hybrid_pq_keypair(seed)
    pq_addr = HybridShieldedAddress(spend_pk=w.address.spend_pk, pq_view_pk=pq_sk.public_key())
    return w, pq_sk, pq_addr


class TestMilestone6SmartProperties(unittest.TestCase):
    def test_fixed_supply_property_is_immutable(self) -> None:
        issuer, _, _ = _make_pq_wallet("Issuer", b"m6-fixed-issuer")
        alice, alice_pq_sk, alice_addr = _make_pq_wallet("Alice", b"m6-fixed-alice")

        reg = SmartPropertyRegistry(bridge_reserve_address="2NBridgeReserve")
        spec = SmartPropertySpec(
            property_id=101,
            name="MasterGold",
            ticker="MGLD",
            divisible=True,
            managed=False,
            issuer_pk=issuer.address.spend_pk,
            max_supply=2_100_000_000_000,  # 21,000 MGLD
            freeze_enabled=False,
        )
        state, note = reg.register_fixed(spec, alice_addr, 2_100_000_000_000, b"mgld-genesis")
        self.assertEqual(state.circulating_supply, 2_100_000_000_000)

        # Alice decrypts her genesis Blinded + Hybrid PQ note
        dec = try_decrypt_envelope_pq(
            alice_pq_sk, alice.spend_pk_pt,
            crypto.bytes_to_point(note.commitment),
            crypto.bytes_to_point(note.note_pk),
            note.envelope,
        )
        assert dec
        self.assertEqual((dec[0], dec[1], dec[3]), (2_100_000_000_000, 101, b"mgld-genesis"))

        # Fixed property rejects further grants even with valid issuer key
        ctx = reg.grant_context(spec, 1000, alice_addr.spend_pk, state.nonce)
        sig = crypto.prove_schnorr(issuer.spend_sk, ctx)
        with self.assertRaises(PermissionError):
            reg.issuer_grant(101, 1000, alice_addr, sig)

    def test_managed_property_grant_revoke_freeze_and_pq_auditor(self) -> None:
        issuer, _, _ = _make_pq_wallet("Issuer", b"m6-managed-issuer")
        rogue, _, _ = _make_pq_wallet("Rogue", b"m6-managed-rogue")
        alice, alice_pq_sk, alice_addr = _make_pq_wallet("Alice", b"m6-managed-alice")
        bob, bob_pq_sk, bob_addr = _make_pq_wallet("Bob", b"m6-managed-bob")

        reg = SmartPropertyRegistry(bridge_reserve_address="2NBridgeReserve")
        spec = SmartPropertySpec(
            property_id=202,
            name="MasterUSD",
            ticker="MUSD",
            divisible=True,
            managed=True,
            issuer_pk=issuer.address.spend_pk,
            max_supply=100_000_000_000,  # 1,000 MUSD cap
            freeze_enabled=True,
        )
        state = reg.register_managed(spec)
        self.assertEqual(state.circulating_supply, 0)

        # 1. Rogue issuer signature rejected
        ctx0 = reg.grant_context(spec, 50_000_000_000, alice_addr.spend_pk, state.nonce)
        bad_sig = crypto.prove_schnorr(rogue.spend_sk, ctx0)
        with self.assertRaises(PermissionError):
            reg.issuer_grant(202, 50_000_000_000, alice_addr, bad_sig)

        # 2. Valid issuer grants 600 MUSD to Alice and 300 MUSD to Bob
        sig_a = crypto.prove_schnorr(issuer.spend_sk, reg.grant_context(spec, 60_000_000_000, alice_addr.spend_pk, state.nonce))
        reg.issuer_grant(202, 60_000_000_000, alice_addr, sig_a, b"mint-alice")

        sig_b = crypto.prove_schnorr(issuer.spend_sk, reg.grant_context(spec, 30_000_000_000, bob_addr.spend_pk, state.nonce))
        reg.issuer_grant(202, 30_000_000_000, bob_addr, sig_b, b"mint-bob")
        self.assertEqual(state.circulating_supply, 90_000_000_000)

        # 3. Exceeding max_supply cap (900 + 200 > 1000) rejected
        sig_cap = crypto.prove_schnorr(issuer.spend_sk, reg.grant_context(spec, 20_000_000_000, alice_addr.spend_pk, state.nonce))
        with self.assertRaises(ValueError):
            reg.issuer_grant(202, 20_000_000_000, alice_addr, sig_cap)

        # 4. Issuer revokes 100 MUSD -> circulating becomes 800 MUSD
        sig_rev = crypto.prove_schnorr(issuer.spend_sk, reg.revoke_context(spec, 10_000_000_000, state.nonce))
        self.assertEqual(reg.issuer_revoke(202, 10_000_000_000, sig_rev), 80_000_000_000)

        # 5. Issuer freeze blocks peg-out to frozen L1 address without freezing the bridge reserve
        sig_bridge = crypto.prove_schnorr(issuer.spend_sk, reg.freeze_context(spec, "2NBridgeReserve", True, state.nonce))
        with self.assertRaises(PermissionError):
            reg.set_freeze(202, "2NBridgeReserve", True, sig_bridge)

        sig_frz = crypto.prove_schnorr(issuer.spend_sk, reg.freeze_context(spec, "1SanctionedAddr", True, state.nonce))
        reg.set_freeze(202, "1SanctionedAddr", True, sig_frz)
        ok_frz, reason = reg.can_pegout(202, "1SanctionedAddr")
        self.assertFalse(ok_frz)
        self.assertIn("frozen", reason)
        self.assertTrue(reg.can_pegout(202, "1CleanAddr")[0])

        # Unfreeze restores peg-out eligibility
        sig_unfrz = crypto.prove_schnorr(issuer.spend_sk, reg.freeze_context(spec, "1SanctionedAddr", False, state.nonce))
        reg.set_freeze(202, "1SanctionedAddr", False, sig_unfrz)
        self.assertTrue(reg.can_pegout(202, "1SanctionedAddr")[0])

        # 6. Read-only PQ Auditor audits Alice's notes without holding Alice's spend_sk
        audited_alice = reg.audit_property_with_pq_view_key(202, alice.address.spend_pk, alice_pq_sk)
        self.assertEqual(len(audited_alice), 1)
        self.assertEqual((audited_alice[0].amount, audited_alice[0].memo), (60_000_000_000, b"mint-alice"))

        # Auditor with Bob's PQ view key sees only Bob's 300 MUSD (never Alice's!)
        audited_bob = reg.audit_property_with_pq_view_key(202, bob.address.spend_pk, bob_pq_sk)
        self.assertEqual(len(audited_bob), 1)
        self.assertEqual((audited_bob[0].amount, audited_bob[0].memo), (30_000_000_000, b"mint-bob"))


if __name__ == "__main__":
    unittest.main()
