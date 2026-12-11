"""End-to-end tests for Milestone 8:
- Pure-Python RFC 8032 Ed25519 group laws & point encoding
- Cross-Curve DLEQ proof (secp256k1 <-> Ed25519, zero modular-wrap) & tamper rejection
- secp256k1 Schnorr Adaptor Signatures (pre-sign, pre-verify, complete, extract)
- Trustless XMR (L1) <-> Mastercoin L2 Atomic Swap (claim into Hybrid PQ note + timeout refund)
"""

from __future__ import annotations

import hashlib
import unittest

from . import crypto, pq_kem
from .v2 import HybridShieldedAddress, try_decrypt_envelope_pq
from .wallet import ShieldedWallet
from .xmr_swap import (
    XMRMastercoinSwapEngine,
    XMRSwapSpec,
    adaptor_complete,
    adaptor_extract,
    adaptor_pre_sign,
    adaptor_pre_verify,
    ed_add,
    ed_bytes_to_point,
    ed_equal,
    ed_mul_g,
    ed_point_to_bytes,
    generate_adaptor_secret,
    prove_cross_curve_dleq,
    verify_completed_adaptor_sig,
    verify_cross_curve_dleq,
)


def _make_pq_wallet(name: str, seed: bytes):
    w = ShieldedWallet(name, seed)
    pq_sk = pq_kem.derive_hybrid_pq_keypair(seed)
    pq_addr = HybridShieldedAddress(spend_pk=w.address.spend_pk, pq_view_pk=pq_sk.public_key())
    return w, pq_sk, pq_addr


class TestMilestone8XMRAdaptorSwap(unittest.TestCase):
    def test_ed25519_group_laws_and_cross_curve_dleq(self) -> None:
        p1 = ed_mul_g(123456)
        p2 = ed_mul_g(789012)
        p_sum = ed_mul_g(123456 + 789012)
        self.assertTrue(ed_equal(ed_add(p1, p2), p_sum))
        enc = ed_point_to_bytes(p_sum)
        self.assertEqual(len(enc), 32)
        self.assertTrue(ed_equal(ed_bytes_to_point(enc), p_sum))

        # Valid Cross-Curve DLEQ (secp256k1 <-> Ed25519)
        t, _, _ = generate_adaptor_secret()
        t_secp, t_ed, proof = prove_cross_curve_dleq(t, context=b"swap-ctx-1", rounds=64)
        self.assertTrue(verify_cross_curve_dleq(t_secp, t_ed, proof, context=b"swap-ctx-1"))

        # Wrong context must fail
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed, proof, context=b"wrong-ctx"))

        # Mismatched Ed25519 point (different secret t2) must fail
        _, _, t_ed_other = generate_adaptor_secret()
        self.assertFalse(verify_cross_curve_dleq(t_secp, t_ed_other, proof, context=b"swap-ctx-1"))

    def test_xmr_to_mastercoin_l2_adaptor_swap_and_timeout_refund(self) -> None:
        maker, maker_pq_sk, maker_addr = _make_pq_wallet("Maker-L2", b"m8-xmr-maker")
        taker, taker_pq_sk, taker_addr = _make_pq_wallet("Taker-XMR", b"m8-xmr-taker")

        engine = XMRMastercoinSwapEngine(initial_epoch=50)
        swap_id = hashlib.sha256(b"xmr-usdt-swap-001").digest()

        # 1. Generate cross-curve adaptor secret t and DLEQ proof (T_secp <-> T_ed)
        t, _, _ = generate_adaptor_secret()
        t_secp, t_ed, dleq = prove_cross_curve_dleq(t, context=swap_id, rounds=64)

        spec = XMRSwapSpec(
            swap_id=swap_id,
            l2_asset_id=31,                  # USDT on Mastercoin L2
            l2_amount=500_000_000_000,       # 5,000.00000000 USDT
            xmr_piconeros=25_000_000_000_000, # 25.0 XMR on Monero L1
            t_secp_bytes=t_secp,
            t_ed_bytes=t_ed,
            maker_pk=maker.address.spend_pk,
            taker_address=taker_addr,
            maker_refund_address=maker_addr,
            refund_epoch=60,
        )

        # 2. Maker creates secp256k1 adaptor pre-signature and locks L2 escrow
        pre_sig = adaptor_pre_sign(maker.spend_sk, t_secp, spec.claim_message())
        self.assertTrue(adaptor_pre_verify(maker.address.spend_pk, t_secp, spec.claim_message(), pre_sig))
        engine.lock_l2_escrow(spec, dleq, pre_sig)

        # 3. Maker claims XMR on Monero L1 (revealing t); Taker completes adaptor signature
        #    and atomically claims a fresh Blinded + 1,229B Hybrid PQ note on Mastercoin L2!
        completed_sig = adaptor_complete(pre_sig, t, t_secp)
        self.assertTrue(verify_completed_adaptor_sig(maker.address.spend_pk, spec.claim_message(), completed_sig))
        self.assertEqual(adaptor_extract(pre_sig, completed_sig), t)

        t_extracted, claim_note = engine.claim_l2_with_adaptor(swap_id, completed_sig)
        self.assertEqual(t_extracted, t)
        dec_taker = try_decrypt_envelope_pq(
            taker_pq_sk,
            taker.spend_pk_pt,
            crypto.bytes_to_point(claim_note.commitment),
            crypto.bytes_to_point(claim_note.note_pk),
            claim_note.envelope,
        )
        assert dec_taker
        self.assertEqual((dec_taker[0], dec_taker[1], dec_taker[3]), (500_000_000_000, 31, b"xmr-swap:claim"))

        # Double-claim must fail
        with self.assertRaises(ValueError):
            engine.claim_l2_with_adaptor(swap_id, completed_sig)

        # 4. Timeout refund scenario when counterparty never locks XMR
        swap_id_to = hashlib.sha256(b"xmr-usdt-swap-timeout").digest()
        t2, _, _ = generate_adaptor_secret()
        t2_secp, t2_ed, dleq2 = prove_cross_curve_dleq(t2, context=swap_id_to, rounds=64)
        spec_to = XMRSwapSpec(
            swap_id=swap_id_to,
            l2_asset_id=1,                    # OMNI
            l2_amount=10_000_000_000,         # 100 OMNI
            xmr_piconeros=5_000_000_000_000,  # 5 XMR
            t_secp_bytes=t2_secp,
            t_ed_bytes=t2_ed,
            maker_pk=maker.address.spend_pk,
            taker_address=taker_addr,
            maker_refund_address=maker_addr,
            refund_epoch=65,
        )
        pre_sig2 = adaptor_pre_sign(maker.spend_sk, t2_secp, spec_to.claim_message())
        engine.lock_l2_escrow(spec_to, dleq2, pre_sig2)

        ref_ctx = b"Mastercoin:XMRSwapRefund:v1" + swap_id_to + (65).to_bytes(8, "big")
        ref_sig = crypto.prove_schnorr(maker.spend_sk, ref_ctx)

        # Premature refund at epoch 50 must fail
        with self.assertRaises(PermissionError):
            engine.refund_maker_after_timeout(swap_id_to, ref_sig)

        # Refund at epoch 65 succeeds into a fresh Hybrid PQ note for Maker
        engine.advance_epoch(15)  # epoch = 65
        ref_note = engine.refund_maker_after_timeout(swap_id_to, ref_sig)
        dec_ref = try_decrypt_envelope_pq(
            maker_pq_sk,
            maker.spend_pk_pt,
            crypto.bytes_to_point(ref_note.commitment),
            crypto.bytes_to_point(ref_note.note_pk),
            ref_note.envelope,
        )
        assert dec_ref
        self.assertEqual((dec_ref[0], dec_ref[1], dec_ref[3]), (10_000_000_000, 1, b"xmr-swap:refund"))


if __name__ == "__main__":
    unittest.main()
