#!/usr/bin/env python3
"""Stdlib unittest suite for regtest_commerce_dcan_e2e.py."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import unittest

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import regtest_commerce_dcan_e2e as dcan_e2e  # noqa: E402


class TestRegtestCommerceDcanE2E(unittest.TestCase):
    def test_full_six_stage_simulated_e2e_with_real_mastercoin_tx(self) -> None:
        summary = dcan_e2e.run_commerce_dcan_e2e(mode="simulated")
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["mode"], "simulated")
        self.assertTrue(summary["stage1_commerce_e2e_ok"])
        self.assertTrue(summary["stage2_legal_hold_gate"]["pre_sale_allowed"])
        self.assertEqual(summary["stage2_legal_hold_gate"]["held_blocked_code"], "deny/legal_hold_active")
        self.assertTrue(summary["stage2_legal_hold_gate"]["legitimate_release_cleared"])
        self.assertTrue(summary["stage3_payment_tx"]["signed"])
        self.assertEqual(summary["stage3_payment_tx"]["type_int"], 0)
        self.assertEqual(summary["stage4_dcan_anchor"]["script_bytes"], 75)
        self.assertTrue(summary["stage4_dcan_anchor"]["op_return_parity"])
        self.assertTrue(summary["stage4_dcan_anchor"]["rust_tx_verified"])
        self.assertTrue(summary["stage4_dcan_anchor"]["rust_inclusion_verified"])
        self.assertTrue(summary["stage4_dcan_anchor"]["rust_op_return_verified"])
        self.assertGreaterEqual(summary["stage5_confirmations"]["payment_confirmations"], 1)
        self.assertGreaterEqual(summary["stage5_confirmations"]["anchor_confirmations"], 1)
        self.assertEqual(summary["stage5_confirmations"]["anchor_data_prefix"], "4443414e01")
        self.assertTrue(summary["stage6_adversarial"]["voided_order_refused"])
        self.assertTrue(summary["stage6_adversarial"]["zero_pii_verified"])
        self.assertTrue(summary["stage6_adversarial"]["tampered_chain_hash_rejected"])
        self.assertTrue(summary["stage6_adversarial"]["bit_flipped_op_return_rejected"])

    def test_legal_hold_anti_stranger_release_and_cross_vault_checks(self) -> None:
        ch = hashlib.sha256(b"hold-unit-event").hexdigest()
        root = dcan_e2e.ductor_leaf_hash(ch).hex()
        dcan_hex = dcan_e2e.encode_dcan_v1(3, 1, root, dcan_e2e.RECORD_CONTRACT_DCAN_PROFILE).hex()
        base = {
            "vault_id": "v-100",
            "vault_status": "Active",
            "owner_pubkey": dcan_e2e.ISSUER_PUBKEY,
            "dcan_hex": dcan_hex,
            "chain_hash": ch,
            "profile": dcan_e2e.RECORD_CONTRACT_DCAN_PROFILE,
            "legal_holds": [],
            "hold_releases": [],
        }
        self.assertTrue(dcan_e2e.verify_record_legal_holds(base, dcan_e2e.ISSUER_PUBKEY)["checkout_allowed"])
        self.assertEqual(dcan_e2e.verify_record_legal_holds(base, dcan_e2e.USER_PUBKEY)["code"], "deny/owner_mismatch")
        self.assertEqual(
            dcan_e2e.verify_record_legal_holds({**base, "vault_status": "Frozen"}, dcan_e2e.ISSUER_PUBKEY)["code"],
            "deny/vault_not_active",
        )
        self.assertEqual(
            dcan_e2e.verify_record_legal_holds(
                {**base, "legal_holds": [{"hold_id": "h1", "vault_id": "v-other", "placed_by": "court", "placed_unix": 100}]},
                dcan_e2e.ISSUER_PUBKEY,
            )["code"],
            "deny/cross_vault_hold",
        )

        held = {
            **base,
            "legal_holds": [{"hold_id": "h1", "vault_id": "v-100", "placed_by": "court-1", "placed_unix": 1000}],
            "hold_releases": [
                {"hold_id": "h1", "vault_id": "v-100", "released_by": "stranger", "released_unix": 2000},
                {"hold_id": "h1", "vault_id": "v-999", "released_by": "court-1", "released_unix": 2000},
                {"hold_id": "h1", "vault_id": "v-100", "released_by": "court-1", "released_unix": 999},
            ],
        }
        res = dcan_e2e.verify_record_legal_holds(held, dcan_e2e.ISSUER_PUBKEY)
        self.assertFalse(res["checkout_allowed"])
        self.assertEqual(
            [r["reason"] for r in res["rejected_releases"]],
            ["stranger_release_denied", "cross_vault_release", "release_before_hold"],
        )

        cleared = {
            **held,
            "hold_releases": [
                *held["hold_releases"],
                {"hold_id": "h1", "vault_id": "v-100", "released_by": "court-1", "released_unix": 1000},
            ],
        }
        self.assertTrue(dcan_e2e.verify_record_legal_holds(cleared, dcan_e2e.ISSUER_PUBKEY)["checkout_allowed"])

    def test_zero_pii_transfer_bundle_and_refusals(self) -> None:
        txid = "aa" * 32
        rcpt = "bb" * 32
        bundle = dcan_e2e.build_zero_pii_pos_transfer_bundle(
            status="paid",
            invoice_id="POS-99",
            vault_id="vault-99",
            payment_txid=txid,
            receipt_commitment_sha256=rcpt,
            asset="MSC",
            total_atomic=100_000,
            warranty_days=180,
            seller_pubkey=dcan_e2e.ISSUER_PUBKEY,
            buyer_pubkey=dcan_e2e.USER_PUBKEY,
            issued_at_unix=1_800_000_000,
            profile=dcan_e2e.TITLE_DCAN_PROFILE,
        )
        self.assertEqual(len(bundle["dcan_hex"]), 130)
        self.assertEqual(len(bundle["op_return_hex"]), 150)
        self.assertTrue(bundle["op_return_hex"].startswith("6a496f6d6e69000000c84443414e01"))
        self.assertTrue(dcan_e2e.FORBIDDEN_PII_KEYS.isdisjoint(json.loads(bundle["canonical_event_json"]).keys()))

        with self.assertRaises(ValueError):
            dcan_e2e.build_zero_pii_pos_transfer_bundle(
                status="voided",
                invoice_id="POS-99",
                vault_id="vault-99",
                payment_txid=txid,
                receipt_commitment_sha256=rcpt,
                asset="MSC",
                total_atomic=100_000,
                warranty_days=180,
                seller_pubkey=dcan_e2e.ISSUER_PUBKEY,
                buyer_pubkey=dcan_e2e.USER_PUBKEY,
                issued_at_unix=1_800_000_000,
            )
        with self.assertRaises(ValueError):
            dcan_e2e.build_zero_pii_pos_transfer_bundle(
                status="paid",
                invoice_id="POS-99",
                vault_id="vault-99",
                payment_txid=txid,
                receipt_commitment_sha256=rcpt,
                asset="MSC",
                total_atomic=100_000,
                warranty_days=180,
                seller_pubkey=dcan_e2e.ISSUER_PUBKEY,
                buyer_pubkey=dcan_e2e.ISSUER_PUBKEY,
                issued_at_unix=1_800_000_000,
            )


if __name__ == "__main__":
    unittest.main()
