"""Unit tests for the offline stdlib Record Contract v1 & Bitcoin L1 DCAN verifier."""
from __future__ import annotations

import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path

from contrib.mastercoin.tools import record_contract_verify as rcv


def _build_dcan_hex(epoch_seq: int, entry_count: int, merkle_root: bytes) -> str:
    profile = rcv.ductor_profile_digest(rcv.RECORD_CONTRACT_DCAN_PROFILE)
    raw = (
        rcv.DUCTOR_ANCHOR_MAGIC
        + bytes([rcv.DUCTOR_ANCHOR_VERSION])
        + struct.pack(">QI", epoch_seq, entry_count)
        + merkle_root
        + profile
    )
    assert len(raw) == 65
    return raw.hex()


class TestRecordContractVerify(unittest.TestCase):
    def test_selective_proof_roundtrip_and_tamper_rejection(self) -> None:
        hashes = [hashlib.sha256(f"event-{i}".encode()).hexdigest() for i in range(6)]
        root = rcv.ductor_merkle_root(hashes)
        anchor_hex = _build_dcan_hex(7, len(hashes), root)

        for idx in range(len(hashes)):
            path = rcv.ductor_merkle_path(hashes, idx)
            bundle = {
                "entry_index": idx,
                "entry_count": len(hashes),
                "entry": {
                    "event_id": f"ev-{idx}",
                    "kind": "payment_callback/v1",
                    "chain_hash_hex": hashes[idx],
                },
                "audit_path_hex": path,
                "anchor_bytes_hex": anchor_hex,
            }
            res = rcv.verify_selective_proof_bundle(bundle)
            self.assertTrue(res["verified"])
            self.assertEqual(res["entry_index"], idx)

        # Tampered leaf hash fails closed
        bad_bundle = {
            "entry_index": 2,
            "entry_count": len(hashes),
            "entry": {
                "event_id": "ev-2",
                "kind": "payment_callback/v1",
                "chain_hash_hex": "ff" * 32,
            },
            "audit_path_hex": rcv.ductor_merkle_path(hashes, 2),
            "anchor_bytes_hex": anchor_hex,
        }
        with self.assertRaises(rcv.RecordVerifyError):
            rcv.verify_selective_proof_bundle(bad_bundle)

        # CLI roundtrip
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "proof.json"
            p.write_text(json.dumps(bundle), encoding="utf-8")
            self.assertEqual(rcv.main(["--proof", str(p), "--json"]), 0)

    def test_grant_evaluator_controller_handoff_policy_survey_and_warranty(self) -> None:
        vault = {
            "vault_id": "vault-home-42",
            "status": "active",
            "current_controller": "02" + "22" * 32,
        }
        base_grant = {
            "vault_id": "vault-home-42",
            "kind": "warranty",
            "claim_policy": "warranty-packet-v1",
            "issuer_pubkey": "02" + "22" * 32,
            "expires_unix": 1_900_000_000,
        }

        # Warranty grant deliverable without manufacturer reply (#269)
        ok = rcv.evaluate_grant_policy(vault, base_grant, 1_800_000_000)
        self.assertTrue(ok["allowed"])
        self.assertTrue(ok["deliverable_without_reply"])

        # Prior owner refused (#269)
        old_owner = dict(base_grant, issuer_pubkey="02" + "11" * 32)
        self.assertEqual(
            rcv.evaluate_grant_policy(vault, old_owner, 1_800_000_000)["reason"],
            "deny/not_current_controller",
        )

        # Unknown claim policy refused (#322)
        bad_pol = dict(base_grant, claim_policy="unknown-policy-v9")
        self.assertEqual(
            rcv.evaluate_grant_policy(vault, bad_pol, 1_800_000_000)["reason"],
            "deny/unknown_claim_policy",
        )

        # Non-text survey plan refused (#322)
        bad_survey = dict(base_grant, kind="survey", survey_plan_text=12345)
        self.assertEqual(
            rcv.evaluate_grant_policy(vault, bad_survey, 1_800_000_000)["reason"],
            "deny/survey_plan_not_text",
        )

        # Expired grant refused
        self.assertEqual(
            rcv.evaluate_grant_policy(vault, base_grant, 1_900_000_001)["reason"],
            "deny/quote_expired",
        )

    def test_public_projection_privacy_leak_detector(self) -> None:
        root = rcv.ductor_merkle_root(["aa" * 32])
        anchor_hex = _build_dcan_hex(1, 1, root)
        pub = json.dumps({
            "schema": "mastercoin.record-public/v1",
            "project_id": "proj-1",
            "vault_id": "vault-1",
            "property_id": 31,
            "status": "settled",
            "approved_total_atomic": 1_200_000_000,
            "settled_total_atomic": 1_200_000_000,
            "refunded_total_atomic": 0,
            "evidence_count": 1,
            "dcan_anchor_hex": anchor_hex,
        })
        self.assertTrue(
            rcv.verify_public_projection_privacy(pub, ["SECRET-ACCESS-PIN-4821"])["privacy_ok"]
        )
        # Deliberate private field leak MUST fail (#322)
        leaked = json.dumps({
            "schema": "mastercoin.record-public/v1",
            "project_id": "proj-1 SECRET-ACCESS-PIN-4821",
            "vault_id": "vault-1",
            "property_id": 31,
            "status": "settled",
            "approved_total_atomic": 1_200_000_000,
            "settled_total_atomic": 1_200_000_000,
            "refunded_total_atomic": 0,
            "evidence_count": 1,
            "dcan_anchor_hex": anchor_hex,
        })
        with self.assertRaises(rcv.RecordVerifyError):
            rcv.verify_public_projection_privacy(leaked, ["SECRET-ACCESS-PIN-4821"])


if __name__ == "__main__":
    unittest.main()
