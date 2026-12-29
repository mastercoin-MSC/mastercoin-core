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


def _build_chained_entries(count: int) -> list[dict]:
    entries = []
    prev = rcv.RECORD_CHAIN_GENESIS_HEX
    for idx in range(count):
        event_id = "quote-created" if idx == 0 else f"ev-{idx}"
        kind = "quote/v1" if idx == 0 else "payment_callback/v1"
        decision_digest_hex = hashlib.sha256(f"decision-{idx}".encode()).hexdigest()
        recorded_unix = 1_800_000_000 + idx * 10
        chain_hash_hex = rcv.compute_evidence_chain_hash_hex(
            seq=idx,
            prev_chain_hash_hex=prev,
            event_id=event_id,
            kind=kind,
            decision_digest_hex=decision_digest_hex,
            recorded_unix=recorded_unix,
        )
        entries.append(
            {
                "seq": idx,
                "prev_chain_hash_hex": prev,
                "event_id": event_id,
                "kind": kind,
                "decision_digest_hex": decision_digest_hex,
                "recorded_unix": recorded_unix,
                "chain_hash_hex": chain_hash_hex,
            }
        )
        prev = chain_hash_hex
    return entries


class TestRecordContractVerify(unittest.TestCase):
    def test_selective_proof_roundtrip_and_claim_forgery_rejection(self) -> None:
        entries = _build_chained_entries(6)
        hashes = [e["chain_hash_hex"] for e in entries]
        root = rcv.ductor_merkle_root(hashes)
        anchor_hex = _build_dcan_hex(7, len(hashes), root)

        bundle = None
        for idx, entry in enumerate(entries):
            path = rcv.ductor_merkle_path(hashes, idx)
            bundle = {
                "entry_index": idx,
                "entry_count": len(hashes),
                "entry": dict(entry),
                "audit_path_hex": path,
                "anchor_bytes_hex": anchor_hex,
            }
            res = rcv.verify_selective_proof_bundle(bundle)
            self.assertTrue(res["verified"])
            self.assertEqual(res["entry_index"], idx)
            self.assertEqual(res["seq"], idx)
            self.assertEqual(res["event_id"], entry["event_id"])
            self.assertEqual(res["kind"], entry["kind"])
            self.assertEqual(res["decision_digest_hex"], entry["decision_digest_hex"])
            self.assertEqual(res["recorded_unix"], entry["recorded_unix"])

        # Negative regression tests: mutating ANY disclosed claim while keeping
        # chain_hash_hex + audit_path_hex fixed MUST fail closed!
        base_idx = 2
        base_bundle = {
            "entry_index": base_idx,
            "entry_count": len(hashes),
            "entry": dict(entries[base_idx]),
            "audit_path_hex": rcv.ductor_merkle_path(hashes, base_idx),
            "anchor_bytes_hex": anchor_hex,
        }
        rcv.verify_selective_proof_bundle(base_bundle)

        mutations = [
            ("event_id", "forged-payment-event"),
            ("kind", "quote/v1"),
            ("decision_digest_hex", "aa" * 32),
            ("recorded_unix", entries[base_idx]["recorded_unix"] + 1),
            ("prev_chain_hash_hex", "bb" * 32),
            ("seq", base_idx + 1),
            ("seq", 0),
            ("chain_hash_hex", "ff" * 32),
        ]
        for field, bad_val in mutations:
            forged = {
                **base_bundle,
                "entry": {**base_bundle["entry"], field: bad_val},
            }
            with self.subTest(mutated_field=field, bad_val=bad_val):
                with self.assertRaises(rcv.RecordVerifyError):
                    rcv.verify_selective_proof_bundle(forged)

        # Forging genesis (index 0) kind from "quote/v1" -> "payment_callback/v1" MUST fail
        genesis_forged = {
            "entry_index": 0,
            "entry_count": len(hashes),
            "entry": {**entries[0], "kind": "payment_callback/v1"},
            "audit_path_hex": rcv.ductor_merkle_path(hashes, 0),
            "anchor_bytes_hex": anchor_hex,
        }
        with self.assertRaises(rcv.RecordVerifyError):
            rcv.verify_selective_proof_bundle(genesis_forged)

        # Missing required binding fields (prev_chain_hash_hex / seq / decision_digest_hex / recorded_unix)
        for missing_key in ("seq", "prev_chain_hash_hex", "decision_digest_hex", "recorded_unix"):
            incomplete_entry = dict(base_bundle["entry"])
            del incomplete_entry[missing_key]
            with self.subTest(missing_key=missing_key):
                with self.assertRaises(rcv.RecordVerifyError):
                    rcv.verify_selective_proof_bundle({**base_bundle, "entry": incomplete_entry})

        # Recomputing chain_hash_hex for a forged event_id passes local hash check
        # but MUST fail Merkle inclusion against the L1 DCAN anchor!
        forged_entry = {**entries[base_idx], "event_id": "forged-cb"}
        forged_entry["chain_hash_hex"] = rcv.compute_evidence_chain_hash_hex(
            seq=forged_entry["seq"],
            prev_chain_hash_hex=forged_entry["prev_chain_hash_hex"],
            event_id=forged_entry["event_id"],
            kind=forged_entry["kind"],
            decision_digest_hex=forged_entry["decision_digest_hex"],
            recorded_unix=forged_entry["recorded_unix"],
        )
        with self.assertRaises(rcv.RecordVerifyError):
            rcv.verify_selective_proof_bundle({**base_bundle, "entry": forged_entry})

        # Non-genesis entry claiming all-zero prev_chain_hash_hex MUST fail
        bad_non_genesis = {**entries[base_idx], "prev_chain_hash_hex": rcv.RECORD_CHAIN_GENESIS_HEX}
        with self.assertRaises(rcv.RecordVerifyError):
            rcv.verify_selective_proof_bundle({**base_bundle, "entry": bad_non_genesis})

        # CLI roundtrip
        assert bundle is not None
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "proof.json"
            p.write_text(json.dumps(bundle), encoding="utf-8")
            self.assertEqual(rcv.main(["--proof", str(p), "--json"]), 0)
            p_bad = Path(tmp) / "forged.json"
            p_bad.write_text(json.dumps(genesis_forged), encoding="utf-8")
            self.assertEqual(rcv.main(["--proof", str(p_bad), "--json"]), 1)

    def test_canonical_chain_hash_cross_language_vector(self) -> None:
        h0 = rcv.compute_evidence_chain_hash_hex(
            seq=0,
            prev_chain_hash_hex=rcv.RECORD_CHAIN_GENESIS_HEX,
            event_id="quote-created",
            kind="quote/v1",
            decision_digest_hex="11" * 32,
            recorded_unix=1_800_000_000,
        )
        h1 = rcv.compute_evidence_chain_hash_hex(
            seq=1,
            prev_chain_hash_hex=h0,
            event_id="cb-owner-01",
            kind="payment_callback/v1",
            decision_digest_hex="22" * 32,
            recorded_unix=1_800_000_301,
        )
        self.assertEqual(
            h0,
            "46df35aa1d5b088eab167a1b4d5cec7c99ca22a0eed0cb61eb656ecec82ef658",
        )
        self.assertEqual(
            h1,
            "29412b402ccea438bf452a6461cb49fe5ed1c8712e96476c90d87cf50567699e",
        )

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
