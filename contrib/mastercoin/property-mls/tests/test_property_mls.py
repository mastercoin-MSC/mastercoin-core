#!/usr/bin/env python3
"""Exhaustive unittest suite for the Open MLS importer & dossier verifier."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
PKG = HERE.parents[1]
sys.path.insert(0, str(PKG))

from dossier_verifier import (PrivacyFirewallError, VerificationError,
                              anchor_from_hex, build_chain, check_handoff,
                              disaster_recovery_rollup, decode_anchor,
                              encode_anchor, inclusion_proof, merkle_root,
                              score_health_report, verify_anchor, verify_chain,
                              verify_dossier, verify_inclusion)
from reso_mls_bridge import (ImportRejected, OpenMlsRegistry, calc_closing_split,
                             import_idx_csv, import_reso_json, neutralize_formula)

CLI = PKG / "cli.py"

GOOD_RESO = json.dumps({"value": [{
    "ParcelNumber": "APN-001", "Geohash": "9q8yyk", "LivingArea": 1800,
    "ListPrice": 50000000, "BuyerBrokerCompensationBps": 250,
    "ListingBrokerCompensationBps": 250, "TitleFeeBps": 100,
    "UnparsedAddress": "1 Main St"}]})

GOOD_CSV = ("parcel_id,geohash,sqft,asking_price,offered_buyer_broker_bps,"
            "listing_broker_bps,title_fee_bps,address\n"
            "APN-002,9q8yyk,2000,75000000,200,200,50,2 Oak Ave\n")


def reso_with(**over):
    rec = {"ParcelNumber": "APN-001", "Geohash": "9q8yyk", "LivingArea": 1800,
           "ListPrice": 50000000}
    rec.update(over)
    return json.dumps({"value": [rec]})


class TestResoJson(unittest.TestCase):
    def test_good_import(self):
        out = import_reso_json(GOOD_RESO)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].schema, "mastercoin-open-mls/v1")
        self.assertEqual(out[0].parcel_id, "APN-001")
        self.assertEqual(out[0].offered_buyer_broker_bps, 250)

    def test_bare_list_and_single_object(self):
        rec = json.loads(GOOD_RESO)["value"][0]
        self.assertEqual(len(import_reso_json(json.dumps([rec]))), 1)
        self.assertEqual(len(import_reso_json(json.dumps(rec))), 1)

    def test_bad_parcel_rejected(self):
        for bad in ("", "!!", "a b", None, 42):
            with self.assertRaises(ImportRejected):
                import_reso_json(reso_with(ParcelNumber=bad))

    def test_geohash_bounds(self):
        for bad in ("9q8", "9q8yyk1234567", "9q8yy!", "llll", None):
            with self.assertRaises(ImportRejected):
                import_reso_json(reso_with(Geohash=bad))
        for good in ("9q8y", "9q8yyk123456"):
            self.assertEqual(import_reso_json(reso_with(Geohash=good))[0].geohash, good)

    def test_sqft_must_be_positive(self):
        for bad in (0, -5, "1800", None, True):
            with self.assertRaises(ImportRejected):
                import_reso_json(reso_with(LivingArea=bad))

    def test_price_bounds(self):
        with self.assertRaises(ImportRejected):
            import_reso_json(reso_with(ListPrice=(1 << 63)))
        with self.assertRaises(ImportRejected):
            import_reso_json(reso_with(ListPrice=0))
        ok = import_reso_json(reso_with(ListPrice=(1 << 63) - 1))
        self.assertEqual(ok[0].asking_price, (1 << 63) - 1)

    def test_post_nar_caps(self):
        with self.assertRaises(ImportRejected):
            import_reso_json(reso_with(BuyerBrokerCompensationBps=501))
        with self.assertRaises(ImportRejected):
            import_reso_json(reso_with(ListingBrokerCompensationBps=501))
        with self.assertRaises(ImportRejected):
            import_reso_json(reso_with(TitleFeeBps=301))
        ok = import_reso_json(reso_with(BuyerBrokerCompensationBps=500,
                                        ListingBrokerCompensationBps=500, TitleFeeBps=300))
        self.assertEqual(ok[0].title_fee_bps, 300)

    def test_invalid_json_and_empty(self):
        for bad in ("{nope", "[]", "{}", "42", '"x"'):
            with self.assertRaises(ImportRejected):
                import_reso_json(bad)

    def test_oversized_input_rejected(self):
        big = '{"value": []}' + " " * (10 * 1024 * 1024 + 1)
        with self.assertRaises(ImportRejected):
            import_reso_json(big)


class TestIdxCsv(unittest.TestCase):
    def test_good_csv(self):
        out = import_idx_csv(GOOD_CSV)
        self.assertEqual(out[0].parcel_id, "APN-002")
        self.assertEqual(out[0].sqft, 2000)

    def test_reso_header_names(self):
        text = ("ParcelNumber,Geohash,LivingArea,ListPrice\n"
                "APN-003,9q8yyk,1200,1000000\n")
        self.assertEqual(import_idx_csv(text)[0].parcel_id, "APN-003")

    def test_missing_columns_rejected(self):
        with self.assertRaises(ImportRejected):
            import_idx_csv("parcel_id,geohash\nAPN-1,9q8yyk\n")

    def test_formula_neutralized_in_text(self):
        text = GOOD_CSV.replace("2 Oak Ave", "=2+5+cmd|' /C calc'!A0")
        out = import_idx_csv(text)
        self.assertTrue(out[0].address.startswith("'="))
        for prefix in ("+", "-", "@"):
            self.assertEqual(neutralize_formula(prefix + "x"), "'" + prefix + "x")
        self.assertEqual(neutralize_formula("plain"), "plain")

    def test_formula_in_numeric_rejected(self):
        text = GOOD_CSV.replace("2000", "=2000")
        with self.assertRaises(ImportRejected):
            import_idx_csv(text)

    def test_csv_cap_violation_rejected(self):
        text = GOOD_CSV.replace(",200,200,50,", ",501,200,50,")
        with self.assertRaises(ImportRejected):
            import_idx_csv(text)

    def test_oversized_csv_rejected(self):
        with self.assertRaises(ImportRejected):
            import_idx_csv(GOOD_CSV + "x" * (10 * 1024 * 1024 + 1))


class TestClosingSplit(unittest.TestCase):
    def test_conservation(self):
        for price in (1, 999, 50000000, 123456789, (1 << 63) - 1):
            s = calc_closing_split(price, 250, 250, 100)
            self.assertEqual(s["total"], price)
            self.assertEqual(s["buyer_broker_amount"] + s["listing_broker_amount"]
                             + s["title_fee_amount"] + s["mls_cut_amount"]
                             + s["seller_net"], price)

    def test_zero_mls_cut(self):
        s = calc_closing_split(50000000, 500, 500, 300)
        self.assertEqual(s["mls_cut_bps"], 0)
        self.assertEqual(s["mls_cut_amount"], 0)

    def test_caps_enforced(self):
        for kwargs in ({"offered_buyer_broker_bps": 501}, {"listing_broker_bps": 501},
                       {"title_fee_bps": 301}):
            with self.assertRaises(ImportRejected):
                calc_closing_split(100000, **kwargs)

    def test_registry_duplicate_rejected(self):
        reg = OpenMlsRegistry()
        reg.add_all(import_reso_json(GOOD_RESO))
        with self.assertRaises(ImportRejected):
            reg.add_all(import_reso_json(GOOD_RESO))


def sample_records():
    return build_chain([
        {"type": "TitleDeed", "parcel_id": "APN-001"},
        {"type": "InspectionReport", "parcel_id": "APN-001"},
        {"type": "Appraisal", "parcel_id": "APN-001"},
    ])


class TestChainAndAnchor(unittest.TestCase):
    def test_chain_verifies_and_tamper_fails(self):
        records = sample_records()
        self.assertTrue(verify_chain(records))
        bad = [dict(r) for r in records]
        bad[1]["type"] = "Forged"
        self.assertFalse(verify_chain(bad))
        self.assertFalse(verify_chain([]))
        self.assertFalse(verify_chain(None))

    def test_anchor_codec_65_bytes(self):
        records = sample_records()
        leaves = [bytes.fromhex(r["record_hash"]) for r in records]
        anchor = encode_anchor(records[-1]["record_hash"], merkle_root(leaves).hex())
        self.assertEqual(len(anchor), 65)
        decoded = decode_anchor(anchor)
        self.assertEqual(decoded["schema"], "mastercoin-property-dossier/v1")
        self.assertEqual(decoded["chain_head"], records[-1]["record_hash"])
        self.assertTrue(verify_anchor(records, anchor))
        self.assertEqual(anchor_from_hex(anchor.hex())["merkle_root"], decoded["merkle_root"])
        for bad in (b"", anchor[:-1], anchor + b"\x00", bytes([9]) + anchor[1:]):
            with self.assertRaises(VerificationError):
                decode_anchor(bad)
        self.assertFalse(verify_anchor(records, bytes([1]) + b"\x00" * 64))


class TestMerkle(unittest.TestCase):
    def test_inclusion_proofs_all_sizes(self):
        for n in range(1, 18):
            leaves = [f"leaf-{i}".encode() for i in range(n)]
            root = merkle_root(leaves)
            for i in range(n):
                proof = inclusion_proof(leaves, i)
                self.assertTrue(verify_inclusion(leaves[i], i, n, proof, root),
                                f"n={n} i={i}")
                self.assertFalse(verify_inclusion(b"forged", i, n, proof, root))

    def test_proof_wrong_index_fails(self):
        leaves = [b"a", b"b", b"c", b"d"]
        proof = inclusion_proof(leaves, 0)
        self.assertFalse(verify_inclusion(leaves[0], 1, 4, proof, merkle_root(leaves)))


class TestPrivacyFirewall(unittest.TestCase):
    def test_forbidden_types_rejected_in_protected_contexts(self):
        for t in ("BirthRecord", "MedicalSummary", "EducationCredential", "EstateDirective"):
            for ctx in ("underwriting", "sale"):
                with self.assertRaises(PrivacyFirewallError):
                    check_handoff(ctx, ["TitleDeed", t])

    def test_clean_handoff_allowed(self):
        self.assertTrue(check_handoff("underwriting", ["TitleDeed", "Appraisal"]))
        self.assertTrue(check_handoff("archive", ["BirthRecord"]))

    def test_dossier_with_personal_record_rejected(self):
        records = build_chain([{"type": "MedicalSummary"}])
        with self.assertRaises(PrivacyFirewallError):
            verify_dossier({"schema": "mastercoin-property-dossier/v1", "records": records})

    def test_good_dossier_verifies(self):
        records = sample_records()
        leaves = [bytes.fromhex(r["record_hash"]) for r in records]
        anchor = encode_anchor(records[-1]["record_hash"], merkle_root(leaves).hex()).hex()
        result = verify_dossier({"schema": "mastercoin-property-dossier/v1",
                                 "records": records, "anchor": anchor})
        self.assertTrue(result["valid"])
        self.assertTrue(result["anchor_verified"])


class TestHealthReport(unittest.TestCase):
    def test_perfect_score_and_tier(self):
        r = score_health_report({"vault_status": "Clear"})
        self.assertEqual(r["score_bps"], 10000)
        self.assertEqual(r["insurer_discount_bps"], 2000)

    def test_deductions_and_tiers(self):
        r = score_health_report({"vault_status": "Clear", "structural_defects": 2,
                                 "roof_defects": 1})
        self.assertEqual(r["score_bps"], 10000 - 1600 - 400)
        self.assertEqual(r["insurer_discount_bps"], 1000)

    def test_legal_hold_and_disputed_zero(self):
        for state in ("LegalHold", "Disputed"):
            r = score_health_report({"vault_status": state})
            self.assertEqual(r["score_bps"], 0)
            self.assertEqual(r["insurer_discount_bps"], 0)

    def test_score_floor(self):
        r = score_health_report({"vault_status": "Clear", "structural_defects": 100})
        self.assertEqual(r["score_bps"], 0)

    def test_bad_counts_rejected(self):
        with self.assertRaises(VerificationError):
            score_health_report({"vault_status": "Clear", "roof_defects": -1})


class TestDisasterRollup(unittest.TestCase):
    def test_rollup(self):
        m = {"items": [{"name": "structure", "replacement_value": 400000},
                       {"name": "contents", "replacement_value": 50000}]}
        r = disaster_recovery_rollup(m)
        self.assertEqual(r["total_replacement_value"], 450000)
        self.assertEqual(r["item_count"], 2)

    def test_rollup_rejects_bad_values(self):
        for bad in (-1, "x", None, (1 << 63)):
            with self.assertRaises(VerificationError):
                disaster_recovery_rollup({"items": [{"replacement_value": bad}]})


class TestCli(unittest.TestCase):
    def run_cli(self, *argv):
        return subprocess.run([sys.executable, str(CLI), *argv],
                              capture_output=True, text=True, timeout=60)

    def test_import_reso_e2e(self):
        f = Path(self._tmp()) / "feed.json"
        f.write_text(GOOD_RESO)
        proc = self.run_cli("import-reso", str(f))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["listings"][0]["parcel_id"], "APN-001")

    def test_import_csv_e2e(self):
        f = Path(self._tmp()) / "feed.csv"
        f.write_text(GOOD_CSV)
        proc = self.run_cli("import-reso", str(f), "--format", "csv")
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_calc_closing_e2e(self):
        proc = self.run_cli("calc-closing", "50000000", "--buyer-bps", "250",
                            "--listing-bps", "250", "--title-bps", "100")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["total"], 50000000)
        bad = self.run_cli("calc-closing", "50000000", "--buyer-bps", "501")
        self.assertEqual(bad.returncode, 1)

    def test_handoff_check_e2e(self):
        ok = self.run_cli("handoff-check", "underwriting", "TitleDeed,Appraisal")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        bad = self.run_cli("handoff-check", "sale", "TitleDeed,BirthRecord")
        self.assertEqual(bad.returncode, 1)

    def test_verify_underwriting_e2e(self):
        records = sample_records()
        f = Path(self._tmp()) / "dossier.json"
        f.write_text(json.dumps({"schema": "mastercoin-property-dossier/v1",
                                 "records": records}))
        proc = self.run_cli("verify-underwriting", str(f))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["valid"])

    _tmpdir = None

    def _tmp(self):
        import tempfile
        if self._tmpdir is None:
            self._tmpdir = tempfile.mkdtemp()
        return self._tmpdir


if __name__ == "__main__":
    unittest.main()
