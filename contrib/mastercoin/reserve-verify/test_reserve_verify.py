#!/usr/bin/env python3
"""Offline tests for reserve_verify. Stdlib unittest only. No network.

LIVE READ NOT TESTED in CI: fixtures are SYNTHETIC, built only from the
values in the task (Ethereum block 26748306 / 80277818764.39061 USDT,
Tron block 89340419 / 91178109622.66168 USDT). Omni is NOT READ.
Throwaway issuer/auditor keys are generated inside these tests and
never written to disk or printed.
"""
import copy
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reserve_verify as rv  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
TOOL = os.path.join(HERE, "reserve_verify.py")


def build_bundle(outdir):
    """Build a valid snapshot+attestation+anchor bundle in outdir. Returns paths."""
    leaves, raw_by_ref = [], {}
    for chain in rv.CHAINS:
        fpath = os.path.join(FIXTURES, f"{chain}_raw.json")
        if os.path.exists(fpath):
            raw = rv.load_json_strict(fpath)
            meta = raw.get("_meta") or {}
            raw_by_ref[f"{chain}_raw.json"] = raw
            leaves.append(rv.build_leaf(chain, raw, f"{chain}_raw.json",
                                        meta.get("endpoint", "fixture"), synthetic=True))
        else:
            leaves.append(rv.build_leaf(chain, None, None, None))
    snap = rv.build_snapshot(leaves)
    snap_path = os.path.join(outdir, "snapshot.json")
    snap_bytes = rv.write_canonical(snap_path, snap)
    os.makedirs(os.path.join(outdir, "raw"), exist_ok=True)
    for name, raw in raw_by_ref.items():
        rv.write_canonical(os.path.join(outdir, "raw", name), raw)
    # throwaway keys inside the test only
    isk = secrets.randbelow(rv._N - 1) + 1
    ask = secrets.randbelow(rv._N - 1) + 1
    if ask == isk:
        ask = ask + 1 if ask + 1 < rv._N else ask - 1
    att = rv.make_attestation(snap_bytes, isk, ask, epoch=1)
    att_path = os.path.join(outdir, "attestation.json")
    rv.write_canonical(att_path, att)
    anchor_path = os.path.join(outdir, "anchor_payload.hex")
    with open(anchor_path, "w", encoding="utf-8") as fh:
        fh.write(att["mcpr1_anchor_hex"] + "\n")
    return snap_path, att_path, anchor_path, snap, att


def run_verify(snap_path, att_path=None, anchor_path=None, tx_path=None):
    cmd = [sys.executable, TOOL, "verify", "--snapshot", snap_path]
    if att_path:
        cmd += ["--attestation", att_path]
    if anchor_path:
        cmd += ["--anchor", anchor_path]
    if tx_path:
        cmd += ["--tx", tx_path]
    return subprocess.run(cmd, capture_output=True, text=True)


def rewrite(path, obj):
    rv.write_canonical(path, obj)


class TestReserveVerify(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        self.snap_path, self.att_path, self.anchor_path, self.snap, self.att = build_bundle(self.dir)

    def tearDown(self):
        self._tmp.cleanup()

    def load(self, path):
        return rv.load_json_strict(path)

    def test_valid_bundle_verifies(self):
        r = run_verify(self.snap_path, self.att_path, self.anchor_path)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("VERIFY OK", r.stdout)

    def test_fixture_values(self):
        leaves = {x["chain"]: x for x in self.snap["leaves"]}
        self.assertEqual(leaves["ethereum"]["total_supply_base_units"]["value"], "80277818764390610")
        self.assertEqual(leaves["ethereum"]["block_height"]["value"], 26748306)
        self.assertEqual(leaves["tron"]["total_supply_base_units"]["value"], "91178109622661680")
        self.assertEqual(leaves["tron"]["block_height"]["value"], 89340419)
        self.assertEqual(leaves["omni"]["read_status"]["value"], "NOT READ")
        self.assertIsNone(leaves["omni"]["total_supply_base_units"]["value"])

    def test_merkle_odd_promotion_and_root(self):
        leaves = self.snap["leaves"]
        self.assertEqual(self.snap["merkle_root"], rv.merkle_root(leaves))
        # manual: 3 leaves -> node(h0,h1), promote h2, root=node(that,h2)
        hs = [rv.leaf_hash(x) for x in sorted(leaves, key=lambda y: y["chain"])]
        n01 = hashlib.sha256(b"\x01" + hs[0] + hs[1]).digest()
        root = hashlib.sha256(b"\x01" + n01 + hs[2]).hexdigest()
        self.assertEqual(self.snap["merkle_root"], root)

    def test_report_sha_and_mcpr1_golden_shape(self):
        with open(self.snap_path, "rb") as fh:
            self.assertEqual(self.att["report_sha256"], hashlib.sha256(fh.read()).hexdigest())
        decoded = rv.decode_mcpr1(bytes.fromhex(self.att["mcpr1_anchor_hex"]))
        self.assertEqual(decoded["property_id"], 31)
        self.assertEqual(decoded["l1_circulating_atomic"], 0)
        self.assertEqual(decoded["offchain_reserves_atomic"], 0)
        self.assertEqual(decoded["attestation_digest"], self.att["attestation_digest"])
        script = bytes.fromhex(self.att["mcpr1_class_c_script_hex"])
        self.assertEqual(len(script), 83)
        self.assertEqual(rv.unwrap_class_c(script).hex(), self.att["mcpr1_anchor_hex"])
        # tx containment check passes when tx is the Class C script hex
        txp = os.path.join(self.dir, "tx.hex")
        with open(txp, "w", encoding="utf-8") as fh:
            fh.write(self.att["mcpr1_class_c_script_hex"] + "\n")
        r = run_verify(self.snap_path, self.att_path, self.anchor_path, txp)
        self.assertEqual(r.returncode, 0, r.stderr)

    ETH_ADDR = "0x" + "1" * 40
    def _eth_raw_with_treasury(self, bal=100):
        raw = copy.deepcopy(rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json")))
        raw["treasury_calls"] = [{"address": self.ETH_ADDR, "response": {"jsonrpc": "2.0", "id": 10, "result": hex(bal)}}]
        return raw
    def _treasury_leaf(self, bal=100):
        return rv.build_leaf("ethereum", self._eth_raw_with_treasury(bal), "ethereum_raw.json",
                             "https://ethereum-rpc.publicnode.com", synthetic=True,
                             treasury={"source": "test-input", "addresses": [self.ETH_ADDR]})
    def _verify_with_eth(self, leaf, raw):
        leaves = []
        for chain in rv.CHAINS:
            if chain == "ethereum":
                leaves.append(leaf)
            elif chain == "tron":
                leaves.append(rv.build_leaf("tron", rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json")), "tron_raw.json", "https://api.trongrid.io", synthetic=True))
            else:
                leaves.append(rv.build_leaf("omni", None, None, None))
        snap = rv.build_snapshot(sorted(leaves, key=lambda x: x["chain"]))
        raws = {"ethereum_raw.json": raw, "tron_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json"))}
        return snap, raws

    def test_treasury_derived(self):
        leaf = self._treasury_leaf()
        self.assertEqual(leaf["treasury"]["addresses"][0]["balance_base_units"], {"value": "100", "source": "chain"})
        self.assertEqual(leaf["treasury"]["authorized_minus_treasury_base_units"]["value"],
                         str(80277818764390610 - 100))
        snap, raws = self._verify_with_eth(leaf, self._eth_raw_with_treasury())
        self.assertTrue(rv.verify_snapshot(snap, raws))

    def test_neg_user_supplied_treasury_balance_labelled_chain(self):
        raw = rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json"))
        with self.assertRaises(rv.VerifyError):
            rv.build_leaf("ethereum", raw, "ethereum_raw.json", "fixture", synthetic=True,
                          treasury={"source": "t", "addresses": [self.ETH_ADDR], "balances_base_units": {self.ETH_ADDR: "100"}})

    def test_neg_altered_treasury_balance(self):
        leaf = self._treasury_leaf()
        leaf["treasury"]["addresses"][0]["balance_base_units"]["value"] = "101"
        snap, raws = self._verify_with_eth(leaf, self._eth_raw_with_treasury())
        with self.assertRaises(rv.VerifyError):
            rv.verify_snapshot(snap, raws)

    def test_neg_treasury_duplicates_case_and_invalid_and_missing_and_over_supply(self):
        raw = self._eth_raw_with_treasury()
        with self.assertRaises(rv.VerifyError):
            rv.build_leaf("ethereum", raw, "x", "fixture", synthetic=True,
                          treasury={"source": "t", "addresses": [self.ETH_ADDR, "0x" + "1" * 39 + "1".upper()] if False else [self.ETH_ADDR, self.ETH_ADDR.upper().replace("0X", "0x")]})
        with self.assertRaises(rv.VerifyError):
            rv.build_leaf("ethereum", raw, "x", "fixture", synthetic=True, treasury={"source": "t", "addresses": ["0xabc"]})
        with self.assertRaises(rv.VerifyError):
            rv.build_leaf("ethereum", rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json")), "x", "fixture", synthetic=True,
                          treasury={"source": "t", "addresses": [self.ETH_ADDR]})
        with self.assertRaises(rv.VerifyError):
            self._treasury_leaf(bal=80277818764390610 + 1)

    def test_omni_whole_number_and_property(self):
        raw = {"property": {"result": {"propertyid": 31, "totaltokens": "123"}},
               "blockcount": {"result": 100}, "blockhash": {"result": "ab" * 32}, "blockcount_after": {"result": 100}}
        self.assertEqual(rv.parse_omni_raw(raw)["total_supply_base_units"], str(123 * 10 ** 8))
        raw["property"]["result"]["propertyid"] = 32
        with self.assertRaises(rv.VerifyError):
            rv.parse_omni_raw(raw)

    def test_neg_changed_tron_omni_block(self):
        raw = copy.deepcopy(rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json")))
        raw["block_after"]["block_header"]["raw_data"]["number"] += 1
        with self.assertRaises(rv.VerifyError):
            rv.parse_tron_raw(raw)
        oraw = {"property": {"result": {"propertyid": 31, "totaltokens": "1.0"}},
                "blockcount": {"result": 100}, "blockhash": {"result": "ab" * 32}, "blockcount_after": {"result": 101}}
        with self.assertRaises(rv.VerifyError):
            rv.parse_omni_raw(oraw)

    def test_tron_visible_and_error_surface(self):
        seen = []
        block = {"blockID": "aa" * 32, "block_header": {"raw_data": {"number": 5, "timestamp": 1000}}}
        def fake(url, payload, timeout=30):
            seen.append((url, payload))
            if url.endswith("getnowblock"):
                return copy.deepcopy(block)
            return {"constant_result": [hex(7)], "result": {"result": True}}
        orig = rv._post_json
        rv._post_json = fake
        try:
            raw, parsed = rv.read_tron("https://api.trongrid.io")
        finally:
            rv._post_json = orig
        self.assertEqual(parsed["total_supply_base_units"], "7")
        self.assertTrue(any(p.get("visible") is True for _, p in seen if "triggerconstantcontract" in _))
        with self.assertRaises(rv.VerifyError) as cm:
            rv.parse_tron_raw({"block": block, "total_supply_call": {"result": {"result": False, "code": "OTHER_ERROR", "message": "INVALID hex String"}}})
        self.assertIn("INVALID hex String", str(cm.exception))

    def test_historical_refetch_unsupported_tron_omni(self):
        block = {"blockID": "aa" * 32, "block_header": {"raw_data": {"number": 100, "timestamp": 1000}}}
        orig = rv._post_json
        rv._post_json = lambda url, payload, timeout=30: copy.deepcopy(block)
        try:
            with self.assertRaises(rv.VerifyError) as cm:
                rv.read_tron("https://api.trongrid.io", height=99)
            self.assertIn("historical refetch unsupported", str(cm.exception))
        finally:
            rv._post_json = orig
        def fake_omni(url, payload, timeout=30):
            return {"result": 100}
        rv._post_json = fake_omni
        try:
            with self.assertRaises(rv.VerifyError) as cm:
                rv.read_omni("http://127.0.0.1:8332", height=99)
            self.assertIn("historical refetch unsupported", str(cm.exception))
            # recorded height is not overwritten: live read at tip returns tip height
        finally:
            rv._post_json = orig

    def test_neg_provenance_source_and_synthetic(self):
        leaf = self._treasury_leaf()
        snap, raws = self._verify_with_eth(leaf, self._eth_raw_with_treasury())
        bad = copy.deepcopy(raws); bad["ethereum_raw.json"]["_meta"]["source"] = "input"
        with self.assertRaises(rv.VerifyError):
            rv.verify_snapshot(snap, bad)
        leaf2 = self._treasury_leaf(); leaf2["synthetic_fixture"]["value"] = False
        snap2, raws2 = self._verify_with_eth(leaf2, self._eth_raw_with_treasury())
        with self.assertRaises(rv.VerifyError):
            rv.verify_snapshot(snap2, raws2)

    def test_published_comparison_unexplained(self):
        leaves = self.snap["leaves"]
        pub = {"source_url": "https://app.tether.to/transparency.json", "retrieved_at": "2026-12-31T00:00:00Z",
               "values": {"ethereum": {"total_supply_base_units": "1"}}, "explanations": {}}
        diffs = rv.compare_published(leaves, pub)
        self.assertEqual(diffs[0]["label"]["value"], "unexplained")
        self.assertEqual(diffs[0]["published_total_supply_base_units"]["source"], "tether-published")
        self.assertEqual(diffs[0]["chain_total_supply_base_units"]["source"], "chain")

    # ---- negative tests: each must fail non-zero, not warn ----
    def assert_fails(self, r):
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_neg_tampered_leaf_amount(self):
        s = copy.deepcopy(self.snap)
        for leaf in s["leaves"]:
            if leaf["chain"] == "ethereum":
                leaf["total_supply_base_units"]["value"] = "1"
        rewrite(self.snap_path, s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_wrong_height_hash_unchanged(self):
        s = copy.deepcopy(self.snap)
        for leaf in s["leaves"]:
            if leaf["chain"] == "ethereum":
                leaf["block_height"]["value"] += 1
        rewrite(self.snap_path, s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_block_hash_not_matching_height(self):
        # tamper raw block hash so raw hash != leaf hash / _meta hash at that height
        raw_path = os.path.join(self.dir, "raw", "ethereum_raw.json")
        raw = self.load(raw_path)
        raw["block"]["result"]["hash"] = "0x" + "f" * 64
        raw["block_after"]["result"]["hash"] = "0x" + "f" * 64
        rewrite(raw_path, raw)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_removed_leaf(self):
        s = copy.deepcopy(self.snap)
        s["leaves"] = [x for x in s["leaves"] if x["chain"] != "tron"]
        rewrite(self.snap_path, s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_added_leaf(self):
        s = copy.deepcopy(self.snap)
        extra = copy.deepcopy(s["leaves"][0])
        extra["chain"] = "zzzextra"
        s["leaves"] = sorted(s["leaves"] + [extra], key=lambda x: x["chain"])
        s["chains"] = [x["chain"] for x in s["leaves"]]
        rewrite(self.snap_path, s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_published_figure_in_chain_field(self):
        s = copy.deepcopy(self.snap)
        for leaf in s["leaves"]:
            if leaf["chain"] == "ethereum":
                leaf["total_supply_base_units"] = {"value": "999", "source": "chain"}
        rewrite(self.snap_path, s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_float_amount(self):
        # unit level
        with self.assertRaises(rv.VerifyError):
            rv.parse_amount(1.5)
        with self.assertRaises(rv.VerifyError):
            rv.parse_amount("1.5")
        # file level: inject a float into snapshot JSON text
        with open(self.snap_path, encoding="utf-8") as fh:
            text = fh.read()
        text = text.replace('"80277818764390610"', "1.5", 1)
        with open(self.snap_path, "w", encoding="utf-8") as fh:
            fh.write(text)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_report_sha_mismatch(self):
        a = self.load(self.att_path)
        a["report_sha256"] = "a" * 64
        rewrite(self.att_path, a)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_anchor_digest_mismatch(self):
        with open(self.anchor_path, encoding="utf-8") as fh:
            anchor = bytearray(bytes.fromhex(fh.read().strip()))
        anchor[-1] ^= 1
        with open(self.anchor_path, "w", encoding="utf-8") as fh:
            fh.write(bytes(anchor).hex() + "\n")
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_mcpr1_rejects_undercollateralized_and_same_keys(self):
        with self.assertRaises(rv.VerifyError):
            rv.validate_claim({**{k: self.att[k] for k in
                                  ("network_tag", "property_id", "epoch", "l1_circulating_atomic",
                                   "l2_shielded_locked_atomic", "offchain_reserves_atomic", "issuer_pubkey",
                                   "auditor_pubkey", "report_sha256", "attestation_uri_sha256",
                                   "timestamp_unix", "expiry_unix")},
                               "l1_circulating_atomic": 10, "offchain_reserves_atomic": 9})
        k = secrets.randbelow(rv._N - 1) + 1
        with self.assertRaises(rv.VerifyError):
            rv.make_attestation(b"x", k, k)


if __name__ == "__main__":
    unittest.main(verbosity=2)
