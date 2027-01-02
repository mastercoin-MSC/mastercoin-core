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
        raw = {"property": {"result": {"propertyid": 31, "divisible": True, "totaltokens": "123"}},
               "blockcount": {"result": 100}, "blockhash": {"result": "ab" * 32}, "blockcount_after": {"result": 100}, "blockhash_after": {"result": "ab" * 32}}
        self.assertEqual(rv.parse_omni_raw(raw)["total_supply_base_units"], str(123 * 10 ** 8))
        raw["property"]["result"]["propertyid"] = 32
        with self.assertRaises(rv.VerifyError):
            rv.parse_omni_raw(raw)

    def test_neg_changed_tron_omni_block(self):
        raw = copy.deepcopy(rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json")))
        raw["block_after"]["block_header"]["raw_data"]["number"] += 1
        with self.assertRaises(rv.VerifyError):
            rv.parse_tron_raw(raw)
        oraw = {"property": {"result": {"propertyid": 31, "divisible": True, "totaltokens": "1.0"}},
                "blockcount": {"result": 100}, "blockhash": {"result": "ab" * 32}, "blockcount_after": {"result": 101}, "blockhash_after": {"result": "ab" * 32}}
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

    # ---- Gemini FAIL 4109d0e1 fixes ----
    def test_tron_abi_32bytes_and_canonical_dup(self):
        self.assertEqual(len(rv._tron_abi_address(rv.TRON_USDT)), 64)
        hex_form = rv._tron_payload(rv.TRON_USDT).hex()
        self.assertEqual(rv.normalize_address("tron", rv.TRON_USDT), rv.normalize_address("tron", hex_form))
        self.assertEqual(rv.normalize_address("tron", rv.TRON_USDT), rv.normalize_address("tron", hex_form.upper()))
        raw = copy.deepcopy(rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json")))
        raw["treasury_calls"] = []
        with self.assertRaises(rv.VerifyError):
            rv.validate_treasury_input("tron", {"source": "t", "addresses": [rv.TRON_USDT, hex_form]})
        # bad checksum / bad version
        bad = rv.TRON_USDT[:-1] + ("1" if rv.TRON_USDT[-1] != "1" else "2")
        with self.assertRaises(rv.VerifyError): rv.validate_address("tron", bad)
        with self.assertRaises(rv.VerifyError): rv.validate_address("tron", "42" + "00"*20)
        with self.assertRaises(rv.VerifyError): rv.validate_address("omni", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5")
        # valid bech32 (BIP173 example) passes
        rv.validate_address("omni", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    def test_negative_hex_rejected(self):
        raw = copy.deepcopy(rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json"))); raw["total_supply_call"]["result"] = "-1"
        with self.assertRaises(rv.VerifyError): rv.parse_ethereum_raw(raw)
        traw = copy.deepcopy(rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json"))); traw["total_supply_call"]["constant_result"] = ["-1"]
        with self.assertRaises(rv.VerifyError): rv.parse_tron_raw(traw)
        eraw = self._eth_raw_with_treasury(); eraw["treasury_calls"][0]["response"]["result"] = "-1"
        with self.assertRaises(rv.VerifyError): rv.parse_treasury_balances("ethereum", eraw, [self.ETH_ADDR])
    def test_verify_published_leaf_fields_chains_notread_loadbundle(self):
        # published tamper
        snap, raws = self._verify_with_eth(self._treasury_leaf(), self._eth_raw_with_treasury())
        snap["published_comparison"] = rv.compare_published(snap["leaves"], {"source_url": "u", "retrieved_at": "t", "values": {"ethereum": {"total_supply_base_units": "1"}}, "explanations": {}})
        snap["published_comparison"][0]["difference_base_units"]["value"] = "0"
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(snap, raws)
        # unexpected leaf field + block_time tamper
        leaf = self._treasury_leaf(); leaf["bogus"] = rv.field(1, "input")
        snap2, raws2 = self._verify_with_eth(leaf, self._eth_raw_with_treasury())
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(snap2, raws2)
        leaf = self._treasury_leaf(); leaf["block_time_unix"]["value"] += 1
        snap2, raws2 = self._verify_with_eth(leaf, self._eth_raw_with_treasury())
        snap2["merkle_root"] = rv.merkle_root(snap2["leaves"])
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(snap2, raws2)
        # dropped chain (chains updated + merkle recomputed) still fails
        s = copy.deepcopy(self.snap); s["leaves"] = [x for x in s["leaves"] if x["chain"] != "tron"]; s["chains"] = [x["chain"] for x in s["leaves"]]; s["merkle_root"] = rv.merkle_root(s["leaves"])
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(s, {"ethereum_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json"))})
        # NOT READ non-null
        s = copy.deepcopy(self.snap)
        for x in s["leaves"]:
            if x["chain"] == "omni": x["block_height"]["value"] = 1
        s["merkle_root"] = rv.merkle_root(s["leaves"])
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(s, {"ethereum_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json")), "tron_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json"))})
        # _load_bundle traversal
        import tempfile as _tf
        with _tf.TemporaryDirectory() as d:
            p = os.path.join(d, "snapshot.json"); rv.write_canonical(p, {"leaves": [{"raw_response_ref": {"value": "../secret.json", "source": "input"}}]})
            with self.assertRaises(rv.VerifyError): rv._load_bundle(p)
            rv.write_canonical(p, {"leaves": [{"raw_response_ref": {"value": "a/b.json", "source": "input"}}]})
            with self.assertRaises(rv.VerifyError): rv._load_bundle(p)
    def test_omni_requires_block_after_divisible_hash_after(self):
        base = {"property": {"result": {"propertyid": 31, "divisible": True, "totaltokens": "1"}}, "blockcount": {"result": 1}, "blockhash": {"result": "ab"*32}, "blockcount_after": {"result": 1}, "blockhash_after": {"result": "ab"*32}}
        for mut in (lambda r: r.pop("blockcount_after"), lambda r: r.pop("blockhash_after"), lambda r: r["property"]["result"].update(divisible=False), lambda r: r["property"]["result"].pop("propertyid"), lambda r: r.update(blockhash_after={"result": "cd"*32})):
            r = copy.deepcopy(base); mut(r)
            with self.assertRaises(rv.VerifyError): rv.parse_omni_raw(r)
        traw = copy.deepcopy(rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json"))); traw.pop("block_after")
        with self.assertRaises(rv.VerifyError): rv.parse_tron_raw(traw)
    def test_mcpr1_without_attestation_expiry_fields_opreturn(self):
        anchor = bytes.fromhex(self.att["mcpr1_anchor_hex"])
        # without attestation anchor still decoded; expiry 0 rejected
        self.assertTrue(rv.verify_snapshot(self.snap, {"ethereum_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json")), "tron_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json"))}, None, anchor, None))
        bad = bytearray(anchor); bad[34:40] = b"\x00"*6
        with self.assertRaises(rv.VerifyError): rv.decode_mcpr1(bytes(bad))
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(self.snap, {"ethereum_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json")), "tron_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json"))}, None, bytes(bad), None)
        # field mismatch vs attestation (epoch)
        bad2 = bytearray(anchor); bad2[17] ^= 1
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(self.snap, {"ethereum_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json")), "tron_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json"))}, self.att, bytes(bad2), None)
        # malformed OP_RETURN: anchor as raw substring in non-OP_RETURN bytes must fail; valid Class C passes
        raws = {"ethereum_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json")), "tron_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json"))}
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(self.snap, raws, self.att, anchor, b"\x00" + anchor + b"\x00")
        script = bytes.fromhex(self.att["mcpr1_class_c_script_hex"])
        self.assertTrue(rv.verify_snapshot(self.snap, raws, self.att, anchor, script))
        # bogus network_tag / short key
        att2 = copy.deepcopy(self.att); att2["network_tag"] = "bad tag!"
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(self.snap, raws, att2, anchor, None)
        att3 = copy.deepcopy(self.att); att3["issuer_pubkey"] = "ab"*16
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(self.snap, raws, att3, anchor, None)
    # ---- latest Gemini FAIL fixes ----
    def _cs(self, n):  # canonical CompactSize encoder for tests
        return bytes([n]) if n < 0xfd else b"\xfd" + n.to_bytes(2, "little")
    def _raw_tx(self, script, segwit=False, witness=(b"\x01\x02",)):
        tx = (1).to_bytes(4, "little")
        if segwit: tx += b"\x00\x01"
        tx += self._cs(1) + b"\x11" * 32 + (0).to_bytes(4, "little") + self._cs(0) + b"\xff\xff\xff\xff"
        tx += self._cs(1) + (0).to_bytes(8, "little") + self._cs(len(script)) + script
        if segwit:
            tx += self._cs(len(witness)) + b"".join(self._cs(len(w)) + w for w in witness)
        return tx + (0).to_bytes(4, "little")
    def _raws(self):
        return {"ethereum_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "ethereum_raw.json")), "tron_raw.json": rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json"))}
    def test_neg_hex_case_same_pubkey(self):
        # Blocking 1: same key, different hex case, must fail separation of duties.
        claim = {k: self.att[k] for k in rv._CLAIM_KEYS}
        claim["issuer_pubkey"] = "ab" * 32; claim["auditor_pubkey"] = "AB" * 32
        with self.assertRaises(rv.VerifyError): rv.validate_claim(claim)
        att = copy.deepcopy(self.att); att["auditor_pubkey"] = att["issuer_pubkey"].upper()
        # .upper() could equal lower only for all-digit keys; force a differing case form
        if att["auditor_pubkey"] == att["issuer_pubkey"]: att["auditor_pubkey"] = "AB" * 32; att["issuer_pubkey"] = "ab" * 32
        with self.assertRaises(rv.VerifyError): rv.verify_attestation(att, rv.canonical_bytes(self.snap))
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(self.snap, self._raws(), att, None, None)
    def test_neg_tx_payload_not_bound_to_attestation(self):
        # Blocking 2: --attestation --tx with no anchor must still bind tx payload.
        raws = self._raws(); anchor = bytes.fromhex(self.att["mcpr1_anchor_hex"])
        other_claim = {k: self.att[k] for k in rv._CLAIM_KEYS}; other_claim["epoch"] = 2
        other = rv.encode_mcpr1(other_claim, bytes.fromhex(self.att["attestation_digest"]))
        bad_tx = self._raw_tx(rv.wrap_class_c(other))
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(self.snap, raws, self.att, None, bad_tx)
        # Honest raw tx binds and passes (legacy and segwit).
        self.assertTrue(rv.verify_snapshot(self.snap, raws, self.att, None, self._raw_tx(rv.wrap_class_c(anchor))))
        self.assertTrue(rv.verify_snapshot(self.snap, raws, self.att, None, self._raw_tx(rv.wrap_class_c(anchor), segwit=True)))
        # Tampered anchors stored inside the attestation are rejected.
        for name, bad in (("mcpr1_anchor_hex", other.hex()), ("mcpr1_class_c_script_hex", rv.wrap_class_c(other).hex())):
            att = copy.deepcopy(self.att); att[name] = bad
            with self.assertRaises(rv.VerifyError, msg=name): rv.verify_snapshot(self.snap, raws, att, None, None)
            with self.assertRaises(rv.VerifyError, msg=name): rv.verify_attestation(att, rv.canonical_bytes(self.snap))
        # CLI: attestation+tx, no --anchor, tampered stored anchor fails non-zero.
        att = copy.deepcopy(self.att); att["mcpr1_anchor_hex"] = other.hex(); rewrite(self.att_path, att)
        txp = os.path.join(self.dir, "tx.hex"); open(txp, "w").write(self._raw_tx(rv.wrap_class_c(anchor)).hex() + "\n")
        self.assert_fails(run_verify(self.snap_path, self.att_path, None, txp))
    def test_neg_strict_raw_tx_parsing(self):
        raws = self._raws(); anchor = bytes.fromhex(self.att["mcpr1_anchor_hex"]); script = rv.wrap_class_c(anchor)
        good = self._raw_tx(script)
        cases = {
            "trailing": good + b"\x00",
            "segwit_flag2": b"\x01\x00\x00\x00\x00\x02" + good[4:],
            "empty_inputs": (1).to_bytes(4, "little") + b"\x00\x01\x00" + self._cs(1) + (0).to_bytes(8, "little") + self._cs(len(script)) + script + b"\x00" * 4,
            "empty_outputs": (1).to_bytes(4, "little") + self._cs(1) + b"\x11" * 32 + (0).to_bytes(4, "little") + self._cs(0) + b"\xff\xff\xff\xff" + b"\x00" + b"\x00" * 4,
            "missing_witness": self._raw_tx(script, segwit=True)[:-6],
            "noncanonical_output_count": (1).to_bytes(4, "little") + self._cs(1) + b"\x11" * 32 + (0).to_bytes(4, "little") + self._cs(0) + b"\xff\xff\xff\xff" + b"\xfd\x01\x00" + (0).to_bytes(8, "little") + self._cs(len(script)) + script + b"\x00" * 4,
            "noncanonical_script_len": (1).to_bytes(4, "little") + self._cs(1) + b"\x11" * 32 + (0).to_bytes(4, "little") + self._cs(0) + b"\xff\xff\xff\xff" + self._cs(1) + (0).to_bytes(8, "little") + b"\xfd" + len(script).to_bytes(2, "little") + script + b"\x00" * 4,
        }
        for name, bad in cases.items():
            with self.subTest(name=name), self.assertRaises(rv.VerifyError): rv.verify_snapshot(self.snap, raws, self.att, None, bad)
    def test_neg_medium_blockhash_notread_claimbounds_jsonroot(self):
        # READ leaf block_hash must be a valid 32-byte hash even if raw/_meta agree.
        leaf = self._treasury_leaf(); leaf["block_hash"]["value"] = "abc"
        raw = self._eth_raw_with_treasury(); raw["block"]["result"]["hash"] = "abc"; raw["block_after"]["result"]["hash"] = "abc"; raw["_meta"]["hash"] = "abc"
        snap, raws = self._verify_with_eth(leaf, raw); snap["merkle_root"] = rv.merkle_root(snap["leaves"])
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(snap, raws)
        # NOT READ endpoint/raw_response_ref must be labelled input.
        for name in ("endpoint", "raw_response_ref"):
            s = copy.deepcopy(self.snap)
            leaf = [x for x in s["leaves"] if x["chain"] == "omni"][0]; leaf[name]["source"] = "chain"; s["merkle_root"] = rv.merkle_root(s["leaves"])
            with self.subTest(name=name), self.assertRaises(rv.VerifyError): rv.verify_snapshot(s, self._raws())
        # Claim integer bounds are VerifyError, not struct.error/traceback.
        for field_name, value in (("epoch", 1 << 64), ("property_id", 1 << 32), ("l1_circulating_atomic", -1), ("timestamp_unix", -1), ("expiry_unix", 1 << 48)):
            claim = {k: self.att[k] for k in rv._CLAIM_KEYS}; claim[field_name] = value
            with self.subTest(name=field_name), self.assertRaises(rv.VerifyError): rv.validate_claim(claim)
        # Invalid JSON roots are VerifyError, not AttributeError/traceback.
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot([], self._raws())
        with self.assertRaises(rv.VerifyError): rv.verify_snapshot(self.snap, self._raws(), attestation=[])
        p = os.path.join(self.dir, "bad.json"); open(p, "w").write("[1,2,3]\n")
        with self.assertRaises(rv.VerifyError): rv.load_json_strict(p)
        open(p, "w").write('"scalar"\n')
        with self.assertRaises(rv.VerifyError): rv.load_json_strict(p)
        r = subprocess.run([sys.executable, TOOL, "verify", "--snapshot", p], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0); self.assertNotIn("Traceback", r.stderr)
    # ---- Grok Build FAIL on PR #1133 (2026-12-31): three findings ----
    def test_neg_published_comparison_not_read_chain_provenance(self):
        # (1) NOT READ Omni total must not be copied as chain provenance.
        pub = {"source_url": "https://app.tether.to/transparency.json", "retrieved_at": "2026-12-31T00:00:00Z",
               "values": {"ethereum": {"total_supply_base_units": "1"}, "omni": {"total_supply_base_units": "123"}}, "explanations": {}}
        diffs = rv.compare_published(self.snap["leaves"], pub)
        by_chain = {d["chain"]["value"]: d for d in diffs}
        self.assertEqual(by_chain["omni"]["chain_total_supply_base_units"], {"value": None, "source": "input"})
        self.assertEqual(by_chain["omni"]["label"]["value"], "not-comparable")
        self.assertEqual(by_chain["ethereum"]["chain_total_supply_base_units"]["source"], "chain")
        # Truthful NOT READ comparison verifies; claiming chain provenance does not.
        snap = copy.deepcopy(self.snap); snap["published_comparison"] = diffs
        self.assertTrue(rv.verify_snapshot(snap, self._raws()))
        bad = copy.deepcopy(snap)
        for e in bad["published_comparison"]:
            if e["chain"]["value"] == "omni":
                e["chain_total_supply_base_units"]["source"] = "chain"
        with self.assertRaises(rv.VerifyError):
            rv.verify_snapshot(bad, self._raws())

    def test_neg_bool_and_ambiguous_block_heights(self):
        # (2) bool (and float/str) heights must not coerce to 1 / a height.
        omni_base = {"property": {"result": {"propertyid": 31, "divisible": True, "totaltokens": "1.0"}},
                     "blockcount": {"result": 100}, "blockhash": {"result": "ab" * 32},
                     "blockcount_after": {"result": 100}, "blockhash_after": {"result": "ab" * 32}}
        for bad in (True, False, 100.0, "100", None):
            for field_name in ("blockcount", "blockcount_after"):
                raw = copy.deepcopy(omni_base); raw[field_name]["result"] = bad
                with self.subTest(chain="omni", field=field_name, bad=bad), self.assertRaises(rv.VerifyError):
                    rv.parse_omni_raw(raw)
        for bad in (True, False, 89340419.0, "89340419", None):
            for field_name in ("block", "block_after"):
                raw = copy.deepcopy(rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json")))
                raw[field_name]["block_header"]["raw_data"]["number"] = bad
                with self.subTest(chain="tron", field=field_name, bad=bad), self.assertRaises(rv.VerifyError):
                    rv.parse_tron_raw(raw)

    def test_valid_block_heights_positive(self):
        omni = {"property": {"result": {"propertyid": 31, "divisible": True, "totaltokens": "1.0"}},
                "blockcount": {"result": 100}, "blockhash": {"result": "ab" * 32},
                "blockcount_after": {"result": 100}, "blockhash_after": {"result": "ab" * 32}}
        self.assertEqual(rv.parse_omni_raw(omni)["block_height"], 100)
        tron = rv.load_json_strict(os.path.join(FIXTURES, "tron_raw.json"))
        self.assertEqual(rv.parse_tron_raw(tron)["block_height"], 89340419)

    def test_neg_expired_attestation(self):
        # (3) Expired / missing / malformed expiry fails closed on every path.
        snap_bytes = rv.canonical_bytes(self.snap)
        expired = rv.make_attestation(snap_bytes, 12345, 67890, epoch=1, timestamp_unix=1600000000, expiry_unix=1600003600)
        anchor = bytes.fromhex(expired["mcpr1_anchor_hex"])
        script = bytes.fromhex(expired["mcpr1_class_c_script_hex"])
        with self.assertRaises(rv.VerifyError):
            rv.verify_attestation(expired, snap_bytes, now_unix=1600003601)
        with self.assertRaises(rv.VerifyError):
            rv.verify_snapshot(self.snap, self._raws(), expired, anchor, None, now_unix=1600003601)
        with self.assertRaises(rv.VerifyError):
            rv.verify_snapshot(self.snap, self._raws(), None, anchor, None, now_unix=1600003601)
        with self.assertRaises(rv.VerifyError):
            rv.verify_snapshot(self.snap, self._raws(), None, None, script, now_unix=1600003601)
        with self.assertRaises(rv.VerifyError):
            rv.decode_mcpr1(anchor, now_unix=1600003601)
        for bad_expiry in (0, True, "1600003600", 1600003600.0, None):
            att = copy.deepcopy(expired); att["expiry_unix"] = bad_expiry
            with self.subTest(bad_expiry=bad_expiry), self.assertRaises(rv.VerifyError):
                rv.verify_attestation(att, snap_bytes, now_unix=1600000001)
            with self.subTest(bad_expiry=bad_expiry, path="snapshot"), self.assertRaises(rv.VerifyError):
                rv.verify_snapshot(self.snap, self._raws(), att, None, None, now_unix=1600000001)
        att = copy.deepcopy(expired); del att["expiry_unix"]
        with self.assertRaises(rv.VerifyError):
            rv.verify_attestation(att, snap_bytes, now_unix=1600000001)

    def test_unexpired_attestation_verifies(self):
        snap_bytes = rv.canonical_bytes(self.snap)
        att = rv.make_attestation(snap_bytes, 12345, 67890, epoch=1, timestamp_unix=1600000000, expiry_unix=1600003600)
        self.assertTrue(rv.verify_attestation(att, snap_bytes, now_unix=1600000001))
        self.assertTrue(rv.verify_snapshot(self.snap, self._raws(), att, bytes.fromhex(att["mcpr1_anchor_hex"]), None, now_unix=1600000001))
        self.assertEqual(rv.decode_mcpr1(bytes.fromhex(att["mcpr1_anchor_hex"]), now_unix=1600000001)["expiry_unix"], 1600003600)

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
