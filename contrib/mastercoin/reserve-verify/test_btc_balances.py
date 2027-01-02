#!/usr/bin/env python3
"""Offline tests for the btc_address_balance leaf (MB-140-b).

Stdlib unittest only. No network. Fixtures are SYNTHETIC (labelled as
such): real recorded responses are NOT DONE, and a live BTC read is
NOT TESTED here. Attack/negative tests assert non-zero CLI exits or
BtcError/VerifyError, never warnings.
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
import urllib.request
from decimal import Decimal

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import btc_balances as btc  # noqa: E402
import reserve_verify as rv  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
TOOL = os.path.join(HERE, "reserve_verify.py")
P2PKH = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
P2SH = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
P2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
P2TR = "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"
BTC_HASH = "00000000000000000000000000000000000000000000000000000000000007d0"


def btc_entries():
    raw_input = rv.load_json_strict(os.path.join(FIXTURES, "bitcoin_addresses.json"))
    return btc.load_address_input(raw_input)


def build_btc_bundle(outdir):
    """Valid snapshot (existing USDT leaves + BTC leaf) + attestation."""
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
    source, entries = btc_entries()
    raw = rv.load_json_strict(os.path.join(FIXTURES, "bitcoin_raw.json"))
    meta = raw.get("_meta") or {}
    raw_by_ref["bitcoin_raw.json"] = raw
    leaves.append(rv.build_btc_leaf(source, entries, raw, "bitcoin_raw.json",
                                    meta.get("endpoint"), meta.get("source_type"),
                                    synthetic=True))
    snap = rv.build_snapshot(leaves)
    snap_path = os.path.join(outdir, "snapshot.json")
    snap_bytes = rv.write_canonical(snap_path, snap)
    os.makedirs(os.path.join(outdir, "raw"), exist_ok=True)
    for name, raw_obj in raw_by_ref.items():
        rv.write_canonical(os.path.join(outdir, "raw", name), raw_obj)
    names = ["snapshot.json"] + [f"raw/{n}" for n in sorted(raw_by_ref)]
    rv.write_sha256sums(outdir, names)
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


def run_verify(snap_path, att_path=None, anchor_path=None, extra=None):
    cmd = [sys.executable, TOOL, "verify", "--snapshot", snap_path]
    if att_path:
        cmd += ["--attestation", att_path]
    if anchor_path:
        cmd += ["--anchor", anchor_path]
    if extra:
        cmd += extra
    return subprocess.run(cmd, capture_output=True, text=True)


class TestAddresses(unittest.TestCase):
    def test_standard_types(self):
        self.assertEqual(btc.decode_address(P2PKH)["address_type"], "P2PKH")
        self.assertEqual(btc.decode_address(P2SH)["address_type"], "P2SH")
        self.assertEqual(btc.decode_address(P2WPKH)["address_type"], "P2WPKH")
        self.assertEqual(btc.decode_address(P2TR)["address_type"], "P2TR")
        wsh = btc.address_from_script("0020" + "11" * 32)
        self.assertEqual(btc.decode_address(wsh)["address_type"], "P2WSH")

    def test_uppercase_bech32_normalizes_and_duplicates_rejected(self):
        upper = btc.decode_address(P2WPKH.upper())
        self.assertEqual(upper["address"], P2WPKH)
        with self.assertRaises(btc.BtcError):
            btc.validate_address_list([P2WPKH, P2WPKH.upper()])
        with self.assertRaises(btc.BtcError):
            btc.validate_address_list([P2PKH, P2PKH])

    def test_invalid_and_unsupported_rejected(self):
        for bad in ["", "not-an-address", P2PKH[:-1] + "x",
                    "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",  # testnet P2PKH
                    "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
                    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",  # bad checksum
                    123, None]:
            with self.assertRaises(btc.BtcError, msg=repr(bad)):
                btc.decode_address(bad)

    def test_bounds_and_amounts(self):
        with self.assertRaises(btc.BtcError):
            btc.validate_address_list([P2PKH] * (btc.MAX_ADDRESSES + 1))
        with self.assertRaises(btc.BtcError):
            btc.validate_address_list([])
        for bad in [-1, 1.5, "1.5", "-5", True, str(btc.MAX_SATOSHIS + 1)]:
            with self.assertRaises(btc.BtcError, msg=repr(bad)):
                btc.parse_satoshis(bad)
        self.assertEqual(btc.parse_satoshis(str(btc.MAX_SATOSHIS)), btc.MAX_SATOSHIS)
        with self.assertRaises(btc.BtcError):
            btc.parse_btc_decimal_to_satoshis("0.000000001")
        self.assertEqual(btc.parse_btc_decimal_to_satoshis("1.50000000"), 150_000_000)

    def test_node_raw_recompute_and_script_mapping(self):
        entries = btc.validate_address_list([P2PKH, P2WPKH])
        script_pkh = "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f18" + "88ac"
        raw = {"_meta": {"source_type": "bitcoin-node-rpc", "endpoint": "http://127.0.0.1:8332",
                         "height": 900000, "hash": BTC_HASH},
               "tip_before": {"height": 900000, "hash": BTC_HASH},
               "tip_after": {"height": 900000, "hash": BTC_HASH},
               "scan": {"result": {"success": True, "height": 900000, "bestblock": BTC_HASH,
                                   "total_amount": "0.00100000",
                                   "unspents": [{"txid": "a" * 64, "vout": 0, "height": 900000,
                                                 "scriptPubKey": script_pkh, "amount": "0.00100000"}]}}}
        parsed = btc.parse_btc_raw(raw, entries)
        self.assertEqual(parsed["balances"][P2PKH], 100000)
        self.assertEqual(parsed["balances"][P2WPKH], 0)
        self.assertEqual(parsed["total_balance_satoshis"], 100000)
        # tip changed between reads -> parser refuses
        raw2 = copy.deepcopy(raw)
        raw2["tip_after"] = {"height": 900001, "hash": "f" * 64}
        with self.assertRaises(btc.BtcError):
            btc.parse_btc_raw(raw2, entries)

    def test_refetch_older_height_message(self):
        entries = btc.validate_address_list([P2PKH])
        orig = btc._node_tip
        btc._node_tip = lambda ep, u, p: {"height": 900001, "hash": "f" * 64}
        try:
            with self.assertRaises(btc.BtcError) as ctx:
                btc.refetch_btc("http://127.0.0.1:8332", "bitcoin-node-rpc",
                                entries, 900000, BTC_HASH)
            self.assertIn("tip-only", str(ctx.exception))
            self.assertIn("cannot read an older height", str(ctx.exception))
        finally:
            btc._node_tip = orig

    def test_explorer_malformed_rejected(self):
        _source, entries = btc_entries()
        raw = rv.load_json_strict(os.path.join(FIXTURES, "bitcoin_raw.json"))
        bad = copy.deepcopy(raw)
        bad["addresses"][P2PKH]["chain_stats"]["funded_txo_sum"] = -1
        with self.assertRaises(btc.BtcError):
            btc.parse_btc_raw(bad, entries)
        bad2 = copy.deepcopy(raw)
        bad2["addresses"][P2PKH]["chain_stats"]["funded_txo_sum"] = 1.5
        with self.assertRaises(btc.BtcError):
            btc.parse_btc_raw(bad2, entries)


def node_raw_fixture():
    script_pkh = "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f18" + "88ac"
    return {"_meta": {"source_type": "bitcoin-node-rpc", "endpoint": "http://127.0.0.1:8332",
                      "height": 900000, "hash": BTC_HASH, "source": "chain", "synthetic": False},
            "tip_before": {"height": 900000, "hash": BTC_HASH},
            "tip_after": {"height": 900000, "hash": BTC_HASH},
            "scan": {"result": {"success": True, "height": 900000, "bestblock": BTC_HASH,
                                "total_amount": "0.00100000",
                                "unspents": [{"txid": "a" * 64, "vout": 0, "height": 900000,
                                              "scriptPubKey": script_pkh, "amount": "0.00100000"}]}}}


class TestBtcHardening(unittest.TestCase):
    def setUp(self):
        self.entries = btc.validate_address_list([P2PKH, P2WPKH])

    def test_node_duplicate_utxo_rejected(self):
        raw = node_raw_fixture()
        dup = copy.deepcopy(raw["scan"]["result"]["unspents"][0])
        raw["scan"]["result"]["unspents"].append(dup)
        raw["scan"]["result"]["total_amount"] = "0.00200000"
        with self.assertRaises(btc.BtcError):
            btc.parse_btc_raw(raw, self.entries)

    def test_node_unknown_address_rejected(self):
        raw = node_raw_fixture()
        # P2SH script for an address that was not requested.
        raw["scan"]["result"]["unspents"][0]["scriptPubKey"] = "a914" + "22" * 20 + "87"
        with self.assertRaises(btc.BtcError):
            btc.parse_btc_raw(raw, self.entries)

    def test_node_missing_total_amount_rejected(self):
        raw = node_raw_fixture()
        del raw["scan"]["result"]["total_amount"]
        with self.assertRaises(btc.BtcError):
            btc.parse_btc_raw(raw, self.entries)

    def test_node_invalid_utxo_fields_rejected(self):
        cases = []
        r = node_raw_fixture(); r["scan"]["result"]["unspents"][0]["txid"] = "xyz"; cases.append(r)
        r = node_raw_fixture(); r["scan"]["result"]["unspents"][0]["vout"] = -1; cases.append(r)
        r = node_raw_fixture(); r["scan"]["result"]["unspents"][0]["vout"] = True; cases.append(r)
        r = node_raw_fixture(); r["scan"]["result"]["unspents"][0]["height"] = 900001; cases.append(r)
        r = node_raw_fixture(); r["scan"]["result"]["unspents"][0]["height"] = -1; cases.append(r)
        r = node_raw_fixture(); r["scan"]["result"]["unspents"][0]["height"] = "900000"; cases.append(r)
        for raw in cases:
            with self.assertRaises(btc.BtcError):
                btc.parse_btc_raw(raw, self.entries)

    def test_node_falsy_scan_error_rejected(self):
        raw = node_raw_fixture()
        raw["scan"]["error"] = {}
        with self.assertRaises(btc.BtcError):
            btc.parse_btc_raw(raw, self.entries)
        raw2 = node_raw_fixture()
        raw2["scan"]["error"] = 0
        with self.assertRaises(btc.BtcError):
            btc.parse_btc_raw(raw2, self.entries)

    def test_tip_whitespace_hash_rejected(self):
        raw = node_raw_fixture()
        bad = " " + "0" * 62 + " "
        self.assertEqual(len(bad), 64)
        raw["tip_before"]["hash"] = bad; raw["tip_after"]["hash"] = bad
        raw["scan"]["result"]["bestblock"] = bad
        with self.assertRaises(btc.BtcError):
            btc.parse_btc_raw(raw, self.entries)
        self.assertFalse(btc._is_valid_block_hash(bad))
        self.assertFalse(btc._is_valid_block_hash("0x" + "0" * 64))
        self.assertTrue(btc._is_valid_block_hash(BTC_HASH))

    def test_parse_amounts_strict_canonical(self):
        for bad in ["-0.00000000", "+1.00000000", "1e-2", "1E-2", "1e2000000",
                    " 1.00000000", "01.00000000", "1.", ".5", "١.٥", "１２.0",
                    "9" * 5000 + ".00000000"]:
            with self.assertRaises(btc.BtcError, msg=repr(bad)):
                btc.parse_btc_decimal_to_satoshis(bad)
        for bad in [Decimal("1e2000000"), Decimal("-0.00000000"), Decimal("0.000000001")]:
            with self.assertRaises(btc.BtcError, msg=repr(bad)):
                btc.parse_btc_decimal_to_satoshis(bad)
        for bad in ["+1", "-0", "01", " 1", "١٢٣", "１２３", "1e3"]:
            with self.assertRaises(btc.BtcError, msg=repr(bad)):
                btc.parse_satoshis(bad)
        self.assertEqual(btc.parse_btc_decimal_to_satoshis("0.00000000"), 0)
        self.assertEqual(btc.parse_btc_decimal_to_satoshis("21000000.00000000"), btc.MAX_SATOSHIS)
        self.assertEqual(btc.parse_satoshis("0"), 0)

    def test_rpc_credentials_pass_env_unset(self):
        missing = "MUSE_TEST_UNSET_PASS_1135_XYZ"
        os.environ.pop(missing, None)
        with self.assertRaises(btc.BtcError):
            btc.rpc_credentials(None, missing)
        os.environ["MUSE_TEST_USER_1135"] = "alice"
        try:
            with self.assertRaises(btc.BtcError):
                btc.rpc_credentials("MUSE_TEST_USER_1135", missing)
            os.environ["MUSE_TEST_PASS_1135"] = "secret"
            try:
                self.assertEqual(btc.rpc_credentials(None, "MUSE_TEST_PASS_1135"), (None, "secret"))
            finally:
                os.environ.pop("MUSE_TEST_PASS_1135", None)
        finally:
            os.environ.pop("MUSE_TEST_USER_1135", None)

    def test_endpoint_userinfo_rejected(self):
        entries = btc.validate_address_list([P2PKH])
        with self.assertRaises(btc.BtcError):
            btc.read_btc("http://user:pass@127.0.0.1:1", btc.SOURCE_EXPLORER, entries)
        with self.assertRaises(btc.BtcError):
            btc.validate_endpoint("https://user@127.0.0.1:8332")

    def test_get_json_stringifies_floats(self):
        class FakeResp:
            def read(self): return b'{"x": 1.5, "n": 2}'
            def __enter__(self): return self
            def __exit__(self, *a): return False
        orig = urllib.request.urlopen
        urllib.request.urlopen = lambda req, timeout=None: FakeResp()
        try:
            out = btc._get_json("http://127.0.0.1/address/x")
        finally:
            urllib.request.urlopen = orig
        self.assertEqual(out, {"x": "1.5", "n": 2})


class TestBtcBundle(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        self.snap_path, self.att_path, self.anchor_path, self.snap, self.att = \
            build_btc_bundle(self.dir)

    def tearDown(self):
        self._tmp.cleanup()

    def btc_leaf(self, snap=None):
        return [x for x in (snap or self.snap)["leaves"]
                if x["leaf_type"] == "btc_address_balance"][0]

    def assert_fails(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_valid_btc_bundle_verifies(self):
        r = run_verify(self.snap_path, self.att_path, self.anchor_path)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("VERIFY OK", r.stdout)
        leaf = self.btc_leaf()
        self.assertEqual(leaf["chain"], "bitcoin")
        self.assertEqual(leaf["block_height"]["value"], 900000)
        self.assertEqual(leaf["block_hash"]["value"], BTC_HASH)
        self.assertEqual(leaf["total_balance_satoshis"]["value"], "125000")
        self.assertEqual(leaf["total_balance_satoshis"]["source"], "third-party-index")
        self.assertEqual(leaf["btc_source_type"]["value"], "explorer")
        balances = {x["address"]["value"]: x["balance_satoshis"]["value"]
                    for x in leaf["addresses"]}
        self.assertEqual(balances, {P2PKH: "100000", P2WPKH: "25000"})
        self.assertEqual(self.snap["merkle_root"], rv.merkle_root(self.snap["leaves"]))
        self.assertEqual(self.snap["chains"][0], "bitcoin")  # sorted by chain
        with open(os.path.join(self.dir, "SHA256SUMS"), encoding="utf-8") as fh:
            self.assertIn("raw/bitcoin_raw.json", fh.read())

    def test_v1_without_btc_still_verifies(self):
        # Rebuild a pre-BTC (chain_supply only) snapshot in a fresh dir.
        import test_reserve_verify as base_tests
        with tempfile.TemporaryDirectory() as other:
            snap_path, att_path, anchor_path, _snap, _att = base_tests.build_bundle(other)
            r = run_verify(snap_path, att_path, anchor_path)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)

    def test_snapshot_cli_with_btc_fixtures(self):
        out = os.path.join(self.dir, "cli-out")
        cmd = [sys.executable, TOOL, "snapshot", "--fixtures", FIXTURES, "--out", out,
               "--btc-addresses", os.path.join(FIXTURES, "bitcoin_addresses.json")]
        r = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        snap = rv.load_json_strict(os.path.join(out, "snapshot.json"))
        self.assertEqual(self.btc_leaf(snap)["total_balance_satoshis"]["value"], "125000")
        self.assertTrue(os.path.exists(os.path.join(out, "raw", "bitcoin_raw.json")))
        with open(os.path.join(out, "SHA256SUMS"), encoding="utf-8") as fh:
            self.assertIn("raw/bitcoin_raw.json", fh.read())
        r2 = run_verify(os.path.join(out, "snapshot.json"))
        self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)

    def test_snapshot_cli_duplicate_input_fails_nonzero(self):
        dup = os.path.join(self.dir, "dup.json")
        with open(dup, "w", encoding="utf-8") as fh:
            json.dump({"source": "test", "addresses": [P2WPKH, P2WPKH.upper()]}, fh)
        cmd = [sys.executable, TOOL, "snapshot", "--fixtures", FIXTURES,
               "--out", os.path.join(self.dir, "dup-out"), "--btc-addresses", dup]
        self.assert_fails(subprocess.run(cmd, capture_output=True, text=True))

    # ---- negative tests: each must fail non-zero ----
    def rewrite_snap(self, snap):
        rv.write_canonical(self.snap_path, snap)

    def test_neg_altered_per_address_balance(self):
        s = copy.deepcopy(self.snap)
        self.btc_leaf(s)["addresses"][0]["balance_satoshis"]["value"] = "1"
        self.rewrite_snap(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_altered_sum(self):
        s = copy.deepcopy(self.snap)
        self.btc_leaf(s)["total_balance_satoshis"]["value"] = "999999"
        self.rewrite_snap(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_wrong_height(self):
        s = copy.deepcopy(self.snap)
        self.btc_leaf(s)["block_height"]["value"] += 1
        self.rewrite_snap(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_wrong_hash(self):
        s = copy.deepcopy(self.snap)
        self.btc_leaf(s)["block_hash"]["value"] = "f" * 64
        self.rewrite_snap(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_duplicate_address_counted_twice(self):
        s = copy.deepcopy(self.snap)
        leaf = self.btc_leaf(s)
        leaf["addresses"] = leaf["addresses"] + [copy.deepcopy(leaf["addresses"][0])]
        self.rewrite_snap(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_address_source_cannot_parse(self):
        # Raw no longer contains an address the leaf claims the source read.
        raw_path = os.path.join(self.dir, "raw", "bitcoin_raw.json")
        raw = rv.load_json_strict(raw_path)
        del raw["addresses"][P2WPKH]
        rv.write_canonical(raw_path, raw)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))
        # And an invalid address placed in the leaf is refused outright.
        s = copy.deepcopy(self.snap)
        self.btc_leaf(s)["addresses"][0]["address"]["value"] = "not-an-address"
        self.rewrite_snap(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_missing_raw_response(self):
        os.remove(os.path.join(self.dir, "raw", "bitcoin_raw.json"))
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def rewrite_reattested(self, snap):
        snap["merkle_root"] = rv.merkle_root(snap["leaves"])
        snap_bytes = rv.write_canonical(self.snap_path, snap)
        isk = secrets.randbelow(rv._N - 1) + 1
        ask = secrets.randbelow(rv._N - 1) + 1
        if ask == isk:
            ask = ask + 1 if ask + 1 < rv._N else ask - 1
        att = rv.make_attestation(snap_bytes, isk, ask, epoch=1)
        rv.write_canonical(self.att_path, att)
        with open(self.anchor_path, "w", encoding="utf-8") as fh:
            fh.write(att["mcpr1_anchor_hex"] + "\n")
        self.snap, self.att = snap, att

    def test_neg_synthetic_flipped_reattested(self):
        s = copy.deepcopy(self.snap)
        self.btc_leaf(s)["synthetic_fixture"]["value"] = False
        self.rewrite_reattested(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_synthetic_deleted_reattested(self):
        s = copy.deepcopy(self.snap)
        del self.btc_leaf(s)["synthetic_fixture"]
        self.rewrite_reattested(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_synthetic_nonbool_and_source_spoof_reattested(self):
        orig = copy.deepcopy(self.snap)
        for mutate in (lambda leaf: leaf["synthetic_fixture"].__setitem__("value", "true"),
                       lambda leaf: leaf["synthetic_fixture"].__setitem__("source", "chain")):
            s = copy.deepcopy(orig)
            mutate(self.btc_leaf(s))
            self.rewrite_reattested(s)
            self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_btc_source_label_spoofs_reattested(self):
        orig = copy.deepcopy(self.snap)
        mutations = [
            lambda leaf: leaf["read_status"].__setitem__("source", "chain"),
            lambda leaf: leaf["address_list_source"].__setitem__("source", "chain"),
            lambda leaf: leaf["btc_source_type"].__setitem__("source", "chain"),
            lambda leaf: leaf["endpoint"].__setitem__("source", "chain"),
            lambda leaf: leaf["raw_response_ref"].__setitem__("source", "chain"),
            lambda leaf: leaf["addresses"][0]["address"].__setitem__("source", "chain"),
            lambda leaf: leaf["addresses"][0]["address_type"].__setitem__("source", "chain"),
            lambda leaf: leaf["address_list_source"].__setitem__("value", ""),
            lambda leaf: leaf["address_list_source"].__setitem__("value", 123),
        ]
        for mutate in mutations:
            s = copy.deepcopy(orig)
            mutate(self.btc_leaf(s))
            self.rewrite_reattested(s)
            self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_btc_extra_keys_reattested(self):
        orig = copy.deepcopy(self.snap)
        s = copy.deepcopy(orig); self.btc_leaf(s)["evil_extra"] = {"value": 1, "source": "input"}
        self.rewrite_reattested(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))
        s = copy.deepcopy(orig); self.btc_leaf(s)["addresses"][0]["evil_extra"] = {"value": 1, "source": "input"}
        self.rewrite_reattested(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_raw_meta_source_mismatch(self):
        raw_path = os.path.join(self.dir, "raw", "bitcoin_raw.json")
        raw = rv.load_json_strict(raw_path)
        raw["_meta"]["source"] = "chain"
        rv.write_canonical(raw_path, raw)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_btc_whitespace_block_hash_reattested(self):
        bad = " " + "0" * 62 + " "
        s = copy.deepcopy(self.snap)
        self.btc_leaf(s)["block_hash"]["value"] = bad
        raw_path = os.path.join(self.dir, "raw", "bitcoin_raw.json")
        raw = rv.load_json_strict(raw_path)
        raw["_meta"]["hash"] = bad; raw["tip_before"]["hash"] = bad; raw["tip_after"]["hash"] = bad
        rv.write_canonical(raw_path, raw)
        self.rewrite_reattested(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_btc_endpoint_userinfo_reattested(self):
        s = copy.deepcopy(self.snap)
        self.btc_leaf(s)["endpoint"]["value"] = "http://user:pass@mempool.space/api"
        raw_path = os.path.join(self.dir, "raw", "bitcoin_raw.json")
        raw = rv.load_json_strict(raw_path)
        raw["_meta"]["endpoint"] = "http://user:pass@mempool.space/api"
        rv.write_canonical(raw_path, raw)
        self.rewrite_reattested(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))
        # The --btc-endpoint CLI form is rejected before any network read.
        cmd = [sys.executable, TOOL, "verify", "--snapshot", self.snap_path,
               "--refetch", "--btc-endpoint", "http://user:pass@127.0.0.1:8332"]
        self.assert_fails(subprocess.run(cmd, capture_output=True, text=True))

    def test_neg_explorer_mislabelled_as_chain(self):
        s = copy.deepcopy(self.snap)
        leaf = self.btc_leaf(s)
        leaf["total_balance_satoshis"]["source"] = "chain"
        self.rewrite_snap(s)
        self.assert_fails(run_verify(self.snap_path, self.att_path, self.anchor_path))

    def test_neg_refetch_older_height_fails_clearly(self):
        # No network in tests: refetch against an unreachable tip-only
        # endpoint must still fail non-zero (older height is documented
        # unsupported; the unit check below pins the exact message logic
        # via a monkeypatched tip where available).
        r = run_verify(self.snap_path, self.att_path, self.anchor_path,
                       extra=["--refetch", "--btc-endpoint", "http://127.0.0.1:1"])
        self.assert_fails(r)

    def test_btc_bundle_published_comparison_and_expiry(self):
        raws = {name: rv.load_json_strict(os.path.join(self.dir, "raw", name))
                for name in os.listdir(os.path.join(self.dir, "raw"))}
        pub = {"source_url": "https://app.tether.to/transparency.json",
               "retrieved_at": "2026-12-31T00:00:00Z",
               "values": {"bitcoin": {"total_supply_base_units": "125000"},
                          "ethereum": {"total_supply_base_units": "1"},
                          "omni": {"total_supply_base_units": "123"}},
               "explanations": {}}
        diffs = rv.compare_published(self.snap["leaves"], pub)
        by_chain = {d["chain"]["value"]: d for d in diffs}
        self.assertNotIn("bitcoin", by_chain)
        self.assertEqual(by_chain["omni"]["chain_total_supply_base_units"],
                         {"value": None, "source": "input"})
        s = copy.deepcopy(self.snap)
        s["published_comparison"] = diffs
        self.assertTrue(rv.verify_snapshot(s, raws))
        # Forged "bitcoin" entry in published_comparison must raise VerifyError, not KeyError.
        bad = copy.deepcopy(s)
        forged = copy.deepcopy(diffs[0])
        forged["chain"] = {"value": "bitcoin", "source": "input"}
        bad["published_comparison"] = sorted([forged] + diffs, key=lambda e: e["chain"]["value"])
        with self.assertRaises(rv.VerifyError):
            rv.verify_snapshot(bad, raws)
        # Expired MCPR1 attestation/anchor on a BTC bundle must fail closed.
        snap_bytes = rv.canonical_bytes(self.snap)
        expired = rv.make_attestation(snap_bytes, 12345, 67890, epoch=1,
                                      timestamp_unix=1600000000, expiry_unix=1600003600)
        with self.assertRaises(rv.VerifyError):
            rv.verify_snapshot(self.snap, raws, expired,
                               bytes.fromhex(expired["mcpr1_anchor_hex"]),
                               None, now_unix=1600003601)



if __name__ == "__main__":
    unittest.main(verbosity=2)
