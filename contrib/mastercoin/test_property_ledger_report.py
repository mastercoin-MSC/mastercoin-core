#!/usr/bin/env python3
"""Offline tests for property_ledger_report.py. Stdlib only.

Run: python3 -m pytest contrib/mastercoin/test_property_ledger_report.py
or:  python3 contrib/mastercoin/test_property_ledger_report.py
No node and no network are needed: export is driven by a fake RPC object.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import property_ledger_report as plr

HASH_A = "aa" * 32
HASH_B = "bb" * 32


class Seq:
    """A sequence of results consumed in call order (last one repeats)."""

    def __init__(self, *values):
        self.values = list(values)


class FakeRpc:
    def __init__(self, responses):
        self.responses = {k: (list(v.values) if isinstance(v, Seq) else [v])
                          for k, v in responses.items()}

    def call(self, method, params=None):
        if method not in self.responses or not self.responses[method]:
            raise plr.RpcError(f"RPC {method} failed: no fake response")
        value = self.responses[method].pop(0)
        if isinstance(value, Exception):
            raise value
        if not self.responses[method]:
            self.responses[method].append(value)
        return value


def good_rpc(**overrides):
    responses = {
        "getblockcount": 100,
        "getblockhash": HASH_A,
        "omni_getproperty": {
            "propertyid": 3, "name": "TestProperty", "issuer": "issuerAddr",
            "divisible": True, "managedissuance": True, "totaltokens": "1600.00000000",
        },
        "omni_getallbalancesforid": [
            {"address": "addrB", "balance": "500", "reserved": "0", "frozen": "100"},
            {"address": "addrA", "balance": "1000", "reserved": "100", "frozen": "0"},
        ],
        "omni_getbalanceshash": {"block": 100, "blockhash": HASH_A,
                                  "propertyid": 3, "balanceshash": "cc" * 32},
        "omni_getcurrentconsensushash": {"consensushash": "dd" * 32},
        "omni_getgrants": {"totaltokens": "1600.00000000"},
        "omni_listpendingtransactions": [],
    }
    responses.update(overrides)
    return FakeRpc(responses)


def rehash(outdir):
    out = Path(outdir)
    lines = []
    for name in plr.REPORT_FILES:
        lines.append(f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n")
    (out / "SHA256SUMS").write_bytes("".join(lines).encode())


class ExportTests(unittest.TestCase):
    def export(self, rpc=None, **kw):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        out = Path(td.name) / "report"
        summary = plr.export_report(rpc or good_rpc(), kw.pop("pid", 3),
                                    kw.pop("height", None), kw.pop("published", None), out)
        return out, summary

    def test_good_export_verifies_and_is_deterministic(self):
        out, summary = self.export()
        self.assertEqual(summary["holder_count"], 2)
        self.assertEqual(summary["total_held"], 1600 * 10**8)
        self.assertTrue(summary["sums_equal_totaltokens"])
        self.assertEqual(summary["block_hash"], HASH_A)
        ok, problems = plr.verify_report(out)
        self.assertTrue(ok, problems)
        # Second export is byte-identical in every file.
        out2, _ = self.export()
        for name in plr.REPORT_FILES + ["SHA256SUMS"]:
            self.assertEqual((out / name).read_bytes(), (out2 / name).read_bytes(), name)
        rows = (out / "holders.csv").read_text().splitlines()
        self.assertIn("addrA", rows[1])  # sorted by address
        self.assertNotIn("\r", (out / "holders.csv").read_text())

    def test_tip_moves_during_export_fails_with_no_report(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        out = Path(td.name) / "report"
        rpc = good_rpc(getblockhash=Seq(HASH_A, HASH_B))
        with self.assertRaises(plr.LedgerError):
            plr.export_report(rpc, 3, None, None, out)
        self.assertFalse(out.exists())

    def test_requested_height_above_tip_and_historical_refused(self):
        with self.assertRaises(plr.LedgerError):
            self.export(height=101)
        with self.assertRaises(plr.LedgerError) as ctx:
            self.export(height=99)
        self.assertIn("historical", str(ctx.exception))

    def test_unknown_property_and_zero_holders(self):
        rpc = good_rpc(**{"omni_getproperty": plr.RpcError(
            "RPC omni_getproperty failed: Property identifier does not exist")})
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        out = Path(td.name) / "r"
        with self.assertRaises(plr.LedgerError):
            plr.export_report(rpc, 999, None, None, out)
        self.assertFalse(out.exists())
        with self.assertRaises(plr.LedgerError) as ctx:
            self.export(good_rpc(**{"omni_getallbalancesforid": []}))
        self.assertIn("zero holders", str(ctx.exception))

    def test_sums_not_equal_totaltokens_reported_not_hidden(self):
        prop = dict(good_rpc().responses["omni_getproperty"][0])
        prop["totaltokens"] = "9999"
        _, summary = self.export(good_rpc(**{"omni_getproperty": prop}))
        self.assertFalse(summary["sums_equal_totaltokens"])
        self.assertEqual(summary["sums_vs_totaltokens_status"], "mismatch")
        self.assertEqual(summary["total_held"], 1600 * 10**8)  # never adjusted

    def test_overprecise_balance_from_node_rejected(self):
        balances = [{"address": "addrA", "balance": "1.000000001",
                     "reserved": "0", "frozen": "0"}]
        with self.assertRaises(plr.LedgerError):
            self.export(good_rpc(**{"omni_getallbalancesforid": balances}))


class ExportSafetyTests(unittest.TestCase):
    def export(self, rpc):
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        out = Path(td.name) / "r"
        with self.assertRaises(plr.LedgerError):
            plr.export_report(rpc, 3, None, None, out)
        self.assertFalse(out.exists())
    def test_extra_reserve_buckets_refused(self):
        for bucket in ("bondreserve", "redeemreserve"):
            b = [{"address": "addrA", "balance": "1", "reserved": "0", "frozen": "0", bucket: "2"}]
            self.export(good_rpc(**{"omni_getallbalancesforid": b}))
    def test_pending_for_property_refused_other_property_ok(self):
        self.export(good_rpc(**{"omni_listpendingtransactions": [{"propertyid": 3}]}))
        self.export(good_rpc(**{"omni_listpendingtransactions": [{"txid": "x"}]}))
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        out = Path(td.name) / "r"
        plr.export_report(good_rpc(**{"omni_listpendingtransactions": [{"propertyid": 99}]}), 3, None, None, out)
        self.assertTrue(plr.verify_report(out)[0])
    def export_ok(self, rpc):
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        out = Path(td.name) / "r"
        plr.export_report(rpc, 3, None, None, out)
        self.assertTrue(plr.verify_report(out)[0])
        return out
    def test_pending_not_mine_ignored(self):
        self.export_ok(good_rpc(**{"omni_listpendingtransactions": [{"propertyid": 3, "ismine": False}]}))
        self.export_ok(good_rpc(**{"omni_listpendingtransactions": [{"propertyidforsale": 3, "ismine": False}, {"txid": "x", "ismine": False}]}))
    def test_pending_mine_for_property_refused(self):
        self.export(good_rpc(**{"omni_listpendingtransactions": [{"propertyid": 3, "ismine": True}]}))
        self.export(good_rpc(**{"omni_listpendingtransactions": [{"propertyidforsale": 3, "ismine": True}]}))
        self.export(good_rpc(**{"omni_listpendingtransactions": [{"propertyid": 99, "propertyidforsale": 3, "ismine": True}]}))
    def test_pending_mine_other_or_no_property_ok(self):
        self.export_ok(good_rpc(**{"omni_listpendingtransactions": [{"propertyid": 99, "ismine": True}]}))
        self.export_ok(good_rpc(**{"omni_listpendingtransactions": [{"propertyid": 99, "propertyidforsale": 98, "ismine": True}]}))
        self.export_ok(good_rpc(**{"omni_listpendingtransactions": [{"ismine": True, "type": "AnyData"}]}))
    def test_pending_wallet_disabled_ok(self):
        for msg in ("Wallet loader not found", "Wallet context not found", "Method not found"):
            self.export_ok(good_rpc(**{"omni_listpendingtransactions": plr.RpcError(f"RPC omni_listpendingtransactions failed: {msg}")}))
    def test_pending_no_wallet_loaded_totals_gate(self):
        err = plr.RpcError("RPC omni_listpendingtransactions failed: No wallet is loaded. Load a wallet using loadwallet or create a new one with createwallet. (Note: A default wallet is no longer automatically created)")
        self.export_ok(good_rpc(**{"omni_listpendingtransactions": err}))
        prop = dict(good_rpc().responses["omni_getproperty"][0]); prop["totaltokens"] = "9999"
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        out = Path(td.name) / "r"
        with self.assertRaises(plr.LedgerError) as ctx:
            plr.export_report(good_rpc(**{"omni_getproperty": prop, "omni_listpendingtransactions": err}), 3, None, None, out)
        self.assertIn("no wallet is loaded", str(ctx.exception)); self.assertFalse(out.exists())
    def test_pending_multiwallet_and_other_errors_fail_closed(self):
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        out = Path(td.name) / "r"
        with self.assertRaises(plr.LedgerError) as ctx:
            plr.export_report(good_rpc(**{"omni_listpendingtransactions": plr.RpcError("RPC omni_listpendingtransactions failed: Wallet file not specified (must request wallet RPC through /wallet/<filename> uri-path)."), "listwallets": ["w0", "w1"]}), 3, None, None, out)
        self.assertIn("Wallet file not specified", str(ctx.exception)); self.assertIn("multiple wallets", str(ctx.exception)); self.assertFalse(out.exists())
        self.export(good_rpc(**{"omni_listpendingtransactions": plr.RpcError("RPC omni_listpendingtransactions failed: boom")}))
    def test_tool_commit_is_full_length(self):
        c = plr.tool_commit()
        self.assertTrue(c == "unknown" or (len(c) == 40 and all(ch in "0123456789abcdef" for ch in c)), c)
    def test_http_rpc_ipv6_and_malformed_port(self):
        self.assertEqual(plr.HttpRpc("http://[::1]:8332").clean_url, "http://[::1]:8332")
        for url in ("http://127.0.0.1:notaport", "http://127.0.0.1:99999"):
            with self.assertRaises(plr.LedgerError, msg=url):
                plr.HttpRpc(url)
    def test_cli_timeout_redacts_password(self):
        import subprocess as sp
        from unittest import mock
        rpc = plr.CliRpc("cli", ["--cli-arg=-rpcpassword=secret123"])
        with mock.patch.object(plr.subprocess, "run", side_effect=sp.TimeoutExpired(cmd=["cli", "-rpcpassword=secret123"], timeout=60)):
            with self.assertRaises(plr.RpcError) as ctx:
                rpc.call("getblockcount", [])
        self.assertNotIn("secret123", str(ctx.exception))
        self.assertIn("***", str(ctx.exception))


class AmountTests(unittest.TestCase):
    def test_parse_amounts(self):
        self.assertEqual(plr.parse_amount_to_base_units("80042035.64", 8), 8004203564000000)
        self.assertEqual(plr.parse_amount_to_base_units("1000", 8), 1000 * 10**8)
        self.assertEqual(plr.parse_amount_to_base_units(5, 8), 5 * 10**8)
        self.assertEqual(plr.format_base_units(8004203564000000, 8), "80042035.64000000")
        for bad in (1.5, True, "abc", "1e3", "1,000", "-1", "1.000000001", "", "1."):
            with self.assertRaises(plr.LedgerError, msg=repr(bad)):
                plr.parse_amount_to_base_units(bad, 8)
        with self.assertRaises(plr.LedgerError):
            plr.parse_amount_to_base_units("12.5", 0)


class PublishedSupplyTests(unittest.TestCase):
    def write(self, text, suffix=".json"):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        p = Path(td.name) / f"pub{suffix}"
        p.write_text(text)
        return p

    def test_reference_example_arithmetic(self):
        # Documentation example values only; treated as untrusted input.
        p = self.write(json.dumps({
            "source": "example transparency feed", "retrieved_at": "example",
            "total": "887961971.80", "reserve": "775616131.15",
            "quarantined": "32303805.00"}))
        pub = plr.load_published_supply(p, 8)
        # Exact decimal arithmetic: 887961971.80 - 775616131.15 - 32303805.00
        # = 80042035.65 (the quoted 80042035.64 differs by 0.01, from rounding).
        self.assertEqual(pub["amounts"]["circulating"], 8004203565000000)
        recon = plr.build_reconciliation(1600 * 10**8, pub, 8)
        self.assertEqual(recon["comparisons"][0]["name"], "ledger_total_vs_published_total")
        self.assertEqual(recon["comparisons"][1]["difference"],
                         1600 * 10**8 - 8004203565000000)
        self.assertEqual(recon["comparisons"][0]["status"], "unexplained")

    def test_two_column_csv_starting_with_total(self):
        p = self.write("total,1600\nreserve,100\nquarantined,50\n", ".csv")
        pub = plr.load_published_supply(p, 8)
        self.assertEqual(pub["amounts"]["total"], 1600 * 10**8)
        self.assertEqual(pub["amounts"]["circulating"], 1450 * 10**8)
        p2 = self.write("total,circulating\n1600,1450\n", ".csv")
        self.assertEqual(plr.load_published_supply(p2, 8)["amounts"]["total"], 1600 * 10**8)

    def test_malformed_published_inputs(self):
        for text in ('{"reserve": "1"}', '{"total": 1.000000001}',
                     '{"total": "10", "reserve": "20", "quarantined": "9"}',
                     'not json'):
            with self.assertRaises(plr.LedgerError, msg=text):
                plr.load_published_supply(self.write(text), 8)
        with self.assertRaises(plr.LedgerError):
            plr.load_published_supply(self.write("a,b\n1,2\n", ".csv"), 8)


class VerifierNegativeTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.out = Path(self.td.name) / "report"
        plr.export_report(good_rpc(), 3, None, None, self.out)

    def verify(self):
        return plr.verify_report(self.out)

    def fresh(self):
        self._n = getattr(self, "_n", 0) + 1
        self.out = Path(self.td.name) / f"report{self._n}"
        plr.export_report(good_rpc(), 3, None, None, self.out)

    def test_holder_removed_caught(self):
        lines = (self.out / "holders.csv").read_text().splitlines()
        (self.out / "holders.csv").write_text("\n".join([lines[0], lines[2]]) + "\n")
        rehash(self.out)
        ok, problems = self.verify()
        self.assertFalse(ok, problems)
        # Also caught in JSON when only the JSON loses a holder.
        self.fresh()
        doc = json.loads((self.out / "holders.json").read_text())
        doc["holders"] = doc["holders"][:1]
        (self.out / "holders.json").write_text(json.dumps(doc, indent=2) + "\n")
        rehash(self.out)
        self.assertFalse(self.verify()[0])

    def test_altered_amount_caught(self):
        text = (self.out / "holders.csv").read_text().replace("100000000000", "100000000001", 1)
        (self.out / "holders.csv").write_text(text)
        rehash(self.out)
        self.assertFalse(self.verify()[0])

    def test_mixed_heights_caught(self):
        text = (self.out / "holders.csv").read_text().replace(",100,", ",101,", 1)
        (self.out / "holders.csv").write_text(text)
        rehash(self.out)
        ok, problems = self.verify()
        self.assertFalse(ok)
        self.assertTrue(any("height" in p or "differs" in p for p in problems), problems)

    def test_wrong_or_missing_block_hash_caught(self):
        summary = json.loads((self.out / "summary.json").read_text())
        summary["block_hash"] = HASH_B
        (self.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        rehash(self.out)
        self.assertFalse(self.verify()[0])
        self.fresh()
        summary = json.loads((self.out / "summary.json").read_text())
        del summary["block_hash"]
        (self.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        rehash(self.out)
        self.assertFalse(self.verify()[0])

    def test_tampered_sha256sums_and_unsorted_rows_caught(self):
        (self.out / "SHA256SUMS").write_text("0" * 64 + "  holders.csv\n")
        self.assertFalse(self.verify()[0])
        self.fresh()
        lines = (self.out / "holders.csv").read_text().splitlines()
        (self.out / "holders.csv").write_text("\n".join([lines[0], lines[2], lines[1]]) + "\n")
        rehash(self.out)
        self.assertFalse(self.verify()[0])

    def test_reconciliation_tampering_caught(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        pub = Path(td.name) / "pub.json"
        pub.write_text(json.dumps({"source": "x", "total": "1600", "reserve": "100",
                                   "quarantined": "50"}))
        out = Path(td.name) / "report"
        plr.export_report(good_rpc(), 3, None, pub, out)
        ok, problems = plr.verify_report(out)
        self.assertTrue(ok, problems)
        summary = json.loads((out / "summary.json").read_text())
        summary["reconciliation"]["comparisons"][1]["difference"] = 0
        (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        lines = []
        for name in plr.REPORT_FILES:
            lines.append(f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n")
        (out / "SHA256SUMS").write_bytes("".join(lines).encode())
        ok, problems = plr.verify_report(out)
        self.assertFalse(ok)
        self.assertTrue(any("reconciliation" in p for p in problems), problems)


class VerifierBypassTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(); self.addCleanup(self.td.cleanup)
        self.out = Path(self.td.name) / "report"
        plr.export_report(good_rpc(), 3, None, None, self.out)
    def fresh(self):
        self._n = getattr(self, "_n", 0) + 1
        self.out = Path(self.td.name) / f"r{self._n}"
        plr.export_report(good_rpc(), 3, None, None, self.out)
    def mutate_both(self, csv_fn=None, json_fn=None, summary_fn=None):
        if csv_fn:
            with (self.out / "holders.csv").open(newline="") as f:
                rows = list(__import__("csv").reader(f))
            csv_fn(rows)
            import io as _io
            buf = _io.StringIO(newline=""); w = __import__("csv").writer(buf, lineterminator="\n"); w.writerows(rows)
            (self.out / "holders.csv").write_bytes(buf.getvalue().encode())
        if json_fn:
            doc = json.loads((self.out / "holders.json").read_text()); json_fn(doc)
            (self.out / "holders.json").write_bytes((json.dumps(doc, indent=2) + "\n").encode())
        if summary_fn:
            s = json.loads((self.out / "summary.json").read_text()); summary_fn(s)
            (self.out / "summary.json").write_bytes((json.dumps(s, indent=2) + "\n").encode())
        rehash(self.out)
    def test_row_identity_vs_summary_both_files(self):
        idx = plr.CSV_FIELDS.index
        self.mutate_both(lambda rows: [r.__setitem__(idx("block_height"), "101") for r in rows[1:]], lambda d: [h.__setitem__("block_height", 101) for h in d["holders"]])
        ok, problems = plr.verify_report(self.out)
        self.assertFalse(ok, problems)
        self.assertTrue(any("block_height" in p and "does not match the summary" in p for p in problems), problems)
        self.assertFalse(any("differs from holders.csv" in p for p in problems), problems)
        self.fresh(); self.mutate_both(lambda rows: [r.__setitem__(idx("block_hash"), HASH_B) for r in rows[1:]], lambda d: [h.__setitem__("block_hash", HASH_B) for h in d["holders"]])
        ok, problems = plr.verify_report(self.out)
        self.assertFalse(ok, problems)
        self.assertTrue(any("block_hash" in p and "does not match the summary" in p for p in problems), problems)
        self.assertFalse(any("differs from holders.csv" in p for p in problems), problems)
        self.fresh(); self.mutate_both(lambda rows: [r.__setitem__(idx("block_hash"), "zz" * 32) for r in rows[1:]], lambda d: [h.__setitem__("block_hash", "zz" * 32) for h in d["holders"]])
        ok, problems = plr.verify_report(self.out)
        self.assertFalse(ok, problems)
        self.assertTrue(any("block_hash is not a 64-char hex hash" in p for p in problems), problems)
        self.assertFalse(any("differs from holders.csv" in p for p in problems), problems)
        self.fresh(); self.mutate_both(None, lambda d: d.__setitem__("property_id", 999))
        self.assertFalse(plr.verify_report(self.out)[0])
        self.fresh(); self.mutate_both(lambda rows: [r.__setitem__(idx("property_id"), "4") for r in rows[1:]], lambda d: ([h.__setitem__("property_id", 4) for h in d["holders"]], d.__setitem__("property_id", 4)))
        ok, problems = plr.verify_report(self.out)
        self.assertFalse(ok, problems)
        self.assertTrue(any("property_id" in p and "does not match the summary" in p for p in problems), problems)
        self.assertFalse(any("differs from holders.csv" in p for p in problems), problems)
    def test_empty_rows_sums_still_checked_and_valid_empty_ok(self):
        self.mutate_both(lambda rows: rows.__delitem__(slice(1, None)), lambda d: d.__setitem__("holders", []))
        self.assertFalse(plr.verify_report(self.out)[0])  # stale summary sums/count
        self.fresh()
        def zero(s):
            s.update(holder_count=0, sum_available=0, sum_reserved=0, sum_frozen=0, total_held=0, totaltokens=0, sums_equal_totaltokens=True)
            for k in ("sum_available", "sum_reserved", "sum_frozen", "total_held", "totaltokens"):
                s[k + "_decimal"] = plr.format_base_units(0, s["decimals"])
            s.pop("sums_vs_totaltokens_status", None)
        self.mutate_both(lambda rows: rows.__delitem__(slice(1, None)), lambda d: d.__setitem__("holders", []), zero)
        ok, problems = plr.verify_report(self.out); self.assertTrue(ok, problems)
    def test_malformed_amounts_return_problem_not_crash(self):
        for idx, field in ((4, "available"), (5, "reserved"), (6, "frozen"), (7, "total_held")):
            self.fresh()
            self.mutate_both(lambda rows, i=idx: [r.__setitem__(i, "notanint") for r in rows[1:]], lambda d, f=field: [h.__setitem__(f, "notanint") for h in d["holders"]])
            ok, problems = plr.verify_report(self.out); self.assertFalse(ok, (field, problems))
    def test_summary_and_recon_decimals_and_missing_recon(self):
        self.mutate_both(None, None, lambda s: s.__setitem__("sum_available_decimal", "0.00000001"))
        self.assertFalse(plr.verify_report(self.out)[0])
        self.fresh(); self.mutate_both(None, None, lambda s: s.__delitem__("reconciliation"))
        self.assertFalse(plr.verify_report(self.out)[0])
        self.fresh(); self.mutate_both(None, None, lambda s: s.__setitem__("reconciliation", "provided"))
        self.assertFalse(plr.verify_report(self.out)[0])
    def _published_out(self):
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        pub = Path(td.name) / "pub.json"; pub.write_text(json.dumps({"total": "1600", "reserve": "100", "quarantined": "50"}))
        out = Path(td.name) / "report"; plr.export_report(good_rpc(), 3, None, pub, out); return out
    def test_recon_comparison_deletion_and_decimal_tamper(self):
        for mutate in (lambda s: s["reconciliation"]["comparisons"].pop(1), lambda s: s["reconciliation"].__setitem__("comparisons", []), lambda s: s["reconciliation"]["comparisons"][1].__setitem__("difference_decimal", "0.00000000"), lambda s: s["reconciliation"]["comparisons"][0].__setitem__("published_value_decimal", "0.00000000"), lambda s: s["reconciliation"]["comparisons"][0].__setitem__("ledger_total_decimal", "0.00000000")):
            self.out = self._published_out()
            before = json.loads((self.out / "summary.json").read_text())
            self.mutate_both(None, None, mutate)
            after = json.loads((self.out / "summary.json").read_text())
            self.assertNotEqual(before, after, mutate)
            self.assertFalse(plr.verify_report(self.out)[0], mutate)


if __name__ == "__main__":
    unittest.main()
