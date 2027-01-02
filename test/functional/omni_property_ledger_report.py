#!/usr/bin/env python3
"""Regtest proof for contrib/mastercoin/property_ledger_report.py.

Creates a managed divisible property, grants to several addresses,
transfers, freezes one address, then runs the exporter and the offline
verifier. Holder rows and totals are checked against
omni_getallbalancesforid and omni_getproperty, the recorded height/hash
against the chain, a second export must be byte-identical, and tampered
copies must be refused by the verifier. No mainnet use.
"""

import csv
import hashlib
import io
import json
import shutil
import subprocess
import sys
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL = REPO_ROOT / "contrib" / "mastercoin" / "property_ledger_report.py"
sys.path.insert(0, str(REPO_ROOT / "contrib" / "mastercoin"))
import property_ledger_report as plr  # noqa: E402


class OmniPropertyLedgerReport(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-omniactivationallowsender=any']]

    def run_tool(self, *args, expect_fail=False):
        proc = subprocess.run([sys.executable, str(TOOL), *args],
                              capture_output=True, text=True)
        if expect_fail:
            assert proc.returncode != 0, (args, proc.stdout, proc.stderr)
        else:
            assert proc.returncode == 0, f"args={args} stdout={proc.stdout} stderr={proc.stderr}"
        return proc

    def rehash(self, outdir):
        lines = []
        for name in plr.REPORT_FILES:
            digest = hashlib.sha256((Path(outdir) / name).read_bytes()).hexdigest()
            lines.append(f"{digest}  {name}\n")
        (Path(outdir) / "SHA256SUMS").write_bytes("".join(lines).encode())

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=True)
        issuer = node.getnewaddress()
        holder_a = node.getnewaddress()
        holder_b = node.getnewaddress()
        holder_c = node.getnewaddress()
        coinbase = node.getnewaddress()

        self.generatetoaddress(node, 105, coinbase)
        node.sendmany("", {issuer: 5, holder_a: 4, holder_b: 4, holder_c: 4})
        self.generatetoaddress(node, 1, coinbase)

        # Managed divisible property, grants, a transfer, and a freeze.
        txid = node.omni_sendissuancemanaged(
            issuer, 1, 2, 0, "TestCat", "TestSubCat", "LedgerTest", "TestURL", "TestData")
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)
        prop_id = node.omni_gettransaction(txid)['propertyid']

        for recipient, amount in ((holder_a, "1000.5"), (holder_b, "500.25"),
                                  (holder_c, "200")):
            txid = node.omni_sendgrant(issuer, recipient, prop_id, amount)
            self.generatetoaddress(node, 1, coinbase)
            assert_equal(node.omni_gettransaction(txid)['valid'], True)

        txid = node.omni_send(holder_a, holder_b, prop_id, "100.25")
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)

        txid = node.omni_sendenablefreezing(issuer, prop_id)
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)
        txid = node.omni_sendfreeze(issuer, holder_c, prop_id, "1")
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)

        expected = {}
        for entry in node.omni_getallbalancesforid(prop_id):
            avail = plr.parse_amount_to_base_units(entry["balance"], 8)
            reserved = plr.parse_amount_to_base_units(entry.get("reserved", "0"), 8)
            frozen = plr.parse_amount_to_base_units(entry.get("frozen", "0"), 8)
            expected[entry["address"]] = (avail, reserved, frozen)
        assert holder_c in expected
        assert expected[holder_c][2] > 0, "frozen holder must report a frozen amount"
        total_tokens = plr.parse_amount_to_base_units(
            node.omni_getproperty(prop_id)["totaltokens"], 8)
        height = node.getblockcount()
        block_hash = node.getblockhash(height)

        # Published-supply input matching the granted supply.
        work = Path(self.options.tmpdir) / "ledger-report"
        work.mkdir(parents=True, exist_ok=True)
        published = work / "published.json"
        published.write_text(json.dumps({
            "source": "regtest synthetic published figure",
            "total": plr.format_base_units(total_tokens, 8),
        }))

        out1, out2 = work / "out1", work / "out2"
        for out in (out1, out2):
            self.run_tool("export", "--rpc-url", node.url,
                          "--property-id", str(prop_id),
                          "--published-supply", str(published),
                          "--output-dir", str(out))
            self.run_tool("verify", "--output-dir", str(out))
        for name in plr.REPORT_FILES + ["SHA256SUMS"]:
            assert_equal((out1 / name).read_bytes(), (out2 / name).read_bytes())

        summary = json.loads((out1 / "summary.json").read_text())
        assert_equal(summary["block_height"], height)
        assert_equal(summary["block_hash"], block_hash)
        assert_equal(summary["totaltokens"], total_tokens)
        assert_equal(summary["sums_equal_totaltokens"], True)
        assert_equal(summary["reconciliation"]["comparisons"][0]["status"], "match")

        rows = list(csv.DictReader(io.StringIO((out1 / "holders.csv").read_text())))
        assert_equal(len(rows), len(expected))
        assert_equal([r["address"] for r in rows], sorted(expected))
        for row in rows:
            avail, reserved, frozen = expected[row["address"]]
            assert_equal(int(row["available"]), avail)
            assert_equal(int(row["reserved"]), reserved)
            assert_equal(int(row["frozen"]), frozen)
            assert_equal(int(row["total_held"]), avail + reserved)

        # Negative: unknown property and height above the tip are refused.
        bad_out = work / "bad-out"
        self.run_tool("export", "--rpc-url", node.url, "--property-id", "9999",
                      "--output-dir", str(bad_out), expect_fail=True)
        assert not bad_out.exists()
        self.run_tool("export", "--rpc-url", node.url, "--property-id", str(prop_id),
                      "--block-height", str(height + 1),
                      "--output-dir", str(bad_out), expect_fail=True)
        assert not bad_out.exists()
        malformed = work / "malformed.json"
        malformed.write_text('{"reserve": "1"}')
        self.run_tool("export", "--rpc-url", node.url, "--property-id", str(prop_id),
                      "--published-supply", str(malformed),
                      "--output-dir", str(bad_out), expect_fail=True)

        # Negative: tampered report copies are caught by the offline verifier.
        def tampered(name, mutate):
            dest = work / name
            shutil.copytree(out1, dest)
            mutate(dest)
            self.run_tool("verify", "--output-dir", str(dest), expect_fail=True)

        def remove_holder(dest):
            lines = (dest / "holders.csv").read_text().splitlines()
            (dest / "holders.csv").write_text("\n".join(lines[:-1]) + "\n")
            self.rehash(dest)
        tampered("tamper-removed", remove_holder)

        def alter_amount(dest):
            text = (dest / "holders.csv").read_text()
            row = list(csv.DictReader(io.StringIO(text)))[0]
            text = text.replace(row["available"], str(int(row["available"]) + 1), 1)
            (dest / "holders.csv").write_text(text)
            self.rehash(dest)
        tampered("tamper-amount", alter_amount)

        def mix_hash(dest):
            doc = json.loads((dest / "holders.json").read_text())
            doc["block_hash"] = "ff" * 32
            (dest / "holders.json").write_text(json.dumps(doc, indent=2) + "\n")
            self.rehash(dest)
        tampered("tamper-hash", mix_hash)

        # Walletless: after unloading the only wallet, the pending RPC
        # fails with "No wallet is loaded", but export must still succeed
        # (totals show no pending deduction) and match the earlier report.
        node.unloadwallet("w0")
        walletless_out = work / "walletless-out"
        self.run_tool("export", "--rpc-url", node.url,
                      "--property-id", str(prop_id),
                      "--published-supply", str(published),
                      "--output-dir", str(walletless_out))
        self.run_tool("verify", "--output-dir", str(walletless_out))
        for name in plr.REPORT_FILES + ["SHA256SUMS"]:
            assert_equal((walletless_out / name).read_bytes(), (out1 / name).read_bytes())

        self.log.info("property ledger report regtest proof passed")


if __name__ == '__main__':
    OmniPropertyLedgerReport().main()
