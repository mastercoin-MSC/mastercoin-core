#!/usr/bin/env python3
"""Regtest functional test for Plonky3 private transfers (issue #751).

Carrier transactions come from the `mcpt-gen` helper (env MCPT_GEN,
default `mcpt-gen` on PATH; build it with
`cargo build --release -p mastercoin-private-sender --bin mcpt-gen`).
The helper owns a throwaway wallet file in the test tmpdir: its
shield (P2PKH) address is funded with MSC (Property ID 1) and its
carrier funding (P2WPKH) address is funded with small BTC UTXOs.
Each scenario prints a two-transaction taproot carrier pair
(`commit=` / `reveal=`): the commit funds the single-leaf P2TR
output and must confirm before the reveal spends it script-path.

Acceptance is asserted on the transparent side the node settles:
Shield debits the shield address, Unshield credits it back, and the
chained Unshield can only succeed if the Transfer's notes really
entered the pool. The three refusal scenarios are Unshields, so an
acceptance would credit MSC and the balance-unchanged assertion
actually binds. (omni_gettransaction's `valid` flag cannot be used
yet: populateRPCTransactionObject does not describe MCPT carrier
transactions.)
"""
import os
import shutil
import subprocess
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal

AMOUNT = 100_000_000  # 1.00000000 MSC in base units
EXODUS_CROWDSALE = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"
FUNDING_UTXOS = 40    # each scenario consumes only a few, change recycles
FUNDING_VALUE = Decimal("0.005")


def mcpt_gen(*args):
    gen = os.environ.get("MCPT_GEN", "mcpt-gen")
    out = subprocess.run([gen, *args], check=True, capture_output=True, text=True)
    return out.stdout.strip()


class OmniPrivateTransferTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        if shutil.which(os.environ.get("MCPT_GEN", "mcpt-gen")) is None:
            raise SkipTest("mcpt-gen helper not found (set MCPT_GEN); build it with "
                           "cargo build --release -p mastercoin-private-sender --bin mcpt-gen")

    def msc(self, addr):
        return Decimal(self.nodes[0].omni_getbalance(addr, 1)["balance"])

    def run_scenario(self, name, shield):
        node = self.nodes[0]
        before = self.msc(shield)
        pair = dict(line.split("=", 1) for line in mcpt_gen(
            "scenario", "--state", self.state, "--name", name,
            "--amount", str(AMOUNT), "--utxos", self.utxos).splitlines())
        commit_txid = node.sendrawtransaction(pair["commit"])
        self.generate(node, 1)  # commit must confirm: reveal spends its P2TR output
        reveal_txid = node.sendrawtransaction(pair["reveal"])
        self.generate(node, 1)
        # Recycle BTC change (commit vout 1, reveal vout 0) as carrier
        # funding UTXOs for later scenarios.
        with open(self.utxos, "a") as f:
            for txid, change_n in ((commit_txid, 1), (reveal_txid, 0)):
                change = node.getrawtransaction(txid, True)["vout"][change_n]
                sats = int(Decimal(str(change["value"])) * 10**8)
                f.write(f"{txid}:{change['n']}:{sats}\n")
        self.log.info(f"scenario {name}: reveal={reveal_txid} shield MSC {before} -> {self.msc(shield)}")
        return before, self.msc(shield)

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 120)

        self.state = os.path.join(self.options.tmpdir, "mcpt.state")
        self.utxos = os.path.join(self.options.tmpdir, "mcpt.utxos")
        info = dict(line.split("=", 1) for line in mcpt_gen("init", "--state", self.state).splitlines())
        shield, carrier = info["shield_address"], info["carrier_address"]

        # Fund the shield address with MSC via the regtest Exodus crowdsale.
        node.sendtoaddress(EXODUS_CROWDSALE, Decimal("1"))
        self.generate(node, 1)
        holders = node.omni_getallbalancesforid(1)
        buyer = next(h["address"] for h in holders if Decimal(h["balance"]) > 0)
        node.omni_send(buyer, shield, 1, "2.00000000")
        self.generate(node, 1)
        assert_equal(self.msc(shield), Decimal("2"))

        # Fund the carrier P2WPKH address with small UTXOs in one tx.
        raw = node.createrawtransaction([], [{carrier: FUNDING_VALUE}] * FUNDING_UTXOS)
        funded = node.fundrawtransaction(raw)
        signed = node.signrawtransactionwithwallet(funded["hex"])
        fund_txid = node.sendrawtransaction(signed["hex"])
        self.generate(node, 1)
        fund_tx = node.getrawtransaction(fund_txid, True)
        with open(self.utxos, "w") as f:
            for vout in fund_tx["vout"]:
                if vout["scriptPubKey"].get("address") == carrier:
                    sats = int(Decimal(str(vout["value"])) * 10**8)
                    f.write(f"{fund_txid}:{vout['n']}:{sats}\n")

        # Valid chain: shield 1 MSC, transfer half, unshield a quarter.
        before, after = self.run_scenario("shield", shield)
        assert_equal(after, before - Decimal("1"))
        before, after = self.run_scenario("transfer", shield)
        assert_equal(after, before)
        before, after = self.run_scenario("unshield", shield)
        assert_equal(after, before + Decimal("0.25"))

        # Refusals must not move any MSC balance. Each scenario is an
        # Unshield, so accepting one would credit 0.25 MSC (0.5 for
        # over-reserve, whose wire delta is edited past pool supply):
        # these assertions fail if the node lets any of them through.
        # Order matters: reused-nullifier replays the accepted
        # Unshield's wire saved by mcpt-gen.
        for name in ("bad-proof", "reused-nullifier", "over-reserve-unshield"):
            before, after = self.run_scenario(name, shield)
            assert_equal(after, before)


if __name__ == "__main__":
    OmniPrivateTransferTest().main()
