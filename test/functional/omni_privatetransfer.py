#!/usr/bin/env python3
"""Regtest functional test for Plonky3 private transfers (issue #751).

Carrier transactions come from the `mcpt-gen` helper (env MCPT_GEN,
default `mcpt-gen` on PATH; build it with
`cargo build --release -p mastercoin-private-sender --bin mcpt-gen`).
The helper owns a throwaway wallet file in the test tmpdir: its
shield (P2PKH) address is funded with MSC (Property ID 1) and its
carrier (P2WSH) address is funded with many small BTC UTXOs, one per
520-byte witness chunk of the wire-encoded PrivateTransfer.

Acceptance is asserted on the transparent side the node settles:
Shield debits the shield address, Unshield credits it back, and the
chained Unshield can only succeed if the Transfer's notes really
entered the pool. The three refusal scenarios must leave every
balance unchanged. (omni_gettransaction's `valid` flag cannot be
used yet: populateRPCTransactionObject does not describe MCPT
carrier transactions.)
"""
import os
import subprocess
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

AMOUNT = 100_000_000  # 1.00000000 MSC in base units
EXODUS_CROWDSALE = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"
CARRIER_UTXOS = 650   # > max wire chunks: 262144 proof bytes / 520
CARRIER_VALUE = Decimal("0.005")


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

    def msc(self, addr):
        return Decimal(self.nodes[0].omni_getbalance(addr, 1)["balance"])

    def run_scenario(self, name, shield):
        node = self.nodes[0]
        before = self.msc(shield)
        raw = mcpt_gen("scenario", "--state", self.state, "--name", name,
                       "--amount", str(AMOUNT), "--utxos", self.utxos)
        txid = node.sendrawtransaction(raw)
        self.generate(node, 1)
        # The BTC change output is a fresh carrier UTXO for later runs.
        tx = node.getrawtransaction(txid, True)
        change = tx["vout"][0]
        sats = int(Decimal(str(change["value"])) * 10**8)
        with open(self.utxos, "a") as f:
            f.write(f"{txid}:{change['n']}:{sats}\n")
        self.log.info(f"scenario {name}: txid={txid} shield MSC {before} -> {self.msc(shield)}")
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

        # Fund the carrier P2WSH address with many small UTXOs in one tx.
        raw = node.createrawtransaction([], [{carrier: CARRIER_VALUE}] * CARRIER_UTXOS)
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

        # Refusals must not move any MSC balance.
        for name in ("bad-proof", "reused-nullifier", "over-reserve-unshield"):
            before, after = self.run_scenario(name, shield)
            assert_equal(after, before)


if __name__ == "__main__":
    OmniPrivateTransferTest().main()
