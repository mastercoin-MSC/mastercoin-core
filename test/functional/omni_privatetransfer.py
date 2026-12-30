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
entered the pool. The first three refusal scenarios are Unshields,
so an acceptance would credit MSC and the balance-unchanged
assertion actually binds. Further refusals cover a frozen Shield
sender and a frozen Unshield recipient on a managed property,
plus Shield carriers naming an invalid and a non-fungible
property; each asserts balances before/after and is followed by
an accepted Unshield proving the pool was left unchanged (the
last one after a node restart, proving the persisted pool WAL
restores). (omni_gettransaction's `valid` flag cannot be used
yet: populateRPCTransactionObject does not describe MCPT carrier
transactions.)

In CI a missing mcpt-gen FAILS this test instead of skipping it,
so the end-to-end coverage cannot silently vanish; skipping is
only for local runs. The node runs with -txindex=1 because the
test reads mined transactions back by txid.
"""
import os
import shutil
import subprocess
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error

AMOUNT = 100_000_000  # 1.00000000 MSC in base units
EXODUS_CROWDSALE = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"
FUNDING_UTXOS = 60    # each scenario consumes only a few, change recycles
FUNDING_VALUE = Decimal("0.005")


def mcpt_gen(*args):
    gen = os.environ.get("MCPT_GEN", "mcpt-gen")
    out = subprocess.run([gen, *args], check=True, capture_output=True, text=True)
    return out.stdout.strip()


class OmniPrivateTransferTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # getrawtransaction is called on mined fund/commit/reveal
        # transactions below; without a txindex the node cannot
        # find them by txid alone (RPC error -5).
        self.extra_args = [["-txindex=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        if shutil.which(os.environ.get("MCPT_GEN", "mcpt-gen")) is None:
            build = ("cargo build --release -p mastercoin-private-sender --bin mcpt-gen")
            # In CI the helper is built by the workflow, so a
            # missing mcpt-gen means this end-to-end coverage would
            # silently vanish: fail the job instead of skipping.
            # A skip is only for local runs outside CI.
            if os.environ.get("CI"):
                raise AssertionError("mcpt-gen helper not found in CI (set MCPT_GEN); "
                                     "build it with " + build)
            raise SkipTest("mcpt-gen helper not found (set MCPT_GEN); build it with " + build)

    def bal(self, addr, prop):
        return Decimal(self.nodes[0].omni_getbalance(addr, prop)["balance"])

    def msc(self, addr):
        return self.bal(addr, 1)

    def run_scenario(self, name, shield, asset=1, amount=AMOUNT, no_apply=False, track=None):
        node = self.nodes[0]
        # track lets a scenario naming an invalid or non-fungible
        # property (whose own balance cannot be queried) assert on
        # a real balance that an acceptance would have moved.
        track_asset = asset if track is None else track
        before = self.bal(shield, track_asset)
        args = ["scenario", "--state", self.state, "--name", name,
                "--amount", str(amount), "--asset", str(asset), "--utxos", self.utxos]
        if no_apply:
            args.append("--no-apply")
        pair = dict(line.split("=", 1) for line in mcpt_gen(*args).splitlines())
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
        self.log.info(f"scenario {name} (asset {asset}): reveal={reveal_txid} "
                      f"shield property-{track_asset} balance {before} -> {self.bal(shield, track_asset)}")
        return before, self.bal(shield, track_asset)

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

        # Fund the carrier P2WPKH address with small UTXOs. One tx
        # with repeated outputs to the same address is rejected
        # (duplicate address), so send one output per transaction.
        fund_txids = []
        for _ in range(FUNDING_UTXOS):
            fund_txid = node.sendtoaddress(carrier, FUNDING_VALUE)
            fund_txids.append(fund_txid)
            # Lock each new carrier output so the wallet's coin
            # selection cannot re-spend it to fund the next send.
            for vout in node.getrawtransaction(fund_txid, True)["vout"]:
                if vout["scriptPubKey"].get("address") == carrier:
                    node.lockunspent(False, [{"txid": fund_txid, "vout": vout["n"]}])
        self.generate(node, 1)
        with open(self.utxos, "w") as f:
            for fund_txid in fund_txids:
                fund_tx = node.getrawtransaction(fund_txid, True)
                for vout in fund_tx["vout"]:
                    if vout["scriptPubKey"].get("address") == carrier:
                        sats = int(Decimal(str(vout["value"])) * 10**8)
                        f.write(f"{fund_txid}:{vout['n']}:{sats}\n")

        # Empty pool read-only RPC check before first Shield.
        p0 = node.omni_getprivatepoolinfo(1)
        assert_equal(p0["activated"], True)
        assert_equal(p0["note_count"], 0)
        assert_equal(p0["entry_cap"], 349524)
        assert_equal(p0["tree_capacity"], 1048576)
        assert_equal(p0["exit_only_mode"], False)
        assert_equal(p0["terminal_drain_mode"], False)
        assert_equal(p0["current_note_root"], "")
        assert_equal(p0["shielded_supply_raw"], 0)

        # Valid chain: shield 1 MSC, transfer half, unshield a quarter.
        before, after = self.run_scenario("shield", shield)
        assert_equal(after, before - Decimal("1"))
        p1 = node.omni_getprivatepoolinfo(1)
        assert_equal(p1["note_count"], 2)
        assert_equal(p1["shielded_supply"], "1.00000000")
        assert_equal(p1["shielded_supply_raw"], AMOUNT)
        assert_equal(len(p1["current_note_root"]), 64)

        before, after = self.run_scenario("transfer", shield)
        assert_equal(after, before)
        p2 = node.omni_getprivatepoolinfo(1)
        assert_equal(p2["note_count"], 4)
        assert_equal(p2["shielded_supply_raw"], AMOUNT)
        page1 = node.omni_getprivatepoolleaves(0, 2)
        page2 = node.omni_getprivatepoolleaves(2, 2)
        assert_equal(page1["total_leaves"], 4)
        assert_equal(page1["returned"], 2)
        assert_equal(page2["returned"], 2)
        assert_equal(page1["current_note_root"], p2["current_note_root"])

        before, after = self.run_scenario("unshield", shield)
        assert_equal(after, before + Decimal("0.25"))
        p3 = node.omni_getprivatepoolinfo(1)
        assert_equal(p3["note_count"], 6)
        assert_equal(p3["shielded_supply"], "0.75000000")
        assert_equal(p3["shielded_supply_raw"], (AMOUNT * 3) // 4)
        all_leaves = node.omni_getprivatepoolleaves(0, 100)
        assert_equal(all_leaves["total_leaves"], 6)
        assert_equal(all_leaves["returned"], 6)
        assert_equal(all_leaves["leaves"][:2], page1["leaves"])
        assert_equal(all_leaves["leaves"][2:4], page2["leaves"])

        # Nullifier RPC + negative bounds checks.
        nf_res = node.omni_isprivatenullifierspent("00" * 31 + "01")
        assert_equal(nf_res["activated"], True)
        assert_equal(nf_res["spent"], False)
        assert_raises_rpc_error(-8, "startindex must be non-negative", node.omni_getprivatepoolleaves, -1, 10)
        assert_raises_rpc_error(-8, "count must be between 1 and 4096", node.omni_getprivatepoolleaves, 0, 4097)
        assert_raises_rpc_error(-8, "count must be between 1 and 4096", node.omni_getprivatepoolleaves, 0, 0)
        assert_raises_rpc_error(-8, "nullifier must be a 64-character hex string", node.omni_isprivatenullifierspent, "abcd")

        # Refusals must not move any MSC balance. Each scenario is an
        # Unshield, so accepting one would credit 0.25 MSC (0.5 for
        # over-reserve, whose wire delta is edited past pool supply):
        # these assertions fail if the node lets any of them through.
        # Order matters: reused-nullifier replays the accepted
        # Unshield's wire saved by mcpt-gen.
        for name in ("bad-proof", "reused-nullifier", "over-reserve-unshield"):
            before, after = self.run_scenario(name, shield)
            assert_equal(after, before)

        # Frozen-address refusals on a managed property. The
        # shield address is first granted 1000 tokens and shields
        # 100 of them for real, so both refusal carriers below
        # carry valid proofs against live pool/balance state: only
        # the node's freeze check can refuse them, and the
        # balances (and, via the closing accepted Unshield, the
        # pool) must be exactly unchanged. An accepted frozen
        # Shield would debit 100, an accepted frozen Unshield
        # would credit 25, so both assertions bind.
        txid = node.omni_sendissuancemanaged(buyer, 1, 1, 0, "TestCat", "TestSubCat",
                                             "FreezeProp", "", "")
        self.generate(node, 1)
        issuance = node.omni_gettransaction(txid)
        assert_equal(issuance["valid"], True)
        fpid = issuance["propertyid"]
        node.omni_sendgrant(buyer, shield, fpid, "1000")
        self.generate(node, 1)
        assert_equal(self.bal(shield, fpid), Decimal("1000"))
        before, after = self.run_scenario("shield", shield, asset=fpid, amount=100)
        assert_equal(after, before - Decimal("100"))

        txid = node.omni_sendenablefreezing(buyer, fpid)
        self.generate(node, 1)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        assert_equal(node.omni_getproperty(fpid)["freezingenabled"], True)
        txid = node.omni_sendfreeze(buyer, shield, fpid, "100")
        self.generate(node, 1)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)

        msc_before = self.msc(shield)
        before, after = self.run_scenario("shield", shield, asset=fpid, amount=100, no_apply=True)
        assert_equal(after, before)
        before, after = self.run_scenario("unshield", shield, asset=fpid, amount=100, no_apply=True)
        assert_equal(after, before)
        assert_equal(self.msc(shield), msc_before)

        txid = node.omni_sendunfreeze(buyer, shield, fpid, "100")
        self.generate(node, 1)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        # The pool still holds the notes shielded above: neither
        # frozen refusal consumed a nullifier or a note.
        before, after = self.run_scenario("unshield", shield, asset=fpid, amount=100)
        assert_equal(after, before + Decimal("25"))

        # Invalid and non-fungible property refusals: the carriers
        # carry proofs honestly proved for those asset ids, so
        # only the node's property-validity check refuses them.
        # Their own balances cannot be queried, so assert on the
        # MSC and managed-property balances an acceptance path
        # would have had to leave untouched, and on the pool via
        # the closing accepted Unshield after the restart below.
        txid = node.omni_sendissuancemanaged(buyer, 1, 5, 0, "", "", "NFTProp", "", "")
        self.generate(node, 1)
        issuance = node.omni_gettransaction(txid)
        assert_equal(issuance["valid"], True)
        nft_pid = issuance["propertyid"]

        msc_before = self.msc(shield)
        fp_before = self.bal(shield, fpid)
        before, after = self.run_scenario("shield", shield, asset=999999, amount=100,
                                          no_apply=True, track=1)
        assert_equal(after, before)
        before, after = self.run_scenario("shield", shield, asset=nft_pid, amount=100,
                                          no_apply=True, track=1)
        assert_equal(after, before)
        assert_equal(self.msc(shield), msc_before)
        assert_equal(self.bal(shield, fpid), fp_before)

        # Restart: the persisted private pool (per-height WAL state
        # files) must restore so the remaining shielded MSC notes
        # are still spendable. An empty or lost pool would refuse
        # this Unshield at the turnstile and fail the assertion.
        self.restart_node(0)
        node = self.nodes[0]
        assert_equal(self.msc(shield), msc_before)
        before, after = self.run_scenario("unshield", shield)
        assert_equal(after, before + Decimal("0.25"))


if __name__ == "__main__":
    OmniPrivateTransferTest().main()
