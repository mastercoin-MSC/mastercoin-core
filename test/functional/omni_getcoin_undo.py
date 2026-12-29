#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression: confirmed Omni inputs must resolve from block undo data.

Without -txindex (the default), a node that resumes Omni parsing below the
Bitcoin tip used to miss a spent plain-BTC input. GetCoin then failed and
parseTransaction dropped the valid Omni tx with -101.

This test rebuilds that window with the regtest-only
-omniunsafe_skipparseheight hook: Bitcoin connects the send block, Omni
does not parse it, and a restart without the hook must still credit the
receiver. The same spent-input gap is checked after -omnisnapshot import
when the snapshot cutover is behind the Bitcoin tip.

The skip hook is what makes the case deterministic; the test does not use
gdb.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

EXODUS = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"


class OmniGetCoinUndoTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # Default -txindex is off. Do not enable it.
        self.extra_args = [
            ["-omniactivationallowsender=any"],
            ["-omniactivationallowsender=any"],
        ]

    def setup_network(self):
        # The two nodes keep independent chains: one covers catch-up, the
        # other covers snapshot import. Do not connect them.
        self.setup_nodes()

    def mine(self, node, nblocks, address):
        node.generatetoaddress(nblocks, address, invalid_call=False)

    def spend_plain_input(self, node, plain, receiver, holder):
        payload = node.omni_createpayload_simplesend(1, "1")
        raw = node.omni_createrawtx_input("", plain["txid"], plain["vout"])
        raw = node.omni_createrawtx_opreturn(raw, payload)
        raw = node.omni_createrawtx_reference(raw, receiver, "0.00000546")
        raw = node.omni_createrawtx_change(
            raw,
            [{
                "txid": plain["txid"],
                "vout": plain["vout"],
                "scriptPubKey": plain["scriptPubKey"],
                "value": plain["amount"],
            }],
            holder,
            "0.0001",
        )
        signed = node.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        return node.sendrawtransaction(signed["hex"])

    def prepare_plain_funding(self, node):
        node.createwallet(wallet_name="w0", descriptors=True)
        miner = node.getnewaddress(address_type="legacy")
        holder = node.getnewaddress(address_type="legacy")
        receiver = node.getnewaddress(address_type="legacy")
        self.mine(node, 120, miner)
        node.sendtoaddress(holder, 2.0)
        node.sendtoaddress(EXODUS, 1.0)
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        node.omni_send(miner, holder, 1, "10")
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        plain = None
        for utxo in node.listunspent(1, 9999999, [holder]):
            if abs(float(utxo["amount"]) - 2.0) < 1e-8:
                plain = utxo
                break
        assert plain is not None
        # Persist a watermark at height 200 so a later restart reparses
        # only the blocks above that watermark, after the plain output
        # has already been spent in Bitcoin's tip UTXO set.
        while node.getblockcount() < 200:
            self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getinfo()["block"], 200)
        return miner, holder, receiver, plain

    def run_test(self):
        node = self.nodes[0]
        self.log.info("Catch-up after skipped Omni parse must credit a send that spends a plain input")

        miner, holder, receiver, plain = self.prepare_plain_funding(node)
        assert_equal(node.getindexinfo(), {})

        # Leave Omni behind the send block, matching a crash between
        # Bitcoin connect and Omni parse.
        self.restart_node(0, extra_args=[
            "-omniactivationallowsender=any",
            "-omniunsafe_skipparseheight=201",
        ])
        node = self.nodes[0]
        node.loadwallet("w0")
        txid = self.spend_plain_input(node, plain, receiver, holder)
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), 201)
        # Omni must still be at the pre-send watermark while the hook is set.
        assert_equal(node.omni_getinfo()["block"], 200)

        self.restart_node(0, extra_args=["-omniactivationallowsender=any"])
        node = self.nodes[0]
        node.loadwallet("w0")
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), 201)
        assert_equal(node.omni_getinfo()["block"], 201)
        parsed = node.omni_gettransaction(txid)
        assert_equal(parsed["valid"], True)
        assert_equal(node.omni_getbalance(receiver, 1)["balance"], "1.00000000")

        self.log.info("Reorg rewind that reparses the send must keep the credit")
        fork_hash = node.getblockhash(201)
        node.invalidateblock(fork_hash)
        node.syncwithvalidationinterfacequeue()
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        node.setmocktime(tip_time + 600)
        self.mine(node, 3, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getbalance(receiver, 1)["balance"], "1.00000000")
        assert_equal(node.omni_gettransaction(txid)["valid"], True)

        self.log.info("Snapshot import behind the tip must resolve the same spent input")
        snap_node = self.nodes[1]
        miner, holder, receiver, plain = self.prepare_plain_funding(snap_node)
        assert_equal(snap_node.getindexinfo(), {})
        snapdir = self.options.tmpdir + "/undo-snapshot"
        exported = snap_node.omni_exportsnapshot(snapdir)
        assert_equal(exported["cutover_height"], 200)
        oracle_hash = exported["statehash"]

        txid = self.spend_plain_input(snap_node, plain, receiver, holder)
        self.mine(snap_node, 1, miner)
        snap_node.syncwithvalidationinterfacequeue()
        assert_equal(snap_node.omni_getbalance(receiver, 1)["balance"], "1.00000000")

        self.restart_node(1, extra_args=[
            "-omniactivationallowsender=any",
            "-startclean",
            "-omnisnapshot=%s" % snapdir,
            "-omnisnapshotoraclehash=%s" % oracle_hash,
            "-omnisnapshotcutover=200",
        ])
        snap_node = self.nodes[1]
        snap_node.loadwallet("w0")
        snap_node.syncwithvalidationinterfacequeue()
        assert_equal(snap_node.getblockcount(), 201)
        assert_equal(snap_node.omni_getinfo()["block"], 201)
        parsed = snap_node.omni_gettransaction(txid)
        assert_equal(parsed["valid"], True)
        assert_equal(snap_node.omni_getbalance(receiver, 1)["balance"], "1.00000000")


if __name__ == "__main__":
    OmniGetCoinUndoTest().main()
