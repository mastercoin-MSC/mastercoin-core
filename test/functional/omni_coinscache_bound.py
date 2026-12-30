#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression: a bounded Omni coins cache must match an unbounded reparse.

A -startclean replay of an already-synced chain parses below the Bitcoin tip.
BlockCached does not clear the in-memory coins cache on that path, so the
cache used to grow with every historical output. The cache is now trimmed
after each below-tip block. Spent inputs that miss the trimmed cache must
still resolve from block undo data, including a spend of an output created
earlier in the same block, and a restart that resumes catch-up mid-chain.

-txindex stays off. The hidden -omnidebugcoinscachelimit override forces
eviction on a short regtest chain.
"""

import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

EXODUS = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"
CACHE_LIMIT = 8


class OmniCoinsCacheBoundTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # Default -txindex is off. Do not enable it.
        self.extra_args = [["-omniactivationallowsender=any"]]

    def mine(self, node, nblocks, address):
        node.generatetoaddress(nblocks, address, invalid_call=False)

    def spend_amount(self, node, plain, receiver, holder, amount, fee):
        payload = node.omni_createpayload_simplesend(1, amount)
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
            fee,
        )
        signed = node.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        return node.sendrawtransaction(signed["hex"])

    def find_unspent(self, node, address, amount):
        for utxo in node.listunspent(0, 9999999, [address]):
            if abs(float(utxo["amount"]) - amount) < 1e-8:
                return utxo
        return None

    def snapshot(self, node, holder, recv_cross, recv_same, tx_cross, tx_same):
        node.syncwithvalidationinterfacequeue()
        consensus = node.omni_getcurrentconsensushash()
        return {
            "height": node.omni_getinfo()["block"],
            "consensushash": consensus["consensushash"],
            "blockhash": consensus["blockhash"],
            "holder": node.omni_getbalance(holder, 1)["balance"],
            "recv_cross": node.omni_getbalance(recv_cross, 1)["balance"],
            "recv_same": node.omni_getbalance(recv_same, 1)["balance"],
            "cross_valid": node.omni_gettransaction(tx_cross)["valid"],
            "same_valid": node.omni_gettransaction(tx_same)["valid"],
            "cross_payload": node.omni_getpayload(tx_cross)["payload"],
            "same_payload": node.omni_getpayload(tx_same)["payload"],
        }

    def assert_same_state(self, got, expected):
        assert_equal(got["height"], expected["height"])
        assert_equal(got["consensushash"], expected["consensushash"])
        assert_equal(got["blockhash"], expected["blockhash"])
        assert_equal(got["holder"], expected["holder"])
        assert_equal(got["recv_cross"], expected["recv_cross"])
        assert_equal(got["recv_same"], expected["recv_same"])
        assert_equal(got["cross_valid"], True)
        assert_equal(got["same_valid"], True)
        assert_equal(got["cross_payload"], expected["cross_payload"])
        assert_equal(got["same_payload"], expected["same_payload"])

    def trimmed(self, node):
        log_path = os.path.join(node.datadir, "regtest", "omnicore.log")
        with open(log_path, encoding="utf8") as log:
            return "Omni coins cache trimmed to %d entries below the chainstate tip" % CACHE_LIMIT in log.read()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=True)
        miner = node.getnewaddress(address_type="legacy")
        holder = node.getnewaddress(address_type="legacy")
        recv_cross = node.getnewaddress(address_type="legacy")
        recv_same = node.getnewaddress(address_type="legacy")
        self.mine(node, 120, miner)
        node.sendtoaddress(EXODUS, 1.0)
        node.sendtoaddress(holder, 2.0)
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        node.omni_send(miner, holder, 1, "10")
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getindexinfo(), {})

        plain_cross = self.find_unspent(node, holder, 2.0)
        assert plain_cross is not None
        tx_cross = self.spend_amount(node, plain_cross, recv_cross, holder, "2", "0.0001")
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getbalance(recv_cross, 1)["balance"], "2.00000000")

        # Create a plain output and spend it in the same block.
        node.sendtoaddress(holder, 3.0)
        plain_same = self.find_unspent(node, holder, 3.0)
        assert plain_same is not None
        assert_equal(plain_same["confirmations"], 0)
        tx_same = self.spend_amount(node, plain_same, recv_same, holder, "3", "0.0001")
        same_block = node.generatetoaddress(1, miner, invalid_call=False)[0]
        block_txs = node.getblock(same_block)["tx"]
        assert plain_same["txid"] in block_txs
        assert tx_same in block_txs
        assert block_txs.index(plain_same["txid"]) < block_txs.index(tx_same)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_gettransaction(tx_same)["valid"], True)
        assert_equal(node.omni_getbalance(recv_same, 1)["balance"], "3.00000000")

        # Extra blocks so a reparse below the tip creates more coins than the tiny bound.
        self.mine(node, 12, miner)
        node.syncwithvalidationinterfacequeue()
        live = self.snapshot(node, holder, recv_cross, recv_same, tx_cross, tx_same)
        assert_equal(live["holder"], "5.00000000")
        tip = node.getblockcount()

        self.log.info("Unbounded -startclean replay is the reference")
        self.restart_node(0, extra_args=[
            "-omniactivationallowsender=any",
            "-startclean",
            "-omniforcefullreplay",
        ])
        node = self.nodes[0]
        node.loadwallet("w0")
        unbounded = self.snapshot(node, holder, recv_cross, recv_same, tx_cross, tx_same)
        self.assert_same_state(unbounded, live)
        assert_equal(node.getindexinfo(), {})

        self.log.info("Tiny cache bound must replay to the same hashes and balances")
        self.restart_node(0, extra_args=[
            "-omniactivationallowsender=any",
            "-startclean",
            "-omniforcefullreplay",
            "-omnidebugcoinscachelimit=%d" % CACHE_LIMIT,
        ])
        node = self.nodes[0]
        node.loadwallet("w0")
        bounded = self.snapshot(node, holder, recv_cross, recv_same, tx_cross, tx_same)
        self.assert_same_state(bounded, unbounded)
        assert_equal(self.trimmed(node), True)
        assert_equal(node.getindexinfo(), {})

        self.log.info("Restart mid catch-up with the tiny bound")
        skip_height = tip + 1
        self.restart_node(0, extra_args=[
            "-omniactivationallowsender=any",
            "-omniunsafe_skipparseheight=%d" % skip_height,
            "-omnidebugcoinscachelimit=%d" % CACHE_LIMIT,
        ])
        node = self.nodes[0]
        node.loadwallet("w0")
        # Spend a confirmed plain output in the block Omni will skip, so the
        # restart has to catch that spend up from undo data.
        plain_late = None
        for utxo in node.listunspent(1, 9999999, [holder]):
            if float(utxo["amount"]) > 1.2:
                plain_late = utxo
                break
        assert plain_late is not None
        tx_late = self.spend_amount(node, plain_late, recv_cross, holder, "1", "0.0001")
        late_block = node.generatetoaddress(1, miner, invalid_call=False)[0]
        # Later blocks stay unparsed too: Omni will not advance past the skipped parent.
        self.mine(node, 8, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), skip_height + 8)
        assert_equal(node.omni_getinfo()["block"], skip_height - 1)
        self.stop_node(0)

        self.start_node(0, extra_args=[
            "-omniactivationallowsender=any",
            "-omnidebugcoinscachelimit=%d" % CACHE_LIMIT,
        ])
        node = self.nodes[0]
        node.loadwallet("w0")
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getinfo()["block"], node.getblockcount())
        assert_equal(node.omni_gettransaction(tx_late)["valid"], True)
        assert_equal(node.omni_getbalance(recv_cross, 1)["balance"], "3.00000000")
        assert_equal(node.omni_getbalance(recv_same, 1)["balance"], "3.00000000")
        assert_equal(node.omni_getbalance(holder, 1)["balance"], "4.00000000")
        caught_up = node.omni_getcurrentconsensushash()
        assert_equal(self.trimmed(node), True)
        assert_equal(node.getindexinfo(), {})

        # The same chain replayed without the tiny bound must agree.
        self.restart_node(0, extra_args=[
            "-omniactivationallowsender=any",
            "-startclean",
            "-omniforcefullreplay",
        ])
        node = self.nodes[0]
        node.loadwallet("w0")
        reference = node.omni_getcurrentconsensushash()
        assert_equal(reference["consensushash"], caught_up["consensushash"])
        assert_equal(reference["blockhash"], caught_up["blockhash"])
        assert_equal(node.omni_getbalance(holder, 1)["balance"], "4.00000000")
        assert_equal(node.omni_gettransaction(tx_late)["valid"], True)
        assert_equal(late_block, node.getblockhash(skip_height))


if __name__ == "__main__":
    OmniCoinsCacheBoundTest().main()

