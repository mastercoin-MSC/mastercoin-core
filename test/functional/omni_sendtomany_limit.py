#!/usr/bin/env python3
# Copyright (c) 2026 The Omni Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Omni transaction encoding policy and the send-to-many receiver limit.

With the default -datacarriersize of 83 bytes, up to 7 receivers fit into one
Class C (OP_RETURN) send-to-many transaction. -omniencoding selects the wallet
encoding used to create transactions:

- auto (default): Class C when the payload fits, otherwise Class B
- classc: Class C only; more receivers fail with a clear error
- classb: force Class B without changing -datacarrier

Invalid -omniencoding values are rejected at startup.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error


class OmniSendToManyLimitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def tx_output_types(self, node, txid):
        tx = node.decoderawtransaction(node.gettransaction(txid)["hex"])
        return [vout["scriptPubKey"]["type"] for vout in tx["vout"]]

    def send_to_many(self, node, sender, receivers, expect_class):
        mapping = [{"address": r, "amount": "1"} for r in receivers]
        txid = node.omni_sendtomany(sender, 1, mapping)
        self.generatetoaddress(node, 1, sender)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        types = self.tx_output_types(node, txid)
        if expect_class == "C":
            assert_equal(types.count("nulldata"), 1)
            assert_equal(types.count("multisig"), 0)
        else:
            assert_equal(types.count("nulldata"), 0)
            assert types.count("multisig") > 0
        for receiver in receivers:
            assert_equal(node.omni_getbalance(receiver, 1)["balance"], "1.00000000")

    def send_simple(self, node, sender, expect_class):
        receiver = node.getnewaddress("", "legacy")
        txid = node.omni_send(sender, receiver, 1, "1")
        self.generatetoaddress(node, 1, sender)
        assert_equal(node.omni_gettransaction(txid)["valid"], True)
        types = self.tx_output_types(node, txid)
        if expect_class == "C":
            assert_equal(types.count("nulldata"), 1)
            assert_equal(types.count("multisig"), 0)
        else:
            assert_equal(types.count("nulldata"), 0)
            assert types.count("multisig") > 0
        assert_equal(node.omni_getbalance(receiver, 1)["balance"], "1.00000000")

    def run_test(self):
        node = self.nodes[0]
        sender = node.getnewaddress("", "legacy")
        self.generatetoaddress(node, 110, sender)
        # Get some OMNI from the regtest moneyman address
        node.sendmany("", {"moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP": 10, sender: 4})
        self.generatetoaddress(node, 1, sender)

        self.log.info("Default -omniencoding=auto uses Class C when the payload fits")
        self.send_simple(node, sender, "C")
        self.send_to_many(node, sender, [node.getnewaddress("", "legacy") for _ in range(7)], "C")

        self.log.info("Default auto falls back to Class B when 8 receivers exceed Class C")
        self.send_to_many(node, sender, [node.getnewaddress("", "legacy") for _ in range(8)], "B")

        self.log.info("Raising -datacarriersize allows more receivers in Class C under auto")
        self.restart_node(0, ["-datacarriersize=200"])
        self.send_to_many(node, sender, [node.getnewaddress("", "legacy") for _ in range(8)], "C")

        self.log.info("With -datacarrier=0, auto preserves the Class B fallback")
        self.restart_node(0, ["-datacarrier=0"])
        self.send_simple(node, sender, "B")
        self.send_to_many(node, sender, [node.getnewaddress("", "legacy")], "B")

        self.log.info("-omniencoding=classc uses Class C and fails when the payload is too large")
        self.restart_node(0, ["-omniencoding=classc"])
        self.send_simple(node, sender, "C")
        self.send_to_many(node, sender, [node.getnewaddress("", "legacy") for _ in range(7)], "C")
        receivers = [node.getnewaddress("", "legacy") for _ in range(8)]
        mapping = [{"address": r, "amount": "1"} for r in receivers]
        assert_raises_rpc_error(-8, "Send at most 7 receivers per transaction", node.omni_sendtomany, sender, 1, mapping)

        self.log.info("Raising -datacarriersize allows more receivers under classc")
        self.restart_node(0, ["-omniencoding=classc", "-datacarriersize=200"])
        self.send_to_many(node, sender, receivers, "C")

        self.log.info("Without OP_RETURN, classc fails instead of using Class B")
        self.restart_node(0, ["-omniencoding=classc", "-datacarrier=0"])
        assert_raises_rpc_error(-8, "requires Class C", node.omni_sendtomany, sender, 1,
                                [{"address": node.getnewaddress("", "legacy"), "amount": "1"}])
        assert_raises_rpc_error(-251, "omniencoding=classc", node.omni_send, sender,
                                node.getnewaddress("", "legacy"), 1, "1")
        assert_raises_rpc_error(-251, "omniencoding=classc", node.omni_funded_send, sender,
                                node.getnewaddress("", "legacy"), 1, "1", sender)

        self.log.info("-omniencoding=classb forces Class B without changing -datacarrier")
        self.restart_node(0, ["-omniencoding=classb"])
        self.send_simple(node, sender, "B")
        self.send_to_many(node, sender, [node.getnewaddress("", "legacy") for _ in range(8)], "B")
        assert_raises_rpc_error(-252, "only support Class C", node.omni_funded_send, sender,
                                node.getnewaddress("", "legacy"), 1, "1", sender)
        assert_raises_rpc_error(-252, "only support Class C", node.omni_funded_sendall, sender,
                                node.getnewaddress("", "legacy"), 1, sender)

        self.log.info("Invalid -omniencoding values are rejected at startup")
        self.stop_node(0)
        node.assert_start_raises_init_error(
            ["-omniencoding=foo"],
            "Invalid -omniencoding=foo",
            match=ErrorMatch.PARTIAL_REGEX)


if __name__ == '__main__':
    OmniSendToManyLimitTest().main()
