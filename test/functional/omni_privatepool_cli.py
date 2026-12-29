#!/usr/bin/env python3
# Copyright (c) 2026 The Omni Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php
"""CLI regression test for the private-pool sync RPCs (PR #880).

omni_getprivatepoolinfo (propertyid) and omni_getprivatepoolleaves
(startindex, count) take numeric arguments. Without matching rows in
vRPCConvertParams (src/rpc/client.cpp), omnicore-cli forwards those
arguments as JSON strings and the node rejects them with
'JSON value of type string is not of expected type number'. The
Python RPC proxy used by omni_privatetransfer.py sends real numbers,
so it cannot catch that failure.

This test therefore calls both RPCs through node.cli (the real
omnicore-cli binary), positionally and with -named arguments, using
the exact argument shapes from the RPC help examples, and compares
the results with the Python proxy. An empty pool is enough: the bug
is in argument conversion, before any pool state is read.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class OmniPrivatePoolCliTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_cli()

    def run_test(self):
        node = self.nodes[0]

        # A wallet is needed only to mine a few blocks so the Omni
        # layer is fully initialised before the calls under test.
        node.createwallet(wallet_name="w0", descriptors=True)
        self.generatetoaddress(node, 5, node.getnewaddress())

        self.log.info("Python proxy baseline (empty pool)")
        info_proxy = node.omni_getprivatepoolinfo(1)
        assert_equal(info_proxy["note_count"], 0)
        assert_equal(info_proxy["shielded_supply_raw"], 0)
        leaves_proxy = node.omni_getprivatepoolleaves(0, 100)
        assert_equal(leaves_proxy["total_leaves"], 0)
        assert_equal(leaves_proxy["returned"], 0)
        assert_equal(leaves_proxy["leaves"], [])

        self.log.info("omnicore-cli positional args match the proxy")
        # Documented examples: omni_getprivatepoolinfo "1" and
        # omni_getprivatepoolleaves "0 100" (src/omnicore/rpc.cpp).
        assert_equal(node.cli.omni_getprivatepoolinfo(1), info_proxy)
        assert_equal(node.cli.omni_getprivatepoolinfo(), node.omni_getprivatepoolinfo())
        assert_equal(node.cli.omni_getprivatepoolleaves(0, 100), leaves_proxy)
        assert_equal(node.cli.omni_getprivatepoolleaves(), node.omni_getprivatepoolleaves())

        self.log.info("omnicore-cli -named args match the proxy")
        assert_equal(node.cli.omni_getprivatepoolinfo(propertyid=1), info_proxy)
        assert_equal(node.cli.omni_getprivatepoolleaves(startindex=0, count=100), leaves_proxy)

        self.log.info("Converted CLI args reach server-side validation, not the type check")
        assert_raises_rpc_error(-8, "startindex must be non-negative",
                                node.cli.omni_getprivatepoolleaves, -1, 10)
        assert_raises_rpc_error(-8, "count must be between 1 and 4096",
                                node.cli.omni_getprivatepoolleaves, 0, 4097)
        assert_raises_rpc_error(-8, "count must be between 1 and 4096",
                                node.cli.omni_getprivatepoolleaves, startindex=0, count=0)


if __name__ == "__main__":
    OmniPrivatePoolCliTest().main()
