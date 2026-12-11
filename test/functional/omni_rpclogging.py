#!/usr/bin/env python3
# Copyright (c) 2026 The Omni Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php
"""Test Omni Layer RPC outcome logging (#264).

With -debug=rpc, the outcome of every Omni RPC call is logged to
debug.log (method name and, on failure, the error code only -- never
parameters or results). Without the debug category, nothing is logged.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_raises_rpc_error


class OmniRPCLoggingTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [['-debug=rpc'], []]

    def run_test(self):
        node_debug = self.nodes[0]
        node_default = self.nodes[1]

        self.log.info("Successful Omni RPC call is logged with -debug=rpc")
        with node_debug.assert_debug_log(["Omni RPC succeeded: method=omni_getinfo"]):
            node_debug.omni_getinfo()

        self.log.info("Failed Omni RPC call is logged with its error code")
        with node_debug.assert_debug_log(["Omni RPC failed: method=omni_getproperty code=-8"]):
            assert_raises_rpc_error(-8, "Property identifier does not exist",
                                    node_debug.omni_getproperty, 999999)

        self.log.info("Non-Omni RPC calls are not logged as Omni RPC outcomes")
        with node_debug.assert_debug_log([], unexpected_msgs=["Omni RPC succeeded: method=getblockcount",
                                                              "Omni RPC failed: method=getblockcount"]):
            node_debug.getblockcount()

        self.log.info("Nothing is logged without -debug=rpc")
        node_default.omni_getinfo()
        assert_raises_rpc_error(-8, "Property identifier does not exist",
                                node_default.omni_getproperty, 999999)
        # Give the logger a moment, then check the whole debug log: the
        # outcome lines must not appear anywhere for this node.
        with open(node_default.debug_log_path, encoding='utf-8') as dl:
            log_content = dl.read()
        assert "Omni RPC succeeded" not in log_content
        assert "Omni RPC failed" not in log_content


if __name__ == '__main__':
    OmniRPCLoggingTest().main()
