#!/usr/bin/env python3
# Copyright (c) 2026 The Omni Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php
"""Test Omni Layer RPC outcome logging (#264).

With -debug=rpc, the outcome of every Omni RPC call is logged to
debug.log (method name and, on failure, the error code only -- never
parameters or results). Without the debug category, nothing is logged.

Note on the "without" node: the test framework starts every node with
a bare -debug argument (all logging categories enabled), so a node
with no extra args still has the rpc category on. The second node
therefore passes -debugexclude=rpc to genuinely disable it.

The log file is polled directly with a generous deadline instead of
relying on assert_debug_log's short window: under parallel CI load the
short window proved too tight for the line to be observed reliably.
"""

import os
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_raises_rpc_error


def read_log_from(path, offset):
    with open(path, encoding='utf-8') as dl:
        dl.seek(offset)
        return dl.read()


def log_size(path):
    return os.path.getsize(path)


def wait_for_log_line(path, offset, needle, timeout=60):
    """Poll the debug log (from offset) until needle appears; return the
    log segment read. Raises AssertionError with the segment tail on
    timeout so CI output shows what the node actually logged."""
    deadline = time.time() + timeout
    segment = ""
    while time.time() < deadline:
        segment = read_log_from(path, offset)
        if needle in segment:
            return segment
        time.sleep(0.2)
    raise AssertionError(
        "Log line {!r} not found within {}s. Log segment tail:\n{}".format(
            needle, timeout, "\n".join(segment.splitlines()[-50:])))


class OmniRPCLoggingTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [['-debug=rpc'], ['-debugexclude=rpc']]

    def run_test(self):
        node_debug = self.nodes[0]
        node_default = self.nodes[1]

        # Mine a few blocks first (the pattern every other Omni functional
        # test uses) so the Omni layer is fully initialised before the
        # calls under test. A wallet must be created first: nodes no
        # longer create a default wallet automatically, and getnewaddress
        # fails with -18 without one.
        node_debug.createwallet(wallet_name="w0", descriptors=True)
        self.generatetoaddress(node_debug, 5, node_debug.getnewaddress())
        self.sync_blocks()

        self.log.info("Successful Omni RPC call is logged with -debug=rpc")
        offset = log_size(node_debug.debug_log_path)
        node_debug.omni_getinfo()
        wait_for_log_line(node_debug.debug_log_path, offset,
                          "Omni RPC succeeded: method=omni_getinfo")

        self.log.info("Failed Omni RPC call is logged with its error code")
        offset = log_size(node_debug.debug_log_path)
        assert_raises_rpc_error(-8, "Property identifier does not exist",
                                node_debug.omni_getproperty, 999999)
        wait_for_log_line(node_debug.debug_log_path, offset,
                          "Omni RPC failed: method=omni_getproperty code=-8")

        self.log.info("Non-Omni RPC calls are not logged as Omni RPC outcomes")
        offset = log_size(node_debug.debug_log_path)
        node_debug.getblockcount()
        # The call above is synchronous and any (incorrect) outcome line
        # would be written before it returns; give the logger a brief
        # moment anyway, then inspect everything written since offset.
        time.sleep(1)
        segment = read_log_from(node_debug.debug_log_path, offset)
        assert "Omni RPC succeeded: method=getblockcount" not in segment
        assert "Omni RPC failed: method=getblockcount" not in segment

        self.log.info("Nothing is logged without -debug=rpc")
        node_default.omni_getinfo()
        assert_raises_rpc_error(-8, "Property identifier does not exist",
                                node_default.omni_getproperty, 999999)
        # Force further log activity and a short wait so that any outcome
        # line (there must be none) would have been flushed by now.
        node_default.getblockcount()
        time.sleep(1)
        with open(node_default.debug_log_path, encoding='utf-8') as dl:
            log_content = dl.read()
        assert "Omni RPC succeeded" not in log_content
        assert "Omni RPC failed" not in log_content


if __name__ == '__main__':
    OmniRPCLoggingTest().main()
