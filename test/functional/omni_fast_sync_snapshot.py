#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Fast sync Phase 0 (#425): MP_persist restart parity and fail-closed tamper fallback.

Proves the persisted-state fast-restart guarantee stated in
doc/mastercoin/design/FAST-SYNC-STATE-SNAPSHOT.md section 6:

1. A node stopped and restarted from its persisted MP_persist state
   (written by PersistInMemoryState() in src/omnicore/persistence.cpp)
   reports bit-identical omni_getcurrentconsensushash,
   omni_getbalanceshash and omni_getmetadexhash values to the state it
   had before the stop.
2. A full reparse from genesis (restart with -startclean, which wipes
   MP_persist and the Omni databases) reproduces exactly the same
   three hashes -- restored state and replayed state at the same
   height are indistinguishable.
3. Tampering with an MP_persist file while the node is stopped is
   fail-closed: the corrupted set fails the per-file hash check in
   RestoreInMemoryState(..., verifyHash), is rejected in full (never
   partially loaded or "repaired"), and the node falls back to a
   clean full reparse that again reproduces the original hashes.

This test covers the local MP_persist restart path only. Verified
snapshot export/import for fresh-node bootstrap is covered separately
by omni_snapshot.py.
"""

import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


def find_persist_dir(datadir):
    """Locate the MP_persist directory under a node datadir."""
    for root, dirs, _files in os.walk(datadir):
        if "MP_persist" in dirs:
            return os.path.join(root, "MP_persist")
    raise AssertionError("MP_persist directory not found under %s" % datadir)


def state_hashes(node, property_id):
    """The three hashes the snapshot design commits to (design doc section 5)."""
    return (
        node.omni_getcurrentconsensushash()["consensushash"],
        node.omni_getbalanceshash(property_id)["balanceshash"],
        node.omni_getmetadexhash()["metadexhash"],
    )


class OmniFastSyncSnapshotTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-txindex=1", "-omniactivationallowsender=any"]]

    def run_test(self):
        self.log.info("Test MP_persist restart parity, reparse parity and tamper fallback")
        node = self.nodes[0]
        base_args = ["-txindex=1", "-omniactivationallowsender=any"]

        node.createwallet(wallet_name="w0", descriptors=True)
        coinbase = node.getnewaddress()
        issuer = node.getnewaddress()
        recipient = node.getnewaddress()
        self.generatetoaddress(node, 110, coinbase)
        node.sendtoaddress(issuer, 5)
        self.generatetoaddress(node, 1, coinbase)
        node.omni_sendissuancemanaged(issuer, 1, 1, 0, "ParityCat", "ParitySub", "ParityProp", "url", "data")
        self.generatetoaddress(node, 1, coinbase)
        # First managed property after OMNI (1) and TOMNI (2) is 3,
        # as in omni_snapshot.py.
        property_id = 3
        node.omni_sendgrant(issuer, recipient, property_id, "1000")
        self.generatetoaddress(node, 1, coinbase)
        node.omni_send(recipient, issuer, property_id, "250")
        self.generatetoaddress(node, 1, coinbase)

        tip = node.getblockcount()
        expected = state_hashes(node, property_id)
        self.log.info("Hashes at height %d: consensus=%s balances=%s metadex=%s",
                      tip, expected[0], expected[1], expected[2])
        balance_before = node.omni_getbalance(recipient, property_id)["balance"]
        self.log.info("Recipient balance at height %d: %s", tip, balance_before)

        # The persisted set for the tip must exist on disk while stopped.
        self.stop_node(0)
        persist_dir = find_persist_dir(node.datadir)
        balances_files = [f for f in os.listdir(persist_dir) if f.startswith("balances-")]
        assert balances_files, "no balances-*.dat in %s" % persist_dir

        # 1. Fast restart from persisted MP_persist state: the restored
        #    state must be bit-identical to the pre-stop state.
        self.start_node(0, extra_args=base_args)
        assert_equal(node.getblockcount(), tip)
        assert_equal(state_hashes(node, property_id), expected)
        assert_equal(node.omni_getbalance(recipient, property_id)["balance"], balance_before)
        self.log.info("Restart from MP_persist reproduced all three hashes")

        # 2. Tamper with a persisted balances file while stopped. The
        #    loader must reject the set (fail-closed) and fall back to
        #    a full reparse; the tampered balance must never be served.
        self.stop_node(0)
        persist_dir = find_persist_dir(node.datadir)
        balances_path = os.path.join(
            persist_dir,
            sorted(f for f in os.listdir(persist_dir) if f.startswith("balances-"))[0],
        )
        with open(balances_path, "a") as f:
            f.write("1TamperedAddress1111111111111111=3:999999,0,0,0;\n")
        self.start_node(0, extra_args=base_args)
        assert_equal(node.getblockcount(), tip)
        assert_equal(state_hashes(node, property_id), expected)
        assert_equal(node.omni_getbalance(recipient, property_id)["balance"], balance_before)
        self.log.info("Tampered MP_persist set rejected; fallback reparse reproduced all three hashes")

        # 3. Explicit full reparse from genesis (-startclean wipes
        #    MP_persist and the Omni databases) must reproduce exactly
        #    the same hashes as the persisted-state restart.
        self.restart_node(0, extra_args=base_args + ["-startclean"])
        assert_equal(node.getblockcount(), tip)
        assert_equal(state_hashes(node, property_id), expected)
        assert_equal(node.omni_getbalance(recipient, property_id)["balance"], balance_before)
        self.log.info("Full reparse from genesis reproduced all three hashes")


if __name__ == "__main__":
    OmniFastSyncSnapshotTest().main()
