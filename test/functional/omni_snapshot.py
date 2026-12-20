#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Fast sync Phase 2: verified state snapshot bootstrap (issue #425).

Covers export, import-verify-accept (snapshot state equals full-replay
state at the same height), import-verify-reject on a tampered snapshot
with fallback to full reparse, and -omniforcefullreplay.
"""

import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class OmniSnapshotTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-txindex=1', '-omniactivationallowsender=any']]

    def run_test(self):
        self.log.info("Test verified snapshot export/import and fallback")
        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=True)
        coinbase = node.getnewaddress()
        issuer = node.getnewaddress()
        recipient = node.getnewaddress()
        self.generatetoaddress(node, 110, coinbase)
        node.sendtoaddress(issuer, 5)
        self.generatetoaddress(node, 1, coinbase)
        node.omni_sendissuancemanaged(issuer, 1, 1, 0, "SnapCat", "SnapSub", "SnapProp", "url", "data")
        self.generatetoaddress(node, 1, coinbase)
        node.omni_sendgrant(issuer, recipient, 3, "1000")
        self.generatetoaddress(node, 1, coinbase)

        replay_hash = node.omni_getcurrentconsensushash()['consensushash']
        tip = node.getblockcount()
        snapdir = os.path.join(self.options.tmpdir, "snapshot")
        exported = node.omni_exportsnapshot(snapdir)
        assert_equal(exported['cutover_height'], tip)
        assert_equal(exported['consensushash'], replay_hash)
        oracle_hash = exported['statehash']
        assert_equal(node.omni_verifysnapshot(snapdir, oracle_hash)['verified'], True)

        # Import-verify-accept: bootstrap from the snapshot on a wiped
        # node; state must equal the full-replay state at the cutover.
        self.restart_node(0, extra_args=['-txindex=1', '-omniactivationallowsender=any',
                                         '-startclean', f'-omnisnapshot={snapdir}',
                                         f'-omnisnapshotoraclehash={oracle_hash}'])
        assert_equal(node.omni_getinfo()['block'], tip)
        assert_equal(node.omni_getbalance(recipient, 3)['balance'], "1000")
        assert_equal(node.omni_getcurrentconsensushash()['consensushash'], replay_hash)

        # Tampered snapshot: rejected in full, node falls back to a
        # full reparse and still reaches the replay state.
        balances = [f for f in os.listdir(snapdir) if f.startswith("balances-")][0]
        with open(os.path.join(snapdir, balances), "a") as f:
            f.write("1TamperedAddress1111111111111111=1:999,0,0,0;\n")
        self.restart_node(0, extra_args=['-txindex=1', '-omniactivationallowsender=any',
                                         '-startclean', f'-omnisnapshot={snapdir}',
                                         f'-omnisnapshotoraclehash={oracle_hash}'])
        assert_equal(node.omni_getbalance(recipient, 3)['balance'], "1000")
        assert_equal(node.omni_getcurrentconsensushash()['consensushash'], replay_hash)

        # Full replay stays available and ignores the snapshot.
        self.restart_node(0, extra_args=['-txindex=1', '-omniactivationallowsender=any',
                                         '-startclean', f'-omnisnapshot={snapdir}',
                                         '-omniforcefullreplay=1'])
        assert_equal(node.omni_getbalance(recipient, 3)['balance'], "1000")
        assert_equal(node.omni_getcurrentconsensushash()['consensushash'], replay_hash)


if __name__ == '__main__':
    OmniSnapshotTest().main()
