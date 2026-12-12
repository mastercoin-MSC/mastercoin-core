#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression test: Omni reparse after -startclean must not abort when an
Omni transaction spends an output that is in neither the Omni coins cache
nor Omni_TXDB.

mastercore::GetCoin used to consult only those two sources, so a reparse
against an advanced chainstate deterministically failed with
"failed to get inputs" once it reached a block whose Omni transaction
spent a long-ago plain Bitcoin output. With -txindex enabled, GetCoin
must fall back to the Bitcoin Core transaction index and the reparse
must complete.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class OmniGetCoinTxIndex(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-txindex=1', '-omniactivationallowsender=any']]

    def run_test(self):
        self.log.info("Test GetCoin txindex fallback on -startclean reparse")

        node = self.nodes[0]

        node.createwallet(wallet_name="w0", descriptors=True)
        coinbase_address = node.getnewaddress()
        issuer_address = node.getnewaddress()
        recipient_address = node.getnewaddress()

        # Mine enough blocks for coinbase maturity, then fund the issuer
        # with a single UTXO early in the chain.
        self.generatetoaddress(node, 110, coinbase_address)
        node.sendtoaddress(issuer_address, 5)
        self.generatetoaddress(node, 1, coinbase_address)
        early_height = node.getblockcount()

        # Age the funding output well behind the tip.
        self.generatetoaddress(node, 120, coinbase_address)

        # Create a managed property and grant tokens, spending the issuer's
        # (only, early) UTXO as the Omni transaction input along the way.
        node.omni_sendissuancemanaged(issuer_address, 1, 1, 0, "TestCat", "TestSubCat", "GetCoinProperty", "TestURL", "TestData")
        self.generatetoaddress(node, 1, coinbase_address)
        node.omni_sendgrant(issuer_address, recipient_address, 3, "1000")
        self.generatetoaddress(node, 1, coinbase_address)

        balance_before = node.omni_getbalance(recipient_address, 3)
        assert_equal(balance_before['balance'], "1000")
        tip_before = node.getblockcount()
        assert tip_before > early_height

        # Wipe Omni persistence and reparse from scratch. Without the
        # txindex fallback this restart aborts with "failed to get inputs"
        # when the reparse reaches the grant block; with it, the reparse
        # completes and the Omni state is rebuilt identically.
        self.restart_node(0, extra_args=['-txindex=1', '-omniactivationallowsender=any', '-startclean'])

        omni_info = node.omni_getinfo()
        assert_equal(omni_info['block'], tip_before)
        balance_after = node.omni_getbalance(recipient_address, 3)
        assert_equal(balance_after['balance'], "1000")


if __name__ == '__main__':
    OmniGetCoinTxIndex().main()
