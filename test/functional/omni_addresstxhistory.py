#!/usr/bin/env python3
# Copyright (c) 2026 The Omni Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test omni_getaddresstxhistory for non-wallet addresses (issue #1051).

omni_listtransactions only searches the local wallet, so the Omni history
of an address that is not in the wallet comes back empty. The address
index based omni_getaddresstxhistory must return that history instead.
"""

from test_framework.address import key_to_p2pkh
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class OmniAddressTxHistoryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # The address index is maintained when -experimental-btc-balances=1
        self.extra_args = [['-experimental-btc-balances=1'],
                           ['-experimental-btc-balances=1']]

    def run_test(self):
        self.log.info("test omni_getaddresstxhistory for a non-wallet address")

        node0, node1 = self.nodes

        # Node 0 holds the issuing/sending wallet, node 1 an unrelated wallet
        node0.createwallet(wallet_name="w0", descriptors=True)
        node1.createwallet(wallet_name="w1", descriptors=True)
        sender = node0.getnewaddress()
        self.generatetoaddress(node0, 101, sender)
        self.sync_all()

        # Create a test token in the test ecosystem
        creation_tx = node0.omni_sendissuancefixed(sender, 2, 2, 0, "", "", "TESTTOKEN", "", "", "100000")
        self.generatetoaddress(node0, 1, sender)
        self.sync_all()
        property_id = node0.omni_gettransaction(creation_tx)["propertyid"]

        # Send tokens to an address of node 1's wallet
        recipient = node1.getnewaddress()
        send_to_recipient = node0.omni_send(sender, recipient, property_id, "10")
        self.generatetoaddress(node0, 1, sender)
        self.sync_all()

        # Send tokens to a foreign address that is in neither wallet
        key = ECKey()
        key.generate()
        foreign = key_to_p2pkh(key.get_pubkey().get_bytes())
        send_to_foreign = node0.omni_send(sender, foreign, property_id, "5")
        self.generatetoaddress(node0, 1, sender)
        self.sync_all()

        # A plain Bitcoin payment to the foreign address (not an Omni
        # transaction) must not show up in its Omni history
        btc_tx = node0.sendtoaddress(foreign, 1)
        self.generatetoaddress(node0, 1, sender)
        self.sync_all()

        # The gap from issue #1051: on node 1 neither the sender nor the
        # foreign address belong to the wallet, so the wallet based RPC
        # returns nothing for the foreign address
        assert_equal(node1.omni_listtransactions(foreign), [])

        # The address index based RPC returns the foreign address's history
        history = node1.omni_getaddresstxhistory(foreign)
        assert_equal(len(history), 1)
        entry = history[0]
        assert_equal(entry["txid"], send_to_foreign)
        assert_equal(entry["sendingaddress"], sender)
        assert_equal(entry["referenceaddress"], foreign)
        assert_equal(entry["propertyid"], property_id)
        assert_equal(entry["valid"], True)
        assert btc_tx not in [h["txid"] for h in history]

        # Pagination: count limits the number of returned transactions
        assert_equal(len(node1.omni_getaddresstxhistory(foreign, 1)), 1)
        assert_equal(node1.omni_getaddresstxhistory(foreign, 0), [])

        # An address without any activity has an empty history
        unused_key = ECKey()
        unused_key.generate()
        unused = key_to_p2pkh(unused_key.get_pubkey().get_bytes())
        assert_equal(node1.omni_getaddresstxhistory(unused), [])

        # Wallet addresses keep working through both RPCs
        wallet_history = node1.omni_listtransactions(recipient)
        assert send_to_recipient in [h["txid"] for h in wallet_history]
        indexed_history = node1.omni_getaddresstxhistory(recipient)
        assert send_to_recipient in [h["txid"] for h in indexed_history]

        # The sender's indexed history contains all of its Omni transactions
        sender_history = node0.omni_getaddresstxhistory(sender)
        sender_txids = [h["txid"] for h in sender_history]
        assert creation_tx in sender_txids
        assert send_to_recipient in sender_txids
        assert send_to_foreign in sender_txids

        # Re-audit L1 regression (job 20261211-1904): the scanned block
        # range is bounded per request. An explicit range wider than the
        # limit is rejected instead of forcing a full-history scan, a
        # reversed range is rejected, and a range within the limit (and
        # the default call, measured against the chain tip) still works.
        assert_raises_rpc_error(-8, "Block range too wide",
                                node1.omni_getaddresstxhistory, foreign, 10, 0, 0, 200000)
        assert_raises_rpc_error(-8, "End block is before start block",
                                node1.omni_getaddresstxhistory, foreign, 10, 0, 10, 5)
        bounded = node1.omni_getaddresstxhistory(foreign, 10, 0, 0, 1000)
        assert send_to_foreign in [h["txid"] for h in bounded]


if __name__ == '__main__':
    OmniAddressTxHistoryTest().main()
