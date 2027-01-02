#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Omni deactivation."""

from test_framework.omni_rawtx import OmniRawWallet
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

class OmniDeactivation(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-omniactivationallowsender=any']]

    def run_test(self):
        self.log.info("test deactivation")

        node = self.nodes[0]
        wallet = OmniRawWallet(self)

        # Preparing some mature Bitcoins
        coinbase_address = wallet.new_address()
        wallet.mine(node, 101, coinbase_address)

        # Obtaining a master address to work with
        address = wallet.new_address()

        # Funding the address with some testnet BTC for fees
        wallet.send_btc(node, coinbase_address, {address: 20})
        wallet.mine(node, 1, coinbase_address)

        # Participating in the Exodus crowdsale to obtain some OMNI
        wallet.purchase_exodus(node, address, 10)
        wallet.mine(node, 10, coinbase_address)

        # Checking the purchase credited 1000 OMNI
        assert_equal(node.omni_getbalance(address, 1)['balance'], "1000.00000000")

        # Creating an indivisible test property
        wallet.send_issuance_fixed(node, address, 1, 1, 0, "Z_TestCat", "Z_TestSubCat", "Z_IndivisTestProperty", "Z_TestURL", "Z_TestData", "10000000")
        wallet.mine(node, 1, coinbase_address)

        # Creating a divisible test property
        wallet.send_issuance_fixed(node, address, 1, 2, 0, "Z_TestCat", "Z_TestSubCat", "Z_DivisTestProperty", "Z_TestURL", "Z_TestData", "10000")
        wallet.mine(node, 1, coinbase_address)

        # Activating the fee system & all pair trading, and testing they went live:
        # Sending the all pair activation & checking it was valid...
        activation_block = node.getblockcount() + 8
        txid = wallet.send_activation(node, address, 8, activation_block, 999)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Mining 10 blocks to forward past the activation block
        wallet.mine(node, 10, coinbase_address)

        # Checking the activation went live as expected...
        featureid = node.omni_getactivations()['completedactivations']
        found = False
        for ids in featureid:
            if ids['featureid'] == 8:
                found = True
        assert_equal(found, True)

        # Trying an all pair trade to make sure it is valid
        txid = wallet.send_trade(node, address, 3, "2000", 4, "1.0")
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction is valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Check that the order book is not empty for an all pair trade
        orders = node.omni_getorderbook(3, 4)
        if not orders:
            raise AssertionError("Orderbook should not be empty.")

        # Deactivating the fee system & testing it's now disabled...
        # Sending the deactivation & checking it was valid...
        txid = wallet.send_deactivation(node, address, 8)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Check that the order book is empty for an all pair trade
        orders = node.omni_getorderbook(3, 4)
        if orders:
            raise AssertionError("Orderbook should be empty.")

        # Trying an all pair trade to make sure it fails
        txid = wallet.send_trade(node, address, 3, "2000", 4, "1.0")
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction is now invalid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], False)

        # Deactivating the MetaDEx completely & testing it's now disabled...

        # Sending a trade of #3 for #1 & checking it was valid...
        txid = wallet.send_trade(node, address, 3, "2000", 1, "1.0")
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction is valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Sending a trade of #4 for #1 & checking it was valid...
        txid = wallet.send_trade(node, address, 4, "2000", 1, "1.0")
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction is valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Sending the deactivation & checking it was valid...
        txid = wallet.send_deactivation(node, address, 2)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Check that the order book is empty for a Omni trade
        orders = node.omni_getorderbook(3, 1)
        if orders:
            raise AssertionError("Orderbook should be empty.")

        # Check that the order book is empty for a Omni trade
        orders = node.omni_getorderbook(4, 1)
        if orders:
            raise AssertionError("Orderbook should be empty.")

        # Checking the trade for #3/#1 was refunded...
        balance = node.omni_getbalance(address, 3)['balance']
        assert_equal(balance, "10000000")

        # Checking the trade for #4/#1 was refunded...
        balance = node.omni_getbalance(address, 4)['balance']
        assert_equal(balance, "10000.00000000")

        # Sending a trade of #3 for #1 & checking it was invalid...
        txid = wallet.send_trade(node, address, 3, "2000", 1, "1.0")
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction is invalid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], False)

        # Sending a trade of #4 for #1 & checking it was invalid...
        txid = wallet.send_trade(node, address, 1, "1.0", 4, "1.0")
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction is invalid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], False)

        self.stop_node(
            0,
            expected_stderr=(
                "Warning: An emergency deactivation of feature ID 8 (Allow trading all pairs on the Distributed Exchange) has occurred.\n"
                "Warning: An emergency deactivation of feature ID 2 (Distributed Meta Token Exchange) has occurred."
            ),
        )

if __name__ == '__main__':
    OmniDeactivation(__file__).main()
