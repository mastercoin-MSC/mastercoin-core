#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test meta dex prices."""

from test_framework.omni_rawtx import OmniRawWallet
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

class OmniMetaDexPrices(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[]]

    def run_test(self):
        self.log.info("test meta dex prices")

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

        # Creating another indivisible test property
        wallet.send_issuance_fixed(node, address, 1, 1, 0, "Z_TestCat", "Z_TestSubCat", "Z_IndivisTestProperty", "Z_TestURL", "Z_TestData", "10000000")
        wallet.mine(node, 1, coinbase_address)

        # Testing a trade against self that uses divisible / divisible (10.0 OMNI for 100.0 #4)
        txid = wallet.send_trade(node, address, 1, "10.0", 4, "100.0")
        wallet.mine(node, 1, coinbase_address)

        # Checking the unit price was 10.0...
        result = node.omni_gettransaction(txid)
        assert_equal(result['unitprice'], "10.00000000000000000000000000000000000000000000000000")

        # Testing a trade against self that uses divisible / indivisible (10.0 OMNI for 100 #3))
        txid = wallet.send_trade(node, address, 1, "10.0", 3, "100")
        wallet.mine(node, 1, coinbase_address)

        # Checking the unit price was 10.0...
        result = node.omni_gettransaction(txid)
        assert_equal(result['unitprice'], "10.00000000000000000000000000000000000000000000000000")

        # Testing a trade against self that uses indivisible / divisible (10 #3 for 100.0 OMNI)
        txid = wallet.send_trade(node, address, 3, "10", 1, "100.0")
        wallet.mine(node, 1, coinbase_address)

        # Checking the unit price was 10.0...
        result = node.omni_gettransaction(txid)
        assert_equal(result['unitprice'], "10.00000000000000000000000000000000000000000000000000")

        # Testing a trade against self that uses indivisible / indivisible (10 #5 for 100 #3)
        txid = wallet.send_trade(node, address, 5, "10", 3, "100")
        wallet.mine(node, 1, coinbase_address)

        # Checking the unit price was 10.0...
        result = node.omni_gettransaction(txid)
        assert_equal(result['unitprice'], "10.00000000000000000000000000000000000000000000000000")

if __name__ == '__main__':
    OmniMetaDexPrices(__file__).main()
