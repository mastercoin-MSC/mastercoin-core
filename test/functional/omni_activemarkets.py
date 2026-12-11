#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test omni_getactivemarkets."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

class OmniActiveMarkets(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[]]

    def run_test(self):
        self.log.info("test omni_getactivemarkets")

        # Preparing some mature Bitcoins
        self.nodes[0].createwallet(wallet_name="w0", descriptors=True)
        coinbase_address = self.nodes[0].getnewaddress()
        self.generatetoaddress(self.nodes[0], 101, coinbase_address)

        # Obtaining a master address to work with
        address = self.nodes[0].getnewaddress()

        # Funding the address with some testnet BTC for fees
        self.nodes[0].sendtoaddress(address, 20)
        self.generatetoaddress(self.nodes[0], 1, coinbase_address)

        # Participating in the Exodus crowdsale to obtain some OMNI
        txid = self.nodes[0].sendmany("", {"moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP": 10, address: 4})
        self.generatetoaddress(self.nodes[0], 10, coinbase_address)

        # Checking the transaction was valid.
        result = self.nodes[0].gettransaction(txid)
        assert_equal(result['confirmations'], 10)

        # With no offers on the distributed exchange, there are no active markets
        assert_equal(self.nodes[0].omni_getactivemarkets(), [])

        # Creating an indivisible test property (#3)
        self.nodes[0].omni_sendissuancefixed(address, 1, 1, 0, "Z_TestCat", "Z_TestSubCat", "Z_IndivisTestProperty", "Z_TestURL", "Z_TestData", "10000000")
        self.generatetoaddress(self.nodes[0], 1, coinbase_address)

        # Creating a divisible test property (#4)
        self.nodes[0].omni_sendissuancefixed(address, 1, 2, 0, "Z_TestCat", "Z_TestSubCat", "Z_DivisTestProperty", "Z_TestURL", "Z_TestData", "10000")
        self.generatetoaddress(self.nodes[0], 1, coinbase_address)

        # Placing a first offer: 2000 #3 for 1.0 OMNI
        txid = self.nodes[0].omni_sendtrade(address, 3, "2000", 1, "1.0")
        self.generatetoaddress(self.nodes[0], 1, coinbase_address)
        result = self.nodes[0].omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # The (3, 1) market shows up with a single active offer
        assert_equal(self.nodes[0].omni_getactivemarkets(), [{
            'propertyidforsale': 3,
            'propertyidforsaleisdivisible': False,
            'propertyiddesired': 1,
            'propertyiddesiredisdivisible': True,
            'offers': 1,
        }])

        # Placing a second offer on the same pair, at a different price
        txid = self.nodes[0].omni_sendtrade(address, 3, "3000", 1, "3.0")
        self.generatetoaddress(self.nodes[0], 1, coinbase_address)
        result = self.nodes[0].omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Placing an offer on another pair: 2000 #4 for 1.0 OMNI
        txid = self.nodes[0].omni_sendtrade(address, 4, "2000", 1, "1.0")
        self.generatetoaddress(self.nodes[0], 1, coinbase_address)
        result = self.nodes[0].omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Both markets are listed, sorted by (propertyidforsale, propertyiddesired),
        # and the offer counts match the order books
        assert_equal(len(self.nodes[0].omni_getorderbook(3, 1)), 2)
        assert_equal(len(self.nodes[0].omni_getorderbook(4, 1)), 1)
        assert_equal(self.nodes[0].omni_getactivemarkets(), [
            {
                'propertyidforsale': 3,
                'propertyidforsaleisdivisible': False,
                'propertyiddesired': 1,
                'propertyiddesiredisdivisible': True,
                'offers': 2,
            },
            {
                'propertyidforsale': 4,
                'propertyidforsaleisdivisible': True,
                'propertyiddesired': 1,
                'propertyiddesiredisdivisible': True,
                'offers': 1,
            },
        ])

        # Cancelling all trades of the (3, 1) pair removes the market again
        txid = self.nodes[0].omni_sendcanceltradesbypair(address, 3, 1)
        self.generatetoaddress(self.nodes[0], 1, coinbase_address)
        result = self.nodes[0].omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        assert_equal(self.nodes[0].omni_getactivemarkets(), [{
            'propertyidforsale': 4,
            'propertyidforsaleisdivisible': True,
            'propertyiddesired': 1,
            'propertyiddesiredisdivisible': True,
            'offers': 1,
        }])

if __name__ == '__main__':
    OmniActiveMarkets().main()
