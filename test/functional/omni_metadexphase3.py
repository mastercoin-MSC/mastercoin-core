#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test meta dex phase 3."""

from test_framework.omni_rawtx import OmniRawWallet
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

class OmniMetaDexPhase3(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-omniactivationallowsender=any']]

    def run_test(self):
        self.log.info("test meta dex phase 3")

        node = self.nodes[0]
        wallet = OmniRawWallet(self)

        # Preparing some mature Bitcoins
        coinbase_address = wallet.new_address()
        wallet.mine(node, 101, coinbase_address)

        # Obtaining a master address to work with
        address = wallet.new_address(address_type='bech32')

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

        # Testing a trade against self that uses divisible / divisible (10.0 OMNI for 100.0 #4)
        txid = wallet.send_trade(node, address, 3, "20", 1, "1.1")
        wallet.mine(node, 1, coinbase_address)

        # Checking the trade was valid.
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Testing a trade against self that doesn't use Omni to confirm non-Omni pairs are disabled (4.45 #4 for 20 #3)
        txid = wallet.send_trade(node, address, 3, "20", 4, "4.45")
        wallet.mine(node, 1, coinbase_address)

        # Checking the trade was invalid..."
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], False)

        # Activating trading on all pairs
        activation_block = node.getblockcount() + 8
        txid = wallet.send_activation(node, address, 8, activation_block, 999)
        wallet.mine(node, 1, coinbase_address)

        # Checking the activation transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Mining 10 blocks to forward past the activation block
        wallet.mine(node, 10, coinbase_address)

        # Checking the activation went live as expected...
        featureid = node.omni_getactivations()['completedactivations']
        allpairs = False
        for ids in featureid:
            if ids['featureid'] == 8:
                allpairs = True
        assert_equal(allpairs, True)

        # Testing a trade against self that doesn't use Omni to confirm non-Omni pairs are now enabled (4.45 #4 for 20 #3)
        txid = wallet.send_trade(node, address, 3, "20", 4, "4.45")
        wallet.mine(node, 1, coinbase_address)

        # Checking the trade was valid..."
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

if __name__ == '__main__':
    OmniMetaDexPhase3(__file__).main()
