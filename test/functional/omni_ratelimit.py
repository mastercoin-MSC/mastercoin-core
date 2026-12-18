#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Omni rate-limited addresses (Type 12/14, feature 24).

Regtest consensus params: MSC_RATELIMIT_BLOCK=0, min window 1,
removal-delay range [1, 4320]. Because the regtest activation
block is 0, feature 24 is already live at every height; no
activation transaction is needed (one would be refused).
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class OmniRateLimit(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-omniactivationallowsender=any']]

    def run_test(self):
        self.log.info("test rate-limited addresses")
        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=True)
        issuer = node.getnewaddress()
        holder = node.getnewaddress()
        recipient = node.getnewaddress()
        coinbase = node.getnewaddress()

        self.generatetoaddress(node, 105, coinbase)
        node.sendmany("", {issuer: 5, holder: 5})
        self.generatetoaddress(node, 1, coinbase)

        # Managed property id 3; grant 1000 tokens to the holder.
        node.omni_sendissuancemanaged(issuer, 1, 1, 0, "TestCat", "TestSubCat", "TestProperty", "TestURL", "TestData")
        self.generatetoaddress(node, 1, coinbase)
        node.omni_sendgrant(issuer, holder, 3, "1000")
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_getbalance(holder, 3)['balance'], '1000')

        # No mark yet.
        assert_equal(node.omni_getratelimit(holder, 3)['limited'], False)
        assert_equal(node.omni_listratelimits(holder), [])

        # On regtest the rate-limit feature (id 24) is already live:
        # regtest consensus params set MSC_RATELIMIT_BLOCK = 0, so
        # IsFeatureActivated(24, height) holds at every height and an
        # activation transaction would be refused as already live.

        # Mark the holder: cap 100 per rolling window of 10 blocks,
        # removal/loosening delay 5 blocks.
        txid = node.omni_sendratelimitmark(holder, 3, "100", 10, 5)
        self.generatetoaddress(node, 1, coinbase)
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)
        assert_equal(result['type_int'], 12)

        mark = node.omni_getratelimit(holder, 3)
        assert_equal(mark['limited'], True)
        assert_equal(mark['propertyid'], 3)
        assert_equal(mark['cap'], '100')
        assert_equal(mark['windowblocks'], 10)
        assert_equal(mark['removaldelay'], 5)
        assert_equal(mark['spent_in_window'], '0')
        assert_equal(mark['remaining_budget'], '100')
        assert_equal(len(node.omni_listratelimits(holder)), 1)

        # A send within the cap is valid and consumes budget.
        txid = node.omni_send(holder, recipient, 3, "60")
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)
        assert_equal(node.omni_getbalance(recipient, 3)['balance'], '60')
        mark = node.omni_getratelimit(holder, 3)
        assert_equal(mark['spent_in_window'], '60')
        assert_equal(mark['remaining_budget'], '40')

        # A send exceeding the remaining budget is invalid (thief scenario:
        # the marked address cannot drain past its own cap in the window).
        txid = node.omni_send(holder, recipient, 3, "50")
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_gettransaction(txid)['valid'], False)
        assert_equal(node.omni_getbalance(recipient, 3)['balance'], '60')

        # Spending exactly the remaining budget is valid.
        txid = node.omni_send(holder, recipient, 3, "40")
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)
        assert_equal(node.omni_getbalance(recipient, 3)['balance'], '100')
        assert_equal(node.omni_getratelimit(holder, 3)['remaining_budget'], '0')

        # Schedule removal (Type 14); it must not take effect immediately.
        txid = node.omni_sendratelimitremove(holder, 3)
        self.generatetoaddress(node, 1, coinbase)
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)
        assert_equal(result['type_int'], 14)
        mark = node.omni_getratelimit(holder, 3)
        assert_equal(mark['limited'], True)
        assert_equal(mark['pending_change']['type'], 'remove')

        # After the removal delay (5 blocks) the mark is gone.
        self.generatetoaddress(node, 6, coinbase)
        assert_equal(node.omni_getratelimit(holder, 3)['limited'], False)
        assert_equal(node.omni_listratelimits(holder), [])

        # Unmarked again, the holder can send freely.
        txid = node.omni_send(holder, recipient, 3, "200")
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)
        assert_equal(node.omni_getbalance(recipient, 3)['balance'], '300')


        # Section 9.3 protect-all-holdings: a second property held by the
        # holder, then markall marks every held property; a second markall
        # call skips the already-marked properties.
        node.omni_sendissuancemanaged(issuer, 1, 1, 0, "TestCat2", "TestSubCat2", "TestProperty2", "TestURL", "TestData")
        self.generatetoaddress(node, 1, coinbase)
        node.omni_sendgrant(issuer, holder, 4, "500")
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_getbalance(holder, 4)['balance'], '500')

        result = node.omni_sendratelimitmarkall(holder, 10, 5)
        marked_ids = sorted(entry['propertyid'] for entry in result['marked'])
        assert_equal(marked_ids, [3, 4])
        assert_equal(result['skipped'], [])
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(node.omni_getratelimit(holder, 3)['limited'], True)
        assert_equal(node.omni_getratelimit(holder, 4)['limited'], True)
        # Default cap equals the amount held at mark time.
        assert_equal(node.omni_getratelimit(holder, 4)['cap'], '500')

        result = node.omni_sendratelimitmarkall(holder, 10, 5)
        assert_equal(result['marked'], [])
        skipped_ids = sorted(entry['propertyid'] for entry in result['skipped'])
        assert_equal(skipped_ids, [3, 4])


if __name__ == '__main__':
    OmniRateLimit().main()
