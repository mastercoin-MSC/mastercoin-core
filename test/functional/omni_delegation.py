#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test freeze."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

class OmniDelegation(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-omniactivationallowsender=any']]

    def run_test(self):
        self.log.info("Test delegation of token issuance")

        node = self.nodes[0]

        # Obtaining addresses to work with
        node.createwallet(wallet_name="w0", descriptors=True)
        issuer_address = node.getnewaddress()
        delegate_address = node.getnewaddress(address_type='p2sh-segwit')
        sink_address = node.getnewaddress(address_type='bech32')
        unrelated_address = node.getnewaddress(address_type='legacy')
        coinbase_address = node.getnewaddress()

        # Preparing some mature Bitcoins
        self.generatetoaddress(node, 110, coinbase_address)

        # Funding the addresses with some testnet BTC for fees
        node.sendmany("", {issuer_address: 5, delegate_address: 3, sink_address: 4, unrelated_address: 7})
        self.generatetoaddress(node, 1, coinbase_address)

        # Creating a test (managed) property and granting 1000 tokens to the issuer address
        node.omni_sendissuancemanaged(issuer_address, 1, 1, 0, "TestCat", "TestSubCat", "TestProperty", "TestURL", "TestData")
        self.generatetoaddress(node, 1, coinbase_address)

        # Grant 1000 tokens to sink address
        node.omni_sendgrant(issuer_address, sink_address, 3, "1000")
        self.generatetoaddress(node, 1, coinbase_address)

        # Try to issue new tokens from the delegate address without delegating access to it - expected to fail
        try:
            node.omni_sendgrant(delegate_address, sink_address, 3, "55")
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Issue new tokens from the delegate address without delegating access to it - expected to fail")

        # Try to name a delegate from an unrelated address - expected to fail
        try:
            node.omni_sendadddelegate(unrelated_address, 3, delegate_address)
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Name a delegate from an unrelated address - expected to fail")

        # Name delegate - pass
        txid = node.omni_sendadddelegate(issuer_address, 3, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        info = node.omni_getproperty(3)
        assert_equal(tx['valid'], True)
        assert_equal(info['delegate'], delegate_address)

        # Try to remove the delegate from an unrelated address - expected to fail
        try:
            txid = node.omni_sendremovedelegate(unrelated_address, 3, delegate_address)
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Remove the delegate from an unrelated address - expected to fail")

        # Try to remove an unrelated address as issuer - expected to fail
        try:
            node.omni_sendremovedelegate(issuer_address, 3, unrelated_address)
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Remove an unrelated address as issuer - expected to fail")

        # Try to remove an unrelated address as delegate - expected to fail
        try:
            node.omni_sendremovedelegate(delegate_address, 3, unrelated_address)
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Remove an unrelated address as delegate - expected to fail")

        # Remove delegate as delegate - pass
        txid = node.omni_sendremovedelegate(delegate_address, 3, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        info = node.omni_getproperty(3)
        assert_equal(tx['valid'], True)
        assert_equal(info['delegate'], "")

        # Try again to remove delegate as delegate - expected to fail
        try:
            node.omni_sendremovedelegate(delegate_address, 3, delegate_address)
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Remove delegate as delegate - expected to fail")

        # Name delegate again - pass
        txid = node.omni_sendadddelegate(issuer_address, 3, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        info = node.omni_getproperty(3)
        assert_equal(tx['valid'], True)
        assert_equal(info['delegate'], delegate_address)

        # Remove delegate as issuer - pass
        txid = node.omni_sendremovedelegate(issuer_address, 3, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        info = node.omni_getproperty(3)
        assert_equal(tx['valid'], True)
        assert_equal(info['delegate'], "")

        # Try again to remove delegate as issuer - expected to fail
        try:
            node.omni_sendremovedelegate(issuer_address, 3, delegate_address)
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Remove delegate as issuer - expected to fail")

        # Name delegate again - pass
        txid = node.omni_sendadddelegate(issuer_address, 3, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        info = node.omni_getproperty(3)
        assert_equal(tx['valid'], True)
        assert_equal(info['delegate'], delegate_address)

        # Try to enable freezing as delegate - expected to fail
        try:
            node.omni_sendenablefreezing(delegate_address, 3)
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Enable freezing as delegate - expected to fail")

        # Enable freezing as issuer - pass
        txid = node.omni_sendenablefreezing(issuer_address, 3)
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        info = node.omni_getproperty(3)
        assert_equal(tx['valid'], True)
        assert_equal(info['freezingenabled'], True)

        # Try to disable freezing as delegated - expected to fail
        try:
            node.omni_senddisablefreezing(delegate_address, 3)
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Disable freezing as delegated - expected to fail")

        # Freeze tokens as issuer, while delegate is set - expected to fail
        try:
            node.omni_sendfreeze(issuer_address, sink_address, 3, "1000")
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Freeze tokens as issuer, while delegate is set - expected to fail")

        # Freeze tokens as delegate, while delegate is set - pass
        txid = node.omni_sendfreeze(delegate_address, sink_address, 3, "1000")
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        assert_equal(tx['valid'], True)

        # Unfreeze tokens as delegate, while delegate is set - pass
        txid = node.omni_sendunfreeze(delegate_address, sink_address, 3, "1000")
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        assert_equal(tx['valid'], True)

        # Remove delegate as delegate - pass
        txid = node.omni_sendremovedelegate(delegate_address, 3, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        assert_equal(tx['valid'], True)

        # Try to freeze tokens as delegate, while delegate is set - expected to fail
        try:
            node.omni_sendfreeze(delegate_address, sink_address, 3, "1000")
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Freeze tokens as delegate, while delegate is set - expected to fail")

        # Freeze tokens as issuer, while delegate is set - pass
        txid = node.omni_sendfreeze(issuer_address, sink_address, 3, "1000")
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        assert_equal(tx['valid'], True)

        # Unfreeze tokens as issuer, while delegate is set - pass
        txid = node.omni_sendunfreeze(issuer_address, sink_address, 3, "1000")
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        assert_equal(tx['valid'], True)

        # Disable freezing as issuer - pass
        txid = node.omni_senddisablefreezing(issuer_address, 3)
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        info = node.omni_getproperty(3)
        assert_equal(tx['valid'], True)
        assert_equal(info['freezingenabled'], False)

        # Try to grant tokens as holder - expected to fail
        try:
            node.omni_sendgrant(sink_address, sink_address, 3, "50")
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Grant tokens as holder - expected to fail")

        # Try to grant tokens as delegate, while no delegate is set - expected to fail
        try:
            node.omni_sendgrant(delegate_address, sink_address, 3, "77")
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Grant tokens as delegate, while no delegate is set - expected to fail")

        # Grant tokens as issuer, while no delegate is set - pass
        txid = node.omni_sendgrant(issuer_address, sink_address, 3, "33")
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        assert_equal(tx['valid'], True)

        # Revoke tokens as holder - pass
        txid = node.omni_sendrevoke(sink_address, 3, "1")
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        assert_equal(tx['valid'], True)

        # Name delegate again - pass
        txid = node.omni_sendadddelegate(issuer_address, 3, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        info = node.omni_getproperty(3)
        assert_equal(tx['valid'], True)
        assert_equal(info['delegate'], delegate_address)

        # Try to grant tokens as issuer, while delegate is set - expected to fail
        try:
            node.omni_sendgrant(issuer_address, sink_address, 3, "45")
        except:
            assert_equal(1, 1)
        else:
            raise AssertionError("Grant tokens as issuer, while delegate is set - expected to fail")

        # Grant tokens as delegate, while delegate is set - pass
        txid = node.omni_sendgrant(delegate_address, sink_address, 3, "53")
        self.generatetoaddress(node, 1, coinbase_address)
        tx = node.omni_gettransaction(txid)
        assert_equal(tx['valid'], True)

        # Check final balance
        sink_balance = node.omni_getbalance(sink_address, 3)
        assert_equal(sink_balance['balance'], "1085")

        # omni_getwalletaddressbalances reports the block the balances are as of
        wallet_balances = node.omni_getwalletaddressbalances()
        assert len(wallet_balances) > 0
        for entry in wallet_balances:
            assert_equal(entry['block'], node.omni_getinfo()['block'])



if __name__ == '__main__':
    OmniDelegation().main()
