#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Omni funded sends (omni_funded_send).

A funded send must only consume the sender coins the transaction requires
(one input anchoring the sender, plus the output amounts and fees as far as
the sender can cover them); any shortfall is paid by the fee source. In
particular, the sender's unrelated UTXOs must stay unspent, and the change
must go back to the sender -- not to the fee source. The one exception is a
send whose receiver is the fee address itself: there is no separate
reference output in that case, so the change output doubles as the
reference output and goes to the fee address.
"""

import os
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


def unspent_at(node, address):
    return {(u['txid'], u['vout']): u['amount'] for u in node.listunspent(0, 9999999, [address])}


def outputs_to(raw_tx, address):
    return [vout['value'] for vout in raw_tx['vout'] if vout['scriptPubKey'].get('address') == address]


class OmniFundedSend(BitcoinTestFramework):
    def funded_send(self, node, *args):
        """Call omni_funded_send, dumping the node's Omni log on failure.

        The builder only reports a generic error code to the RPC caller;
        the actual reason (e.g. why the wallet refused to create the
        transaction) is written to omnicore.log, which the test framework
        does not include in its own log output.
        """
        try:
            return node.omni_funded_send(*args)
        except JSONRPCException:
            log_path = os.path.join(node.datadir, "regtest", "omnicore.log")
            try:
                with open(log_path) as f:
                    tail = f.readlines()[-50:]
                self.log.warning("omnicore.log tail:\n" + "".join(tail))
            except OSError as e:
                self.log.warning(f"could not read omnicore.log: {e}")
            raise

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # A fixed, high paytxfee makes the wallet's fee rate deterministic
        # (100 sat/vB), so the shortfall in scenario 2 does not depend on
        # fee estimation or the fallback fee of the test environment.
        self.extra_args = [['-omniactivationallowsender=any', '-paytxfee=0.001']]

    def run_test(self):
        self.log.info("test funded send coin selection and change handling")

        node = self.nodes[0]

        # Preparing some mature Bitcoins
        node.createwallet(wallet_name="w0", descriptors=True)
        # Pin the fee rate on the wallet itself as well, so the shortfall
        # in scenario 2 is deterministic even if the -paytxfee node
        # argument is not propagated to the RPC-created wallet.
        node.settxfee(Decimal("0.001"))
        coinbase_address = node.getnewaddress()
        self.generatetoaddress(node, 102, coinbase_address)

        # Obtaining a master address to work with
        issuer = node.getnewaddress(address_type='legacy')

        # Funding the address with some testnet BTC for fees
        node.sendtoaddress(issuer, 20)
        self.generatetoaddress(node, 1, coinbase_address)

        # Participating in the Exodus crowdsale to obtain some OMNI
        txid = node.sendmany("", {"moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP": 10, issuer: 4})
        self.generatetoaddress(node, 1, coinbase_address)
        result = node.gettransaction(txid)
        assert_equal(result['confirmations'], 1)

        # Creating an indivisible test property (the first property: id 3)
        node.omni_sendissuancefixed(issuer, 1, 1, 0, "Z_TestCat", "Z_TestSubCat", "Z_FundedTestProperty", "Z_TestURL", "Z_TestData", "10000000")
        self.generatetoaddress(node, 1, coinbase_address)
        property_id = None
        for prop in node.omni_listproperties():
            if prop['name'] == "Z_FundedTestProperty":
                property_id = prop['propertyid']
        assert property_id is not None

        # Three token senders, a receiver and fee sources
        sender1 = node.getnewaddress(address_type='legacy')
        sender2 = node.getnewaddress(address_type='legacy')
        sender3 = node.getnewaddress(address_type='legacy')
        receiver = node.getnewaddress(address_type='legacy')
        fee1 = node.getnewaddress(address_type='legacy')
        fee2 = node.getnewaddress(address_type='legacy')
        fee3 = node.getnewaddress(address_type='legacy')

        # Give each sender 100 tokens
        for sender in (sender1, sender2, sender3):
            node.omni_send(issuer, sender, property_id, "100")
            self.generatetoaddress(node, 1, coinbase_address)
            assert_equal(node.omni_getbalance(sender, property_id)['balance'], "100")

        #
        # Scenario 1: the sender has two funded UTXOs, either of which
        # alone could fund the transaction. Exactly one may be consumed,
        # the other one must stay unspent, and the change must return to
        # the sender.
        #
        self.log.info("scenario 1: unrelated sender UTXO is not drained")
        # The token distribution above already left one UTXO at sender1:
        # the reference output of the omni_send that delivered its tokens.
        # It is dust-valued and below the wallet's economic threshold, so
        # it is never selected as the anchor coin -- but it is part of the
        # sender's UTXO set, so it must be accounted for here (and it must
        # also stay unspent).
        token_coin = unspent_at(node, sender1)
        assert_equal(len(token_coin), 1)

        node.sendtoaddress(sender1, 0.1)
        node.sendtoaddress(sender1, 0.2)
        self.generatetoaddress(node, 1, coinbase_address)
        node.sendtoaddress(fee1, 0.5)
        self.generatetoaddress(node, 1, coinbase_address)

        sender1_before = unspent_at(node, sender1)
        # The two funded coins plus the token-delivery reference output
        assert_equal(len(sender1_before), 3)
        funded_coins = [out for out in sender1_before if out not in token_coin]
        assert_equal(len(funded_coins), 2)
        sender1_btc_before = sum(sender1_before.values())

        txid = self.funded_send(node, sender1, receiver, property_id, "25", fee1)
        self.generatetoaddress(node, 1, coinbase_address)

        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)
        assert_equal(node.omni_getbalance(receiver, property_id)['balance'], "25")

        raw_tx = node.decoderawtransaction(node.gettransaction(txid)['hex'])
        spent = {(vin['txid'], vin['vout']) for vin in raw_tx['vin']}
        sender1_spent = [out for out in sender1_before if out in spent]
        assert_equal(len(sender1_spent), 1)
        # The consumed coin is one of the funded coins, never the dust
        # reference output
        assert sender1_spent[0] in funded_coins

        sender1_after = unspent_at(node, sender1)
        # Every coin that was not spent is still unspent -- in particular
        # the unrelated funded coin and the token-delivery reference output
        for out in sender1_before:
            if out not in spent:
                assert out in sender1_after

        # The change of the consumed coin returns to the sender, and the fee
        # address receives no output at all
        change = outputs_to(raw_tx, sender1)
        assert len(change) >= 1 and float(change[0]) >= 0.09
        assert_equal(outputs_to(raw_tx, fee1), [])

        # The sender's BTC loss is bounded by the reference dust and the fee
        sender1_btc_after = sum(sender1_after.values())
        assert sender1_btc_before - sender1_btc_after < 0.005

        #
        # Scenario 2: the sender's only usable coin cannot cover the
        # transaction, so the fee source has to top it up -- and actually
        # pays. (The token distribution also left a dust reference output
        # at sender2, as in scenario 1; it is below the economic threshold
        # and never selected, so it plays no part here.)
        #
        self.log.info("scenario 2: fee source tops up a sender that cannot cover the costs")
        # An anchor input of 0.0002 BTC: at the fixed fee rate of 100 sat/vB
        # it is above the economic threshold (~0.00006 BTC), so it is
        # selected, but below the transaction costs (~0.00028 BTC for the
        # reference dust and the fee), so the fee source has to top it up.
        node.sendtoaddress(sender2, 0.0002)
        self.generatetoaddress(node, 1, coinbase_address)
        node.sendtoaddress(fee2, 0.5)
        self.generatetoaddress(node, 1, coinbase_address)

        fee2_before = unspent_at(node, fee2)
        fee2_btc_before = sum(fee2_before.values())

        txid = self.funded_send(node, sender2, receiver, property_id, "25", fee2)
        self.generatetoaddress(node, 1, coinbase_address)

        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)
        assert_equal(node.omni_getbalance(receiver, property_id)['balance'], "50")

        raw_tx = node.decoderawtransaction(node.gettransaction(txid)['hex'])
        spent = {(vin['txid'], vin['vout']) for vin in raw_tx['vin']}

        # The fee source actually paid: one of its coins was consumed, and
        # its remaining balance dropped by the topped-up amount
        assert any(out in spent for out in fee2_before)
        assert sum(unspent_at(node, fee2).values()) < fee2_btc_before
        assert_equal(outputs_to(raw_tx, fee2), [])
        change = outputs_to(raw_tx, sender2)
        assert len(change) >= 1 and float(change[0]) >= 0.49

        #
        # Scenario 3: the receiver is the fee address. There is no separate
        # reference output, so the change output doubles as the reference
        # output and must go to the fee address.
        #
        self.log.info("scenario 3: send to the fee address itself")
        node.sendtoaddress(sender3, 0.1)
        self.generatetoaddress(node, 1, coinbase_address)
        node.sendtoaddress(fee3, 0.5)
        self.generatetoaddress(node, 1, coinbase_address)

        txid = self.funded_send(node, sender3, fee3, property_id, "10", fee3)
        self.generatetoaddress(node, 1, coinbase_address)

        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)
        assert_equal(node.omni_getbalance(fee3, property_id)['balance'], "10")

        raw_tx = node.decoderawtransaction(node.gettransaction(txid)['hex'])
        assert len(outputs_to(raw_tx, fee3)) >= 1


if __name__ == '__main__':
    OmniFundedSend().main()
