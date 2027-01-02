#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test DEx spec using free DEx."""

from decimal import Decimal
from test_framework.omni_rawtx import OmniRawWallet
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

class OmniFreeDExSpec(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-omniactivationallowsender=any']]

    def run_test(self):
        self.log.info("test dex spec using free dex")

        node = self.nodes[0]
        wallet = OmniRawWallet(self)

        # Create variables that will remain unchanged
        stdBlockSpan = 10
        stdCommitFee = "0.00010000"
        actionNew = 1
        actionUpdate = 2
        actionCancel = 3

        # Preparing some mature Bitcoins
        coinbase_address = wallet.new_address()
        wallet.mine(node, 110, coinbase_address)

        # Obtaining a master address to work with
        address = wallet.new_address(address_type='bech32')

        # Funding the address with some testnet BTC for fees
        wallet.send_btc(node, coinbase_address, {address: 20})
        wallet.mine(node, 1, coinbase_address)

        # Activating Free DEx...
        activation_block = node.getblockcount() + 8
        txid = wallet.send_activation(node, address, 15, activation_block, 0)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Mining 10 blocks to forward past the activation block
        wallet.mine(node, 10, coinbase_address)

        # Checking the activation went live as expected...
        featureid = node.omni_getactivations()['completedactivations']
        freeDEx = False
        for ids in featureid:
            if ids['featureid'] == 15:
                freeDEx = True
        assert_equal(freeDEx, True)

        # Create a fixed property
        txid = wallet.send_issuance_fixed(node, address, 1, 2, 0, "Test Category", "Test Subcategory", "TST", "http://www.omnilayer.org", "This is a test for managed properties", "100000")
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Get currency ID
        currencyOffered = result['propertyid']

        # A new sell offer can be created with action = 1 (new)
        activeOffersAtTheStart = node.omni_getactivedexsells()
        startBTC = 0.1
        startMSC = "2.5"
        amountOffered = "1.00000000"
        desiredBTC = "0.20000000"

        # Created funded address for test
        fundedAddress = wallet.new_address()
        wallet.send_btc(node, coinbase_address, {fundedAddress: startBTC})
        txid = wallet.send_simple(node, address, fundedAddress, currencyOffered, startMSC)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # creating an offer with action = 1
        txid = wallet.send_dex_sell(node, fundedAddress, currencyOffered, amountOffered, desiredBTC, stdBlockSpan, stdCommitFee, actionNew)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Get and check the offer
        offerTx = node.omni_gettransaction(txid)
        assert_equal(offerTx['txid'], txid)
        assert_equal(offerTx['sendingaddress'], fundedAddress)
        assert_equal(offerTx['version'], 1)
        assert_equal(offerTx['type_int'], 20)
        assert_equal(offerTx['type'], "DEx Sell Offer")
        assert_equal(offerTx['propertyid'], currencyOffered)
        assert_equal(offerTx['divisible'], True)
        assert_equal(offerTx['amount'], amountOffered)
        assert_equal(offerTx['bitcoindesired'], desiredBTC)
        assert_equal(offerTx['timelimit'], stdBlockSpan)
        assert_equal(offerTx['feerequired'], stdCommitFee)
        assert_equal(offerTx['action'], "new")
        assert_equal(offerTx['valid'], True)
        assert_equal(offerTx['confirmations'], 1)

        # A new offer is created on the distributed exchange
        assert_equal(len(node.omni_getactivedexsells()), len(activeOffersAtTheStart) + 1)

        # Offering more tokens than available puts up an offer with the available amount

        # Created new funded address for test
        fundedAddress = wallet.new_address()
        wallet.send_btc(node, coinbase_address, {fundedAddress: startBTC})
        txid = wallet.send_simple(node, address, fundedAddress, currencyOffered, startMSC)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Setup variables
        amountAvailableAtStart = node.omni_getbalance(fundedAddress, currencyOffered)['balance']
        amountOffered = float(amountAvailableAtStart) + 100
        desiredBTC = "50.00000000"

        # the amount offered for sale exceeds the sending address's available balance
        payload = node.omni_createpayload_dexsell(currencyOffered, str(amountOffered), desiredBTC, stdBlockSpan, stdCommitFee, actionNew)
        offerTxid = wallet.send_raw_omni(node, fundedAddress, payload)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        offerTx = node.omni_gettransaction(offerTxid)
        offerAmount = offerTx['amount']
        amountAvailableNow = node.omni_getbalance(fundedAddress, currencyOffered)['balance']
        assert_equal(offerTx['valid'], True)
        assert_equal(offerAmount, amountAvailableAtStart)
        if float(amountOffered) < float(amountAvailableAtStart):
            minAmount = amountOffered
        else:
            minAmount = amountAvailableAtStart
        assert_equal(offerAmount, minAmount)
        assert_equal(amountAvailableNow, "0.00000000")

        # The amount offered for sale is reserved from the available balance

        # Setup variables
        startBTC = 0.1
        startMSC = "100"
        amountOffered = "90.00000000"
        desiredBTC = "45.00000000"

        # Created new funded address for test
        fundedAddress = wallet.new_address()
        wallet.send_btc(node, coinbase_address, {fundedAddress: startBTC})
        txid = wallet.send_simple(node, address, fundedAddress, currencyOffered, startMSC)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Get balance to compare later
        balanceAtStart = node.omni_getbalance(fundedAddress, currencyOffered)

        # an amount is offered for sale
        txid = wallet.send_dex_sell(node, fundedAddress, currencyOffered, amountOffered, desiredBTC, stdBlockSpan, stdCommitFee, actionNew)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Get and check the offer
        offerTx = node.omni_gettransaction(txid)
        offerAmount = offerTx['amount']
        balanceNow = node.omni_getbalance(fundedAddress, currencyOffered)

        assert_equal(float(balanceNow['balance']), float(balanceAtStart['balance']) - float(offerAmount))
        assert_equal(float(balanceNow['reserved']), float(balanceAtStart['reserved']) + float(offerAmount))

        # Receiving tokens doesn't increase the offered amount of a published offer

        # Setup variables
        startBTC = 0.1
        startMSC = "2.5"
        offerMSC = "90.00000000"
        desiredBTC = "45.00000000"
        startOtherMSC = "10"
        additionalMSC = "10"

        # Created new funded address for test
        fundedAddress = wallet.new_address()
        wallet.send_btc(node, coinbase_address, {fundedAddress: startBTC})
        txid = wallet.send_simple(node, address, fundedAddress, currencyOffered, startMSC)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # the sell offer is published
        payload = node.omni_createpayload_dexsell(currencyOffered, offerMSC, desiredBTC, stdBlockSpan, stdCommitFee, actionNew)
        offerTxid = wallet.send_raw_omni(node, fundedAddress, payload)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        offerBeforeReceivingMore = node.omni_gettransaction(offerTxid)
        assert_equal(offerBeforeReceivingMore['valid'], True)

        # Store balance now before receiving more
        balanceBeforeReceivingMore = node.omni_getbalance(fundedAddress, currencyOffered)

        # Created new funded other address for test
        otherAddress = wallet.new_address()
        wallet.send_btc(node, coinbase_address, {otherAddress: startBTC})
        txid = wallet.send_simple(node, address, otherAddress, currencyOffered, startOtherMSC)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # additional tokens are received
        sendTxid = wallet.send_simple(node, otherAddress, fundedAddress, currencyOffered, additionalMSC)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        sendTx = node.omni_gettransaction(sendTxid)
        assert_equal(sendTx['valid'], True)

        # any tokens received are added to the available balance
        balanceNow = node.omni_getbalance(fundedAddress, currencyOffered)
        sendAmount = sendTx['amount']
        assert_equal(float(balanceNow['balance']), float(balanceBeforeReceivingMore['balance']) + float(sendAmount))

        # are not included in the amount for sale by this sell offer
        offerNow = node.omni_gettransaction(offerTxid)
        assert_equal(offerNow['valid'], True)
        assert_equal(offerNow['amount'], offerBeforeReceivingMore['amount'])
        assert_equal(balanceNow['reserved'], balanceBeforeReceivingMore['reserved'])

        # There can be only one active offer that accepts BTC

        # Setup variables
        startBTC = 0.1
        startMSC = "2.5"
        firstOfferMSC = "1"
        firstOfferBTC = "0.2"
        secondOfferMSC = "1.5"
        secondOfferBTC = "0.3"

        # Created new funded address for test
        fundedAddress = wallet.new_address()
        wallet.send_btc(node, coinbase_address, {fundedAddress: startBTC})
        txid = wallet.send_simple(node, address, fundedAddress, currencyOffered, startMSC)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # there is already an active offer accepting BTC
        txid = wallet.send_dex_sell(node, fundedAddress, currencyOffered, firstOfferMSC, firstOfferBTC, stdBlockSpan, stdCommitFee, actionNew)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # and another offer accepting BTC is made
        payload = node.omni_createpayload_dexsell(currencyOffered, secondOfferMSC, secondOfferBTC, stdBlockSpan, stdCommitFee, actionNew)
        txid = wallet.send_raw_omni(node, fundedAddress, payload)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], False)

        # An offer can be updated with action = 2 (update), and cancelled with action = 3 (cancel)

        # Setup variables
        startBTC = 0.1
        startMSC = "1.0"
        offeredMSC = "0.50000000"
        desiredBTC = "0.5"
        updatedMSC = "1.00000000"
        updatedBTC = "2.0"

        # Created new funded address for test
        fundedAddress = wallet.new_address()
        wallet.send_btc(node, coinbase_address, {fundedAddress: startBTC})
        txid = wallet.send_simple(node, address, fundedAddress, currencyOffered, startMSC)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # Get balance to compare later
        balanceAtStart = node.omni_getbalance(fundedAddress, currencyOffered)

        # Get offers
        offersAtStart = node.omni_getactivedexsells()

        # creating an offer with action 1
        txid = wallet.send_dex_sell(node, fundedAddress, currencyOffered, offeredMSC, desiredBTC, stdBlockSpan, stdCommitFee, actionNew)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        balanceNow = node.omni_getbalance(fundedAddress, currencyOffered)
        assert_equal(result['valid'], True)
        assert_equal(result['amount'], offeredMSC)
        assert_equal(float(balanceNow['balance']), float(balanceAtStart['balance']) - float(offeredMSC))
        assert_equal(float(balanceNow['reserved']), float(balanceAtStart['reserved']) + float(offeredMSC))
        assert_equal(len(node.omni_getactivedexsells()), len(offersAtStart) + 1)

        # updating an offer with action = 2
        payload = node.omni_createpayload_dexsell(currencyOffered, updatedMSC, updatedBTC, stdBlockSpan, stdCommitFee, actionUpdate)
        txid = wallet.send_raw_omni(node, fundedAddress, payload)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        balanceNow = node.omni_getbalance(fundedAddress, currencyOffered)
        assert_equal(result['valid'], True)
        assert_equal(result['action'], "update")
        assert_equal(result['amount'], updatedMSC)
        assert_equal(float(balanceNow['balance']), float(balanceAtStart['balance']) - float(updatedMSC))
        assert_equal(float(balanceNow['reserved']), float(balanceAtStart['reserved']) + float(updatedMSC))

        # cancelling an offer with action = 3
        txid = wallet.send_dex_sell(node, fundedAddress, currencyOffered, "0", "0", 0, "0", actionCancel)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        balanceNow = node.omni_getbalance(fundedAddress, currencyOffered)
        assert_equal(result['valid'], True)
        assert_equal(result['action'], "cancel")
        assert_equal(balanceNow['balance'], balanceAtStart['balance'])
        assert_equal(balanceNow['reserved'], balanceAtStart['reserved'])
        assert_equal(len(node.omni_getactivedexsells()), len(offersAtStart))

        # An offer can be accepted with an accept transaction of type 22

        # Setup variables
        startBTC = 0.1
        startMSC = "0.1"
        offeredMSC = "0.05000000"
        desiredBTC = "0.07"

        # Created new funded address for test
        actorA = wallet.new_address()
        wallet.send_btc(node, coinbase_address, {actorA: startBTC})
        txid = wallet.send_simple(node, address, actorA, currencyOffered, startMSC)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        # A offers MSC
        txid = wallet.send_dex_sell(node, actorA, currencyOffered, offeredMSC, desiredBTC, stdBlockSpan, stdCommitFee, actionNew)
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)

        actorB = wallet.new_address()
        wallet.send_btc(node, coinbase_address, {actorB: startBTC})
        wallet.mine(node, 1, coinbase_address)

        # B accepts the offer (tx fee must meet offer's minacceptfee)
        txid = wallet.send_dex_accept(node, actorB, actorA, currencyOffered, offeredMSC, fee=Decimal(stdCommitFee))
        wallet.mine(node, 1, coinbase_address)

        # Checking the transaction was valid...
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)
        assert_equal(result['txid'], txid)
        assert_equal(result['sendingaddress'], actorB)
        assert_equal(result['referenceaddress'], actorA)
        assert_equal(result['version'], 0)
        assert_equal(result['type_int'], 22)
        assert_equal(result['type'], "DEx Accept Offer")
        assert_equal(result['propertyid'], currencyOffered)
        assert_equal(result['divisible'], True)
        assert_equal(result['amount'], offeredMSC)
        assert_equal(result['confirmations'], 1)

if __name__ == '__main__':
    OmniFreeDExSpec(__file__).main()
