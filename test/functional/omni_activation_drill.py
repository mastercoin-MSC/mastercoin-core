#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Activation drill for NFTs and delegated issuance (job 20261211-1548).

Runs ONLY against the drill build, in which the regtest consensus
parameters start with FEATURE_NONFUNGIBLE (16), FEATURE_DELEGATEDISSUANCE
(17) and FEATURE_NFTS (20) gated (NEVER_ACTIVATED), exactly like mainnet.
Stock regtest pre-activates all three at block 0, so this test would fail
there at the "before" assertions -- that is expected and is the point of
the drill branch.

The test proves both sides of the gate:
  * before activation: delegate transactions (types 73/74) for a main
    ecosystem property are invalid, and NFT issuance / sends are refused;
  * activation transactions (type 65534) from an authorized sender move
    the features to completed activations once the activation block is
    mined past;
  * after activation: delegation (add / grant-by-delegate / remove) and
    the NFT flow (issuance of a type-5 property, grant, type-5 send,
    type-201 data) are valid;
  * deactivation (type 65533) of delegated issuance makes delegate
    transactions invalid again (rollback proof).
"""

from test_framework.test_framework import BitcoinTestFramework

from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal
from decimal import Decimal

FEATURE_NONFUNGIBLE = 16
FEATURE_DELEGATEDISSUANCE = 17
FEATURE_NFTS = 20


class OmniActivationDrill(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-omniactivationallowsender=any']]

    def activate(self, node, auth_address, coinbase_address, feature_id):
        activation_block = node.getblockcount() + 8
        txid = node.omni_sendactivation(auth_address, feature_id, activation_block, 0)
        self.generatetoaddress(node, 1, coinbase_address)
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)
        pending = node.omni_getactivations()['pendingactivations']
        assert any(a['featureid'] == feature_id for a in pending)
        return activation_block

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=True)
        coinbase_address = node.getnewaddress()
        issuer_address = node.getnewaddress()
        delegate_address = node.getnewaddress()
        sink_address = node.getnewaddress()
        auth_address = node.getnewaddress()

        # Preparing some mature Bitcoins and funding the working addresses
        self.generatetoaddress(node, 110, coinbase_address)
        node.sendmany("", {issuer_address: 5, delegate_address: 3, sink_address: 4, auth_address: 5})
        self.generatetoaddress(node, 1, coinbase_address)

        # Creating a managed property in the MAIN ecosystem (id 3). The main
        # ecosystem matters: IsTransactionTypeAllowed bypasses the type
        # restrictions for test-ecosystem properties, so only a main
        # ecosystem property proves the consensus gate.
        txid = node.omni_sendissuancemanaged(issuer_address, 1, 1, 0, "TestCat", "TestSubCat", "DrillProperty", "TestURL", "TestData")
        self.generatetoaddress(node, 1, coinbase_address)
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)
        property_id = result["propertyid"]
        assert_equal(property_id, 3)

        txid = node.omni_sendgrant(issuer_address, sink_address, property_id, "1000")
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)

        # ---- BEFORE: delegated issuance is gated -------------------------
        txid = node.omni_sendadddelegate(issuer_address, property_id, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], False)
        assert_equal(node.omni_getproperty(property_id)['delegate'], "")

        # ---- BEFORE: NFT issuance and sends are refused ------------------
        errorString = ""
        try:
            node.omni_sendissuancemanaged(issuer_address, 1, 5, 0, "", "", "DRILLNFT", "", "")
        except JSONRPCException as e:
            errorString = e.error['message']
        assert "NFTs not activated" in errorString

        errorString = ""
        try:
            node.omni_sendnonfungible(issuer_address, sink_address, property_id, 1, 1)
        except JSONRPCException as e:
            errorString = e.error['message']
        assert "NFTs not activated" in errorString

        # ---- ACTIVATION: features 17, 16, 20 -----------------------------
        self.activate(node, auth_address, coinbase_address, FEATURE_DELEGATEDISSUANCE)
        self.activate(node, auth_address, coinbase_address, FEATURE_NONFUNGIBLE)
        self.activate(node, auth_address, coinbase_address, FEATURE_NFTS)

        # Mining past the activation blocks completes all three activations
        self.generatetoaddress(node, 10, coinbase_address)
        completed = node.omni_getactivations()['completedactivations']
        completed_ids = {a['featureid'] for a in completed}
        assert FEATURE_DELEGATEDISSUANCE in completed_ids
        assert FEATURE_NONFUNGIBLE in completed_ids
        assert FEATURE_NFTS in completed_ids

        # ---- AFTER: delegated issuance works ------------------------------
        txid = node.omni_sendadddelegate(issuer_address, property_id, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)
        assert_equal(node.omni_getproperty(property_id)['delegate'], delegate_address)

        # The delegate can now grant tokens of the property
        txid = node.omni_sendgrant(delegate_address, sink_address, property_id, "55")
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)

        # Remove the delegate again (by the issuer)
        txid = node.omni_sendremovedelegate(issuer_address, property_id, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)
        assert_equal(node.omni_getproperty(property_id)['delegate'], "")

        # ---- AFTER: NFT flow works ---------------------------------------
        txid = node.omni_sendissuancemanaged(issuer_address, 1, 5, 0, "", "", "DRILLNFT", "", "")
        self.generatetoaddress(node, 1, coinbase_address)
        result = node.omni_gettransaction(txid)
        assert_equal(result['valid'], True)
        nft_property_id = result["propertyid"]
        assert_equal(node.omni_getproperty(nft_property_id)['non-fungibletoken'], True)

        txid = node.omni_sendgrant(issuer_address, "", nft_property_id, "100", "")
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)

        txid = node.omni_sendnonfungible(issuer_address, sink_address, nft_property_id, 1, 10)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)

        result = node.omni_getnonfungibletokens(sink_address, nft_property_id)
        assert_equal(result[0]['tokens'][0]['tokenstart'], 1)
        assert_equal(result[0]['tokens'][0]['tokenend'], 10)

        # Type 201 (non-fungible data) via a raw payload transaction, the
        # same construction the stock NFT test uses
        unspent = None
        for utxo in node.listunspent():
            if utxo['address'] == sink_address and utxo['amount'] > Decimal('0.00002'):
                unspent = utxo
                break
        assert unspent is not None
        rawtx = node.createrawtransaction([{"txid": unspent['txid'], "vout": unspent['vout']}], [{sink_address: unspent['amount'] - Decimal('0.00001')}])
        payload = node.omni_createpayload_setnonfungibledata(nft_property_id, 1, 10, False, "Drill holder data")
        rawtx = node.omni_createrawtx_opreturn(rawtx, payload)
        signed_rawtx = node.signrawtransactionwithwallet(rawtx)
        txid = node.sendrawtransaction(signed_rawtx['hex'])
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)
        result = node.omni_getnonfungibletokendata(nft_property_id, 1)
        assert_equal(result[0]['holderdata'], 'Drill holder data')

        # ---- ROLLBACK: deactivating delegated issuance re-gates it --------
        txid = node.omni_senddeactivation(auth_address, FEATURE_DELEGATEDISSUANCE)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)['valid'], True)

        txid = node.omni_sendadddelegate(issuer_address, property_id, delegate_address)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(node.omni_gettransaction(txid)['valid'], False)
        assert_equal(node.omni_getproperty(property_id)['delegate'], "")


if __name__ == '__main__':
    OmniActivationDrill().main()
