#!/usr/bin/env python3
# Copyright (c) 2026 The Omni Layer developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the Omni Layer REST API."""

import http.client
import json
import urllib.parse

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
)


class OmniRESTTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-rest", "-txindex"]]
        self.supports_cli = False

    def rest_get(self, path):
        """GET /rest<path>, returning (status, parsed JSON body or raw text)."""
        conn = http.client.HTTPConnection(self.url.hostname, self.url.port)
        conn.request('GET', '/rest' + path)
        resp = conn.getresponse()
        body = resp.read().decode('utf-8')
        status = resp.status
        conn.close()
        try:
            return status, json.loads(body)
        except json.JSONDecodeError:
            return status, body

    def assert_rest_tx_matches_rpc(self, node, txid):
        status, rest_tx = self.rest_get(f"/omni/tx/{txid}.json")
        assert_equal(status, 200)
        rpc_tx = node.omni_gettransaction(txid)
        # The REST interface is wallet-less, so "ismine" is always false,
        # while the RPC may see the node's wallet. Compare everything else.
        assert_equal(rest_tx.pop('ismine'), False)
        rpc_tx.pop('ismine')
        assert_equal(rest_tx, rpc_tx)

    def run_test(self):
        self.log.info("test Omni REST endpoints against their RPC equivalents")
        node = self.nodes[0]
        self.url = urllib.parse.urlparse(node.url)

        # Preparing some mature Bitcoins
        node.createwallet(wallet_name="w0", descriptors=True)
        coinbase_address = node.getnewaddress()
        self.generatetoaddress(node, 102, coinbase_address)

        # Obtaining a master address to work with
        address = node.getnewaddress(address_type='bech32')

        # Funding the address with some BTC for fees
        fund_txid = node.sendtoaddress(address, 20)
        self.generatetoaddress(node, 1, coinbase_address)

        # Participating in the Exodus crowdsale to obtain some OMNI
        node.sendmany("", {"moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP": 10, address: 4})
        self.generatetoaddress(node, 1, coinbase_address)
        assert_greater_than(Decimal(node.omni_getbalance(address, 1)['balance']), Decimal(0))

        # Creating a divisible test property
        issuance_txid = node.omni_sendissuancefixed(address, 1, 2, 0, "TestCat", "TestSubCat", "RESTTestProperty", "TestURL", "TestData", "10000")
        self.generatetoaddress(node, 1, coinbase_address)
        properties = [p for p in node.omni_listproperties() if p['name'] == "RESTTestProperty"]
        assert_equal(len(properties), 1)
        property_id = properties[0]['propertyid']

        # Sending some of the new tokens to a second address
        recipient = node.getnewaddress()
        send_txid = node.omni_send(address, recipient, property_id, "100")
        self.generatetoaddress(node, 1, coinbase_address)

        self.log.info("omni balance endpoint")
        status, body = self.rest_get(f"/omni/balance/{address}/1.json")
        assert_equal(status, 200)
        assert_equal(body, node.omni_getbalance(address, 1))
        status, body = self.rest_get(f"/omni/balance/{recipient}/{property_id}.json")
        assert_equal(status, 200)
        assert_equal(body, node.omni_getbalance(recipient, property_id))

        self.log.info("omni property endpoint")
        status, body = self.rest_get("/omni/property/1.json")
        assert_equal(status, 200)
        assert_equal(body, node.omni_getproperty(1))
        status, body = self.rest_get(f"/omni/property/{property_id}.json")
        assert_equal(status, 200)
        assert_equal(body, node.omni_getproperty(property_id))

        self.log.info("omni transaction endpoint")
        self.assert_rest_tx_matches_rpc(node, send_txid)
        self.assert_rest_tx_matches_rpc(node, issuance_txid)

        self.log.info("omni REST error handling")
        # Unknown transaction hash
        status, _ = self.rest_get("/omni/tx/" + "00" * 32 + ".json")
        assert_equal(status, 404)
        # A plain Bitcoin transaction is not an Omni Layer transaction
        status, _ = self.rest_get(f"/omni/tx/{fund_txid}.json")
        assert_equal(status, 404)
        # Invalid transaction hash
        status, _ = self.rest_get("/omni/tx/abc.json")
        assert_equal(status, 400)
        # Only JSON is available for the Omni endpoints
        status, _ = self.rest_get(f"/omni/tx/{send_txid}.hex")
        assert_equal(status, 404)
        # Balance of an unknown property
        status, _ = self.rest_get(f"/omni/balance/{address}/999999.json")
        assert_equal(status, 404)
        # Balance with an invalid address
        status, _ = self.rest_get("/omni/balance/notanaddress/1.json")
        assert_equal(status, 400)
        # Balance with an invalid property identifier
        status, _ = self.rest_get(f"/omni/balance/{address}/abc.json")
        assert_equal(status, 400)
        # Unknown property
        status, _ = self.rest_get("/omni/property/999999.json")
        assert_equal(status, 404)
        # Invalid property identifier
        status, _ = self.rest_get("/omni/property/abc.json")
        assert_equal(status, 400)


if __name__ == '__main__':
    OmniRESTTest().main()
