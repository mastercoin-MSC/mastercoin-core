#!/usr/bin/env python3
# Copyright (c) 2026 The Omni Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test block transaction listing by hash and batch transaction details.

Covers omni_listblocktransactions with a block hash argument (#927) and
the omni_gettransactions batch lookup (#841).
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

class OmniBlockTxBatch(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-omniactivationallowsender=any']]

    def run_test(self):
        self.log.info("Test omni_listblocktransactions by hash and omni_gettransactions")

        node = self.nodes[0]

        # Obtaining addresses to work with
        node.createwallet(wallet_name="w0", descriptors=True)
        issuer_address = node.getnewaddress()
        recipient_address = node.getnewaddress()
        coinbase_address = node.getnewaddress()

        # Preparing some mature Bitcoins
        self.generatetoaddress(node, 110, coinbase_address)

        # Funding the addresses with some testnet BTC for fees (a plain
        # Bitcoin transaction, used below as a non-Omni batch entry)
        btc_txid = node.sendmany("", {issuer_address: 5, recipient_address: 3})
        self.generatetoaddress(node, 1, coinbase_address)

        # Creating a test (managed) property
        issuance_txid = node.omni_sendissuancemanaged(issuer_address, 1, 1, 0, "TestCat", "TestSubCat", "TestProperty", "TestURL", "TestData")
        self.generatetoaddress(node, 1, coinbase_address)
        issuance_height = node.getblockcount()

        # Grant 1000 tokens to the recipient address
        grant_txid = node.omni_sendgrant(issuer_address, recipient_address, 3, "1000")
        self.generatetoaddress(node, 1, coinbase_address)
        grant_height = node.getblockcount()

        # Listing by block index (existing behaviour)
        txs_by_index = node.omni_listblocktransactions(grant_height)
        assert grant_txid in txs_by_index
        issuance_txs_by_index = node.omni_listblocktransactions(issuance_height)
        assert issuance_txid in issuance_txs_by_index

        # Listing the same block by block hash must give the same result (#927)
        grant_blockhash = node.getblockhash(grant_height)
        txs_by_hash = node.omni_listblocktransactions(grant_blockhash)
        assert_equal(txs_by_hash, txs_by_index)
        issuance_blockhash = node.getblockhash(issuance_height)
        assert_equal(node.omni_listblocktransactions(issuance_blockhash), issuance_txs_by_index)

        # An unknown block hash is rejected
        assert_raises_rpc_error(-5, "Block not found", node.omni_listblocktransactions, "ff" * 32)

        # Batch-fetch the details of all listed transactions and compare
        # each entry against the single-transaction RPC (#841)
        all_txids = issuance_txs_by_index + txs_by_index
        batch = node.omni_gettransactions(all_txids)
        assert_equal(len(batch), len(all_txids))
        for txid, entry in zip(all_txids, batch):
            assert_equal(entry, node.omni_gettransaction(txid))

        # Unknown and non-Omni transactions are error-marked, not fatal,
        # and do not disturb the successful entries around them
        unknown_txid = "00" * 32
        mixed = node.omni_gettransactions([grant_txid, unknown_txid, btc_txid])
        assert_equal(len(mixed), 3)
        assert_equal(mixed[0], node.omni_gettransaction(grant_txid))
        assert_equal(mixed[1]["txid"], unknown_txid)
        assert "error" in mixed[1]
        assert_equal(mixed[2]["txid"], btc_txid)
        assert "error" in mixed[2]

        # An empty request returns an empty result
        assert_equal(node.omni_gettransactions([]), [])


if __name__ == '__main__':
    OmniBlockTxBatch().main()
