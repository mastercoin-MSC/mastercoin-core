#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Mine a Class B freeze and unfreeze on custom signet and check holder and issuer."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

EXODUS_TESTNET_ADDRESS = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"


class OmniFreezeClassBSignet(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-signetchallenge=51"]]  # OP_TRUE custom signet
        self.rpc_timeout = 120

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, node, nblocks, address):
        # Signet keeps real proof-of-work. The default generatetoaddress
        # maxtries can return no blocks, so keep mining until the height moves.
        mined = 0
        while mined < nblocks:
            # One block per call keeps each RPC inside the timeout while
            # signet proof-of-work is still being searched.
            hashes = self.generatetoaddress(node, 1, address, 100000000)
            assert hashes, "custom signet mining produced no block"
            mined += len(hashes)
        self.sync_all()
        node.syncwithvalidationinterfacequeue()

    def build_class_b(self, node, from_addr, payload_hex):
        utxos = node.listunspent(1, 9999999, [from_addr])
        assert utxos
        utxo = max(utxos, key=lambda u: u["amount"])
        pubkey = node.getaddressinfo(from_addr)["pubkey"]
        raw = node.omni_createrawtx_input("", utxo["txid"], utxo["vout"])
        raw = node.omni_createrawtx_multisig(raw, payload_hex, from_addr, pubkey)
        prevtxs = [{
            "txid": utxo["txid"],
            "vout": utxo["vout"],
            "scriptPubKey": utxo["scriptPubKey"],
            "value": utxo["amount"],
        }]
        raw = node.omni_createrawtx_change(raw, prevtxs, from_addr, 0.0001)
        signed = node.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        return signed["hex"]

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getblockchaininfo()["chain"], "signet")

        miner = node.getnewaddress("", "legacy")
        issuer = node.getnewaddress("", "legacy")
        holder = node.getnewaddress("", "legacy")
        receiver = node.getnewaddress("", "legacy")

        self.mine(node, 120, miner)
        node.sendmany("", {issuer: 8, holder: 5, receiver: 2})
        node.sendtoaddress(EXODUS_TESTNET_ADDRESS, 0.1)
        self.mine(node, 1, miner)

        issuance = node.omni_sendissuancemanaged(
            issuer, 1, 2, 0, "Test", "Freeze", "SIGNETB", "", ""
        )
        self.mine(node, 1, miner)
        prop = node.omni_gettransaction(issuance)["propertyid"]
        node.omni_sendgrant(issuer, holder, prop, "1000")
        self.mine(node, 1, miner)
        node.omni_sendenablefreezing(issuer, prop)
        self.mine(node, 1, miner)

        payload = node.omni_createpayload_freeze(holder, prop, "1")
        assert_equal(len(payload), 74)
        freeze_txid = node.sendrawtransaction(self.build_class_b(node, issuer, payload))
        self.mine(node, 1, miner)

        freeze = node.omni_gettransaction(freeze_txid)
        assert_equal(freeze["valid"], True)
        assert_equal(freeze["referenceaddress"], holder)
        assert_equal(node.omni_getbalance(holder, prop)["frozen"], "1000.00000000")
        assert_equal(node.omni_getbalance(issuer, prop)["frozen"], "0.00000000")

        spend = node.omni_send(holder, receiver, prop, "1")
        self.mine(node, 1, miner)
        assert_equal(node.omni_gettransaction(spend)["valid"], False)

        unfreeze_payload = node.omni_createpayload_unfreeze(holder, prop, "1")
        unfreeze_txid = node.sendrawtransaction(
            self.build_class_b(node, issuer, unfreeze_payload)
        )
        self.mine(node, 1, miner)
        unfreeze = node.omni_gettransaction(unfreeze_txid)
        assert_equal(unfreeze["valid"], True)
        assert_equal(unfreeze["referenceaddress"], holder)
        assert_equal(node.omni_getbalance(holder, prop)["frozen"], "0.00000000")
        assert_equal(node.omni_getbalance(issuer, prop)["frozen"], "0.00000000")

        spend_ok = node.omni_send(holder, receiver, prop, "1")
        self.mine(node, 1, miner)
        assert_equal(node.omni_gettransaction(spend_ok)["valid"], True)
        assert_equal(node.omni_getbalance(receiver, prop)["balance"], "1.00000000")

        height = node.getblockcount()
        consensus = node.omni_getcurrentconsensushash()
        assert_equal(consensus["block"], height)
        self.log.info(
            "custom signet Class B freeze/unfreeze mined: height %d consensus %s"
            % (height, consensus["consensushash"])
        )
        print(
            "custom signet Class B freeze/unfreeze mined: height %d consensus %s"
            % (height, consensus["consensushash"])
        )


if __name__ == "__main__":
    OmniFreezeClassBSignet().main()
