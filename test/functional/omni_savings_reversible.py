#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test reversible sends / savings addresses (REVERSIBLE-SENDS, Types 10/11
and Simple Send v1) end-to-end on regtest.

Scenarios:
- savings mark creation and the s.9.3 read surface (omni_getsavingsinfo,
  omni_listpendingsavings, omni_getbalance savings fields, omni_gettransaction)
- Type 0 v1 reversible send: amount sits in the sender's savings reserve,
  receiver sees incoming pending only
- clawback (Type 11 subaction 1) by the sender returns the amount
- early finalize (Type 11 subaction 3): a stranger cannot finalize, the
  guardian can
- automatic finalization at expiry_block
- a plain Type 0 send from a marked address is intercepted as pending too
- COMPROMISED_SWEEP (Type 11 subaction 2): self-guardian sweep is rejected,
  a non-guardian sweep is rejected, the guardian sweep evacuates balance
  plus pending sends to the recovery address
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal


class OmniSavingsReversibleTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-txindex=1", "-omniactivationallowsender=any", "-paytxfee=0.001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def balance(self, node, address, property_id):
        return node.omni_getbalance(address, property_id)["balance"]

    def attempt_rejected_send(self, fn, *args):
        """A rule-violating savings action must not take effect: the RPC
        may refuse to build the transaction, or the transaction may be
        built and then land invalid on-chain. Either is a rejection; the
        caller's state assertions decide."""
        try:
            fn(*args)
        except JSONRPCException:
            pass

    def pending_entry(self, node, txid):
        for entry in node.omni_listpendingsavings():
            if entry["txid"] == txid:
                return entry
        return None

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=True)
        wallet = node.get_wallet_rpc("w0")
        wallet.settxfee(Decimal("0.001"))

        coinbase = wallet.getnewaddress()
        self.generatetoaddress(node, 102, coinbase)

        issuer = wallet.getnewaddress(address_type="legacy")
        savings = wallet.getnewaddress(address_type="legacy")
        guardian = wallet.getnewaddress(address_type="legacy")
        receiver = wallet.getnewaddress(address_type="legacy")
        recovery = wallet.getnewaddress(address_type="legacy")
        stranger = wallet.getnewaddress(address_type="legacy")
        self_savings = wallet.getnewaddress(address_type="legacy")

        # Participating in the Exodus crowdsale to obtain some OMNI
        txid = wallet.sendmany("", {"moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP": 10, issuer: 4})
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(wallet.gettransaction(txid)["confirmations"], 1)

        # Fund every address with BTC for fees in ONE sendmany, after the
        # Exodus send and before any Omni transaction: plain wallet coin
        # selection is not address-restricted, so sequential sendtoaddress
        # calls (or the Exodus sendmany) can spend a just-funded address's
        # only UTXO and starve its later omni sends of selectable inputs
        # (MP_ERR_INPUTSELECT_FAIL, -206). One atomic sendmany creates all
        # the funding outputs at once, and no plain BTC send follows it.
        wallet.sendmany("", {issuer: 20, savings: 2, guardian: 2, receiver: 2,
                             recovery: 2, stranger: 2, self_savings: 2})
        self.generatetoaddress(node, 1, coinbase)

        # Creating an indivisible test property
        wallet.omni_sendissuancefixed(issuer, 1, 1, 0, "Z_TestCat", "Z_TestSubCat",
                                      "Z_SavingsTestProperty", "Z_TestURL", "Z_TestData", "10000000")
        self.generatetoaddress(node, 1, coinbase)
        property_id = None
        for prop in wallet.omni_listproperties():
            if prop["name"] == "Z_SavingsTestProperty":
                property_id = prop["propertyid"]
        assert property_id is not None

        wallet.omni_send(issuer, savings, property_id, "1000")
        self.generatetoaddress(node, 1, coinbase)
        wallet.omni_send(issuer, self_savings, property_id, "100")
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(self.balance(node, savings, property_id), "1000")
        assert_equal(self.balance(node, self_savings, property_id), "100")

        #
        # 1. Savings mark (Type 10) and the s.9.3 read surface
        #
        self.log.info("scenario 1: savings mark + omni_getsavingsinfo")
        assert_equal(wallet.omni_getsavingsinfo(savings)["marked"], False)
        wallet.omni_sendsavingsmark(savings, guardian, 10)
        self.generatetoaddress(node, 1, coinbase)
        info = wallet.omni_getsavingsinfo(savings)
        assert_equal(info["marked"], True)
        assert_equal(info["guardian"], guardian)
        assert_equal(info["windowblocks"], 10)
        assert_equal(info["compromised"], False)
        assert_equal(info["pendingoutgoingcount"], 0)

        # Self-guardian mark (empty guardian = self-guardianship)
        wallet.omni_sendsavingsmark(self_savings, "", 10)
        self.generatetoaddress(node, 1, coinbase)
        info_self = wallet.omni_getsavingsinfo(self_savings)
        assert_equal(info_self["marked"], True)
        assert_equal(info_self["guardian"], self_savings)

        #
        # 2. Reversible send (Type 0 v1): pending, not credited
        #
        self.log.info("scenario 2: reversible send stays pending")
        send1 = wallet.omni_sendreversible(savings, receiver, property_id, "100", 10)
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(self.balance(node, savings, property_id), "900")
        assert_equal(wallet.omni_getbalance(savings, property_id)["savings_reserved"], "100")
        assert_equal(self.balance(node, receiver, property_id), "0")
        assert_equal(wallet.omni_getbalance(receiver, property_id)["savings_incoming_pending"], "100")
        entry = self.pending_entry(node, send1)
        assert entry is not None
        assert_equal(entry["sender"], savings)
        assert_equal(entry["receiver"], receiver)
        assert_equal(entry["guardian"], guardian)
        assert_equal(entry["amount"], "100")
        assert_equal(entry["expiryblock"] - entry["createdblock"], 10)
        assert_equal(wallet.omni_getsavingsinfo(savings)["pendingoutgoingcount"], 1)
        decoded = wallet.omni_gettransaction(send1)
        assert_equal(decoded["valid"], True)
        assert_equal(decoded["propertyid"], property_id)

        #
        # 3. Clawback (Type 11 subaction 1) by the sender
        #
        self.log.info("scenario 3: clawback returns the amount to the sender")
        wallet.omni_sendsavingsclawback(savings, send1)
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(self.balance(node, savings, property_id), "1000")
        assert_equal(wallet.omni_getbalance(savings, property_id)["savings_reserved"], "0")
        assert_equal(self.balance(node, receiver, property_id), "0")
        assert self.pending_entry(node, send1) is None

        #
        # 4. Early finalize (Type 11 subaction 3): guardian only
        #
        self.log.info("scenario 4: stranger cannot finalize, guardian can")
        send2 = wallet.omni_sendreversible(savings, receiver, property_id, "200", 10)
        self.generatetoaddress(node, 1, coinbase)
        self.attempt_rejected_send(wallet.omni_sendsavingsfinalize, stranger, send2)
        self.generatetoaddress(node, 1, coinbase)
        assert self.pending_entry(node, send2) is not None
        assert_equal(self.balance(node, receiver, property_id), "0")
        wallet.omni_sendsavingsfinalize(guardian, send2)
        self.generatetoaddress(node, 1, coinbase)
        assert self.pending_entry(node, send2) is None
        assert_equal(self.balance(node, receiver, property_id), "200")
        assert_equal(self.balance(node, savings, property_id), "800")

        #
        # 5. Automatic finalization at expiry
        #
        self.log.info("scenario 5: pending send finalizes at expiry_block")
        send3 = wallet.omni_sendreversible(savings, receiver, property_id, "50", 10)
        self.generatetoaddress(node, 1, coinbase)
        entry3 = self.pending_entry(node, send3)
        assert entry3 is not None
        blocks_to_mine = entry3["expiryblock"] - node.getblockcount()
        assert blocks_to_mine > 0
        self.generatetoaddress(node, blocks_to_mine, coinbase)
        assert self.pending_entry(node, send3) is None
        assert_equal(self.balance(node, receiver, property_id), "250")
        assert_equal(self.balance(node, savings, property_id), "750")

        #
        # 6. Plain Type 0 send from a marked address is intercepted
        #
        self.log.info("scenario 6: plain send from marked address becomes pending")
        send4 = wallet.omni_send(savings, receiver, property_id, "10")
        self.generatetoaddress(node, 1, coinbase)
        assert self.pending_entry(node, send4) is not None
        assert_equal(self.balance(node, receiver, property_id), "250")
        wallet.omni_sendsavingsclawback(savings, send4)
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(self.balance(node, savings, property_id), "750")

        #
        # 7. COMPROMISED_SWEEP (Type 11 subaction 2)
        #
        self.log.info("scenario 7a: self-guardian sweep is rejected")
        self.attempt_rejected_send(wallet.omni_sendsavingscompromised, self_savings, self_savings, recovery)
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(self.balance(node, self_savings, property_id), "100")
        assert_equal(wallet.omni_getsavingsinfo(self_savings)["compromised"], False)
        assert_equal(self.balance(node, recovery, property_id), "0")

        self.log.info("scenario 7b: non-guardian sweep is rejected")
        self.attempt_rejected_send(wallet.omni_sendsavingscompromised, stranger, savings, recovery)
        self.generatetoaddress(node, 1, coinbase)
        assert_equal(self.balance(node, savings, property_id), "750")
        assert_equal(wallet.omni_getsavingsinfo(savings)["compromised"], False)
        assert_equal(self.balance(node, recovery, property_id), "0")

        self.log.info("scenario 7c: guardian sweep evacuates balance + pending to recovery")
        send5 = wallet.omni_sendreversible(savings, receiver, property_id, "50", 10)
        self.generatetoaddress(node, 1, coinbase)
        assert self.pending_entry(node, send5) is not None
        wallet.omni_sendsavingscompromised(guardian, savings, recovery)
        self.generatetoaddress(node, 1, coinbase)
        assert self.pending_entry(node, send5) is None
        assert_equal(self.balance(node, savings, property_id), "0")
        assert_equal(wallet.omni_getbalance(savings, property_id)["savings_reserved"], "0")
        # 700 spendable balance + 50 pending reserve, all to the recovery address
        assert_equal(self.balance(node, recovery, property_id), "750")
        assert_equal(self.balance(node, receiver, property_id), "250")
        assert_equal(wallet.omni_getsavingsinfo(savings)["compromised"], True)


if __name__ == "__main__":
    OmniSavingsReversibleTest().main()
