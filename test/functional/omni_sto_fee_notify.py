#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression test: pre-activation STO v0 burn must notify MSC, not the fee property.

Before FEATURE_STO_FEE_REMOVAL (28) activates, logicMath_SendToOwners
(src/omnicore/tx.cpp) ended a v0 STO burn with the legacy call
NotifyTotalTokensChanged(OMNI_PROPERTY_MSC, block) for every STO,
including test-ecosystem STOs whose fee is paid in TMSC. NotifyTotalTokensChanged
rewrites that property's fee-distribution threshold and, once FEATURE_FEES
is active, evaluates (and may distribute) its fee cache, so notifying
TMSC instead of MSC changes pre-activation consensus state.

This test runs with -disabledevmsc=1 so the per-block dev-MSC update
(which also notifies MSC) cannot mask which property the STO notified.
Exodus purchases raise the MSC/TMSC token totals without any
notification, leaving the stored MSC threshold stale; a subsequent
test-ecosystem v0 STO must refresh the MSC threshold to the recomputed
value and must leave the TMSC threshold, fee cache and fee distributions
untouched. A main-ecosystem STO is the control, and the activation
boundary of feature 28 plus a deactivation back to the legacy rules are
checked the same way.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

MSC = 1
TMSC = 2
SP3 = 3  # indivisible main-ecosystem test property
SP4 = 4  # divisible main-ecosystem test property
TSP = 2147483651  # first test-ecosystem property (TEST_ECO_PROPERTY_1)
WILLET = Decimal("0.00000001")
FEATURE_FEES = 9
FEATURE_STOV1 = 10
FEATURE_STO_FEE_REMOVAL = 28
# OMNI_FEE_THRESHOLD in src/omnicore/rules.h
FEE_THRESHOLD_DIVISOR = 100000
# Regtest Exodus crowdsale address: BTC sent here credits the sender with MSC and TMSC.
EXODUS = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"


class OmniStoFeeNotify(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # -disabledevmsc=1: calculate_and_update_devmsc otherwise calls
        # NotifyTotalTokensChanged(MSC) at the end of every block, which
        # would hide whether the STO itself notified MSC or TMSC.
        self.extra_args = [["-omniactivationallowsender=any", "-disabledevmsc=1"]]

    @property
    def node(self):
        return self.nodes[0]

    def mine(self, blocks=1):
        self.generatetoaddress(self.node, blocks, self.coinbase)

    def bal(self, address, property_id):
        return Decimal(self.node.omni_getbalance(address, property_id)["balance"])

    def total_tokens(self, property_id):
        return Decimal(self.node.omni_getproperty(property_id)["totaltokens"])

    def fee_trigger(self, property_id):
        return Decimal(self.node.omni_getfeetrigger(property_id)[0]["feetrigger"])

    def expected_trigger(self, property_id):
        # COmniFeeCache::UpdateDistributionThresholds: total tokens
        # (in willets, MSC/TMSC are divisible) / OMNI_FEE_THRESHOLD,
        # with a floor of 1 willet.
        total_willets = int(self.total_tokens(property_id) * Decimal(100000000))
        return Decimal(max(total_willets // FEE_THRESHOLD_DIVISOR, 1)) * WILLET

    def fee_cache(self, property_id):
        return Decimal(self.node.omni_getfeecache(property_id)[0]["cachedfees"])

    def distributions(self, property_id):
        return self.node.omni_getfeedistributions(property_id)

    def activation_ids(self, key):
        return [a["featureid"] for a in self.node.omni_getactivations()[key]]

    def sto_fee(self, txid):
        # "*" disables the recipient filter, so all recipients are listed.
        result = self.node.omni_getsto(txid, "*")
        return Decimal(result["totalstofee"]), len(result["recipients"])

    def mine_block_with(self, txids):
        # Mine exactly one block containing txids (in the given order),
        # preceded by any unconfirmed mempool parents they depend on.
        ordered = []

        def add(txid):
            if txid in ordered:
                return
            for dep in self.node.getmempoolentry(txid)["depends"]:
                add(dep)
            if txid not in ordered:
                ordered.append(txid)

        for txid in txids:
            add(txid)
        self.generateblock(self.node, self.coinbase, ordered)
        self.node.syncwithvalidationinterfacequeue()

    def send_and_mine(self, txid):
        self.mine(1)
        result = self.node.omni_gettransaction(txid)
        assert_equal(result["valid"], True)
        return result

    def sto_and_mine(self, sender, property_id, amount, distribution_property=None):
        if distribution_property is None:
            txid = self.node.omni_sendsto(sender, property_id, amount)
        else:
            txid = self.node.omni_sendsto(sender, property_id, amount, "", distribution_property)
        self.mine(1)
        return txid, self.node.omni_gettransaction(txid)

    def exodus_purchase(self, btc):
        # A fresh Exodus purchase raises the MSC and TMSC token totals
        # (TXExodusFundraiser credits both) without calling
        # NotifyTotalTokensChanged, so stored fee thresholds go stale.
        total_before = self.total_tokens(MSC)
        self.node.sendtoaddress(self.address, 20)
        self.mine(1)
        self.node.sendmany("", {EXODUS: btc, self.address: 4})
        self.mine(1)
        assert self.total_tokens(MSC) > total_before

    def assert_no_fee_distribution(self):
        # Neither ecosystem may gain a fee distribution from the STOs
        # below: the seeded MSC cache stays far below its threshold,
        # and the TMSC cache must never be evaluated at all.
        assert_equal(self.distributions(MSC), [])
        assert_equal(self.distributions(TMSC), [])
        assert_equal(self.fee_cache(TMSC), Decimal(0))

    def run_test(self):
        node = self.node
        self.log.info("test pre-activation STO fee notification: setup")

        node.createwallet(wallet_name="w0", descriptors=True)
        self.coinbase = node.getnewaddress()
        self.mine(101)

        self.address = node.getnewaddress()
        address = self.address
        self.exodus_purchase(10)
        assert self.bal(address, MSC) > 0
        assert self.bal(address, TMSC) > 0

        # SP3/SP4 in the main ecosystem, TSP in the test ecosystem.
        # Issuance notifies only the new property itself.
        node.omni_sendissuancefixed(address, 1, 1, 0, "Z_TestCat", "Z_TestSubCat", "Z_IndivisTestProperty", "Z_TestURL", "Z_TestData", "10000")
        self.mine(1)
        node.omni_sendissuancefixed(address, 1, 2, 0, "Z_TestCat", "Z_TestSubCat", "Z_DivisTestProperty", "Z_TestURL", "Z_TestData", "10000")
        self.mine(1)
        node.omni_sendissuancefixed(address, 2, 1, 0, "Z_TestCat", "Z_TestSubCat", "Z_TestEcoProperty", "Z_TestURL", "Z_TestData", "10000")
        self.mine(1)
        assert_equal(node.omni_getproperty(TSP)["name"], "Z_TestEcoProperty")

        # Two equal holders of SP3 and TSP, so every v0 STO below has
        # exactly two recipients and burns a 2-willet fee.
        r1 = node.getnewaddress()
        r2 = node.getnewaddress()
        for recipient in (r1, r2):
            self.send_and_mine(node.omni_send(address, recipient, SP3, "500"))
            self.send_and_mine(node.omni_send(address, recipient, TSP, "500"))

        # Nothing has notified MSC or TMSC yet (dev MSC is disabled),
        # so both stored thresholds are still the unset value 0, while
        # a notification would write a clearly nonzero recomputed one.
        assert_equal(self.fee_trigger(MSC), Decimal(0))
        assert_equal(self.fee_trigger(TMSC), Decimal(0))
        assert self.expected_trigger(MSC) > 0
        assert self.expected_trigger(TMSC) > 0
        self.assert_no_fee_distribution()

        self.log.info("activate the fee system (9) and STO v1 (10)")
        activation = node.getblockcount() + 10
        self.send_and_mine(node.omni_sendactivation(address, FEATURE_FEES, activation, 999))
        self.send_and_mine(node.omni_sendactivation(address, FEATURE_STOV1, activation, 999))
        self.mine(activation - node.getblockcount())
        assert FEATURE_FEES in self.activation_ids("completedactivations")
        assert FEATURE_STOV1 in self.activation_ids("completedactivations")
        assert_equal(self.fee_trigger(MSC), Decimal(0))
        assert_equal(self.fee_trigger(TMSC), Decimal(0))

        self.log.info("main-ecosystem control: v0 STO notifies MSC and sets its threshold")
        msc_before = self.bal(address, MSC)
        txid, result = self.sto_and_mine(address, SP3, "100")
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(txid)
        assert_equal(recipients, 2)
        assert_equal(fee, 2 * WILLET)
        assert_equal(self.bal(address, MSC), msc_before - fee)
        trigger_after_control = self.expected_trigger(MSC)
        assert trigger_after_control > 0
        assert_equal(self.fee_trigger(MSC), trigger_after_control)
        assert_equal(self.fee_trigger(TMSC), Decimal(0))
        self.assert_no_fee_distribution()

        self.log.info("seed a pending MSC fee cache with a v1 STO (no notification)")
        txid, result = self.sto_and_mine(address, SP4, "100", SP3)
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(txid)
        assert_equal(recipients, 2)
        assert_equal(fee, 2000 * WILLET)
        assert_equal(self.fee_cache(MSC), 2000 * WILLET)
        assert_equal(self.fee_trigger(MSC), trigger_after_control)
        assert_equal(self.fee_trigger(TMSC), Decimal(0))
        self.assert_no_fee_distribution()

        self.log.info("pre-activation test-ecosystem v0 STO must notify MSC, not TMSC")
        # Raise both token totals with no notification: the stored MSC
        # threshold is now stale, so only a fresh NotifyTotalTokensChanged
        # for MSC can move it to the recomputed value.
        self.exodus_purchase(5)
        assert_equal(self.fee_trigger(MSC), trigger_after_control)
        assert self.expected_trigger(MSC) > trigger_after_control
        assert self.expected_trigger(TMSC) > 0
        assert_equal(self.fee_trigger(TMSC), Decimal(0))

        tmsc_before = self.bal(address, TMSC)
        tmsc_total_before = self.total_tokens(TMSC)
        txid, result = self.sto_and_mine(address, TSP, "100")
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(txid)
        assert_equal(recipients, 2)
        assert_equal(fee, 2 * WILLET)
        # The v0 fee is still charged and burned in TMSC...
        assert_equal(self.bal(address, TMSC), tmsc_before - fee)
        assert_equal(self.total_tokens(TMSC), tmsc_total_before - fee)
        # ...but the legacy notification goes to MSC: its threshold is
        # refreshed to the recomputed value, TMSC state is untouched,
        # and the pending MSC cache is evaluated (below threshold, so
        # not distributed) rather than any TMSC cache.
        trigger_after_test_sto = self.expected_trigger(MSC)
        assert trigger_after_test_sto > trigger_after_control
        assert_equal(self.fee_trigger(MSC), trigger_after_test_sto)
        assert_equal(self.fee_trigger(TMSC), Decimal(0))
        assert_equal(self.fee_cache(MSC), 2000 * WILLET)
        self.assert_no_fee_distribution()

        self.log.info("boundary: test-ecosystem STO in block act-1 still notifies MSC")
        # Regtest allows activation 5-10 blocks after the block containing
        # the activation transaction (MIN/MAX_ACTIVATION_BLOCKS in
        # src/omnicore/rules.cpp). The activation transaction is mined in
        # the next block, so +8 lands 7 blocks ahead of it and still
        # leaves room for the Exodus purchase below before act-1.
        act = node.getblockcount() + 8
        self.send_and_mine(node.omni_sendactivation(address, FEATURE_STO_FEE_REMOVAL, act, 999))
        assert FEATURE_STO_FEE_REMOVAL in self.activation_ids("pendingactivations")
        self.exodus_purchase(5)
        assert_equal(self.fee_trigger(MSC), trigger_after_test_sto)
        assert self.expected_trigger(MSC) > trigger_after_test_sto
        assert node.getblockcount() <= act - 2
        self.mine(act - 2 - node.getblockcount())
        tmsc_before = self.bal(address, TMSC)
        txid = node.omni_sendsto(address, TSP, "100")
        self.mine_block_with([txid])
        assert_equal(node.getblockcount(), act - 1)
        result = node.omni_gettransaction(txid)
        assert_equal(result["block"], act - 1)
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(txid)
        assert_equal(recipients, 2)
        assert_equal(fee, 2 * WILLET)
        assert_equal(self.bal(address, TMSC), tmsc_before - fee)
        trigger_at_boundary = self.expected_trigger(MSC)
        assert trigger_at_boundary > trigger_after_test_sto
        assert_equal(self.fee_trigger(MSC), trigger_at_boundary)
        assert_equal(self.fee_trigger(TMSC), Decimal(0))
        assert_equal(self.fee_cache(MSC), 2000 * WILLET)
        self.assert_no_fee_distribution()

        self.log.info("after activation: no fee is burned and no threshold is notified")
        self.mine(1)
        assert_equal(node.getblockcount(), act)
        assert FEATURE_STO_FEE_REMOVAL in self.activation_ids("completedactivations")
        self.exodus_purchase(5)
        assert_equal(self.fee_trigger(MSC), trigger_at_boundary)
        assert self.expected_trigger(MSC) > trigger_at_boundary
        tmsc_before = self.bal(address, TMSC)
        txid, result = self.sto_and_mine(address, TSP, "100")
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(txid)
        assert_equal(recipients, 2)
        assert_equal(fee, Decimal(0))
        assert_equal(self.bal(address, TMSC), tmsc_before)
        # With no fee burned there is no notification at all, so the
        # stale MSC threshold stays stale and TMSC remains untouched.
        assert_equal(self.fee_trigger(MSC), trigger_at_boundary)
        assert_equal(self.fee_trigger(TMSC), Decimal(0))
        assert_equal(self.fee_cache(MSC), 2000 * WILLET)
        self.assert_no_fee_distribution()

        self.log.info("deactivation returns to the legacy MSC notification")
        self.send_and_mine(node.omni_senddeactivation(address, FEATURE_STO_FEE_REMOVAL))
        self.exodus_purchase(5)
        assert_equal(self.fee_trigger(MSC), trigger_at_boundary)
        assert self.expected_trigger(MSC) > trigger_at_boundary
        tmsc_before = self.bal(address, TMSC)
        txid, result = self.sto_and_mine(address, TSP, "100")
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(txid)
        assert_equal(recipients, 2)
        assert_equal(fee, 2 * WILLET)
        assert_equal(self.bal(address, TMSC), tmsc_before - fee)
        assert_equal(self.fee_trigger(MSC), self.expected_trigger(MSC))
        assert_equal(self.fee_trigger(TMSC), Decimal(0))
        assert_equal(self.fee_cache(MSC), 2000 * WILLET)
        self.assert_no_fee_distribution()


if __name__ == "__main__":
    OmniStoFeeNotify().main()
