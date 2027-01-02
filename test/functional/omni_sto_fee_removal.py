#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test removal of the Send-To-Owners per-recipient fee (FEATURE_STO_FEE_REMOVAL = 28).

Before activation, an STO (tx type 3) charges 1 willet (v0) or 1000 willets
(v1) of MSC per recipient: v0 burns it, v1 credits the fee cache. From the
activation block onward the MSC fee is zero. Per the maintainer's 30 Dec
2026 decision (overriding the older Discussion #315 floor proposal), there
is no additional STO-specific BTC fee floor either: the only fee is the
normal Bitcoin transaction fee under existing Bitcoin relay policy, so a
post-activation STO to many recipients paying only an ordinary Bitcoin fee
is valid. The default on every network is NEVER_ACTIVATED_BLOCK, so
nothing changes until an authorized activation. omni_getsto always
reports the fee actually charged, across deactivation and re-activation.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

MSC = 1
SP3 = 3  # indivisible test property
SP4 = 4  # divisible test property
WILLET = Decimal("0.00000001")
FEATURE_STOV1 = 10
FEATURE_STO_FEE_REMOVAL = 28
# Regtest Exodus crowdsale address: BTC sent here credits the sender with MSC.
EXODUS = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"
# The Exodus address credited with vested dev MSC on non-mainnet chains
# (src/omnicore/omnicore.cpp: calculate_and_update_devmsc credits
# exodus_address, which is exodus_testnet off mainnet). It therefore holds
# MSC and is a recipient of every STO of MSC itself.
DEV_EXODUS = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"


class OmniStoFeeRemoval(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # No -omniactivationallowsender at first: the unauthorized
        # activation attempt below must be rejected. The node is restarted
        # later whitelisting only `address`, and the unauthorized attempt
        # is sent from the coinbase address (never whitelisted), so it
        # stays rejected when a reorg below forces a full Omni rescan
        # that replays the chain under the restarted node's flag.
        self.extra_args = [[]]

    @property
    def node(self):
        return self.nodes[0]

    def mine(self, blocks=1):
        self.generatetoaddress(self.node, blocks, self.coinbase)

    def bal(self, address, property_id):
        return Decimal(self.node.omni_getbalance(address, property_id)["balance"])

    def total(self, addresses, property_id):
        return sum(self.bal(a, property_id) for a in addresses)

    def total_tokens(self, property_id):
        return Decimal(self.node.omni_getproperty(property_id)["totaltokens"])

    def fee_cache(self, property_id):
        return Decimal(self.node.omni_getfeecache(property_id)[0]["cachedfees"])

    def activation_ids(self, key):
        return [a["featureid"] for a in self.node.omni_getactivations()[key]]

    def sto_fee(self, txid):
        # "*" disables the recipient filter, so all recipients are listed.
        result = self.node.omni_getsto(txid, "*")
        return Decimal(result["totalstofee"]), len(result["recipients"])

    def sto_recipients(self, txid):
        # "*" disables the recipient filter, so all recipients are listed.
        return self.node.omni_getsto(txid, "*")["recipients"]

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

    def raw_sto_hex(self, sender, property_id, amount, btc_fee):
        # Build a Class C STO by hand paying exactly btc_fee (BTC) of
        # miner fee, bypassing omni_sendsto's wallet fee selection.
        unspent = next(
            u for u in self.node.listunspent(1, 9999999, [sender])
            if u["amount"] > Decimal("0.001") + btc_fee
        )
        rawtx = self.node.createrawtransaction(
            [{"txid": unspent["txid"], "vout": unspent["vout"]}],
            [{sender: unspent["amount"] - btc_fee}],
        )
        payload = self.node.omni_createpayload_sto(property_id, amount)
        rawtx = self.node.omni_createrawtx_opreturn(rawtx, payload)
        signed = self.node.signrawtransactionwithwallet(rawtx)
        assert_equal(signed["complete"], True)
        decoded = self.node.decoderawtransaction(signed["hex"])
        return signed["hex"], decoded["txid"], decoded["vsize"]

    def mine_raw_hex(self, tx_hex):
        # Include a raw transaction directly in a block, bypassing
        # mempool minimum-fee policy (a miner may include it anyway).
        self.generateblock(self.node, self.coinbase, [tx_hex])
        self.node.syncwithvalidationinterfacequeue()

    def run_test(self):
        node = self.node
        self.log.info("test STO fee removal: setup")

        node.createwallet(wallet_name="w0", descriptors=True)
        self.coinbase = node.getnewaddress()
        self.mine(101)

        address = node.getnewaddress()
        node.sendtoaddress(address, 20)
        self.mine(1)

        # Participate in the Exodus crowdsale to obtain some MSC
        node.sendmany("", {EXODUS: 10, address: 4})
        self.mine(10)
        assert self.bal(address, MSC) > 0

        # Indivisible (SP3) and divisible (SP4) test properties
        node.omni_sendissuancefixed(address, 1, 1, 0, "Z_TestCat", "Z_TestSubCat", "Z_IndivisTestProperty", "Z_TestURL", "Z_TestData", "10000")
        self.mine(1)
        node.omni_sendissuancefixed(address, 1, 2, 0, "Z_TestCat", "Z_TestSubCat", "Z_DivisTestProperty", "Z_TestURL", "Z_TestData", "10000")
        self.mine(1)

        # Two holders with equal SP3 and MSC balances, so every STO below
        # has a deterministic recipient set.
        r1 = node.getnewaddress()
        r2 = node.getnewaddress()
        for recipient in (r1, r2):
            self.send_and_mine(node.omni_send(address, recipient, MSC, "10"))
            self.send_and_mine(node.omni_send(address, recipient, SP3, "500"))
        everyone = [address, r1, r2]

        self.log.info("unauthorized activation of 28 is invalid and changes nothing")
        unauthorized_txid = node.omni_sendactivation(self.coinbase, FEATURE_STO_FEE_REMOVAL, node.getblockcount() + 8, 999)
        self.mine(1)
        assert_equal(node.omni_gettransaction(unauthorized_txid)["valid"], False)
        assert FEATURE_STO_FEE_REMOVAL not in self.activation_ids("pendingactivations")
        assert FEATURE_STO_FEE_REMOVAL not in self.activation_ids("completedactivations")

        self.log.info("before activation: v0 STO of SP3 charges 1 willet per recipient")
        msc_before = self.bal(address, MSC)
        supply_before = self.total_tokens(MSC)
        sp3_total_before = self.total(everyone, SP3)
        pre_sp3_txid, result = self.sto_and_mine(address, SP3, "100")
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(pre_sp3_txid)
        assert_equal(recipients, 2)
        assert_equal(fee, 2 * WILLET)
        assert_equal(self.bal(address, MSC), msc_before - 2 * WILLET)
        assert_equal(self.total(everyone, SP3), sp3_total_before)
        assert_equal(self.bal(r1, SP3), Decimal(550))
        assert_equal(self.bal(r2, SP3), Decimal(550))
        # The v0 fee is burned, so the MSC supply drops by the fee.
        assert_equal(self.total_tokens(MSC), supply_before - 2 * WILLET)

        self.log.info("before activation: v0 STO of MSC itself charges amount + fee")
        # MSC holders besides the sender are r1, r2 and DEV_EXODUS, which
        # holds the vested dev MSC, so an STO of MSC itself has 3
        # recipients and the lion's share goes to DEV_EXODUS. Sum MSC over
        # every holder (including both Exodus addresses) for conservation.
        msc_holders = everyone + [EXODUS, DEV_EXODUS]
        msc_before = self.bal(address, MSC)
        r1_msc_before = self.bal(r1, MSC)
        r2_msc_before = self.bal(r2, MSC)
        msc_total_before = self.total(msc_holders, MSC)
        txid, result = self.sto_and_mine(address, MSC, "2")
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(txid)
        assert_equal(recipients, 3)
        assert_equal(fee, recipients * WILLET)
        assert_equal(fee, 3 * WILLET)
        assert_equal(self.bal(address, MSC), msc_before - Decimal(2) - fee)
        # The full amount reached the recipients, each of r1 and r2 got a
        # (small, proportional) share, and only the burned fee left the set.
        assert_equal(sum(Decimal(r["amount"]) for r in self.sto_recipients(txid)), Decimal(2))
        assert self.bal(r1, MSC) > r1_msc_before
        assert self.bal(r2, MSC) > r2_msc_before
        assert_equal(self.total(msc_holders, MSC), msc_total_before - fee)

        self.log.info("restart with authorized activations, then activate STO v1 (10)")
        # Whitelist only `address`, not "any": the reorg below forces a
        # full rescan (clear_all_state + SyncToTip in RewindDBsState)
        # that replays every activation under this flag, and "any" would
        # retroactively validate the coinbase attempt above.
        self.restart_node(0, extra_args=[f"-omniactivationallowsender={address}"])
        node = self.node
        node.loadwallet("w0")

        activation = node.getblockcount() + 8
        self.send_and_mine(node.omni_sendactivation(address, FEATURE_STOV1, activation, 999))
        self.mine(activation - node.getblockcount())
        assert FEATURE_STOV1 in self.activation_ids("completedactivations")

        self.log.info("before fee removal: v1 cross-property STO charges 1000 willets per recipient to the fee cache")
        msc_before = self.bal(address, MSC)
        cache_before = self.fee_cache(MSC)
        txid, result = self.sto_and_mine(address, SP4, "100", SP3)
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(txid)
        assert_equal(recipients, 2)
        assert_equal(fee, 2000 * WILLET)
        assert_equal(self.bal(address, MSC), msc_before - 2000 * WILLET)
        assert_equal(self.fee_cache(MSC), cache_before + 2000 * WILLET)
        assert_equal(self.bal(r1, SP4), Decimal(50))
        assert_equal(self.bal(r2, SP4), Decimal(50))

        self.log.info("before activation: a sender with zero MSC cannot pay the STO fee")
        z = node.getnewaddress()
        # Fund z with BTC without spending the coins at `address`: Omni
        # sends can only spend UTXOs sitting at the sender address
        # itself (mastercore::SelectCoins), and an unrestricted wallet
        # send would pick address's ~4 BTC coin (the smallest coin
        # covering 2 BTC) and send the change elsewhere, leaving the
        # next omni_send from `address` with no input to select
        # (MP_ERR_INPUTSELECT_FAIL, -206). Lock its coins while funding.
        locked = [{"txid": u["txid"], "vout": u["vout"]}
                  for u in node.listunspent(0, 9999999, [address])]
        assert locked
        node.lockunspent(False, locked)
        try:
            node.sendtoaddress(z, 2)
        finally:
            node.lockunspent(True, locked)
        self.mine(1)
        self.send_and_mine(node.omni_send(address, z, SP3, "200"))
        assert_equal(self.bal(z, MSC), Decimal(0))
        everyone.append(z)
        txid = node.omni_sendsto(z, SP3, "30")
        self.mine(1)
        assert_equal(node.omni_gettransaction(txid)["valid"], False)
        assert_equal(self.bal(z, SP3), Decimal(200))

        self.log.info("reorg removing the activation transaction restores the old fee")
        act1 = node.getblockcount() + 8
        height_before_act1 = node.getblockcount()
        self.send_and_mine(node.omni_sendactivation(address, FEATURE_STO_FEE_REMOVAL, act1, 999))
        act1_block = node.getblockhash(node.getblockcount())
        assert FEATURE_STO_FEE_REMOVAL in self.activation_ids("pendingactivations")

        node.invalidateblock(act1_block)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), height_before_act1)

        # Mine empty blocks (excluding the mempool activation tx) up to the
        # would-be activation height, then confirm an STO in exactly that
        # block: it must still pay the old fee.
        while node.getblockcount() < act1 - 1:
            self.generateblock(node, self.coinbase, [])
        msc_before = self.bal(address, MSC)
        orphan_sto_txid = node.omni_sendsto(address, SP3, "130")
        # Include any mempool parents (possibly the orphaned activation tx,
        # whose change the STO may spend). If the activation tx lands in
        # this very block it is refused by the notice check, because its
        # activation block is this block, so the old fee still applies.
        depends = node.getmempoolentry(orphan_sto_txid)["depends"]
        self.generateblock(node, self.coinbase, depends + [orphan_sto_txid])
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), act1)
        result = node.omni_gettransaction(orphan_sto_txid)
        assert_equal(result["valid"], True)
        assert_equal(result["block"], act1)
        fee, recipients = self.sto_fee(orphan_sto_txid)
        assert_equal(recipients, 3)  # r1, r2 and z hold SP3
        assert_equal(fee, 3 * WILLET)
        assert_equal(self.bal(address, MSC), msc_before - 3 * WILLET)
        # The invalidateblock above forced a full Omni rescan from
        # genesis, replaying all activations under the restarted node's
        # -omniactivationallowsender=<address>. The early unauthorized
        # attempt came from the coinbase address, which is never
        # whitelisted, so replay must not have activated 28 early.
        assert_equal(node.omni_gettransaction(unauthorized_txid)["valid"], False)
        assert FEATURE_STO_FEE_REMOVAL not in self.activation_ids("completedactivations")

        self.log.info("activate fee removal (28) for real and check the boundary")
        act2 = node.getblockcount() + 8
        self.send_and_mine(node.omni_sendactivation(address, FEATURE_STO_FEE_REMOVAL, act2, 999))
        assert FEATURE_STO_FEE_REMOVAL in self.activation_ids("pendingactivations")

        # v0 and v1 STOs confirmed in block act2 - 1 still pay the old
        # fees. Both must land in that one block, so it is built with
        # generateblock over the specific txids (plus mempool depends).
        self.mine(act2 - 2 - node.getblockcount())
        msc_before = self.bal(address, MSC)
        cache_before = self.fee_cache(MSC)
        supply_before = self.total_tokens(MSC)
        sp4_total_before = self.total(everyone, SP4)
        boundary_pre_txid = node.omni_sendsto(address, SP3, "130")
        boundary_pre_v1_txid = node.omni_sendsto(address, SP4, "30", "", SP3)
        self.mine_block_with([boundary_pre_txid, boundary_pre_v1_txid])
        assert_equal(node.getblockcount(), act2 - 1)
        result = node.omni_gettransaction(boundary_pre_txid)
        assert_equal(result["block"], act2 - 1)
        assert_equal(result["valid"], True)
        assert_equal(result["version"], 0)
        fee, recipients = self.sto_fee(boundary_pre_txid)
        assert_equal(recipients, 3)
        assert_equal(fee, 3 * WILLET)
        result = node.omni_gettransaction(boundary_pre_v1_txid)
        assert_equal(result["block"], act2 - 1)
        assert_equal(result["valid"], True)
        assert_equal(result["version"], 1)
        fee_v1, recipients_v1 = self.sto_fee(boundary_pre_v1_txid)
        assert_equal(recipients_v1, 3)  # r1, r2 and z hold the distribution property SP3
        assert_equal(fee_v1, recipients_v1 * 1000 * WILLET)
        # The sender paid both fees; only the v1 fee reached the cache.
        assert_equal(self.bal(address, MSC), msc_before - fee - fee_v1)
        assert_equal(self.fee_cache(MSC), cache_before + fee_v1)
        # Only the v0 fee is burned: the v1 fee sits in the cache, which
        # omni_getproperty still counts in the total token supply.
        assert_equal(self.total_tokens(MSC), supply_before - fee)
        assert_equal(self.total(everyone, SP4), sp4_total_before)

        # v0 and v1 STOs confirmed in exactly the activation block pay
        # no fee. Again both txids go into that one block via
        # generateblock (plus mempool depends).
        pre_at = {a: (self.bal(a, MSC), self.bal(a, SP3), self.bal(a, SP4)) for a in everyone}
        supply_before = self.total_tokens(MSC)
        cache_before = self.fee_cache(MSC)
        boundary_at_txid = node.omni_sendsto(address, SP3, "143")
        boundary_at_v1_txid = node.omni_sendsto(address, SP4, "30", "", SP3)
        self.mine_block_with([boundary_at_txid, boundary_at_v1_txid])
        assert_equal(node.getblockcount(), act2)
        result = node.omni_gettransaction(boundary_at_txid)
        assert_equal(result["block"], act2)
        assert_equal(result["valid"], True)
        assert_equal(result["version"], 0)
        fee, recipients = self.sto_fee(boundary_at_txid)
        assert_equal(recipients, 3)
        assert_equal(fee, Decimal(0))
        result = node.omni_gettransaction(boundary_at_v1_txid)
        assert_equal(result["block"], act2)
        assert_equal(result["valid"], True)
        assert_equal(result["version"], 1)
        fee_v1, recipients_v1 = self.sto_fee(boundary_at_v1_txid)
        assert_equal(recipients_v1, 3)
        assert_equal(fee_v1, Decimal(0))
        # No fee from either STO: sender MSC and the fee cache are
        # unchanged, and the sender lost exactly the distributed amounts.
        assert_equal(self.bal(address, MSC), pre_at[address][0])
        assert_equal(self.fee_cache(MSC), cache_before)
        assert_equal(self.bal(address, SP3), pre_at[address][1] - Decimal(143))
        assert_equal(self.bal(address, SP4), pre_at[address][2] - Decimal(30))
        assert_equal(self.total(everyone, SP3), sum(v[1] for v in pre_at.values()))
        assert_equal(self.total(everyone, SP4), sum(v[2] for v in pre_at.values()))
        assert_equal(self.total_tokens(MSC), supply_before)  # nothing burned
        assert FEATURE_STO_FEE_REMOVAL in self.activation_ids("completedactivations")
        post_at = {a: (self.bal(a, MSC), self.bal(a, SP3), self.bal(a, SP4)) for a in everyone}

        self.log.info("reorg across the activation block undoes and redoes the zero-fee STOs")
        act2_block = node.getblockhash(act2)
        node.invalidateblock(act2_block)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), act2 - 1)
        assert_equal(node.gettransaction(boundary_at_txid)["confirmations"], 0)
        assert_equal(node.gettransaction(boundary_at_v1_txid)["confirmations"], 0)
        # Omni only rewinds its state when the next block connects:
        # BlockDisconnected just sets disconnectInitiated, and
        # BeginProcessTx calls RewindDBsState on the following
        # BlockConnected (src/omnicore/validationinterface.cpp).
        # Balances read right after invalidateblock would still show
        # the orphaned STOs, so connect an empty replacement block
        # (excluding the mempool STOs) to run the rewind first.
        replacement_block = self.generateblock(node, self.coinbase, [])["hash"]
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), act2)
        replacement_txs = node.getblock(replacement_block)["tx"]
        assert boundary_at_txid not in replacement_txs
        assert boundary_at_v1_txid not in replacement_txs
        assert_equal(node.gettransaction(boundary_at_txid)["confirmations"], 0)
        assert_equal(node.gettransaction(boundary_at_v1_txid)["confirmations"], 0)
        for a in everyone:
            assert_equal((self.bal(a, MSC), self.bal(a, SP3), self.bal(a, SP4)), pre_at[a])
        assert_equal(self.fee_cache(MSC), cache_before)
        # The replacement block is at the activation height, so fee
        # removal itself is live again on the new chain.
        assert FEATURE_STO_FEE_REMOVAL in self.activation_ids("completedactivations")

        # Redo the orphaned STOs by mining the same mempool
        # transactions into the next block. Feature 28 has been live
        # since the replacement block at act2, so they must again
        # charge no fee and reproduce exactly the post-activation
        # balances captured above.
        self.mine_block_with([boundary_at_txid, boundary_at_v1_txid])
        assert_equal(node.getblockcount(), act2 + 1)
        result = node.omni_gettransaction(boundary_at_txid)
        assert_equal(result["block"], act2 + 1)
        assert_equal(result["valid"], True)
        result = node.omni_gettransaction(boundary_at_v1_txid)
        assert_equal(result["block"], act2 + 1)
        assert_equal(result["valid"], True)
        for a in everyone:
            assert_equal((self.bal(a, MSC), self.bal(a, SP3), self.bal(a, SP4)), post_at[a])
        assert_equal(self.fee_cache(MSC), cache_before)
        fee, _ = self.sto_fee(boundary_at_txid)
        assert_equal(fee, Decimal(0))
        fee, _ = self.sto_fee(boundary_at_v1_txid)
        assert_equal(fee, Decimal(0))

        self.log.info("after activation: historical STOs still report the old fee")
        fee, _ = self.sto_fee(pre_sp3_txid)
        assert_equal(fee, 2 * WILLET)
        fee, _ = self.sto_fee(boundary_pre_txid)
        assert_equal(fee, 3 * WILLET)
        fee, _ = self.sto_fee(boundary_pre_v1_txid)
        assert_equal(fee, 3 * 1000 * WILLET)

        self.log.info("after activation: the zero-MSC sender can now send an STO")
        z_sp3_before = self.bal(z, SP3)
        txid, result = self.sto_and_mine(z, SP3, "30")
        assert_equal(result["valid"], True)
        assert_equal(self.bal(z, MSC), Decimal(0))
        assert_equal(self.bal(z, SP3), z_sp3_before - Decimal(30))
        fee, _ = self.sto_fee(txid)
        assert_equal(fee, Decimal(0))
        z_zero_fee_txid = txid

        self.log.info("after activation: v1 STO pays no fee and credits no fee cache")
        msc_before = self.bal(address, MSC)
        cache_before = self.fee_cache(MSC)
        sp4_total_before = self.total(everyone, SP4)
        txid, result = self.sto_and_mine(address, SP4, "100", SP3)
        assert_equal(result["valid"], True)
        fee, _ = self.sto_fee(txid)
        assert_equal(fee, Decimal(0))
        assert_equal(self.bal(address, MSC), msc_before)
        assert_equal(self.fee_cache(MSC), cache_before)
        assert_equal(self.total(everyone, SP4), sp4_total_before)

        self.log.info("after activation: STO of MSC itself costs exactly the amount")
        # As before activation, the MSC holders besides the sender are
        # r1, r2 and DEV_EXODUS (z still holds no MSC), so conservation
        # must sum over both Exodus addresses as well as everyone else.
        msc_holders = everyone + [EXODUS, DEV_EXODUS]
        msc_before = self.bal(address, MSC)
        supply_before = self.total_tokens(MSC)
        msc_total_before = self.total(msc_holders, MSC)
        txid, result = self.sto_and_mine(address, MSC, "2")
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(txid)
        assert_equal(recipients, 3)  # r1, r2 and DEV_EXODUS hold MSC besides the sender
        assert_equal(fee, Decimal(0))
        assert_equal(self.bal(address, MSC), msc_before - Decimal(2))
        assert_equal(sum(Decimal(r["amount"]) for r in self.sto_recipients(txid)), Decimal(2))
        assert_equal(self.total(msc_holders, MSC), msc_total_before)
        assert_equal(self.total_tokens(MSC), supply_before)

        self.log.info("deactivation restores the old fee")
        self.send_and_mine(node.omni_senddeactivation(address, FEATURE_STO_FEE_REMOVAL))
        msc_before = self.bal(address, MSC)
        txid, result = self.sto_and_mine(address, SP3, "130")
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(txid)
        assert recipients > 0
        assert_equal(fee, recipients * WILLET)
        assert_equal(self.bal(address, MSC), msc_before - fee)

        self.log.info("after deactivation: historical STOs keep the fee actually charged")
        # Deactivation resets the live STO_FEE_REMOVAL_FEATURE_BLOCK to
        # NEVER_ACTIVATED_BLOCK; omni_getsto must not let that rewrite
        # history. STOs from the active window still report zero fee,
        # STOs from before it still report the old fee.
        for zero_txid in (boundary_at_txid, boundary_at_v1_txid, z_zero_fee_txid):
            fee, _ = self.sto_fee(zero_txid)
            assert_equal(fee, Decimal(0))
        fee, _ = self.sto_fee(boundary_pre_txid)
        assert_equal(fee, 3 * WILLET)
        fee, _ = self.sto_fee(boundary_pre_v1_txid)
        assert_equal(fee, 3 * 1000 * WILLET)

        self.log.info("re-activate fee removal (28) after deactivation")
        act3 = node.getblockcount() + 8
        self.send_and_mine(node.omni_sendactivation(address, FEATURE_STO_FEE_REMOVAL, act3, 999))
        self.mine(act3 - node.getblockcount())
        assert_equal(node.getblockcount(), act3)
        # The first re-activation window also leaves the first window's
        # historical fees untouched: boundary STOs of the first window
        # precede act3 but still charged nothing.
        fee, _ = self.sto_fee(boundary_at_txid)
        assert_equal(fee, Decimal(0))

        self.log.info("after re-activation: an ordinary Bitcoin fee is enough (no STO fee floor)")
        sp3_before = self.bal(address, SP3)
        msc_before = self.bal(address, MSC)
        # A raw STO paying an ordinary Bitcoin transaction fee of 400
        # sats. That is at least 1 sat/vB for this transaction's own
        # size (normal relay policy), but below the removed STO-specific
        # floor of vsize + 100 + 100 * recipients sats, which would have
        # rejected it. Per the 30 Dec 2026 decision it must be valid,
        # distribute the tokens, and charge no MSC fee.
        raw_hex, raw_txid, raw_vsize = self.raw_sto_hex(address, SP3, "30", Decimal("0.00000400"))
        assert 400 >= raw_vsize  # at least 1 sat/vB: an ordinary relay fee
        self.mine_raw_hex(raw_hex)
        result = node.omni_gettransaction(raw_txid)
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(raw_txid)
        assert_equal(recipients, 3)
        assert 400 < raw_vsize + 100 + 100 * recipients  # the removed floor would have rejected this fee
        assert_equal(fee, Decimal(0))
        assert_equal(self.bal(address, SP3), sp3_before - Decimal(30))
        assert_equal(self.bal(address, MSC), msc_before)

        self.log.info("same-block STO, deactivation, STO: each reports the fee it paid")
        msc_before = self.bal(address, MSC)
        sto_before_txid = node.omni_sendsto(address, SP3, "130")
        deact_txid = node.omni_senddeactivation(address, FEATURE_STO_FEE_REMOVAL)
        sto_after_txid = node.omni_sendsto(address, SP3, "130")
        self.mine_block_with([sto_before_txid, deact_txid, sto_after_txid])
        block = node.getblockcount()
        for same_block_txid in (sto_before_txid, deact_txid, sto_after_txid):
            result = node.omni_gettransaction(same_block_txid)
            assert_equal(result["block"], block)
            assert_equal(result["valid"], True)
        # The two STOs share a block height but paid different fees:
        # reporting must come from the fee each actually paid, not from
        # a block-height comparison.
        fee, recipients = self.sto_fee(sto_before_txid)
        assert_equal(recipients, 3)
        assert_equal(fee, Decimal(0))
        fee_after, recipients_after = self.sto_fee(sto_after_txid)
        assert_equal(recipients_after, 3)
        assert_equal(fee_after, 3 * WILLET)
        assert_equal(self.bal(address, MSC), msc_before - fee_after)

        self.log.info("after activation: many-recipient STO paying only an ordinary Bitcoin fee succeeds")
        # Re-activate fee removal, then widen the SP3 holder set so the
        # STO below has many recipients: 25 new holders plus r1, r2 and z.
        act4 = node.getblockcount() + 8
        self.send_and_mine(node.omni_sendactivation(address, FEATURE_STO_FEE_REMOVAL, act4, 999))
        self.mine(act4 - node.getblockcount())
        assert_equal(node.getblockcount(), act4)
        new_holders = [node.getnewaddress() for _ in range(25)]
        for holder in new_holders:
            self.send_and_mine(node.omni_send(address, holder, SP3, "10"))
            assert_equal(self.bal(holder, SP3), Decimal(10))
            assert_equal(self.bal(holder, MSC), Decimal(0))
        # A raw STO of 1400 SP3 paying an ordinary Bitcoin transaction
        # fee of 1000 sats (at least 1 sat/vB for its own size). With
        # 20+ recipients the removed floor of vsize + 100 + 100 *
        # recipients sats would have demanded well over 2100 sats and
        # rejected this fee; per the 30 Dec 2026 decision there is no
        # such floor, so the STO is valid, distributes the full amount,
        # and charges no MSC fee.
        sp3_before = self.bal(address, SP3)
        msc_before = self.bal(address, MSC)
        new_holders_before = self.total(new_holders, SP3)
        raw_hex, raw_txid, raw_vsize = self.raw_sto_hex(address, SP3, "1400", Decimal("0.00001000"))
        assert 1000 >= raw_vsize  # at least 1 sat/vB: an ordinary relay fee
        self.mine_raw_hex(raw_hex)
        result = node.omni_gettransaction(raw_txid)
        assert_equal(result["valid"], True)
        fee, recipients = self.sto_fee(raw_txid)
        # 28 addresses hold SP3 besides the sender; pro-rata rounding
        # (DivideAndRoundUp, largest holders first) can leave the last
        # few smallest holders with no share once the amount is used up.
        assert recipients >= 20
        assert 1000 < raw_vsize + 100 + 100 * recipients  # the removed floor would have rejected this fee
        assert_equal(fee, Decimal(0))
        assert_equal(self.bal(address, SP3), sp3_before - Decimal(1400))
        assert_equal(self.bal(address, MSC), msc_before)
        assert_equal(sum(Decimal(r["amount"]) for r in self.sto_recipients(raw_txid)), Decimal(1400))
        assert self.total(new_holders, SP3) > new_holders_before


if __name__ == "__main__":
    OmniStoFeeRemoval().main()

