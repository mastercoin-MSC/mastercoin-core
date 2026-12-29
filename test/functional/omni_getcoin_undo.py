#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression: confirmed Omni inputs must resolve from block undo data.

Without -txindex (the default), a node that resumes Omni parsing below the
Bitcoin tip used to miss a spent plain-BTC input. GetCoin then failed and
parseTransaction dropped the valid Omni tx with -101.

This test rebuilds that window with the regtest-only
-omniunsafe_skipparseheight hook: Bitcoin connects the send block, Omni
does not parse it, and a restart without the hook must still credit the
receiver. The same spent-input gap is checked after -omnisnapshot import
when the snapshot cutover is behind the Bitcoin tip.

The skip hook is what makes the case deterministic; the test does not use
gdb.
"""

import os
import shutil

from test_framework.blocktools import create_block, create_coinbase
from test_framework.key import compute_xonly_pubkey, sign_schnorr
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    tx_from_hex,
)
from test_framework.script import (
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    OP_0,
    OP_CHECKSIG,
    OP_ENDIF,
    OP_IF,
    OP_RETURN,
    SIGHASH_DEFAULT,
    TaprootSignatureHash,
    taproot_construct,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import address_to_scriptpubkey

EXODUS = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"


class OmniGetCoinUndoTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # Default -txindex is off. Do not enable it.
        self.extra_args = [
            ["-omniactivationallowsender=any"],
            ["-omniactivationallowsender=any"],
        ]

    def setup_network(self):
        # The two nodes keep independent chains: one covers catch-up, the
        # other covers snapshot import. Do not connect them.
        self.setup_nodes()

    def mine(self, node, nblocks, address):
        node.generatetoaddress(nblocks, address, invalid_call=False)

    def spend_amount(self, node, plain, receiver, holder, amount, fee):
        payload = node.omni_createpayload_simplesend(1, amount)
        raw = node.omni_createrawtx_input("", plain["txid"], plain["vout"])
        raw = node.omni_createrawtx_opreturn(raw, payload)
        raw = node.omni_createrawtx_reference(raw, receiver, "0.00000546")
        raw = node.omni_createrawtx_change(
            raw,
            [{
                "txid": plain["txid"],
                "vout": plain["vout"],
                "scriptPubKey": plain["scriptPubKey"],
                "value": plain["amount"],
            }],
            holder,
            fee,
        )
        signed = node.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        return node.sendrawtransaction(signed["hex"])

    def spend_plain_input(self, node, plain, receiver, holder):
        payload = node.omni_createpayload_simplesend(1, "1")
        raw = node.omni_createrawtx_input("", plain["txid"], plain["vout"])
        raw = node.omni_createrawtx_opreturn(raw, payload)
        raw = node.omni_createrawtx_reference(raw, receiver, "0.00000546")
        raw = node.omni_createrawtx_change(
            raw,
            [{
                "txid": plain["txid"],
                "vout": plain["vout"],
                "scriptPubKey": plain["scriptPubKey"],
                "value": plain["amount"],
            }],
            holder,
            "0.0001",
        )
        signed = node.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        return node.sendrawtransaction(signed["hex"])

    def prepare_plain_funding(self, node):
        node.createwallet(wallet_name="w0", descriptors=True)
        miner = node.getnewaddress(address_type="legacy")
        holder = node.getnewaddress(address_type="legacy")
        receiver = node.getnewaddress(address_type="legacy")
        self.mine(node, 120, miner)
        node.sendtoaddress(holder, 2.0)
        node.sendtoaddress(EXODUS, 1.0)
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        node.omni_send(miner, holder, 1, "10")
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        plain = None
        for utxo in node.listunspent(1, 9999999, [holder]):
            if abs(float(utxo["amount"]) - 2.0) < 1e-8:
                plain = utxo
                break
        assert plain is not None
        # Persist a watermark at height 200 so a later restart reparses
        # only the blocks above that watermark, after the plain output
        # has already been spent in Bitcoin's tip UTXO set.
        while node.getblockcount() < 200:
            self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getinfo()["block"], 200)
        return miner, holder, receiver, plain

    def run_test(self):
        node = self.nodes[0]
        self.log.info("Catch-up after skipped Omni parse must credit a send that spends a plain input")

        miner, holder, receiver, plain = self.prepare_plain_funding(node)
        assert_equal(node.getindexinfo(), {})

        # Leave Omni behind the send block, matching a crash between
        # Bitcoin connect and Omni parse.
        self.restart_node(0, extra_args=[
            "-omniactivationallowsender=any",
            "-omniunsafe_skipparseheight=201",
        ])
        node = self.nodes[0]
        node.loadwallet("w0")
        txid = self.spend_plain_input(node, plain, receiver, holder)
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), 201)
        # Omni must still be at the pre-send watermark while the hook is set.
        assert_equal(node.omni_getinfo()["block"], 200)

        self.restart_node(0, extra_args=["-omniactivationallowsender=any"])
        node = self.nodes[0]
        node.loadwallet("w0")
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), 201)
        assert_equal(node.omni_getinfo()["block"], 201)
        parsed = node.omni_gettransaction(txid)
        assert_equal(parsed["valid"], True)
        assert_equal(node.omni_getbalance(receiver, 1)["balance"], "1.00000000")

        self.log.info("Reorg rewind that reparses the send must keep the credit")
        fork_hash = node.getblockhash(201)
        node.invalidateblock(fork_hash)
        node.syncwithvalidationinterfacequeue()
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        node.setmocktime(tip_time + 600)
        self.mine(node, 3, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getbalance(receiver, 1)["balance"], "1.00000000")
        assert_equal(node.omni_gettransaction(txid)["valid"], True)

        node0_miner = miner

        self.log.info("Snapshot import behind the tip must resolve the same spent input")
        snap_node = self.nodes[1]
        miner, holder, receiver, plain = self.prepare_plain_funding(snap_node)
        assert_equal(snap_node.getindexinfo(), {})
        snapdir = self.options.tmpdir + "/undo-snapshot"
        exported = snap_node.omni_exportsnapshot(snapdir)
        assert_equal(exported["cutover_height"], 200)
        oracle_hash = exported["statehash"]

        txid = self.spend_plain_input(snap_node, plain, receiver, holder)
        self.mine(snap_node, 1, miner)
        snap_node.syncwithvalidationinterfacequeue()
        assert_equal(snap_node.omni_getbalance(receiver, 1)["balance"], "1.00000000")

        self.restart_node(1, extra_args=[
            "-omniactivationallowsender=any",
            "-startclean",
            "-omnisnapshot=%s" % snapdir,
            "-omnisnapshotoraclehash=%s" % oracle_hash,
            "-omnisnapshotcutover=200",
        ])
        snap_node = self.nodes[1]
        snap_node.loadwallet("w0")
        snap_node.syncwithvalidationinterfacequeue()
        assert_equal(snap_node.getblockcount(), 201)
        assert_equal(snap_node.omni_getinfo()["block"], 201)
        parsed = snap_node.omni_gettransaction(txid)
        assert_equal(parsed["valid"], True)
        assert_equal(snap_node.omni_getbalance(receiver, 1)["balance"], "1.00000000")

        self.log.info("A coinbase with an Omni marker is not an Omni transaction and must not halt the node")
        node = self.nodes[0]
        tip_hash = int(node.getbestblockhash(), 16)
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        height = node.getblockcount() + 1
        omni_cb_script = CScript([OP_RETURN, b"omni" + bytes.fromhex("00000000000000010000000005f5e100")])
        coinbase = create_coinbase(height=height, extra_output_script=omni_cb_script)
        coinbase.vout[0].nValue -= 5460
        coinbase.vout.append(CTxOut(5460, address_to_scriptpubkey(EXODUS)))
        coinbase.rehash()
        block = create_block(hashprev=tip_hash, coinbase=coinbase, ntime=tip_time + 1)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), None)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), height)
        assert_equal(node.omni_getinfo()["block"], height)
        self.restart_node(0, extra_args=["-omniactivationallowsender=any"])
        node = self.nodes[0]
        node.loadwallet("w0")
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), height)
        assert_equal(node.omni_getinfo()["block"], height)

        self.log.info("A mid-block unresolved input must not persist partial state, even with -overrideforcedshutdown")
        miner = node.getnewaddress(address_type="legacy")
        holder_plain = node.getnewaddress(address_type="legacy")
        holder_cached = node.getnewaddress(address_type="legacy")
        recv_cached = node.getnewaddress(address_type="legacy")
        recv_plain = node.getnewaddress(address_type="legacy")
        node.sendtoaddress(holder_plain, 2.0)
        node.sendtoaddress(holder_cached, 2.0)
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        node.omni_send(node0_miner, holder_cached, 1, "5")
        node.omni_send(node0_miner, holder_plain, 1, "5")
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        cached_utxo = None
        plain_utxo = None
        for utxo in node.listunspent(1, 9999999, [holder_cached]):
            if float(utxo["amount"]) > 1.5:
                cached_utxo = utxo
                break
        for utxo in node.listunspent(1, 9999999, [holder_plain]):
            if abs(float(utxo["amount"]) - 2.0) < 1e-8:
                plain_utxo = utxo
                break
        assert cached_utxo is not None and plain_utxo is not None
        # Spend the cached holder's Omni-bearing output once so the later
        # send's input is present in Omni's coins cache.
        self.spend_plain_input(node, cached_utxo, miner, holder_cached)
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        cached_utxo = None
        for utxo in node.listunspent(1, 9999999, [holder_cached]):
            if float(utxo["amount"]) > 1.5:
                cached_utxo = utxo
                break
        assert cached_utxo is not None

        skip_height = node.getblockcount() + 1
        self.restart_node(0, extra_args=[
            "-omniactivationallowsender=any",
            "-omniunsafe_skipparseheight=%d" % skip_height,
        ])
        node = self.nodes[0]
        node.loadwallet("w0")
        tx_cached = self.spend_amount(node, cached_utxo, recv_cached, holder_cached, "2", "0.0005")
        tx_plain = self.spend_amount(node, plain_utxo, recv_plain, holder_plain, "1", "0.0001")
        block_hash = node.generatetoaddress(1, miner, invalid_call=False)[0]
        block_txs = node.getblock(block_hash)["tx"]
        assert block_txs.index(tx_cached) < block_txs.index(tx_plain)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getinfo()["block"], skip_height - 1)
        self.stop_node(0)

        rev_file = os.path.join(str(node.chain_path), "blocks", "rev00000.dat")
        rev_backup = os.path.join(self.options.tmpdir, "rev00000.dat.bak")
        shutil.copy2(rev_file, rev_backup)
        with open(rev_file, "r+b") as rev:
            data = rev.read()
            magic = data[:4]
            pos = data.rfind(magic)
            assert pos >= 0
            rev.seek(pos + 8)
            rev.write(bytes([data[pos + 8] ^ 0xFF]))

        node.assert_start_raises_init_error(
            extra_args=[
                "-omniactivationallowsender=any",
                "-overrideforcedshutdown=1",
                "-checklevel=0",
            ],
            expected_msg="Error: Omni Core initialization stopped before confirmed-block catch-up finished",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        shutil.copy2(rev_backup, rev_file)
        self.start_node(0, extra_args=["-omniactivationallowsender=any"])
        node = self.nodes[0]
        node.loadwallet("w0")
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getinfo()["block"], skip_height)
        assert_equal(node.omni_getbalance(recv_cached, 1)["balance"], "2.00000000")
        assert_equal(node.omni_getbalance(recv_plain, 1)["balance"], "1.00000000")
        assert_equal(node.omni_gettransaction(tx_cached)["valid"], True)
        assert_equal(node.omni_gettransaction(tx_plain)["valid"], True)

        self.log.info("invalidateblock must not persist un-rewound balances across a restart")
        sender_before = node.omni_getbalance(holder_plain, 1)["balance"]
        recv_before = node.omni_getbalance(recv_plain, 1)["balance"]
        plain_now = None
        for utxo in node.listunspent(1, 9999999, [holder_plain]):
            if float(utxo["amount"]) > 1.0:
                plain_now = utxo
                break
        assert plain_now is not None
        rewind_txid = self.spend_amount(node, plain_now, recv_plain, holder_plain, "1", "0.0001")
        rewind_hash = node.generatetoaddress(1, miner, invalid_call=False)[0]
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_gettransaction(rewind_txid)["valid"], True)
        node.invalidateblock(rewind_hash)
        node.syncwithvalidationinterfacequeue()
        self.stop_node(0)
        self.start_node(0, extra_args=["-omniactivationallowsender=any"])
        node = self.nodes[0]
        node.loadwallet("w0")
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getbalance(holder_plain, 1)["balance"], sender_before)
        assert_equal(node.omni_getbalance(recv_plain, 1)["balance"], recv_before)
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        node.setmocktime(tip_time + 600)
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_gettransaction(rewind_txid)["valid"], True)
        assert_equal(
            node.omni_getbalance(recv_plain, 1)["balance"],
            "%.8f" % (float(recv_before) + 1.0),
        )

        self.log.info("A confirmed MCPT carrier whose input cannot be resolved must halt the node")
        mcpt_node = self.nodes[1]
        mcpt_miner = mcpt_node.getnewaddress(address_type="legacy")
        privkey = bytes([0x22] * 32)
        xonly, _ = compute_xonly_pubkey(privkey)
        leaf_script = CScript([OP_0, OP_IF, b"MCPT\x01\x03" + bytes(24), OP_ENDIF, xonly, OP_CHECKSIG])
        taproot = taproot_construct(xonly, [("mcpt", bytes(leaf_script))])
        funding = mcpt_node.listunspent(1, 9999999)[0]
        commit_raw = mcpt_node.createrawtransaction(
            [{"txid": funding["txid"], "vout": funding["vout"]}],
            {mcpt_miner: float(funding["amount"]) - 0.002},
        )
        commit_tx = tx_from_hex(commit_raw)
        commit_tx.vout.append(CTxOut(100_000, taproot.scriptPubKey))
        commit_signed = mcpt_node.signrawtransactionwithwallet(commit_tx.serialize().hex())
        assert_equal(commit_signed["complete"], True)
        commit_txid = mcpt_node.sendrawtransaction(commit_signed["hex"])
        commit_vout = len(commit_tx.vout) - 1
        self.mine(mcpt_node, 1, mcpt_miner)
        mcpt_node.syncwithvalidationinterfacequeue()
        skip_mcpt = mcpt_node.getblockcount() + 1
        self.restart_node(1, extra_args=[
            "-omniactivationallowsender=any",
            "-omniunsafe_skipparseheight=%d" % skip_mcpt,
        ])
        mcpt_node = self.nodes[1]
        mcpt_node.loadwallet("w0")
        reveal_tx = CTransaction()
        reveal_tx.nVersion = 2
        reveal_tx.vin = [CTxIn(COutPoint(int(commit_txid, 16), commit_vout))]
        reveal_tx.vout = [CTxOut(90_000, address_to_scriptpubkey(mcpt_miner))]
        sighash = TaprootSignatureHash(
            reveal_tx,
            [CTxOut(100_000, taproot.scriptPubKey)],
            SIGHASH_DEFAULT,
            input_index=0,
            scriptpath=True,
            script=leaf_script,
        )
        sig = sign_schnorr(privkey, sighash)
        control_block = bytes([LEAF_VERSION_TAPSCRIPT | taproot.negflag]) + xonly
        reveal_tx.wit.vtxinwit = [CTxInWitness()]
        reveal_tx.wit.vtxinwit[0].scriptWitness.stack = [sig, bytes(leaf_script), control_block]
        mcpt_node.sendrawtransaction(reveal_tx.serialize().hex())
        self.mine(mcpt_node, 1, mcpt_miner)
        mcpt_node.syncwithvalidationinterfacequeue()
        assert_equal(mcpt_node.getblockcount(), skip_mcpt)
        assert_equal(mcpt_node.omni_getinfo()["block"], skip_mcpt - 1)
        self.stop_node(1)

        rev_file = os.path.join(str(mcpt_node.chain_path), "blocks", "rev00000.dat")
        rev_backup = os.path.join(self.options.tmpdir, "rev00000-mcpt.dat.bak")
        shutil.copy2(rev_file, rev_backup)
        with open(rev_file, "r+b") as rev:
            data = rev.read()
            magic = data[:4]
            pos = data.rfind(magic)
            assert pos >= 0
            rev.seek(pos + 8)
            rev.write(bytes([data[pos + 8] ^ 0xFF]))

        mcpt_node.assert_start_raises_init_error(
            extra_args=[
                "-omniactivationallowsender=any",
                "-overrideforcedshutdown=1",
                "-checklevel=0",
            ],
            expected_msg="Error: Omni Core initialization stopped before confirmed-block catch-up finished",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        shutil.copy2(rev_backup, rev_file)
        self.start_node(1, extra_args=["-omniactivationallowsender=any"])
        mcpt_node = self.nodes[1]
        mcpt_node.loadwallet("w0")
        mcpt_node.syncwithvalidationinterfacequeue()
        assert_equal(mcpt_node.getblockcount(), skip_mcpt)
        assert_equal(mcpt_node.omni_getinfo()["block"], skip_mcpt)

        self.log.info("A later block must not be parsed over a skipped catch-up block")
        node = self.nodes[0]
        gap_recv = node.getnewaddress(address_type="legacy")
        gap_before = node.omni_getbalance(gap_recv, 1)["balance"]
        gap_utxo = None
        for utxo in node.listunspent(1, 9999999, [holder_plain]):
            if float(utxo["amount"]) > 1.0:
                gap_utxo = utxo
                break
        assert gap_utxo is not None
        skip_gap = node.getblockcount() + 1
        self.restart_node(0, extra_args=[
            "-omniactivationallowsender=any",
            "-omniunsafe_skipparseheight=%d" % skip_gap,
        ])
        node = self.nodes[0]
        node.loadwallet("w0")
        gap_txid = self.spend_amount(node, gap_utxo, gap_recv, holder_plain, "1", "0.0001")
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getinfo()["block"], skip_gap - 1)
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getblockcount(), skip_gap + 1)
        assert_equal(node.omni_getinfo()["block"], skip_gap - 1)
        assert_equal(node.omni_getbalance(gap_recv, 1)["balance"], gap_before)
        assert_raises_rpc_error(
            -32603,
            "Omni state is incomplete",
            node.omni_exportsnapshot,
            self.options.tmpdir + "/gap-snapshot",
        )
        self.restart_node(0, extra_args=["-omniactivationallowsender=any"])
        node = self.nodes[0]
        node.loadwallet("w0")
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.omni_getinfo()["block"], node.getblockcount())
        assert_equal(node.omni_gettransaction(gap_txid)["valid"], True)
        assert_equal(
            node.omni_getbalance(gap_recv, 1)["balance"],
            "%.8f" % (float(gap_before) + 1.0),
        )

        self.log.info("A mismatched confirmed height must not bind another block's undo data")
        nest_recv = node.getnewaddress(address_type="legacy")
        # A plain BTC output that Omni never cached: only a wrongly bound
        # undo record could resolve it after the output is spent.
        node.sendtoaddress(holder_plain, 2.0)
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        nest_utxo = None
        for utxo in node.listunspent(1, 9999999, [holder_plain]):
            if abs(float(utxo["amount"]) - 2.0) < 1e-8:
                nest_utxo = utxo
                break
        assert nest_utxo is not None
        payload = node.omni_createpayload_simplesend(1, "1")
        nest_raw = node.omni_createrawtx_input("", nest_utxo["txid"], nest_utxo["vout"])
        nest_raw = node.omni_createrawtx_opreturn(nest_raw, payload)
        nest_raw = node.omni_createrawtx_reference(nest_raw, nest_recv, "0.00000546")
        nest_raw = node.omni_createrawtx_change(
            nest_raw,
            [{
                "txid": nest_utxo["txid"],
                "vout": nest_utxo["vout"],
                "scriptPubKey": nest_utxo["scriptPubKey"],
                "value": nest_utxo["amount"],
            }],
            holder_plain,
            "0.0001",
        )
        nest_signed = node.signrawtransactionwithwallet(nest_raw)
        assert_equal(nest_signed["complete"], True)
        plain_value = "%.8f" % (float(nest_utxo["amount"]) - 0.0001)
        plain_spend = node.createrawtransaction(
            [{"txid": nest_utxo["txid"], "vout": nest_utxo["vout"]}],
            {miner: plain_value},
        )
        plain_signed = node.signrawtransactionwithwallet(plain_spend)
        assert_equal(plain_signed["complete"], True)
        node.sendrawtransaction(plain_signed["hex"])
        nest_height = node.getblockcount() + 1
        self.mine(node, 1, miner)
        node.syncwithvalidationinterfacequeue()
        assert_raises_rpc_error(
            -5,
            "Transaction inputs were not found",
            node.omni_decodetransaction,
            nest_signed["hex"],
            [],
            nest_height,
        )
        assert_raises_rpc_error(
            -5,
            "Transaction inputs were not found",
            node.omni_decodetransaction,
            nest_signed["hex"],
            [],
            0,
        )


if __name__ == "__main__":
    OmniGetCoinUndoTest().main()

