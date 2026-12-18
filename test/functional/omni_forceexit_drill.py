#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Death drill for the #306 shielded force-exit vault on regtest.

This is the on-node counterpart of the in-crate harness in
`rust/crates/mastercoin-shielded/src/force_exit.rs` (`L1Harness` +
`e2e_exit_with_all_operators_absent`). The crate harness models
signatures as pubkey-identity possession; this drill upgrades the
evidence to consensus-verified ECDSA: the vaults are real P2WSH
outputs funded through the node, and the exits are real
BIP143-signed holder-only spends mined by the node.

Drill steps (job 20261218-0821, #306):
  (a) create shielded vaults / peg-in through the node: a direct-
      to-vault funding transaction (one tx, three denomination
      outputs) is built as a raw transaction, funded and signed by
      the node wallet (`fundrawtransaction` +
      `signrawtransactionwithwallet`, the same pattern as
      `omni_qsb_roundtrip.py`), broadcast and mined. Each vault's
      exit package (preimage + nullifier) is minted alongside in
      this test process -- no vault exists without its package,
      mirroring `plan_direct_pegin` / `assert_pegin_mints_exit_alongside`.
  (b) stop all operator-side processes: the three operator keys are
      external test `ECKey`s never imported into any wallet, and
      node1 stands in for operator infrastructure. The drill stops
      node1 and deletes the operator key objects. After this point
      the cooperative path is unspendable by construction.
  (c) construct, sign (holder key only), broadcast and mine the
      force-exit: after the CLTV height the ELSE branch is spent
      with witness `[holder_sig, preimage, ""]` (minimal OP_IF false), nLockTime at the
      vault CLTV, payout + `MCEX||nullifier` OP_RETURN + 1000-sat
      CPFP anchor (mirrors `build_unilateral_exit`).
  (d) assert the BTC arrived at the holder's destination: exact
      satoshi assertions via `gettxout` on payout and anchor
      outputs, vault UTXOs spent, OP_RETURN payload exact.

Parity with `force_exit.rs` (byte-for-byte where it matters):
  - witnessScript is exactly `VaultDescriptor::witness_script`:
    OP_IF <holder> CHECKSIGVERIFY 2 <op1..op3> 3 CHECKMULTISIG
    OP_ELSE <cltv> CHECKLOCKTIMEVERIFY DROP SHA256 <hash>
    EQUALVERIFY <holder> CHECKSIG OP_ENDIF, with minimal-length
    script-number encoding for the CLTV operand.
  - outer form is P2WSH (`VaultOuterForm::P2wsh`, OP_0 <SHA256(script)>).
  - CLTV = funding_height + 26208 (`CLTV_INITIAL_DELAY`); the drill
    really mines those ~26k regtest blocks.
  - denominations 10_000 / 100_000 / 1_000_000 sats are drawn from
    `DENOMINATIONS_SATS`; the 10k vault proves the cooperative path
    while operators live, the other two are the death-drill exits.
  - anchor = 1000 sats (`CPFP_ANCHOR_SATS`); OP_RETURN marker is
    `EXIT_MARKER` ("MCEX") followed by the 32-byte nullifier.

Keys are deterministic synthetic regtest-only secrets (SHA256 of
labelled strings). Never use them outside regtest drills.
"""

import hashlib
from decimal import Decimal

from test_framework.key import ECKey, ECPubKey
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    OP_2,
    OP_3,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUALVERIFY,
    OP_IF,
    OP_RETURN,
    OP_SHA256,
    CScript,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
    bn2vch,
)
from test_framework.script_util import key_to_p2wpkh_script, script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

CLTV_INITIAL_DELAY = 26_208  # force_exit.rs CLTV_INITIAL_DELAY
CPFP_ANCHOR_SATS = 1_000  # force_exit.rs CPFP_ANCHOR_SATS
EXIT_FEE_SATS = 2_000  # drill-chosen exact fee; payout = denom - fee - anchor
EXIT_MARKER = b"MCEX"  # force_exit.rs EXIT_MARKER
SEQUENCE_NOT_FINAL = 0xFFFFFFFE  # CLTV requires non-final sequence
DENOMINATIONS = [10_000, 100_000, 1_000_000]  # coop proof + two drill exits


def synthetic_eckey(label):
    """Deterministic valid secp256k1 key from a label (test-only)."""
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    secret = int.from_bytes(hashlib.sha256(label).digest(), "big") % (order - 1) + 1
    key = ECKey()
    key.set(secret.to_bytes(32, "big"), True)
    assert key.is_valid
    return key


def sha256(data):
    return hashlib.sha256(data).digest()


def build_vault_script(holder_pub, operator_pubs, cltv_height, preimage_hash):
    """Byte-identical to VaultDescriptor::witness_script in force_exit.rs."""
    return bytes(CScript([
        OP_IF,
        holder_pub,
        OP_CHECKSIGVERIFY,
        OP_2,
        operator_pubs[0],
        operator_pubs[1],
        operator_pubs[2],
        OP_3,
        OP_CHECKMULTISIG,
        OP_ELSE,
        bn2vch(cltv_height),
        OP_CHECKLOCKTIMEVERIFY,
        OP_DROP,
        OP_SHA256,
        preimage_hash,
        OP_EQUALVERIFY,
        holder_pub,
        OP_CHECKSIG,
        OP_ENDIF,
    ]))


def sign_bip143(tx, in_idx, witness_script, amount_sats, key):
    sighash = SegwitV0SignatureHash(witness_script, tx, in_idx, SIGHASH_ALL, amount_sats)
    return key.sign_ecdsa(sighash, True, True) + bytes([SIGHASH_ALL]), sighash


class OmniForceExitDrillTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-txindex=1"], ["-txindex=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # -- helpers -----------------------------------------------------

    def mine(self, n_blocks, address):
        blocks = self.nodes[0].generatetoaddress(n_blocks, address, invalid_call=False)
        if self.nodes[1].running:
            self.sync_all()
        return blocks

    def advance_to_height(self, target, address):
        while True:
            tip = self.nodes[0].getblockcount()
            if tip >= target:
                return tip
            self.mine(min(200, target - tip), address)

    def assert_utxo(self, txid, vout, expected_sats, expected_scriptpubkey):
        out = self.nodes[0].gettxout(txid, vout)
        assert out is not None, f"UTXO {txid}:{vout} missing (expected {expected_sats} sats)"
        assert_equal(int(Decimal(str(out["value"])) * COIN), expected_sats)
        assert_equal(out["scriptPubKey"]["hex"], bytes(expected_scriptpubkey).hex())
        return out

    def mempool_accepted(self, tx):
        tx.rehash()
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        return res["allowed"], res.get("reject-reason", "")

    def assert_mempool_reject(self, tx, what):
        allowed, reason = self.mempool_accepted(tx)
        self.log.info(f"negative check [{what}]: allowed={allowed} reason={reason!r}")
        assert not allowed, f"{what} must be rejected by the mempool, was accepted"

    # -- vault / spend construction ----------------------------------

    def make_vault(self, idx, denom, holder_pub, operator_pubs, cltv_height):
        preimage = sha256(b"306-regtest-drill/preimage/" + str(idx).encode())
        nullifier = sha256(b"306-regtest-drill/nullifier/" + str(idx).encode())
        witness_script = build_vault_script(
            holder_pub, operator_pubs, cltv_height, sha256(preimage)
        )
        return {
            "index": idx,
            "denom": denom,
            "witness_script": witness_script,
            "scriptpubkey": bytes(script_to_p2wsh_script(witness_script)),
            "preimage": preimage,
            "nullifier": nullifier,
            "cltv_height": cltv_height,
        }

    def make_exit_tx(self, vault, funding_txid, vout, dest_script, anchor_script,
                     holder_key, preimage=None):
        """Holder-only ELSE-branch exit, mirroring build_unilateral_exit."""
        payout = vault["denom"] - EXIT_FEE_SATS - CPFP_ANCHOR_SATS
        assert payout > 0
        tx = CTransaction()
        tx.nLockTime = vault["cltv_height"]
        tx.vin = [CTxIn(COutPoint(int(funding_txid, 16), vout), b"", SEQUENCE_NOT_FINAL)]
        tx.vout = [
            CTxOut(payout, dest_script),
            CTxOut(0, CScript([OP_RETURN, EXIT_MARKER + vault["nullifier"]])),
            CTxOut(CPFP_ANCHOR_SATS, anchor_script),
        ]
        tx.wit.vtxinwit = [CTxInWitness()]
        sig, sighash = sign_bip143(
            tx, 0, vault["witness_script"], vault["denom"], holder_key
        )
        # Offline self-check: real ECDSA over the BIP143 digest.
        pub = ECPubKey()
        pub.set(holder_key.get_pubkey().get_bytes())
        assert pub.verify_ecdsa(sig[:-1], sighash), "holder ECDSA self-check failed"
        tx.wit.vtxinwit[0].scriptWitness.stack = [
            sig,
            vault["preimage"] if preimage is None else preimage,
            b"",
            vault["witness_script"],
        ]
        tx.rehash()
        return tx

    def make_coop_tx(self, vault, funding_txid, vout, dest_script,
                     holder_key, operator_keys, n_operator_sigs):
        """IF-branch spend: holder CHECKSIGVERIFY + 2-of-3 CHECKMULTISIG."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(funding_txid, 16), vout), b"")]
        tx.vout = [CTxOut(vault["denom"] - EXIT_FEE_SATS, dest_script)]
        tx.wit.vtxinwit = [CTxInWitness()]
        op_sigs = [
            sign_bip143(tx, 0, vault["witness_script"], vault["denom"], k)[0]
            for k in operator_keys[:n_operator_sigs]
        ]
        holder_sig = sign_bip143(
            tx, 0, vault["witness_script"], vault["denom"], holder_key
        )[0]
        tx.wit.vtxinwit[0].scriptWitness.stack = (
            [b""] + op_sigs + [holder_sig, b"\x01", vault["witness_script"]]
        )
        tx.rehash()
        return tx

    # -- the drill -----------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w0", descriptors=True)
        wallet = node.get_wallet_rpc("w0")

        miner_addr = wallet.getnewaddress()
        self.mine(110, miner_addr)
        assert_equal(wallet.getbalance() >= 50, True)

        # Synthetic regtest-only keys. Holder and operator keys are
        # never imported into any wallet; signing happens in this
        # test process and only finished transactions touch the node.
        holder_key = synthetic_eckey(b"306-regtest-drill/holder")
        operator_keys = [
            synthetic_eckey(b"306-regtest-drill/operator-1"),
            synthetic_eckey(b"306-regtest-drill/operator-2"),
            synthetic_eckey(b"306-regtest-drill/operator-3"),
        ]
        dest_key = synthetic_eckey(b"306-regtest-drill/holder-dest")
        anchor_key = synthetic_eckey(b"306-regtest-drill/holder-anchor")
        dest_script = bytes(key_to_p2wpkh_script(dest_key.get_pubkey().get_bytes()))
        anchor_script = bytes(key_to_p2wpkh_script(anchor_key.get_pubkey().get_bytes()))
        holder_pub = holder_key.get_pubkey().get_bytes()
        operator_pubs = [k.get_pubkey().get_bytes() for k in operator_keys]

        # (a) Direct-to-vault peg-in through the node. The funding
        # block height is predictable (next block mined), so the
        # CLTV operand can be baked into the vault scripts now.
        funding_height = node.getblockcount() + 1
        cltv_height = funding_height + CLTV_INITIAL_DELAY
        vaults = [
            self.make_vault(i, d, holder_pub, operator_pubs, cltv_height)
            for i, d in enumerate(DENOMINATIONS)
        ]
        for v in vaults:
            self.log.info(
                f"vault[{v['index']}] denom={v['denom']} sats "
                f"scriptPubKey={v['scriptpubkey'].hex()} "
                f"witness_script_len={len(v['witness_script'])}"
            )

        fund_tx = CTransaction()
        fund_tx.vout = [CTxOut(v["denom"], v["scriptpubkey"]) for v in vaults]
        funded = wallet.fundrawtransaction(fund_tx.serialize().hex())
        signed_fund = wallet.signrawtransactionwithwallet(funded["hex"])
        assert_equal(signed_fund["complete"], True)
        funding_txid = node.sendrawtransaction(signed_fund["hex"])
        self.mine(1, miner_addr)
        assert_equal(node.getblockcount(), funding_height)
        fund_raw = node.getrawtransaction(funding_txid, True)
        assert_equal(node.getblock(fund_raw["blockhash"])["height"], funding_height)
        # Discover each vault's vout by its scriptPubKey rather than
        # assuming fundrawtransaction kept our output order.
        for v in vaults:
            v["vout"] = next(
                o["n"] for o in fund_raw["vout"]
                if o["scriptPubKey"]["hex"] == v["scriptpubkey"].hex()
            )
            self.assert_utxo(funding_txid, v["vout"], v["denom"], v["scriptpubkey"])
        self.log.info(
            f"funding txid={funding_txid} height={funding_height} "
            f"cltv_height={cltv_height} denominations={DENOMINATIONS}"
        )

        coop_vault, exit_vaults = vaults[0], vaults[1:]

        # Negative: unilateral exit before CLTV maturity (correct
        # holder signature and preimage, immature locktime).
        early_exit = self.make_exit_tx(
            exit_vaults[0], funding_txid, exit_vaults[0]["vout"],
            dest_script, anchor_script, holder_key,
        )
        self.assert_mempool_reject(early_exit, "exit before CLTV")

        # Negative: cooperative branch with only 1-of-3 operators
        # (holder-mandatory 2-of-3 quorum must fail).
        underquorum = self.make_coop_tx(
            exit_vaults[1], funding_txid, exit_vaults[1]["vout"], dest_script,
            holder_key, operator_keys, n_operator_sigs=1,
        )
        self.assert_mempool_reject(underquorum, "cooperative with 1-of-3 operators")

        # Negative: operator-only attempt (2 operator sigs, no holder
        # sig) must fail at the holder CHECKSIGVERIFY.
        op_only = CTransaction()
        op_only.vin = [CTxIn(COutPoint(int(funding_txid, 16), exit_vaults[1]["vout"]), b"")]
        op_only.vout = [CTxOut(exit_vaults[1]["denom"] - EXIT_FEE_SATS, dest_script)]
        op_only.wit.vtxinwit = [CTxInWitness()]
        op_only.wit.vtxinwit[0].scriptWitness.stack = [b""] + [
            sign_bip143(op_only, 0, exit_vaults[1]["witness_script"],
                        exit_vaults[1]["denom"], k)[0]
            for k in operator_keys[:2]
        ] + [b"\x01", exit_vaults[1]["witness_script"]]
        op_only.rehash()
        self.assert_mempool_reject(op_only, "operator-only sweep")

        # Positive control while operators live: the 10_000-sat vault
        # spends cooperatively (holder + 2-of-3 operators). This
        # proves the IF branch is real before the drill kills it.
        coop_tx = self.make_coop_tx(
            coop_vault, funding_txid, coop_vault["vout"], dest_script,
            holder_key, operator_keys, n_operator_sigs=2,
        )
        coop_txid = node.sendrawtransaction(coop_tx.serialize().hex())
        assert_equal(coop_txid, coop_tx.hash)
        self.mine(1, miner_addr)
        coop_height = node.getblockcount()
        assert node.gettxout(funding_txid, coop_vault["vout"]) is None, \
            "coop vault UTXO must be spent"
        self.assert_utxo(coop_txid, 0, coop_vault["denom"] - EXIT_FEE_SATS, dest_script)
        self.log.info(f"cooperative spend txid={coop_txid} height={coop_height}")

        # (b) Kill every operator-side process: stop the operator
        # node and delete the operator key material. From here the
        # cooperative branch cannot be satisfied by anyone.
        self.stop_node(1)
        del operator_keys
        self.log.info("operators killed: node1 stopped, operator keys deleted")

        # Advance past the CLTV maturity height (the real 26,208
        # block delay). One extra block so exit locktimes are final
        # for the next mined block.
        self.advance_to_height(cltv_height + 1, miner_addr)
        self.log.info(f"advanced to tip={node.getblockcount()} (cltv={cltv_height})")

        results = []
        for offset, vault in enumerate(exit_vaults):
            vout = vault["vout"]

            # Negative (first exit only): wrong preimage must fail
            # the SHA256 EQUALVERIFY in the ELSE branch.
            if offset == 0:
                bad_exit = self.make_exit_tx(
                    vault, funding_txid, vout, dest_script, anchor_script,
                    holder_key, preimage=b"\x00" * 32,
                )
                self.assert_mempool_reject(bad_exit, "exit with wrong preimage")

            # (c) Holder-only exit: signed with the holder key alone,
            # broadcast through node0, mined by node0. No operator
            # key, signature, or process participates.
            exit_tx = self.make_exit_tx(
                vault, funding_txid, vout, dest_script, anchor_script, holder_key
            )
            exit_txid = node.sendrawtransaction(exit_tx.serialize().hex())
            assert_equal(exit_txid, exit_tx.hash)
            self.mine(1, miner_addr)
            exit_height = node.getblockcount()

            # (d) Exact balance assertions at the holder destination.
            expected_payout = vault["denom"] - EXIT_FEE_SATS - CPFP_ANCHOR_SATS
            assert node.gettxout(funding_txid, vout) is None, "vault UTXO must be spent"
            self.assert_utxo(exit_txid, 0, expected_payout, dest_script)
            self.assert_utxo(exit_txid, 2, CPFP_ANCHOR_SATS, anchor_script)
            opreturn_hex = node.getrawtransaction(exit_txid, True)["vout"][1][
                "scriptPubKey"]["hex"]
            assert_equal(
                opreturn_hex, "6a24" + EXIT_MARKER.hex() + vault["nullifier"].hex()
            )
            # Replaying the confirmed exit must be refused (spent input).
            self.assert_mempool_reject(exit_tx, "replayed confirmed exit")
            results.append((vault["denom"], exit_txid, exit_height, expected_payout))
            self.log.info(
                f"FORCE-EXIT denom={vault['denom']} txid={exit_txid} "
                f"height={exit_height} payout_sats={expected_payout} "
                f"fee_sats={EXIT_FEE_SATS} anchor_sats={CPFP_ANCHOR_SATS}"
            )

        # Final summary for the drill report (also in the test log).
        summary = "; ".join(
            f"denom={d} exit_txid={t} mined_height={h} payout_sats={p}"
            for d, t, h, p in results
        )
        self.log.info(
            f"DEATH DRILL COMPLETE funding_txid={funding_txid} "
            f"funding_height={funding_height} cltv_height={cltv_height} | {summary}"
        )


if __name__ == "__main__":
    OmniForceExitDrillTest().main()
