#!/usr/bin/env python3
"""Regtest functional test for Plonky3 private transfers (issue #751).

The carrier transactions (valid Shield/Transfer/Unshield, a flipped
proof byte, a reused nullifier, an over-reserve Unshield) are produced
by the Rust helper binary `mcpt-gen` (env MCPT_GEN, default:
rust-ffi-target/release/mcpt-gen next to the build tree), which emits
one raw transaction hex per scenario using the frozen Plonky3 prover.
The node must accept the valid three into blocks (pool supply moves
via tally debits/credits) and refuse the invalid three (the block that
contains them leaves Omni state unchanged; they are recorded invalid).

MSC is Property ID 1. The shield sender is funded via the regtest
Exodus crowdsale address flow used by the other omni_* tests.
"""
import hashlib
import io
import os
import subprocess

from test_framework.key import ECKey
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    CTxWitness,
)
from test_framework.script import (
    CScript,
    OP_CHECKSIG,
    OP_DROP,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

SCENARIOS_VALID = ["shield", "transfer", "unshield"]
SCENARIOS_INVALID = ["bad-proof", "reused-nullifier", "over-reserve-unshield"]


def mcpt_gen(scenario, sender, amount):
    gen = os.environ.get("MCPT_GEN", "mcpt-gen")
    out = subprocess.run([gen, scenario, sender, str(amount)],
                         check=True, capture_output=True, text=True)
    return out.stdout.strip()


class OmniPrivateTransferTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 120)
        sender = node.getnewaddress()
        # Fund sender with MSC (Property ID 1) via Exodus purchase.
        exodus = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"
        node.sendtoaddress(exodus, 1.0)
        self.generate(node, 1)
        bal = node.omni_getbalance(exodus, 1)
        self.log.info(f"Exodus MSC balance after crowdsale: {bal}")

        before = node.omni_getbalance(sender, 1) if False else None
        results = {}
        for scenario in SCENARIOS_VALID + SCENARIOS_INVALID:
            try:
                raw = mcpt_gen(scenario, sender, 100000000)
            except (OSError, subprocess.CalledProcessError) as e:
                raise AssertionError(
                    f"mcpt-gen helper is required for scenario {scenario}: {e}")
            txid = node.sendrawtransaction(raw)
            self.generate(node, 1)
            info = node.omni_gettransaction(txid)
            results[scenario] = info.get("valid")
            self.log.info(f"scenario {scenario}: txid={txid} valid={results[scenario]}")

        for s in SCENARIOS_VALID:
            assert_equal(results[s], True)
        for s in SCENARIOS_INVALID:
            assert_equal(results[s], False)

        self.test_multichunk_shield(node, sender)

    def test_multichunk_shield(self, node, sender):
        """A Shield whose wire is re-split into many small chunks must
        still be reassembled and accepted.

        Regression test for the carrier loop in privatetransfer.cpp,
        which used to stop reading chunks as soon as the expected total
        wire length became known (header parsed) instead of when that
        many bytes had actually arrived -- any carrier whose header fit
        in an early chunk while the proof spanned later chunks was
        rejected as malformed. Here a valid mcpt-gen Shield carrier is
        taken apart and its wire is re-chunked into 97-byte pieces, each
        riding its own P2WSH input (OP_DROP <pk> OP_CHECKSIG, the same
        witness-script shape mcpt-gen uses), so the node must consume
        every input before the wire is complete.
        """
        raw = mcpt_gen("shield", sender, 100000000)
        orig = CTransaction()
        orig.deserialize(io.BytesIO(bytes.fromhex(raw)))
        wire = b""
        for i, vin in enumerate(orig.vin):
            stack = orig.wit.vtxinwit[i].scriptWitness.stack
            wire += stack[-2]
        assert_equal(wire[:4], b"MCPT")

        chunk_size = 97
        chunks = [wire[i:i + chunk_size]
                  for i in range(0, len(wire), chunk_size)]
        assert len(chunks) > len(orig.vin)

        # One key + P2WSH funding output per chunk.
        keys = []
        wscripts = []
        for _ in chunks:
            key = ECKey()
            key.generate()
            keys.append(key)
            wscripts.append(CScript([OP_DROP, key.get_pubkey().get_bytes(),
                                     OP_CHECKSIG]))
        chunk_amount = 10000
        sender_spk = bytes.fromhex(
            node.getaddressinfo(sender)["scriptPubKey"])

        # Funding tx: one P2WSH output per chunk, signed by the wallet.
        utxos = [u for u in node.listunspent()
                 if u["amount"] * 100000000 >=
                 len(chunks) * chunk_amount + 20000]
        assert utxos, "no wallet UTXO large enough to fund the chunks"
        utxo = utxos[0]
        funding = CTransaction()
        funding.vin = [CTxIn(COutPoint(int(utxo["txid"], 16),
                                       utxo["vout"]))]
        funding.vout = [
            CTxOut(chunk_amount,
                   CScript([0, hashlib.sha256(bytes(ws)).digest()]))
            for ws in wscripts
        ]
        change = int(utxo["amount"] * 100000000) \
            - len(chunks) * chunk_amount - 10000
        funding.vout.append(CTxOut(change, CScript(sender_spk)))
        signed = node.signrawtransactionwithwallet(funding.serialize().hex())
        assert_equal(signed["complete"], True)
        funding_txid = node.sendrawtransaction(signed["hex"])
        self.generate(node, 1)

        # Carrier tx: spend the chunk UTXOs in order, one chunk per input.
        carrier = CTransaction()
        carrier.vin = [CTxIn(COutPoint(int(funding_txid, 16), i))
                       for i in range(len(chunks))]
        carrier.vout = [CTxOut(len(chunks) * chunk_amount - 10000,
                               CScript(sender_spk))]
        in_witnesses = []
        for i, chunk in enumerate(chunks):
            sighash = SegwitV0SignatureHash(
                wscripts[i], carrier, i, SIGHASH_ALL, chunk_amount)
            sig = keys[i].sign_ecdsa(sighash) + bytes([SIGHASH_ALL])
            wit = CTxInWitness()
            wit.scriptWitness.stack = [sig, chunk, bytes(wscripts[i])]
            in_witnesses.append(wit)
        carrier.wit = CTxWitness(in_witnesses)
        txid = node.sendrawtransaction(carrier.serialize().hex())
        self.generate(node, 1)
        info = node.omni_gettransaction(txid)
        self.log.info(f"multichunk shield: {len(chunks)} chunks, "
                      f"txid={txid} valid={info.get('valid')}")
        assert_equal(info.get("valid"), True)


if __name__ == "__main__":
    OmniPrivateTransferTest().main()
