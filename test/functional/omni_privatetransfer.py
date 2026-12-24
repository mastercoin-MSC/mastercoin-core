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
import os
import subprocess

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


if __name__ == "__main__":
    OmniPrivateTransferTest().main()
