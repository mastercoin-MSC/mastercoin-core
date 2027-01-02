#!/usr/bin/env python3
# Copyright (c) 2017-2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test client expiry."""

import re
import signal

from test_framework.omni_rawtx import OmniRawWallet
from test_framework.test_framework import BitcoinTestFramework

class OmniClientExpiry(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-omnialertallowsender=any']]

    def run_test(self):
        self.log.info("test client expiry")

        node = self.nodes[0]
        wallet = OmniRawWallet(self)

        # Preparing some mature Bitcoins
        coinbase_address = wallet.new_address()
        wallet.mine(node, 101, coinbase_address)

        # Obtaining a master address to work with
        address = wallet.new_address()

        # Funding the address with some testnet BTC for fees
        wallet.send_btc(node, coinbase_address, {address: 20})
        wallet.mine(node, 1, coinbase_address)

        # Sending an alert with client expiry version of 999999999
        wallet.send_alert(node, address, 3, 999999999, "Client version out of date test.")

        # Mining a block confirms the expiry alert and triggers an automatic client abort.
        # Note: MayAbortNode removes MP_persist before Core's final ChainStateFlushed callback,
        # which can raise filesystem_error (SIGABRT) on frozen persistence.cpp:459; accept both
        # EXIT_FAILURE (1) and -SIGABRT while strictly asserting the expiry abort message.
        self.generatetoaddress(node, 1, coinbase_address, sync_fun=self.no_op)
        node.wait_until_stopped(
            expected_ret_code=(1, -signal.SIGABRT),
            expected_stderr=re.compile(
                r"Client upgrade is required!\s+Shutting down due to unsupported consensus state!"
            ),
        )

if __name__ == '__main__':
    OmniClientExpiry(__file__).main()
