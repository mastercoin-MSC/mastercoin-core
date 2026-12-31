#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regtest check of contrib/mastercoin/capture-consensus-checkpoints.py (#448).

1. log mode: a node started with -omnishowblockconsensushash=<h> logs
   "Consensus hash for block <h>: <hash>"; the tool's table must match the
   omni_getcurrentconsensushash value read while the node was at <h>.
2. follow mode: the tool polls the node over RPC while blocks are generated
   and must capture the same hashes at the requested heights.
3. A requested height that was never logged is reported missing (exit 1).
"""

import json
import os
import subprocess
import sys
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class OmniCaptureCheckpoints(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-omnishowblockconsensushash=120",
            "-omnishowblockconsensushash=125",
        ]]

    def run_test(self):
        node = self.nodes[0]
        script = os.path.join(self.config["environment"]["SRCDIR"], "contrib", "mastercoin",
                              "capture-consensus-checkpoints.py")
        node.createwallet(wallet_name="w0", descriptors=True)
        addr = node.getnewaddress()

        seen = {}
        self.generatetoaddress(node, 119, addr)
        for h in range(120, 126):
            self.generatetoaddress(node, 1, addr)
            ch = node.omni_getcurrentconsensushash()
            assert_equal(ch["block"], h)
            seen[h] = ch

        outdir = self.options.tmpdir
        md = os.path.join(outdir, "ckpt-log.md")
        js = os.path.join(outdir, "ckpt-log.json")
        debug_log = os.path.join(node.chain_path, "omnicore.log")  # Omni writes its consensus-hash lines here
        # test_runner.py fails a test that writes anything to stderr, so keep the
        # tool's progress lines out of this process's stderr.
        rc = subprocess.run([sys.executable, script, "log", "--debug-log", debug_log,
                             "--heights", "120,125", "--markdown", md, "--json", js],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode
        assert_equal(rc, 0)
        with open(js, encoding="utf-8") as fh:
            res = json.load(fh)["results"]
        for h in (120, 125):
            assert_equal(res[str(h)]["consensushash"], seen[h]["consensushash"])

        rc = subprocess.run([sys.executable, script, "log", "--debug-log", debug_log,
                             "--heights", "121", "--markdown", md],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode
        assert_equal(rc, 1)

        # follow mode: capture heights 130 and 133 while blocks are mined.
        cookie = os.path.join(node.chain_path, ".cookie")
        from urllib.parse import urlparse
        parsed = urlparse(node.url)
        base = f"http://{parsed.hostname}:{parsed.port}"
        js2 = os.path.join(outdir, "ckpt-follow.json")
        proc = subprocess.Popen([sys.executable, script, "follow", "--rpc-url", base,
                                 "--cookie", cookie, "--heights", "130,133", "--balances", "1",
                                 "--poll", "0.05", "--timeout", "120",
                                 "--markdown", os.path.join(outdir, "ckpt-follow.md"), "--json", js2],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(1)
        for _ in range(10):
            self.generatetoaddress(node, 1, addr, sync_fun=self.no_op)
            h = node.omni_getcurrentconsensushash()
            seen[h["block"]] = h
            time.sleep(0.4)
        assert_equal(proc.wait(timeout=150), 0)
        with open(js2, encoding="utf-8") as fh:
            res2 = json.load(fh)["results"]
        for h in (130, 133):
            assert_equal(res2[str(h)]["status"], "captured")
            assert_equal(res2[str(h)]["consensushash"], seen[h]["consensushash"])
            assert_equal(res2[str(h)]["blockhash"], seen[h]["blockhash"])


if __name__ == "__main__":
    OmniCaptureCheckpoints().main()
