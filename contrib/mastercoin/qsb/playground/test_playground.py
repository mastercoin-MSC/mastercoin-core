#!/usr/bin/env python3
"""Unit tests for the PQB signet playground helpers. No node, no network.

  python3 -m unittest contrib/mastercoin/qsb/playground/test_playground.py -v
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import esplora_sync  # noqa: E402
import faucet  # noqa: E402

SCRIPT = HERE / "signet_up.sh"
PUB = "02" + "11" * 32


class FakeNode:
    def __init__(self, chain="signet", valid=True, fail_pay=False):
        self.chain, self.valid, self.fail_pay = chain, valid, fail_pay
        self.calls = []

    def runner(self, argv):
        self.calls.append(argv)
        if "getblockchaininfo" in argv:
            return json.dumps({"chain": self.chain, "blocks": 120})
        if "validateaddress" in argv:
            return json.dumps({"isvalid": self.valid})
        if "sendmany" in argv:
            if self.fail_pay:
                raise faucet.FaucetError(502, "node error: insufficient funds")
            return "ab" * 32
        raise AssertionError(argv)


def make_faucet(node, clock=None, cap="1.0"):
    n = faucet.Node("mastercoin-cli -datadir=/x", "faucet", runner=node.runner)
    lim = faucet.RateLimiter(3600, cap, clock=clock or (lambda: 1000.0))
    return faucet.Faucet(n, lim, "0.003", "0.0005")


A1 = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
A2 = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"


class FaucetTests(unittest.TestCase):
    def test_address_shapes(self):
        self.assertTrue(faucet.is_plausible_address(A1))
        self.assertFalse(faucet.is_plausible_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"))  # mainnet
        self.assertFalse(faucet.is_plausible_address("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"))
        self.assertFalse(faucet.is_plausible_address("tb1q; rm -rf /"))
        self.assertFalse(faucet.is_plausible_address(None))

    def test_claim_pays_and_helper_output(self):
        node = FakeNode()
        res = make_faucet(node).claim(A1, A2, "1.2.3.4")
        self.assertEqual(res["outputs"], {A1: "0.003", A2: "0.0005"})
        send = [c for c in node.calls if "sendmany" in c][0]
        self.assertIn("-rpcwallet=faucet", send)
        self.assertEqual(json.loads(send[-1]), {A1: "0.003", A2: "0.0005"})

    def test_rate_limit_per_address_and_ip(self):
        f = make_faucet(FakeNode())
        f.claim(A1, None, "1.2.3.4")
        with self.assertRaises(faucet.FaucetError) as e:
            f.claim(A1, None, "5.6.7.8")
        self.assertEqual(e.exception.status, 429)
        with self.assertRaises(faucet.FaucetError):
            f.claim(A2, None, "1.2.3.4")

    def test_window_expires(self):
        now = [1000.0]
        f = make_faucet(FakeNode(), clock=lambda: now[0])
        f.claim(A1, None, "ip")
        now[0] += 3601
        f.claim(A1, None, "ip")

    def test_daily_cap(self):
        f = make_faucet(FakeNode(), cap="0.004")
        f.claim(A1, None, "a")
        with self.assertRaises(faucet.FaucetError) as e:
            f.claim(A2, None, "b")
        self.assertIn("cap", e.exception.message)

    def test_failed_payment_releases_reservation(self):
        node = FakeNode(fail_pay=True)
        f = make_faucet(node)
        with self.assertRaises(faucet.FaucetError):
            f.claim(A1, None, "ip")
        node.fail_pay = False
        f.claim(A1, None, "ip")

    def test_invalid_on_node_rejected(self):
        with self.assertRaises(faucet.FaucetError) as e:
            make_faucet(FakeNode(valid=False)).claim(A1)
        self.assertEqual(e.exception.status, 400)

    def test_same_helper_rejected(self):
        with self.assertRaises(faucet.FaucetError):
            make_faucet(FakeNode()).claim(A1, A1)

    def test_refuses_non_signet(self):
        with self.assertRaises(SystemExit):
            make_faucet(FakeNode(chain="main")).assert_signet()

    def test_key_rpcs_refused(self):
        n = faucet.Node("cli", runner=lambda argv: "")
        for rpc in ("dumpprivkey", "dumpwallet", "listdescriptors"):
            with self.assertRaises(faucet.FaucetError):
                n.call(rpc)

    def test_state_persists(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "state.json")
            lim = faucet.RateLimiter(3600, "1", p, clock=lambda: 50.0)
            lim.check_and_reserve(["addr:x"], Decimal("0.1"))
            again = faucet.RateLimiter(3600, "1", p, clock=lambda: 60.0)
            with self.assertRaises(faucet.FaucetError):
                again.check_and_reserve(["addr:x"], Decimal("0.1"))


class FakeChain:
    def __init__(self, hashes):
        self.hashes = hashes  # height -> hash

    def fetch(self, url, data=None, timeout=60):
        if url.endswith("/blocks/tip/height"):
            return str(max(self.hashes)).encode()
        m = re.search(r"/block-height/(\d+)$", url)
        if m:
            return self.hashes[int(m.group(1))].encode()
        m = re.search(r"/block/(\w+)/raw$", url)
        if m:
            return bytes.fromhex("00" * 4) + m.group(1).encode()
        if url.endswith("/tx"):
            return b"txid-" + data[:4]
        raise AssertionError(url)


class FakeLocal:
    def __init__(self, hashes, reject_at=None):
        self.hashes = dict(hashes)
        self.reject_at = reject_at
        self.submitted = []

    def runner(self, argv, stdin=None):
        if "getblockchaininfo" in argv:
            return json.dumps({"chain": "signet"})
        if "getblockcount" in argv:
            return str(max(self.hashes))
        if "getblockhash" in argv:
            return self.hashes[int(argv[-1])]
        if "submitblock" in argv:
            h = max(self.hashes) + 1
            if h == self.reject_at:
                return "bad-signet-blksig"
            self.submitted.append(stdin.strip())
            self.hashes[h] = "h%d" % h
            return ""
        if "gettransaction" in argv:
            return json.dumps({"hex": "deadbeef"})
        raise AssertionError(argv)


class SyncTests(unittest.TestCase):
    def setUp(self):
        self.remote = {i: "h%d" % i for i in range(0, 6)}

    def test_sync_submits_missing_blocks_in_order(self):
        local = FakeLocal({0: "h0", 1: "h1"})
        api = esplora_sync.Api("https://x/api/", fetch=FakeChain(self.remote).fetch)
        n = esplora_sync.sync_once(api, esplora_sync.LocalNode("cli", runner=local.runner), log=lambda *_: None)
        self.assertEqual(n, 4)
        self.assertEqual(len(local.submitted), 4)

    def test_divergence_stops(self):
        local = FakeLocal({0: "h0", 1: "OTHER"})
        api = esplora_sync.Api("https://x", fetch=FakeChain(self.remote).fetch)
        with self.assertRaises(esplora_sync.SyncError):
            esplora_sync.sync_once(api, esplora_sync.LocalNode("cli", runner=local.runner))

    def test_rejected_block_stops(self):
        local = FakeLocal({0: "h0"}, reject_at=3)
        api = esplora_sync.Api("https://x", fetch=FakeChain(self.remote).fetch)
        with self.assertRaises(esplora_sync.SyncError) as e:
            esplora_sync.sync_once(api, esplora_sync.LocalNode("cli", runner=local.runner))
        self.assertIn("bad-signet-blksig", str(e.exception))

    def test_push_tx_posts_hex(self):
        api = esplora_sync.Api("https://x", fetch=FakeChain(self.remote).fetch)
        self.assertEqual(api.push_tx("abcd\n"), "txid-abcd")

    def test_wallet_tx_hex(self):
        node = esplora_sync.LocalNode("cli", runner=FakeLocal({0: "h0"}).runner)
        self.assertEqual(node.wallet_tx_hex("aa", "pqb"), "deadbeef")


def run_script(*args, env=None):
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=e, timeout=30)


class ScriptTests(unittest.TestCase):
    def test_syntax(self):
        self.assertEqual(subprocess.run(["bash", "-n", str(SCRIPT)]).returncode, 0)

    def test_challenge_from_pubkey(self):
        r = run_script("challenge-from-pubkey", PUB)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "5121" + PUB + "51ae")

    def test_challenge_rejects_non_pubkey(self):
        self.assertNotEqual(run_script("challenge-from-pubkey", "04" + "11" * 64).returncode, 0)
        self.assertNotEqual(run_script("challenge-from-pubkey", "zz").returncode, 0)

    def test_network_magic_matches_reference(self):
        # sha256d(compact_size || challenge)[:4]
        import hashlib
        c = bytes.fromhex("5121" + PUB + "51ae")
        want = hashlib.sha256(hashlib.sha256(bytes([len(c)]) + c).digest()).digest()[:4].hex()
        r = run_script("network-magic", c.hex())
        self.assertEqual(r.stdout.strip(), want)

    def test_refuses_mainnet(self):
        with tempfile.TemporaryDirectory() as d:
            env = {"PG_HOME": d, "BIN_DIR": d}
            self.assertNotEqual(run_script("start", env={**env, "PG_NETWORK": "main"}).returncode, 0)
            r = run_script("start", "-chain=main", env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("signet only", r.stderr)
            self.assertNotEqual(run_script("start", "-testnet", env=env).returncode, 0)
            self.assertEqual(os.listdir(d), [])

    def test_never_exports_keys(self):
        src = SCRIPT.read_text()
        code = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
        # The only place key RPC names may appear is the deny list.
        for rpc in ("dumpprivkey", "dumpwallet", "listdescriptors", "importprivkey", "backupwallet"):
            hits = [l for l in code.splitlines() if rpc in l]
            self.assertTrue(all("|" in l and "die" not in l for l in hits) or len(hits) == 1, (rpc, hits))
        self.assertNotIn("set -x", code)
        self.assertNotRegex(code, r"\bxtrace\b")


if __name__ == "__main__":
    unittest.main()
