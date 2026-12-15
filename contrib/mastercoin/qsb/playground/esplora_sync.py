#!/usr/bin/env python3
"""HTTPS-only bridge between a user's local node and the playground explorer API.

The playground signet is served over HTTPS (explorer API + faucet) and does not
require P2P. A user's own mastercoind keeps the QSB vault wallet and checks every
block itself; this tool only carries data:

  sync     download blocks from an esplora-compatible API (GET /blocks/tip/height,
           /block-height/:h, /block/:hash/raw) and hand them to the local node
           with submitblock. The node verifies the signet signature and every
           transaction, so the explorer cannot feed it fake blocks.
  push-tx  broadcast a raw transaction via POST /tx (by hex, or by wallet txid).
  tip      print the explorer's tip height and hash.

  python3 esplora_sync.py --api https://<EXPLORER_API> --cli "src/mastercoin-cli -signet ..." sync --follow
  python3 esplora_sync.py --api https://<EXPLORER_API> --cli "..." push-tx --txid <TXID> --rpcwallet pqb

Signet only: the local node must report chain "signet".
"""

import argparse
import json
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request

USER_AGENT = "mastercoin-pqb-playground/1"


class SyncError(Exception):
    pass


def http(url, data=None, timeout=60):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT})
    if data is not None:
        req.add_header("Content-Type", "text/plain")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")[:300]
        raise SyncError(f"{url}: HTTP {e.code}: {body}") from None


class Api:
    def __init__(self, base, fetch=http):
        self.base = base.rstrip("/")
        self.fetch = fetch

    def tip_height(self):
        return int(self.fetch(f"{self.base}/blocks/tip/height").decode().strip())

    def hash_at(self, h):
        return self.fetch(f"{self.base}/block-height/{h}").decode().strip()

    def raw_block_hex(self, block_hash):
        return self.fetch(f"{self.base}/block/{block_hash}/raw").hex()

    def push_tx(self, raw_hex):
        return self.fetch(f"{self.base}/tx", data=raw_hex.strip().encode()).decode().strip()


class LocalNode:
    def __init__(self, cli, runner=None):
        self.base = shlex.split(cli)
        self.runner = runner or self._run

    @staticmethod
    def _run(argv, stdin=None):
        out = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=300)
        if out.returncode != 0:
            raise SyncError("node: " + (out.stderr.strip() or "error"))
        return out.stdout.strip()

    def call(self, *args, stdin=None):
        return self.runner(list(self.base) + list(args), stdin)

    def chain(self):
        return json.loads(self.call("getblockchaininfo"))["chain"]

    def height(self):
        return int(self.call("getblockcount"))

    def hash_at(self, h):
        return self.call("getblockhash", str(h))

    def submit(self, block_hex):
        # -stdin keeps large blocks off the command line.
        return self.call("-stdin", "submitblock", stdin=block_hex + "\n")

    def wallet_tx_hex(self, txid, wallet):
        args = ([f"-rpcwallet={wallet}"] if wallet else []) + ["gettransaction", txid]
        return json.loads(self.call(*args))["hex"]


def sync_once(api, node, log=print):
    """Bring the local node up to the explorer tip. Returns the number of blocks submitted."""
    tip = api.tip_height()
    local = node.height()
    if local > 0 and local <= tip:
        if api.hash_at(local) != node.hash_at(local):
            raise SyncError(f"local block at height {local} differs from the explorer; stop and compare before going on")
    submitted = 0
    for h in range(local + 1, tip + 1):
        bh = api.hash_at(h)
        res = node.submit(api.raw_block_hex(bh))
        if res not in ("", "null", "duplicate"):
            raise SyncError(f"node rejected block {h} ({bh}): {res}")
        submitted += 1
        if submitted % 100 == 0:
            log(f"synced to height {h}/{tip}")
    return submitted


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", required=True, help="esplora-compatible API base URL")
    p.add_argument("--cli", default="mastercoin-cli -signet", help="mastercoin-cli prefix for YOUR local node")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync")
    s.add_argument("--follow", action="store_true", help="keep polling for new blocks")
    s.add_argument("--interval", type=float, default=30.0)
    t = sub.add_parser("push-tx")
    t.add_argument("--hex", default=None)
    t.add_argument("--txid", default=None, help="take the raw hex from your wallet (gettransaction)")
    t.add_argument("--rpcwallet", default="")
    sub.add_parser("tip")
    args = p.parse_args(argv)

    api = Api(args.api)
    if args.cmd == "tip":
        h = api.tip_height()
        print(json.dumps({"height": h, "hash": api.hash_at(h)}))
        return
    node = LocalNode(args.cli)
    chain = node.chain()
    if chain != "signet":
        raise SystemExit(f"refusing: local node chain is {chain!r}, not 'signet'")
    try:
        if args.cmd == "sync":
            while True:
                n = sync_once(api, node)
                print(f"height {node.height()} (+{n})", file=sys.stderr)
                if not args.follow:
                    break
                time.sleep(args.interval)
        elif args.cmd == "push-tx":
            if bool(args.hex) == bool(args.txid):
                raise SystemExit("give exactly one of --hex or --txid")
            raw = args.hex or node.wallet_tx_hex(args.txid, args.rpcwallet)
            print(api.push_tx(raw))
    except SyncError as e:
        raise SystemExit(f"error: {e}")


if __name__ == "__main__":
    main()
