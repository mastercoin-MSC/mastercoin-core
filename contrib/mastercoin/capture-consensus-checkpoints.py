#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Capture omni_getcurrentconsensushash checkpoints for the release notes (#448).

omni_getcurrentconsensushash only reports the node's current Omni block, so a
checkpoint at a past height cannot be read back from a node that is already
past it. This tool therefore captures checkpoints in one of two ways:

  follow  Poll a node that is still syncing or replaying (for example a
          -startclean -omniforcefullreplay run). Each time the Omni block
          (omni_getinfo "block") lands exactly on a requested height, record
          omni_getcurrentconsensushash. Optionally also record
          omni_getmetadexhash and omni_getbalanceshash for given properties.
          A requested height the node jumps over between polls is reported as
          MISSED, never guessed.

  log     Parse an omnicore.log (or debug.log copy) written by a replay that was started with
          -omnishowblockconsensushash=<height> for each requested height (or
          -omnidebug=consensus_hash_every_block). Lines look like:
              Consensus hash for block 450000: <64 hex chars>
          The log has no block hash, so --rpc-url adds it with getblockhash.

By default the table also shows Omni Core 0.12.0.1's consensus hash at the
same height, taken only from omnicore-0.12.0.1-consensus-hashes.json (entries
that record their source), plus a match / MISMATCH column. A height with no
sourced Omni value shows "Omni value pending"; nothing is filled in. A
MISMATCH makes the exit status 1.

Output is a Markdown table (stdout or --markdown FILE) and optionally JSON
(--json FILE). Exit status is 0 only when every requested height was captured.

Read-only: the tool never stops, restarts or reconfigures a node.

Examples:
  # Follow a replay node, RPC credentials from its cookie file:
  contrib/mastercoin/capture-consensus-checkpoints.py follow \\
      --rpc-url http://127.0.0.1:8332 --cookie ~/.bitcoin/.cookie \\
      --heights 250000,500000,750000,980413 --balances 1,2,31 \\
      --markdown checkpoints.md --json checkpoints.json

  # Read checkpoints a finished replay logged:
  contrib/mastercoin/capture-consensus-checkpoints.py log \\
      --debug-log ~/.bitcoin/debug.log --heights 450000,980413
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Iterable, List, Optional

LOG_RE = re.compile(r"Consensus hash for block (\d+): ([0-9a-fA-F]{64})\b")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class RpcError(Exception):
    pass


class RpcClient:
    """Minimal JSON-RPC client with -rpcwait style retry on startup errors."""

    def __init__(self, url: str, user: Optional[str], password: Optional[str],
                 cookie: Optional[str], wait_seconds: float, timeout: float = 30.0):
        self.url = url
        self.user = user
        self.password = password
        self.cookie = cookie
        self.wait_seconds = wait_seconds
        self.timeout = timeout
        self._id = 0

    def _auth(self) -> Optional[str]:
        if self.cookie:
            # Cookie files are rewritten on every node start; re-read each call.
            with open(os.path.expanduser(self.cookie), "r", encoding="utf-8") as fh:
                token = fh.read().strip()
        elif self.user is not None:
            token = f"{self.user}:{self.password or ''}"
        else:
            return None
        return "Basic " + base64.b64encode(token.encode()).decode()

    def call(self, method: str, params: Optional[List[Any]] = None) -> Any:
        deadline = time.monotonic() + self.wait_seconds
        while True:
            try:
                return self._call_once(method, params or [])
            except RpcError as exc:
                # -28: RPC in warmup (loading blocks / verifying / replaying).
                retryable = exc.args and exc.args[0] == -28
                if not retryable or time.monotonic() >= deadline:
                    raise
            except (urllib.error.URLError, ConnectionError, FileNotFoundError, OSError) as exc:
                if isinstance(exc, urllib.error.HTTPError) and exc.code == 401:
                    raise RpcError("RPC authentication failed (401)") from exc
                if time.monotonic() >= deadline:
                    raise RpcError(f"RPC unreachable: {exc}") from exc
            time.sleep(1.0)

    def _call_once(self, method: str, params: List[Any]) -> Any:
        self._id += 1
        body = json.dumps({"jsonrpc": "1.0", "id": self._id, "method": method, "params": params}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        auth = self._auth()
        if auth:
            req.add_header("Authorization", auth)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            # Bitcoin Core returns JSON-RPC errors with HTTP 500.
            try:
                payload = json.loads(exc.read().decode())
            except Exception:
                raise
            if exc.code == 401:
                raise
        if payload.get("error"):
            err = payload["error"]
            raise RpcError(err.get("code"), f"{method}: {err.get('message')}")
        return payload["result"]


def parse_heights(heights: Optional[str], heights_file: Optional[str]) -> List[int]:
    values: List[int] = []
    if heights:
        values += [int(x) for x in re.split(r"[,\s]+", heights.strip()) if x]
    if heights_file:
        with open(heights_file, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if line:
                    values += [int(x) for x in re.split(r"[,\s]+", line) if x]
    if not values:
        raise SystemExit("error: no heights given (use --heights or --heights-file)")
    if any(v < 0 for v in values):
        raise SystemExit("error: heights must be non-negative")
    return sorted(set(values))


def parse_props(value: Optional[str]) -> List[int]:
    if not value:
        return []
    return [int(x) for x in re.split(r"[,\s]+", value.strip()) if x]


def parse_log(paths: Iterable[str]) -> Dict[int, Dict[str, Any]]:
    """Return {height: {consensushash, occurrences, conflict}} from debug logs."""
    found: Dict[int, Dict[str, Any]] = {}
    for path in paths:
        with open(os.path.expanduser(path), "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = LOG_RE.search(line)
                if not m:
                    continue
                height = int(m.group(1))
                digest = m.group(2).lower()
                rec = found.get(height)
                if rec is None:
                    found[height] = {"consensushash": digest, "occurrences": 1, "conflict": False}
                else:
                    rec["occurrences"] += 1
                    if rec["consensushash"] != digest:
                        # Same height logged with two different hashes (e.g. a
                        # reorg re-parsed the block, or two runs disagree).
                        rec["conflict"] = True
                        rec.setdefault("other_hashes", set()).add(digest)
    return found


def follow(rpc: RpcClient, heights: List[int], props: List[int], poll: float,
           timeout: Optional[float], log=sys.stderr) -> Dict[int, Dict[str, Any]]:
    results: Dict[int, Dict[str, Any]] = {}
    pending = list(heights)
    started = time.monotonic()
    last_report = 0.0
    while pending:
        info = rpc.call("omni_getinfo")
        omni_block = int(info["block"])
        # Heights strictly below the Omni block were passed without landing on
        # them at a poll; they cannot be recovered from this node.
        for h in list(pending):
            if h < omni_block:
                results[h] = {"status": "missed", "reason": f"Omni block {omni_block} already past {h}"}
                pending.remove(h)
        if not pending:
            break
        if pending[0] == omni_block:
            h = pending[0]
            ch = rpc.call("omni_getcurrentconsensushash")
            if int(ch["block"]) != h:
                # The node advanced between the two calls; treat as missed
                # unless it is still exactly at h on a re-read.
                if int(ch["block"]) > h:
                    results[h] = {"status": "missed", "reason": f"node advanced to {ch['block']} before capture"}
                    pending.remove(h)
                    continue
            else:
                rec: Dict[str, Any] = {
                    "status": "captured",
                    "blockhash": ch["blockhash"],
                    "consensushash": ch["consensushash"].lower(),
                    "source": "rpc-follow",
                }
                try:
                    rec["metadexhash"] = rpc.call("omni_getmetadexhash")["metadexhash"].lower()
                except RpcError:
                    pass
                if props:
                    bh = {}
                    for p in props:
                        bh[str(p)] = rpc.call("omni_getbalanceshash", [p])["balanceshash"].lower()
                    rec["balanceshash"] = bh
                # Re-check the Omni block did not move while hashes were read.
                after = int(rpc.call("omni_getinfo")["block"])
                if after != h:
                    results[h] = {"status": "missed", "reason": f"node advanced to {after} during capture"}
                else:
                    results[h] = rec
                    print(f"captured {h} {rec['consensushash']}", file=log)
                pending.remove(h)
                continue
        if timeout is not None and time.monotonic() - started > timeout:
            for h in pending:
                results[h] = {"status": "timeout", "reason": f"Omni block {omni_block} did not reach {h}"}
            break
        if time.monotonic() - last_report > 60:
            print(f"waiting: Omni block {omni_block}, next target {pending[0]}", file=log)
            last_report = time.monotonic()
        time.sleep(poll)
    return results


DEFAULT_OMNI_REFERENCE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     "omnicore-0.12.0.1-consensus-hashes.json")
OMNI_PENDING = "Omni value pending"


def load_omni_reference(path: Optional[str]) -> Dict[int, Dict[str, Any]]:
    """Load Omni Core 0.12.0.1 consensus hashes keyed by height.

    Only entries with a non-empty "source" are used; an entry without a
    recorded source is ignored so the table shows "Omni value pending".
    """
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    ref: Dict[int, Dict[str, Any]] = {}
    for h, rec in data.get("checkpoints", {}).items():
        digest = str(rec.get("consensushash", "")).lower()
        if not HEX64_RE.match(digest) or not str(rec.get("source", "")).strip():
            continue
        ref[int(h)] = {"consensushash": digest, "blockhash": rec.get("blockhash"),
                       "source": rec["source"]}
    return ref


def compare_with_omni(heights: List[int], results: Dict[int, Dict[str, Any]],
                      ref: Dict[int, Dict[str, Any]]) -> None:
    for h in heights:
        r = results.setdefault(h, {"status": "missing"})
        o = ref.get(h)
        if o is None:
            r["omni_0_12_0_1_consensushash"] = None
            r["omni_comparison"] = OMNI_PENDING
            continue
        r["omni_0_12_0_1_consensushash"] = o["consensushash"]
        r["omni_source"] = o["source"]
        if r.get("status") != "captured" or r.get("conflict") or not r.get("consensushash"):
            r["omni_comparison"] = "not compared: Mastercoin value not captured"
        elif r.get("blockhash") and o.get("blockhash") and r["blockhash"].lower() != o["blockhash"].lower():
            r["omni_comparison"] = "MISMATCH: block hash differs"
        elif r["consensushash"].lower() == o["consensushash"]:
            r["omni_comparison"] = "match"
        else:
            r["omni_comparison"] = "MISMATCH"


def render_markdown(heights: List[int], results: Dict[int, Dict[str, Any]], props: List[int],
                    compare_omni: bool = False) -> str:
    cols = ["Height", "Block hash", "Consensus hash"]
    if compare_omni:
        cols[2] = "Mastercoin consensus hash"
    if any("metadexhash" in results.get(h, {}) for h in heights):
        cols.append("MetaDEx hash")
    for p in props:
        cols.append(f"Balances hash (property {p})")
    if compare_omni:
        cols += ["Omni Core 0.12.0.1 consensus hash", "Omni comparison"]
    cols.append("Status")
    lines = ["| " + " | ".join(cols) + " |", "|" + "|" .join(["---"] * len(cols)) + "|"]
    for h in heights:
        r = results.get(h, {"status": "missing"})
        row = [str(h), f"`{r['blockhash']}`" if r.get("blockhash") else "-",
               f"`{r['consensushash']}`" if r.get("consensushash") else "-"]
        if "MetaDEx hash" in cols:
            row.append(f"`{r['metadexhash']}`" if r.get("metadexhash") else "-")
        for p in props:
            v = r.get("balanceshash", {}).get(str(p))
            row.append(f"`{v}`" if v else "-")
        if compare_omni:
            ov = r.get("omni_0_12_0_1_consensushash")
            row.append(f"`{ov}`" if ov else OMNI_PENDING)
            row.append(r.get("omni_comparison", OMNI_PENDING))
        status = r.get("status", "missing")
        if r.get("conflict"):
            status = "CONFLICT: height logged with differing hashes"
        elif r.get("reason"):
            status = f"{status}: {r['reason']}"
        row.append(status)
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines) + "\n"


def json_ready(results: Dict[int, Dict[str, Any]]) -> Dict[str, Any]:
    out = {}
    for h, r in results.items():
        rr = dict(r)
        if "other_hashes" in rr:
            rr["other_hashes"] = sorted(rr["other_hashes"])
        out[str(h)] = rr
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="mode", required=True)

    def common(sp):
        sp.add_argument("--heights", help="comma-separated checkpoint heights")
        sp.add_argument("--heights-file", help="file with heights (comma/space/newline separated, # comments)")
        sp.add_argument("--markdown", help="write the Markdown table here (default: stdout)")
        sp.add_argument("--json", help="write JSON results here")
        sp.add_argument("--omni-reference", default=DEFAULT_OMNI_REFERENCE,
                        help="JSON of Omni Core 0.12.0.1 consensus hashes by height, each with a source "
                             "(default: omnicore-0.12.0.1-consensus-hashes.json beside this script)")
        sp.add_argument("--no-omni-compare", action="store_true",
                        help="do not add the Omni Core 0.12.0.1 comparison columns")

    def rpc_args(sp):
        sp.add_argument("--rpc-url", help="e.g. http://127.0.0.1:8332")
        sp.add_argument("--rpc-user")
        sp.add_argument("--rpc-password")
        sp.add_argument("--cookie", help="path to the node's .cookie file")
        sp.add_argument("--rpcwait", type=float, default=600.0,
                        help="seconds to keep retrying while the node starts or warms up (default 600)")

    f = sub.add_parser("follow", help="poll a syncing/replaying node and capture at each height")
    common(f)
    rpc_args(f)
    f.add_argument("--balances", help="property ids whose omni_getbalanceshash to record, e.g. 1,2,31")
    f.add_argument("--poll", type=float, default=1.0, help="seconds between polls (default 1)")
    f.add_argument("--timeout", type=float, help="give up after this many seconds")

    lg = sub.add_parser("log", help="extract checkpoints from a replay omnicore.log")
    common(lg)
    rpc_args(lg)
    lg.add_argument("--debug-log", action="append", required=True, help="omnicore.log path (repeatable)")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    heights = parse_heights(args.heights, args.heights_file)
    props: List[int] = []
    rpc = None
    if args.rpc_url:
        rpc = RpcClient(args.rpc_url, args.rpc_user, args.rpc_password, args.cookie, args.rpcwait)

    if args.mode == "follow":
        if rpc is None:
            raise SystemExit("error: follow needs --rpc-url")
        props = parse_props(args.balances)
        results = follow(rpc, heights, props, args.poll, args.timeout)
    else:
        logged = parse_log(args.debug_log)
        results = {}
        for h in heights:
            rec = logged.get(h)
            if rec is None:
                results[h] = {"status": "missing", "reason": "not logged"}
                continue
            r = dict(rec)
            r["status"] = "captured"
            r["source"] = "debug.log"
            if rpc is not None:
                try:
                    r["blockhash"] = rpc.call("getblockhash", [h])
                except RpcError as exc:
                    r["blockhash_error"] = str(exc)
            results[h] = r

    compare_omni = not args.no_omni_compare and bool(args.omni_reference) and os.path.exists(args.omni_reference)
    if compare_omni:
        compare_with_omni(heights, results, load_omni_reference(args.omni_reference))
    md = render_markdown(heights, results, props, compare_omni)
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(md)
    else:
        sys.stdout.write(md)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"heights": heights, "results": json_ready(results)}, fh, indent=2, sort_keys=True)
            fh.write("\n")
    ok = all(results.get(h, {}).get("status") == "captured" and not results[h].get("conflict") for h in heights)
    if compare_omni and any(str(results[h].get("omni_comparison", "")).startswith("MISMATCH") for h in heights):
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
