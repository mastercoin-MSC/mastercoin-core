#!/usr/bin/env python3
"""Differential RPC harness: Omni Core 0.12.0.1 vs mastercoin-core (regtest).

Runs the SAME scenario on two independently launched regtest daemons
(upstream Omni Core v0.12.0.1 and mastercoin-core built from the PR head),
using identical deterministic private keys on both nodes. The nodes are
independent, so wallet-created transactions and block hashes differ in
raw value; `run_scenario` therefore returns, per node, a mapping from
logical scenario steps (and block heights) to the identifiers that node
actually created, and only identifiers proven to correspond through that
mapping are normalized before comparison (see `normalize_identifiers`).
Every other field -- transaction content, amounts, types, order, fees
and validity -- is compared field by field by `compare_call`, and an
identifier that is not in the mapping still fails the comparison.

Modes:
  --self-test   comparator unit tests only; needs no node, no sockets.
  (default)     live two-node comparison; needs --upstream-binary and
                --mastercoin-binary. Writes a JSON report and exits 1 on
                any difference not listed in the allowlist.

The deliberately injected-difference self-test (a mutated recorded
response must fail) proves the comparator is not vacuous.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request

# Fields that may legitimately differ in *value* while the shape must match.
# Raw txids/block hashes are NOT listed here: they are normalized only
# through the per-node step/height mapping (normalize_identifiers), so an
# unmapped identifier is still compared verbatim and still fails.
VOLATILE_KEYS = {"blocktime", "time", "timereceived"}

TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Keyword groups for error-message categorisation. Omni 0.12.0.1 sits on
# Bitcoin Core 0.20 and mastercoin-core on Core 24.1, so the *wording* of
# an RPC error (in particular JSON/RPC type errors) differs between the
# nodes while the error code is the semantic, comparable part. Two
# messages are treated as the same error only when their codes are
# already equal and both messages fall in one common group below; a
# message pair in no common group is still reported as a difference.
_ERROR_MESSAGE_GROUPS = (
    frozenset({"type", "expected", "json", "number", "string", "text",
               "integer", "boolean"}),
    frozenset({"omni", "transaction"}),
    frozenset({"invalid", "address"}),
    frozenset({"amount", "property", "balance", "fee"}),
)


def _same_error_category(a, b):
    wa = set(re.findall(r"[a-z]+", a.lower()))
    wb = set(re.findall(r"[a-z]+", b.lower()))
    return any(wa & group and wb & group for group in _ERROR_MESSAGE_GROUPS)


def normalize_identifiers(value, id_map):
    """Replace identifiers in `value` using {raw_id_lower: placeholder}.

    Only exact matches against the per-node mapping are replaced; every
    other string (including an unmapped 64-hex identifier) is returned
    unchanged, so it is still compared verbatim by `compare_values`.
    """
    if isinstance(value, dict):
        return {k: normalize_identifiers(v, id_map) for k, v in value.items()}
    if isinstance(value, list):
        return [normalize_identifiers(v, id_map) for v in value]
    if isinstance(value, str):
        return id_map.get(value.lower(), value)
    return value


def build_id_map(step_txids, block_hashes=None):
    """Invert {step: txid} and {height: blockhash} to {raw: placeholder}."""
    id_map = {}
    for step, txid in (step_txids or {}).items():
        if isinstance(txid, str) and TXID_RE.match(txid):
            id_map[txid.lower()] = f"<txid:{step}>"
    for height, blockhash in (block_hashes or {}).items():
        if isinstance(blockhash, str) and TXID_RE.match(blockhash):
            id_map[blockhash.lower()] = f"<blockhash:{height}>"
    return id_map


def normalize_capture(cap, id_map):
    if not id_map:
        return cap
    out = dict(cap)
    if cap.get("ok"):
        out["result"] = normalize_identifiers(cap.get("result"), id_map)
    return out


def normalize_inputs(inputs, id_map):
    if not id_map:
        return list(inputs)
    return [id_map.get(str(x).lower(), str(x)) for x in inputs]

AMOUNT_KEYS = {"balance", "reserved", "frozen", "amount", "amountremaining",
               "total", "value", "fee", "totaltokens", "totalamount",
               "tokensperunit", "amountforsale", "amountdesired",
               "amounttofill", "bitcoindesired", "feerequired",
               "bondreserve", "redeemreserve"}
DIVISIBLE_RE = re.compile(r"^-?\d+\.\d{8}$")
INDIVISIBLE_RE = re.compile(r"^-?\d+$")


class RpcError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class Rpc:
    # urllib does not turn URL userinfo into an Authorization header, so
    # credentials are stripped from the URL and sent explicitly.
    def __init__(self, url, user=None, password=None):
        parsed = urllib.parse.urlparse(url)
        if parsed.username is not None:
            user = urllib.parse.unquote(parsed.username) if user is None else user
            password = urllib.parse.unquote(parsed.password or "") if password is None else password
            host = parsed.hostname or ""
            if parsed.port:
                host = f"{host}:{parsed.port}"
            url = urllib.parse.urlunparse(parsed._replace(netloc=host))
        self.url = url
        self._auth = None
        if user is not None:
            token = base64.b64encode(f"{user}:{password or ''}".encode()).decode()
            self._auth = f"Basic {token}"
        self._id = 0

    def with_wallet(self, name):
        clone = object.__new__(Rpc)
        clone.url = self.url.rstrip("/") + "/wallet/" + urllib.parse.quote(name, safe="")
        clone._auth = self._auth
        clone._id = 0
        return clone

    def build_request(self, method, *args):
        self._id += 1
        payload = json.dumps({"jsonrpc": "1.0", "id": self._id,
                              "method": method, "params": list(args)}).encode()
        headers = {"Content-Type": "application/json"}
        if self._auth:
            headers["Authorization"] = self._auth
        return urllib.request.Request(self.url, data=payload, headers=headers)

    def call(self, method, *args):
        req = self.build_request(method, *args)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            body = json.loads(e.read())
        if body.get("error"):
            raise RpcError(body["error"].get("code"), body["error"].get("message", ""))
        return body.get("result")


def type_name(v):
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, int):
        return "int"
    if isinstance(v, float):
        return "float"
    if isinstance(v, str):
        return "str"
    if isinstance(v, list):
        return "list"
    if isinstance(v, dict):
        return "dict"
    if v is None:
        return "null"
    return type(v).__name__


def compare_values(path, a, b, diffs, rpc):
    if type_name(a) != type_name(b):
        diffs.append({"rpc": rpc, "kind": "value_type", "path": path,
                      "upstream": type_name(a), "mastercoin": type_name(b)})
        return
    if isinstance(a, dict):
        if set(a) != set(b):
            diffs.append({"rpc": rpc, "kind": "key_set", "path": path,
                          "upstream_only": sorted(set(a) - set(b)),
                          "mastercoin_only": sorted(set(b) - set(a))})
        for k in sorted(set(a) & set(b)):
            compare_values(f"{path}.{k}" if path else k, a[k], b[k], diffs, rpc)
        return
    if isinstance(a, list):
        if len(a) != len(b):
            diffs.append({"rpc": rpc, "kind": "value", "path": path,
                          "upstream": f"len={len(a)}", "mastercoin": f"len={len(b)}"})
        for i, (x, y) in enumerate(zip(a, b)):
            before = len(diffs)
            compare_values(f"{path}[{i}]", x, y, diffs, rpc)
            # Tag diffs inside a tx object with its (normalized) txid so
            # allowlist entries can bind to a logical transaction, not
            # to whatever happens to sit at an array index.
            if isinstance(x, dict) and isinstance(y, dict) and x.get("txid") == y.get("txid"):
                for d in diffs[before:]:
                    d.setdefault("element_txid", x.get("txid"))
        return
    key = path.rsplit(".", 1)[-1].split("[")[0]
    if key in AMOUNT_KEYS and isinstance(a, str):
        # Divisible (8dp) and indivisible (integer) formats are distinct:
        # "10.00000000" vs "10" is an amount_format difference even
        # though the numeric values agree.
        da, db = bool(DIVISIBLE_RE.match(a)), bool(DIVISIBLE_RE.match(b))
        ia, ib = bool(INDIVISIBLE_RE.match(a)), bool(INDIVISIBLE_RE.match(b))
        if (da, ia) != (db, ib) or not (da or ia) or not (db or ib):
            diffs.append({"rpc": rpc, "kind": "amount_format", "path": path,
                          "upstream": a, "mastercoin": b})
    if key in VOLATILE_KEYS:
        # Timing fields: value is exempt, but a sign/zero regression
        # (e.g. blocktime 0 or -1 on a confirmed tx) still fails.
        if isinstance(a, int) and isinstance(b, int) and (a <= 0) != (b <= 0):
            diffs.append({"rpc": rpc, "kind": "value", "path": path,
                          "upstream": a, "mastercoin": b})
        return
    if a != b:
        diffs.append({"rpc": rpc, "kind": "value", "path": path,
                      "upstream": a, "mastercoin": b})


def capture(rpc_client, method, *args):
    try:
        return {"ok": True, "result": rpc_client.call(method, *args)}
    except RpcError as e:
        return {"ok": False, "error_code": e.code, "error_message": e.message}
    except Exception as e:  # availability failure is a difference, never skipped
        return {"ok": False, "error_code": None, "error_message": f"unavailable: {e}"}


def compare_call(rpc, inputs, up, mc):
    """Compare one captured call from each node. Returns a list of diffs."""
    diffs = []
    if up["ok"] != mc["ok"]:
        diffs.append({"rpc": rpc, "kind": "availability", "inputs": inputs,
                      "upstream": up, "mastercoin": mc})
        return diffs
    if not up["ok"]:
        if up["error_code"] != mc["error_code"]:
            diffs.append({"rpc": rpc, "kind": "error_code", "inputs": inputs,
                          "upstream": up["error_code"], "mastercoin": mc["error_code"]})
        # Error codes are compared exactly above. Message wording is
        # tolerated only for RPC_TYPE_ERROR (-3), where Core 0.20 and
        # 24.1 phrase JSON type errors differently. Every domain error
        # (-5, -8, ...) is compared exactly: distinct PopulateFailure
        # and validation messages must not be conflated by a shared word.
        tolerated = (up["error_code"] == -3
                     and _same_error_category(up["error_message"], mc["error_message"]))
        if up["error_message"] != mc["error_message"] and not tolerated:
            diffs.append({"rpc": rpc, "kind": "error_message", "inputs": inputs,
                          "error_code": up["error_code"],
                          "upstream": up["error_message"],
                          "mastercoin": mc["error_message"]})
        return diffs
    if type_name(up["result"]) != type_name(mc["result"]):
        diffs.append({"rpc": rpc, "kind": "result_type", "inputs": inputs,
                      "upstream": type_name(up["result"]),
                      "mastercoin": type_name(mc["result"])})
        return diffs
    compare_values("", up["result"], mc["result"], diffs, rpc)
    for d in diffs:
        d.setdefault("inputs", inputs)
    return diffs


def load_allowlist(path):
    if not path or not os.path.exists(path):
        return []
    with open(path) as f:
        return json.load(f).get("allowlist", [])


def is_allowed(diff, allowlist):
    def _matches(a):
        if diff["rpc"] != a["rpc"] or diff["kind"] != a["kind"]:
            return False
        if "where_txid" in a:
            # Bound to a logical transaction wherever it sits in the
            # list, never to a raw array index.
            if not diff.get("path", "").endswith(a.get("path_suffix", "")):
                return False
            if diff.get("element_txid") != a["where_txid"]:
                return False
        elif a.get("path", diff.get("path", "")) != diff.get("path", ""):
            return False
        # An entry that names inputs tolerates only that exact call
        # (e.g. one logical transaction), never the RPC/path in general.
        return "inputs" not in a or list(a["inputs"]) == list(diff.get("inputs", []))
    return any(_matches(a) for a in allowlist)


# Deterministic regtest keys (same WIF imported on both nodes -> same
# addresses -> identical wallet txids, given an identical UTXO history).
KEYS = [
    "cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW",
    "cRGubQ19bYK36KLMvM3BZoWGAcvDj6Lp1XWZ2LWDcNkHX8d7rtuU",
    "cVbG2hVbPvx5RTBAzEgtGrYZNJYDP7THcUX5eiRNQHRKFVnV1u1t",
]

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58_decode(text):
    num = 0
    for ch in text:
        if ch not in _B58_ALPHABET:
            raise ValueError(f"invalid Base58 character: {ch!r}")
        num = num * 58 + _B58_ALPHABET.index(ch)
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + body


def has_valid_wif_checksum(wif):
    """True iff `wif` is a compressed testnet/regtest WIF (version 0xef,
    32-byte secret, 0x01 compressed flag) with a valid Base58Check checksum."""
    try:
        raw = _b58_decode(wif)
    except ValueError:
        return False
    if len(raw) != 38:  # 1 version + 32 secret + 1 flag + 4 checksum
        return False
    payload, checksum = raw[:-4], raw[-4:]
    if payload[0] != 0xEF or payload[-1] != 0x01:
        return False
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return checksum == expected


def _tail(path, lines=40):
    try:
        with open(path, errors="replace") as f:
            return "".join(f.readlines()[-lines:])
    except OSError as e:
        return f"<unreadable: {e}>"


class Node:
    def __init__(self, label, binary, datadir, rpcport):
        self.label = label
        self.datadir = datadir
        self.log_path = os.path.join(datadir, "daemon.log")
        self._log_file = open(self.log_path, "wb")
        env = dict(os.environ)
        libdir = os.path.join(os.path.dirname(os.path.abspath(binary)), "lib")
        if os.path.isdir(libdir):
            env["LD_LIBRARY_PATH"] = libdir + (os.pathsep + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
        self.proc = subprocess.Popen(
            [binary, f"-datadir={datadir}", "-regtest", "-server=1",
             f"-rpcport={rpcport}", f"-port={rpcport + 10000}",
             "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
             "-listen=0", "-dnsseed=0", "-rpcuser=u", "-rpcpassword=p",
             "-fallbackfee=0.0002", "-omniactivationallowsender=any",
             "-txindex=1"], stdout=self._log_file, stderr=subprocess.STDOUT, env=env)
        self.rpc = Rpc(f"http://127.0.0.1:{rpcport}/", "u", "p")
        self.wallet = None
        self.last_error = None

    def _fail(self, reason):
        debug_log = os.path.join(self.datadir, "regtest", "debug.log")
        raise RuntimeError(
            f"node '{self.label}' failed to start: {reason}; "
            f"exit={self.proc.poll()}; last RPC error: {self.last_error}; "
            f"--- daemon.log tail ---\n{_tail(self.log_path)} "
            f"--- debug.log tail ---\n{_tail(debug_log)}")

    def wait_ready(self):
        for _ in range(120):
            if self.proc.poll() is not None:
                self._fail(f"daemon exited with status {self.proc.poll()}")
            try:
                self.rpc.call("getblockcount")
                return
            except Exception as e:
                self.last_error = e
                time.sleep(0.5)
        self._fail("node did not start within 60s")

    def stop(self):
        try:
            self.rpc.call("stop")
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()
        finally:
            self._log_file.close()


def create_legacy_wallet(node):
    # Core 24.1 defaults to descriptor wallets (importprivkey rejects them);
    # upstream 0.12/Core 0.20 has no descriptors arg and defaults to legacy.
    try:
        node.rpc.call("createwallet", "w0", False, False, "", False, False)
    except RpcError:
        node.rpc.call("createwallet", "w0")
    node.wallet = node.rpc.with_wallet("w0")
    return node.wallet


def validate_scenario(calls, node_label=""):
    diffs = []
    for c in calls:
        exp, cap = c.get("expect"), c["capture"]
        if exp == "ok" and not cap["ok"]:
            diffs.append({"rpc": c["rpc"], "kind": "scenario_positive_failed", "inputs": c["inputs"], "node": node_label, "capture": cap})
        elif exp == "error" and cap["ok"]:
            diffs.append({"rpc": c["rpc"], "kind": "scenario_negative_succeeded", "inputs": c["inputs"], "node": node_label, "capture": cap})
    return diffs


def remine_block(rpc, issuer, invalidated_time):
    """Mine one replacement block whose header differs from the invalidated one.

    After `invalidateblock`, the disconnected transactions return to the
    mempool, so an immediate `generatetoaddress` rebuilds the same block:
    same previous hash, same contents and -- within the same wall-clock
    second -- the same header time, so the nonce search finds the same
    hash. The node has that hash marked invalid and rejects the block
    ("AcceptBlockHeader: ... is marked invalid" / "ProcessNewBlock:
    AcceptBlock FAILED (duplicate)"). Pinning the mock time to one second
    past the invalidated block's time makes the replacement header (and
    therefore its hash) distinct while keeping the same transactions and
    coinbase recipient. Mock time is always restored, even on failure.
    """
    rpc.call("setmocktime", int(invalidated_time) + 1)
    try:
        return rpc.call("generatetoaddress", 1, issuer)
    finally:
        rpc.call("setmocktime", 0)


def run_scenario(node):
    """Execute scenario on one node; return (captured calls, id_map).

    id_map is built from the txids this node actually returned for each
    logical creation step and from its block hash at each height, so
    only identifiers proven to correspond across nodes are normalized.
    """
    calls = []
    step_txids = {}
    rpc = create_legacy_wallet(node)

    def rec(method, *args, expect="ok", step=None):
        out = capture(rpc, method, *args)
        calls.append({"rpc": method, "inputs": [str(a) for a in args], "capture": out, "expect": expect})
        if step and out.get("ok") and isinstance(out.get("result"), str):
            step_txids[step] = out["result"]
        return out

    for wif in KEYS:
        rpc.call("importprivkey", wif, "", False)
    addr = rpc.call("getaddressesbylabel", "")
    addresses = sorted(addr.keys()) if isinstance(addr, dict) else []
    if len(addresses) < 3:
        raise RuntimeError(f"deterministic key import yielded {len(addresses)} addresses on '{node.label}'; refusing non-deterministic getnewaddress fallback")
    issuer, alice, bob = addresses[0], addresses[1], addresses[2]
    rpc.call("generatetoaddress", 105, issuer)
    rpc.call("sendtoaddress", alice, 1.0)
    rpc.call("sendtoaddress", bob, 1.0)
    rpc.call("generatetoaddress", 1, issuer)

    # Managed divisible property (id 3), grant, freeze lifecycle, plus an
    # indivisible fixed property (id 4). Balances are queried *while
    # frozen* and *while a MetaDEx trade reserves funds*, valid sends run
    # after unfreeze, and a drained sender forces a funded_send fee
    # top-up, so frozen/reserved/divisibility fields are all exercised
    # with non-zero values.
    # type 2 = divisible (type 1 would reject fractional grant amounts)
    rec("omni_sendissuancemanaged", issuer, 1, 2, 0, "Cat", "Sub", "DivManaged", "", "", step="issuance_managed")
    rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendgrant", issuer, alice, 3, "1000.00000000", step="grant")
    rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendenablefreezing", issuer, 3, step="enable_freezing")
    rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendfreeze", issuer, alice, 3, "100.00000000", step="freeze")
    rpc.call("generatetoaddress", 1, issuer)
    # Frozen-state balances: frozen must be non-zero here.
    for method, args in [
        ("omni_getbalance", (alice, 3)),
        ("omni_getallbalancesforaddress", (alice,)),
        ("omni_getallbalancesforid", (3,)),
        ("omni_getwalletbalances", ()),
    ]:
        rec(method, *args)
    # Sends from a frozen sender are rejected on-chain (valid=false) but
    # must still be listed; they are not the valid-transfer coverage.
    rec("omni_send", alice, bob, 3, "10.00000000", step="simple_send_frozen")
    rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendunfreeze", issuer, alice, 3, "100.00000000", step="unfreeze")
    rpc.call("generatetoaddress", 1, issuer)
    # Valid transfers after unfreeze (divisible prop 3).
    rec("omni_send", alice, bob, 3, "10.00000000", step="simple_send")
    rpc.call("generatetoaddress", 1, issuer)
    funded = rec("omni_funded_send", alice, bob, 3, "5.00000000", issuer, step="funded_send")
    rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendissuancefixed", issuer, 1, 1, 0, "Cat", "Sub", "IndivFixed", "", "", "500", step="issuance_fixed")
    rpc.call("generatetoaddress", 1, issuer)
    # Valid indivisible transfer (prop 4, issuer holds the fixed supply).
    rec("omni_send", issuer, bob, 4, "50", step="simple_send_indiv")
    rpc.call("generatetoaddress", 1, issuer)
    # MetaDEx trade reserves alice's prop 3 amount for sale.
    rec("omni_sendtrade", alice, 3, "100.00000000", 1, "1.00000000", step="trade")
    rpc.call("generatetoaddress", 1, issuer)
    # Fee-source top-up: drain alice's BTC below the funded-send cost so
    # the fee address (issuer) must contribute an input.
    _btc = rpc.call("getbalance")
    # Subtract the fee from the amount sent: leaving only 0.00002 BTC
    # unspent cannot also cover the fee (the sweep consolidates many
    # UTXOs, so its fee exceeds that remainder on both Core versions),
    # and an amount-plus-fee debit above the balance is rejected.
    rpc.call("sendtoaddress", issuer, round(float(_btc) - 0.00002, 8),
             "", "", True)
    rpc.call("generatetoaddress", 1, issuer)
    rec("omni_funded_send", alice, bob, 3, "5.00000000", issuer, step="funded_send_topup")
    rpc.call("generatetoaddress", 1, issuer)
    # Unconfirmed mempool state, then a two-transaction block.
    rec("omni_send", alice, bob, 3, "1.00000000", step="simple_send_pending")
    rec("omni_listtransactions", ())
    rec("omni_getbalance", (alice, 3))
    rpc.call("generatetoaddress", 1, issuer)
    rec("omni_send", alice, bob, 3, "2.00000000", step="multi_a")
    rec("omni_send", bob, alice, 3, "1.00000000", step="multi_b")
    rpc.call("generatetoaddress", 1, issuer)

    # Positive lookups (Bitfinex-style integrator surface), including
    # the receiver and the indivisible property.
    for method, args in [
        ("omni_getbalance", (alice, 3)),
        ("omni_getbalance", (bob, 3)),
        ("omni_getbalance", (bob, 4)),
        ("omni_getallbalancesforaddress", (alice,)),
        ("omni_getallbalancesforaddress", (bob,)),
        ("omni_getallbalancesforid", (3,)),
        ("omni_getallbalancesforid", (4,)),
        ("omni_getwalletbalances", ()),
        ("omni_getproperty", (3,)),
        ("omni_getproperty", (4,)),
        ("omni_listproperties", ()),
        ("omni_listtransactions", ()),
        ("omni_listtransactions", ("*", 3, 0, 0, 999999999)),
        ("omni_listtransactions", ("*", 3, 3, 0, 999999999)),
        ("omni_listtransactions", (alice, 10, 0, 0, 999999999)),
        ("omni_listblocktransactions", (rpc.call("getblockcount"),)),
    ]:
        rec(method, *args)
    # Positive omni_gettransaction on valid transactions of several
    # types, each required to succeed on both nodes via
    # validate_scenario in main().
    for step in ("grant", "simple_send", "funded_send", "trade",
                 "simple_send_indiv"):
        if step in step_txids:
            rec("omni_gettransaction", step_txids[step], step=f"get_{step}")
    # One-block reorg: the disconnected block's transactions must not
    # be listed as confirmed; after re-mining the state converges.
    _tip = rpc.call("getblockcount")
    _tip_hash = rpc.call("getblockhash", _tip)
    _tip_time = rpc.call("getblock", _tip_hash)["time"]
    rpc.call("invalidateblock", _tip_hash)
    rec("getblockcount", ())
    rec("omni_listtransactions", ())
    remine_block(rpc, issuer, _tip_time)
    rec("omni_listtransactions", ())

    # Real negative tests: each must produce a comparable error on both nodes.
    unknown_txid = "00" * 32
    for method, args in [
        ("omni_gettransaction", (unknown_txid,)),
        ("omni_getproperty", (0,)),
        ("omni_getproperty", (-1,)),
        ("omni_getproperty", (999999,)),
        ("omni_getproperty", (2147483647,)),
        ("omni_getbalance", (alice, 0)),
        ("omni_getbalance", (alice, 999999)),
        ("omni_getbalance", ("not-an-address", 3)),
        ("omni_send", (alice, bob, 3, "999999.00000000")),   # insufficient balance
        ("omni_send", (alice, "not-an-address", 3, "1.00000000")),
        ("omni_send", (alice, bob, 3, "0.00000000")),
        ("omni_send", (alice, bob, 3, "-1.00000000")),
        ("omni_getbalance", (alice, "three")),               # wrong arg type
        ("omni_getproperty", ("three",)),                    # wrong arg type
        ("omni_send", (alice, bob, 3, 10)),                  # wrong arg type (number)
    ]:
        rec(method, *args, expect="error")
    # Non-Omni txid: a plain BTC send, then look it up as an Omni tx.
    # This is a negative case: omni_gettransaction must error (-5) on
    # both nodes, it must not be counted as a positive lookup.
    plain = capture(rpc, "sendtoaddress", bob, 0.01)
    rpc.call("generatetoaddress", 1, issuer)
    if plain["ok"]:
        step_txids["plain_btc"] = plain["result"]
        rec("omni_gettransaction", plain["result"], expect="error")
    block_hashes = {}
    tip = node.rpc.call("getblockcount")
    for height in range(1, int(tip) + 1):
        block_hashes[height] = node.rpc.call("getblockhash", height)
    return calls, build_id_map(step_txids, block_hashes)


def self_test():
    failures = []

    def check(name, cond):
        if not cond:
            failures.append(name)
        print(f"{'PASS' if cond else 'FAIL'}: {name}")

    ok = lambda r: {"ok": True, "result": r}
    check("every KEYS entry is a compressed regtest WIF with a valid "
          "Base58Check checksum",
          len(KEYS) == 3 and all(has_valid_wif_checksum(k) for k in KEYS))
    corrupted = KEYS[0][:-1] + ("1" if KEYS[0][-1] != "1" else "2")
    check("corrupted WIF checksum is detected",
          not has_valid_wif_checksum(corrupted))
    base = {"balance": "10.00000000", "reserved": "0.00000000", "frozen": "0.00000000"}
    check("identical responses produce no diff",
          compare_call("omni_getbalance", [], ok(dict(base)), ok(dict(base))) == [])
    mutated = dict(base, balance="999.00000000")
    check("injected difference (mutated balance) fails comparison",
          compare_call("omni_getbalance", [], ok(base), ok(mutated)) != [])
    check("missing key detected",
          compare_call("omni_getbalance", [], ok(base), ok({"balance": "1.0"})) != [])
    check("value-type difference detected",
          compare_call("omni_getbalance", [], ok(base),
                       ok(dict(base, balance=10))) != [])
    check("amount-format difference detected",
          compare_call("omni_getbalance", [], ok(base),
                       ok(dict(base, balance="10"))) != [])
    check("amount-format difference has kind amount_format (divisible vs indivisible)",
          any(d["kind"] == "amount_format" for d in
              compare_call("omni_getbalance", [], ok(base),
                           ok(dict(base, balance="10")))))
    check("totaltokens format difference detected",
          any(d["kind"] == "amount_format" for d in
              compare_call("omni_getproperty", [], ok({"totaltokens": "500"}),
                           ok({"totaltokens": "500.00000000"}))))
    check("confirmations difference detected (not volatile)",
          compare_call("omni_gettransaction", [],
                       ok({"confirmations": 8}), ok({"confirmations": 0})) != [])
    check("VOLATILE_KEYS excludes semantic fields",
          not ({"valid", "invalidreason", "frozen", "reserved",
                "confirmations"} & VOLATILE_KEYS))

    seen = {}
    class _Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return b'{"result": 7, "error": null, "id": 1}'
    _orig = urllib.request.urlopen
    urllib.request.urlopen = lambda req, timeout=0: (seen.update(req=req) or _Resp())
    try:
        _res = Rpc('http://u:p@127.0.0.1:29551/').call('getblockcount')
    finally:
        urllib.request.urlopen = _orig
    _req = seen.get('req')
    check('Rpc.call sends explicit Basic Authorization header', _req is not None and _req.get_header('Authorization') == 'Basic ' + base64.b64encode(b'u:p').decode())
    check('Rpc.call strips credentials from urllib URL', _req is not None and _req.full_url == 'http://127.0.0.1:29551/')
    check('Rpc.call returns result via fake transport', _res == 7)
    err = lambda c, m: {"ok": False, "error_code": c, "error_message": m}
    check("identical errors produce no diff",
          compare_call("omni_gettransaction", [], err(-5, "x"), err(-5, "x")) == [])
    check("error-code difference detected",
          compare_call("omni_gettransaction", [], err(-5, "x"), err(-1, "x")) != [])
    check("error-message type-phrasing variant with same code passes",
          compare_call("omni_getbalance", [], err(-3, "JSON type is not: expected number"), err(-3, "Expected type number, got string")) == [])
    check("error-message unrelated wording with same code still fails",
          compare_call("omni_getbalance", [], err(-5, "alpha failure"), err(-5, "beta outage")) != [])
    check("distinct -5 transaction errors are not conflated",
          compare_call("omni_gettransaction", [],
                       err(-5, "No Omni Layer Protocol transaction"),
                       err(-5, "No information available about transaction")) != [])
    check("distinct -8 validation errors are not conflated",
          compare_call("omni_getbalance", [],
                       err(-8, "Invalid property identifier"),
                       err(-8, "Invalid amount")) != [])
    up_map = build_id_map({"grant": "aa" * 32, "funded_send": "bb" * 32}, {7: "cc" * 32})
    mc_map = build_id_map({"grant": "dd" * 32, "funded_send": "ee" * 32}, {7: "ff" * 32})
    check("mapped txids/blockhash from independent nodes compare equal",
          compare_call("omni_gettransaction", [], ok(normalize_identifiers({"txid": "aa" * 32, "blockhash": "cc" * 32, "amount": "5.00000000"}, up_map)), ok(normalize_identifiers({"txid": "dd" * 32, "blockhash": "ff" * 32, "amount": "5.00000000"}, mc_map))) == [])
    check("amount change still fails after txid normalization",
          compare_call("omni_gettransaction", [], ok(normalize_identifiers({"txid": "aa" * 32, "amount": "5.00000000"}, up_map)), ok(normalize_identifiers({"txid": "dd" * 32, "amount": "6.00000000"}, mc_map))) != [])
    check("unmapped identifier still fails",
          compare_call("omni_gettransaction", [], ok(normalize_identifiers({"txid": "aa" * 32}, up_map)), ok(normalize_identifiers({"txid": "99" * 32}, mc_map))) != [])
    check("identifier mapped to wrong step still fails",
          compare_call("omni_gettransaction", [], ok(normalize_identifiers({"txid": "aa" * 32}, up_map)), ok(normalize_identifiers({"txid": "ee" * 32}, mc_map))) != [])
    check("availability difference detected",
          compare_call("omni_getbalance", [], ok(base), err(-1, "down")) != [])
    _al = [{"rpc": "omni_gettransaction", "kind": "value", "path": "fee",
            "inputs": ["<txid:funded_send>"]}]
    _d = {"rpc": "omni_gettransaction", "kind": "value", "path": "fee",
          "inputs": ["<txid:funded_send>"]}
    check("input-scoped allowlist entry matches only its named call",
          is_allowed(_d, _al)
          and not is_allowed(dict(_d, inputs=["<txid:simple_send>"]), _al)
          and not is_allowed(dict(_d, path="amount"), _al))
    _al36 = [{"rpc": "omni_listtransactions", "kind": "value",
              "path_suffix": ".fee", "where_txid": "<txid:funded_send>",
              "inputs": []}]
    _d36 = {"rpc": "omni_listtransactions", "kind": "value",
            "path": "[2].fee", "inputs": [],
            "element_txid": "<txid:funded_send>"}
    check("list fee allowlist binds to funded_send txid at any index",
          is_allowed(_d36, _al36)
          and is_allowed(dict(_d36, path="[7].fee"), _al36)
          and not is_allowed(dict(_d36, element_txid="<txid:simple_send>"), _al36)
          and not is_allowed(dict(_d36, path="[2].amount"), _al36))
    class _FakeRpc:
        def __init__(self, fail_mining=False):
            self.calls = []
            self.fail_mining = fail_mining

        def call(self, method, *args):
            self.calls.append((method, args))
            if method == "generatetoaddress":
                if self.fail_mining:
                    raise RpcError(-1, "ProcessNewBlock, block not accepted")
                return ["ab" * 32]
            return None

    _fake = _FakeRpc()
    _mined = remine_block(_fake, "issuer-addr", 1700000000)
    check("reorg re-mine pins mocktime past the invalidated block before mining",
          _fake.calls == [("setmocktime", (1700000001,)),
                          ("generatetoaddress", (1, "issuer-addr")),
                          ("setmocktime", (0,))]
          and _mined == ["ab" * 32])
    _fake_fail = _FakeRpc(fail_mining=True)
    try:
        remine_block(_fake_fail, "issuer-addr", 1700000000)
        _raised = False
    except RpcError:
        _raised = True
    check("reorg re-mine restores system time and propagates mining errors",
          _raised and _fake_fail.calls == [("setmocktime", (1700000001,)),
                                           ("generatetoaddress", (1, "issuer-addr")),
                                           ("setmocktime", (0,))])
    print("SELF-TEST " + ("FAILED: " + ", ".join(failures) if failures else "PASSED"))
    return 1 if failures else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--upstream-binary")
    ap.add_argument("--mastercoin-binary")
    ap.add_argument("--allowlist")
    ap.add_argument("--report", default="omni-rpc-differential-report.json")
    ap.add_argument("--workdir", default="omni-diff-work")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not (args.upstream_binary and args.mastercoin_binary):
        print("NOT TESTED: live mode needs --upstream-binary and "
              "--mastercoin-binary (built Omni Core v0.12.0.1 + mastercoin-core)")
        return 2
    if os.path.isdir(args.workdir):
        shutil.rmtree(args.workdir)
    os.makedirs(args.workdir, exist_ok=True)
    nodes, all_diffs = [], []
    try:
        captured, id_maps = {}, {}
        for label, binary, port in [("upstream", args.upstream_binary, 29551),
                                    ("mastercoin", args.mastercoin_binary, 29552)]:
            dd = os.path.join(args.workdir, label)
            os.makedirs(dd, exist_ok=True)
            n = Node(label, binary, dd, port)
            nodes.append(n)
            n.wait_ready()
            captured[label], id_maps[label] = run_scenario(n)
        # Require positives to succeed (and negatives to fail) on BOTH nodes.
        all_diffs.extend(validate_scenario(captured["upstream"], "upstream"))
        all_diffs.extend(validate_scenario(captured["mastercoin"], "mastercoin"))
        up, mc = captured["upstream"], captured["mastercoin"]
        if len(up) != len(mc):
            all_diffs.append({"rpc": "<scenario>", "kind": "value",
                              "upstream": len(up), "mastercoin": len(mc)})
        allowlist = load_allowlist(args.allowlist)
        for a, b in zip(up, mc):
            norm_inputs = normalize_inputs(a["inputs"], id_maps["upstream"])
            if (a["rpc"], norm_inputs) != (b["rpc"], normalize_inputs(b["inputs"], id_maps["mastercoin"])):
                all_diffs.append({"rpc": "<scenario>", "kind": "scenario_misalignment",
                                  "upstream": [a["rpc"], a["inputs"]],
                                  "mastercoin": [b["rpc"], b["inputs"]]})
                continue
            for d in compare_call(a["rpc"], norm_inputs, normalize_capture(a["capture"], id_maps["upstream"]), normalize_capture(b["capture"], id_maps["mastercoin"])):
                d["allowed"] = is_allowed(d, allowlist)
                all_diffs.append(d)
    finally:
        for n in nodes:
            n.stop()
    undocumented = [d for d in all_diffs if not d.get("allowed")]
    report = {"rpcs_compared": sorted({d["rpc"] for d in all_diffs} |
                                      {c["rpc"] for c in captured["upstream"]}),
              "differences": all_diffs, "undocumented": undocumented}
    with open(args.report, "w") as f:
        json.dump(report, f, indent=2, sort_keys=True)
    print(f"{len(all_diffs)} difference(s), {len(undocumented)} undocumented; "
          f"report: {args.report}")
    return 1 if undocumented else 0


if __name__ == "__main__":
    sys.exit(main())
