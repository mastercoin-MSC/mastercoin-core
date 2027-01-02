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

# JSON type-error phrasing patterns across Bitcoin Core 0.20 (upstream Omni
# Core v0.12.0.1) and Core 24.1 (mastercoin-core). UniValue::get_* / checkType
# throws std::runtime_error, which CRPCTable::execute wraps as RPC_MISC_ERROR
# (-1), while RPCTypeCheck raises RPC_TYPE_ERROR (-3). Two error messages are
# treated as the same JSON type error only when their error codes match (-1 or
# -3), both messages match a Core/UniValue type-error template below, and both
# templates name the same expected JSON type; every domain error (including -1
# help strings or -3 "Invalid amount") is compared verbatim.
_JSON_TYPE_ERROR_RES = (
    re.compile(r"^JSON value is not an? (string|integer|number|boolean|bool|object|array) as expected$"),
    re.compile(r"^JSON value of type [a-z]+ is not of expected type (string|integer|number|boolean|bool|object|array)$"),
    re.compile(r"^Expected type (string|integer|number|boolean|bool|object|array)\b"),
    re.compile(r"^JSON type is not: expected (string|integer|number|boolean|bool|object|array)$"),
)
_JSON_TYPE_ALIASES = {"integer": "number", "boolean": "bool"}


def _expected_json_type(msg):
    if not isinstance(msg, str):
        return None
    for pat in _JSON_TYPE_ERROR_RES:
        m = pat.match(msg.strip())
        if m:
            raw = m.group(1)
            return _JSON_TYPE_ALIASES.get(raw, raw)
    return None


def _is_json_type_error_pair(error_code, a, b):
    if error_code not in (-1, -3):
        return False
    exp_a = _expected_json_type(a)
    return exp_a is not None and exp_a == _expected_json_type(b)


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
        # tolerated only for genuine UniValue / RPCTypeCheck JSON type
        # mismatches (RPC_MISC_ERROR -1 from UniValue::checkType or
        # RPC_TYPE_ERROR -3 from RPCTypeCheck) that name the same expected
        # JSON type. Every domain error (-1 help/out-of-range, -3 "Invalid
        # amount", -5, -8, ...) is compared verbatim.
        tolerated = _is_json_type_error_pair(up["error_code"],
                                             up["error_message"],
                                             mc["error_message"])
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


def remine_block(rpc, issuer, invalidated_time, priority_txids=()):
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
    coinbase recipient. Re-apply any mempool fee-delta priority before
    mining (mining a block clears CTxMemPool::mapDeltas), so multi-tx
    in-block ordering stays deterministic across the reorg. Mock time is
    always restored, even on failure.
    """
    for txid in priority_txids:
        rpc.call("prioritisetransaction", txid, 0.0, 10000)
    rpc.call("setmocktime", int(invalidated_time) + 1)
    try:
        return rpc.call("generatetoaddress", 1, issuer)
    finally:
        rpc.call("setmocktime", 0)


def fund_address_from(rpc, source_address, target_address,
                      amount_sats=100_000_000, fee_sats=10_000):
    """Send `amount_sats` to `target_address` spending strictly from `source_address`.

    Wallet-wide `sendtoaddress(alice, 1.0)` lets Bitcoin Core 0.20's BnB
    changeless coin selection sweep another wallet address's 1.0 BTC UTXO
    (specifically `bob`'s 1.0 BTC combined with `bob`'s 540-sat Omni
    reference outputs to pay 1.0 BTC + fee without change), leaving `bob`
    with no UTXO above `GetEconomicThreshold` and causing `omni_send(bob,
    ...)` to fail with -206 on upstream.
    """
    if source_address == target_address:
        raise ValueError("source_address and target_address must differ")
    utxos = rpc.call("listunspent", 1, 9999999, [source_address])
    need = int(amount_sats) + int(fee_sats) + 1000
    chosen = next(
        (u for u in utxos if int(round(float(u["amount"]) * 100_000_000)) >= need),
        None,
    )
    if chosen is None:
        raise RuntimeError(
            f"cannot fund {target_address} from {source_address}: "
            f"no confirmed UTXO >= {need} sat")
    in_sats = int(round(float(chosen["amount"]) * 100_000_000))
    change_sats = in_sats - int(amount_sats) - int(fee_sats)
    raw = rpc.call(
        "createrawtransaction",
        [{"txid": chosen["txid"], "vout": chosen["vout"]}],
        {
            target_address: f"{int(amount_sats) / 100_000_000:.8f}",
            source_address: f"{change_sats / 100_000_000:.8f}",
        },
    )
    signed = rpc.call("signrawtransactionwithwallet", raw)
    if not isinstance(signed, dict) or not signed.get("complete"):
        raise RuntimeError(
            f"failed to sign funding transaction from {source_address}: {signed}")
    return rpc.call("sendrawtransaction", signed["hex"])


def drain_address_btc(rpc, address, sink_address, keep_sats=4000):
    """Consolidate `address`'s UTXOs into one `keep_sats` anchor output.

    `sendtoaddress` selects coins across the entire wallet (draining other
    wallet addresses such as `bob` and leaving `address` itself with 0
    UTXOs), whereas `CreateFundedTransaction` requires the sender to hold
    at least one spendable coin above `GetEconomicThreshold` (~1200 sat at
    `-fallbackfee=0.0002`) to anchor `vin[0]`. Keeping 4000 sat on
    `address` and sweeping the rest to `sink_address` leaves `address`
    above the economic threshold (>= 1200 sat) while strictly below the
    1-input funded-send cost (540 sat reference + >= 3940 sat fee = 4480
    sat), forcing `CreateFundedTransaction` to top up from `feeAddress` on
    both upstream Omni Core 0.12.0.1 and mastercoin-core without touching
    any other address's UTXOs.
    """
    if not (1200 <= int(keep_sats) < 4480):
        raise ValueError(f"keep_sats={keep_sats} must be in [1200, 4480)")
    utxos = rpc.call("listunspent", 0, 9999999, [address])
    if not utxos:
        raise RuntimeError(f"cannot drain {address}: address has no UTXOs")
    total_sats = sum(int(round(float(u["amount"]) * 100_000_000)) for u in utxos)
    fee_sats = max(4000, 2500 * len(utxos))
    sink_sats = total_sats - int(keep_sats) - fee_sats
    if sink_sats < 1000:
        raise RuntimeError(
            f"cannot drain {address}: total_sats={total_sats} insufficient for "
            f"keep_sats={keep_sats} + fee_sats={fee_sats}")
    inputs = [{"txid": u["txid"], "vout": u["vout"]} for u in utxos]
    outputs = {
        address: f"{int(keep_sats) / 100_000_000:.8f}",
        sink_address: f"{sink_sats / 100_000_000:.8f}",
    }
    raw = rpc.call("createrawtransaction", inputs, outputs)
    signed = rpc.call("signrawtransactionwithwallet", raw)
    if not isinstance(signed, dict) or not signed.get("complete"):
        raise RuntimeError(f"failed to sign drain transaction for {address}: {signed}")
    return rpc.call("sendrawtransaction", signed["hex"])


def record_call(rpc, calls, step_txids, method, *args, expect="ok", step=None):
    if any(isinstance(a, tuple) for a in args):
        raise TypeError(
            f"record_call({method!r}) received a raw tuple argument {args!r}; "
            f"unpack positional RPC arguments instead of passing a tuple")
    out = capture(rpc, method, *args)
    calls.append({"rpc": method, "inputs": [str(a) for a in args], "capture": out, "expect": expect})
    if step and out.get("ok") and isinstance(out.get("result"), str):
        step_txids[step] = out["result"]
    return out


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
        return record_call(rpc, calls, step_txids, method, *args, expect=expect, step=step)

    for wif in KEYS:
        rpc.call("importprivkey", wif, "", False)
    addr = rpc.call("getaddressesbylabel", "")
    addresses = sorted(addr.keys()) if isinstance(addr, dict) else []
    if len(addresses) < 3:
        raise RuntimeError(f"deterministic key import yielded {len(addresses)} addresses on '{node.label}'; refusing non-deterministic getnewaddress fallback")
    issuer, alice, bob = addresses[0], addresses[1], addresses[2]
    rpc.call("generatetoaddress", 105, issuer)
    fund_address_from(rpc, issuer, alice)
    fund_address_from(rpc, issuer, bob)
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
    # Upstream v0.12.0.1's omni_funded_send uses SelectAllCoins(alice) and
    # routes BTC change to feeAddress (issuer), leaving alice with 0 BTC on
    # upstream; re-fund alice strictly from issuer in a dedicated block so
    # subsequent alice transactions have a 1-input UTXO on both nodes without
    # sweeping bob's 1.0 BTC UTXO via BnB coin selection or shifting
    # positioninblock on any Omni block.
    fund_address_from(rpc, issuer, alice)
    rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendissuancefixed", issuer, 1, 1, 0, "Cat", "Sub", "IndivFixed", "", "", "500", step="issuance_fixed")
    rpc.call("generatetoaddress", 1, issuer)
    # Valid indivisible transfer (prop 4, issuer holds the fixed supply).
    rec("omni_send", issuer, bob, 4, "50", step="simple_send_indiv")
    rpc.call("generatetoaddress", 1, issuer)
    # MetaDEx trade reserves alice's prop 3 amount for sale.
    rec("omni_sendtrade", alice, 3, "100.00000000", 1, "1.00000000", step="trade")
    rpc.call("generatetoaddress", 1, issuer)
    # Fee-source top-up: drain only alice's BTC UTXOs down to one 4000-sat
    # anchor output (>= 1200-sat economic threshold, < 4480-sat 1-input
    # funded-send cost) so feeAddress (issuer) must contribute an input on
    # both nodes while bob's UTXO stays untouched.
    drain_address_btc(rpc, alice, issuer, keep_sats=4000)
    rpc.call("generatetoaddress", 1, issuer)
    rec("omni_funded_send", alice, bob, 3, "5.00000000", issuer, step="funded_send_topup")
    rpc.call("generatetoaddress", 1, issuer)
    # Re-fund alice strictly from issuer after funded_send_topup (upstream
    # again sent BTC change to issuer, leaving alice with 0 BTC on upstream).
    fund_address_from(rpc, issuer, alice)
    rpc.call("generatetoaddress", 1, issuer)
    # Unconfirmed mempool state, then a two-transaction block.
    rec("omni_send", alice, bob, 3, "1.00000000", step="simple_send_pending")
    rpc.call("syncwithvalidationinterfacequeue")
    rec("omni_listtransactions")
    rec("omni_getbalance", alice, 3)
    rpc.call("generatetoaddress", 1, issuer)
    multi_a = rec("omni_send", alice, bob, 3, "2.00000000", step="multi_a")
    rec("omni_send", bob, alice, 3, "1.00000000", step="multi_b")
    # Independent same-feerate mempool txs tie-break by raw txid in
    # CompareTxMemPoolEntryByAncestorFee; boost multi_a's miner priority
    # (does not alter tx bytes or fee paid) so in-block order is always
    # [multi_a, multi_b] on both nodes.
    if multi_a.get("ok"):
        rpc.call("prioritisetransaction", multi_a["result"], 0.0, 10000)
    rpc.call("generatetoaddress", 1, issuer)
    rpc.call("syncwithvalidationinterfacequeue")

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
    for step in ("grant", "simple_send", "funded_send", "funded_send_topup",
                 "trade", "simple_send_indiv"):
        if step in step_txids:
            rec("omni_gettransaction", step_txids[step], step=f"get_{step}")
    # One-block reorg: the disconnected block's transactions must not
    # be listed as confirmed; after re-mining the state converges.
    # Record the pre-reorg tip hash so pre-reorg omni_listtransactions
    # snapshots normalize <blockhash:N_pre_reorg> separately from the
    # post-reorg replacement <blockhash:N>.
    _tip = rpc.call("getblockcount")
    _tip_hash = rpc.call("getblockhash", _tip)
    _tip_time = rpc.call("getblock", _tip_hash)["time"]
    pre_reorg_block_hashes = {f"{int(_tip)}_pre_reorg": _tip_hash}
    rpc.call("invalidateblock", _tip_hash)
    rpc.call("syncwithvalidationinterfacequeue")
    rec("getblockcount")
    rec("omni_listtransactions")
    _prio = (step_txids["multi_a"],) if "multi_a" in step_txids else ()
    remine_block(rpc, issuer, _tip_time, priority_txids=_prio)
    rpc.call("syncwithvalidationinterfacequeue")
    rec("omni_listtransactions")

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
    block_hashes = dict(pre_reorg_block_hashes)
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
    check("error-message type-phrasing variant with same code (-3) passes",
          compare_call("omni_getbalance", [], err(-3, "JSON type is not: expected number"), err(-3, "Expected type number, got string")) == [])
    check("UniValue checkType phrasing variant with RPC_MISC_ERROR (-1) passes when expected type agrees",
          compare_call("omni_getproperty", ["three"],
                       err(-1, "JSON value is not an integer as expected"),
                       err(-1, "JSON value of type string is not of expected type number")) == []
          and compare_call("omni_send", ["a", "b", "3", "10"],
                           err(-1, "JSON value is not a string as expected"),
                           err(-1, "JSON value of type number is not of expected type string")) == [])
    check("JSON type errors with different expected types still fail",
          compare_call("omni_send", [],
                       err(-1, "JSON value is not a string as expected"),
                       err(-1, "JSON value of type array is not of expected type number")) != [])
    check("non-type -1 and -3 domain errors are compared verbatim",
          compare_call("omni_send", [],
                       err(-3, "Invalid amount"),
                       err(-3, "Sender has insufficient balance")) != []
          and compare_call("omni_getbalance", [],
                           err(-1, "omni_getbalance help A"),
                           err(-1, "omni_getbalance help B")) != [])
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
              "path_suffix": ".fee", "where_txid": "<txid:funded_send>"}]
    _d36 = {"rpc": "omni_listtransactions", "kind": "value",
            "path": "[2].fee", "inputs": [],
            "element_txid": "<txid:funded_send>"}
    check("list fee allowlist binds to funded_send txid across filtered and unfiltered list calls",
          is_allowed(_d36, _al36)
          and is_allowed(dict(_d36, path="[5].fee", inputs=["alice-addr", "10", "0", "0", "999999999"]), _al36)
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
    _mined = remine_block(_fake, "issuer-addr", 1700000000, priority_txids=("11" * 32,))
    check("reorg re-mine re-applies priority and pins mocktime past the invalidated block",
          _fake.calls == [("prioritisetransaction", ("11" * 32, 0.0, 10000)),
                          ("setmocktime", (1700000001,)),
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

    class _DrainFakeRpc:
        def __init__(self, utxos, sign_complete=True):
            self.calls = []
            self.utxos = utxos
            self.sign_complete = sign_complete

        def call(self, method, *args):
            self.calls.append((method, args))
            if method == "listunspent":
                return self.utxos
            if method == "createrawtransaction":
                return "rawhex"
            if method == "signrawtransactionwithwallet":
                return {"hex": "signedhex", "complete": self.sign_complete}
            if method == "sendrawtransaction":
                return "cc" * 32
            raise AssertionError(f"unexpected RPC {method}")

    _drain_rpc = _DrainFakeRpc([
        {"txid": "aa" * 32, "vout": 1, "amount": 0.99996460},
        {"txid": "bb" * 32, "vout": 2, "amount": 0.00000540},
    ])
    _drain_txid = drain_address_btc(_drain_rpc, "alice-addr", "issuer-addr", keep_sats=4000)
    check("drain_address_btc scopes listunspent to target address and leaves 4000-sat anchor UTXO",
          _drain_txid == "cc" * 32
          and _drain_rpc.calls[0] == ("listunspent", (0, 9999999, ["alice-addr"]))
          and _drain_rpc.calls[1][0] == "createrawtransaction"
          and _drain_rpc.calls[1][1][1]["alice-addr"] == "0.00004000"
          and float(_drain_rpc.calls[1][1][1]["issuer-addr"]) > 0.99)
    _empty_drain_failed = False
    try:
        drain_address_btc(_DrainFakeRpc([]), "alice-addr", "issuer-addr")
    except RuntimeError:
        _empty_drain_failed = True
    _bad_keep_failed = False
    try:
        drain_address_btc(_drain_rpc, "alice-addr", "issuer-addr", keep_sats=500)
    except ValueError:
        _bad_keep_failed = True
    check("drain_address_btc rejects empty UTXO set and out-of-window keep_sats",
          _empty_drain_failed and _bad_keep_failed)
    _fund_rpc = _DrainFakeRpc([{"txid": "a1" * 32, "vout": 0, "amount": 50.0}])
    _fund_res = fund_address_from(_fund_rpc, "issuer-addr", "alice-addr",
                                  amount_sats=100_000_000, fee_sats=10_000)
    check("fund_address_from scopes listunspent to source_address and sends exact amount + change",
          _fund_res == "cc" * 32
          and _fund_rpc.calls[0] == ("listunspent", (1, 9999999, ["issuer-addr"]))
          and _fund_rpc.calls[1][1][1]["alice-addr"] == "1.00000000"
          and _fund_rpc.calls[1][1][1]["issuer-addr"] == "48.99990000")
    _same_addr_failed = False
    try:
        fund_address_from(_fund_rpc, "issuer-addr", "issuer-addr")
    except ValueError:
        _same_addr_failed = True
    _insuff_fund_failed = False
    try:
        fund_address_from(_DrainFakeRpc([{"txid": "a2" * 32, "vout": 0, "amount": 0.5}]),
                          "issuer-addr", "alice-addr")
    except RuntimeError:
        _insuff_fund_failed = True
    check("fund_address_from rejects self-funding and insufficient source UTXOs",
          _same_addr_failed and _insuff_fund_failed)
    _tuple_guard_failed = False
    try:
        record_call(_fake, [], {}, "omni_listtransactions", ())
    except TypeError:
        _tuple_guard_failed = True
    check("record_call rejects un-unpacked tuple arguments like rec('method', ())",
          _tuple_guard_failed)

    # Full run_scenario dry-run against two stateful fake nodes:
    # - upstream_sim sweeps all sender UTXOs to feeAddress on omni_funded_send
    #   (SelectAllCoins + destChange=feeAddress, leaving sender with 0 BTC),
    #   and raises -1 UniValue phrasing on wrong JSON argument types.
    # - mastercoin_sim keeps sender change on senderAddress on omni_funded_send,
    #   rejects sender UTXOs below 1200 sat (GetEconomicThreshold), and raises
    #   Core 24.1 -1 UniValue checkType phrasing on wrong JSON argument types.
    class _ScenarioSimRpc:
        def __init__(self, upstream_mode):
            self.upstream_mode = upstream_mode
            self.height = 0
            self.reorg_epoch = 0
            self.block_hashes = {}
            self.last_omni_txid = None
            self.last_omni_height = 0
            self.n = 0
            self.addrs = [
                "2Mw3uwwsAo3bsU8hgARFjaE5JH1oxsbwYx7",
                "2N65MW5K3TGzx8sC9aj2iP5EdZ1UoyhrVTQ",
                "2NAu8gm3D7qyWoGbtXSNLF83x3BZDBtyFwm",
            ]
            self.utxos = {a: [] for a in self.addrs}
            self.funded_topup_checked = False
            self.prioritised = []

        def _txid(self):
            self.n += 1
            prefix = "aa" if self.upstream_mode else "bb"
            return f"{prefix}{self.n:062x}"

        def _bhash(self, h):
            if h in self.block_hashes:
                return self.block_hashes[h]
            prefix = "cc" if self.upstream_mode else "dd"
            return f"{prefix}{self.reorg_epoch:02x}{h:060x}"

        def with_wallet(self, _name):
            return self

        def call(self, method, *args):
            if any(isinstance(a, tuple) for a in args):
                raise RpcError(-1, "unexpected raw tuple parameter")
            if method == "createwallet":
                return {"name": args[0]}
            if method == "importprivkey":
                return None
            if method == "getaddressesbylabel":
                return {a: {"purpose": "receive"} for a in self.addrs}
            if method == "generatetoaddress":
                count, dest = int(args[0]), args[1]
                out = []
                for _ in range(count):
                    self.height += 1
                    self.utxos[dest].append(50_0000_0000)
                    prefix = "cc" if self.upstream_mode else "dd"
                    bh = f"{prefix}{self.reorg_epoch:02x}{self.height:060x}"
                    self.block_hashes[self.height] = bh
                    out.append(bh)
                return out
            if method in ("getblockcount",):
                if args:
                    raise RpcError(-1, "getblockcount takes no arguments")
                return self.height
            if method == "getblockhash":
                return self._bhash(int(args[0]))
            if method == "getblock":
                return {"hash": args[0], "time": 1700000000 + self.height}
            if method == "invalidateblock":
                self.block_hashes.pop(self.height, None)
                self.height -= 1
                self.reorg_epoch += 1
                return None
            if method in ("setmocktime", "syncwithvalidationinterfacequeue"):
                return None
            if method == "prioritisetransaction":
                self.prioritised.append(args[0])
                return True
            if method == "sendtoaddress":
                dest, amt = args[0], int(round(float(args[1]) * 100_000_000))
                if self.upstream_mode and amt == 1_0000_0000:
                    # Simulate Core 0.20 SelectCoinsBnB sweeping another wallet
                    # address's 1.0 BTC + 540-sat outputs as a changeless match.
                    for other, coins in self.utxos.items():
                        if other != dest and 1_0000_0000 in coins and coins.count(540) >= 2:
                            self.utxos[other] = [c for c in coins if c != 1_0000_0000]
                            break
                self.utxos.setdefault(dest, []).append(amt)
                return self._txid()
            if method == "listunspent":
                minconf = int(args[0])
                target = args[2][0]
                return [{"txid": f"{target}:{i}", "vout": i, "amount": s / 100_000_000}
                        for i, s in enumerate(self.utxos.get(target, []))
                        if minconf >= 0]
            if method == "createrawtransaction":
                return json.dumps({"inputs": args[0], "outputs": args[1]})
            if method == "signrawtransactionwithwallet":
                return {"hex": args[0], "complete": True}
            if method == "sendrawtransaction":
                spec = json.loads(args[0])
                spent_by_addr = {}
                for inp in spec["inputs"]:
                    src_addr, idx_str = inp["txid"].rsplit(":", 1)
                    spent_by_addr.setdefault(src_addr, set()).add(int(idx_str))
                for src_addr, idxs in spent_by_addr.items():
                    self.utxos[src_addr] = [
                        s for i, s in enumerate(self.utxos.get(src_addr, []))
                        if i not in idxs
                    ]
                for out_addr, val_str in spec["outputs"].items():
                    self.utxos.setdefault(out_addr, []).append(
                        int(round(float(val_str) * 100_000_000)))
                return self._txid()
            if method == "omni_funded_send":
                sender, recv, _pid, _amt, fee_addr = args
                eligible = [s for s in self.utxos.get(sender, []) if s >= 1200]
                if not eligible:
                    raise RpcError(-212, "Error choosing inputs for the send transaction")
                if sum(eligible) < 4480:
                    if not [s for s in self.utxos.get(fee_addr, []) if s >= 20000]:
                        raise RpcError(-212, "Error choosing inputs for the send transaction")
                    self.funded_topup_checked = True
                if self.upstream_mode:
                    # Upstream v0.12.0.1 sweeps all sender coins to feeAddress.
                    self.utxos[sender] = []
                else:
                    self.utxos[sender] = [max(sum(eligible) - 3940, 50_0000_0000 if sum(eligible) < 4480 else 0)]
                self.utxos[recv].append(540)
                return self._txid()
            if method in ("omni_send", "omni_sendissuancemanaged", "omni_sendgrant",
                          "omni_sendenablefreezing", "omni_sendfreeze",
                          "omni_sendunfreeze", "omni_sendissuancefixed", "omni_sendtrade"):
                if method == "omni_send":
                    if not isinstance(args[3], str):
                        msg = ("JSON value is not a string as expected" if self.upstream_mode
                               else "JSON value of type number is not of expected type string")
                        raise RpcError(-1, msg)
                    if not re.match(r"^[2m][A-Za-z0-9]+$", str(args[1])):
                        raise RpcError(-5, "Invalid address")
                    val = float(args[3])
                    if val <= 0:
                        raise RpcError(-3, "Invalid amount")
                    if val > 100000:
                        raise RpcError(-3, "Sender has insufficient balance")
                sender = args[0]
                eligible = [s for s in self.utxos.get(sender, []) if s >= 1200]
                if not eligible or sum(eligible) < 4500:
                    raise RpcError(-206, "Error with selected inputs for the send transaction")
                self.utxos[sender] = [eligible[0] - 3940] + eligible[1:]
                if method in ("omni_send", "omni_sendgrant"):
                    self.utxos[args[1]].append(540)
                txid = self._txid()
                self.last_omni_txid = txid
                self.last_omni_height = self.height + 1
                return txid
            if method == "omni_getbalance":
                if not re.match(r"^[2m][A-Za-z0-9]+$", str(args[0])):
                    raise RpcError(-5, "Invalid address")
                if not isinstance(args[1], int):
                    msg = ("JSON value is not an integer as expected" if self.upstream_mode
                           else "JSON value of type string is not of expected type number")
                    raise RpcError(-1, msg)
                if args[1] < 1:
                    raise RpcError(-8, "Property identifier is out of range")
                if args[1] > 10:
                    raise RpcError(-8, "Property identifier does not exist")
                return {"balance": "10.00000000", "reserved": "0.00000000", "frozen": "0.00000000"}
            if method == "omni_getproperty":
                if not isinstance(args[0], int):
                    msg = ("JSON value is not an integer as expected" if self.upstream_mode
                           else "JSON value of type string is not of expected type number")
                    raise RpcError(-1, msg)
                if args[0] < 1:
                    raise RpcError(-8, "Property identifier is out of range")
                if args[0] > 10:
                    raise RpcError(-8, "Property identifier does not exist")
                return {"propertyid": args[0], "totaltokens": "1000.00000000" if args[0] == 3 else "500"}
            if method in ("omni_getallbalancesforaddress", "omni_getallbalancesforid",
                          "omni_getwalletbalances", "omni_listproperties",
                          "omni_listblocktransactions"):
                return []
            if method == "omni_listtransactions":
                if args and not isinstance(args[0], str):
                    msg = ("JSON value is not a string as expected" if self.upstream_mode
                           else "JSON value of type array is not of expected type string")
                    raise RpcError(-1, msg)
                if self.last_omni_txid and self.last_omni_height <= self.height:
                    return [{"txid": self.last_omni_txid,
                             "block": self.last_omni_height,
                             "blockhash": self._bhash(self.last_omni_height),
                             "confirmations": self.height - self.last_omni_height + 1}]
                return []
            if method == "omni_gettransaction":
                if args[0] == "00" * 32:
                    raise RpcError(-5, "No information available about transaction")
                # Last plain BTC send txid is the most recent txid (self.n)
                if args[0].endswith(f"{self.n:062x}"):
                    raise RpcError(-5, "No Omni Layer Protocol transaction")
                return {"txid": args[0], "fee": "0.00003940", "confirmations": 1, "valid": True}
            raise AssertionError(f"unhandled RPC in scenario simulator: {method}({args})")

    class _SimNode:
        def __init__(self, label, upstream_mode):
            self.label = label
            self.rpc = _ScenarioSimRpc(upstream_mode)
            self.wallet = None

    _up_node = _SimNode("upstream", True)
    _mc_node = _SimNode("mastercoin", False)
    _up_calls, _up_idmap = run_scenario(_up_node)
    _mc_calls, _mc_idmap = run_scenario(_mc_node)
    _sim_diffs = (validate_scenario(_up_calls, "upstream")
                  + validate_scenario(_mc_calls, "mastercoin"))
    for _a, _b in zip(_up_calls, _mc_calls):
        _na = normalize_inputs(_a["inputs"], _up_idmap)
        _nb = normalize_inputs(_b["inputs"], _mc_idmap)
        if (_a["rpc"], _na) != (_b["rpc"], _nb):
            _sim_diffs.append({"rpc": "<scenario>", "kind": "scenario_misalignment"})
            continue
        _sim_diffs.extend(compare_call(_a["rpc"], _na,
                                       normalize_capture(_a["capture"], _up_idmap),
                                       normalize_capture(_b["capture"], _mc_idmap)))
    check("full run_scenario simulation succeeds with zero diffs across upstream SelectAllCoins sweep and Core 0.20/24.1 JSON type errors",
          len(_up_calls) == len(_mc_calls)
          and _sim_diffs == []
          and _up_node.rpc.funded_topup_checked
          and _mc_node.rpc.funded_topup_checked
          and len(_up_node.rpc.prioritised) == 2
          and len(_mc_node.rpc.prioritised) == 2)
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
