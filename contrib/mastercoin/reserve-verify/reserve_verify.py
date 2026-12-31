#!/usr/bin/env python3
"""USDT liabilities snapshot, Merkle root, MCPR1 anchor payload, verify command.

Python 3 standard library only. NOT an audit. Not affiliated with Tether.
Experimental, not audited. See README.md "Limits".

Source labels: every value carries one of "chain", "tether-published",
"third-party-index", "input". A "chain" value must match the saved raw
chain response; the verifier recomputes it and fails otherwise.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import urllib.request
import urllib.error

try:
    import btc_balances as btc
except ImportError:  # running as a script from this directory
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import btc_balances as btc

FORMAT = "mastercoin-reserve-verify/v1"
ALLOWED_SOURCES = {"chain", "tether-published", "third-party-index", "input"}
CHAINS = ["ethereum", "omni", "tron"]  # sorted; leaves ordered by chain name
ETH_USDT = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
TRON_USDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
OMNI_PROPERTY = 31
DEFAULT_ETH_ENDPOINT = "https://ethereum-rpc.publicnode.com"
DEFAULT_TRON_ENDPOINT = "https://api.trongrid.io"
TOTAL_SUPPLY_SELECTOR = "0x18160ddd"
LEAF_TYPES = {"chain_supply", "btc_address_balance"}
# A "chain" label is used for BTC only from the user's own node;
# explorer-derived BTC values are labelled "third-party-index".
BTC_SOURCE_LABELS = {btc.SOURCE_NODE: "chain", btc.SOURCE_EXPLORER: "third-party-index"}

class VerifyError(ValueError):
    pass

# ---------------------------------------------------------------- amounts
def parse_amount(value, field="amount"):
    """Return int base units. Reject floats/bools/non-integer strings."""
    if isinstance(value, bool) or isinstance(value, float):
        raise VerifyError(f"{field}: float/bool amount rejected: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise VerifyError(f"{field}: negative amount")
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s or not s.isdigit():
            raise VerifyError(f"{field}: non-integer amount rejected: {value!r}")
        return int(s)
    raise VerifyError(f"{field}: non-integer amount rejected: {value!r}")

def amount_str(value, field="amount"):
    return str(parse_amount(value, field))

def parse_decimal_to_base_units(text, decimals, field="amount"):
    """Parse a non-negative decimal string (no exponent, no float) to base units."""
    if not isinstance(text, str):
        raise VerifyError(f"{field}: expected decimal string, got {type(text).__name__}")
    s = text.strip()
    if not s or s.startswith(("+", "-", ".")) or s.endswith(".") or "e" in s.lower():
        raise VerifyError(f"{field}: invalid decimal {text!r}")
    if s.count(".") > 1 or not all(c.isdigit() or c == "." for c in s):
        raise VerifyError(f"{field}: invalid decimal {text!r}")
    whole, _, frac = s.partition(".")
    if len(frac) > decimals:
        raise VerifyError(f"{field}: too many decimal places in {text!r}")
    return int(whole or "0") * (10 ** decimals) + int((frac + "0" * decimals)[:decimals] or "0")

# ---------------------------------------------------------------- canonical / merkle
def canonical_bytes(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def leaf_hash(leaf) -> bytes:
    return hashlib.sha256(b"\x00" + canonical_bytes(leaf)).digest()

def merkle_root(leaves) -> str:
    """Leaves ordered by chain name. leaf=SHA256(0x00||leaf), node=SHA256(0x01||L||R),
    odd node promoted unchanged."""
    ordered = sorted(leaves, key=lambda x: x["chain"])
    if not ordered:
        return "0" * 64
    level = [leaf_hash(x) for x in ordered]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest())
            else:
                nxt.append(level[i])
        level = nxt
    return level[0].hex()

def field(value, source):
    if source not in ALLOWED_SOURCES:
        raise VerifyError(f"invalid source label {source!r}")
    return {"value": value, "source": source}

# ---------------------------------------------------------------- raw parsers
def _rpc_result(raw, key):
    obj = raw.get(key) if isinstance(raw, dict) else None
    if not isinstance(obj, dict) or "result" not in obj:
        raise VerifyError(f"raw response missing result for {key}")
    if obj.get("error"):
        raise VerifyError(f"raw response error for {key}: {obj['error']}")
    return obj["result"]

def parse_ethereum_raw(raw):
    block = _rpc_result(raw, "block")
    block_after = _rpc_result(raw, "block_after")
    supply_hex = _rpc_result(raw, "total_supply_call")
    if not isinstance(block, dict) or not isinstance(block_after, dict):
        raise VerifyError("ethereum raw block not an object")
    if block.get("hash") != block_after.get("hash"):
        raise VerifyError("ethereum block hash changed between reads (reorg/check failed)")
    if block.get("number") != block_after.get("number"):
        raise VerifyError("ethereum block number changed between reads")
    height = int(block["number"], 16)
    total = int(supply_hex, 16)
    return {"chain": "ethereum", "block_height": height, "block_hash": block["hash"],
            "block_time": int(block["timestamp"], 16) if block.get("timestamp") else None,
            "total_supply_base_units": str(total)}

def parse_tron_raw(raw):
    # TronGrid-style: block may be {blockID, block_header:{raw_data:{number,...}}}
    block = raw.get("block")
    if isinstance(block, dict) and "result" in block:
        block = block["result"]
    call = raw.get("total_supply_call")
    if isinstance(call, dict) and isinstance(call.get("result"), dict) and "constant_result" in call["result"]:
        call = call["result"]
    if not isinstance(block, dict) or not isinstance(call, dict):
        raise VerifyError("tron raw missing block/call objects")
    try:
        height = int(block["block_header"]["raw_data"]["number"])
        block_id = block["blockID"]
    except Exception as exc:
        raise VerifyError(f"tron raw block shape invalid: {exc}") from exc
    results = call.get("constant_result") or []
    if not results:
        raise VerifyError("tron raw missing constant_result")
    total = int(results[0], 16)
    ts = block["block_header"]["raw_data"].get("timestamp")
    return {"chain": "tron", "block_height": height, "block_hash": block_id,
            "block_time": int(ts) // 1000 if ts else None,
            "total_supply_base_units": str(total)}

def parse_omni_raw(raw):
    prop = _rpc_result(raw, "property")
    height = _rpc_result(raw, "blockcount")
    block_hash = _rpc_result(raw, "blockhash")
    if not isinstance(prop, dict):
        raise VerifyError("omni raw property not an object")
    # totaltokens is a decimal string in Omni (8 decimals for divisible property 31)
    total_raw = prop.get("totaltokens")
    if isinstance(total_raw, str) and "." in total_raw:
        total = parse_decimal_to_base_units(total_raw, 8, "omni totaltokens")
    else:
        total = parse_amount(total_raw, "omni totaltokens")
    if int(height) < 0:
        raise VerifyError("omni blockcount negative")
    return {"chain": "omni", "block_height": int(height), "block_hash": block_hash,
            "block_time": None, "total_supply_base_units": str(total)}

PARSERS = {"ethereum": parse_ethereum_raw, "tron": parse_tron_raw, "omni": parse_omni_raw}

def build_leaf(chain, raw, raw_ref, endpoint, synthetic=False, treasury=None):
    if chain not in CHAINS:
        raise VerifyError(f"unknown chain {chain}")
    if raw is None:
        leaf = {
            "leaf_type": "chain_supply", "chain": chain,
            "read_status": field("NOT READ", "input"),
            "block_height": field(None, "input"),
            "block_hash": field(None, "input"),
            "total_supply_base_units": field(None, "input"),
            "raw_response_ref": field(raw_ref, "input"),
            "endpoint": field(endpoint, "input"),
        }
        if chain == "omni":
            leaf["property_id"] = field(OMNI_PROPERTY, "input")
        return leaf
    parsed = PARSERS[chain](raw)
    leaf = {
        "leaf_type": "chain_supply", "chain": chain,
        "read_status": field("READ", "chain"),
        "block_height": field(parsed["block_height"], "chain"),
        "block_hash": field(parsed["block_hash"], "chain"),
        "total_supply_base_units": field(parsed["total_supply_base_units"], "chain"),
        "raw_response_ref": field(raw_ref, "input"),
        "endpoint": field(endpoint, "input"),
        "synthetic_fixture": field(bool(synthetic), "input"),
    }
    if parsed.get("block_time") is not None:
        leaf["block_time_unix"] = field(parsed["block_time"], "chain")
    if chain == "ethereum":
        leaf["contract"] = field(ETH_USDT, "input")
    elif chain == "tron":
        leaf["contract"] = field(TRON_USDT, "input")
    elif chain == "omni":
        leaf["property_id"] = field(OMNI_PROPERTY, "input")
    if treasury:
        # treasury: {"source": str, "addresses": [...], "balances_base_units": {addr: str}}
        balances = treasury.get("balances_base_units") or {}
        total_treasury = 0
        recorded = []
        for addr in treasury.get("addresses") or []:
            if addr not in balances:
                raise VerifyError(f"treasury address {addr} has no chain-read balance")
            bal = parse_amount(balances[addr], "treasury balance")
            total_treasury += bal
            recorded.append({"address": field(addr, "input"),
                             "balance_base_units": field(str(bal), "chain")})
        total_supply = parse_amount(parsed["total_supply_base_units"])
        leaf["treasury"] = {
            "source": field(treasury.get("source", ""), "input"),
            "addresses": recorded,
            "treasury_total_base_units": field(str(total_treasury), "chain"),
            "authorized_minus_treasury_base_units": field(str(total_supply - total_treasury), "chain"),
        }
    return leaf

def build_btc_leaf(address_source, entries, raw, raw_ref, endpoint, source_type, synthetic=False):
    """One btc_address_balance leaf. Amounts are satoshis, kept
    separate from USDT totals; no solvency or control claim."""
    if source_type not in BTC_SOURCE_LABELS:
        raise VerifyError(f"unknown btc source_type {source_type!r}")
    if raw is None:
        raise VerifyError("btc leaf requires a raw response (NOT READ is not recorded for BTC)")
    label = BTC_SOURCE_LABELS[source_type]
    try:
        parsed = btc.parse_btc_raw(raw, entries)
    except btc.BtcError as exc:
        raise VerifyError(str(exc)) from exc
    if parsed["source_type"] != source_type:
        raise VerifyError("btc raw source_type does not match leaf source_type")
    if parsed["endpoint"] is not None and parsed["endpoint"] != endpoint:
        raise VerifyError("btc raw endpoint does not match leaf endpoint")
    recorded = [{"address": field(e["address"], "input"),
                 "address_type": field(e["address_type"], "input"),
                 "balance_satoshis": field(str(parsed["balances"][e["address"]]), label)}
                for e in entries]
    return {
        "leaf_type": "btc_address_balance", "chain": "bitcoin",
        "read_status": field("READ", "input"),
        "block_height": field(parsed["block_height"], label),
        "block_hash": field(parsed["block_hash"], label),
        "total_balance_satoshis": field(str(parsed["total_balance_satoshis"]), label),
        "addresses": recorded,
        "address_list_source": field(address_source, "input"),
        "btc_source_type": field(source_type, "input"),
        "endpoint": field(endpoint, "input"),
        "raw_response_ref": field(raw_ref, "input"),
        "synthetic_fixture": field(bool(synthetic), "input"),
    }

def verify_btc_leaf(leaf, raw_by_ref):
    for name in ("read_status", "block_height", "block_hash", "total_balance_satoshis",
                 "address_list_source", "btc_source_type", "endpoint", "raw_response_ref"):
        _check_field(leaf, name)
    if leaf["read_status"]["value"] != "READ":
        raise VerifyError("bitcoin: btc leaf must be READ")
    source_type = leaf["btc_source_type"]["value"]
    if source_type not in BTC_SOURCE_LABELS:
        raise VerifyError(f"bitcoin: unknown btc_source_type {source_type!r}")
    label = BTC_SOURCE_LABELS[source_type]
    for name in ("block_height", "block_hash", "total_balance_satoshis"):
        if leaf[name]["source"] != label:
            raise VerifyError(f"bitcoin: {name} must be labelled {label} for source {source_type}")
    bh = leaf["block_height"]["value"]
    if isinstance(bh, bool) or not isinstance(bh, int) or bh < 0:
        raise VerifyError("bitcoin: block_height must be a non-negative int")
    total_value = leaf["total_balance_satoshis"]["value"]
    if not isinstance(total_value, str):
        raise VerifyError("bitcoin: total_balance_satoshis must be a decimal string")
    addresses = leaf.get("addresses")
    if not isinstance(addresses, list) or not addresses:
        raise VerifyError("bitcoin: addresses must be a non-empty list")
    if len(addresses) > btc.MAX_ADDRESSES:
        raise VerifyError("bitcoin: address list exceeds bound")
    entries, seen_keys = [], set()
    leaf_total = 0
    for item in addresses:
        if not isinstance(item, dict):
            raise VerifyError("bitcoin: address entry is not an object")
        for name in ("address", "address_type", "balance_satoshis"):
            _check_field(item, name)
        if item["balance_satoshis"]["source"] != label:
            raise VerifyError("bitcoin: balance_satoshis source label mismatch")
        try:
            decoded = btc.decode_address(item["address"]["value"])
            sats = btc.parse_satoshis(item["balance_satoshis"]["value"], "balance_satoshis")
        except btc.BtcError as exc:
            raise VerifyError(str(exc)) from exc
        if decoded["address"] != item["address"]["value"]:
            raise VerifyError("bitcoin: address is not in normalized form")
        if decoded["address_type"] != item["address_type"]["value"]:
            raise VerifyError("bitcoin: address_type does not match decoded address")
        if decoded["key"] in seen_keys:
            raise VerifyError("bitcoin: duplicate address (equivalent spelling) in leaf")
        seen_keys.add(decoded["key"])
        leaf_total += sats
        if leaf_total > btc.MAX_SATOSHIS:
            raise VerifyError("bitcoin: sum exceeds 21,000,000 BTC in satoshis")
        entries.append(decoded)
    if [e["address"] for e in entries] != sorted(e["address"] for e in entries):
        raise VerifyError("bitcoin: addresses not in deterministic (sorted normalized) order")
    try:
        leaf_total_checked = btc.parse_satoshis(total_value, "total_balance_satoshis")
    except btc.BtcError as exc:
        raise VerifyError(str(exc)) from exc
    if leaf_total_checked != leaf_total:
        raise VerifyError("bitcoin: total_balance_satoshis does not equal the sum of per-address balances")
    ref = leaf["raw_response_ref"]["value"]
    raw = raw_by_ref.get(ref)
    if raw is None:
        raise VerifyError(f"bitcoin: saved raw response {ref} missing")
    meta = raw.get("_meta") if isinstance(raw, dict) else None
    if not isinstance(meta, dict):
        raise VerifyError("bitcoin: raw response missing _meta")
    if meta.get("source_type") != source_type:
        raise VerifyError("bitcoin: raw _meta source_type does not match leaf")
    if meta.get("endpoint") != leaf["endpoint"]["value"]:
        raise VerifyError("bitcoin: raw _meta endpoint does not match leaf endpoint")
    try:
        parsed = btc.parse_btc_raw(raw, sorted(entries, key=lambda e: e["address"]))
    except btc.BtcError as exc:
        raise VerifyError(str(exc)) from exc
    if meta.get("height") != parsed["block_height"] or meta.get("hash") != parsed["block_hash"]:
        raise VerifyError("bitcoin: raw _meta height/hash does not match raw tip")
    if parsed["block_height"] != bh:
        raise VerifyError("bitcoin: block height mismatch vs raw")
    if parsed["block_hash"] != leaf["block_hash"]["value"]:
        raise VerifyError("bitcoin: block hash mismatch vs raw")
    if str(parsed["total_balance_satoshis"]) != total_value:
        raise VerifyError("bitcoin: total does not match saved raw response")
    for item in addresses:
        addr = item["address"]["value"]
        if str(parsed["balances"][addr]) != item["balance_satoshis"]["value"]:
            raise VerifyError(f"bitcoin: balance for {addr} does not match saved raw response")

def compare_published(leaves, published):
    """published: {retrieved_at, source_url, values:{chain:{total_...: str}}, explanations:{chain:str}}"""
    diffs = []
    vals = (published or {}).get("values") or {}
    explanations = (published or {}).get("explanations") or {}
    for leaf in sorted(leaves, key=lambda x: x["chain"]):
        chain = leaf["chain"]
        if leaf.get("leaf_type") != "chain_supply" or chain not in vals:
            continue
        chain_total = leaf["total_supply_base_units"]["value"]
        pub_total = vals[chain].get("total_supply_base_units")
        if pub_total is not None:
            pub_total = amount_str(pub_total, "published total")
        if chain_total is None or pub_total is None:
            diff = None
        else:
            diff = str(int(chain_total) - int(pub_total))
        entry = {
            "chain": field(chain, "input"),
            "chain_total_supply_base_units": field(chain_total, "chain"),
            "published_total_supply_base_units": field(pub_total, "tether-published"),
            "difference_base_units": field(diff, "tether-published"),
            "published_source_url": field((published or {}).get("source_url"), "tether-published"),
            "published_retrieved_at": field((published or {}).get("retrieved_at"), "tether-published"),
        }
        if diff not in (None, "0"):
            entry["label"] = field(explanations.get(chain) or "unexplained", "input")
        else:
            entry["label"] = field("match" if diff == "0" else "not-comparable", "input")
        diffs.append(entry)
    return diffs

def build_snapshot(leaves, published=None):
    ordered = sorted(leaves, key=lambda x: x["chain"])
    chains = [x["chain"] for x in ordered]
    if len(set(chains)) != len(chains):
        raise VerifyError("duplicate chain leaf")
    snap = {
        "format": FORMAT,
        "asset": "USDT",
        "note": "NOT an audit; no affiliation with Tether; experimental, not audited.",
        "chains": chains,
        "leaf_types_reserved": ["chain_supply", "btc_address_balance"],
        "merkle_root": merkle_root(ordered),
        "leaves": ordered,
    }
    if published is not None:
        snap["published_comparison"] = compare_published(ordered, published)
    return snap

# ---------------------------------------------------------------- HTTP readers (live)
def _post_json(url, payload, timeout=30):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - user-chosen endpoint
        return json.loads(resp.read().decode())

def _get_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode())

def read_ethereum(endpoint, height=None):
    tag = hex(height) if height is not None else "latest"
    block = _post_json(endpoint, {"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [tag, False]})
    if not block.get("result"):
        raise VerifyError("ethereum eth_getBlockByNumber returned no result")
    num = block["result"]["number"]
    call = _post_json(endpoint, {"jsonrpc": "2.0", "id": 2, "method": "eth_call",
                                 "params": [{"to": ETH_USDT, "data": TOTAL_SUPPLY_SELECTOR}, num]})
    block_after = _post_json(endpoint, {"jsonrpc": "2.0", "id": 3, "method": "eth_getBlockByNumber", "params": [num, False]})
    raw = {"block": block, "total_supply_call": call, "block_after": block_after}
    parsed = parse_ethereum_raw(raw)  # fails if hash changed
    return raw, parsed

def read_tron(endpoint, height=None):
    base = endpoint.rstrip("/")
    if height is None:
        block = _post_json(base + "/wallet/getnowblock", {})
    else:
        block = _post_json(base + "/wallet/getblockbynum", {"num": int(height)})
    call = _post_json(base + "/wallet/triggerconstantcontract", {
        "owner_address": "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb", "contract_address": TRON_USDT, "function_selector": "totalSupply()", "parameter": ""})
    raw = {"block": block, "total_supply_call": call}
    return raw, parse_tron_raw(raw)

def read_omni(endpoint, height=None):
    def rpc(method, params):
        return _post_json(endpoint, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    count = rpc("getblockcount", [])
    h = int(count["result"]) if height is None else int(height)
    raw = {"property": rpc("omni_getproperty", [OMNI_PROPERTY]),
           "blockcount": {"result": h},
           "blockhash": rpc("getblockhash", [h])}
    return raw, parse_omni_raw(raw)

def refetch_leaf(leaf, endpoints):
    chain = leaf["chain"]
    height = leaf["block_height"]["value"]
    if leaf["read_status"]["value"] != "READ" or height is None:
        return
    ep = endpoints.get(chain)
    if not ep:
        raise VerifyError(f"--refetch: no endpoint for {chain}")
    if chain == "ethereum":
        _, parsed = read_ethereum(ep, height)
    elif chain == "tron":
        _, parsed = read_tron(ep, height)
    elif chain == "omni":
        _, parsed = read_omni(ep, height)
    else:
        raise VerifyError(chain)
    if parsed["block_hash"] != leaf["block_hash"]["value"]:
        raise VerifyError(f"--refetch {chain}: block hash mismatch at height {height}")
    if parsed["total_supply_base_units"] != leaf["total_supply_base_units"]["value"]:
        raise VerifyError(f"--refetch {chain}: total supply mismatch at height {height}")

# ---------------------------------------------------------------- secp256k1 / BIP340 (pure python, stdlib)
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _point_add(p, q):
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and p[1] != q[1]: return None
    if p == q:
        lam = (3 * p[0] * p[0]) * pow(2 * p[1], -1, _P) % _P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, _P) % _P
    x = (lam * lam - p[0] - q[0]) % _P
    return (x, (lam * (p[0] - x) - p[1]) % _P)

def _point_mul(p, k):
    r = None
    while k:
        if k & 1: r = _point_add(r, p)
        p = _point_add(p, p); k >>= 1
    return r

def _tagged_hash(tag: str, data: bytes) -> bytes:
    th = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(th + th + data).digest()

def _lift_x(x):
    if x >= _P: raise VerifyError("x out of range")
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y_sq: raise VerifyError("x not on curve")
    return (x, y if y % 2 == 0 else _P - y)

def xonly_pubkey(secret: int) -> bytes:
    if not (1 <= secret < _N): raise VerifyError("secret key out of range")
    return _point_mul(_G, secret)[0].to_bytes(32, "big")

def bip340_sign(secret: int, msg32: bytes, aux: bytes) -> bytes:
    if len(msg32) != 32 or len(aux) != 32: raise VerifyError("bip340 sign input length")
    d0 = secret
    pt = _point_mul(_G, d0)
    d = d0 if pt[1] % 2 == 0 else _N - d0
    pk = pt[0].to_bytes(32, "big")
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), _tagged_hash("BIP0340/aux", aux)))
    rand = _tagged_hash("BIP0340/nonce", t + pk + msg32)
    k0 = int.from_bytes(rand, "big") % _N
    if k0 == 0: raise VerifyError("bip340 nonce zero")
    rp = _point_mul(_G, k0)
    k = k0 if rp[1] % 2 == 0 else _N - k0
    r = rp[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", r + pk + msg32), "big") % _N
    sig = r + ((k + e * d) % _N).to_bytes(32, "big")
    if not bip340_verify(pk, msg32, sig): raise VerifyError("bip340 self-verify failed")
    return sig

def bip340_verify(pubkey32: bytes, msg32: bytes, sig64: bytes) -> bool:
    try:
        if len(pubkey32) != 32 or len(msg32) != 32 or len(sig64) != 64: return False
        p = _lift_x(int.from_bytes(pubkey32, "big"))
        r = int.from_bytes(sig64[:32], "big"); s = int.from_bytes(sig64[32:], "big")
        if r >= _P or s >= _N: return False
        e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pubkey32 + msg32), "big") % _N
        # R = s*G - e*P
        rpt = _point_add(_point_mul(_G, s), _point_mul(p, _N - e))
        return rpt is not None and rpt[1] % 2 == 0 and rpt[0] == r
    except Exception:
        return False

# ---------------------------------------------------------------- MCPR1
def signing_digest(claim) -> bytes:
    # Mirrors rust/crates/mastercoin-issuer/src/proof_of_reserve.rs signing_digest()
    tag = claim["network_tag"].encode()
    pre = struct.pack(">I", len(tag)) + tag
    pre += struct.pack(">I", claim["property_id"])
    pre += struct.pack(">Q", claim["epoch"])
    pre += struct.pack(">Q", claim["l1_circulating_atomic"])
    pre += struct.pack(">Q", claim["l2_shielded_locked_atomic"])
    pre += struct.pack(">Q", claim["offchain_reserves_atomic"])
    pre += bytes.fromhex(claim["issuer_pubkey"])
    pre += bytes.fromhex(claim["auditor_pubkey"])
    pre += bytes.fromhex(claim["report_sha256"])
    pre += bytes.fromhex(claim["attestation_uri_sha256"])
    pre += struct.pack(">Q", claim["timestamp_unix"])
    pre += struct.pack(">Q", claim["expiry_unix"])
    return _tagged_hash("MC_ISSUER_POR_V1", pre)

def validate_claim(claim):
    if claim["property_id"] < 1: raise VerifyError("property_id must be >=1")
    if claim["epoch"] < 1: raise VerifyError("epoch must be >=1")
    if claim["offchain_reserves_atomic"] < claim["l1_circulating_atomic"]:
        raise VerifyError("offchain_reserves < l1_circulating (MCPR1 solvency check)")
    if claim["l2_shielded_locked_atomic"] > claim["l1_circulating_atomic"]:
        raise VerifyError("l2_shielded_locked > l1_circulating")
    if claim["issuer_pubkey"] == claim["auditor_pubkey"]:
        raise VerifyError("issuer and auditor keys must differ")
    if claim["report_sha256"] == "0" * 64: raise VerifyError("report_sha256 must be non-zero")
    if claim["expiry_unix"] <= claim["timestamp_unix"] or claim["timestamp_unix"] == 0:
        raise VerifyError("expiry must be > non-zero timestamp")
    if claim["expiry_unix"] >= (1 << 48): raise VerifyError("expiry exceeds u48")

def encode_mcpr1(claim, digest: bytes) -> bytes:
    validate_claim(claim)
    if len(digest) != 32 or digest == b"\x00" * 32: raise VerifyError("attestation_digest must be non-zero 32B")
    out = b"MCPR1" + bytes([1])
    out += struct.pack(">I", claim["property_id"])
    out += struct.pack(">Q", claim["epoch"])
    out += struct.pack(">Q", claim["l1_circulating_atomic"])
    out += struct.pack(">Q", claim["offchain_reserves_atomic"])
    out += struct.pack(">Q", claim["expiry_unix"])[2:]
    out += digest
    assert len(out) == 72
    return out

def decode_mcpr1(data: bytes):
    if len(data) != 72 or data[:5] != b"MCPR1" or data[5] != 1:
        raise VerifyError("invalid MCPR1 payload")
    d = {"property_id": struct.unpack(">I", data[6:10])[0], "epoch": struct.unpack(">Q", data[10:18])[0],
         "l1_circulating_atomic": struct.unpack(">Q", data[18:26])[0],
         "offchain_reserves_atomic": struct.unpack(">Q", data[26:34])[0],
         "expiry_unix": struct.unpack(">Q", b"\x00\x00" + data[34:40])[0],
         "attestation_digest": data[40:72].hex()}
    if d["property_id"] < 1 or d["epoch"] < 1: raise VerifyError("MCPR1 property/epoch <1")
    if d["offchain_reserves_atomic"] < d["l1_circulating_atomic"]: raise VerifyError("MCPR1 solvency violation")
    if d["attestation_digest"] == "0" * 64: raise VerifyError("MCPR1 digest zero")
    return d

def wrap_class_c(anchor72: bytes) -> bytes:
    pushed = b"omni" + struct.pack(">HH", 0, 200) + anchor72
    if len(pushed) <= 75:
        script = b"\x6a" + bytes([len(pushed)]) + pushed
    else:
        script = b"\x6a\x4c" + bytes([len(pushed)]) + pushed
    if len(script) > 83: raise VerifyError("Class C script exceeds 83 bytes")
    return script

def unwrap_class_c(script: bytes) -> bytes:
    if len(script) > 83 or len(script) < 2 or script[0] != 0x6A: raise VerifyError("invalid OP_RETURN script")
    op = script[1]
    if 1 <= op <= 75: push_len, off = op, 2
    elif op == 0x4C:
        if len(script) < 3 or script[2] <= 75: raise VerifyError("non-minimal OP_PUSHDATA1")
        push_len, off = script[2], 3
    else: raise VerifyError("unsupported push opcode")
    if off + push_len != len(script): raise VerifyError("push length mismatch")
    pushed = script[off:]
    if pushed[:4] != b"omni" or pushed[4:8] != struct.pack(">HH", 0, 200):
        raise VerifyError("missing omni AnyData header")
    return pushed[8:]

def make_attestation(snapshot_bytes: bytes, issuer_secret: int, auditor_secret: int,
                     epoch=1, timestamp_unix=1767225600, expiry_unix=1893456000, network_tag="mainnet"):
    """Neutral amounts 0/0: no solvency claim (see README). report_sha256 binds snapshot."""
    if issuer_secret == auditor_secret: raise VerifyError("issuer/auditor secrets must differ")
    claim = {
        "network_tag": network_tag, "property_id": OMNI_PROPERTY, "epoch": int(epoch),
        "l1_circulating_atomic": 0, "l2_shielded_locked_atomic": 0, "offchain_reserves_atomic": 0,
        "issuer_pubkey": xonly_pubkey(issuer_secret).hex(),
        "auditor_pubkey": xonly_pubkey(auditor_secret).hex(),
        "report_sha256": sha256_hex(snapshot_bytes),
        "attestation_uri_sha256": "0" * 64,
        "timestamp_unix": int(timestamp_unix), "expiry_unix": int(expiry_unix),
        "amounts_note": "0/0 neutral: MCPR1 requires offchain>=l1; 0/0 makes no solvency claim about USDT.",
    }
    validate_claim(claim)
    digest = signing_digest(claim)
    import secrets as _secrets
    att = dict(claim)
    att["attestation_digest"] = digest.hex()
    att["issuer_sig"] = bip340_sign(issuer_secret, digest, _secrets.token_bytes(32)).hex()
    att["auditor_sig"] = bip340_sign(auditor_secret, digest, _secrets.token_bytes(32)).hex()
    anchor = encode_mcpr1(claim, digest)
    att["mcpr1_anchor_hex"] = anchor.hex()
    att["mcpr1_class_c_script_hex"] = wrap_class_c(anchor).hex()
    return att

def verify_attestation(att, snapshot_bytes: bytes):
    claim_keys = ["network_tag", "property_id", "epoch", "l1_circulating_atomic",
                  "l2_shielded_locked_atomic", "offchain_reserves_atomic", "issuer_pubkey",
                  "auditor_pubkey", "report_sha256", "attestation_uri_sha256",
                  "timestamp_unix", "expiry_unix"]
    claim = {k: att[k] for k in claim_keys}
    validate_claim(claim)
    if claim["report_sha256"] != sha256_hex(snapshot_bytes):
        raise VerifyError("attestation report_sha256 mismatch with snapshot SHA-256")
    digest = signing_digest(claim)
    if att.get("attestation_digest") != digest.hex():
        raise VerifyError("attestation digest mismatch (recomputed signing digest)")
    if not bip340_verify(bytes.fromhex(claim["issuer_pubkey"]), digest, bytes.fromhex(att["issuer_sig"])):
        raise VerifyError("issuer BIP340 signature invalid")
    if not bip340_verify(bytes.fromhex(claim["auditor_pubkey"]), digest, bytes.fromhex(att["auditor_sig"])):
        raise VerifyError("auditor BIP340 signature invalid")
    return digest

# ---------------------------------------------------------------- verify
def _reject_floats(text):
    def _bad(x): raise VerifyError(f"float amount/value in JSON rejected: {x}")
    return json.loads(text, parse_float=_bad)

def _check_field(obj, name):
    f = obj.get(name)
    if not isinstance(f, dict) or f.get("source") not in ALLOWED_SOURCES or "value" not in f:
        raise VerifyError(f"field {name} missing source label/value")
    return f

def verify_snapshot(snapshot, raw_by_ref: dict, attestation=None, anchor_bytes=None, tx_bytes=None):
    if snapshot.get("format") != FORMAT: raise VerifyError("snapshot format mismatch")
    leaves = snapshot.get("leaves")
    if not isinstance(leaves, list) or not leaves: raise VerifyError("snapshot has no leaves")
    chains = [x.get("chain") for x in leaves]
    if chains != sorted(chains): raise VerifyError("leaves not ordered by chain name")
    if snapshot.get("chains") != chains: raise VerifyError("snapshot chains header does not match leaves (leaf added/removed?)")
    if len(set(chains)) != len(chains): raise VerifyError("duplicate chain leaf")
    btc_leaves = [x for x in leaves if x.get("leaf_type") == "btc_address_balance"]
    if len(btc_leaves) > 1: raise VerifyError("more than one btc_address_balance leaf")
    for leaf in leaves:
        if leaf.get("leaf_type") not in LEAF_TYPES: raise VerifyError(f"unknown leaf_type {leaf.get('leaf_type')}")
        if leaf.get("leaf_type") == "btc_address_balance":
            verify_btc_leaf(leaf, raw_by_ref)
            continue
        for name in ("read_status", "block_height", "block_hash", "total_supply_base_units", "raw_response_ref", "endpoint"):
            _check_field(leaf, name)
        # amounts must be decimal strings or null, never floats/ints-in-json (checked via type)
        for name in ("total_supply_base_units",):
            v = leaf[name]["value"]
            if v is not None:
                if not isinstance(v, str): raise VerifyError(f"{leaf['chain']} {name} must be decimal string")
                parse_amount(v, name)
        bh = leaf["block_height"]["value"]
        if bh is not None and (isinstance(bh, bool) or not isinstance(bh, int)): raise VerifyError("block_height must be int or null")
        # chain-labelled values must match saved raw response
        if leaf["read_status"]["value"] == "READ":
            ref = leaf["raw_response_ref"]["value"]
            raw = raw_by_ref.get(ref)
            if raw is None: raise VerifyError(f"{leaf['chain']}: saved raw response {ref} missing")
            parsed = PARSERS[leaf["chain"]](raw)
            # raw metadata consistency (height/hash recorded next to raw)
            meta = raw.get("_meta") if isinstance(raw, dict) else None
            if meta:
                if meta.get("height") != parsed["block_height"]: raise VerifyError(f"{leaf['chain']}: raw _meta height does not match raw block height")
                if meta.get("hash") != parsed["block_hash"]: raise VerifyError(f"{leaf['chain']}: raw _meta hash does not match raw block hash (block hash not matching height)")
            if leaf["block_height"]["source"] != "chain" or leaf["block_hash"]["source"] != "chain" or leaf["total_supply_base_units"]["source"] != "chain":
                raise VerifyError(f"{leaf['chain']}: READ leaf fields must be labelled chain")
            if parsed["block_height"] != bh: raise VerifyError(f"{leaf['chain']}: block height mismatch vs raw (leaf {bh} != raw {parsed['block_height']})")
            if parsed["block_hash"] != leaf["block_hash"]["value"]: raise VerifyError(f"{leaf['chain']}: block hash mismatch vs raw")
            if parsed["total_supply_base_units"] != leaf["total_supply_base_units"]["value"]:
                raise VerifyError(f"{leaf['chain']}: chain-labelled total supply does not match saved raw chain response (tether-published figure in chain field?)")
        elif leaf["read_status"]["value"] == "NOT READ":
            if leaf["total_supply_base_units"]["value"] is not None: raise VerifyError(f"{leaf['chain']}: NOT READ leaf must have null total")
        else:
            raise VerifyError(f"{leaf['chain']}: read_status must be READ or NOT READ")
    if merkle_root(leaves) != snapshot.get("merkle_root"): raise VerifyError("Merkle root mismatch (leaf tampered/added/removed?)")
    if attestation is not None:
        digest = verify_attestation(attestation, canonical_bytes(snapshot))
        if anchor_bytes is not None:
            decoded = decode_mcpr1(anchor_bytes)
            if decoded["attestation_digest"] != digest.hex(): raise VerifyError("anchor digest mismatch vs attestation")
            if decoded["property_id"] != attestation["property_id"]: raise VerifyError("anchor property mismatch")
    if tx_bytes is not None:
        if anchor_bytes is None: raise VerifyError("tx check requires anchor")
        # accept raw tx bytes containing anchor, or OP_RETURN script containing it
        if anchor_bytes not in tx_bytes:
            try:
                inner = unwrap_class_c(tx_bytes)
                if inner != anchor_bytes: raise VerifyError("anchor bytes not in transaction")
            except VerifyError:
                raise VerifyError("anchor bytes not in transaction")
    return True

# ---------------------------------------------------------------- IO helpers
def load_json_strict(path):
    with open(path, "r", encoding="utf-8") as fh:
        return _reject_floats(fh.read())

def write_canonical(path, obj):
    data = canonical_bytes(obj)
    with open(path, "wb") as fh: fh.write(data)
    return data

def write_sha256sums(outdir, filenames):
    lines = []
    for name in sorted(filenames):
        with open(os.path.join(outdir, name), "rb") as fh: data = fh.read()
        lines.append(f"{sha256_hex(data)}  {name}\n")
    with open(os.path.join(outdir, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as fh:
        fh.writelines(lines)

# ---------------------------------------------------------------- CLI
def _btc_entries_from_args(args):
    try:
        return btc.load_address_input(load_json_strict(args.btc_addresses))
    except btc.BtcError as exc:
        raise VerifyError(str(exc)) from exc

def _add_btc_leaf(args, leaves, raw_files, rawdir):
    """Append the optional btc leaf; returns nothing. Fixture mode
    reads fixtures/bitcoin_raw.json; live mode reads the chosen source."""
    address_source, entries = _btc_entries_from_args(args)
    source_type = args.btc_source_type
    if args.fixtures:
        fpath = os.path.join(args.fixtures, "bitcoin_raw.json")
        if not os.path.exists(fpath):
            raise VerifyError("--btc-addresses given but fixtures/bitcoin_raw.json is missing")
        raw = load_json_strict(fpath)
        meta = raw.get("_meta") or {}
        endpoint = args.btc_endpoint or meta.get("endpoint")
        if meta.get("source_type"):
            source_type = meta["source_type"]
        write_canonical(os.path.join(rawdir, "bitcoin_raw.json"), raw)
        raw_files.append("raw/bitcoin_raw.json")
        leaves.append(build_btc_leaf(address_source, entries, raw, "bitcoin_raw.json",
                                     endpoint, source_type, synthetic=bool(meta.get("synthetic"))))
        return
    endpoint = args.btc_endpoint or (btc.DEFAULT_EXPLORER_ENDPOINT if source_type == btc.SOURCE_EXPLORER else None)
    if not endpoint:
        raise VerifyError("--btc-endpoint is required for a bitcoin-node-rpc read")
    try:
        user, password = btc.rpc_credentials(args.btc_rpc_user_env, args.btc_rpc_pass_env)
        raw, parsed = btc.read_btc(endpoint, source_type, entries, user=user, password=password)
    except btc.BtcError as exc:
        raise VerifyError(str(exc)) from exc
    raw = dict(raw, _meta={"endpoint": endpoint, "height": parsed["block_height"],
                           "hash": parsed["block_hash"], "source_type": source_type,
                           "source": BTC_SOURCE_LABELS[source_type], "synthetic": False})
    write_canonical(os.path.join(rawdir, "bitcoin_raw.json"), raw)
    raw_files.append("raw/bitcoin_raw.json")
    leaves.append(build_btc_leaf(address_source, entries, raw, "bitcoin_raw.json",
                                 endpoint, source_type))

def cmd_snapshot(args):
    outdir = args.out; os.makedirs(outdir, exist_ok=True)
    rawdir = os.path.join(outdir, "raw"); os.makedirs(rawdir, exist_ok=True)
    leaves, raw_files = [], []
    published = load_json_strict(args.published) if args.published else None
    treasury_all = load_json_strict(args.treasury) if args.treasury else {}
    if args.fixtures:
        for chain in CHAINS:
            fpath = os.path.join(args.fixtures, f"{chain}_raw.json")
            if os.path.exists(fpath):
                raw = load_json_strict(fpath)
                meta = raw.get("_meta") or {}
                synthetic = bool(meta.get("synthetic"))
                rawname = f"{chain}_raw.json"
                write_canonical(os.path.join(rawdir, rawname), raw); raw_files.append(f"raw/{rawname}")
                leaves.append(build_leaf(chain, raw, rawname, meta.get("endpoint", "fixture"), synthetic=synthetic,
                                         treasury=treasury_all.get(chain)))
            else:
                leaves.append(build_leaf(chain, None, None, None))
    else:
        # live reads
        eth_ep, tron_ep = args.eth_endpoint, args.tron_endpoint
        raw, _ = read_ethereum(eth_ep); write_canonical(os.path.join(rawdir, "ethereum_raw.json"),
            dict(raw, _meta={"endpoint": eth_ep, "height": parse_ethereum_raw(raw)["block_height"], "hash": parse_ethereum_raw(raw)["block_hash"], "source": "chain", "synthetic": False}))
        raw_files.append("raw/ethereum_raw.json")
        leaves.append(build_leaf("ethereum", raw, "ethereum_raw.json", eth_ep, treasury=treasury_all.get("ethereum")))
        raw, _ = read_tron(tron_ep); write_canonical(os.path.join(rawdir, "tron_raw.json"),
            dict(raw, _meta={"endpoint": tron_ep, "height": parse_tron_raw(raw)["block_height"], "hash": parse_tron_raw(raw)["block_hash"], "source": "chain", "synthetic": False}))
        raw_files.append("raw/tron_raw.json")
        leaves.append(build_leaf("tron", raw, "tron_raw.json", tron_ep, treasury=treasury_all.get("tron")))
        if args.omni_endpoint:
            raw, _ = read_omni(args.omni_endpoint); write_canonical(os.path.join(rawdir, "omni_raw.json"),
                dict(raw, _meta={"endpoint": args.omni_endpoint, "height": parse_omni_raw(raw)["block_height"], "hash": parse_omni_raw(raw)["block_hash"], "source": "chain", "synthetic": False}))
            raw_files.append("raw/omni_raw.json")
            leaves.append(build_leaf("omni", raw, "omni_raw.json", args.omni_endpoint, treasury=treasury_all.get("omni")))
        else:
            leaves.append(build_leaf("omni", None, None, None))
    if getattr(args, "btc_addresses", None):
        _add_btc_leaf(args, leaves, raw_files, rawdir)
    snap = build_snapshot(leaves, published)
    write_canonical(os.path.join(outdir, "snapshot.json"), snap)
    write_sha256sums(outdir, ["snapshot.json"] + raw_files)
    print(f"snapshot written to {outdir} merkle_root={snap['merkle_root']}")
    return 0

def cmd_anchor(args):
    with open(args.snapshot, "rb") as fh: snap_bytes = fh.read()
    # keys via env var names to avoid shell history; never printed
    def secret_from(spec):
        if spec.startswith("env:"):
            v = os.environ.get(spec[4:]);
            if not v: raise VerifyError(f"env var {spec[4:]} not set")
            return int(v, 16) if all(c in "0123456789abcdefABCDEF" for c in v.strip()) else int(v)
        if spec.startswith("file:"):
            with open(spec[5:], encoding="utf-8") as fh: return int(fh.read().strip(), 16)
        raise VerifyError("key spec must be env:VAR or file:PATH (never commit keys)")
    att = make_attestation(snap_bytes, secret_from(args.issuer_key), secret_from(args.auditor_key),
                           epoch=args.epoch, timestamp_unix=args.timestamp, expiry_unix=args.expiry)
    outdir = args.out; os.makedirs(outdir, exist_ok=True)
    write_canonical(os.path.join(outdir, "attestation.json"), att)
    with open(os.path.join(outdir, "anchor_payload.hex"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(att["mcpr1_anchor_hex"] + "\n")
    with open(os.path.join(outdir, "anchor_class_c_script.hex"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(att["mcpr1_class_c_script_hex"] + "\n")
    print("unsigned anchor payload written (NOT broadcast); Signet anchoring is NOT DONE")
    print(f"report_sha256={att['report_sha256']} attestation_digest={att['attestation_digest']}")
    return 0

def _load_bundle(snapshot_path):
    snap = load_json_strict(snapshot_path)
    base = os.path.dirname(os.path.abspath(snapshot_path))
    raw_by_ref = {}
    for leaf in snap.get("leaves", []):
        ref = (leaf.get("raw_response_ref") or {}).get("value")
        if ref:
            # refs are basenames under raw/ next to snapshot, or relative paths
            for cand in (os.path.join(base, "raw", ref), os.path.join(base, ref)):
                if os.path.exists(cand):
                    raw_by_ref[ref] = load_json_strict(cand); break
    return snap, raw_by_ref, base

def cmd_verify(args):
    snap, raw_by_ref, base = _load_bundle(args.snapshot)
    with open(args.snapshot, "rb") as fh: snap_bytes = fh.read()
    # snapshot bytes must be canonical for report_sha256 binding
    if canonical_bytes(snap) != snap_bytes:
        raise VerifyError("snapshot file is not canonical JSON")
    att = load_json_strict(args.attestation) if args.attestation else None
    anchor = None
    if args.anchor:
        with open(args.anchor, encoding="utf-8") as fh: anchor = bytes.fromhex(fh.read().strip())
    elif att and att.get("mcpr1_anchor_hex"):
        anchor = bytes.fromhex(att["mcpr1_anchor_hex"])
    tx = None
    if args.tx:
        with open(args.tx, encoding="utf-8") as fh: tx = bytes.fromhex(fh.read().strip())
    verify_snapshot(snap, raw_by_ref, att, anchor, tx)
    if args.refetch:
        endpoints = {}
        if args.eth_endpoint: endpoints["ethereum"] = args.eth_endpoint
        if args.tron_endpoint: endpoints["tron"] = args.tron_endpoint
        if args.omni_endpoint: endpoints["omni"] = args.omni_endpoint
        for leaf in snap["leaves"]:
            if leaf.get("leaf_type") == "btc_address_balance":
                source_type = leaf["btc_source_type"]["value"]
                endpoint = args.btc_endpoint or leaf["endpoint"]["value"]
                if getattr(args, "btc_source_type", None) and args.btc_source_type != source_type:
                    raise VerifyError("--refetch bitcoin: --btc-source-type does not match leaf source type")
                try:
                    entries = [btc.decode_address(x["address"]["value"]) for x in leaf["addresses"]]
                    entries = sorted(entries, key=lambda e: e["address"])
                    user, password = btc.rpc_credentials(args.btc_rpc_user_env, args.btc_rpc_pass_env)
                    parsed = btc.refetch_btc(endpoint, source_type, entries,
                                              leaf["block_height"]["value"], leaf["block_hash"]["value"],
                                              user=user, password=password)
                except btc.BtcError as exc:
                    raise VerifyError(str(exc)) from exc
                for item in leaf["addresses"]:
                    if str(parsed["balances"][item["address"]["value"]]) != item["balance_satoshis"]["value"]:
                        raise VerifyError(f"--refetch bitcoin: balance mismatch for {item['address']['value']}")
                if str(parsed["total_balance_satoshis"]) != leaf["total_balance_satoshis"]["value"]:
                    raise VerifyError("--refetch bitcoin: total balance mismatch")
            else:
                refetch_leaf(leaf, endpoints)
        print("refetch check passed (public endpoint trusted for what it returns unless you run your own node)")
    print("VERIFY OK merkle_root=" + snap["merkle_root"])
    return 0

def main(argv=None):
    p = argparse.ArgumentParser(description="USDT liabilities snapshot / Merkle / MCPR1 anchor / verify (NOT an audit)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("snapshot"); s.add_argument("--out", required=True)
    s.add_argument("--fixtures"); s.add_argument("--eth-endpoint", default=DEFAULT_ETH_ENDPOINT)
    s.add_argument("--tron-endpoint", default=DEFAULT_TRON_ENDPOINT); s.add_argument("--omni-endpoint")
    s.add_argument("--treasury"); s.add_argument("--published")
    s.add_argument("--btc-addresses", help='JSON {"source": str, "addresses": [..]} (user-supplied list)')
    s.add_argument("--btc-source-type", choices=sorted(btc.SOURCE_TYPES), default=btc.SOURCE_EXPLORER)
    s.add_argument("--btc-endpoint", help="BTC node RPC URL or explorer API base (configurable, no API key)")
    s.add_argument("--btc-rpc-user-env"); s.add_argument("--btc-rpc-pass-env")
    s.set_defaults(fn=cmd_snapshot)
    a = sub.add_parser("anchor"); a.add_argument("--snapshot", required=True); a.add_argument("--out", required=True)
    a.add_argument("--issuer-key", required=True, help="env:VAR or file:PATH (hex secret, never committed)")
    a.add_argument("--auditor-key", required=True, help="env:VAR or file:PATH (distinct from issuer)")
    a.add_argument("--epoch", type=int, default=1); a.add_argument("--timestamp", type=int, default=1767225600)
    a.add_argument("--expiry", type=int, default=1893456000); a.set_defaults(fn=cmd_anchor)
    v = sub.add_parser("verify"); v.add_argument("--snapshot", required=True); v.add_argument("--attestation")
    v.add_argument("--anchor"); v.add_argument("--tx"); v.add_argument("--refetch", action="store_true")
    v.add_argument("--eth-endpoint"); v.add_argument("--tron-endpoint"); v.add_argument("--omni-endpoint")
    v.add_argument("--btc-endpoint"); v.add_argument("--btc-source-type", choices=sorted(btc.SOURCE_TYPES))
    v.add_argument("--btc-rpc-user-env"); v.add_argument("--btc-rpc-pass-env")
    v.set_defaults(fn=cmd_verify)
    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except (VerifyError, KeyError, ValueError, OSError, urllib.error.URLError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
